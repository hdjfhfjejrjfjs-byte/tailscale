use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::control::NetworkMap;
use crate::error::TailscaleError;

pub const TAILDROP_BLOCK_SIZE: usize = 65_536;

/// Crash-safe atomic file writer (`atomicfile` parity): writes to a sibling temp file,
/// `sync_all()`, and atomically renames into `path`.
pub mod atomicfile {
    use super::*;

    pub fn write_atomic(path: impl AsRef<Path>, data: &[u8]) -> io::Result<()> {
        let path = path.as_ref();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state");
        let rnd = rand::thread_rng().next_u64();
        let tmp_path = parent.join(format!(".{file_name}.tmp-{rnd:016x}"));

        let write_res = (|| -> io::Result<()> {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            f.write_all(data)?;
            f.sync_all()?;
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }
}

/// Deterministic PeerAPI port derivation `(32 << 10) | crc32_ieee(ip_as16[13..16])`.
pub fn default_peerapi_port(ip: IpAddr, attempt: u8) -> u16 {
    let oct16 = match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let mut hash_input = [oct16[13].wrapping_add(attempt), oct16[14], oct16[15]];
    let _ = &mut hash_input;
    let crc = crc32fast::hash(&hash_input) as u16;
    (32 << 10) | (crc & 0x7fff)
}

/// MagicDNS hostname & FQDN lookup table populated from `NetworkMap`.
#[derive(Debug, Clone, Default)]
pub struct MagicDnsTable {
    records: HashMap<String, Vec<IpAddr>>,
}

impl MagicDnsTable {
    pub fn from_netmap(netmap: &NetworkMap) -> Self {
        let mut records: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let suffix = netmap.domain.trim_matches('.');

        let all_nodes = netmap.self_node.iter().chain(netmap.peers.iter());
        for node in all_nodes {
            let fqdn = node.name.trim_end_matches('.').to_ascii_lowercase();
            if fqdn.is_empty() {
                continue;
            }
            let mut ips = Vec::new();
            for cidr in &node.addresses {
                let ip_part = cidr.split('/').next().unwrap_or(cidr);
                if let Ok(ip) = ip_part.parse::<IpAddr>() {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                continue;
            }
            if let Some(short) = fqdn.split('.').next()
                && !short.is_empty()
            {
                records.insert(short.to_string(), ips.clone());
                if !suffix.is_empty() {
                    records.insert(format!("{short}.{suffix}").to_ascii_lowercase(), ips.clone());
                }
            }
            records.insert(fqdn, ips);
        }
        Self { records }
    }

    pub fn lookup(&self, qname: &str) -> Option<&[IpAddr]> {
        let key = qname.trim_end_matches('.').to_ascii_lowercase();
        self.records.get(&key).map(Vec::as_slice)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaildropBlockHash {
    pub checksum: String,
    pub algo: String,
    pub size: usize,
}

/// Taildrop `/v0/put/` file receiver with `.partial` 64 KiB SHA-256 block resume & deduplication.
pub struct TaildropStore {
    root_dir: PathBuf,
}

impl TaildropStore {
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self, TailscaleError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;
        Ok(Self { root_dir })
    }

    fn sanitize_filename(name: &str) -> Result<&str, TailscaleError> {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('\0')
        {
            return Err(TailscaleError::PeerApi(format!(
                "invalid Taildrop filename: {name:?}"
            )));
        }
        Ok(trimmed)
    }

    fn partial_path(&self, sender_stable_id: &str, base_name: &str) -> PathBuf {
        self.root_dir
            .join(format!("{base_name}.{sender_stable_id}.partial"))
    }

    /// Implements `GET /v0/put/`: lists partial files belonging to `sender_stable_id`.
    pub fn list_partials(&self, sender_stable_id: &str) -> Result<Vec<String>, TailscaleError> {
        let suffix = format!(".{sender_stable_id}.partial");
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root_dir)? {
            let entry = entry?;
            if let Some(fname) = entry.file_name().to_str()
                && let Some(orig) = fname.strip_suffix(&suffix)
            {
                out.push(orig.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Implements `GET /v0/put/<name>`: streams NDJSON 64 KiB SHA-256 block checksums.
    pub fn partial_hashes_ndjson(
        &self,
        sender_stable_id: &str,
        filename: &str,
    ) -> Result<String, TailscaleError> {
        let clean = Self::sanitize_filename(filename)?;
        let ppath = self.partial_path(sender_stable_id, clean);
        let Ok(mut f) = fs::File::open(ppath) else {
            return Ok(String::new());
        };
        let mut ndjson = String::new();
        let mut buf = vec![0u8; TAILDROP_BLOCK_SIZE];
        loop {
            let n = read_up_to(&mut f, &mut buf)?;
            if n == 0 {
                break;
            }
            let sum = hex::encode(Sha256::digest(&buf[..n]));
            let line = serde_json::to_string(&TaildropBlockHash {
                checksum: sum,
                algo: "sha256".into(),
                size: n,
            })
            .map_err(|e| TailscaleError::PeerApi(e.to_string()))?;
            ndjson.push_str(&line);
            ndjson.push('\n');
        }
        Ok(ndjson)
    }

    /// Implements `PUT /v0/put/<name>` with optional `range_offset` (`Range: bytes=<offset>-`)
    /// and SHA-256 deduplication / `"name (1).ext"` collision rename.
    pub fn put_file(
        &self,
        sender_stable_id: &str,
        filename: &str,
        range_offset: u64,
        payload: &[u8],
    ) -> Result<PathBuf, TailscaleError> {
        let clean = Self::sanitize_filename(filename)?;
        let ppath = self.partial_path(sender_stable_id, clean);

        {
            let mut f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(range_offset == 0)
                .open(&ppath)?;
            if range_offset > 0 {
                let len = f.metadata()?.len();
                if range_offset > len {
                    return Err(TailscaleError::PeerApi(
                        "Range offset beyond partial file end".into(),
                    ));
                }
                f.seek(SeekFrom::Start(range_offset))?;
                f.set_len(range_offset)?;
            }
            f.write_all(payload)?;
            f.sync_all()?;
        }

        let new_hash = sha256_file(&ppath)?;
        let final_path = self.pick_destination_path(clean, &new_hash)?;
        fs::rename(&ppath, &final_path)?;
        Ok(final_path)
    }

    fn pick_destination_path(
        &self,
        clean_name: &str,
        content_sha256: &[u8; 32],
    ) -> Result<PathBuf, TailscaleError> {
        let candidate = self.root_dir.join(clean_name);
        if !candidate.exists() {
            return Ok(candidate);
        }
        if let Ok(existing_hash) = sha256_file(&candidate)
            && &existing_hash == content_sha256
        {
            return Ok(candidate);
        }

        let (stem, ext) = match clean_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
            _ => (clean_name, String::new()),
        };
        for idx in 1..10_000 {
            let next = self.root_dir.join(format!("{stem} ({idx}){ext}"));
            if !next.exists() {
                return Ok(next);
            }
            if let Ok(existing_hash) = sha256_file(&next)
                && &existing_hash == content_sha256
            {
                return Ok(next);
            }
        }
        Err(TailscaleError::PeerApi(
            "exhausted Taildrop filename collisions".into(),
        ))
    }
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshPrincipal {
    #[serde(rename = "Any", default)]
    pub any: bool,
    #[serde(rename = "Node", default)]
    pub node: String,
    #[serde(rename = "NodeIP", default)]
    pub node_ip: String,
    #[serde(rename = "UserLogin", default)]
    pub user_login: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshAction {
    #[serde(rename = "Accept", default)]
    pub accept: bool,
    #[serde(rename = "Reject", default)]
    pub reject: bool,
    #[serde(rename = "HoldAndDelegate", default)]
    pub hold_and_delegate: String,
    #[serde(rename = "Recorders", default)]
    pub recorders: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshRule {
    #[serde(rename = "Principals", default)]
    pub principals: Vec<SshPrincipal>,
    #[serde(rename = "SSHUsers", default)]
    pub ssh_users: HashMap<String, String>,
    #[serde(rename = "Action", default)]
    pub action: SshAction,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshPolicy {
    #[serde(rename = "Rules", default)]
    pub rules: Vec<SshRule>,
}

impl SshPolicy {
    /// Evaluates `SSHPolicy` for an incoming TailSSH session, returning `(SshAction, local_user)`.
    pub fn evaluate(
        &self,
        src_node_id: &str,
        src_ip: &str,
        user_login: &str,
        requested_ssh_user: &str,
    ) -> Option<(SshAction, String)> {
        for rule in &self.rules {
            let principal_match = rule.principals.iter().any(|p| {
                p.any
                    || (!p.node.is_empty() && p.node == src_node_id)
                    || (!p.node_ip.is_empty() && p.node_ip == src_ip)
                    || (!p.user_login.is_empty() && p.user_login == user_login)
            });
            if !principal_match {
                continue;
            }
            let mapped = rule
                .ssh_users
                .get(requested_ssh_user)
                .or_else(|| rule.ssh_users.get("*"));
            let Some(target_val) = mapped else {
                continue;
            };
            let local_user = if target_val == "=" {
                requested_ssh_user.to_string()
            } else {
                target_val.clone()
            };
            return Some((rule.action.clone(), local_user));
        }
        None
    }
}

pub fn expand_hold_and_delegate_url(
    template: &str,
    src_ip: &str,
    src_node_id: &str,
    dst_ip: &str,
    dst_node_id: &str,
    ssh_user: &str,
    local_user: &str,
) -> String {
    template
        .replace("$SRC_NODE_IP", &url_escape(src_ip))
        .replace("$SRC_NODE_ID", &url_escape(src_node_id))
        .replace("$DST_NODE_IP", &url_escape(dst_ip))
        .replace("$DST_NODE_ID", &url_escape(dst_node_id))
        .replace("$SSH_USER", &url_escape(ssh_user))
        .replace("$LOCAL_USER", &url_escape(local_user))
}

fn url_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Asciinema v2 header for TailSSH session recording (`sessionrecording` parity).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CastHeader {
    pub version: u8,
    pub width: u32,
    pub height: u32,
    pub timestamp: i64,
    #[serde(rename = "srcNode")]
    pub src_node: String,
    #[serde(rename = "srcNodeID")]
    pub src_node_id: String,
    #[serde(rename = "sshUser")]
    pub ssh_user: String,
    #[serde(rename = "localUser")]
    pub local_user: String,
    #[serde(rename = "connectionID")]
    pub connection_id: String,
}

/// Formats a single asciinema v2 output event line `[elapsed_sec, "o", utf8_text]\n`.
pub fn format_cast_output_event(elapsed_secs: f64, stdout_bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(stdout_bytes);
    let arr = serde_json::json!([elapsed_secs, "o", text]);
    format!("{arr}\n")
}
