use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use sing::{
    BoxStream, CancelToken, Dialer, SocksHost, Socksaddr, SystemDialer, TlsClientOptions,
};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf,
    WriteHalf,
};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use url::Url;

use crate::disco::{append_addr18, looks_like_disco_wrapper, parse_addr18};
use crate::error::TailscaleError;
use crate::key::{NodePrivate, NodePublic};

pub const DERP_PROTOCOL_VERSION: u8 = 2;
/// 8-byte `"DERP🔑"` magic.
pub const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
pub const MAX_PACKET_SIZE: usize = 65_536;
pub const MAX_FRAME_SIZE: usize = 1 << 20;

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PEER_GONE: u8 = 0x08;
pub const FRAME_PEER_PRESENT: u8 = 0x09;
pub const FRAME_FORWARD_PACKET: u8 = 0x0a;
pub const FRAME_WATCH_CONNS: u8 = 0x10;
pub const FRAME_CLOSE_PEER: u8 = 0x11;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;
pub const FRAME_HEALTH: u8 = 0x14;
pub const FRAME_RESTARTING: u8 = 0x15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerGoneReason {
    Disconnected,
    NotHere,
    Unknown(u8),
}

impl PeerGoneReason {
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Disconnected => 0x00,
            Self::NotHere => 0x01,
            Self::Unknown(b) => b,
        }
    }

    pub fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::Disconnected,
            0x01 => Self::NotHere,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientInfo {
    #[serde(rename = "version")]
    pub version: u8,
    #[serde(rename = "meshKey", default, skip_serializing_if = "String::is_empty")]
    pub mesh_key: String,
    #[serde(rename = "CanAckPings", default)]
    pub can_ack_pings: bool,
    #[serde(rename = "IsProber", default)]
    pub is_prober: bool,
}

impl Default for ClientInfo {
    fn default() -> Self {
        Self {
            version: DERP_PROTOCOL_VERSION,
            mesh_key: String::new(),
            can_ack_pings: true,
            is_prober: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerInfo {
    #[serde(rename = "version")]
    pub version: u8,
    #[serde(rename = "TokenBucketBytesPerSecond", default)]
    pub token_bucket_bytes_per_second: u64,
    #[serde(rename = "TokenBucketBytesBurst", default)]
    pub token_bucket_bytes_burst: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerpRecvFrame {
    RecvPacket {
        src: NodePublic,
        data: Vec<u8>,
    },
    PeerGone {
        peer: NodePublic,
        reason: PeerGoneReason,
    },
    PeerPresent {
        peer: NodePublic,
        endpoint: Option<SocketAddr>,
        flags: u8,
    },
    Ping([u8; 8]),
    Pong([u8; 8]),
    Health(String),
    Restarting {
        reconnect_in_ms: u32,
        try_for_ms: u32,
    },
}

pub fn encode_derp_frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub async fn read_derp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<(u8, Vec<u8>), TailscaleError> {
    let mut hdr = [0u8; 5];
    reader.read_exact(&mut hdr).await?;
    let ftype = hdr[0];
    let flen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if flen > max_len {
        return Err(TailscaleError::Derp(format!(
            "DERP frame type 0x{ftype:02x} length {flen} exceeds limit {max_len}"
        )));
    }
    let mut payload = vec![0u8; flen];
    if flen > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((ftype, payload))
}

/// Async DERP v2 client supporting HTTP/HTTPS `/derp` upgrade and raw streams.
pub struct DerpClient {
    server_public: NodePublic,
    server_info: ServerInfo,
    reader: AsyncMutex<BufReader<ReadHalf<BoxStream>>>,
    writer: AsyncMutex<WriteHalf<BoxStream>>,
}

impl DerpClient {
    pub async fn connect_http(
        cancel: &CancelToken,
        dialer: Option<Arc<dyn Dialer>>,
        url_str: &str,
        node_priv: &NodePrivate,
        mesh_key: Option<&str>,
        insecure_tls: bool,
        root_pem: &[String],
    ) -> Result<Self, TailscaleError> {
        let parsed = Url::parse(url_str)
            .map_err(|e| TailscaleError::Derp(format!("invalid DERP URL {url_str}: {e}")))?;
        let is_https = match parsed.scheme() {
            "https" => true,
            "http" => false,
            other => {
                return Err(TailscaleError::Derp(format!(
                    "unsupported DERP scheme: {other}"
                )));
            }
        };
        let host = parsed
            .host_str()
            .ok_or_else(|| TailscaleError::Derp("missing DERP host".into()))?
            .to_string();
        let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
        let path = if parsed.path().is_empty() || parsed.path() == "/" {
            "/derp"
        } else {
            parsed.path()
        };

        let d = dialer.unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let target = {
            let sa = Socksaddr::parse(&format!("{host}:{port}"));
            if sa.host == SocksHost::Empty {
                Socksaddr {
                    host: SocksHost::Fqdn(host.clone()),
                    port,
                }
            } else {
                sa
            }
        };
        let raw_stream = d.dial_stream(cancel, &target).await?;
        let stream: BoxStream = if is_https {
            let tls = TlsClientOptions {
                server_name: host.clone(),
                alpn: vec![b"http/1.1".to_vec()],
                insecure: insecure_tls,
                root_pem_certs: root_pem.iter().map(|s| s.as_bytes().to_vec()).collect(),
                ..Default::default()
            }
            .build()?;
            tls.connect(cancel, raw_stream).await? as BoxStream
        } else {
            raw_stream
        };

        let (rh, mut wh) = tokio::io::split(stream);
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"
        );
        wh.write_all(req.as_bytes()).await?;
        wh.flush().await?;

        let mut br = BufReader::new(rh);
        let mut status_line = String::new();
        if br.read_line(&mut status_line).await? == 0 {
            return Err(TailscaleError::Derp("EOF reading DERP HTTP upgrade".into()));
        }
        if !status_line.contains(" 101 ") {
            return Err(TailscaleError::Derp(format!(
                "DERP HTTP upgrade failed: {}",
                status_line.trim()
            )));
        }
        loop {
            let mut line = String::new();
            if br.read_line(&mut line).await? == 0 {
                return Err(TailscaleError::Derp("EOF in DERP upgrade headers".into()));
            }
            if line.trim_end_matches(['\r', '\n']).is_empty() {
                break;
            }
        }

        Self::handshake_split(br, wh, node_priv, mesh_key).await
    }

    pub async fn from_stream(
        stream: BoxStream,
        node_priv: &NodePrivate,
        mesh_key: Option<&str>,
    ) -> Result<Self, TailscaleError> {
        let (rh, wh) = tokio::io::split(stream);
        Self::handshake_split(BufReader::new(rh), wh, node_priv, mesh_key).await
    }

    async fn handshake_split(
        mut br: BufReader<ReadHalf<BoxStream>>,
        mut wh: WriteHalf<BoxStream>,
        node_priv: &NodePrivate,
        mesh_key: Option<&str>,
    ) -> Result<Self, TailscaleError> {
        // 1. Receive FrameServerKey (0x01): 8B Magic || 32B server_pub
        let (ftype, payload) = read_derp_frame(&mut br, 1024).await?;
        if ftype != FRAME_SERVER_KEY || payload.len() < 40 || payload[..8] != DERP_MAGIC {
            return Err(TailscaleError::Derp("invalid FrameServerKey".into()));
        }
        let mut srv_raw = [0u8; 32];
        srv_raw.copy_from_slice(&payload[8..40]);
        let server_public = NodePublic(srv_raw);

        // 2. Send FrameClientInfo (0x02): 32B client_pub || nacl_seal(JSON(ClientInfo))
        let cinfo = ClientInfo {
            version: DERP_PROTOCOL_VERSION,
            mesh_key: mesh_key.unwrap_or("").to_string(),
            can_ack_pings: true,
            is_prober: false,
        };
        let cinfo_json = serde_json::to_vec(&cinfo)
            .map_err(|e| TailscaleError::Derp(format!("marshal ClientInfo: {e}")))?;
        let sealed = node_priv.seal_to(&server_public, &cinfo_json)?;
        let mut ci_payload = Vec::with_capacity(32 + sealed.len());
        ci_payload.extend_from_slice(node_priv.public().as_bytes());
        ci_payload.extend_from_slice(&sealed);
        let ci_frame = encode_derp_frame(FRAME_CLIENT_INFO, &ci_payload);
        wh.write_all(&ci_frame).await?;
        wh.flush().await?;

        // 3. Receive FrameServerInfo (0x03): nacl_seal(JSON(ServerInfo))
        let (s_type, s_payload) = read_derp_frame(&mut br, 16_384).await?;
        if s_type != FRAME_SERVER_INFO {
            return Err(TailscaleError::Derp(format!(
                "expected FrameServerInfo (0x03), got 0x{s_type:02x}"
            )));
        }
        let opened = node_priv.open_from(&server_public, &s_payload)?;
        let server_info: ServerInfo = serde_json::from_slice(&opened)
            .map_err(|e| TailscaleError::Derp(format!("unmarshal ServerInfo: {e}")))?;

        Ok(Self {
            server_public,
            server_info,
            reader: AsyncMutex::new(br),
            writer: AsyncMutex::new(wh),
        })
    }

    pub fn server_public(&self) -> NodePublic {
        self.server_public
    }

    pub fn server_info(&self) -> &ServerInfo {
        &self.server_info
    }

    pub async fn send_packet(&self, dst: &NodePublic, data: &[u8]) -> Result<(), TailscaleError> {
        if data.len() > MAX_PACKET_SIZE {
            return Err(TailscaleError::Derp("DERP packet too large".into()));
        }
        let mut payload = Vec::with_capacity(32 + data.len());
        payload.extend_from_slice(dst.as_bytes());
        payload.extend_from_slice(data);
        self.write_raw(FRAME_SEND_PACKET, &payload).await
    }

    pub async fn forward_packet(
        &self,
        src: &NodePublic,
        dst: &NodePublic,
        data: &[u8],
    ) -> Result<(), TailscaleError> {
        let mut payload = Vec::with_capacity(64 + data.len());
        payload.extend_from_slice(src.as_bytes());
        payload.extend_from_slice(dst.as_bytes());
        payload.extend_from_slice(data);
        self.write_raw(FRAME_FORWARD_PACKET, &payload).await
    }

    pub async fn note_preferred(&self, preferred: bool) -> Result<(), TailscaleError> {
        self.write_raw(FRAME_NOTE_PREFERRED, &[u8::from(preferred)])
            .await
    }

    pub async fn watch_conns(&self) -> Result<(), TailscaleError> {
        self.write_raw(FRAME_WATCH_CONNS, &[]).await
    }

    pub async fn close_peer(&self, peer: &NodePublic) -> Result<(), TailscaleError> {
        self.write_raw(FRAME_CLOSE_PEER, peer.as_bytes()).await
    }

    pub async fn send_ping(&self, data: [u8; 8]) -> Result<(), TailscaleError> {
        self.write_raw(FRAME_PING, &data).await
    }

    pub async fn send_pong(&self, data: [u8; 8]) -> Result<(), TailscaleError> {
        self.write_raw(FRAME_PONG, &data).await
    }

    async fn write_raw(&self, frame_type: u8, payload: &[u8]) -> Result<(), TailscaleError> {
        let frame = encode_derp_frame(frame_type, payload);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    pub async fn recv(&self) -> Result<DerpRecvFrame, TailscaleError> {
        let mut r = self.reader.lock().await;
        loop {
            let (ftype, payload) = read_derp_frame(&mut *r, MAX_FRAME_SIZE).await?;
            match ftype {
                FRAME_KEEP_ALIVE | FRAME_SERVER_KEY => continue,
                FRAME_RECV_PACKET => {
                    if payload.len() < 32 {
                        return Err(TailscaleError::Derp("FrameRecvPacket < 32B".into()));
                    }
                    let mut src = [0u8; 32];
                    src.copy_from_slice(&payload[..32]);
                    return Ok(DerpRecvFrame::RecvPacket {
                        src: NodePublic(src),
                        data: payload[32..].to_vec(),
                    });
                }
                FRAME_PEER_GONE => {
                    if payload.len() < 32 {
                        return Err(TailscaleError::Derp("FramePeerGone < 32B".into()));
                    }
                    let mut peer = [0u8; 32];
                    peer.copy_from_slice(&payload[..32]);
                    let reason = payload
                        .get(32)
                        .copied()
                        .map(PeerGoneReason::from_byte)
                        .unwrap_or(PeerGoneReason::Disconnected);
                    return Ok(DerpRecvFrame::PeerGone {
                        peer: NodePublic(peer),
                        reason,
                    });
                }
                FRAME_PEER_PRESENT => {
                    if payload.len() < 32 {
                        return Err(TailscaleError::Derp("FramePeerPresent < 32B".into()));
                    }
                    let mut peer = [0u8; 32];
                    peer.copy_from_slice(&payload[..32]);
                    let endpoint = (payload.len() >= 50).then(|| parse_addr18(&payload[32..50]));
                    let flags = payload.get(50).copied().unwrap_or(0);
                    return Ok(DerpRecvFrame::PeerPresent {
                        peer: NodePublic(peer),
                        endpoint,
                        flags,
                    });
                }
                FRAME_PING if payload.len() >= 8 => {
                    let mut p = [0u8; 8];
                    p.copy_from_slice(&payload[..8]);
                    return Ok(DerpRecvFrame::Ping(p));
                }
                FRAME_PONG if payload.len() >= 8 => {
                    let mut p = [0u8; 8];
                    p.copy_from_slice(&payload[..8]);
                    return Ok(DerpRecvFrame::Pong(p));
                }
                FRAME_HEALTH => {
                    let s = String::from_utf8_lossy(&payload).into_owned();
                    return Ok(DerpRecvFrame::Health(s));
                }
                FRAME_RESTARTING if payload.len() >= 8 => {
                    let reconnect_in_ms =
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    let try_for_ms =
                        u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    return Ok(DerpRecvFrame::Restarting {
                        reconnect_in_ms,
                        try_for_ms,
                    });
                }
                _ => continue,
            }
        }
    }
}

struct PeerHandle {
    conn_id: u64,
    tx: mpsc::Sender<Vec<u8>>,
    endpoint: Option<SocketAddr>,
    is_mesh: bool,
}

#[derive(Default)]
struct DerpServerState {
    next_conn_id: u64,
    peers: HashMap<NodePublic, PeerHandle>,
    watchers: HashMap<u64, mpsc::Sender<Vec<u8>>>,
}

/// Multi-client DERP v2 relay & HTTP endpoint server (`derpserver` + `service/derp` parity).
pub struct DerpServer {
    server_priv: NodePrivate,
    server_pub: NodePublic,
    mesh_key: Option<String>,
    verify_client_keys: Mutex<Option<HashSet<NodePublic>>>,
    home_policy: String,
    state: Mutex<DerpServerState>,
}

impl DerpServer {
    pub fn new(server_priv: NodePrivate) -> Self {
        let server_pub = server_priv.public();
        Self {
            server_priv,
            server_pub,
            mesh_key: None,
            verify_client_keys: Mutex::new(None),
            home_policy: String::new(),
            state: Mutex::new(DerpServerState::default()),
        }
    }

    pub fn with_mesh_key(mut self, mesh_key: impl Into<String>) -> Self {
        let mk = mesh_key.into();
        if !mk.is_empty() {
            self.mesh_key = Some(mk);
        }
        self
    }

    pub fn with_home_policy(mut self, policy: impl Into<String>) -> Self {
        self.home_policy = policy.into();
        self
    }

    pub fn set_verify_client_keys(&self, keys: Option<HashSet<NodePublic>>) {
        *self.verify_client_keys.lock() = keys;
    }

    pub fn public_key(&self) -> NodePublic {
        self.server_pub
    }

    /// Serves an HTTP/1.1 connection handling `/derp` (`Upgrade: DERP` + `Upgrade: websocket`
    /// with subprotocol `derp`), `/derp/probe`, `/derp/latency-check`, `/generate_204`,
    /// `/bootstrap-dns`, and `/`.
    pub async fn handle_http_stream(
        &self,
        stream: BoxStream,
        peer_addr: Option<SocketAddr>,
    ) -> Result<(), TailscaleError> {
        let (rh, mut wh) = tokio::io::split(stream);
        let mut br = BufReader::new(rh);

        let mut req_line = String::new();
        if br.read_line(&mut req_line).await? == 0 {
            return Ok(());
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let method = parts[0];
        let target = parts[1];
        let (path, query) = target.split_once('?').unwrap_or((target, ""));

        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut line = String::new();
            if br.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        match path {
            "/derp" => {
                let upgrade = headers
                    .get("upgrade")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let ws_proto = headers
                    .get("sec-websocket-protocol")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();

                if upgrade == "websocket" && ws_proto.split(',').any(|p| p.trim() == "derp") {
                    let ws_key = headers
                        .get("sec-websocket-key")
                        .cloned()
                        .unwrap_or_default();
                    let mut sha = Sha1::new();
                    sha.update(ws_key.as_bytes());
                    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                    let accept = BASE64_STD.encode(sha.finalize());
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: derp\r\n\r\n"
                    );
                    wh.write_all(resp.as_bytes()).await?;
                    wh.flush().await?;
                    return self.serve_ws_derp_session(br, wh, peer_addr).await;
                }

                if upgrade != "derp" && upgrade != "websocket" {
                    let resp = "HTTP/1.1 426 Upgrade Required\r\nUpgrade: DERP\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                    wh.write_all(resp.as_bytes()).await?;
                    wh.flush().await?;
                    return Ok(());
                }

                let fast_start = headers
                    .get("derp-fast-start")
                    .is_some_and(|v| v.trim() == "1");
                if !fast_start {
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Version: 2\r\nDerp-Public-Key: {}\r\n\r\n",
                        self.server_pub.untyped_hex()
                    );
                    wh.write_all(resp.as_bytes()).await?;
                    wh.flush().await?;
                }
                self.serve_raw_derp_split(br, wh, peer_addr).await
            }
            "/derp/probe" | "/derp/latency-check" => {
                let resp = if method == "GET" || method == "HEAD" {
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                wh.write_all(resp.as_bytes()).await?;
                wh.flush().await?;
                Ok(())
            }
            "/generate_204" => {
                let mut extra = String::new();
                if let Some(chal) = headers.get("x-tailscale-challenge")
                    && chal.len() <= 64
                    && chal
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c))
                {
                    extra = format!("X-Tailscale-Response: response {chal}\r\n");
                }
                let resp = format!(
                    "HTTP/1.1 204 No Content\r\nCache-Control: no-cache, no-store, must-revalidate, no-transform, max-age=0\r\n{extra}Connection: close\r\n\r\n"
                );
                wh.write_all(resp.as_bytes()).await?;
                wh.flush().await?;
                Ok(())
            }
            "/bootstrap-dns" => {
                let domain = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("q="))
                    .unwrap_or("");
                let body = if domain.is_empty() {
                    "{}".to_string()
                } else {
                    let mut ips: Vec<String> = Vec::new();
                    if let Ok(iter) = tokio::net::lookup_host((domain, 443)).await {
                        for sa in iter {
                            let s = sa.ip().to_string();
                            if !ips.contains(&s) {
                                ips.push(s);
                            }
                        }
                    }
                    let mut map = HashMap::new();
                    map.insert(domain.to_string(), ips);
                    serde_json::to_string(&map).unwrap_or_else(|_| "{}".into())
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                wh.write_all(resp.as_bytes()).await?;
                wh.flush().await?;
                Ok(())
            }
            "/robots.txt" => {
                let body = "User-agent: *\nDisallow: /\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                wh.write_all(resp.as_bytes()).await?;
                wh.flush().await?;
                Ok(())
            }
            _ => {
                if self.home_policy.starts_with("http://")
                    || self.home_policy.starts_with("https://")
                {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        self.home_policy
                    );
                    wh.write_all(resp.as_bytes()).await?;
                } else {
                    let body = if self.home_policy == "blank" {
                        ""
                    } else {
                        "<html><body><h1>DERP</h1><p>This is a Tailscale DERP server.</p></body></html>"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    wh.write_all(resp.as_bytes()).await?;
                }
                wh.flush().await?;
                Ok(())
            }
        }
    }

    pub async fn handle_derp_stream(
        &self,
        stream: BoxStream,
        peer_addr: Option<SocketAddr>,
    ) -> Result<(), TailscaleError> {
        let (rh, wh) = tokio::io::split(stream);
        self.serve_raw_derp_split(BufReader::new(rh), wh, peer_addr)
            .await
    }

    async fn serve_raw_derp_split<R, W>(
        &self,
        mut br: R,
        mut wh: W,
        peer_addr: Option<SocketAddr>,
    ) -> Result<(), TailscaleError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        // 1. Send FrameServerKey (0x01)
        let mut sk_payload = Vec::with_capacity(40);
        sk_payload.extend_from_slice(&DERP_MAGIC);
        sk_payload.extend_from_slice(self.server_pub.as_bytes());
        wh.write_all(&encode_derp_frame(FRAME_SERVER_KEY, &sk_payload))
            .await?;
        wh.flush().await?;

        // 2. Read FrameClientInfo (0x02)
        let (ftype, ci_payload) = read_derp_frame(&mut br, 256 << 10).await?;
        if ftype != FRAME_CLIENT_INFO || ci_payload.len() < 32 + 40 {
            return Err(TailscaleError::Derp("malformed FrameClientInfo".into()));
        }
        let mut client_raw = [0u8; 32];
        client_raw.copy_from_slice(&ci_payload[..32]);
        let client_pub = NodePublic(client_raw);

        let opened = self
            .server_priv
            .open_from(&client_pub, &ci_payload[32..])?;
        let cinfo: ClientInfo = serde_json::from_slice(&opened)
            .map_err(|e| TailscaleError::Derp(format!("bad ClientInfo JSON: {e}")))?;

        let is_mesh = self
            .mesh_key
            .as_ref()
            .is_some_and(|mk| !mk.is_empty() && mk == &cinfo.mesh_key);
        if !is_mesh
            && let Some(ref allowed) = *self.verify_client_keys.lock()
            && !allowed.contains(&client_pub)
        {
            return Err(TailscaleError::Derp("client key rejected".into()));
        }

        // 3. Send FrameServerInfo (0x03)
        let sinfo_json = serde_json::to_vec(&ServerInfo {
            version: DERP_PROTOCOL_VERSION,
            token_bucket_bytes_per_second: 0,
            token_bucket_bytes_burst: 0,
        })
        .map_err(|e| TailscaleError::Derp(format!("marshal ServerInfo: {e}")))?;
        let sinfo_sealed = self.server_priv.seal_to(&client_pub, &sinfo_json)?;
        wh.write_all(&encode_derp_frame(FRAME_SERVER_INFO, &sinfo_sealed))
            .await?;
        wh.flush().await?;

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let conn_id = self.register_peer(client_pub, tx.clone(), peer_addr, is_mesh);

        let writer_task = tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(Duration::from_secs(60));
            keepalive.tick().await;
            loop {
                tokio::select! {
                    maybe_frame = rx.recv() => {
                        let Some(frame) = maybe_frame else { break };
                        if wh.write_all(&frame).await.is_err() || wh.flush().await.is_err() {
                            break;
                        }
                    }
                    _ = keepalive.tick() => {
                        let ka = encode_derp_frame(FRAME_KEEP_ALIVE, &[]);
                        if wh.write_all(&ka).await.is_err() || wh.flush().await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let mut last_not_here = Instant::now() - Duration::from_secs(1);
        loop {
            let Ok((ft, pl)) = read_derp_frame(&mut br, MAX_FRAME_SIZE).await else {
                break;
            };
            self.dispatch_client_frame(
                conn_id,
                client_pub,
                is_mesh,
                &tx,
                &mut last_not_here,
                ft,
                &pl,
            );
        }

        self.unregister_peer(conn_id, client_pub);
        writer_task.abort();
        Ok(())
    }

    async fn serve_ws_derp_session<R, W>(
        &self,
        mut br: R,
        mut wh: W,
        peer_addr: Option<SocketAddr>,
    ) -> Result<(), TailscaleError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        // Bridge binary WebSocket frames over a duplex stream into `serve_raw_derp_split`.
        let (derp_side, ws_side) = tokio::io::duplex(128 * 1024);
        let (mut ws_from_derp, mut ws_to_derp) = tokio::io::split(ws_side);

        let c2s = tokio::spawn(async move {
            while let Ok((opcode, data)) = read_ws_binary_frame(&mut br).await {
                if opcode == 0x8 {
                    break;
                }
                if (opcode == 0x2 || opcode == 0x0) && ws_to_derp.write_all(&data).await.is_err() {
                    break;
                }
            }
        });

        let s2c = tokio::spawn(async move {
            let mut buf = vec![0u8; 32 * 1024];
            while let Ok(n) = ws_from_derp.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if write_ws_unmasked_binary(&mut wh, &buf[..n]).await.is_err() {
                    break;
                }
            }
        });

        let (dr, dw) = tokio::io::split(derp_side);
        let res = self.serve_raw_derp_split(dr, dw, peer_addr).await;
        c2s.abort();
        s2c.abort();
        res
    }

    fn register_peer(
        &self,
        peer: NodePublic,
        tx: mpsc::Sender<Vec<u8>>,
        endpoint: Option<SocketAddr>,
        is_mesh: bool,
    ) -> u64 {
        let mut st = self.state.lock();
        st.next_conn_id += 1;
        let conn_id = st.next_conn_id;
        st.peers.insert(
            peer,
            PeerHandle {
                conn_id,
                tx,
                endpoint,
                is_mesh,
            },
        );
        let present = build_peer_present_frame(peer, endpoint, is_mesh);
        for wtx in st.watchers.values() {
            let _ = wtx.try_send(present.clone());
        }
        conn_id
    }

    fn unregister_peer(&self, conn_id: u64, peer: NodePublic) {
        let mut st = self.state.lock();
        let removed = if st.peers.get(&peer).is_some_and(|h| h.conn_id == conn_id) {
            st.peers.remove(&peer);
            true
        } else {
            false
        };
        st.watchers.remove(&conn_id);
        if removed {
            let mut gone_pl = Vec::with_capacity(33);
            gone_pl.extend_from_slice(peer.as_bytes());
            gone_pl.push(PeerGoneReason::Disconnected.to_byte());
            let gone = encode_derp_frame(FRAME_PEER_GONE, &gone_pl);
            for wtx in st.watchers.values() {
                let _ = wtx.try_send(gone.clone());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_client_frame(
        &self,
        conn_id: u64,
        client_pub: NodePublic,
        is_mesh: bool,
        self_tx: &mpsc::Sender<Vec<u8>>,
        last_not_here: &mut Instant,
        ftype: u8,
        payload: &[u8],
    ) {
        match ftype {
            FRAME_SEND_PACKET if payload.len() >= 32 => {
                let mut dst_raw = [0u8; 32];
                dst_raw.copy_from_slice(&payload[..32]);
                let dst = NodePublic(dst_raw);
                let pkt = &payload[32..];
                if pkt.len() > MAX_PACKET_SIZE {
                    return;
                }
                let dst_tx = {
                    let st = self.state.lock();
                    st.peers.get(&dst).map(|h| h.tx.clone())
                };
                if let Some(dtx) = dst_tx {
                    let mut rp = Vec::with_capacity(32 + pkt.len());
                    rp.extend_from_slice(client_pub.as_bytes());
                    rp.extend_from_slice(pkt);
                    let _ = dtx.try_send(encode_derp_frame(FRAME_RECV_PACKET, &rp));
                } else if looks_like_disco_wrapper(pkt)
                    && last_not_here.elapsed() >= Duration::from_millis(333)
                {
                    *last_not_here = Instant::now();
                    let mut gp = Vec::with_capacity(33);
                    gp.extend_from_slice(dst.as_bytes());
                    gp.push(PeerGoneReason::NotHere.to_byte());
                    let _ = self_tx.try_send(encode_derp_frame(FRAME_PEER_GONE, &gp));
                }
            }
            FRAME_FORWARD_PACKET if is_mesh && payload.len() >= 64 => {
                let mut src_raw = [0u8; 32];
                let mut dst_raw = [0u8; 32];
                src_raw.copy_from_slice(&payload[..32]);
                dst_raw.copy_from_slice(&payload[32..64]);
                let dst = NodePublic(dst_raw);
                let pkt = &payload[64..];
                let dst_tx = {
                    let st = self.state.lock();
                    st.peers.get(&dst).map(|h| h.tx.clone())
                };
                if let Some(dtx) = dst_tx {
                    let mut rp = Vec::with_capacity(32 + pkt.len());
                    rp.extend_from_slice(&src_raw);
                    rp.extend_from_slice(pkt);
                    let _ = dtx.try_send(encode_derp_frame(FRAME_RECV_PACKET, &rp));
                }
            }
            FRAME_WATCH_CONNS if is_mesh => {
                let mut st = self.state.lock();
                for (&peer, handle) in &st.peers {
                    let frame = build_peer_present_frame(peer, handle.endpoint, handle.is_mesh);
                    let _ = self_tx.try_send(frame);
                }
                st.watchers.insert(conn_id, self_tx.clone());
            }
            FRAME_CLOSE_PEER if is_mesh && payload.len() == 32 => {
                let mut target_raw = [0u8; 32];
                target_raw.copy_from_slice(payload);
                let target = NodePublic(target_raw);
                let mut st = self.state.lock();
                st.peers.remove(&target);
            }
            FRAME_PING if (8..=1000).contains(&payload.len()) => {
                let _ = self_tx.try_send(encode_derp_frame(FRAME_PONG, &payload[..8]));
            }
            _ => {}
        }
    }
}

fn build_peer_present_frame(
    peer: NodePublic,
    endpoint: Option<SocketAddr>,
    is_mesh: bool,
) -> Vec<u8> {
    let mut pl = Vec::with_capacity(51);
    pl.extend_from_slice(peer.as_bytes());
    let sa = endpoint.unwrap_or_else(|| SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0));
    append_addr18(&mut pl, sa);
    let flags = if is_mesh { 1 << 1 } else { 1 << 0 };
    pl.push(flags);
    encode_derp_frame(FRAME_PEER_PRESENT, &pl)
}

async fn read_ws_binary_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u8, Vec<u8>), TailscaleError> {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await?;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len = match hdr[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            reader.read_exact(&mut b).await?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            reader.read_exact(&mut b).await?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    if len > (4 << 20) {
        return Err(TailscaleError::Derp("WS DERP frame too large".into()));
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        reader.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut data = vec![0u8; len];
    reader.read_exact(&mut data).await?;
    if let Some(m) = mask {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok((opcode, data))
}

async fn write_ws_unmasked_binary<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), TailscaleError> {
    let mut hdr = Vec::with_capacity(10);
    hdr.push(0x82); // FIN + Binary
    if payload.len() < 126 {
        hdr.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        hdr.push(126);
        hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        hdr.push(127);
        hdr.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    writer.write_all(&hdr).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}
