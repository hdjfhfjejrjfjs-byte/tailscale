use std::io::{self, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use blake2::{Blake2s256, Digest as BlakeDigest};
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sing::{
    AsyncStream, BoxStream, CancelToken, Dialer, SocksHost, Socksaddr, SystemDialer,
    TlsClientOptions,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use url::Url;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

use crate::error::TailscaleError;
use crate::key::{
    ChallengePublic, DiscoPublic, MachinePrivate, MachinePublic, NodePublic, clamp_25519_private,
};

pub const CURRENT_CAPABILITY_VERSION: u16 = 142;
pub const NOISE_PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const EARLY_NOISE_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";

const MSG_TYPE_INIT: u8 = 0x01;
const MSG_TYPE_RESP: u8 = 0x02;
const MSG_TYPE_ERR: u8 = 0x03;
const MSG_TYPE_RECORD: u8 = 0x04;
const MAX_RECORD_PLAINTEXT: usize = 4077;
const MAX_RECORD_CIPHERTEXT: usize = 4093;

fn blake2s_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Blake2s256::new();
    hasher.update(*h);
    hasher.update(data);
    let out = hasher.finalize();
    h.copy_from_slice(&out);
}

fn hkdf_blake2s_pair(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    wireguard_rs::noise_kdf::kdf2(ck, ikm)
}

fn mix_dh(ck: &mut [u8; 32], my_priv: &[u8; 32], peer_pub: &[u8; 32]) -> [u8; 32] {
    let sk = StaticSecret::from(*my_priv);
    let pk = X25519Public::from(*peer_pub);
    let shared = sk.diffie_hellman(&pk);
    let (new_ck, k) = hkdf_blake2s_pair(ck, shared.as_bytes());
    *ck = new_ck;
    k
}

fn aead_encrypt_and_hash(
    key: &[u8; 32],
    h: &mut [u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, TailscaleError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from([0u8; 12]);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: h,
            },
        )
        .map_err(|_| TailscaleError::Crypto("Noise encrypt failed".into()))?;
    mix_hash(h, &ct);
    Ok(ct)
}

fn aead_decrypt_and_hash(
    key: &[u8; 32],
    h: &mut [u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, TailscaleError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from([0u8; 12]);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: h,
            },
        )
        .map_err(|_| TailscaleError::Crypto("Noise handshake auth failed".into()))?;
    mix_hash(h, ciphertext);
    Ok(pt)
}

fn counter_nonce(counter: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..12].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(b)
}

pub struct NoiseCipherPair {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
}

pub struct ClientHandshakeState {
    ck: [u8; 32],
    h: [u8; 32],
    e_priv: [u8; 32],
    machine_priv: MachinePrivate,
}

/// Generates the 101-byte `ts2021` `Noise_IK_25519_ChaChaPoly_BLAKE2s` initiation message.
pub fn noise_client_initiate(
    machine_priv: &MachinePrivate,
    control_pub: &MachinePublic,
    protocol_version: u16,
) -> Result<(ClientHandshakeState, [u8; 101]), TailscaleError> {
    let mut ck = blake2s_hash(NOISE_PROTOCOL_NAME);
    let mut h = ck;
    let prologue = format!("Tailscale Control Protocol v{protocol_version}");
    mix_hash(&mut h, prologue.as_bytes());
    mix_hash(&mut h, control_pub.as_bytes());

    let mut raw_e = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw_e);
    let e_priv = clamp_25519_private(raw_e);
    let e_pub = *X25519Public::from(&StaticSecret::from(e_priv)).as_bytes();

    mix_hash(&mut h, &e_pub);
    let k1 = mix_dh(&mut ck, &e_priv, control_pub.as_bytes());
    let enc_machine_pub = aead_encrypt_and_hash(&k1, &mut h, machine_priv.public().as_bytes())?;
    let k2 = mix_dh(&mut ck, machine_priv.as_bytes(), control_pub.as_bytes());
    let tag = aead_encrypt_and_hash(&k2, &mut h, b"")?;

    let mut init = [0u8; 101];
    init[0..2].copy_from_slice(&protocol_version.to_be_bytes());
    init[2] = MSG_TYPE_INIT;
    init[3..5].copy_from_slice(&96u16.to_be_bytes());
    init[5..37].copy_from_slice(&e_pub);
    init[37..85].copy_from_slice(&enc_machine_pub);
    init[85..101].copy_from_slice(&tag);

    Ok((
        ClientHandshakeState {
            ck,
            h,
            e_priv,
            machine_priv: machine_priv.clone(),
        },
        init,
    ))
}

impl ClientHandshakeState {
    /// Completes the client Noise IK handshake from the 51-byte server response.
    pub fn complete(mut self, resp: &[u8]) -> Result<NoiseCipherPair, TailscaleError> {
        if resp.len() >= 3 && resp[0] == MSG_TYPE_ERR {
            let err_len = u16::from_be_bytes([resp[1], resp[2]]) as usize;
            let end = (3 + err_len).min(resp.len());
            let hint = String::from_utf8_lossy(&resp[3..end]);
            return Err(TailscaleError::Control(format!("server Noise error: {hint}")));
        }
        if resp.len() != 51 || resp[0] != MSG_TYPE_RESP {
            return Err(TailscaleError::Control(
                "invalid 51B Noise response header".into(),
            ));
        }
        let plen = u16::from_be_bytes([resp[1], resp[2]]);
        if plen != 48 {
            return Err(TailscaleError::Control("Noise response len != 48".into()));
        }
        let mut re_pub = [0u8; 32];
        re_pub.copy_from_slice(&resp[3..35]);
        let tag = &resp[35..51];

        mix_hash(&mut self.h, &re_pub);
        let _ = mix_dh(&mut self.ck, &self.e_priv, &re_pub);
        let k3 = mix_dh(&mut self.ck, self.machine_priv.as_bytes(), &re_pub);
        let _ = aead_decrypt_and_hash(&k3, &mut self.h, tag)?;

        let (k_c2s, k_s2c) = hkdf_blake2s_pair(&self.ck, b"");
        Ok(NoiseCipherPair {
            tx_key: k_c2s,
            rx_key: k_s2c,
        })
    }
}

/// Server-side Noise IK acceptor (for self-hosted control / deterministic tests).
pub fn noise_server_accept(
    control_priv: &MachinePrivate,
    init: &[u8],
) -> Result<(u16, MachinePublic, [u8; 51], NoiseCipherPair), TailscaleError> {
    if init.len() != 101 || init[2] != MSG_TYPE_INIT {
        return Err(TailscaleError::Control("invalid 101B Noise init".into()));
    }
    let version = u16::from_be_bytes([init[0], init[1]]);
    let plen = u16::from_be_bytes([init[3], init[4]]);
    if plen != 96 {
        return Err(TailscaleError::Control("Noise init payload != 96".into()));
    }

    let mut ck = blake2s_hash(NOISE_PROTOCOL_NAME);
    let mut h = ck;
    let prologue = format!("Tailscale Control Protocol v{version}");
    mix_hash(&mut h, prologue.as_bytes());
    mix_hash(&mut h, control_priv.public().as_bytes());

    let mut e_pub = [0u8; 32];
    e_pub.copy_from_slice(&init[5..37]);
    let enc_machine_pub = &init[37..85];
    let init_tag = &init[85..101];

    mix_hash(&mut h, &e_pub);
    let k1 = mix_dh(&mut ck, control_priv.as_bytes(), &e_pub);
    let machine_pub_vec = aead_decrypt_and_hash(&k1, &mut h, enc_machine_pub)?;
    let mut mp_arr = [0u8; 32];
    mp_arr.copy_from_slice(&machine_pub_vec);
    let client_machine_pub = MachinePublic(mp_arr);

    let k2 = mix_dh(&mut ck, control_priv.as_bytes(), &mp_arr);
    let _ = aead_decrypt_and_hash(&k2, &mut h, init_tag)?;

    let mut raw_re = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw_re);
    let re_priv = clamp_25519_private(raw_re);
    let re_pub = *X25519Public::from(&StaticSecret::from(re_priv)).as_bytes();

    mix_hash(&mut h, &re_pub);
    let _ = mix_dh(&mut ck, &re_priv, &e_pub);
    let k3 = mix_dh(&mut ck, &re_priv, &mp_arr);
    let resp_tag = aead_encrypt_and_hash(&k3, &mut h, b"")?;

    let mut resp = [0u8; 51];
    resp[0] = MSG_TYPE_RESP;
    resp[1..3].copy_from_slice(&48u16.to_be_bytes());
    resp[3..35].copy_from_slice(&re_pub);
    resp[35..51].copy_from_slice(&resp_tag);

    let (k_c2s, k_s2c) = hkdf_blake2s_pair(&ck, b"");
    Ok((
        version,
        client_machine_pub,
        resp,
        NoiseCipherPair {
            tx_key: k_s2c,
            rx_key: k_c2s,
        },
    ))
}

/// Encrypted `ts2021` `0x04` transport record stream (`AsyncRead + AsyncWrite + AsyncStream`).
pub struct ControlNoiseStream {
    inner: BoxStream,
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_nonce: u64,
    rx_nonce: u64,
    rx_wire_buf: Vec<u8>,
    rx_wire_need: usize,
    rx_plain_buf: Vec<u8>,
    rx_plain_pos: usize,
    tx_wire_buf: Vec<u8>,
    tx_wire_pos: usize,
}

impl ControlNoiseStream {
    pub fn new(inner: BoxStream, keys: NoiseCipherPair) -> Self {
        Self::with_initial_bytes(inner, keys, &[])
    }

    pub fn with_initial_bytes(inner: BoxStream, keys: NoiseCipherPair, prefetched: &[u8]) -> Self {
        Self {
            inner,
            tx_cipher: ChaCha20Poly1305::new((&keys.tx_key).into()),
            rx_cipher: ChaCha20Poly1305::new((&keys.rx_key).into()),
            tx_nonce: 0,
            rx_nonce: 0,
            rx_wire_buf: prefetched.to_vec(),
            rx_wire_need: 3,
            rx_plain_buf: Vec::new(),
            rx_plain_pos: 0,
            tx_wire_buf: Vec::new(),
            tx_wire_pos: 0,
        }
    }

    fn flush_pending_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_wire_pos < self.tx_wire_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_wire_buf[self.tx_wire_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "EOF writing Noise record",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_wire_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_wire_buf.clear();
        self.tx_wire_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ControlNoiseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.rx_plain_pos < self.rx_plain_buf.len() {
                let avail = &self.rx_plain_buf[self.rx_plain_pos..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                self.rx_plain_pos += take;
                if self.rx_plain_pos >= self.rx_plain_buf.len() {
                    self.rx_plain_buf.clear();
                    self.rx_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if self.rx_wire_buf.len() >= 3 {
                if self.rx_wire_buf[0] != MSG_TYPE_RECORD {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected Noise record type 0x{:02x}", self.rx_wire_buf[0]),
                    )));
                }
                let ct_len = u16::from_be_bytes([self.rx_wire_buf[1], self.rx_wire_buf[2]]) as usize;
                if !(16..=MAX_RECORD_CIPHERTEXT).contains(&ct_len) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Noise record ciphertext len {ct_len}"),
                    )));
                }
                self.rx_wire_need = 3 + ct_len;
                if self.rx_wire_buf.len() >= self.rx_wire_need {
                    let nonce = counter_nonce(self.rx_nonce);
                    self.rx_nonce = self
                        .rx_nonce
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("Noise rx nonce exhausted"))?;
                    let ct_slice = &self.rx_wire_buf[3..self.rx_wire_need];
                    let pt = self
                        .rx_cipher
                        .decrypt(&nonce, ct_slice)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Noise record decrypt failed"))?;
                    let consumed = self.rx_wire_need;
                    self.rx_wire_buf.drain(..consumed);
                    self.rx_wire_need = 3;
                    if pt.is_empty() {
                        continue;
                    }
                    self.rx_plain_buf = pt;
                    self.rx_plain_pos = 0;
                    continue;
                }
            }

            let mut scratch = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if self.rx_wire_buf.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated Noise record",
                        )));
                    }
                    self.rx_wire_buf.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for ControlNoiseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.flush_pending_tx(cx).is_pending() {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_RECORD_PLAINTEXT);
        let nonce = counter_nonce(self.tx_nonce);
        self.tx_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Noise tx nonce exhausted"))?;
        let ct = self
            .tx_cipher
            .encrypt(&nonce, &buf[..chunk_len])
            .map_err(|_| io::Error::other("Noise record encrypt failed"))?;

        let mut frame = Vec::with_capacity(3 + ct.len());
        frame.push(MSG_TYPE_RECORD);
        frame.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        frame.extend_from_slice(&ct);
        self.tx_wire_buf = frame;
        self.tx_wire_pos = 0;
        let _ = self.flush_pending_tx(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncStream for ControlNoiseStream {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EarlyNoise {
    #[serde(rename = "nodeKeyChallenge", default)]
    pub node_key_challenge: Option<ChallengePublic>,
}

/// Stream wrapper prepending up to 9 peeked bytes back onto an underlying stream when `EarlyNoise` is absent.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    prefix_pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            prefix_pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pos < self.prefix.len() {
            let avail = &self.prefix[self.prefix_pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.prefix_pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Reads optional `EarlyNoise` (`b"\xff\xff\xffTS" || u32_be(len) || json`) or preserves the
/// initial 9-byte HTTP/2 `SETTINGS` frame header for H2 handshake.
pub async fn read_early_noise<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
) -> Result<(Option<EarlyNoise>, PrefixedStream<S>), TailscaleError> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr).await?;
    if &hdr[..5] == EARLY_NOISE_MAGIC {
        let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
        if len > (10 << 20) {
            return Err(TailscaleError::Control("EarlyNoise JSON > 10 MiB".into()));
        }
        let mut json_buf = vec![0u8; len];
        stream.read_exact(&mut json_buf).await?;
        let early: EarlyNoise = serde_json::from_slice(&json_buf)
            .map_err(|e| TailscaleError::Control(format!("EarlyNoise JSON: {e}")))?;
        Ok((Some(early), PrefixedStream::new(Vec::new(), stream)))
    } else {
        Ok((None, PrefixedStream::new(hdr.to_vec(), stream)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlServerKeyResponse {
    #[serde(rename = "publicKey")]
    pub public_key: MachinePublic,
    #[serde(rename = "legacyPublicKey", default)]
    pub legacy_public_key: Option<MachinePublic>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthInfo {
    #[serde(rename = "AuthKey", default, skip_serializing_if = "String::is_empty")]
    pub auth_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    #[serde(rename = "Version")]
    pub version: u16,
    #[serde(rename = "NodeKey")]
    pub node_key: NodePublic,
    #[serde(rename = "Auth", default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthInfo>,
    #[serde(rename = "Followup", default, skip_serializing_if = "String::is_empty")]
    pub followup: String,
    #[serde(rename = "Ephemeral", default)]
    pub ephemeral: bool,
    #[serde(rename = "Hostinfo", default, skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterResponse {
    #[serde(rename = "AuthURL", default)]
    pub auth_url: String,
    #[serde(rename = "MachineAuthorized", default)]
    pub machine_authorized: bool,
    #[serde(rename = "NodeKeyExpired", default)]
    pub node_key_expired: bool,
    #[serde(rename = "Error", default)]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapRequest {
    #[serde(rename = "Version")]
    pub version: u16,
    #[serde(rename = "Compress")]
    pub compress: String,
    #[serde(rename = "KeepAlive")]
    pub keep_alive: bool,
    #[serde(rename = "NodeKey")]
    pub node_key: NodePublic,
    #[serde(rename = "DiscoKey")]
    pub disco_key: DiscoPublic,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Vec<String>,
    #[serde(rename = "Stream")]
    pub stream: bool,
    #[serde(rename = "Hostinfo", default, skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerNode {
    #[serde(rename = "ID", default)]
    pub id: i64,
    #[serde(rename = "StableID", default)]
    pub stable_id: String,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Key", default)]
    pub key: Option<NodePublic>,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: Option<DiscoPublic>,
    #[serde(rename = "Addresses", default)]
    pub addresses: Vec<String>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Vec<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MapResponse {
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "Node", default)]
    pub node: Option<PeerNode>,
    #[serde(rename = "Peers", default)]
    pub peers: Option<Vec<PeerNode>>,
    #[serde(rename = "PeersChanged", default)]
    pub peers_changed: Vec<PeerNode>,
    #[serde(rename = "PeersRemoved", default)]
    pub peers_removed: Vec<i64>,
    #[serde(rename = "DERPMap", default)]
    pub derp_map: Option<Value>,
    #[serde(rename = "DNSConfig", default)]
    pub dns_config: Option<Value>,
    #[serde(rename = "SSHPolicy", default)]
    pub ssh_policy: Option<Value>,
    #[serde(rename = "Domain", default)]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NetworkMap {
    pub self_node: Option<PeerNode>,
    pub peers: Vec<PeerNode>,
    pub derp_map: Option<Value>,
    pub dns_config: Option<Value>,
    pub ssh_policy: Option<Value>,
    pub domain: String,
}

impl NetworkMap {
    pub fn apply_delta(&mut self, resp: MapResponse) {
        if resp.keep_alive {
            return;
        }
        if let Some(n) = resp.node {
            self.self_node = Some(n);
        }
        if let Some(full_peers) = resp.peers {
            self.peers = full_peers;
        }
        for removed_id in resp.peers_removed {
            self.peers.retain(|p| p.id != removed_id);
        }
        for changed in resp.peers_changed {
            if let Some(existing) = self.peers.iter_mut().find(|p| p.id == changed.id) {
                *existing = changed;
            } else {
                self.peers.push(changed);
            }
        }
        self.peers.sort_by_key(|p| p.id);
        if let Some(dm) = resp.derp_map {
            self.derp_map = Some(dm);
        }
        if let Some(dc) = resp.dns_config {
            self.dns_config = Some(dc);
        }
        if let Some(sp) = resp.ssh_policy {
            self.ssh_policy = Some(sp);
        }
        if let Some(dom) = resp.domain {
            self.domain = dom;
        }
    }
}

/// Decodes a single `[u32_le_size][zstd_frame]` `/machine/map` response frame.
pub fn decode_zstd_map_frame(zstd_payload: &[u8]) -> Result<MapResponse, TailscaleError> {
    let mut dec = ruzstd::decoding::StreamingDecoder::new(zstd_payload)
        .map_err(|e| TailscaleError::Control(format!("zstd map init: {e}")))?;
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw)?;
    serde_json::from_slice(&raw)
        .map_err(|e| TailscaleError::Control(format!("MapResponse JSON: {e}")))
}

/// Pure-Rust `ts2021` Tailscale / Headscale control plane client (`TS_FORCE_NOISE_443=true` by default per `h_control.go`).
pub struct ControlClient {
    server_url: Url,
    dialer: Arc<dyn Dialer>,
    force_noise_443: bool,
}

impl ControlClient {
    pub fn new(server_url: &str, dialer: Option<Arc<dyn Dialer>>) -> Result<Self, TailscaleError> {
        let parsed = Url::parse(server_url)
            .map_err(|e| TailscaleError::Control(format!("invalid control URL: {e}")))?;
        let force_443 = match std::env::var("TS_FORCE_NOISE_443") {
            Ok(v) => !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no"),
            Err(_) => true, // Hiddify default (`h_control.go`)
        };
        Ok(Self {
            server_url: parsed,
            dialer: dialer.unwrap_or_else(|| Arc::new(SystemDialer::default())),
            force_noise_443: force_443,
        })
    }

    /// Dials `/ts2021` (HTTPS 443 directly with 0ms delay when `force_noise_443` is enabled,
    /// unless URL scheme is explicitly `http`), upgrades to `tailscale-control-protocol`,
    /// completes Noise IK, reads optional `EarlyNoise`, and opens an HTTP/2 session.
    pub async fn connect_h2(
        &self,
        cancel: &CancelToken,
        machine_priv: &MachinePrivate,
        control_pub: &MachinePublic,
    ) -> Result<
        (
            Option<EarlyNoise>,
            hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        ),
        TailscaleError,
    > {
        let host = self
            .server_url
            .host_str()
            .ok_or_else(|| TailscaleError::Control("missing control host".into()))?
            .to_string();
        let explicit_http = self.server_url.scheme() == "http";
        let use_tls = !explicit_http && self.force_noise_443;
        let port = self
            .server_url
            .port()
            .unwrap_or(if use_tls { 443 } else { 80 });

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

        let raw_stream = self.dialer.dial_stream(cancel, &target).await?;
        let transport: BoxStream = if use_tls {
            // Outer TLS forces HTTP/1.1 (empty ALPN) and skips outer cert verify because
            // authentication comes from the inner Noise IK static `control_pub`.
            let tls = TlsClientOptions {
                server_name: host.clone(),
                alpn: Vec::new(),
                insecure: true,
                ..Default::default()
            }
            .build()?;
            tls.connect(cancel, raw_stream).await? as BoxStream
        } else {
            raw_stream
        };

        let (hs_state, init_101) =
            noise_client_initiate(machine_priv, control_pub, CURRENT_CAPABILITY_VERSION)?;
        let hs_b64 = BASE64_STD.encode(init_101);

        let (rh, mut wh) = tokio::io::split(transport);
        let upgrade_req = format!(
            "POST /ts2021 HTTP/1.1\r\nHost: {host}\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\nX-Tailscale-Handshake: {hs_b64}\r\nContent-Length: 0\r\n\r\n"
        );
        wh.write_all(upgrade_req.as_bytes()).await?;
        wh.flush().await?;

        let mut br = BufReader::new(rh);
        let mut status_line = String::new();
        if br.read_line(&mut status_line).await? == 0 || !status_line.contains(" 101 ") {
            return Err(TailscaleError::Control(format!(
                "/ts2021 upgrade failed: {}",
                status_line.trim()
            )));
        }
        loop {
            let mut line = String::new();
            if br.read_line(&mut line).await? == 0 {
                return Err(TailscaleError::Control("EOF in /ts2021 headers".into()));
            }
            if line.trim_end_matches(['\r', '\n']).is_empty() {
                break;
            }
        }

        let mut resp_51 = [0u8; 51];
        br.read_exact(&mut resp_51).await?;
        let keys = hs_state.complete(&resp_51)?;

        let prefetched = br.buffer().to_vec();
        let rh_inner = br.into_inner();
        let reunited = ReunitedStream {
            rh: rh_inner,
            wh,
        };
        let noise_stream =
            ControlNoiseStream::with_initial_bytes(Box::new(reunited), keys, &prefetched);
        let (early, h2_ready_stream) = read_early_noise(noise_stream).await?;

        let (sender, conn) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(h2_ready_stream),
        )
        .await
        .map_err(|e| TailscaleError::Control(format!("Noise H2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok((early, sender))
    }

    pub async fn register(
        sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        authority: &str,
        req_body: &RegisterRequest,
    ) -> Result<RegisterResponse, TailscaleError> {
        let payload = serde_json::to_vec(req_body)
            .map_err(|e| TailscaleError::Control(format!("marshal RegisterRequest: {e}")))?;
        let uri: Uri = format!("https://{authority}/machine/register")
            .parse()
            .map_err(|e| TailscaleError::Control(format!("URI: {e}")))?;
        let http_req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/json")
            .header("ts-lb", req_body.node_key.to_string())
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| TailscaleError::Control(format!("build RegisterRequest: {e}")))?;
        let resp = sender
            .send_request(http_req)
            .await
            .map_err(|e| TailscaleError::Control(format!("send /machine/register: {e}")))?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| TailscaleError::Control(format!("read /machine/register: {e}")))?
            .to_bytes();
        if !status.is_success() {
            return Err(TailscaleError::Control(format!(
                "/machine/register HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            )));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| TailscaleError::Control(format!("parse RegisterResponse: {e}")))
    }
}

struct ReunitedStream {
    rh: tokio::io::ReadHalf<BoxStream>,
    wh: tokio::io::WriteHalf<BoxStream>,
}

impl AsyncRead for ReunitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.rh).poll_read(cx, buf)
    }
}

impl AsyncWrite for ReunitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.wh).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wh).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wh).poll_shutdown(cx)
    }
}

impl AsyncStream for ReunitedStream {}
