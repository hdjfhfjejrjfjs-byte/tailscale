use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use crypto_box::aead::{Aead, AeadCore};
use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

use crate::error::TailscaleError;

pub const KEY_LEN: usize = 32;
pub const NACL_NONCE_LEN: usize = 24;
pub const NACL_TAG_LEN: usize = 16;
pub const NACL_OVERHEAD: usize = NACL_NONCE_LEN + NACL_TAG_LEN;

pub fn clamp_25519_private(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    k
}

fn x25519_basepoint_mult(clamped_priv: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*clamped_priv);
    *X25519Public::from(&secret).as_bytes()
}

fn parse_prefixed_hex32(s: &str, prefix: &str) -> Result<[u8; 32], TailscaleError> {
    let hex_part = s
        .strip_prefix(prefix)
        .ok_or_else(|| TailscaleError::InvalidKey(format!("expected prefix {prefix:?}")))?;
    if hex_part.len() != 64 {
        return Err(TailscaleError::InvalidKey(format!(
            "expected 64 hex chars after {prefix:?}, got {}",
            hex_part.len()
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out)
        .map_err(|e| TailscaleError::InvalidKey(format!("hex decode: {e}")))?;
    Ok(out)
}

pub fn decode_base64_key32(s: &str) -> Result<[u8; 32], TailscaleError> {
    let raw = BASE64_STD
        .decode(s.trim())
        .map_err(|e| TailscaleError::InvalidKey(format!("base64 decode: {e}")))?;
    if raw.len() != 32 {
        return Err(TailscaleError::InvalidKey(format!(
            "expected 32-byte key, got {}",
            raw.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

pub fn encode_base64_key32(k: &[u8; 32]) -> String {
    BASE64_STD.encode(k)
}

fn short_b64_key(bytes: &[u8; 32]) -> String {
    let b64 = BASE64_STD.encode(&bytes[..4]);
    let prefix = &b64[..5.min(b64.len())];
    format!("[{prefix}]")
}

/// Precomputed NaCl `crypto_box` (`SalsaBox`: X25519 + HSalsa20 + XSalsa20-Poly1305) shared key.
pub struct NaclSharedKey {
    salsa_box: SalsaBox,
}

impl NaclSharedKey {
    pub fn new(my_priv_clamped: &[u8; 32], peer_pub: &[u8; 32]) -> Result<Self, TailscaleError> {
        if my_priv_clamped.iter().all(|&b| b == 0) || peer_pub.iter().all(|&b| b == 0) {
            return Err(TailscaleError::Crypto("zero NaCl box key".into()));
        }
        let sk = BoxSecretKey::from(*my_priv_clamped);
        let pk = BoxPublicKey::from(*peer_pub);
        Ok(Self {
            salsa_box: SalsaBox::new(&pk, &sk),
        })
    }

    /// Encrypts `cleartext` as `nonce[24] || poly1305_tag[16] || ciphertext`.
    pub fn seal(&self, cleartext: &[u8]) -> Result<Vec<u8>, TailscaleError> {
        let nonce = SalsaBox::generate_nonce(&mut rand::thread_rng());
        let boxed = self
            .salsa_box
            .encrypt(&nonce, cleartext)
            .map_err(|_| TailscaleError::Crypto("NaCl box seal failed".into()))?;
        let mut out = Vec::with_capacity(NACL_NONCE_LEN + boxed.len());
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&boxed);
        Ok(out)
    }

    /// Encrypts `cleartext` with an explicit 24-byte nonce, returning `(nonce, boxed_tag_and_ct)`.
    pub fn seal_detached(&self, cleartext: &[u8]) -> Result<([u8; 24], Vec<u8>), TailscaleError> {
        let nonce = SalsaBox::generate_nonce(&mut rand::thread_rng());
        let boxed = self
            .salsa_box
            .encrypt(&nonce, cleartext)
            .map_err(|_| TailscaleError::Crypto("NaCl box seal failed".into()))?;
        let mut n_arr = [0u8; 24];
        n_arr.copy_from_slice(nonce.as_slice());
        Ok((n_arr, boxed))
    }

    /// Opens `nonce[24] || poly1305_tag[16] || ciphertext`.
    pub fn open(&self, packet: &[u8]) -> Result<Vec<u8>, TailscaleError> {
        if packet.len() < NACL_OVERHEAD {
            return Err(TailscaleError::Crypto("NaCl box packet too short".into()));
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&packet[..24]);
        self.open_detached(&nonce, &packet[24..])
    }

    pub fn open_detached(&self, nonce: &[u8; 24], boxed: &[u8]) -> Result<Vec<u8>, TailscaleError> {
        if boxed.len() < NACL_TAG_LEN {
            return Err(TailscaleError::Crypto(
                "NaCl box ciphertext too short".into(),
            ));
        }
        let ga_nonce = crypto_box::Nonce::from_slice(nonce);
        self.salsa_box
            .decrypt(ga_nonce, boxed)
            .map_err(|_| TailscaleError::Crypto("NaCl box authentication failed".into()))
    }
}

macro_rules! impl_key_serde_text {
    ($ty:ty) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_string())
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

#[derive(Clone, PartialEq, Eq)]
pub struct NodePrivate([u8; 32]);

impl NodePrivate {
    pub fn random() -> Self {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        Self(clamp_25519_private(raw))
    }

    pub fn from_raw_clamped(raw: [u8; 32]) -> Self {
        Self(clamp_25519_private(raw))
    }

    pub fn from_base64(b64: &str) -> Result<Self, TailscaleError> {
        Ok(Self::from_raw_clamped(decode_base64_key32(b64)?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn public(&self) -> NodePublic {
        NodePublic(x25519_basepoint_mult(&self.0))
    }

    pub fn shared(&self, peer: &NodePublic) -> Result<NaclSharedKey, TailscaleError> {
        NaclSharedKey::new(&self.0, &peer.0)
    }

    pub fn seal_to(&self, peer: &NodePublic, cleartext: &[u8]) -> Result<Vec<u8>, TailscaleError> {
        self.shared(peer)?.seal(cleartext)
    }

    pub fn open_from(&self, peer: &NodePublic, packet: &[u8]) -> Result<Vec<u8>, TailscaleError> {
        self.shared(peer)?.open(packet)
    }
}

impl fmt::Debug for NodePrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodePrivate({})", self.public().short_string())
    }
}

impl fmt::Display for NodePrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "privkey:{}", hex::encode(self.0))
    }
}

impl FromStr for NodePrivate {
    type Err = TailscaleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(clamp_25519_private(parse_prefixed_hex32(
            s, "privkey:",
        )?)))
    }
}
impl_key_serde_text!(NodePrivate);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NodePublic(pub [u8; 32]);

impl NodePublic {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    pub fn from_base64(b64: &str) -> Result<Self, TailscaleError> {
        Ok(Self(decode_base64_key32(b64)?))
    }

    pub fn from_untyped_hex(h: &str) -> Result<Self, TailscaleError> {
        if h.len() != 64 {
            return Err(TailscaleError::InvalidKey("expected 64 hex chars".into()));
        }
        let mut b = [0u8; 32];
        hex::decode_to_slice(h, &mut b)
            .map_err(|e| TailscaleError::InvalidKey(format!("hex: {e}")))?;
        Ok(Self(b))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    pub fn untyped_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_string(&self) -> String {
        short_b64_key(&self.0)
    }

    /// Derives the Tailcat ULA IPv6 `/128` (`fd7a:115c:a1e0::/48` + top 80 bits of `NodePublic`).
    pub fn tailcat_ula_ipv6(&self) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        octets[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
        octets[6..16].copy_from_slice(&self.0[..10]);
        Ipv6Addr::from(octets)
    }
}

impl fmt::Debug for NodePublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodePublic({})", self.short_string())
    }
}

impl fmt::Display for NodePublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nodekey:{}", hex::encode(self.0))
    }
}

impl FromStr for NodePublic {
    type Err = TailscaleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(parse_prefixed_hex32(s, "nodekey:")?))
    }
}
impl_key_serde_text!(NodePublic);

#[derive(Clone, PartialEq, Eq)]
pub struct MachinePrivate([u8; 32]);

impl MachinePrivate {
    pub fn random() -> Self {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        Self(clamp_25519_private(raw))
    }

    pub fn from_raw_clamped(raw: [u8; 32]) -> Self {
        Self(clamp_25519_private(raw))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn public(&self) -> MachinePublic {
        MachinePublic(x25519_basepoint_mult(&self.0))
    }
}

impl fmt::Debug for MachinePrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MachinePrivate({})", self.public().short_string())
    }
}

impl fmt::Display for MachinePrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "privkey:{}", hex::encode(self.0))
    }
}

impl FromStr for MachinePrivate {
    type Err = TailscaleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(clamp_25519_private(parse_prefixed_hex32(
            s, "privkey:",
        )?)))
    }
}
impl_key_serde_text!(MachinePrivate);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MachinePublic(pub [u8; 32]);

impl MachinePublic {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    pub fn short_string(&self) -> String {
        short_b64_key(&self.0)
    }
}

impl fmt::Debug for MachinePublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MachinePublic({})", self.short_string())
    }
}

impl fmt::Display for MachinePublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mkey:{}", hex::encode(self.0))
    }
}

impl FromStr for MachinePublic {
    type Err = TailscaleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(parse_prefixed_hex32(s, "mkey:")?))
    }
}
impl_key_serde_text!(MachinePublic);

#[derive(Clone, PartialEq, Eq)]
pub struct DiscoPrivate([u8; 32]);

impl DiscoPrivate {
    pub fn random() -> Self {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        Self(clamp_25519_private(raw))
    }

    pub fn from_raw_clamped(raw: [u8; 32]) -> Self {
        Self(clamp_25519_private(raw))
    }

    /// Derives the deterministic Tailcat server `DiscoPrivate` from `server_node_private`:
    /// `clamp25519(HMAC_SHA256(key = server_node_priv, data = "github.com/tailscale/tailcat disco key v1"))`.
    pub fn derive_tailcat_server(server_node_priv: &NodePrivate) -> Self {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac =
            HmacSha256::new_from_slice(server_node_priv.as_bytes()).expect("32-byte HMAC key");
        mac.update(b"github.com/tailscale/tailcat disco key v1");
        let digest = mac.finalize().into_bytes();
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&digest);
        Self(clamp_25519_private(raw))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn public(&self) -> DiscoPublic {
        DiscoPublic(x25519_basepoint_mult(&self.0))
    }

    pub fn shared(&self, peer: &DiscoPublic) -> Result<NaclSharedKey, TailscaleError> {
        NaclSharedKey::new(&self.0, &peer.0)
    }
}

impl fmt::Debug for DiscoPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DiscoPrivate({})", self.public().short_string())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DiscoPublic(pub [u8; 32]);

impl DiscoPublic {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    pub fn from_base64(b64: &str) -> Result<Self, TailscaleError> {
        Ok(Self(decode_base64_key32(b64)?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    pub fn short_string(&self) -> String {
        format!("d:{}", hex::encode(&self.0[..8]))
    }
}

impl fmt::Debug for DiscoPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DiscoPublic({})", self.short_string())
    }
}

impl fmt::Display for DiscoPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "discokey:{}", hex::encode(self.0))
    }
}

impl FromStr for DiscoPublic {
    type Err = TailscaleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(parse_prefixed_hex32(s, "discokey:")?))
    }
}
impl_key_serde_text!(DiscoPublic);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ChallengePublic(pub [u8; 32]);

impl fmt::Debug for ChallengePublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChallengePublic({})", short_b64_key(&self.0))
    }
}

impl fmt::Display for ChallengePublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "chalpub:{}", hex::encode(self.0))
    }
}

impl FromStr for ChallengePublic {
    type Err = TailscaleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(parse_prefixed_hex32(s, "chalpub:")?))
    }
}
impl_key_serde_text!(ChallengePublic);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NlPublic(pub [u8; 32]);

impl fmt::Debug for NlPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NlPublic({})", short_b64_key(&self.0))
    }
}

impl fmt::Display for NlPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nlpub:{}", hex::encode(self.0))
    }
}

impl FromStr for NlPublic {
    type Err = TailscaleError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(b) = parse_prefixed_hex32(s, "nlpub:") {
            Ok(Self(b))
        } else {
            Ok(Self(parse_prefixed_hex32(s, "tlpub:")?))
        }
    }
}
impl_key_serde_text!(NlPublic);
