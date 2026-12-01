use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use rand::RngCore;
use sing::CancelToken;
use tokio::net::UdpSocket;

use crate::error::TailscaleError;

pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;
pub const ATTR_SOFTWARE: u16 = 0x8022;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const FINGERPRINT_XOR: u32 = 0x5354_554e;
pub const TAILNODE_SOFTWARE: &[u8; 8] = b"tailnode";
pub const HEADER_LEN: usize = 20;
pub const LEN_FINGERPRINT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TxId(pub [u8; 12]);

impl TxId {
    pub fn random() -> Self {
        let mut b = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut b);
        Self(b)
    }
}

pub fn is_stun_packet(pkt: &[u8]) -> bool {
    pkt.len() >= HEADER_LEN && (pkt[0] & 0xc0) == 0 && pkt[4..8] == STUN_MAGIC_COOKIE
}

fn stun_fingerprint(prefix: &[u8]) -> u32 {
    crc32fast::hash(prefix) ^ FINGERPRINT_XOR
}

/// Builds a 40-byte Tailscale STUN Binding Request (`SOFTWARE="tailnode"` + IEEE CRC32 `FINGERPRINT`).
pub fn build_binding_request(txid: TxId) -> [u8; 40] {
    let mut pkt = [0u8; 40];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&20u16.to_be_bytes()); // 12B SOFTWARE + 8B FINGERPRINT
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&txid.0);

    // SOFTWARE (0x8022, len 8): "tailnode"
    pkt[20..22].copy_from_slice(&ATTR_SOFTWARE.to_be_bytes());
    pkt[22..24].copy_from_slice(&8u16.to_be_bytes());
    pkt[24..32].copy_from_slice(TAILNODE_SOFTWARE);

    // FINGERPRINT (0x8028, len 4): crc32_ieee(pkt[0..32]) ^ 0x5354554e
    let fp = stun_fingerprint(&pkt[..32]);
    pkt[32..34].copy_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    pkt[34..36].copy_from_slice(&4u16.to_be_bytes());
    pkt[36..40].copy_from_slice(&fp.to_be_bytes());
    pkt
}

/// Parses and validates a Tailscale STUN Binding Request (`SOFTWARE == "tailnode"` + valid final `FINGERPRINT`).
pub fn parse_binding_request(pkt: &[u8]) -> Result<TxId, TailscaleError> {
    if !is_stun_packet(pkt) {
        return Err(TailscaleError::Stun("not a STUN packet".into()));
    }
    if u16::from_be_bytes([pkt[0], pkt[1]]) != STUN_BINDING_REQUEST {
        return Err(TailscaleError::Stun("not a STUN binding request".into()));
    }
    let attrs_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if pkt.len() != HEADER_LEN + attrs_len || pkt.len() < HEADER_LEN + LEN_FINGERPRINT {
        return Err(TailscaleError::Stun("malformed STUN length".into()));
    }

    let mut txid = [0u8; 12];
    txid.copy_from_slice(&pkt[8..20]);

    let mut software_ok = false;
    let mut last_attr = 0u16;
    let mut got_fp = 0u32;

    let mut rest = &pkt[HEADER_LEN..];
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(TailscaleError::Stun("truncated STUN attribute".into()));
        }
        let atype = u16::from_be_bytes([rest[0], rest[1]]);
        let alen = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let padded = (alen + 3) & !3;
        rest = &rest[4..];
        if padded > rest.len() {
            return Err(TailscaleError::Stun(
                "STUN attribute exceeds message".into(),
            ));
        }
        let val = &rest[..alen];
        last_attr = atype;
        if atype == ATTR_SOFTWARE && val == TAILNODE_SOFTWARE {
            software_ok = true;
        }
        if atype == ATTR_FINGERPRINT && val.len() == 4 {
            got_fp = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
        }
        rest = &rest[padded..];
    }

    if !software_ok {
        return Err(TailscaleError::Stun(
            "STUN request missing tailnode SOFTWARE".into(),
        ));
    }
    if last_attr != ATTR_FINGERPRINT {
        return Err(TailscaleError::Stun(
            "STUN request did not end in FINGERPRINT".into(),
        ));
    }
    let want_fp = stun_fingerprint(&pkt[..pkt.len() - LEN_FINGERPRINT]);
    if got_fp != want_fp {
        return Err(TailscaleError::Stun("STUN FINGERPRINT mismatch".into()));
    }
    Ok(TxId(txid))
}

/// Builds a STUN Binding Response (`0x0101`) with `XOR-MAPPED-ADDRESS` (`0x0020`).
pub fn build_binding_response(txid: TxId, peer: SocketAddr) -> Vec<u8> {
    let xor_port = peer.port() ^ 0x2112;
    let (family, xor_ip): (u8, Vec<u8>) = match peer.ip() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let x = vec![
                oct[0] ^ STUN_MAGIC_COOKIE[0],
                oct[1] ^ STUN_MAGIC_COOKIE[1],
                oct[2] ^ STUN_MAGIC_COOKIE[2],
                oct[3] ^ STUN_MAGIC_COOKIE[3],
            ];
            (0x01, x)
        }
        IpAddr::V6(v6) => {
            let oct = v6.octets();
            let mut x = vec![0u8; 16];
            for i in 0..4 {
                x[i] = oct[i] ^ STUN_MAGIC_COOKIE[i];
            }
            for i in 0..12 {
                x[4 + i] = oct[4 + i] ^ txid.0[i];
            }
            (0x02, x)
        }
    };

    let attr_val_len = 4 + xor_ip.len();
    let attrs_total_len = 4 + attr_val_len;

    let mut out = Vec::with_capacity(HEADER_LEN + attrs_total_len);
    out.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attrs_total_len as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE);
    out.extend_from_slice(&txid.0);

    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(attr_val_len as u16).to_be_bytes());
    out.push(0x00);
    out.push(family);
    out.extend_from_slice(&xor_port.to_be_bytes());
    out.extend_from_slice(&xor_ip);
    out
}

/// Parses a STUN Binding Response, extracting `(TxId, SocketAddr)` from `XOR-MAPPED-ADDRESS`
/// (`0x0020` / `0x8020`) or fallback `MAPPED-ADDRESS` (`0x0001`).
pub fn parse_binding_response(pkt: &[u8]) -> Result<(TxId, SocketAddr), TailscaleError> {
    if !is_stun_packet(pkt) {
        return Err(TailscaleError::Stun("not a STUN packet".into()));
    }
    if u16::from_be_bytes([pkt[0], pkt[1]]) != STUN_BINDING_RESPONSE {
        return Err(TailscaleError::Stun("not a STUN binding response".into()));
    }
    let attrs_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if pkt.len() < HEADER_LEN + attrs_len {
        return Err(TailscaleError::Stun("truncated STUN response".into()));
    }

    let mut txid = [0u8; 12];
    txid.copy_from_slice(&pkt[8..20]);

    let mut xor_addr: Option<SocketAddr> = None;
    let mut mapped_addr: Option<SocketAddr> = None;

    let mut rest = &pkt[HEADER_LEN..HEADER_LEN + attrs_len];
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(TailscaleError::Stun("malformed STUN attr".into()));
        }
        let atype = u16::from_be_bytes([rest[0], rest[1]]);
        let alen = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let padded = (alen + 3) & !3;
        rest = &rest[4..];
        if padded > rest.len() {
            return Err(TailscaleError::Stun("STUN attr overflow".into()));
        }
        let val = &rest[..alen];
        match atype {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_ALT => {
                if let Some(sa) = decode_stun_addr(val, Some(&txid)) {
                    xor_addr = Some(sa);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if let Some(sa) = decode_stun_addr(val, None) {
                    mapped_addr = Some(sa);
                }
            }
            _ => {}
        }
        rest = &rest[padded..];
    }

    let addr = xor_addr
        .or(mapped_addr)
        .ok_or_else(|| TailscaleError::Stun("no mapped address in STUN response".into()))?;
    Ok((TxId(txid), addr))
}

fn decode_stun_addr(val: &[u8], xor_txid: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor_txid.is_some() {
        raw_port ^ 0x2112
    } else {
        raw_port
    };
    match family {
        0x01 if val.len() == 8 => {
            let mut oct = [val[4], val[5], val[6], val[7]];
            if xor_txid.is_some() {
                for i in 0..4 {
                    oct[i] ^= STUN_MAGIC_COOKIE[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(oct)), port))
        }
        0x02 if val.len() == 20 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&val[4..20]);
            if let Some(txid) = xor_txid {
                for i in 0..4 {
                    oct[i] ^= STUN_MAGIC_COOKIE[i];
                }
                for i in 0..12 {
                    oct[4 + i] ^= txid[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => None,
    }
}

/// Async UDP STUN responder (`service/derp` STUN listener parity).
pub struct StunServer {
    socket: Arc<UdpSocket>,
}

impl StunServer {
    pub async fn bind(addr: SocketAddr) -> Result<Self, TailscaleError> {
        let socket = UdpSocket::bind(addr).await?;
        Ok(Self {
            socket: Arc::new(socket),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TailscaleError> {
        Ok(self.socket.local_addr()?)
    }

    pub async fn serve(&self, cancel: CancelToken) -> Result<(), TailscaleError> {
        let mut buf = [0u8; 1500];
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = self.socket.recv_from(&mut buf) => {
                    let (n, peer) = res?;
                    if let Ok(txid) = parse_binding_request(&buf[..n]) {
                        let resp = build_binding_response(txid, peer);
                        let _ = self.socket.send_to(&resp, peer).await;
                    }
                }
            }
        }
    }
}
