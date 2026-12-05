use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::error::TailscaleError;
use crate::key::{DiscoPrivate, DiscoPublic, NodePublic};
use crate::stun::TxId;

/// 6-byte Disco magic `"TS💬"` (`[0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac]`).
pub const DISCO_MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];
pub const DISCO_MIN_WRAPPER_LEN: usize = 6 + 32 + 24;
pub const DISCO_VERSION: u8 = 0x00;

pub const MSG_PING: u8 = 0x01;
pub const MSG_PONG: u8 = 0x02;
pub const MSG_CALL_ME_MAYBE: u8 = 0x03;

pub const MEOW_MAGIC: &[u8; 4] = b"meow";
pub const MEOW_PING_TYPE: u8 = 0x01;
pub const MEOW_MEOWED_TYPE: u8 = 0x02;

pub fn looks_like_disco_wrapper(pkt: &[u8]) -> bool {
    pkt.len() >= DISCO_MIN_WRAPPER_LEN && pkt[..6] == DISCO_MAGIC
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping {
        txid: TxId,
        node_key: NodePublic,
        padding: usize,
    },
    Pong {
        txid: TxId,
        src: SocketAddr,
    },
    CallMeMaybe {
        my_number: Vec<SocketAddr>,
    },
}

impl DiscoMessage {
    pub fn encode_inner(&self) -> Vec<u8> {
        match self {
            DiscoMessage::Ping {
                txid,
                node_key,
                padding,
            } => {
                let mut out = Vec::with_capacity(2 + 12 + 32 + *padding);
                out.push(MSG_PING);
                out.push(DISCO_VERSION);
                out.extend_from_slice(&txid.0);
                out.extend_from_slice(node_key.as_bytes());
                out.resize(out.len() + *padding, 0);
                out
            }
            DiscoMessage::Pong { txid, src } => {
                let mut out = Vec::with_capacity(32);
                out.push(MSG_PONG);
                out.push(DISCO_VERSION);
                out.extend_from_slice(&txid.0);
                append_addr18(&mut out, *src);
                out
            }
            DiscoMessage::CallMeMaybe { my_number } => {
                let mut out = Vec::with_capacity(2 + my_number.len() * 18);
                out.push(MSG_CALL_ME_MAYBE);
                out.push(DISCO_VERSION);
                for addr in my_number {
                    append_addr18(&mut out, *addr);
                }
                out
            }
        }
    }

    pub fn decode_inner(raw: &[u8]) -> Result<Self, TailscaleError> {
        if raw.len() < 2 {
            return Err(TailscaleError::Disco("Disco payload too short".into()));
        }
        let msg_type = raw[0];
        let ver = raw[1];
        let body = &raw[2..];

        match msg_type {
            MSG_PING => {
                if body.len() < 12 {
                    return Err(TailscaleError::Disco("Disco Ping too short".into()));
                }
                let mut tx = [0u8; 12];
                tx.copy_from_slice(&body[..12]);
                if body.len() >= 44 {
                    let mut nk = [0u8; 32];
                    nk.copy_from_slice(&body[12..44]);
                    Ok(DiscoMessage::Ping {
                        txid: TxId(tx),
                        node_key: NodePublic(nk),
                        padding: body.len() - 44,
                    })
                } else {
                    Ok(DiscoMessage::Ping {
                        txid: TxId(tx),
                        node_key: NodePublic::default(),
                        padding: body.len() - 12,
                    })
                }
            }
            MSG_PONG => {
                if body.len() < 30 {
                    return Err(TailscaleError::Disco("Disco Pong too short".into()));
                }
                let mut tx = [0u8; 12];
                tx.copy_from_slice(&body[..12]);
                let src = parse_addr18(&body[12..30]);
                Ok(DiscoMessage::Pong {
                    txid: TxId(tx),
                    src,
                })
            }
            MSG_CALL_ME_MAYBE => {
                if ver != DISCO_VERSION || !body.len().is_multiple_of(18) {
                    return Ok(DiscoMessage::CallMeMaybe {
                        my_number: Vec::new(),
                    });
                }
                let mut addrs = Vec::with_capacity(body.len() / 18);
                for chunk in body.as_chunks::<18>().0 {
                    addrs.push(parse_addr18(chunk));
                }
                Ok(DiscoMessage::CallMeMaybe { my_number: addrs })
            }
            other => Err(TailscaleError::Disco(format!(
                "unknown Disco message type: 0x{other:02x}"
            ))),
        }
    }
}

/// Seals a `DiscoMessage` into `[6B "TS💬"][32B sender_disco_pub][24B nonce][16B tag || ciphertext]`.
pub fn seal_disco(
    my_disco: &DiscoPrivate,
    peer_disco: &DiscoPublic,
    msg: &DiscoMessage,
) -> Result<Vec<u8>, TailscaleError> {
    let inner = msg.encode_inner();
    let shared = my_disco.shared(peer_disco)?;
    let (nonce, boxed) = shared.seal_detached(&inner)?;
    let mut pkt = Vec::with_capacity(6 + 32 + 24 + boxed.len());
    pkt.extend_from_slice(&DISCO_MAGIC);
    pkt.extend_from_slice(my_disco.public().as_bytes());
    pkt.extend_from_slice(&nonce);
    pkt.extend_from_slice(&boxed);
    Ok(pkt)
}

/// Opens a sealed Disco packet, returning `(sender_disco_pub, DiscoMessage)`.
pub fn open_disco(
    my_disco: &DiscoPrivate,
    pkt: &[u8],
) -> Result<(DiscoPublic, DiscoMessage), TailscaleError> {
    if !looks_like_disco_wrapper(pkt) || pkt.len() < DISCO_MIN_WRAPPER_LEN + 18 {
        return Err(TailscaleError::Disco("invalid Disco wrapper".into()));
    }
    let mut sender_raw = [0u8; 32];
    sender_raw.copy_from_slice(&pkt[6..38]);
    let sender = DiscoPublic(sender_raw);

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&pkt[38..62]);

    let shared = my_disco.shared(&sender)?;
    let inner = shared.open_detached(&nonce, &pkt[62..])?;
    let msg = DiscoMessage::decode_inner(&inner)?;
    Ok((sender, msg))
}

pub fn append_addr18(out: &mut Vec<u8>, sa: SocketAddr) {
    let v6 = match sa.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    out.extend_from_slice(&v6.octets());
    out.extend_from_slice(&sa.port().to_be_bytes());
}

pub fn parse_addr18(raw: &[u8]) -> SocketAddr {
    let mut oct = [0u8; 16];
    oct.copy_from_slice(&raw[..16]);
    let v6 = Ipv6Addr::from(oct);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    let port = u16::from_be_bytes([raw[16], raw[17]]);
    SocketAddr::new(ip, port)
}

/// Tailcat control-plane-less handshake messages carried directly over DERP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeowMessage {
    /// Client -> Server (69 bytes): `b"meow\x01" || client_node_pub[32] || client_disco_pub[32]`.
    Ping {
        client_node: NodePublic,
        client_disco: DiscoPublic,
    },
    /// Server -> Client (21 bytes): `b"meow\x02" || server_session_id[16]`.
    Meowed { server_session_id: [u8; 16] },
}

impl MeowMessage {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            MeowMessage::Ping {
                client_node,
                client_disco,
            } => {
                let mut out = Vec::with_capacity(69);
                out.extend_from_slice(MEOW_MAGIC);
                out.push(MEOW_PING_TYPE);
                out.extend_from_slice(client_node.as_bytes());
                out.extend_from_slice(client_disco.as_bytes());
                out
            }
            MeowMessage::Meowed { server_session_id } => {
                let mut out = Vec::with_capacity(21);
                out.extend_from_slice(MEOW_MAGIC);
                out.push(MEOW_MEOWED_TYPE);
                out.extend_from_slice(server_session_id);
                out
            }
        }
    }

    pub fn try_decode(pkt: &[u8]) -> Option<Self> {
        if pkt.len() < 5 || &pkt[..4] != MEOW_MAGIC {
            return None;
        }
        match pkt[4] {
            MEOW_PING_TYPE if pkt.len() == 69 => {
                let mut nk = [0u8; 32];
                let mut dk = [0u8; 32];
                nk.copy_from_slice(&pkt[5..37]);
                dk.copy_from_slice(&pkt[37..69]);
                Some(MeowMessage::Ping {
                    client_node: NodePublic(nk),
                    client_disco: DiscoPublic(dk),
                })
            }
            MEOW_MEOWED_TYPE if pkt.len() == 21 => {
                let mut sid = [0u8; 16];
                sid.copy_from_slice(&pkt[5..21]);
                Some(MeowMessage::Meowed {
                    server_session_id: sid,
                })
            }
            _ => None,
        }
    }
}

/// Maps an IPv4 address into Tailcat's `64:ff9b::/96` RFC 6052 Well-Known Prefix.
pub fn nat64_embed_ipv4(v4: Ipv4Addr) -> Ipv6Addr {
    let o = v4.octets();
    Ipv6Addr::new(
        0x0064,
        0xff9b,
        0,
        0,
        0,
        0,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    )
}

/// Extracts an IPv4 address from Tailcat's `64:ff9b::/96` prefix if matched.
pub fn nat64_extract_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let segs = v6.segments();
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let hi = segs[6].to_be_bytes();
        let lo = segs[7].to_be_bytes();
        Some(Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]))
    } else {
        None
    }
}
