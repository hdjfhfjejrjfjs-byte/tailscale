use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::RwLock;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use wireguard_rs::WgBind;

use crate::derp::{DerpClient, DerpRecvFrame};
use crate::disco::{
    DiscoMessage, MeowMessage, looks_like_disco_wrapper, open_disco, seal_disco,
};
use crate::error::TailscaleError;
use crate::key::{DiscoPrivate, DiscoPublic, NodePublic};
use crate::stun::{TxId, build_binding_request, is_stun_packet, parse_binding_response};

pub const DERP_MAGIC_IP: Ipv4Addr = Ipv4Addr::new(127, 3, 3, 40);
const DIRECT_PATH_TTL: Duration = Duration::from_secs(45);

#[derive(Debug, Clone)]
pub struct MagicsockPeer {
    pub node_key: NodePublic,
    pub disco_key: Option<DiscoPublic>,
    pub synthetic_addr: SocketAddr,
    pub endpoints: Vec<SocketAddr>,
    pub active_direct: Option<(SocketAddr, Instant)>,
}

#[derive(Default)]
struct PeerTable {
    next_slot: u16,
    by_node: HashMap<NodePublic, MagicsockPeer>,
    by_disco: HashMap<DiscoPublic, NodePublic>,
    by_synthetic: HashMap<SocketAddr, NodePublic>,
    by_direct: HashMap<SocketAddr, NodePublic>,
    stun_endpoints: Vec<SocketAddr>,
    last_meow_session: Option<[u8; 16]>,
}

/// Hybrid Direct-UDP + STUN + Disco + DERP v2 packet multiplexer implementing `wireguard_rs::WgBind`.
pub struct MagicsockBind {
    my_node: NodePublic,
    my_disco: DiscoPrivate,
    udp: RwLock<Arc<UdpSocket>>,
    derp: RwLock<Option<Arc<DerpClient>>>,
    peers: Arc<RwLock<PeerTable>>,
    wg_rx: AsyncMutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    wg_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
}

impl MagicsockBind {
    pub async fn bind(
        port: u16,
        my_node: NodePublic,
        my_disco: DiscoPrivate,
    ) -> Result<Arc<Self>, TailscaleError> {
        let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await?;
        let (wg_tx, wg_rx) = mpsc::channel(512);
        let me = Arc::new(Self {
            my_node,
            my_disco,
            udp: RwLock::new(Arc::new(sock)),
            derp: RwLock::new(None),
            peers: Arc::new(RwLock::new(PeerTable::default())),
            wg_rx: AsyncMutex::new(wg_rx),
            wg_tx,
        });
        Self::spawn_udp_loop(Arc::clone(&me));
        Ok(me)
    }

    pub fn attach_derp(self: &Arc<Self>, client: Arc<DerpClient>) {
        *self.derp.write() = Some(Arc::clone(&client));
        let me = Arc::clone(self);
        tokio::spawn(async move {
            while let Ok(frame) = client.recv().await {
                if let DerpRecvFrame::RecvPacket { src, data } = frame {
                    me.handle_derp_packet(&client, src, data).await;
                }
            }
        });
    }

    /// Registers or updates a peer and returns its stable `127.3.3.40:<slot>` synthetic `SocketAddr`
    /// for `wireguard_rs::Device` peer configuration.
    pub fn upsert_peer(
        &self,
        node_key: NodePublic,
        disco_key: Option<DiscoPublic>,
        endpoints: Vec<SocketAddr>,
    ) -> SocketAddr {
        let mut tbl = self.peers.write();
        let synthetic = if let Some(existing) = tbl.by_node.get(&node_key) {
            existing.synthetic_addr
        } else {
            tbl.next_slot = tbl.next_slot.wrapping_add(1).max(1);
            let sa = SocketAddr::new(IpAddr::V4(DERP_MAGIC_IP), tbl.next_slot);
            tbl.by_synthetic.insert(sa, node_key);
            sa
        };

        if let Some(dk) = disco_key {
            tbl.by_disco.insert(dk, node_key);
        }
        for &ep in &endpoints {
            tbl.by_direct.insert(ep, node_key);
        }

        let prev_active = tbl.by_node.get(&node_key).and_then(|p| p.active_direct);
        tbl.by_node.insert(
            node_key,
            MagicsockPeer {
                node_key,
                disco_key,
                synthetic_addr: synthetic,
                endpoints,
                active_direct: prev_active,
            },
        );
        synthetic
    }

    pub async fn probe_stun(&self, stun_server: SocketAddr) -> Result<(), TailscaleError> {
        let req = build_binding_request(TxId::random());
        let sock = Arc::clone(&self.udp.read());
        sock.send_to(&req, stun_server).await?;
        Ok(())
    }

    pub fn reflexive_endpoints(&self) -> Vec<SocketAddr> {
        self.peers.read().stun_endpoints.clone()
    }

    pub fn last_meow_session(&self) -> Option<[u8; 16]> {
        self.peers.read().last_meow_session
    }

    pub async fn send_tailcat_meow_ping(&self, server_node: &NodePublic) -> Result<(), TailscaleError> {
        let Some(derp) = self.derp.read().clone() else {
            return Err(TailscaleError::Derp("no DERP client attached".into()));
        };
        let msg = MeowMessage::Ping {
            client_node: self.my_node,
            client_disco: self.my_disco.public(),
        };
        derp.send_packet(server_node, &msg.encode()).await
    }

    pub async fn send_disco_ping_udp(
        &self,
        peer_disco: &DiscoPublic,
        target: SocketAddr,
    ) -> Result<(), TailscaleError> {
        let pkt = seal_disco(
            &self.my_disco,
            peer_disco,
            &DiscoMessage::Ping {
                txid: TxId::random(),
                node_key: self.my_node,
                padding: 0,
            },
        )?;
        let sock = Arc::clone(&self.udp.read());
        sock.send_to(&pkt, target).await?;
        Ok(())
    }

    fn spawn_udp_loop(me: Arc<Self>) {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let sock = Arc::clone(&me.udp.read());
                let Ok((n, src_addr)) = sock.recv_from(&mut buf).await else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let pkt = &buf[..n];

                if is_stun_packet(pkt) {
                    if let Ok((_txid, reflexive)) = parse_binding_response(pkt) {
                        let mut tbl = me.peers.write();
                        if !tbl.stun_endpoints.contains(&reflexive) {
                            tbl.stun_endpoints.push(reflexive);
                        }
                    }
                    continue;
                }

                if looks_like_disco_wrapper(pkt) {
                    if let Ok((sender_disco, msg)) = open_disco(&me.my_disco, pkt) {
                        me.handle_udp_disco(&sock, src_addr, sender_disco, msg).await;
                    }
                    continue;
                }

                let mapped_addr = {
                    let tbl = me.peers.read();
                    tbl.by_direct
                        .get(&src_addr)
                        .and_then(|nk| tbl.by_node.get(nk))
                        .map(|p| p.synthetic_addr)
                        .unwrap_or(src_addr)
                };
                let _ = me.wg_tx.send((pkt.to_vec(), mapped_addr)).await;
            }
        });
    }

    async fn handle_udp_disco(
        &self,
        sock: &UdpSocket,
        src_addr: SocketAddr,
        sender_disco: DiscoPublic,
        msg: DiscoMessage,
    ) {
        match msg {
            DiscoMessage::Ping { txid, node_key, .. } => {
                {
                    let mut tbl = self.peers.write();
                    let resolved_nk = if !node_key.is_zero() {
                        Some(node_key)
                    } else {
                        tbl.by_disco.get(&sender_disco).copied()
                    };
                    if let Some(nk) = resolved_nk {
                        tbl.by_direct.insert(src_addr, nk);
                        if let Some(p) = tbl.by_node.get_mut(&nk) {
                            p.active_direct = Some((src_addr, Instant::now()));
                        }
                    }
                }
                if let Ok(pong) = seal_disco(
                    &self.my_disco,
                    &sender_disco,
                    &DiscoMessage::Pong {
                        txid,
                        src: src_addr,
                    },
                ) {
                    let _ = sock.send_to(&pong, src_addr).await;
                }
            }
            DiscoMessage::Pong { .. } => {
                let mut tbl = self.peers.write();
                if let Some(&nk) = tbl.by_disco.get(&sender_disco) {
                    tbl.by_direct.insert(src_addr, nk);
                    if let Some(p) = tbl.by_node.get_mut(&nk) {
                        p.active_direct = Some((src_addr, Instant::now()));
                    }
                }
            }
            DiscoMessage::CallMeMaybe { my_number } => {
                for ep in my_number {
                    let _ = self.send_disco_ping_udp(&sender_disco, ep).await;
                }
            }
        }
    }

    async fn handle_derp_packet(&self, derp: &DerpClient, src_node: NodePublic, data: Vec<u8>) {
        if let Some(meow) = MeowMessage::try_decode(&data) {
            match meow {
                MeowMessage::Ping {
                    client_node,
                    client_disco,
                } if client_node == src_node => {
                    self.upsert_peer(client_node, Some(client_disco), Vec::new());
                }
                MeowMessage::Meowed { server_session_id } => {
                    self.peers.write().last_meow_session = Some(server_session_id);
                }
                _ => {}
            }
            return;
        }

        if looks_like_disco_wrapper(&data) {
            if let Ok((sender_disco, msg)) = open_disco(&self.my_disco, &data) {
                match msg {
                    DiscoMessage::Ping { txid, .. } => {
                        if let Ok(pong) = seal_disco(
                            &self.my_disco,
                            &sender_disco,
                            &DiscoMessage::Pong {
                                txid,
                                src: SocketAddr::new(IpAddr::V4(DERP_MAGIC_IP), 0),
                            },
                        ) {
                            let _ = derp.send_packet(&src_node, &pong).await;
                        }
                    }
                    DiscoMessage::CallMeMaybe { my_number } => {
                        for ep in my_number {
                            let _ = self.send_disco_ping_udp(&sender_disco, ep).await;
                        }
                    }
                    DiscoMessage::Pong { .. } => {}
                }
            }
            return;
        }

        let synthetic = self.upsert_peer(src_node, None, Vec::new());
        let _ = self.wg_tx.send((data, synthetic)).await;
    }
}

#[async_trait]
impl WgBind for MagicsockBind {
    async fn send_to(&self, packet: &[u8], endpoint: SocketAddr) -> io::Result<()> {
        let route = {
            let tbl = self.peers.read();
            let nk_opt = tbl
                .by_synthetic
                .get(&endpoint)
                .or_else(|| tbl.by_direct.get(&endpoint))
                .copied();
            nk_opt.and_then(|nk| tbl.by_node.get(&nk).cloned())
        };

        if let Some(peer) = route {
            if let Some((direct_sa, ts)) = peer.active_direct
                && ts.elapsed() < DIRECT_PATH_TTL
            {
                let sock = Arc::clone(&self.udp.read());
                return sock.send_to(packet, direct_sa).await.map(|_| ());
            }
            let maybe_derp = self.derp.read().clone();
            if let Some(derp) = maybe_derp {
                return derp
                    .send_packet(&peer.node_key, packet)
                    .await
                    .map_err(io::Error::from);
            }
        }

        if endpoint.ip() == IpAddr::V4(DERP_MAGIC_IP) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no direct UDP or DERP route for peer",
            ));
        }

        let sock = Arc::clone(&self.udp.read());
        sock.send_to(packet, endpoint).await?;
        Ok(())
    }

    async fn recv_from(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        let mut rx = self.wg_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "MagicsockBind closed"))
    }

    async fn rebind(&self, configured_port: u16) -> io::Result<u16> {
        let new_sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, configured_port))).await?;
        let new_port = new_sock.local_addr()?.port();
        *self.udp.write() = Arc::new(new_sock);
        Ok(new_port)
    }

    fn local_port(&self) -> u16 {
        self.udp
            .read()
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(0)
    }

    async fn close(&self) -> io::Result<()> {
        *self.derp.write() = None;
        Ok(())
    }
}
