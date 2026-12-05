#![forbid(unsafe_code)]

pub mod control;
pub mod derp;
pub mod disco;
pub mod error;
pub mod key;
pub mod magicsock;
pub mod peerapi;
pub mod stun;

pub use wireguard_rs;

pub use control::{
    AuthInfo, CURRENT_CAPABILITY_VERSION, ControlClient, ControlNoiseStream,
    ControlServerKeyResponse, EarlyNoise, MapRequest, MapResponse, NetworkMap, PeerNode,
    RegisterRequest, RegisterResponse, decode_zstd_map_frame, noise_client_initiate,
    noise_server_accept, read_early_noise,
};
pub use derp::{
    ClientInfo, DERP_MAGIC, DERP_PROTOCOL_VERSION, DerpClient, DerpRecvFrame, DerpServer,
    PeerGoneReason, ServerInfo,
};
pub use disco::{
    DISCO_MAGIC, DiscoMessage, MeowMessage, looks_like_disco_wrapper, nat64_embed_ipv4,
    nat64_extract_ipv4, open_disco, seal_disco,
};
pub use error::TailscaleError;
pub use key::{
    ChallengePublic, DiscoPrivate, DiscoPublic, MachinePrivate, MachinePublic, NaclSharedKey,
    NlPublic, NodePrivate, NodePublic, clamp_25519_private, decode_base64_key32,
    encode_base64_key32,
};
pub use magicsock::{DERP_MAGIC_IP, MagicsockBind, MagicsockPeer};
pub use peerapi::{
    CastHeader, MagicDnsTable, SshAction, SshPolicy, SshPrincipal, SshRule, TAILDROP_BLOCK_SIZE,
    TaildropBlockHash, TaildropStore, atomicfile, default_peerapi_port,
    expand_hold_and_delegate_url, format_cast_output_event,
};
pub use stun::{
    StunServer, TxId, build_binding_request, build_binding_response, is_stun_packet,
    parse_binding_request, parse_binding_response,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use sing::CancelToken;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn test_keys_nacl_box_disco_meow_and_nat64() {
        let n1 = NodePrivate::random();
        let n2 = NodePrivate::random();
        let p1_txt = n1.public().to_string();
        assert!(p1_txt.starts_with("nodekey:"));
        assert_eq!(p1_txt.parse::<NodePublic>().unwrap(), n1.public());

        let ula = n1.public().tailcat_ula_ipv6();
        assert_eq!(&ula.octets()[..6], &[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);

        let sealed = n1.seal_to(&n2.public(), b"hello-derp-v2").unwrap();
        let opened = n2.open_from(&n1.public(), &sealed).unwrap();
        assert_eq!(opened, b"hello-derp-v2");

        let d1 = DiscoPrivate::derive_tailcat_server(&n1);
        let d2 = DiscoPrivate::random();
        let sa: SocketAddr = "203.0.113.9:41641".parse().unwrap();
        let ping_wire = seal_disco(
            &d1,
            &d2.public(),
            &DiscoMessage::CallMeMaybe {
                my_number: vec![sa],
            },
        )
        .unwrap();
        assert!(looks_like_disco_wrapper(&ping_wire));
        let (sender, dec) = open_disco(&d2, &ping_wire).unwrap();
        assert_eq!(sender, d1.public());
        assert_eq!(
            dec,
            DiscoMessage::CallMeMaybe {
                my_number: vec![sa]
            }
        );

        let meow = MeowMessage::Ping {
            client_node: n1.public(),
            client_disco: d2.public(),
        };
        let meow_bytes = meow.encode();
        assert_eq!(meow_bytes.len(), 69);
        assert_eq!(MeowMessage::try_decode(&meow_bytes).unwrap(), meow);

        let v4 = Ipv4Addr::new(1, 1, 1, 1);
        let v6 = nat64_embed_ipv4(v4);
        assert_eq!(nat64_extract_ipv4(v6), Some(v4));
    }

    #[tokio::test]
    async fn test_stun_server_and_derp_v2_relay_e2e() {
        // 1. STUN E2E
        let stun_srv = Arc::new(
            StunServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap(),
        );
        let stun_addr = stun_srv.local_addr().unwrap();
        let cancel = CancelToken::new();
        let stun_cancel = cancel.child();
        let stun_srv_bg = Arc::clone(&stun_srv);
        tokio::spawn(async move {
            let _ = stun_srv_bg.serve(stun_cancel).await;
        });

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let my_local = cli_udp.local_addr().unwrap();
        let txid = TxId::random();
        let req = build_binding_request(txid);
        assert_eq!(req.len(), 40);
        cli_udp.send_to(&req, stun_addr).await.unwrap();

        let mut sbuf = [0u8; 256];
        let (sn, _) = cli_udp.recv_from(&mut sbuf).await.unwrap();
        let (got_tx, got_mapped) = parse_binding_response(&sbuf[..sn]).unwrap();
        assert_eq!(got_tx, txid);
        assert_eq!(got_mapped, my_local);

        // 2. DERP v2 Server + 2 HTTP Clients E2E (Relay + Ping/Pong + NotHere + /generate_204)
        let derp_server = Arc::new(DerpServer::new(NodePrivate::random()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let derp_port = listener.local_addr().unwrap().port();
        let srv_bg = Arc::clone(&derp_server);
        tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                let s = Arc::clone(&srv_bg);
                tokio::spawn(async move {
                    let _ = s.handle_http_stream(Box::new(tcp), Some(peer)).await;
                });
            }
        });

        let url = format!("http://127.0.0.1:{derp_port}/derp");
        let k_alice = NodePrivate::random();
        let k_bob = NodePrivate::random();

        let alice = DerpClient::connect_http(&cancel, None, &url, &k_alice, None, false, &[])
            .await
            .unwrap();
        let bob = DerpClient::connect_http(&cancel, None, &url, &k_bob, None, false, &[])
            .await
            .unwrap();
        assert_eq!(alice.server_public(), derp_server.public_key());

        alice
            .send_packet(&k_bob.public(), b"wg-ciphertext-frame")
            .await
            .unwrap();
        let bob_frame = bob.recv().await.unwrap();
        assert_eq!(
            bob_frame,
            DerpRecvFrame::RecvPacket {
                src: k_alice.public(),
                data: b"wg-ciphertext-frame".to_vec(),
            }
        );

        alice.send_ping([1, 2, 3, 4, 5, 6, 7, 8]).await.unwrap();
        assert_eq!(
            alice.recv().await.unwrap(),
            DerpRecvFrame::Pong([1, 2, 3, 4, 5, 6, 7, 8])
        );

        // Disco wrapper to unknown peer triggers FramePeerGone(NotHere)
        let ghost = NodePrivate::random().public();
        let disco_pkt = seal_disco(
            &DiscoPrivate::random(),
            &DiscoPrivate::random().public(),
            &DiscoMessage::Ping {
                txid: TxId::random(),
                node_key: k_alice.public(),
                padding: 0,
            },
        )
        .unwrap();
        alice.send_packet(&ghost, &disco_pkt).await.unwrap();
        assert_eq!(
            alice.recv().await.unwrap(),
            DerpRecvFrame::PeerGone {
                peer: ghost,
                reason: PeerGoneReason::NotHere,
            }
        );

        // /generate_204 challenge response check
        let mut g_conn = TcpStream::connect(("127.0.0.1", derp_port)).await.unwrap();
        g_conn
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: localhost\r\nX-Tailscale-Challenge: abc-123\r\n\r\n",
            )
            .await
            .unwrap();
        let mut g_resp = Vec::new();
        g_conn.read_to_end(&mut g_resp).await.unwrap();
        let g_str = String::from_utf8_lossy(&g_resp);
        assert!(g_str.contains("204 No Content"));
        assert!(g_str.contains("X-Tailscale-Response: response abc-123"));

        // Client node key allowlist (`7604c3d4c`) rejects unlisted keys while allowing listed ones
        let k_mallory = NodePrivate::random();
        let mut allowed = std::collections::HashSet::new();
        allowed.insert(k_alice.public());
        derp_server.set_verify_client_keys(Some(allowed));
        assert!(
            DerpClient::connect_http(&cancel, None, &url, &k_mallory, None, false, &[])
                .await
                .is_err()
        );
        derp_server.set_verify_client_keys(None);

        cancel.cancel();
    }

    #[tokio::test]
    async fn test_ts2021_noise_ik_stream_and_taildrop_resume() {
        // 1. ts2021 Noise_IK_25519_ChaChaPoly_BLAKE2s + EarlyNoise + bidirectional records
        let machine_priv = MachinePrivate::random();
        let control_priv = MachinePrivate::random();

        let (cli_hs, init_101) =
            noise_client_initiate(&machine_priv, &control_priv.public(), CURRENT_CAPABILITY_VERSION)
                .unwrap();
        let (ver, got_mpub, resp_51, srv_keys) =
            noise_server_accept(&control_priv, &init_101).unwrap();
        assert_eq!(ver, CURRENT_CAPABILITY_VERSION);
        assert_eq!(got_mpub, machine_priv.public());

        let cli_keys = cli_hs.complete(&resp_51).unwrap();
        let (c_tcp, s_tcp) = tokio::io::duplex(64 * 1024);
        // Adapt DuplexStream into BoxStream via TcpListener loopback
        drop((c_tcp, s_tcp));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ns = ControlNoiseStream::new(Box::new(tcp), srv_keys);
            let early_json = br#"{"nodeKeyChallenge":"chalpub:0101010101010101010101010101010101010101010101010101010101010101"}"#;
            let mut prefix = Vec::new();
            prefix.extend_from_slice(b"\xff\xff\xffTS");
            prefix.extend_from_slice(&(early_json.len() as u32).to_be_bytes());
            prefix.extend_from_slice(early_json);
            ns.write_all(&prefix).await.unwrap();
            ns.write_all(b"H2-SETTINGS-FRAME").await.unwrap();
            ns.flush().await.unwrap();

            let mut buf = [0u8; 17];
            ns.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"REGISTER-NODE-REQ");
        });

        let cli_tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let cli_ns = ControlNoiseStream::new(Box::new(cli_tcp), cli_keys);
        let (early_opt, mut h2_stream) = read_early_noise(cli_ns).await.unwrap();
        assert!(early_opt.unwrap().node_key_challenge.is_some());

        let mut got_h2 = [0u8; 17];
        h2_stream.read_exact(&mut got_h2).await.unwrap();
        assert_eq!(&got_h2, b"H2-SETTINGS-FRAME");
        h2_stream.write_all(b"REGISTER-NODE-REQ").await.unwrap();
        h2_stream.flush().await.unwrap();
        srv_task.await.unwrap();

        // 2. atomicfile + Taildrop resume & SHA-256 deduplication
        let tmp_dir = std::env::temp_dir().join(format!(
            "tailscale-rs-test-{}",
            rand::RngCore::next_u64(&mut rand::thread_rng())
        ));
        let state_file = tmp_dir.join("tailscale.state");
        atomicfile::write_atomic(&state_file, b"{\"ok\":true}").unwrap();
        assert_eq!(std::fs::read(&state_file).unwrap(), b"{\"ok\":true}");

        let td = TaildropStore::new(tmp_dir.join("inbox")).unwrap();
        let first_block = vec![0xABu8; TAILDROP_BLOCK_SIZE];
        let p_part = tmp_dir.join("inbox").join("archive.bin.node123.partial");
        std::fs::write(&p_part, &first_block).unwrap();

        assert_eq!(td.list_partials("node123").unwrap(), vec!["archive.bin"]);
        let ndjson = td.partial_hashes_ndjson("node123", "archive.bin").unwrap();
        assert!(ndjson.contains("\"size\":65536"));

        let saved = td
            .put_file("node123", "archive.bin", TAILDROP_BLOCK_SIZE as u64, b"-tail")
            .unwrap();
        assert_eq!(std::fs::read(&saved).unwrap().len(), TAILDROP_BLOCK_SIZE + 5);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
