//! Integration tests for Scruple public Testnet, VPS & home-LAN readiness,
//! continuous headless solo mining, and P2P/RPC security hardening.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::{genesis_block, ChainState};
use scruple::crypto::format_address;
use scruple::p2p::{
    decode_hello, decode_peers, encode_hello, encode_peers, ipv4_subnet_key,
    is_globally_routable_ip, read_frame_with_magic, resolve_dns_seed, start_p2p_with_addr,
    write_frame_with_magic, FrameError, NodeContext, NodeContextConfig, PeerDirection,
    MSG_GET_PEERS, MSG_HELLO, MSG_PEERS, MSG_PING, MSG_PONG, PEERS_FILENAME,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, DEVNET_P2P_MAGIC, P2P_MAGIC, TESTNET_P2P_MAGIC,
};
use scruple::pow::genesis_randomx_seed;
use scruple::rpc::{
    call_rpc, read_rpc_cookie, run_continuous_miner, start_rpc_with_addr,
    start_rpc_with_addr_and_token, ChainInfo, ContinuousMineConfig, MAX_ADDR_HASH_FILTER,
    RPC_TOKEN_ENV,
};
use scruple::wallet::Wallet;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_it_testnet_vps_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    cond()
}

/// Drop guard ensuring spawned CLI child processes are always terminated and reaped on panic.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let child = self.child.as_mut()?;
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                self.child = None;
                return Some(status);
            }
            thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Detect a non-loopback local IPv4 interface address without transmitting packets.
fn detect_local_non_loopback_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 1. Cross-network isolation (Testnet XSLT vs Devnet XSLD vs Mainnet XSL1)
// ---------------------------------------------------------------------------

#[test]
fn cross_network_isolation_testnet_devnet_mainnet() {
    let testnet_params = NetworkParams::for_network(Network::Testnet);
    let devnet_params = NetworkParams::for_network(Network::Devnet);
    let mainnet_params = NetworkParams::for_network(Network::Mainnet);

    assert_eq!(testnet_params.p2p_magic, *b"XSLT");
    assert_eq!(testnet_params.p2p_magic, TESTNET_P2P_MAGIC);
    assert_eq!(devnet_params.p2p_magic, *b"XSLD");
    assert_eq!(devnet_params.p2p_magic, DEVNET_P2P_MAGIC);
    assert_eq!(mainnet_params.p2p_magic, *b"XSL1");
    assert_eq!(mainnet_params.p2p_magic, P2P_MAGIC);

    // 1a. Raw TCP framing check: a Testnet listener sends XSLT and rejects XSLD / XSL1.
    {
        let ctx_test = NodeContext::new(
            ChainState::new_in_memory(testnet_params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let test_addr = start_p2p_with_addr(Arc::clone(&ctx_test)).unwrap();

        let mut raw = TcpStream::connect(test_addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let err = read_frame_with_magic(&mut raw, devnet_params.p2p_magic).unwrap_err();
        assert!(
            matches!(err, FrameError::BadMagic(m) if m == TESTNET_P2P_MAGIC),
            "expected BadMagic(XSLT), got {err:?}"
        );
        drop(raw);
        ctx_test.shutdown();
    }

    // 1b. Live node-to-node: Devnet (XSLD) dialing Testnet (XSLT) rejects cleanly without hanging
    // or corrupting chain state.
    {
        let chain_t = ChainState::new_in_memory(testnet_params);
        let tip_t = chain_t.tip_hash();
        let ctx_t = NodeContext::new(chain_t, "127.0.0.1:0".into(), vec![]);
        let addr_t = start_p2p_with_addr(Arc::clone(&ctx_t)).unwrap();

        let chain_d = ChainState::new_in_memory(devnet_params);
        let tip_d = chain_d.tip_hash();
        let ctx_d = NodeContext::new(chain_d, "127.0.0.1:0".into(), vec![addr_t.to_string()]);
        let _addr_d = start_p2p_with_addr(Arc::clone(&ctx_d)).unwrap();

        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(
            wait_until(Duration::from_secs(3), || {
                (ctx_t.is_banned(lo) || ctx_d.is_banned(lo))
                    && ctx_t.connected_peer_count() == 0
                    && ctx_d.connected_peer_count() == 0
            }),
            "Testnet and Devnet nodes failed to cleanly reject cross-network handshake"
        );
        assert_eq!(ctx_t.chain.lock().unwrap().height(), 0);
        assert_eq!(ctx_t.chain.lock().unwrap().tip_hash(), tip_t);
        assert_eq!(ctx_d.chain.lock().unwrap().height(), 0);
        assert_eq!(ctx_d.chain.lock().unwrap().tip_hash(), tip_d);

        ctx_d.shutdown();
        ctx_t.shutdown();
    }

    // 1c. Live node-to-node: Mainnet (XSL1) dialing Testnet (XSLT) also rejects cleanly.
    {
        let chain_t = ChainState::new_in_memory(testnet_params);
        let tip_t = chain_t.tip_hash();
        let ctx_t = NodeContext::new(chain_t, "127.0.0.1:0".into(), vec![]);
        let addr_t = start_p2p_with_addr(Arc::clone(&ctx_t)).unwrap();

        let chain_m = ChainState::new_in_memory(mainnet_params);
        let tip_m = chain_m.tip_hash();
        let ctx_m = NodeContext::new(chain_m, "127.0.0.1:0".into(), vec![addr_t.to_string()]);
        let _addr_m = start_p2p_with_addr(Arc::clone(&ctx_m)).unwrap();

        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(
            wait_until(Duration::from_secs(3), || {
                (ctx_t.is_banned(lo) || ctx_m.is_banned(lo))
                    && ctx_t.connected_peer_count() == 0
                    && ctx_m.connected_peer_count() == 0
            }),
            "Testnet and Mainnet nodes failed to cleanly reject cross-network handshake"
        );
        assert_eq!(ctx_t.chain.lock().unwrap().height(), 0);
        assert_eq!(ctx_t.chain.lock().unwrap().tip_hash(), tip_t);
        assert_eq!(ctx_m.chain.lock().unwrap().height(), 0);
        assert_eq!(ctx_m.chain.lock().unwrap().tip_hash(), tip_m);

        ctx_m.shutdown();
        ctx_t.shutdown();
    }

    // 1d. Control: two Testnet (XSLT) nodes connect cleanly with zero misbehavior score.
    {
        let ctx_t1 = NodeContext::new(
            ChainState::new_in_memory(testnet_params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let addr_t1 = start_p2p_with_addr(Arc::clone(&ctx_t1)).unwrap();

        let ctx_t2 = NodeContext::new(
            ChainState::new_in_memory(testnet_params),
            "127.0.0.1:0".into(),
            vec![addr_t1.to_string()],
        );
        let _addr_t2 = start_p2p_with_addr(Arc::clone(&ctx_t2)).unwrap();

        assert!(
            wait_until(Duration::from_secs(3), || {
                ctx_t1.connected_peer_count() == 1 && ctx_t2.connected_peer_count() == 1
            }),
            "Two Testnet nodes failed to peer"
        );
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(ctx_t1.misbehavior_score(lo), 0);
        assert_eq!(ctx_t2.misbehavior_score(lo), 0);

        ctx_t2.shutdown();
        ctx_t1.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 2. external_addr advertised in MSG_HELLO & strict self-dial protection
// ---------------------------------------------------------------------------

#[test]
fn external_addr_hello_advertisement_and_self_dial_rejection() {
    let params = NetworkParams::for_network(Network::Testnet);
    let ext = "203.0.113.77:28333".to_string();

    let ctx = NodeContext::new_with_config(
        ChainState::new_in_memory(params),
        NodeContextConfig {
            listen_addr: "127.0.0.1:0".into(),
            initial_peers: vec![ext.clone()],
            external_addr: Some(ext.clone()),
            dns_seeds: vec![],
            peers_file: None,
            max_inbound: None,
            no_announce: false,
            seed_mode: false,
        },
    );
    let bound = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
    assert_ne!(bound.to_string(), ext);
    assert_eq!(ctx.effective_listen_addr(), bound.to_string());
    assert_eq!(ctx.advertised_listen_addr(), ext);

    // Self-dial protection: external_addr was stripped from initial_peers and rejected by add_peer,
    // as is the locally bound ephemeral address.
    assert!(
        !ctx.peer_list().contains(&ext),
        "external_addr must not appear in peer_list"
    );
    assert!(
        ctx.add_peer(&ext).is_err(),
        "add_peer(external_addr) must fail"
    );
    assert!(
        ctx.add_peer(&bound.to_string()).is_err(),
        "add_peer(bound_addr) must fail"
    );

    // Live TCP: inbound peer receives external_addr in MSG_HELLO (not 127.0.0.1:<ephemeral>).
    let mut stream = TcpStream::connect(bound).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (kind, payload) = read_frame_with_magic(&mut stream, params.p2p_magic).unwrap();
    assert_eq!(kind, MSG_HELLO);
    let (h, _tip, advertised) = decode_hello(&payload).unwrap();
    assert_eq!(h, 0);
    assert_eq!(advertised, ext);

    // Complete handshake (M-3 requires client HELLO before PEERS/GET_PEERS).
    let gen_hash = ctx.chain.lock().unwrap().tip_hash();
    write_frame_with_magic(
        &mut stream,
        params.p2p_magic,
        MSG_HELLO,
        &encode_hello(0, gen_hash, "198.51.100.10:28333"),
    )
    .unwrap();

    // Gossiping the node's own external_addr alongside a valid peer must ignore self and learn only the valid peer.
    let other_peer = "198.51.100.44:28333".to_string();
    write_frame_with_magic(
        &mut stream,
        params.p2p_magic,
        MSG_PEERS,
        &encode_peers(&[ext.clone(), other_peer.clone()]),
    )
    .unwrap();
    write_frame_with_magic(&mut stream, params.p2p_magic, MSG_GET_PEERS, &[]).unwrap();
    write_frame_with_magic(
        &mut stream,
        params.p2p_magic,
        MSG_PING,
        &0x1234u64.to_le_bytes(),
    )
    .unwrap();

    let mut saw_peers_reply = false;
    let mut saw_pong = false;
    while !saw_pong {
        let (rk, rp) = read_frame_with_magic(&mut stream, params.p2p_magic).unwrap();
        if rk == MSG_PEERS {
            let shared = decode_peers(&rp).unwrap();
            assert!(
                !shared.contains(&ext),
                "node must not gossip its own external_addr: {shared:?}"
            );
            assert!(
                shared.contains(&other_peer),
                "expected learned peer {other_peer} in MSG_PEERS reply: {shared:?}"
            );
            saw_peers_reply = true;
        } else if rk == MSG_PONG {
            assert_eq!(rp, 0x1234u64.to_le_bytes());
            saw_pong = true;
        }
    }
    assert!(saw_peers_reply);
    assert!(!ctx.peer_list().contains(&ext));
    assert!(ctx.peer_list().contains(&other_peer));
    ctx.shutdown();

    // Hostname external_addr (`localhost:<port>`) resolves and rejects self-dial by IP too.
    let ctx_host = NodeContext::new_with_config(
        ChainState::new_in_memory(params),
        NodeContextConfig {
            listen_addr: "127.0.0.1:0".into(),
            initial_peers: vec![],
            external_addr: Some("localhost:28999".into()),
            dns_seeds: vec![],
            peers_file: None,
            max_inbound: None,
            no_announce: false,
            seed_mode: false,
        },
    );
    let _ = ctx_host.resolve_and_enqueue_dns_seeds();
    assert!(
        ctx_host.add_peer("127.0.0.1:28999").is_err(),
        "resolved hostname external_addr IP must be rejected as self"
    );
    assert!(
        ctx_host.add_peer("localhost:28999").is_err(),
        "hostname external_addr must be rejected as self"
    );
    ctx_host.shutdown();
}

// ---------------------------------------------------------------------------
// 3. peers.json persistence & automatic reconnect on restart without --peer
// ---------------------------------------------------------------------------

#[test]
fn peers_json_persistence_and_automatic_reconnect_without_peer_flag() {
    let dir_a = temp_dir("peers_persist_a");
    let peers_path = dir_a.join(PEERS_FILENAME);
    let params = NetworkParams::for_network(Network::Testnet);

    // Start a long-lived Testnet seed node B.
    let ctx_b = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();
    let addr_b_str = addr_b.to_string();

    // Run 1: Node A connects to B via initial_peers, then shuts down (persisting peers.json).
    let addr_a1_str: String;
    {
        let ctx_a1 = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: vec![addr_b_str.clone()],
                external_addr: None,
                dns_seeds: vec![],
                peers_file: Some(peers_path.clone()),
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );
        addr_a1_str = start_p2p_with_addr(Arc::clone(&ctx_a1))
            .unwrap()
            .to_string();

        assert!(
            wait_until(Duration::from_secs(5), || {
                ctx_a1.connected_peer_count() == 1 && ctx_b.connected_peer_count() == 1
            }),
            "Node A1 failed to connect to Peer B"
        );

        ctx_a1.shutdown();
    }

    // Verify peers.json was atomically written with mode 0600, contains B, and excludes self.
    assert!(peers_path.exists(), "peers.json not written on shutdown");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&peers_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "peers.json must be mode 0600");
    }
    let raw_json = fs::read_to_string(&peers_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    let saved_peers: Vec<String> = parsed["peers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        saved_peers.contains(&addr_b_str),
        "peers.json missing peer B ({addr_b_str}): {saved_peers:?}"
    );
    assert!(
        !saved_peers.contains(&addr_a1_str),
        "peers.json must not persist self address"
    );

    // Wait for B to observe A1 disconnecting.
    assert!(
        wait_until(Duration::from_secs(3), || ctx_b.connected_peer_count() == 0),
        "Peer B did not drop A1 session"
    );

    // Run 2: Fresh Node A2 restarts with NO --peer / NO DNS seeds — ONLY peers.json!
    let ctx_a2 = NodeContext::new_with_config(
        ChainState::new_in_memory(params),
        NodeContextConfig {
            listen_addr: "127.0.0.1:0".into(),
            initial_peers: vec![],
            external_addr: None,
            dns_seeds: vec![],
            peers_file: Some(peers_path.clone()),
            max_inbound: None,
            no_announce: false,
            seed_mode: false,
        },
    );
    assert!(
        ctx_a2.peer_list().contains(&addr_b_str),
        "Node A2 did not load peer B from peers.json"
    );
    let _addr_a2 = start_p2p_with_addr(Arc::clone(&ctx_a2)).unwrap();

    assert!(
        wait_until(Duration::from_secs(5), || {
            ctx_a2.connected_peer_count() == 1 && ctx_b.connected_peer_count() == 1
        }),
        "Node A2 failed to auto-reconnect to Peer B from peers.json"
    );
    let infos = ctx_a2.peer_infos();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].direction, PeerDirection::Outbound);
    assert_eq!(infos[0].addr, addr_b_str);

    ctx_a2.shutdown();
    ctx_b.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
}

// ---------------------------------------------------------------------------
// 4. Explicit LAN peer /16 bypass vs untrusted gossip /16 & /32 + SSRF checks
// ---------------------------------------------------------------------------

#[test]
fn explicit_lan_peer_slash16_bypass_vs_untrusted_gossip_enforcement() {
    let params = NetworkParams::for_network(Network::Testnet);

    // 4a. Deterministic subnet key & global routability (M-2 SSRF) checks.
    assert_eq!(
        ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        Some((192, 168))
    );
    assert_eq!(
        ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(192, 168, 250, 99))),
        Some((192, 168))
    );
    assert_eq!(
        ipv4_subnet_key(IpAddr::V6(
            "::ffff:192.168.1.99".parse::<Ipv6Addr>().unwrap()
        )),
        Some((192, 168))
    );
    assert_eq!(ipv4_subnet_key(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);

    // Globally routable IP check (M-2): private/link-local/CGNAT/ULA rejected, public accepted.
    for private_ip in [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fd00::1".parse().unwrap()),
        IpAddr::V6("::ffff:192.168.1.1".parse().unwrap()),
    ] {
        assert!(
            !is_globally_routable_ip(private_ip),
            "expected non-routable: {private_ip}"
        );
    }
    assert!(is_globally_routable_ip(IpAddr::V4(Ipv4Addr::new(
        198, 51, 100, 10
    ))));
    assert!(is_globally_routable_ip(IpAddr::V6(
        "2001:db8::1".parse().unwrap()
    )));

    // DNS seed resolution safety: failing lookup returns Err without panicking or banning.
    assert!(resolve_dns_seed("nonexistent.invalid.scruple.test:28333").is_err());

    // 4b. Live TCP verification on a real non-loopback LAN IPv4 interface (when available):
    //     - Two live Testnet peers on the SAME non-loopback IPv4 /16 are loaded via peers.json
    //       (non-explicit). Node A connects to only ONE of them because `/16` diversity blocks
    //       the second non-explicit peer!
    //     - Calling `add_peer` (explicit LAN peer) on the second peer bypasses `/16` diversity
    //       and establishes a 2nd live outbound session on the same `/16`.
    //     - Even after adding the explicit LAN peer, any OTHER untrusted/gossiped IP in the
    //       same `/16` (including IPv4-mapped IPv6) is STILL strictly rejected by
    //       `can_add_outbound_ip`, while a different `/16` is allowed.
    if let Some(lan_ip) = detect_local_non_loopback_ipv4() {
        let dir = temp_dir("lan_slash16");
        let peers_path = dir.join(PEERS_FILENAME);

        let ctx_p1 = NodeContext::new(
            ChainState::new_in_memory(params),
            format!("{lan_ip}:0"),
            vec![],
        );
        let addr_p1 = start_p2p_with_addr(Arc::clone(&ctx_p1)).unwrap();

        let ctx_p2 = NodeContext::new(
            ChainState::new_in_memory(params),
            format!("{lan_ip}:0"),
            vec![],
        );
        let addr_p2 = start_p2p_with_addr(Arc::clone(&ctx_p2)).unwrap();

        // Seed BOTH LAN peers via peers.json (non-explicit -> subject to /16 diversity!).
        fs::write(
            &peers_path,
            serde_json::json!({
                "version": 1,
                "peers": [addr_p1.to_string(), addr_p2.to_string()]
            })
            .to_string(),
        )
        .unwrap();

        let ctx_a = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: vec![],
                external_addr: None,
                dns_seeds: vec![],
                peers_file: Some(peers_path.clone()),
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );
        let _addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

        // Node A connects to exactly 1 of the 2 non-explicit peers on the same /16.
        assert!(
            wait_until(Duration::from_secs(5), || ctx_a.connected_peer_count() >= 1),
            "Node A failed to connect to first non-explicit LAN peer"
        );
        // Give any concurrent second dial time to be rejected by /16 diversity.
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            ctx_a.connected_peer_count(),
            1,
            "Non-explicit peers on the same /16 must be capped at 1 outbound session"
        );

        let o = lan_ip.octets();
        let same_slash16_neighbor = IpAddr::V4(Ipv4Addr::new(
            o[0],
            o[1],
            o[2].wrapping_add(1),
            o[3].wrapping_add(1).max(1),
        ));
        let mapped_same_slash16 =
            IpAddr::V6(Ipv4Addr::new(o[0], o[1], o[2].wrapping_add(2), 99).to_ipv6_mapped());
        let diff_slash16 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

        // Untrusted / non-explicit peer on the same /16 MUST be rejected (IPv4 & IPv4-mapped IPv6).
        assert!(
            !ctx_a.can_add_outbound_ip(IpAddr::V4(lan_ip)),
            "non-explicit same IP must be rejected by /16 diversity"
        );
        assert!(
            !ctx_a.can_add_outbound_ip(same_slash16_neighbor),
            "untrusted neighbor in same /16 must be rejected"
        );
        assert!(
            !ctx_a.can_add_outbound_ip(mapped_same_slash16),
            "IPv4-mapped IPv6 in same /16 must be rejected"
        );
        assert!(
            ctx_a.can_add_outbound_ip(diff_slash16),
            "peer in a different /16 should be allowed"
        );

        // Identify which of p1/p2 is NOT yet connected, and add it explicitly via `add_peer`.
        let connected_addr = ctx_a.peer_infos()[0].addr.clone();
        let second_target = if connected_addr == addr_p1.to_string() {
            addr_p2.to_string()
        } else {
            addr_p1.to_string()
        };

        // Explicit LAN peer bypasses /16 diversity and establishes the 2nd outbound session!
        ctx_a.add_peer(&second_target).unwrap();
        assert!(
            wait_until(Duration::from_secs(5), || ctx_a.connected_peer_count() == 2),
            "Explicit LAN peer failed to bypass /16 outbound diversity"
        );
        let infos = ctx_a.peer_infos();
        assert_eq!(infos.len(), 2);
        assert!(infos.iter().all(|p| p.direction == PeerDirection::Outbound));

        // SECURITY INVARIANT: Even with the explicit LAN bypass active, untrusted/gossiped
        // neighbors in the SAME /16 are STILL strictly rejected!
        assert!(
            !ctx_a.can_add_outbound_ip(same_slash16_neighbor),
            "untrusted neighbor in same /16 MUST remain rejected after explicit LAN bypass"
        );
        assert!(
            !ctx_a.can_add_outbound_ip(mapped_same_slash16),
            "IPv4-mapped untrusted neighbor in same /16 MUST remain rejected"
        );

        // SEC-21: On Testnet, non-globally-routable DNS seed results (e.g. RFC-1918 LAN IPs)
        // are rejected by `enqueue_resolved_dns_addrs`, while globally routable DNS candidates
        // are enqueued as non-explicit peers (preserving `/16` enforcement).
        let dns_same_slash16 = SocketAddr::new(same_slash16_neighbor, 28333);
        let expected_added = usize::from(is_globally_routable_ip(same_slash16_neighbor));
        assert_eq!(
            ctx_a.enqueue_resolved_dns_addrs(&[dns_same_slash16]),
            expected_added
        );
        let dns_routable = SocketAddr::new(diff_slash16, 28333);
        assert_eq!(ctx_a.enqueue_resolved_dns_addrs(&[dns_routable]), 1);
        assert!(
            !ctx_a.can_add_outbound_ip(same_slash16_neighbor),
            "DNS-resolved peer in same /16 must remain non-explicit and blocked"
        );

        ctx_a.shutdown();
        ctx_p2.shutdown();
        ctx_p1.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}

// ---------------------------------------------------------------------------
// 5. Continuous headless solo miner (`run_continuous_miner` + `scruple mine --continuous`)
// ---------------------------------------------------------------------------

#[test]
fn continuous_miner_rpc_roundtrip_and_cli_binary() {
    let dir = temp_dir("continuous_miner");
    let params = NetworkParams::for_network(Network::Devnet);
    let chain = ChainState::new_in_memory(params);
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    let (wallet, _) = Wallet::create_new();
    let reward_addr = format_address(
        ADDR_VERSION_SQISIGN_L1,
        &wallet.keys[0].addr_hash().unwrap(),
    );

    // 5a. Library helper `run_continuous_miner` mines 1 block via get_block_template + submit_block
    //     and exits cleanly.
    let cfg = ContinuousMineConfig {
        rpc_addr: rpc_str.clone(),
        cookie: Some(cookie.clone()),
        cookie_path: None,
        reward_address: reward_addr.clone(),
        threads: 2,
        full_mem: false,
        max_blocks: Some(1),
        poll_interval: Duration::from_millis(300),
        stats_interval: Duration::from_secs(1),
        idle: None,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stats = run_continuous_miner(&cfg, stop).expect("run_continuous_miner failed");
    assert_eq!(stats.blocks_found, 1);
    assert!(stats.total_hashes > 0);

    let info1: ChainInfo = serde_json::from_value(
        call_rpc(&rpc_str, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
    )
    .unwrap();
    assert_eq!(info1.height, 1);
    assert_eq!(info1.network, "devnet");

    // 5b. Clean cancellation via `stop` flag exits promptly without hanging.
    let stop2 = Arc::new(AtomicBool::new(true));
    let cfg_cancel = ContinuousMineConfig {
        max_blocks: None,
        ..cfg.clone()
    };
    let stats_cancel =
        run_continuous_miner(&cfg_cancel, stop2).expect("stopped continuous miner must return Ok");
    assert_eq!(stats_cancel.blocks_found, 0);

    // 5c. Actual CLI binary `scruple mine --continuous --blocks 1` mines block #2 cleanly.
    let bin = env!("CARGO_BIN_EXE_scruple");
    let out = Command::new(bin)
        .args([
            "mine",
            "--continuous",
            "--rpc",
            &rpc_str,
            "--data-dir",
            dir.to_str().unwrap(),
            "--to",
            &reward_addr,
            "--blocks",
            "1",
            "--threads",
            "2",
        ])
        .output()
        .expect("spawn scruple mine --continuous");
    assert!(
        out.status.success(),
        "scruple mine --continuous failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse CLI continuous miner JSON output");
    assert_eq!(cli_json["blocks_found"], 1);
    assert!(cli_json["total_hashes"].as_u64().unwrap_or(0) > 0);

    let info2: ChainInfo = serde_json::from_value(
        call_rpc(&rpc_str, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
    )
    .unwrap();
    assert_eq!(info2.height, 2);

    // 5d. Also verify M-4 (`utxos` without `addr_hashes`) & L-7 (`addr_hashes` cap) over live RPC.
    let missing_err =
        call_rpc(&rpc_str, "utxos", serde_json::json!({}), Some(&cookie)).unwrap_err();
    assert!(missing_err.contains("addr_hashes"), "err={missing_err}");
    let oversized: Vec<String> = (0..=MAX_ADDR_HASH_FILTER)
        .map(|_| "11".repeat(32))
        .collect();
    let cap_err = call_rpc(
        &rpc_str,
        "utxos",
        serde_json::json!({ "addr_hashes": oversized }),
        Some(&cookie),
    )
    .unwrap_err();
    assert!(cap_err.contains("maximum"), "err={cap_err}");

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn remote_lan_miner_cli_uses_static_rpc_token_without_local_data_dir() {
    let node_dir = temp_dir("lan_node_static_tok");
    let empty_client_dir = temp_dir("lan_miner_no_node");
    let static_token = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, active_token) = start_rpc_with_addr_and_token(
        Arc::clone(&ctx),
        "127.0.0.1:0",
        &node_dir,
        Some(static_token),
    )
    .unwrap();
    assert_eq!(active_token, static_token);
    let rpc_str = rpc_addr.to_string();

    let (wallet, _) = Wallet::create_new();
    let reward_addr = format_address(
        ADDR_VERSION_SQISIGN_L1,
        &wallet.keys[0].addr_hash().unwrap(),
    );

    // Simulate a miner-only LAN PC: no local node, no .cookie in --data-dir, auth via SCRUPLE_RPC_TOKEN.
    let bin = env!("CARGO_BIN_EXE_scruple");
    let out = Command::new(bin)
        .env(RPC_TOKEN_ENV, static_token)
        .args([
            "mine",
            "--continuous",
            "--rpc",
            &rpc_str,
            "--data-dir",
            empty_client_dir.to_str().unwrap(),
            "--to",
            &reward_addr,
            "--blocks",
            "1",
            "--threads",
            "2",
        ])
        .output()
        .expect("spawn remote LAN miner");
    assert!(
        out.status.success(),
        "remote LAN miner failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse remote LAN miner JSON");
    assert_eq!(cli_json["blocks_found"], 1);

    let info: ChainInfo = serde_json::from_value(
        call_rpc(&rpc_str, "info", serde_json::json!({}), Some(static_token)).unwrap(),
    )
    .unwrap();
    assert_eq!(info.height, 1);

    ctx.shutdown();
    let _ = fs::remove_dir_all(&node_dir);
    let _ = fs::remove_dir_all(&empty_client_dir);
}

// ---------------------------------------------------------------------------
// 6. Testnet CLI default ports (28333/28332) & genesis inspection
// ---------------------------------------------------------------------------

#[test]
fn testnet_cli_default_ports_genesis_and_security_guards() {
    let bin = env!("CARGO_BIN_EXE_scruple");
    let params = NetworkParams::for_network(Network::Testnet);
    let expected_gen = genesis_block(&params);
    let expected_gen_hash = hex::encode(expected_gen.header.block_hash());
    let expected_rx_seed = hex::encode(genesis_randomx_seed(&params));

    // 6a. `scruple genesis --network testnet` outputs exact Testnet genesis & RandomX seed.
    let gen_out = Command::new(bin)
        .args(["genesis", "--network", "testnet"])
        .output()
        .expect("run scruple genesis --network testnet");
    assert!(
        gen_out.status.success(),
        "scruple genesis failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let gen_stdout = String::from_utf8_lossy(&gen_out.stdout);
    assert!(
        gen_stdout.contains("network:              Testnet"),
        "{gen_stdout}"
    );
    assert!(
        gen_stdout.contains("initial_target_bits:  0x1f0fffff"),
        "{gen_stdout}"
    );
    assert!(gen_stdout.contains(&expected_gen_hash), "{gen_stdout}");
    assert!(gen_stdout.contains(&expected_rx_seed), "{gen_stdout}");

    // 6b. `scruple genesis --network mainnet` succeeds directly with deterministic mainnet genesis.
    let main_gen_out = Command::new(bin)
        .args(["genesis", "--network", "mainnet"])
        .output()
        .expect("run scruple genesis --network mainnet");
    assert!(
        main_gen_out.status.success(),
        "scruple genesis --network mainnet failed: {}",
        String::from_utf8_lossy(&main_gen_out.stderr)
    );
    let main_stdout = String::from_utf8_lossy(&main_gen_out.stdout);
    assert!(
        main_stdout.contains("network:              Mainnet"),
        "{main_stdout}"
    );
    assert!(
        main_stdout.contains("initial_target_bits:  0x1e0fffff"),
        "{main_stdout}"
    );

    // 6c. Live `scruple node --network testnet` WITHOUT `--p2p` or `--rpc` binds default
    //     ports 28333 (P2P, magic XSLT) and 28332 (RPC), serves Testnet genesis, and writes
    //     peers.json cleanly on SIGTERM.
    let dir = temp_dir("testnet_default_ports");
    let child = Command::new(bin)
        .args([
            "node",
            "--network",
            "testnet",
            "--data-dir",
            dir.to_str().unwrap(),
            "--no-dns-seeds",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scruple node --network testnet");
    let mut guard = ChildGuard::new(child);

    let default_rpc = format!("127.0.0.1:{}", params.default_rpc_port);
    let default_p2p_connect = format!("127.0.0.1:{}", params.default_p2p_port);
    let default_p2p_advertise = format!("0.0.0.0:{}", params.default_p2p_port);
    assert_eq!(default_rpc, "127.0.0.1:28332");
    assert_eq!(default_p2p_advertise, "0.0.0.0:28333");

    // Wait for `.cookie` and default RPC port 28332 to respond.
    let cookie_ready = wait_until(Duration::from_secs(10), || {
        read_rpc_cookie(&dir)
            .ok()
            .and_then(|c| call_rpc(&default_rpc, "info", serde_json::json!({}), Some(&c)).ok())
            .is_some()
    });
    assert!(
        cookie_ready,
        "scruple node --network testnet did not come up on default RPC port 28332"
    );

    let cookie = read_rpc_cookie(&dir).unwrap();
    let info: ChainInfo = serde_json::from_value(
        call_rpc(&default_rpc, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
    )
    .unwrap();
    assert_eq!(info.network, "testnet");
    assert_eq!(info.coinbase_maturity, 6);
    assert_eq!(info.height, 0);
    assert_eq!(info.genesis_hash, expected_gen_hash);
    assert_eq!(info.tip_hash, expected_gen_hash);
    assert_eq!(info.next_target_bits, "0x1f0fffff");

    // Verify default P2P port 28333 speaks Testnet magic `XSLT` and advertises 0.0.0.0:28333 (discoverable by default).
    let mut p2p_stream =
        TcpStream::connect(&default_p2p_connect).expect("connect default P2P 28333");
    p2p_stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (kind, payload) = read_frame_with_magic(&mut p2p_stream, TESTNET_P2P_MAGIC).unwrap();
    assert_eq!(kind, MSG_HELLO);
    let (h, tip, adv) = decode_hello(&payload).unwrap();
    assert_eq!(h, 0);
    assert_eq!(hex::encode(tip), expected_gen_hash);
    assert_eq!(adv, default_p2p_advertise);
    drop(p2p_stream);

    // Send SIGTERM for clean shutdown and verify exit code 0 + peers.json created.
    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGTERM: i32 = 15;
        let pid = guard.id() as i32;
        unsafe {
            assert_eq!(kill(pid, SIGTERM), 0, "SIGTERM failed");
        }
        let status = guard
            .wait_exit(Duration::from_secs(5))
            .expect("scruple node did not exit cleanly after SIGTERM");
        assert!(
            status.success(),
            "expected clean exit on SIGTERM, got {status}"
        );
        let peers_path = dir.join(PEERS_FILENAME);
        assert!(
            peers_path.exists(),
            "peers.json should be persisted on clean SIGTERM shutdown"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
