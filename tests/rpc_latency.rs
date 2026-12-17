use std::fs;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::p2p::NodeContext;
use scruple::params::{Network, NetworkParams};
use scruple::pow::RandomXEngine;
use scruple::rpc::{call_rpc, start_rpc_with_addr};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("scruple_it_{tag}_{}_{}", std::process::id(), nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn devnet_ctx() -> Arc<NodeContext> {
    let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    NodeContext::new(chain, "127.0.0.1:0".into(), vec![])
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

fn process_cpu_ns_and_wakeups() -> (u64, u64) {
    let mut ns = 0u64;
    let mut wakeups = 0u64;
    for entry in fs::read_dir("/proc/self/task").unwrap().flatten() {
        let path = entry.path();
        if let Ok(s) = fs::read_to_string(path.join("schedstat")) {
            if let Some(first) = s.split_whitespace().next() {
                ns += first.parse::<u64>().unwrap_or(0);
            }
        }
        if let Ok(s) = fs::read_to_string(path.join("status")) {
            for line in s.lines() {
                if let Some(v) = line.strip_prefix("voluntary_ctxt_switches:") {
                    wakeups += v.trim().parse::<u64>().unwrap_or(0);
                }
            }
        }
    }
    (ns, wakeups)
}

#[test]
#[ignore]
fn bench_wait_tip_latency_and_idle_waiters() {
    let mut pow = RandomXEngine::new();
    let block = {
        let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        chain.mine_one_block([0x42; 32], &mut pow).unwrap().0
    };
    let hash = hex::encode(block.header.block_hash());

    for mode in ["poll_info_100ms", "wait_tip"] {
        let mut samples = Vec::with_capacity(200);
        for _trial in 0..200u64 {
            let dir = temp_dir("bench_wait_tip");
            let ctx = devnet_ctx();
            let (addr, cookie) =
                start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
            let addr_str = addr.to_string();
            let (tx, rx) = std::sync::mpsc::channel::<(String, Instant)>();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let watcher = {
                let stop = Arc::clone(&stop);
                let addr_str = addr_str.clone();
                let cookie = cookie.clone();
                let genesis = ctx.chain.lock().unwrap().tip_hash();
                thread::spawn(move || {
                    let mut known = hex::encode(genesis);
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let info = if mode == "wait_tip" {
                            call_rpc(
                                &addr_str,
                                "wait_tip",
                                serde_json::json!({ "tip_hash": known, "timeout_ms": 1000 }),
                                Some(&cookie),
                            )
                        } else {
                            thread::sleep(Duration::from_millis(100));
                            call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie))
                        };
                        let info = match info {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        let tip = info["tip_hash"].as_str().unwrap().to_string();
                        if tip != known {
                            known = tip.clone();
                            let _ = tx.send((tip, Instant::now()));
                        }
                    }
                })
            };
            thread::sleep(Duration::from_micros(
                200_000 + rand::random::<u64>() % 100_000,
            ));
            let connected = {
                let mut chain = ctx.chain.lock().unwrap();
                chain.add_block(block.clone(), &mut pow).unwrap();
                Instant::now()
            };
            let (tip, seen) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(tip, hash);
            samples.push(seen.saturating_duration_since(connected));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            ctx.shutdown();
            let _ = watcher.join();
            let _ = fs::remove_dir_all(&dir);
        }
        samples.sort();
        println!(
            "BENCH tip_to_caller mode={mode} n=200 p50={:?} p95={:?} p99={:?} max={:?}",
            percentile(&samples, 0.50),
            percentile(&samples, 0.95),
            percentile(&samples, 0.99),
            samples.last().unwrap()
        );
    }

    let dir = temp_dir("bench_idle_waiters");
    let ctx = devnet_ctx();
    let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let tip = call_rpc(
        &addr.to_string(),
        "info",
        serde_json::json!({}),
        Some(&cookie),
    )
    .unwrap()["tip_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let waiters: Vec<_> = (0..16)
        .map(|_| {
            let a = addr.to_string();
            let c = cookie.clone();
            let t = tip.clone();
            thread::spawn(move || {
                call_rpc(
                    &a,
                    "wait_tip",
                    serde_json::json!({ "tip_hash": t, "timeout_ms": 12000 }),
                    Some(&c),
                )
            })
        })
        .collect();
    thread::sleep(Duration::from_millis(500));
    let (cpu0, wake0) = process_cpu_ns_and_wakeups();
    let start = Instant::now();
    thread::sleep(Duration::from_secs(10));
    let window = start.elapsed();
    let (cpu1, wake1) = process_cpu_ns_and_wakeups();
    println!(
        "BENCH idle_waiters count=16 window={:?} cpu_ns={} wakeups={} wakeups_per_s={:.1}",
        window,
        cpu1.saturating_sub(cpu0),
        wake1.saturating_sub(wake0),
        wake1.saturating_sub(wake0) as f64 / window.as_secs_f64()
    );
    ctx.shutdown();
    for w in waiters {
        let _ = w.join();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bench_rpc_accept_loop() {
    let dir = temp_dir("bench_accept");
    let ctx = devnet_ctx();
    let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = addr.to_string();

    for _ in 0..50 {
        call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap();
    }
    let mut samples = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let t = Instant::now();
        call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap();
        samples.push(t.elapsed());
    }
    samples.sort();
    println!(
        "BENCH info_roundtrip_fresh_conn n=1000 p50={:?} p95={:?} p99={:?} max={:?}",
        percentile(&samples, 0.50),
        percentile(&samples, 0.95),
        percentile(&samples, 0.99),
        samples.last().unwrap()
    );

    thread::sleep(Duration::from_millis(200));
    let (cpu0, wake0) = process_cpu_ns_and_wakeups();
    let idle_start = Instant::now();
    thread::sleep(Duration::from_secs(10));
    let idle = idle_start.elapsed();
    let (cpu1, wake1) = process_cpu_ns_and_wakeups();
    println!(
        "BENCH idle_listener window={:?} cpu_ns={} wakeups={} wakeups_per_s={:.1}",
        idle,
        cpu1.saturating_sub(cpu0),
        wake1.saturating_sub(wake0),
        wake1.saturating_sub(wake0) as f64 / idle.as_secs_f64()
    );

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);

    let mut stops = Vec::new();
    for _ in 0..40 {
        let d = temp_dir("bench_shutdown");
        let c = devnet_ctx();
        let (a, _) = start_rpc_with_addr(Arc::clone(&c), "127.0.0.1:0", &d).unwrap();
        thread::sleep(Duration::from_millis(57));
        let t = Instant::now();
        c.shutdown();
        let call = t.elapsed();
        loop {
            if TcpStream::connect(a).is_err() {
                break;
            }
            if t.elapsed() > Duration::from_secs(5) {
                panic!("listener did not stop");
            }
            thread::sleep(Duration::from_micros(200));
        }
        println!("shutdown_call={call:?} to_refused={:?}", t.elapsed());
        stops.push(t.elapsed());
        let _ = fs::remove_dir_all(&d);
    }
    stops.sort();
    println!(
        "BENCH shutdown_to_refused n=40 p50={:?} p95={:?} max={:?}",
        percentile(&stops, 0.50),
        percentile(&stops, 0.95),
        stops.last().unwrap()
    );
}
