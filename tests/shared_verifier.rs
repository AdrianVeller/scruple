use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use scruple::crypto::Hash32;
use scruple::params::{Network, NetworkParams};
use scruple::pow::{genesis_randomx_seed, RandomXEngine, SharedVerifier};
use scruple::types::BlockHeader;

fn header(nonce: u64) -> BlockHeader {
    let params = NetworkParams::for_network(Network::Devnet);
    BlockHeader {
        version: 1,
        prev_hash: [0x12; 32],
        merkle_root: [0x34; 32],
        timestamp: params.genesis_timestamp + 42,
        target_bits: params.initial_target_bits,
        nonce,
    }
}

fn seed(tag: u8) -> Hash32 {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut s = genesis_randomx_seed(&params);
    s[0] ^= tag;
    s
}

fn reference(seed: Hash32, nonces: &[u64]) -> Vec<Hash32> {
    let mut engine = RandomXEngine::new();
    nonces
        .iter()
        .map(|n| engine.hash_header(seed, &header(*n)).unwrap())
        .collect()
}

#[test]
fn shared_verifier_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SharedVerifier>();
}

fn resident_kib() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: u64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
    pages * 4
}

#[test]
fn sixteen_threads_match_the_engine_and_share_one_cache() {
    let nonces: Vec<u64> = (0..8).collect();
    let s = seed(0);
    let expected = Arc::new(reference(s, &nonces));
    let verifier = Arc::new(SharedVerifier::new());
    let barrier = Arc::new(Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|t| {
            let verifier = Arc::clone(&verifier);
            let expected = Arc::clone(&expected);
            let barrier = Arc::clone(&barrier);
            let nonces = nonces.clone();
            thread::spawn(move || {
                barrier.wait();
                for round in 0..2 {
                    for (i, n) in nonces.iter().enumerate() {
                        let i = (i + t + round) % nonces.len();
                        let got = verifier.hash_header(s, &header(nonces[i])).unwrap();
                        assert_eq!(got, expected[i], "thread {t} nonce {n}");
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(verifier.cache_builds(), 1);
}

#[test]
fn verify_header_agrees_with_the_engine() {
    let s = seed(0);
    let mut engine = RandomXEngine::new();
    let verifier = SharedVerifier::new();
    for nonce in 0..24u64 {
        let h = header(nonce);
        assert_eq!(
            verifier.verify_header(s, &h).unwrap(),
            engine.verify_header(s, &h).unwrap(),
            "nonce {nonce}"
        );
    }
}

#[test]
fn a_seed_change_mid_flight_keeps_every_answer_correct() {
    let nonces: Vec<u64> = (0..4).collect();
    let seeds = [seed(1), seed(2)];
    let expected: Arc<Vec<Vec<Hash32>>> =
        Arc::new(seeds.iter().map(|s| reference(*s, &nonces)).collect());
    let verifier = Arc::new(SharedVerifier::new());
    let barrier = Arc::new(Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|t| {
            let verifier = Arc::clone(&verifier);
            let expected = Arc::clone(&expected);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                for step in 0..12usize {
                    let which = if step < 6 { t % 2 } else { (t + 1) % 2 };
                    let i = (step + t) % 4;
                    let got = verifier
                        .hash_header(seeds[which], &header(i as u64))
                        .unwrap();
                    assert_eq!(got, expected[which][i], "thread {t} step {step}");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(verifier.cache_builds(), 2);
}

#[test]
fn three_seeds_churning_across_threads_never_deadlock_and_stay_correct() {
    let seeds = [seed(3), seed(4), seed(5)];
    let expected: Arc<Vec<Hash32>> = Arc::new(
        seeds
            .iter()
            .map(|s| reference(*s, &[7])[0])
            .collect::<Vec<_>>(),
    );
    let verifier = Arc::new(SharedVerifier::new());
    let (tx, rx) = mpsc::channel();
    for t in 0..8usize {
        let verifier = Arc::clone(&verifier);
        let expected = Arc::clone(&expected);
        let tx = tx.clone();
        thread::spawn(move || {
            for step in 0..9usize {
                let which = (t + step) % 3;
                let got = verifier.hash_header(seeds[which], &header(7)).unwrap();
                assert_eq!(got, expected[which], "thread {t} step {step}");
            }
            tx.send(()).unwrap();
        });
    }
    drop(tx);
    for _ in 0..8 {
        rx.recv_timeout(Duration::from_secs(300))
            .expect("a churning thread hung or panicked");
    }
    assert!(verifier.cache_builds() >= 3);
}

#[test]
fn sixteen_threads_build_exactly_one_cache() {
    let s = seed(6);
    let verifier = Arc::new(SharedVerifier::new());
    let barrier = Arc::new(Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|t| {
            let verifier = Arc::clone(&verifier);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                verifier.hash_header(s, &header(t)).unwrap();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(verifier.cache_builds(), 1);
}

#[test]
#[ignore]
fn bench_shared_verifier_vs_engines() {
    let threads: usize = std::env::var("VERIFIER_BENCH_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap();
    let shared = std::env::var("VERIFIER_BENCH_SHARED").is_ok();
    let hashes_per_thread = 150u64;
    let s = seed(7);
    let verifier = Arc::new(SharedVerifier::new());
    if shared {
        verifier.hash_header(s, &header(0)).unwrap();
    }
    let barrier = Arc::new(Barrier::new(threads + 1));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let verifier = Arc::clone(&verifier);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut engine = RandomXEngine::new();
                if !shared {
                    engine.hash_header(s, &header(0)).unwrap();
                }
                barrier.wait();
                for n in 0..hashes_per_thread {
                    let h = header(n + t as u64 * 1000);
                    if shared {
                        verifier.hash_header(s, &h).unwrap();
                    } else {
                        engine.hash_header(s, &h).unwrap();
                    }
                }
                barrier.wait();
            })
        })
        .collect();
    barrier.wait();
    let started = std::time::Instant::now();
    barrier.wait();
    let elapsed = started.elapsed();
    let rss_mib = resident_kib() / 1024;
    for h in handles {
        h.join().unwrap();
    }
    let total = hashes_per_thread * threads as u64;
    println!(
        "BENCH verifier mode={} threads={threads} hashes={total} secs={:.2} hashes_per_s={:.0} rss_mib={rss_mib} cache_builds={}",
        if shared { "shared" } else { "engines" },
        elapsed.as_secs_f64(),
        total as f64 / elapsed.as_secs_f64(),
        verifier.cache_builds()
    );
}
