//! Integration tests for per-block rotating mining payout addresses:
//! - CLI `scruple mine --wallet <path> --blocks 3` rotates across 3 distinct even HD receive
//!   addresses (`0, 2, 4`), persists all keys & labels to disk, allows spending all 3 rewards
//!   after maturity, and never reuses already-spent addresses on subsequent runs.
//! - CLI `scruple mine --continuous --wallet <path> --blocks 3` preserves Argon2id encryption,
//!   auto-skips already-used even HD indices, rotates per found block, and spends all rewards.
//! - CLI `scruple mine --to <explicit-addr>` (both synchronous and `--continuous`) keeps paying
//!   the exact static address across multiple blocks.
//! - `run_continuous_miner_with_payout` never invokes rotation or burns unused addresses when
//!   cancelled before finding a block, and rotates cleanly across 3 mined blocks whose rewards
//!   can all be spent after maturity.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output as CmdOutput};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::crypto::{format_address, Hash32};
use scruple::p2p::NodeContext;
use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD};
use scruple::pow::RandomXEngine;
use scruple::rpc::{run_continuous_miner_with_payout, start_rpc_with_addr, ContinuousMineConfig};
use scruple::types::OutPoint;
use scruple::wallet::Wallet;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_mine_rot_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str], envs: &[(&str, &str)]) -> CmdOutput {
    let bin = env!("CARGO_BIN_EXE_scruple");
    let mut cmd = Command::new(bin);
    cmd.args(args);
    // Avoid inheriting an ambient passphrase from the caller's environment.
    cmd.env_remove("SCRUPLE_PASSPHRASE");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn scruple CLI")
}

#[test]
fn cli_mine_wallet_blocks_3_rotates_even_addresses_persists_spends_all_and_skips_spent() {
    let dir = temp_dir("cli_sync_3");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();
    let wallet_path = dir.join("miner.json");

    // 1. Create wallet via CLI and add an odd change key to verify change indices are never used.
    let out_new = run_cli(
        &["wallet", "new", "--wallet", wallet_path.to_str().unwrap()],
        &[],
    );
    assert!(
        out_new.status.success(),
        "wallet new failed: {}",
        String::from_utf8_lossy(&out_new.stderr)
    );
    let mut w_init = Wallet::load(&wallet_path, None).unwrap();
    let chg1 = w_init.try_next_change_address().unwrap();
    assert_eq!(chg1.index, Some(1));
    assert!(chg1.is_change());
    w_init.save(&wallet_path).unwrap();

    // Precompute expected even receive addresses (0, 2, 4, 6) from the deterministic HD seed.
    let expected_addr0 = w_init.derive_key_at(0).unwrap().address.clone();
    let expected_addr2 = w_init.derive_key_at(2).unwrap().address.clone();
    let expected_addr4 = w_init.derive_key_at(4).unwrap().address.clone();
    let expected_addr6 = w_init.derive_key_at(6).unwrap().address.clone();

    // 2. Start live devnet RPC node.
    let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, rpc_cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // 3. Mine 3 blocks via CLI `scruple mine --wallet ... --blocks 3`.
    let out_mine = run_cli(
        &[
            "mine",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--blocks",
            "3",
            "--threads",
            "1",
        ],
        &[],
    );
    assert!(
        out_mine.status.success(),
        "CLI mine --wallet --blocks 3 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_mine.stdout),
        String::from_utf8_lossy(&out_mine.stderr)
    );

    // 4. Verify Blocks 1, 2, 3 paid to 3 distinct even HD receive addresses (0, 2, 4).
    {
        let c = ctx.chain.lock().unwrap();
        assert_eq!(c.height(), 3);
        let expected = [&expected_addr0, &expected_addr2, &expected_addr4];
        let mut paid_addrs = HashSet::new();
        for (i, exp) in expected.iter().enumerate() {
            let h = (i + 1) as u64;
            let blk = c.get_block_by_height(h).expect("mined block exists");
            let cb_out = &blk.transactions[0].outputs[0];
            let paid = format_address(cb_out.addr_version, &cb_out.addr_hash);
            assert_eq!(
                &paid,
                *exp,
                "block #{h} must pay to even HD receive address index {}",
                i * 2
            );
            assert!(paid_addrs.insert(paid));
        }
        assert_eq!(paid_addrs.len(), 3);
    }

    // 5. Verify wallet persisted all 3 mined keys (0, 2, 4) + next unused key (6) and labels.
    let w_after = Wallet::load(&wallet_path, None).unwrap();
    for idx in [0u32, 2, 4, 6] {
        let rec = w_after
            .keys
            .iter()
            .find(|k| k.index == Some(idx))
            .unwrap_or_else(|| panic!("expected persisted even key index {idx}"));
        assert!(!rec.is_change());
    }
    assert_eq!(w_after.get_label(&expected_addr0), Some("Mined block #1"));
    assert_eq!(w_after.get_label(&expected_addr2), Some("Mined block #2"));
    assert_eq!(w_after.get_label(&expected_addr4), Some("Mined block #3"));
    assert_eq!(w_after.get_label("1:0:0"), Some("Mined block #1"));
    assert_eq!(w_after.get_label("2:0:0"), Some("Mined block #2"));
    assert_eq!(w_after.get_label("3:0:0"), Some("Mined block #3"));

    // 6. Mature all 3 coinbases (devnet coinbase_maturity = 2 -> mine 2 burn blocks to height 5).
    let burn_hash: Hash32 = [0xeeu8; 32];
    let recipient_hash: Hash32 = [0x77u8; 32];
    let recipient_addr = format_address(ADDR_VERSION_SQISIGN_L1, &recipient_hash);
    let mut pow = RandomXEngine::new();
    {
        let mut c = ctx.chain.lock().unwrap();
        c.mine_one_block(burn_hash, &mut pow).unwrap(); // height 4
        c.mine_one_block(burn_hash, &mut pow).unwrap(); // height 5
    }

    // 7. Spend ALL 3 rotated rewards together via CLI `scruple send --send-max`.
    let out_send = run_cli(
        &[
            "send",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--to",
            &recipient_addr,
            "--fee-rate",
            "1",
            "--send-max",
        ],
        &[],
    );
    assert!(
        out_send.status.success(),
        "CLI send --send-max across 3 rotated mining keys failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_send.stdout),
        String::from_utf8_lossy(&out_send.stderr)
    );

    // Confirm the sweep tx and verify all 3 coinbase UTXOs (1:0:0, 2:0:0, 3:0:0) were spent.
    {
        let mut c = ctx.chain.lock().unwrap();
        assert_eq!(c.mempool_len(), 1);
        let (blk, h, _) = c.mine_one_block(burn_hash, &mut pow).unwrap();
        assert_eq!(h, 6);
        assert_eq!(blk.transactions.len(), 2);
        let tx = &blk.transactions[1];
        assert_eq!(tx.inputs.len(), 3, "must spend all 3 rotated coinbases");
        let expected_ops: HashSet<OutPoint> = [1u64, 2, 3]
            .into_iter()
            .map(|height| OutPoint {
                height,
                tx_index: 0,
                out_index: 0,
            })
            .collect();
        let actual_ops: HashSet<OutPoint> = tx.inputs.iter().copied().collect();
        assert_eq!(actual_ops, expected_ops);
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].addr_hash, recipient_hash);
        assert_eq!(
            tx.outputs[0].amount,
            3 * BLOCK_REWARD - (tx.to_bytes().len() as u64)
        );
    }

    // 8. Now that indices 0, 2, 4 have 0 live UTXOs (all spent!), mining 1 more block MUST pay
    //    fresh index 6 rather than reusing spent index 0!
    let out_mine4 = run_cli(
        &[
            "mine",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--blocks",
            "1",
            "--threads",
            "1",
        ],
        &[],
    );
    assert!(
        out_mine4.status.success(),
        "CLI mine 4th block after spending previous rewards failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_mine4.stdout),
        String::from_utf8_lossy(&out_mine4.stderr)
    );
    {
        let c = ctx.chain.lock().unwrap();
        assert_eq!(c.height(), 7);
        let blk7 = c.get_block_by_height(7).unwrap();
        let cb_out = &blk7.transactions[0].outputs[0];
        let paid7 = format_address(cb_out.addr_version, &cb_out.addr_hash);
        assert_eq!(
            paid7, expected_addr6,
            "mining after spending all earlier rewards must pay fresh index 6, not reuse spent index 0"
        );
    }

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_mine_continuous_wallet_blocks_3_skips_used_index_preserves_encryption_and_spends() {
    let dir = temp_dir("cli_cont_3");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();
    let wallet_path = dir.join("enc_miner.json");
    let pass = "scruple-rotate-pass-42";

    let (w_init, _) = Wallet::create_new();
    let addr0 = w_init.derive_key_at(0).unwrap().address.clone();
    let key2 = w_init.derive_key_at(2).unwrap();
    let hash2 = key2.addr_hash().unwrap();
    let addr4 = w_init.derive_key_at(4).unwrap().address.clone();
    let addr6 = w_init.derive_key_at(6).unwrap().address.clone();
    w_init.save_encrypted(&wallet_path, pass).unwrap();

    // Pre-use even index 2 on-chain at height 1 so rotation from index 0 MUST skip 2 -> 4 -> 6!
    let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let mut pow = RandomXEngine::new();
    chain.mine_one_block(hash2, &mut pow).unwrap(); // height 1 uses even index 2

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, rpc_cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // Run continuous CLI miner for 3 blocks with encrypted wallet.
    let out = run_cli(
        &[
            "mine",
            "--continuous",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--blocks",
            "3",
            "--threads",
            "1",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
    );
    assert!(
        out.status.success(),
        "CLI mine --continuous --wallet --blocks 3 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Blocks 2, 3, 4 must pay to indices 0, 4, 6 (auto-skipping already-used index 2!).
    {
        let c = ctx.chain.lock().unwrap();
        assert_eq!(c.height(), 4);
        let expected = [(2u64, &addr0), (3u64, &addr4), (4u64, &addr6)];
        for (h, exp) in expected {
            let blk = c.get_block_by_height(h).unwrap();
            let cb_out = &blk.transactions[0].outputs[0];
            let paid = format_address(cb_out.addr_version, &cb_out.addr_hash);
            assert_eq!(
                &paid, exp,
                "continuous mined block #{h} paid wrong address (must skip pre-used index 2)"
            );
        }
    }

    // Wallet must still be encrypted on disk and contain keys 0, 4, 6, 8.
    assert!(
        Wallet::is_encrypted_file(&wallet_path).unwrap(),
        "rotating miner must preserve Argon2id encryption at rest"
    );
    assert!(Wallet::load(&wallet_path, None).is_err());
    let reloaded = Wallet::load(&wallet_path, Some(pass)).unwrap();
    for idx in [0u32, 4, 6, 8] {
        assert!(
            reloaded
                .keys
                .iter()
                .any(|k| k.index == Some(idx) && !k.is_change()),
            "expected persisted even receive key index {idx}"
        );
    }

    // Mature all 3 continuous-mined rewards and spend them together.
    let burn_hash: Hash32 = [0xddu8; 32];
    let dst_hash: Hash32 = [0x44u8; 32];
    let dst_addr = format_address(ADDR_VERSION_SQISIGN_L1, &dst_hash);
    {
        let mut c = ctx.chain.lock().unwrap();
        c.mine_one_block(burn_hash, &mut pow).unwrap(); // height 5
        c.mine_one_block(burn_hash, &mut pow).unwrap(); // height 6
    }

    let out_send = run_cli(
        &[
            "send",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--to",
            &dst_addr,
            "--fee-rate",
            "1",
            "--send-max",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
    );
    assert!(
        out_send.status.success(),
        "CLI send across continuous-mined rotated rewards failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_send.stdout),
        String::from_utf8_lossy(&out_send.stderr)
    );
    {
        let mut c = ctx.chain.lock().unwrap();
        assert_eq!(c.mempool_len(), 1);
        let (blk, _, _) = c.mine_one_block(burn_hash, &mut pow).unwrap();
        let tx = &blk.transactions[1];
        // All 4 even HD keys (pre-used index 2 + rotated blocks on indices 0, 4, 6) are persisted
        // and spendable together in a single Send Max sweep.
        assert_eq!(tx.inputs.len(), 4);
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].addr_hash, dst_hash);
        assert_eq!(
            tx.outputs[0].amount,
            4 * BLOCK_REWARD - (tx.to_bytes().len() as u64)
        );
    }

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_mine_explicit_to_keeps_static_address_in_sync_and_continuous_modes() {
    let dir = temp_dir("cli_static_to");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();

    let static_hash: Hash32 = [0x99u8; 32];
    let static_addr = format_address(ADDR_VERSION_SQISIGN_L1, &static_hash);

    let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, rpc_cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // 1. Synchronous `--to <explicit-addr> --blocks 2`.
    let out_sync = run_cli(
        &[
            "mine",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--to",
            &static_addr,
            "--blocks",
            "2",
            "--threads",
            "1",
        ],
        &[],
    );
    assert!(
        out_sync.status.success(),
        "sync mine --to failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_sync.stdout),
        String::from_utf8_lossy(&out_sync.stderr)
    );

    // 2. Continuous `--continuous --to <explicit-addr> --blocks 2`.
    let out_cont = run_cli(
        &[
            "mine",
            "--continuous",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--to",
            &static_addr,
            "--blocks",
            "2",
            "--threads",
            "1",
        ],
        &[],
    );
    assert!(
        out_cont.status.success(),
        "continuous mine --to failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_cont.stdout),
        String::from_utf8_lossy(&out_cont.stderr)
    );

    // All 4 blocks MUST pay the exact static `--to` address.
    {
        let c = ctx.chain.lock().unwrap();
        assert_eq!(c.height(), 4);
        for h in 1..=4u64 {
            let blk = c.get_block_by_height(h).unwrap();
            let cb_out = &blk.transactions[0].outputs[0];
            assert_eq!(
                cb_out.addr_hash, static_hash,
                "block #{h} drifted from --to"
            );
            assert_eq!(
                format_address(cb_out.addr_version, &cb_out.addr_hash),
                static_addr
            );
        }
    }

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn continuous_miner_with_payout_cancel_never_burns_address_and_rotates_on_found_blocks() {
    // Part A: Cancelled mid-mining on Testnet difficulty before finding a block -> 0 callbacks,
    //         0 burned addresses.
    let dir_cancel = temp_dir("cancel_no_burn");
    let chain_hard = ChainState::new_in_memory(NetworkParams::for_network(Network::Testnet));
    let ctx_hard = NodeContext::new(chain_hard, "127.0.0.1:0".into(), Vec::new());
    let (hard_rpc, hard_cookie) =
        start_rpc_with_addr(Arc::clone(&ctx_hard), "127.0.0.1:0", &dir_cancel).unwrap();

    let (mut wallet, _) = Wallet::create_new();
    let initial_addr = wallet.keys[0].address.clone();
    let callbacks = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_trigger = Arc::clone(&stop);

    // Cancel after 300ms (after fetching template & starting hashing, long before Testnet solves).
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        stop_trigger.store(true, Ordering::SeqCst);
    });

    let cfg_hard = ContinuousMineConfig {
        rpc_addr: hard_rpc.to_string(),
        cookie: Some(hard_cookie),
        cookie_path: None,
        reward_address: initial_addr.clone(),
        threads: 1,
        full_mem: false,
        max_blocks: None,
        poll_interval: Duration::from_millis(200),
        stats_interval: Duration::from_secs(60),
        idle: None,
    };
    let cb_count = Arc::clone(&callbacks);
    let cancel_stats = run_continuous_miner_with_payout(&cfg_hard, stop, move |_h, _used| {
        cb_count.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    })
    .expect("cancelled miner exits cleanly");
    stopper.join().unwrap();

    assert_eq!(cancel_stats.blocks_found, 0);
    assert_eq!(
        callbacks.load(Ordering::SeqCst),
        0,
        "payout rotation callback must NOT fire when cancelled before finding a block"
    );
    assert_eq!(
        wallet.keys.len(),
        1,
        "no unused addresses may be derived/burned on cancel"
    );
    ctx_hard.shutdown();
    let _ = fs::remove_dir_all(&dir_cancel);

    // Part B: Now run `run_continuous_miner_with_payout` for 3 blocks on Devnet, rotating to
    //         indices 0 -> 2 -> 4 -> 6, then spend all 3 rewards after maturity.
    let dir_dev = temp_dir("dev_rotate_3");
    let chain_dev = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let ctx_dev = NodeContext::new(chain_dev, "127.0.0.1:0".into(), Vec::new());
    let (dev_rpc, dev_cookie) =
        start_rpc_with_addr(Arc::clone(&ctx_dev), "127.0.0.1:0", &dir_dev).unwrap();

    let mut paid_sequence = vec![initial_addr.clone()];
    let cfg_dev = ContinuousMineConfig {
        rpc_addr: dev_rpc.to_string(),
        cookie: Some(dev_cookie),
        cookie_path: None,
        reward_address: initial_addr,
        threads: 1,
        full_mem: false,
        max_blocks: Some(3),
        poll_interval: Duration::from_millis(200),
        stats_interval: Duration::from_secs(60),
        idle: None,
    };
    let stats = run_continuous_miner_with_payout(
        &cfg_dev,
        Arc::new(AtomicBool::new(false)),
        |_height, _used| {
            let next = wallet
                .try_next_unused_receive_address(|_| false)
                .map_err(|e| e.to_string())?;
            assert_eq!(next.index.unwrap() % 2, 0, "receive key must be even");
            paid_sequence.push(next.address.clone());
            Ok(Some(next.address.clone()))
        },
    )
    .expect("mine 3 blocks with rotating payout");

    assert_eq!(stats.blocks_found, 3);
    assert_eq!(paid_sequence.len(), 4);
    assert_eq!(
        paid_sequence.iter().collect::<HashSet<_>>().len(),
        4,
        "all derived payout addresses must be distinct"
    );

    // Verify blocks 1, 2, 3 paid indices 0, 2, 4, then mature and spend all 3 in one tx.
    let burn_hash: Hash32 = [0xccu8; 32];
    let dst_hash: Hash32 = [0x33u8; 32];
    let mut pow = RandomXEngine::new();
    {
        let mut c = ctx_dev.chain.lock().unwrap();
        assert_eq!(c.height(), 3);
        for h in 1..=3u64 {
            let blk = c.get_block_by_height(h).unwrap();
            let out = &blk.transactions[0].outputs[0];
            assert_eq!(
                format_address(out.addr_version, &out.addr_hash),
                paid_sequence[(h - 1) as usize]
            );
        }
        c.mine_one_block(burn_hash, &mut pow).unwrap(); // height 4
        c.mine_one_block(burn_hash, &mut pow).unwrap(); // height 5

        let all_hashes = wallet.address_hashes().unwrap();
        let owned = c.utxos_for_addresses(&all_hashes);
        assert_eq!(owned.len(), 3, "wallet must own all 3 rotated coinbases");

        let (tx, preview) = wallet
            .build_and_sign_tx_coin_control(
                &owned,
                ADDR_VERSION_SQISIGN_L1,
                dst_hash,
                None, // Send Max
                1,
                None,
                |_| false,
            )
            .expect("sign sweep spending all 3 rotated mining payouts");
        assert_eq!(tx.inputs.len(), 3);
        assert_eq!(preview.send_amount + preview.fee, 3 * BLOCK_REWARD);

        c.add_to_mempool(tx).expect("mempool accepts 3-key sweep");
        let (blk6, _, _) = c.mine_one_block(burn_hash, &mut pow).unwrap();
        assert_eq!(blk6.transactions.len(), 2);
        assert!(
            c.utxos_for_addresses(&all_hashes).is_empty(),
            "all 3 rotated mining payouts must be spent"
        );
    }

    ctx_dev.shutdown();
    let _ = fs::remove_dir_all(&dir_dev);
}
