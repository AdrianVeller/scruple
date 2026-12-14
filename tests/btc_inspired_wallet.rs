//! Bitcoin-Core-inspired integration test suite for Scruple's wallet, coin selection,
//! reorg/conflict handling, RBF, encryption, HD recovery, cryptography, and multisig.
//!
//! Draws inspiration from Bitcoin Core's wallet test suite:
//! - `test/coinselector_tests.cpp` & `wallet_basic.py`
//! - `wallet_reorgsrestore.py` & `wallet_conflicts.py`
//! - `wallet_bumpfee.py` & `wallet_spend_unconfirmed.py` & `wallet_coinbase_debugging.py`
//! - `wallet_encryption.py` & `wallet_backup.py`
//! - `wallet_keypool.py`
//! - `wallet_multisig_descriptor_psbt.py`
//!
//! Regression tests for the 4 bugs discovered and fixed in `src/wallet.rs` during this audit
//! are active (un-ignored) and verified alongside the rest of the suite.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainError, ChainState};
use scruple::crypto::{
    address_hash_from_pubkey, format_address, format_address_bech32m, multisig_address_hash,
    parse_address, parse_address_for_network, parse_address_with_network, sign_message,
    verify_signature, CryptoError, Hash32, PK_LEN, SIG_LEN,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, DUST_FLOOR, MAX_MULTISIG_KEYS, MAX_STANDARD_TX_OUTPUTS, MAX_TX_IO, MAX_TX_SIZE,
    MIN_RELAY_FEE_PER_BYTE,
};
use scruple::pow::RandomXEngine;
use scruple::types::{OutPoint, Output, Transaction, TxAuth, Utxo};
use scruple::wallet::{KeyRecord, MultisigDescriptor, PartialSig, PartialTx, Wallet, WalletError};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_wallet_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "scruple_btc_wallet_{tag}_{}_{}_{}.json",
        std::process::id(),
        nanos,
        seq
    ))
}

fn make_utxo(addr_hash: Hash32, amount: u64, tx_seed: u8) -> Utxo {
    Utxo {
        txid: [tx_seed; 32],
        output: Output::new_v1(addr_hash, amount),
        is_coinbase: false,
    }
}

fn make_op(height: u64, tx_index: u32, out_index: u32) -> OutPoint {
    OutPoint {
        height,
        tx_index,
        out_index,
    }
}

/// Build a synthetic `Wallet` with `count` distinct key records matching `address_hash_from_pubkey`
/// without running hundreds of SQIsign keygens (for coin-selection / size-limit preview tests).
fn make_synthetic_key_wallet(count: usize) -> Wallet {
    let mut w = Wallet::default();
    for i in 0..count {
        let mut pk = [0x11u8; PK_LEN];
        pk[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        let h = address_hash_from_pubkey(&pk);
        w.keys.push(KeyRecord {
            index: None,
            address: format_address(ADDR_VERSION_SQISIGN_L1, &h),
            addr_hash_hex: hex::encode(h),
            pubkey_hex: hex::encode(pk),
            secret_key_hex: String::new(),
        });
    }
    w
}

// ===========================================================================
// 1. Coin Selection Edge Cases (`coinselector_tests.cpp`, `wallet_basic.py`)
// ===========================================================================

#[test]
fn coin_selection_exact_match_changeless_spend_and_dust_boundary() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x42u8; 32];
    let burn_hash = [0xeeu8; 32];

    // Mine 3 blocks to Alice + 2 burn blocks so all 3 coinbases are mature.
    for _ in 0..3 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();

    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);
    assert_eq!(utxos.len(), 3);

    // 1. Exact-match changeless spend: determine exact 1-output byte size via Send Max preview,
    //    then request that exact send_amount explicitly -> 0 change, 0 absorbed dust, next_change_index unchanged!
    let chg_idx_before = alice.next_change_index;
    let probe_max = alice
        .preview_coin_control_tx(
            &[utxos[0].clone()],
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            None,
            2,
            None,
        )
        .unwrap();
    assert_eq!(probe_max.output_count, 1);
    assert_eq!(probe_max.change_amount, 0);

    let (tx_exact, prev_exact) = alice
        .build_and_sign_tx_coin_control(
            &[utxos[0].clone()],
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(probe_max.send_amount),
            2,
            None,
            |_| false,
        )
        .expect("exact-match changeless spend");
    assert_eq!(tx_exact.to_bytes().len(), prev_exact.exact_bytes);
    assert_eq!(prev_exact.output_count, 1);
    assert_eq!(prev_exact.change_amount, 0);
    assert_eq!(prev_exact.change_absorbed_as_fee, 0);
    assert_eq!(prev_exact.fee, prev_exact.exact_bytes as u64 * 2);
    assert_eq!(
        alice.next_change_index, chg_idx_before,
        "changeless spend must not burn an odd HD change address"
    );
    chain.add_to_mempool(tx_exact).unwrap();

    // 2. Exact dust-change boundary on 2-output vs 1-output layout:
    //    Compute exact 2-output tx size when change == DUST_FLOOR (5,000 grains, 2-byte varint).
    let probe_2out = alice
        .preview_coin_control_tx(
            &[utxos[1].clone()],
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(BLOCK_REWARD - DUST_FLOOR - 1_000),
            1,
            None,
        )
        .unwrap();
    assert_eq!(probe_2out.output_count, 2);
    let exact_2out_fee = probe_2out.exact_bytes as u64;

    // 2a. Remainder == DUST_FLOOR - 1 (4,999 grains) -> MUST collapse to 1 output, absorbing into fee,
    //     WITHOUT advancing `next_change_index`.
    let amt_subdust = BLOCK_REWARD - exact_2out_fee - (DUST_FLOOR - 1);
    let prev_sub = alice
        .preview_coin_control_tx(
            &[utxos[1].clone()],
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(amt_subdust),
            1,
            None,
        )
        .unwrap();
    assert_eq!(prev_sub.output_count, 1);
    assert_eq!(prev_sub.change_amount, 0);
    assert!(prev_sub.change_absorbed_as_fee > 0);
    assert_eq!(prev_sub.send_amount + prev_sub.fee, BLOCK_REWARD);

    // 2b. Remainder == DUST_FLOOR (exact 5,000 grains) -> MUST create a 2-output tx with exact 5,000-grain change!
    let amt_exact_dust = BLOCK_REWARD - exact_2out_fee - DUST_FLOOR;
    let (tx_dust_chg, prev_dust_chg) = alice
        .build_and_sign_tx_coin_control(
            &[utxos[1].clone()],
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(amt_exact_dust),
            1,
            None,
            |_| false,
        )
        .expect("exact DUST_FLOOR change output");
    assert_eq!(tx_dust_chg.to_bytes().len(), prev_dust_chg.exact_bytes);
    assert_eq!(prev_dust_chg.output_count, 2);
    assert_eq!(prev_dust_chg.change_amount, DUST_FLOOR);
    assert_eq!(prev_dust_chg.change_absorbed_as_fee, 0);
    assert_eq!(alice.next_change_index, chg_idx_before + 2);
    chain.add_to_mempool(tx_dust_chg).unwrap();

    // 3. Varint width boundary oscillation near 16,384 (2-byte <-> 3-byte LEB128 boundary) for change output:
    //    `total_in - amt` = 16,723 grains -> 3-byte varint gives rem = 16,383 (2-byte), while 2-byte gives
    //    rem = 16,384 (3-byte). Fixed-point solver must converge cleanly with fee >= exact_bytes * 1.
    let varint_amt = BLOCK_REWARD - 16_723;
    let (tx_var, prev_var) = alice
        .build_and_sign_tx_coin_control(
            &[utxos[2].clone()],
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(varint_amt),
            1,
            None,
            |_| false,
        )
        .expect("varint boundary convergence");
    assert_eq!(tx_var.to_bytes().len(), prev_var.exact_bytes);
    assert!(
        prev_var.fee >= prev_var.exact_bytes as u64 * MIN_RELAY_FEE_PER_BYTE,
        "varint boundary fee must meet min relay rate"
    );
    assert_eq!(
        prev_var.send_amount + prev_var.change_amount + prev_var.fee,
        BLOCK_REWARD
    );
    chain.add_to_mempool(tx_var).unwrap();

    // Confirm all 3 boundary transactions in one block.
    let (blk, _, _) = chain.mine_one_block(burn_hash, &mut pow).unwrap();
    assert_eq!(blk.transactions.len(), 4);
}

#[test]
fn coin_selection_negative_effective_value_and_signature_dedup_grouping() {
    let (mut w, _) = Wallet::create_new();
    let k0 = w.keys[0].clone();
    let k2 = w.try_next_receive_address().unwrap();
    let k4 = w.try_next_receive_address().unwrap();
    let addr0 = k0.addr_hash().unwrap();
    let addr2 = k2.addr_hash().unwrap();
    let addr4 = k4.addr_hash().unwrap();
    let recipient = [0x77u8; 32];

    // At 50 gr/B:
    // - Adding a new unique address costs ~265 * 50 = 13,250 grains (260 B SQIsign auth + ~5 B OutPoint).
    // - Adding another UTXO from an already-selected address costs only ~5 * 50 = 250 grains!
    let fee_rate = 50u64;

    // 1. Address `addr0`: 10 UTXOs of 10,000 grains each (total 100,000).
    //    Individually < 13,250, but as a deduplicated group: net = 100,000 - (260 + 50)*50 = +84,500 > 0!
    let mut spendable: Vec<(OutPoint, Utxo)> = Vec::new();
    for i in 0..10u64 {
        spendable.push((make_op(1 + i, 0, 0), make_utxo(addr0, 10_000, i as u8)));
    }
    // 2. Address `addr2`: 1 dust UTXO of 8,000 grains (< 13,250 -> negative effective value!).
    let dust_op = make_op(50, 0, 0);
    spendable.push((dust_op, make_utxo(addr2, 8_000, 50)));

    // Send Max at 50 gr/B MUST include all 10 economical addr0 UTXOs and EXCLUDE negative-EV dust_op!
    let (picked_max, prev_max) = w
        .select_coins_for_fee_rate(
            &spendable,
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            None,
            fee_rate,
            None,
        )
        .expect("Send Max skips negative-EV dust and sweeps economical same-address group");
    assert_eq!(picked_max.len(), 10);
    assert!(
        picked_max.iter().all(|(op, _)| *op != dust_op),
        "negative-effective-value dust UTXO must be excluded from Send Max"
    );
    assert_eq!(prev_max.send_amount + prev_max.fee, 100_000);
    assert!(prev_max.send_amount > 75_000);

    // 3. When ALL UTXOs are uneconomical at a fee spike (e.g. only 8,000 gr on addr2 at 50 gr/B),
    //    selection fails cleanly with an uneconomical dust error.
    let err_unec = w
        .select_coins_for_fee_rate(
            &[(dust_op, make_utxo(addr2, 8_000, 50))],
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            Some(DUST_FLOOR),
            fee_rate,
            None,
        )
        .unwrap_err();
    assert!(
        err_unec.to_string().contains("no economical UTXOs"),
        "unexpected error: {err_unec}"
    );

    // 4. Greedy effective-value preference for signature deduplication:
    //    - addr0 has UTXO A (500,000) and UTXO B (100,000)
    //    - addr4 has UTXO C (105,000)
    //    Target = 550,000 at 100 gr/B:
    //    After picking A (500,000 on addr0):
    //      eff(B on addr0) = 100,000 - 500   = +99,500
    //      eff(C on addr4) = 105,000 - 26,500 = +78,500
    //    Selector MUST prefer B (same address, deduplicated sig) over C (larger raw amount, new signer)!
    let op_a = make_op(100, 0, 0);
    let op_b = make_op(101, 0, 0);
    let op_c = make_op(102, 0, 0);
    let dedup_pool = vec![
        (op_a, make_utxo(addr0, 500_000, 1)),
        (op_b, make_utxo(addr0, 100_000, 2)),
        (op_c, make_utxo(addr4, 105_000, 3)),
    ];
    let (picked_dedup, prev_dedup) = w
        .select_coins_for_fee_rate(
            &dedup_pool,
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            Some(550_000),
            100,
            None,
        )
        .expect("select preferring signature deduplication");
    let picked_ops: HashSet<OutPoint> = picked_dedup.iter().map(|(op, _)| *op).collect();
    assert_eq!(picked_ops, HashSet::from([op_a, op_b]));
    assert!(
        prev_dedup.exact_bytes < 400,
        "deduplicated 2-input same-address tx must stay ~344 B (got {} B)",
        prev_dedup.exact_bytes
    );
}

#[test]
fn coin_selection_fragmented_utxo_set_max_tx_io_and_batch_send_edges() {
    let (mut w, _) = Wallet::create_new();
    let addr0 = w.keys[0].addr_hash().unwrap();
    let recipient = [0x99u8; 32];

    // 1. Fragmented UTXO set: 1,200 small UTXOs on the SAME address (> MAX_TX_IO = 1,024).
    let mut fragmented = Vec::with_capacity(1_200);
    for i in 0..1_200u64 {
        fragmented.push((
            make_op(1 + i, 0, 0),
            make_utxo(addr0, 10_000, (i & 0xff) as u8),
        ));
    }

    // Standard Send Max over 1,200 UTXOs exceeds MAX_TX_IO cleanly.
    let err_io = w
        .select_coins_for_fee_rate(
            &fragmented,
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            None,
            1,
            None,
        )
        .unwrap_err();
    assert!(
        err_io.to_string().contains("MAX_TX_IO"),
        "expected MAX_TX_IO error, got: {err_io}"
    );

    // `select_max_fitting_coins` caps cleanly at MAX_TX_IO (1,024), reporting 176 remaining,
    // and the built transaction signs & serializes within MAX_TX_SIZE!
    let (picked, prev, remaining) = w
        .select_max_fitting_coins(&fragmented, ADDR_VERSION_SQISIGN_L1, recipient, 1, None)
        .expect("fit-max caps cleanly at MAX_TX_IO");
    assert_eq!(picked.len(), MAX_TX_IO);
    assert_eq!(remaining, 1_200 - MAX_TX_IO);
    assert!(prev.exact_bytes <= MAX_TX_SIZE);
    assert_eq!(prev.output_count, 1);

    let (sweep_tx, built_prev) = w
        .build_and_sign_tx_coin_control(
            &picked,
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            None,
            1,
            None,
            |_| false,
        )
        .expect("sign 1,024-input same-address consolidation tx");
    assert_eq!(sweep_tx.inputs.len(), MAX_TX_IO);
    assert_eq!(
        sweep_tx.auth.len(),
        1,
        "1,024 same-address inputs need only 1 SQIsign sig"
    );
    assert_eq!(sweep_tx.to_bytes().len(), built_prev.exact_bytes);
    assert_eq!(
        Transaction::from_bytes(&sweep_tx.to_bytes()).unwrap(),
        sweep_tx
    );

    // 2. Multi-recipient batch edge cases:
    //    - Empty recipients rejected
    //    - > MAX_TX_IO recipients rejected
    //    - Sub-dust recipient rejected
    //    - Duplicate recipient addresses (paying same address twice in one batch) allowed & sorted
    let big_op = make_op(5_000, 0, 0);
    let big_utxo = make_utxo(addr0, BLOCK_REWARD, 7);
    assert!(w
        .build_and_sign_multi_recipient_tx(
            &[(big_op, big_utxo.clone())],
            None,
            &[],
            1,
            None,
            |_| false
        )
        .is_err());

    let too_many_recips: Vec<(u8, Hash32, u64)> = (0..=MAX_TX_IO)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            (ADDR_VERSION_SQISIGN_L1, h, DUST_FLOOR)
        })
        .collect();
    assert!(w
        .build_and_sign_multi_recipient_tx(
            &[(big_op, big_utxo.clone())],
            None,
            &too_many_recips,
            1,
            None,
            |_| false
        )
        .is_err());

    assert!(w
        .build_and_sign_multi_recipient_tx(
            &[(big_op, big_utxo.clone())],
            None,
            &[(ADDR_VERSION_SQISIGN_L1, recipient, DUST_FLOOR - 1)],
            1,
            None,
            |_| false
        )
        .is_err());

    let (dup_batch_tx, dup_prev) = w
        .build_and_sign_multi_recipient_tx(
            &[(big_op, big_utxo.clone())],
            Some(&[(big_op, big_utxo)]),
            &[
                (ADDR_VERSION_SQISIGN_L1, recipient, 10_000),
                (ADDR_VERSION_SQISIGN_L1, recipient, 10_000),
                (ADDR_VERSION_MULTISIG_SQISIGN_L1, [0xAA; 32], 25_000),
            ],
            2,
            None,
            |_| false,
        )
        .expect("batch tx with duplicate recipients and mixed v1+v2 outputs");
    assert_eq!(dup_batch_tx.outputs.len(), 4); // 3 recipients + 1 change
    assert_eq!(dup_batch_tx.to_bytes().len(), dup_prev.exact_bytes);
    assert_eq!(
        dup_batch_tx
            .outputs
            .iter()
            .filter(|o| o.addr_hash == recipient && o.amount == 10_000)
            .count(),
        2
    );
}

#[test]
fn regression_multi_recipient_max_tx_io_refuses_large_change_burn_but_allows_exact_and_subdust() {
    // Regression for Bug 1a (`src/wallet.rs`, `build_and_sign_multi_recipient_tx`):
    // When `recipients.len() == MAX_STANDARD_TX_OUTPUTS` (64), adding a change output would exceed
    // `MAX_STANDARD_TX_OUTPUTS`, so the wallet must refuse to burn >= DUST_FLOOR remainder as excess
    // fee, while STILL allowing exact-match / sub-dust (< DUST_FLOOR) remainders!
    let (mut w, _) = Wallet::create_new();
    let addr0 = w.keys[0].addr_hash().unwrap();
    let huge_utxo = make_utxo(addr0, 100 * BLOCK_REWARD, 1); // 100 XSL
    let op = make_op(1, 0, 0);

    let recipients: Vec<(u8, Hash32, u64)> = (0..MAX_STANDARD_TX_OUTPUTS)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            (ADDR_VERSION_SQISIGN_L1, h, DUST_FLOOR)
        })
        .collect();

    let err = w
        .build_and_sign_multi_recipient_tx(&[(op, huge_utxo)], None, &recipients, 1, None, |_| {
            false
        })
        .expect_err(
            "must refuse to burn ~99.99 XSL as excess fee when MAX_STANDARD_TX_OUTPUTS blocks change",
        );
    assert!(
        err.to_string().contains("MAX_STANDARD_TX_OUTPUTS")
            && err.to_string().contains("refusing to burn"),
        "unexpected error: {err}"
    );

    // Exact-match / sub-dust remainder (< DUST_FLOOR) with MAX_STANDARD_TX_OUTPUTS recipients MUST still succeed!
    // 64 outputs * 35 B + ~270 B overhead = ~2,510 B; total_send = 320,000 -> total_in = 320,000 + 4,000 (sub-dust).
    let exact_plus_subdust = make_utxo(
        addr0,
        (MAX_STANDARD_TX_OUTPUTS as u64) * DUST_FLOOR + 4_000,
        2,
    );
    let (_tx_ok, prev_ok) = w
        .build_and_sign_multi_recipient_tx(
            &[(op, exact_plus_subdust)],
            None,
            &recipients,
            1,
            None,
            |_| false,
        )
        .expect(
            "MAX_STANDARD_TX_OUTPUTS recipients with sub-dust remainder (< DUST_FLOOR) must still succeed",
        );
    assert_eq!(prev_ok.output_count, MAX_STANDARD_TX_OUTPUTS);
    assert!(prev_ok.change_absorbed_as_fee < DUST_FLOOR);
}

#[test]
fn regression_coin_control_near_max_tx_size_refuses_large_burn_but_allows_high_feerate_dust_absorption(
) {
    // Regression for Bug 1b (`src/wallet.rs`, `prepare_coin_control_plan`):
    // 1. When 2-output tx exceeds `MAX_TX_SIZE` while 1-output fits, refuse to burn >= DUST_FLOOR!
    let w = make_synthetic_key_wallet(390);
    let recipient = [0xAAu8; 32];
    let mut selected = Vec::new();
    let mut found_boundary = false;
    for (i, k) in w.keys.iter().enumerate() {
        let h = k.addr_hash().unwrap();
        selected.push((make_op(1 + i as u64, 0, 0), make_utxo(h, BLOCK_REWARD, 1)));
        let sz_1 = scruple::wallet::estimate_v1_tx_bytes(&selected, ADDR_VERSION_SQISIGN_L1, false);
        let sz_2 = scruple::wallet::estimate_v1_tx_bytes(&selected, ADDR_VERSION_SQISIGN_L1, true);
        if sz_1 <= MAX_TX_SIZE && sz_2 > MAX_TX_SIZE {
            found_boundary = true;
            break;
        }
    }
    assert!(
        found_boundary,
        "must locate input count where 1-output fits MAX_TX_SIZE but 2-output does not"
    );

    let err = w
        .preview_coin_control_tx(
            &selected,
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            Some(BLOCK_REWARD),
            1,
            None,
        )
        .expect_err("must reject rather than silently burning ~378 XSL as fee");
    assert!(
        err.to_string().contains("MAX_TX_SIZE") && err.to_string().contains("refusing to burn"),
        "unexpected error: {err}"
    );

    // 2. Legitimate high-fee-rate dust absorption MUST still work:
    //    At 200 gr/B, a 35-byte change output costs 7,000 grains extra in fee!
    //    With 1 input = 200,000 gr, 1-out size ~307 B (fee = 61,400), 2-out size ~342 B (fee = 68,400):
    //    Sending 130,000 gr leaves 8,600 gr over 1-out fee (>= 5,000), but only 1,600 gr over 2-out fee
    //    (< DUST_FLOOR). Absorbing the 8,600 gr remainder into the 1-output tx is legitimate and MUST succeed!
    let (w_real, _) = Wallet::create_new();
    let h0 = w_real.keys[0].addr_hash().unwrap();
    let u_hi = make_utxo(h0, 200_000, 3);
    let prev_hi = w_real
        .preview_coin_control_tx(
            &[(make_op(1, 0, 0), u_hi)],
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            Some(130_000),
            200,
            None,
        )
        .expect("legitimate high-fee-rate dust absorption must succeed");
    assert_eq!(prev_hi.output_count, 1);
    assert_eq!(prev_hi.change_amount, 0);
    assert!(
        prev_hi.change_absorbed_as_fee >= DUST_FLOOR,
        "at 200 gr/B, marginal change-output cost (~7,000 gr) makes >5,000 gr 1-out remainder legitimate dust absorption"
    );
}

#[test]
fn regression_multi_recipient_spends_economical_same_address_utxo_group() {
    // Regression for Bug 2 (`src/wallet.rs`, `build_and_sign_multi_recipient_tx`):
    // 25 UTXOs of 10,000 grains each on addr0 = 250,000 grains total.
    // At 50 gr/B, 1 deduplicated sig + 25 inputs costs ~(260 + 125) * 50 = ~19,250 grains ->
    // +230,750 grains net economical value!
    let (mut w, _) = Wallet::create_new();
    let addr0 = w.keys[0].addr_hash().unwrap();

    let spendable: Vec<(OutPoint, Utxo)> = (0..25u64)
        .map(|i| (make_op(1 + i, 0, 0), make_utxo(addr0, 10_000, i as u8)))
        .collect();

    w.select_coins_for_fee_rate(
        &spendable,
        ADDR_VERSION_SQISIGN_L1,
        [0x11; 32],
        Some(100_000),
        50,
        None,
    )
    .expect("select_coins_for_fee_rate recognizes economical same-address UTXO group");

    let (tx, prev) = w
        .build_and_sign_multi_recipient_tx(
            &spendable,
            None,
            &[
                (ADDR_VERSION_SQISIGN_L1, [0x11; 32], 50_000),
                (ADDR_VERSION_SQISIGN_L1, [0x22; 32], 50_000),
            ],
            50,
            None,
            |_| false,
        )
        .expect("multi-recipient auto-selection must spend economical same-address UTXO group");
    assert_eq!(
        tx.auth.len(),
        1,
        "all selected inputs share 1 deduplicated SQIsign sig"
    );
    assert_eq!(prev.send_amount, 100_000);
    assert_eq!(tx.to_bytes().len(), prev.exact_bytes);
}

// ===========================================================================
// 2. Reorgs, Conflicts, Coinbase Maturity, Unconfirmed Spend & RBF
//    (`wallet_reorgsrestore.py`, `wallet_conflicts.py`, `wallet_bumpfee.py`,
//     `wallet_spend_unconfirmed.py`, `wallet_coinbase_debugging.py`)
// ===========================================================================

#[test]
fn wallet_reorg_and_double_spend_balance_utxo_recovery_and_sighash_safety() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x22u8; 32];
    let carol_hash = [0x33u8; 32];
    let miner_a = [0xaau8; 32];
    let miner_b = [0xbbu8; 32];

    // Mine 4 shared blocks (blocks 1 & 2 -> Alice, blocks 3 & 4 -> miner_a) so both Alice UTXOs are mature.
    for h in 1..=4u64 {
        let payout = if h <= 2 { alice_hash } else { miner_a };
        let (blk, _, _) = chain_a.mine_one_block(payout, &mut pow).unwrap();
        chain_b.add_block(blk, &mut pow).unwrap();
    }

    let op1 = make_op(1, 0, 0);
    let op2 = make_op(2, 0, 0);
    let u1 = chain_a.get_utxo(&op1).unwrap();
    let u2 = chain_a.get_utxo(&op2).unwrap();

    // --- Part A: Tx confirmed on Fork A -> reorged out by Fork B (no double-spend) -> UTXO recovered! ---
    let tx_to_bob = alice
        .build_and_sign_tx(&[(op1, u1.clone())], bob_hash, 40_000_000, 100_000)
        .unwrap();
    let tx_bob_id = tx_to_bob.txid();
    chain_a.add_to_mempool(tx_to_bob.clone()).unwrap();
    let (a5, _, _) = chain_a.mine_one_block(miner_a, &mut pow).unwrap();
    assert_eq!(a5.transactions.len(), 2);
    assert!(chain_a.get_utxo(&op1).is_none());

    // Fork B mines 2 blocks (heights 5 & 6) WITHOUT tx_to_bob.
    let (b5, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
    let (b6, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

    // Feed Fork B to chain_a -> triggers reorg!
    chain_a.add_block(b5, &mut pow).unwrap();
    let (_, is_best) = chain_a.add_block(b6, &mut pow).unwrap();
    assert!(is_best);
    assert_eq!(chain_a.height(), 6);

    // op1 is back in the active UTXO set, Bob's output is gone, Alice's balance recovers 2.0 XSL!
    assert!(chain_a.get_utxo(&op1).is_some());
    assert!(chain_a.utxos_for_addresses(&[bob_hash]).is_empty());
    let bal = alice
        .available_balance(&chain_a.utxos(), chain_a.height(), params.coinbase_maturity)
        .unwrap();
    assert_eq!(bal.spendable, 2 * BLOCK_REWARD);
    // And ChainState re-queued the still-valid tx_to_bob in mempool!
    assert!(chain_a.mempool_contains(&tx_bob_id));

    // --- Part B: Competing fork DOUBLE-SPENDS op2 (to Carol instead of Bob) -> original tx evicted! ---
    // Sync chain_b up to chain_a (both at height 6 with b6).
    let tx_op2_bob = alice
        .build_and_sign_tx(&[(op2, u2.clone())], bob_hash, 30_000_000, 100_000)
        .unwrap();
    let tx_op2_carol = alice
        .build_and_sign_tx(&[(op2, u2.clone())], carol_hash, 60_000_000, 100_000)
        .unwrap();

    // Fork A confirms tx_op2_bob in block 7.
    chain_a.add_to_mempool(tx_op2_bob.clone()).unwrap();
    chain_a.mine_one_block(miner_a, &mut pow).unwrap();
    assert!(chain_a
        .utxos_for_addresses(&[bob_hash])
        .iter()
        .any(|(_, u)| u.output.amount == 30_000_000));

    // Fork B confirms conflicting tx_op2_carol in block 7' and extends with block 8'.
    chain_b.add_to_mempool(tx_op2_carol.clone()).unwrap();
    let (b7, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
    let (b8, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

    chain_a.add_block(b7, &mut pow).unwrap();
    let (_, is_best_8) = chain_a.add_block(b8, &mut pow).unwrap();
    assert!(is_best_8);

    // Carol holds 0.6 XSL, Bob holds 0, tx_op2_bob is NOT in mempool and rejected if re-submitted!
    assert!(chain_a
        .utxos_for_addresses(&[carol_hash])
        .iter()
        .any(|(_, u)| u.output.amount == 60_000_000));
    assert!(!chain_a.mempool_contains(&tx_op2_bob.txid()));
    assert!(matches!(
        chain_a.add_to_mempool(tx_op2_bob),
        Err(ChainError::InvalidTx(_))
    ));

    // --- Part C: Positional-OutPoint reorg safety (`scruple-sighash-v1` binds UTXO txid + output)! ---
    // Build an exact positional-collision scenario at OutPoint (4, 0, 0) across two forks:
    // on Fork X, block 4 includes a fee-paying tx so coinbase (4,0,0) has amount BLOCK_REWARD + 5,000;
    // on Fork Y, block 4 has no tx so coinbase (4,0,0) has amount BLOCK_REWARD (same OutPoint & owner,
    // different `utxo.txid` and `utxo.output.amount`).
    let mut fx = ChainState::new_in_memory(params);
    let mut fy = ChainState::new_in_memory(params);
    for h in 1..=3u64 {
        let payout = if h == 1 { alice_hash } else { miner_a };
        let (blk, _, _) = fx.mine_one_block(payout, &mut pow).unwrap();
        fy.add_block(blk, &mut pow).unwrap();
    }
    // Block 4 on fx includes a tx paying 5,000 fee -> coinbase at (4,0,0) pays alice_hash (BLOCK_REWARD + 5,000).
    let u_base = fx.get_utxo(&make_op(1, 0, 0)).unwrap();
    let fee_tx = alice
        .build_and_sign_tx(&[(make_op(1, 0, 0), u_base)], bob_hash, 10_000_000, 5_000)
        .unwrap();
    fx.add_to_mempool(fee_tx).unwrap();
    fx.mine_one_block(alice_hash, &mut pow).unwrap(); // height 4: (4,0,0) = 100_005_000
    fx.mine_one_block(miner_a, &mut pow).unwrap(); // height 5
    fx.mine_one_block(miner_a, &mut pow).unwrap(); // height 6

    // Block 4 on fy has NO tx -> coinbase at (4,0,0) pays alice_hash BLOCK_REWARD (100_000_000).
    fy.mine_one_block(alice_hash, &mut pow).unwrap(); // height 4: (4,0,0) = 100_000_000
    fy.mine_one_block(miner_b, &mut pow).unwrap(); // height 5
    fy.mine_one_block(miner_b, &mut pow).unwrap(); // height 6

    let op4 = make_op(4, 0, 0);
    let u_fx4 = fx.get_utxo(&op4).unwrap();
    let u_fy4 = fy.get_utxo(&op4).unwrap();
    assert_eq!(u_fx4.output.addr_hash, u_fy4.output.addr_hash);
    assert_ne!(u_fx4.txid, u_fy4.txid);

    // Sign a spend of (4,0,0) against Fork X (sending 50_000_000 to Bob, 100_000 fee).
    let tx_on_fx = alice
        .build_and_sign_tx(&[(op4, u_fx4)], bob_hash, 50_000_000, 100_000)
        .unwrap();
    // Valid on Fork X:
    fx.add_to_mempool(tx_on_fx.clone())
        .expect("valid on Fork X");
    // Replay of the exact same signed tx on Fork Y (same OutPoint (4,0,0), same owner!) MUST fail
    // because `scruple-sighash-v1` commits to `utxo.txid` and `utxo.output`!
    assert!(
        matches!(fy.add_to_mempool(tx_on_fx), Err(ChainError::InvalidTx(_))),
        "signature from Fork X must not replay against different UTXO at same positional OutPoint on Fork Y"
    );
}

#[test]
fn coinbase_maturity_boundary_and_unconfirmed_change_spend_rejection() {
    let params = NetworkParams::for_network(Network::Devnet);
    assert_eq!(params.coinbase_maturity, 2);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x55u8; 32];
    let burn = [0xeeu8; 32];

    // Mine height 1 to Alice. At tip height 1 (next_height = 2 < 1 + 2 = 3): IMMATURE!
    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    let bal_h1 = alice
        .available_balance(&chain.utxos(), chain.height(), params.coinbase_maturity)
        .unwrap();
    assert_eq!(bal_h1.immature, BLOCK_REWARD);
    assert_eq!(bal_h1.spendable, 0);

    // Manually building a spend of immature coinbase MUST be rejected by mempool!
    let cb_utxo = chain.utxos_for_addresses(&[alice_hash]);
    let immature_tx = alice
        .build_and_sign_tx(&cb_utxo, bob_hash, 40_000_000, 100_000)
        .unwrap();
    assert!(matches!(
        chain.add_to_mempool(immature_tx.clone()),
        Err(ChainError::InvalidTx(ref msg)) if msg.contains("immature")
    ));

    // Mine height 2 -> now tip height = 2, next_height = 3 >= 1 + 2: EXACT maturity boundary -> SPENDABLE!
    chain.mine_one_block(burn, &mut pow).unwrap();
    let bal_h2 = alice
        .available_balance(&chain.utxos(), chain.height(), params.coinbase_maturity)
        .unwrap();
    assert_eq!(bal_h2.immature, 0);
    assert_eq!(bal_h2.spendable, BLOCK_REWARD);

    // Submit tx1 to mempool (unconfirmed!). Record pending.
    chain.add_to_mempool(immature_tx.clone()).unwrap();
    alice.record_pending_tx(&immature_tx, bob_hash, 40_000_000, 100_000);

    // Scruple uses positional OutPoints `(height, tx_index, out_index)` and forbids intra-block
    // unconfirmed chaining: attempting to spend tx1's unconfirmed change by predicting `(3, 1, 0)`
    // MUST be rejected by mempool!
    let change_out = immature_tx
        .outputs
        .iter()
        .find(|o| o.addr_hash != bob_hash)
        .unwrap()
        .clone();
    let guessed_op = make_op(chain.height() + 1, 1, 0);
    let guessed_utxo = Utxo {
        txid: immature_tx.txid(),
        output: change_out,
        is_coinbase: false,
    };
    let unconf_child = alice
        .build_and_sign_tx(&[(guessed_op, guessed_utxo)], bob_hash, 10_000_000, 100_000)
        .unwrap();
    assert!(
        matches!(
            chain.add_to_mempool(unconf_child),
            Err(ChainError::InvalidTx(_))
        ),
        "spending unconfirmed change via guessed positional OutPoint must be rejected"
    );

    // Once block 3 confirms tx1, its change UTXO is IMMEDIATELY spendable (no coinbase maturity delay!).
    chain.mine_one_block(burn, &mut pow).unwrap();
    alice.reconcile_with_utxos(&chain.utxos());
    let bal_h3 = alice
        .available_balance(&chain.utxos(), chain.height(), params.coinbase_maturity)
        .unwrap();
    assert_eq!(bal_h3.spendable, 59_900_000);
    assert_eq!(bal_h3.pending_outgoing, 0);

    let all_hashes = alice.address_hashes().unwrap();
    let chg_utxos = chain.utxos_for_addresses(&all_hashes);
    assert_eq!(chg_utxos.len(), 1);
    let child_tx = alice
        .build_and_sign_tx(&chg_utxos, bob_hash, 10_000_000, 100_000)
        .unwrap();
    chain
        .add_to_mempool(child_tx)
        .expect("confirmed change UTXO is immediately spendable without maturity delay");
}

#[test]
fn rbf_bump_chained_replacements_change_drop_self_transfer_and_exclusions() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let merchant_hash = [0x44u8; 32];
    let burn = [0xeeu8; 32];

    // Mine 5 coinbases to Alice + 2 burn blocks so all 5 are mature.
    for _ in 0..5 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    chain.mine_one_block(burn, &mut pow).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);
    assert_eq!(utxos.len(), 5);

    // 1. Chained RBF bumps: tx1 (1 gr/B) -> bump1 (3 gr/B) -> bump2 (7 gr/B), recording each bump.
    let (tx1, prev1) = alice
        .build_and_sign_tx_coin_control(
            &[utxos[0].clone()],
            ADDR_VERSION_SQISIGN_L1,
            merchant_hash,
            Some(40_000_000),
            1,
            None,
            |_| false,
        )
        .unwrap();
    alice.record_pending_tx(&tx1, merchant_hash, prev1.send_amount, prev1.fee);
    chain.add_to_mempool(tx1.clone()).unwrap();

    let (bump1, bprev1) = alice
        .build_fee_bump_tx(&tx1, &[utxos[0].clone()], 3, |_| false)
        .expect("first RBF bump");
    assert_eq!(bump1.shrink_proofs.len(), 1);
    alice.record_rbf_bump(
        tx1.txid(),
        &bump1.tx,
        format_address(ADDR_VERSION_SQISIGN_L1, &merchant_hash),
        bprev1.send_amount,
        bprev1.fee,
    );
    let (_, _, replaced1) = chain
        .add_rbf_bump(bump1.clone())
        .expect("mempool accept bump1");
    assert_eq!(replaced1, vec![tx1.txid()]);

    let (bump2, bprev2) = alice
        .build_fee_bump_tx(&bump1.tx, &[utxos[0].clone()], 7, |_| false)
        .expect("chained second RBF bump");
    assert_eq!(bump2.shrink_proofs.len(), 1);
    assert!(bprev2.fee > bprev1.fee);
    alice.record_rbf_bump(
        bump1.tx.txid(),
        &bump2.tx,
        format_address(ADDR_VERSION_SQISIGN_L1, &merchant_hash),
        bprev2.send_amount,
        bprev2.fee,
    );
    let (_, _, replaced2) = chain
        .add_rbf_bump(bump2.clone())
        .expect("mempool accept bump2");
    assert_eq!(replaced2, vec![bump1.tx.txid()]);

    // Mine block confirming bump2 -> reconcile must mark ONLY bump2 confirmed, NEVER tx1 or bump1!
    chain.mine_one_block(burn, &mut pow).unwrap();
    alice.reconcile_with_utxos(&chain.utxos());
    let h_tx1 = alice
        .tx_history
        .iter()
        .find(|e| e.txid_hex == hex::encode(tx1.txid()))
        .unwrap();
    let h_bump1 = alice
        .tx_history
        .iter()
        .find(|e| e.txid_hex == hex::encode(bump1.tx.txid()))
        .unwrap();
    let h_bump2 = alice
        .tx_history
        .iter()
        .find(|e| e.txid_hex == hex::encode(bump2.tx.txid()))
        .unwrap();
    assert!(
        !h_tx1.confirmed,
        "superseded tx1 must never be marked confirmed"
    );
    assert!(
        !h_bump1.confirmed,
        "superseded bump1 must never be marked confirmed"
    );
    assert!(h_bump2.confirmed, "final bump2 must be marked confirmed");

    // Attempting to fee-bump an already-confirmed tx or a coinbase tx fails cleanly!
    let live_utxos = chain.utxos_for_addresses(&alice.address_hashes().unwrap());
    assert!(alice
        .build_fee_bump_tx(&bump2.tx, &live_utxos, 20, |_| false)
        .is_err());
    let fake_cb = Transaction::new_coinbase(99, alice_hash, BLOCK_REWARD);
    assert!(alice
        .build_fee_bump_tx(&fake_cb, &live_utxos, 20, |_| false)
        .is_err());

    // 2. Change-shrink collapsing to 1-output change-drop when remaining change < DUST_FLOOR!
    //    Send BLOCK_REWARD - 6,000 grains at 1 gr/B -> change = ~5,659 grains (>= 5,000).
    //    Then bump to 5 gr/B (~1,700 gr fee) -> remaining change (~4,300) < DUST_FLOOR ->
    //    Strategy 1 MUST drop the change output completely, keep merchant output verbatim, and attach 1 shrink proof!
    let send_near_max = BLOCK_REWARD - 6_000;
    let (tx_tiny_chg, prev_tiny) = alice
        .build_and_sign_tx_coin_control(
            &[utxos[1].clone()],
            ADDR_VERSION_SQISIGN_L1,
            merchant_hash,
            Some(send_near_max),
            1,
            None,
            |_| false,
        )
        .unwrap();
    assert_eq!(prev_tiny.output_count, 2);
    assert!(prev_tiny.change_amount >= DUST_FLOOR && prev_tiny.change_amount < 6_000);
    chain.add_to_mempool(tx_tiny_chg.clone()).unwrap();

    let (bump_drop, bprev_drop) = alice
        .build_fee_bump_tx(&tx_tiny_chg, &[utxos[1].clone()], 5, |_| false)
        .expect("change-shrink collapses cleanly into 1-output change-drop");
    assert_eq!(bump_drop.tx.outputs.len(), 1);
    assert_eq!(bprev_drop.change_amount, 0);
    assert_eq!(bump_drop.shrink_proofs.len(), 1);
    assert_eq!(bump_drop.tx.outputs[0].addr_hash, merchant_hash);
    assert_eq!(bump_drop.tx.outputs[0].amount, send_near_max);
    chain
        .add_rbf_bump(bump_drop)
        .expect("mempool accepts 1-output change-drop bump with shrink proof");
    chain.mine_one_block(burn, &mut pow).unwrap();

    // 3. Pure FSS-RBF Strategy 2 (extra-input fallback) skips FROZEN and PENDING_SPENT UTXOs!
    //    utxos[2] = Send Max to merchant (0 change).
    //    utxos[3] = frozen!
    //    utxos[4] = available extra input (same address -> signature deduplicated!).
    let (tx_sm, _) = alice
        .build_and_sign_tx_coin_control(
            &[utxos[2].clone()],
            ADDR_VERSION_SQISIGN_L1,
            merchant_hash,
            None,
            1,
            None,
            |_| false,
        )
        .unwrap();
    chain.add_to_mempool(tx_sm.clone()).unwrap();
    alice.freeze_outpoint(utxos[3].0);

    // If ONLY frozen utxos[3] is offered alongside utxos[2], Strategy 2 MUST fail!
    assert!(alice
        .build_fee_bump_tx(&tx_sm, &[utxos[2].clone(), utxos[3].clone()], 5, |_| false)
        .is_err());

    // Offering [utxos[2], utxos[3] (frozen), utxos[4] (unfrozen)] MUST skip frozen utxos[3] and pick utxos[4]!
    let (bump_s2, _) = alice
        .build_fee_bump_tx(
            &tx_sm,
            &[utxos[2].clone(), utxos[3].clone(), utxos[4].clone()],
            5,
            |_| false,
        )
        .expect("Strategy 2 skips frozen UTXO and uses unfrozen utxos[4]");
    assert!(bump_s2.shrink_proofs.is_empty());
    assert_eq!(bump_s2.tx.inputs, vec![utxos[2].0, utxos[4].0]);
    assert_eq!(
        bump_s2.tx.auth.len(),
        1,
        "extra input on same address deduplicates SQIsign signature"
    );
    chain.add_rbf_bump(bump_s2).unwrap();
    alice.unfreeze_outpoint(&utxos[3].0);

    // 4. 1-output self-transfer (Send Max to own receive address) can be fee-bumped via Strategy 1!
    let self_recv = alice
        .try_next_receive_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let (tx_self, _) = alice
        .build_and_sign_tx_coin_control(
            &[utxos[3].clone()],
            ADDR_VERSION_SQISIGN_L1,
            self_recv,
            None,
            1,
            None,
            |_| false,
        )
        .unwrap();
    assert_eq!(tx_self.outputs.len(), 1);
    chain.add_to_mempool(tx_self.clone()).unwrap();

    let (bump_self, bprev_self) = alice
        .build_fee_bump_tx(&tx_self, &[utxos[3].clone()], 5, |_| false)
        .expect("self-transfer can be fee-bumped via Strategy 1 shrink proof");
    assert_eq!(bump_self.shrink_proofs.len(), 1);
    assert_eq!(bump_self.tx.outputs.len(), 1);
    assert_eq!(bump_self.tx.outputs[0].addr_hash, self_recv);
    assert!(bump_self.tx.outputs[0].amount < tx_self.outputs[0].amount);
    assert_eq!(bprev_self.output_count, 1);
    chain.add_rbf_bump(bump_self).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();
}

#[test]
fn regression_reconcile_unconfirms_reorged_out_tx_and_handles_reconfirmation() {
    // Regression for Bug 3 (`reconcile_with_utxos_and_check` AND `reconcile_with_owned_outpoints`):
    // Confirmed tx -> reorged out (input reappears unspent) -> flipped to `confirmed = false` ->
    // later re-mined from mempool -> flips cleanly back to `confirmed = true`!
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x66u8; 32];
    let miner = [0xeeu8; 32];

    for h in 1..=3u64 {
        let payout = if h == 1 { alice_hash } else { miner };
        let (blk, _, _) = chain_a.mine_one_block(payout, &mut pow).unwrap();
        chain_b.add_block(blk, &mut pow).unwrap();
    }

    let op1 = make_op(1, 0, 0);
    let u1 = chain_a.get_utxo(&op1).unwrap();
    let tx1 = alice
        .build_and_sign_tx(&[(op1, u1)], bob_hash, 40_000_000, 100_000)
        .unwrap();
    let tx1_hex = hex::encode(tx1.txid());
    alice.record_pending_tx(&tx1, bob_hash, 40_000_000, 100_000);
    let mut alice_owned_view = alice.clone();

    // Confirm tx1 in block 4 on chain_a and reconcile -> confirmed == true in both APIs.
    chain_a.add_to_mempool(tx1).unwrap();
    chain_a.mine_one_block(miner, &mut pow).unwrap();
    alice.reconcile_with_utxos_and_check(&chain_a.utxos(), |id| Some(id == tx1_hex));
    assert!(alice.tx_history[0].confirmed);

    let owned_h4: HashSet<OutPoint> = chain_a
        .utxos_for_addresses(&alice_owned_view.address_hashes().unwrap())
        .into_iter()
        .map(|(op, _)| op)
        .collect();
    alice_owned_view.reconcile_with_owned_outpoints(&owned_h4);
    assert!(alice_owned_view.tx_history[0].confirmed);

    // Reorg block 4 out with a longer 2-block Fork B (blocks 4' & 5') that does NOT contain tx1!
    let (b4, _, _) = chain_b.mine_one_block([0xbb; 32], &mut pow).unwrap();
    let (b5, _, _) = chain_b.mine_one_block([0xbb; 32], &mut pow).unwrap();
    chain_a.add_block(b4, &mut pow).unwrap();
    let (_, is_best) = chain_a.add_block(b5, &mut pow).unwrap();
    assert!(is_best);
    assert!(
        chain_a.get_utxo(&op1).is_some(),
        "op1 is unspent again after reorg"
    );

    // Both `reconcile_with_utxos_and_check` AND `reconcile_with_owned_outpoints` must un-confirm tx1!
    alice.reconcile_with_utxos_and_check(&chain_a.utxos(), |_| Some(false));
    assert!(
        !alice.tx_history[0].confirmed,
        "reorged-out tx whose input reappeared unspent must be flipped back to confirmed = false"
    );

    let owned_post_reorg: HashSet<OutPoint> = chain_a
        .utxos_for_addresses(&alice_owned_view.address_hashes().unwrap())
        .into_iter()
        .map(|(op, _)| op)
        .collect();
    alice_owned_view.reconcile_with_owned_outpoints(&owned_post_reorg);
    assert!(
        !alice_owned_view.tx_history[0].confirmed,
        "reconcile_with_owned_outpoints must also un-confirm reorged-out tx"
    );

    // Since ChainState resurrected tx1 into mempool, mining block 6 re-confirms tx1!
    chain_a.mine_one_block(miner, &mut pow).unwrap();
    assert!(chain_a.get_utxo(&op1).is_none());
    alice.reconcile_with_utxos_and_check(&chain_a.utxos(), |id| Some(id == tx1_hex));
    assert!(
        alice.tx_history[0].confirmed,
        "reorged tx that re-confirms in a later block must cleanly flip back to confirmed = true"
    );
}

#[test]
fn regression_multi_input_conflicted_tx_unlocks_surviving_utxo() {
    // Regression for Bug 4 (`reconcile_with_utxos_and_check` AND `reconcile_with_owned_outpoints`):
    // When a 2-input pending tx spends [op1, op2] and a conflicting tx confirms spending ONLY op1,
    // reconciliation must mark the dead tx dropped AND unlock surviving unspent `op2`!
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x22u8; 32];
    let burn = [0xeeu8; 32];

    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    let op1 = make_op(1, 0, 0);
    let op2 = make_op(2, 0, 0);
    let u1 = chain.get_utxo(&op1).unwrap();
    let u2 = chain.get_utxo(&op2).unwrap();

    let tx_2in = alice
        .build_and_sign_tx(
            &[(op1, u1.clone()), (op2, u2.clone())],
            bob_hash,
            150_000_000,
            100_000,
        )
        .unwrap();
    let tx_2in_hex = hex::encode(tx_2in.txid());
    assert_eq!(tx_2in.inputs, vec![op1, op2]);
    alice.record_pending_tx(&tx_2in, bob_hash, 150_000_000, 100_000);
    let mut alice_owned_view = alice.clone();

    // Conflicting tx from another device spends ONLY op1 and confirms!
    let mut device_b = alice.clone();
    device_b.clear_pending_spent();
    let tx_conflict = device_b
        .build_and_sign_tx(&[(op1, u1)], [0x99; 32], 50_000_000, 100_000)
        .unwrap();
    chain.add_to_mempool(tx_conflict).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    assert!(chain.get_utxo(&op1).is_none());
    assert!(chain.get_utxo(&op2).is_some());

    // 1. `reconcile_with_utxos_and_check` unlocks op2 and marks tx_2in dropped_reorg.
    alice.reconcile_with_utxos_and_check(&chain.utxos(), |_| Some(false));
    assert!(!alice.pending_spent.contains(&op2));
    assert_eq!(
        alice.tx_statuses.get(&tx_2in_hex).map(String::as_str),
        Some("dropped_reorg")
    );
    let bal = alice
        .available_balance(&chain.utxos(), chain.height(), params.coinbase_maturity)
        .unwrap();
    assert!(bal.spendable >= BLOCK_REWARD);
    assert_eq!(bal.pending_outgoing, 0);

    // 2. `reconcile_with_owned_outpoints` also unlocks op2 and marks tx_2in dropped_reorg.
    let live_owned: HashSet<OutPoint> = chain
        .utxos_for_addresses(&alice_owned_view.address_hashes().unwrap())
        .into_iter()
        .map(|(op, _)| op)
        .collect();
    alice_owned_view.reconcile_with_owned_outpoints(&live_owned);
    assert!(!alice_owned_view.pending_spent.contains(&op2));
    assert_eq!(
        alice_owned_view
            .tx_statuses
            .get(&tx_2in_hex)
            .map(String::as_str),
        Some("dropped_reorg")
    );
}

// ===========================================================================
// 3. Encryption, Passphrase & Corrupted/Truncated Wallet Files
//    (`wallet_encryption.py`, `wallet_backup.py`)
// ===========================================================================

#[test]
fn wallet_encryption_passphrase_rotation_unicode_and_salt_freshness() {
    let path = temp_wallet_path("pass_rotate");
    let (mut w, _) = Wallet::create_new();
    let k2 = w.try_next_receive_address().unwrap();
    let op = make_op(4, 1, 0);
    w.freeze_outpoint(op);
    w.pending_spent.insert(make_op(5, 0, 0));
    w.set_label(&k2.address, "Savings Vault");
    w.tx_statuses
        .insert("ab".repeat(32), "dropped_reorg".to_string());
    w.pending_tx_raw
        .insert("cd".repeat(32), "deadbeef".to_string());

    // 1. Encrypt with Unicode + whitespace-sensitive passphrase (must NOT trim spaces!).
    let pass_a = "  量子-scruple-🔑-pass  ";
    let pass_a_trimmed = pass_a.trim();
    w.save_encrypted(&path, pass_a)
        .expect("encrypt with pass_a");

    let env1: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

    // Trimmed passphrase MUST fail; exact passphrase MUST succeed!
    assert!(matches!(
        Wallet::load_encrypted(&path, pass_a_trimmed),
        Err(WalletError::DecryptionFailed)
    ));
    let loaded_a = Wallet::load_encrypted(&path, pass_a).expect("decrypt with exact pass_a");
    assert_eq!(loaded_a.keys.len(), w.keys.len());
    assert_eq!(loaded_a.frozen_outpoints, w.frozen_outpoints);
    assert_eq!(loaded_a.pending_spent, w.pending_spent);
    assert_eq!(loaded_a.labels, w.labels);
    assert_eq!(loaded_a.tx_statuses, w.tx_statuses);
    assert_eq!(loaded_a.pending_tx_raw, w.pending_tx_raw);

    // 2. Re-encrypting with the SAME passphrase uses fresh random salt & nonce -> distinct ciphertext!
    loaded_a
        .save_encrypted(&path, pass_a)
        .expect("re-encrypt with same pass_a");
    let env2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_ne!(env1["salt_hex"], env2["salt_hex"]);
    assert_ne!(env1["nonce_hex"], env2["nonce_hex"]);
    assert_ne!(env1["ciphertext_hex"], env2["ciphertext_hex"]);

    // 3. Passphrase rotation to a long 512-byte passphrase: old passphrase now fails, new succeeds.
    let pass_b = "LongPassphrase!1234567890-".repeat(20);
    assert!(pass_b.len() > 500);
    loaded_a
        .save_encrypted(&path, &pass_b)
        .expect("rotate passphrase");
    assert!(matches!(
        Wallet::load_encrypted(&path, pass_a),
        Err(WalletError::DecryptionFailed)
    ));
    let loaded_b = Wallet::load(&path, Some(&pass_b)).expect("decrypt with pass_b");
    assert_eq!(loaded_b.master_seed_hex, w.master_seed_hex);

    // 4. Plaintext wallet: `load_encrypted` rejects it, `load(path, Some(...))` still loads it cleanly.
    loaded_b.save(&path).expect("save plaintext backup");
    assert!(!Wallet::is_encrypted_file(&path).unwrap());
    assert!(Wallet::load_encrypted(&path, &pass_b).is_err());
    let loaded_plain = Wallet::load(&path, Some("ignored-for-plaintext")).unwrap();
    assert_eq!(loaded_plain.keys[0].address, w.keys[0].address);

    let _ = fs::remove_file(&path);
}

#[test]
fn wallet_corrupted_truncated_and_adversarial_envelope_rejection() {
    let path = temp_wallet_path("corrupt_env");
    let (w, _) = Wallet::create_new();
    let pass = "corrupt-test-pass";

    // 1. Empty file, binary garbage, wrong top-level JSON types.
    for payload in [
        b"".as_slice(),
        b"\x00\xff\xfe\xfd\x80\x81",
        b"[]",
        b"42",
        b"\"just a string\"",
        b"{\"encrypted\": \"not-a-bool\"}",
        b"{\"version\": 1, \"encrypted\": false}",
    ] {
        fs::write(&path, payload).unwrap();
        assert!(
            Wallet::load(&path, Some(pass)).is_err(),
            "must reject invalid wallet payload: {:?}",
            String::from_utf8_lossy(payload)
        );
    }

    // 2. Truncation at multiple byte offsets of BOTH plaintext and encrypted wallet files.
    w.save(&path).unwrap();
    let plain_bytes = fs::read(&path).unwrap();
    for cut in [1, 10, plain_bytes.len() / 2, plain_bytes.len() - 1] {
        fs::write(&path, &plain_bytes[..cut]).unwrap();
        assert!(Wallet::load(&path, None).is_err());
    }

    w.save_encrypted(&path, pass).unwrap();
    let enc_text = fs::read_to_string(&path).unwrap();
    let enc_bytes = enc_text.as_bytes();
    for cut in [1, 20, enc_bytes.len() / 2, enc_bytes.len() - 1] {
        fs::write(&path, &enc_bytes[..cut]).unwrap();
        assert!(Wallet::load_encrypted(&path, pass).is_err());
    }

    // 3. Unsupported envelope versions (0, 2) for both plaintext and encrypted envelopes.
    for bad_ver in [0u32, 2u32, 99u32] {
        let mut v_plain: serde_json::Value = serde_json::from_slice(&plain_bytes).unwrap();
        v_plain["version"] = serde_json::json!(bad_ver);
        fs::write(&path, serde_json::to_vec(&v_plain).unwrap()).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        let mut v_enc: serde_json::Value = serde_json::from_str(&enc_text).unwrap();
        v_enc["version"] = serde_json::json!(bad_ver);
        fs::write(&path, serde_json::to_vec(&v_enc).unwrap()).unwrap();
        assert!(Wallet::load_encrypted(&path, pass).is_err());
    }

    // 4. Adversarial KDF / AEAD envelope field mutations must all fail with DecryptionFailed!
    let base_enc: serde_json::Value = serde_json::from_str(&enc_text).unwrap();
    let mutations: Vec<(&str, serde_json::Value)> = vec![
        ("kdf", serde_json::json!("scrypt")),
        ("kdf_m_cost", serde_json::json!(0)),
        ("kdf_t_cost", serde_json::json!(0)),
        ("kdf_t_cost", serde_json::json!(101)),
        ("kdf_p_cost", serde_json::json!(0)),
        ("kdf_p_cost", serde_json::json!(17)),
        ("salt_hex", serde_json::json!("aa".repeat(8))), // truncated 8-byte salt
        ("salt_hex", serde_json::json!("ff".repeat(16))), // tampered salt (AAD mismatch)
        ("nonce_hex", serde_json::json!("bb".repeat(8))), // truncated 8-byte nonce
        ("ciphertext_hex", serde_json::json!("")),       // empty ciphertext
        ("ciphertext_hex", serde_json::json!("zz".repeat(32))), // invalid hex
    ];
    for (field, val) in mutations {
        let mut mutated = base_enc.clone();
        mutated[field] = val;
        fs::write(&path, serde_json::to_vec(&mutated).unwrap()).unwrap();
        assert!(
            matches!(
                Wallet::load_encrypted(&path, pass),
                Err(WalletError::DecryptionFailed)
            ),
            "mutated {field} must fail with DecryptionFailed"
        );
    }

    // 5. Corrupt `master_seed_hex` (wrong length or non-hex) rejected on load.
    for bad_seed in ["aa".repeat(32), "aa".repeat(65), "not-hex!".to_string()] {
        let mut bad_w = w.clone();
        bad_w.master_seed_hex = Some(bad_seed);
        bad_w.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());
    }

    // 6. Non-canonical parity (`next_receive_index` odd, `next_change_index` even) normalized on load.
    let mut odd_recv = w.clone();
    odd_recv.next_receive_index = 5; // odd -> normalized to 6
    odd_recv.next_change_index = 4; // even -> normalized to 5
    odd_recv.save(&path).unwrap();
    let normalized = Wallet::load(&path, None).unwrap();
    assert_eq!(normalized.next_receive_index, 6);
    assert_eq!(normalized.next_change_index, 5);
    assert_eq!(normalized.next_index, 6);

    let _ = fs::remove_file(&path);
}

// ===========================================================================
// 4. HD Key Derivation, Gap Limit & Deep Recovery (`wallet_keypool.py`, `wallet_backup.py`)
// ===========================================================================

#[test]
fn hd_deep_address_recovery_gap_limit_boundaries_and_mnemonic_validation() {
    // 1. BIP-39 mnemonic edge cases: 12-word valid, leading/trailing whitespace valid,
    //    bad checksum / wrong count / unknown word / empty rejected.
    let valid_12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert!(Wallet::from_mnemonic(valid_12, 1).is_ok());
    assert!(Wallet::from_mnemonic(&format!("  \n {valid_12} \t "), 1).is_ok());
    // Flip last checksum word -> invalid checksum
    let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert!(matches!(
        Wallet::from_mnemonic(bad_checksum, 1),
        Err(WalletError::InvalidMnemonic(_))
    ));
    assert!(matches!(
        Wallet::from_mnemonic("", 1),
        Err(WalletError::InvalidMnemonic(_))
    ));
    assert!(matches!(
        Wallet::from_mnemonic("abandon abandon abandon", 1),
        Err(WalletError::InvalidMnemonic(_))
    ));

    // 2. Deep HD address usage across both even (receive) and odd (change) chains,
    //    testing the exact `gap_limit` boundary!
    let (orig, phrase) = Wallet::create_new();
    let mut utxos: HashMap<OutPoint, Utxo> = HashMap::new();

    // Place live UTXOs on even receive indices: 0, 12 (gap=5), 24 (gap=5), 36 (gap=5),
    // and one beyond gap_limit=6 at index 50 (6 consecutive unused: 38,40,42,44,46,48!).
    // Place live UTXOs on odd change indices: 1, 11 (gap=4), 23 (gap=5).
    let even_within_gap = [0u32, 12, 24, 36];
    let even_beyond_gap = 50u32;
    let odd_used = [1u32, 11, 23];

    let mut op_h = 1u64;
    for &idx in even_within_gap.iter().chain(&odd_used) {
        let h = orig.derive_key_at(idx).unwrap().addr_hash().unwrap();
        utxos.insert(make_op(op_h, 0, 0), make_utxo(h, 10_000_000, op_h as u8));
        op_h += 1;
    }
    let beyond_hash = orig
        .derive_key_at(even_beyond_gap)
        .unwrap()
        .addr_hash()
        .unwrap();
    utxos.insert(make_op(op_h, 0, 0), make_utxo(beyond_hash, 50_000_000, 99));

    // Recover starting with `gap_limit = 0` initial keys, then rescan with `gap_limit = 6`:
    // MUST discover all 4 even indices (0,12,24,36) and all 3 odd indices (1,11,23) = 70,000,000,
    // and STOP right before index 50 (which sits behind 6 consecutive unused evens 38..=48)!
    let mut rec_gap6 =
        Wallet::from_mnemonic(&phrase, 0).expect("from_mnemonic with 0 initial keys");
    assert_eq!(rec_gap6.keys.len(), 0);
    let sum6 = rec_gap6.rescan_utxos(&utxos, 6).expect("rescan gap=6");
    assert_eq!(sum6.matched_utxos, 7);
    assert_eq!(sum6.total_balance, 70_000_000);
    assert_eq!(sum6.highest_used_index, Some(36));
    assert_eq!(rec_gap6.next_receive_index, 38);
    assert_eq!(rec_gap6.next_change_index, 25);

    // Rescan with `gap_limit = 7` crosses the 6-unused gap (38..=48) and recovers index 50 (+50,000,000)!
    let sum7 = rec_gap6.rescan_utxos(&utxos, 7).expect("rescan gap=7");
    assert_eq!(sum7.matched_utxos, 8);
    assert_eq!(sum7.total_balance, 120_000_000);
    assert_eq!(sum7.highest_used_index, Some(50));
    assert_eq!(rec_gap6.next_receive_index, 52);
    assert_eq!(rec_gap6.next_change_index, 25);

    // Alternatively, with `gap_limit = 6` + `rescan_with_seen_query` marking spent intermediate
    // index 42 as ever-seen, index 50 IS recovered even at gap_limit = 6!
    let seen_bridge = orig.derive_key_at(42).unwrap().addr_hash().unwrap();
    let mut rec_seen = Wallet::from_mnemonic(&phrase, 0).unwrap();
    let sum_seen = rec_seen
        .rescan_with_seen_query(
            6,
            |batch| {
                let set: HashSet<Hash32> = batch.iter().copied().collect();
                Ok(utxos
                    .iter()
                    .filter(|(_, u)| set.contains(&u.output.addr_hash))
                    .map(|(op, u)| (*op, u.clone()))
                    .collect())
            },
            |batch| {
                Ok(batch
                    .iter()
                    .copied()
                    .filter(|h| *h == seen_bridge)
                    .collect())
            },
        )
        .unwrap();
    assert_eq!(sum_seen.matched_utxos, 8);
    assert_eq!(sum_seen.total_balance, 120_000_000);

    // 3. Sparse pre-existing keys (e.g. key at index 0 + key at index 20, missing 2..18)
    //    plus a legacy non-HD key (`index: None`) all coexist cleanly and are recovered!
    let mut sparse = Wallet::from_mnemonic(&phrase, 1).unwrap();
    sparse.keys.push(orig.derive_key_at(20).unwrap());
    let (legacy_pk, legacy_sk) = scruple::crypto::generate_keypair();
    let legacy_hash = address_hash_from_pubkey(&legacy_pk);
    sparse.keys.push(KeyRecord {
        index: None,
        address: format_address(ADDR_VERSION_SQISIGN_L1, &legacy_hash),
        addr_hash_hex: hex::encode(legacy_hash),
        pubkey_hex: hex::encode(legacy_pk),
        secret_key_hex: hex::encode(legacy_sk),
    });
    let mut sparse_utxos = HashMap::new();
    let h20 = orig.derive_key_at(20).unwrap().addr_hash().unwrap();
    sparse_utxos.insert(make_op(10, 0, 0), make_utxo(h20, 15_000_000, 10));
    sparse_utxos.insert(make_op(11, 0, 0), make_utxo(legacy_hash, 5_000_000, 11));
    let sum_sparse = sparse.rescan_utxos(&sparse_utxos, 2).unwrap();
    assert_eq!(sum_sparse.matched_utxos, 2);
    assert_eq!(sum_sparse.total_balance, 20_000_000);
    assert_eq!(sparse.next_receive_index, 22);
    // Keys must be sorted cleanly: HD keys by ascending index first, legacy (`None`) last.
    assert!(sparse.keys.last().unwrap().index.is_none());
}

// ===========================================================================
// 5. Multisig & Crypto Edge Cases (`wallet_multisig_descriptor_psbt.py`)
// ===========================================================================

#[test]
fn multisig_threshold_boundaries_1of1_15of15_and_oversigned_partial_tx() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let burn = [0xeeu8; 32];
    let recipient = [0x55u8; 32];

    // Generate 16 distinct cosigner wallets (15 for MAX_MULTISIG_KEYS + 1 for N+1 boundary).
    let wallets: Vec<Wallet> = (0..=MAX_MULTISIG_KEYS)
        .map(|_| Wallet::create_new().0)
        .collect();
    let pks: Vec<[u8; PK_LEN]> = wallets
        .iter()
        .map(|w| w.keys[0].pubkey_bytes().unwrap())
        .collect();

    // 1. Threshold & key-count boundary rejections: 0-of-1, 1-of-0, 2-of-1, 16-of-16, 1-of-16, duplicates.
    assert!(MultisigDescriptor::new(0, vec![pks[0]]).is_err());
    assert!(MultisigDescriptor::new(1, vec![]).is_err());
    assert!(MultisigDescriptor::new(2, vec![pks[0]]).is_err());
    assert!(MultisigDescriptor::new(16, pks.clone()).is_err());
    assert!(MultisigDescriptor::new(1, pks.clone()).is_err());
    assert!(MultisigDescriptor::new(2, vec![pks[0], pks[0], pks[1]]).is_err());
    assert!(matches!(
        multisig_address_hash(0, &[pks[0]]),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    assert!(matches!(
        multisig_address_hash(2, &[pks[0]]),
        Err(CryptoError::InvalidMultisigParams(_))
    ));

    // 2. 1-of-1 multisig: domain-separated from v1 single-sig, mined & spent cleanly on-chain!
    let desc_1of1 = MultisigDescriptor::new(1, vec![pks[0]]).expect("valid 1-of-1");
    let h_1of1 = desc_1of1.addr_hash().unwrap();
    assert_ne!(h_1of1, wallets[0].keys[0].addr_hash().unwrap());

    // 3. 15-of-15 (MAX_MULTISIG_KEYS) multisig: reverse input order still yields canonical sorted descriptor!
    let mut pks_15_rev = pks[..MAX_MULTISIG_KEYS].to_vec();
    pks_15_rev.reverse();
    let desc_15of15 = MultisigDescriptor::new(MAX_MULTISIG_KEYS as u8, pks_15_rev)
        .expect("valid 15-of-15 multisig");
    assert_eq!(
        desc_15of15.auth_encoded_len(),
        4 + 15 * PK_LEN + 15 * (1 + SIG_LEN)
    );
    let h_15of15 = desc_15of15.addr_hash().unwrap();

    // 4. 2-of-3 multisig for over-signed (3-of-3 collected) determinism check.
    let desc_2of3 = MultisigDescriptor::new(2, vec![pks[2], pks[0], pks[1]]).unwrap();
    let h_2of3 = desc_2of3.addr_hash().unwrap();

    // Mine mature coinbases to all 3 vaults.
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, h_1of1, &mut pow)
        .unwrap();
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, h_15of15, &mut pow)
        .unwrap();
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, h_2of3, &mut pow)
        .unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    // Spend 1-of-1 vault on-chain.
    let u_1of1 = chain.utxos_for_addresses(&[h_1of1]);
    let mut p_1of1 = PartialTx::propose(
        desc_1of1,
        &u_1of1,
        ADDR_VERSION_SQISIGN_L1,
        recipient,
        50_000_000,
        10_000,
    )
    .unwrap();
    assert_eq!(p_1of1.sign_with_wallet(&wallets[0]).unwrap(), 1);
    let tx_1of1 = p_1of1.finalize().unwrap();
    chain
        .add_to_mempool(tx_1of1)
        .expect("mempool accept 1-of-1 multisig");

    // Spend 15-of-15 vault on-chain: 14 signatures must fail finalize, 15th succeeds!
    let u_15of15 = chain.utxos_for_addresses(&[h_15of15]);
    let (mut p_15of15, prev_15) = PartialTx::propose_with_fee_rate(
        desc_15of15,
        &u_15of15,
        ADDR_VERSION_SQISIGN_L1,
        recipient,
        Some(40_000_000),
        1,
        None,
        false,
    )
    .unwrap();
    for w in &wallets[..14] {
        assert_eq!(p_15of15.sign_with_wallet(w).unwrap(), 1);
    }
    assert!(p_15of15.finalize().is_err(), "14-of-15 must fail finalize");
    assert_eq!(p_15of15.sign_with_wallet(&wallets[14]).unwrap(), 1);
    let tx_15of15 = p_15of15.finalize().expect("15-of-15 finalizes cleanly");
    assert_eq!(tx_15of15.to_bytes().len(), prev_15.exact_bytes);
    assert_eq!(
        Transaction::from_bytes(&tx_15of15.to_bytes()).unwrap(),
        tx_15of15
    );
    chain
        .add_to_mempool(tx_15of15)
        .expect("mempool accept 15-of-15 multisig");

    // Over-signed 2-of-3 vault (all 3 cosigners sign) -> finalize deterministically emits ONLY 2 sigs
    // (lowest signer indices 0 and 1) and is accepted by consensus!
    let u_2of3 = chain.utxos_for_addresses(&[h_2of3]);
    let mut p_2of3 = PartialTx::propose(
        desc_2of3,
        &u_2of3,
        ADDR_VERSION_SQISIGN_L1,
        recipient,
        30_000_000,
        10_000,
    )
    .unwrap();
    for w in &wallets[..3] {
        assert_eq!(p_2of3.sign_with_wallet(w).unwrap(), 1);
    }
    let tx_2of3 = p_2of3
        .finalize()
        .expect("over-signed 2-of-3 finalizes to exactly 2 sigs");
    match &tx_2of3.auth[0] {
        TxAuth::Multisig {
            threshold, sigs, ..
        } => {
            assert_eq!(*threshold, 2);
            assert_eq!(sigs.len(), 2);
            assert_eq!(sigs[0].0, 0);
            assert_eq!(sigs[1].0, 1);
        }
        other => panic!("expected Multisig auth, got {other:?}"),
    }
    chain.add_to_mempool(tx_2of3).unwrap();

    // Confirm all 3 multisig transactions in one block!
    let (blk, _, _) = chain.mine_one_block(burn, &mut pow).unwrap();
    assert_eq!(blk.transactions.len(), 4);
}

#[test]
fn multisig_two_distinct_vaults_partial_sig_reuse_and_reorg_sighash_binding() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let burn = [0xeeu8; 32];
    let recipient = [0x77u8; 32];

    let (w1, _) = Wallet::create_new();
    let (w2, _) = Wallet::create_new();
    let (w3, _) = Wallet::create_new();
    let (w4, _) = Wallet::create_new();

    // Vault A: 2-of-3 {w1, w2, w3}; Vault B: 2-of-2 {w1, w4} (w1 participates in BOTH vaults!).
    let desc_a = MultisigDescriptor::new(
        2,
        vec![
            w1.keys[0].pubkey_bytes().unwrap(),
            w2.keys[0].pubkey_bytes().unwrap(),
            w3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let desc_b = MultisigDescriptor::new(
        2,
        vec![
            w1.keys[0].pubkey_bytes().unwrap(),
            w4.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let hash_a = desc_a.addr_hash().unwrap();
    let hash_b = desc_b.addr_hash().unwrap();

    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, hash_a, &mut pow)
        .unwrap();
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, hash_b, &mut pow)
        .unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    let u_a = chain.utxos_for_addresses(&[hash_a])[0].clone();
    let u_b = chain.utxos_for_addresses(&[hash_b])[0].clone();

    // 1. Missing descriptor for Vault B must be rejected by `PartialTx::new_custom`.
    assert!(PartialTx::new_custom(
        &[u_a.clone(), u_b.clone()],
        vec![Output::new_v1(recipient, 199_900_000)],
        vec![desc_a.clone()],
    )
    .is_err());

    // 2. Build a single tx spending BOTH Vault A and Vault B simultaneously!
    let mut partial = PartialTx::new_custom(
        &[u_a.clone(), u_b.clone()],
        vec![Output::new_v1(recipient, 199_900_000)],
        vec![desc_a.clone(), desc_b.clone()],
    )
    .expect("two-vault multisig PartialTx");

    // Overlapping cosigner w1 signs BOTH Vault A and Vault B in one call (returns 2)!
    assert_eq!(partial.sign_with_wallet(&w1).unwrap(), 2);
    let prog_after_w1 = partial.signature_progress().unwrap();
    assert_eq!(prog_after_w1.len(), 2);
    assert!(prog_after_w1
        .iter()
        .all(|(_, have, need)| *have == 1 && *need == 2));

    assert_eq!(partial.sign_with_wallet(&w3).unwrap(), 1);
    assert!(partial.finalize().is_err(), "Vault B still needs w4");
    assert_eq!(partial.sign_with_wallet(&w4).unwrap(), 1);

    let final_tx = partial.finalize().expect("finalize two-vault multisig tx");
    assert_eq!(final_tx.auth.len(), 2);
    assert!(
        final_tx.auth[0].addr_hash() < final_tx.auth[1].addr_hash(),
        "two v2 auth entries must be strictly ascending by addr_hash"
    );
    chain
        .add_to_mempool(final_tx)
        .expect("mempool accept two-vault multisig tx");
    chain.mine_one_block(burn, &mut pow).unwrap();

    // 3. Partial signature replay/reuse & reorg-safe sighash binding checks:
    //    Create two PartialTxs spending the EXACT SAME positional OutPoint (1,0,0),
    //    differing ONLY in `utxo.txid` (simulating a chain reorg replacing the creating tx!).
    let mut u_a_reorged = u_a.clone();
    u_a_reorged.1.txid[0] ^= 0xff;

    let mut p_orig = PartialTx::new_custom(
        std::slice::from_ref(&u_a),
        vec![Output::new_v1(recipient, 99_900_000)],
        vec![desc_a.clone()],
    )
    .unwrap();
    let mut p_reorg = PartialTx::new_custom(
        &[u_a_reorged],
        vec![Output::new_v1(recipient, 99_900_000)],
        vec![desc_a.clone()],
    )
    .unwrap();
    assert_eq!(
        p_orig.txid(),
        p_reorg.txid(),
        "identical unsigned bodies have identical txid"
    );
    assert_ne!(
        p_orig.sighash().unwrap(),
        p_reorg.sighash().unwrap(),
        "different spent UTXO txid MUST yield distinct reorg-safe sighash"
    );

    assert_eq!(p_orig.sign_with_wallet(&w1).unwrap(), 1);
    assert_eq!(p_orig.sign_with_wallet(&w2).unwrap(), 1);

    // `merge_signatures` MUST reject merging across different sighashes even when txid matches!
    assert!(p_reorg.merge_signatures(&p_orig).is_err());

    // Manually copying valid signatures from p_orig into p_reorg MUST yield 0 valid sigs & fail finalize!
    p_reorg.signatures = p_orig.signatures.clone();
    let prog_reorg = p_reorg.signature_progress().unwrap();
    assert_eq!(prog_reorg[0].1, 0);
    assert!(p_reorg.finalize().is_err());

    // Also test replaying a valid PartialSig into a tx with a slightly different recipient/amount.
    let mut p_diff_amt = PartialTx::new_custom(
        std::slice::from_ref(&u_a),
        vec![Output::new_v1(recipient, 99_800_000)],
        vec![desc_a.clone()],
    )
    .unwrap();
    p_diff_amt.signatures = p_orig.signatures.clone();
    assert_eq!(p_diff_amt.signature_progress().unwrap()[0].1, 0);
    assert!(p_diff_amt.finalize().is_err());

    // 4. Unsorted/duplicate pubkeys or threshold=0 inside deserialized `PartialTx` JSON rejected on load.
    let path = temp_wallet_path("bad_multisig_partial");
    let mut bad_json: serde_json::Value = serde_json::to_value(&p_orig).unwrap();
    bad_json["multisig_descriptors"][0]["pubkeys"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    fs::write(&path, serde_json::to_vec_pretty(&bad_json).unwrap()).unwrap();
    assert!(PartialTx::load(&path).is_err());

    let mut zero_thresh_json: serde_json::Value = serde_json::to_value(&p_orig).unwrap();
    zero_thresh_json["multisig_descriptors"][0]["threshold"] = serde_json::json!(0);
    fs::write(&path, serde_json::to_vec_pretty(&zero_thresh_json).unwrap()).unwrap();
    assert!(PartialTx::load(&path).is_err());

    // Duplicate valid signature from the SAME cosigner (w1 pasted twice) is rejected outright by
    // PartialTx::validate() (SEC-08), preventing duplicate-entry verification amplification or quorum spoofing.
    let mut dup_sig_tx = PartialTx::new_custom(
        &[u_a],
        vec![Output::new_v1(recipient, 99_900_000)],
        vec![desc_a],
    )
    .unwrap();
    assert_eq!(dup_sig_tx.sign_with_wallet(&w1).unwrap(), 1);
    let sig_w1: PartialSig = dup_sig_tx.signatures[0].clone();
    dup_sig_tx.signatures.push(sig_w1);
    assert!(dup_sig_tx.validate().is_err());
    assert!(dup_sig_tx.signature_progress().is_err());
    assert!(dup_sig_tx.finalize().is_err());

    let _ = fs::remove_file(&path);
}

#[test]
fn crypto_bech32m_bip350_vs_bip173_multisig_addresses_and_label_normalization() {
    let hash = [0x5au8; 32];

    // 1. Construct a BIP-173 Bech32 (const = 1) checksummed string for the exact same HRP + payload
    //    and confirm Scruple's BIP-350 Bech32m parser REJECTS it!
    fn bech32_polymod(values: &[u8]) -> u32 {
        const GEN: [u32; 5] = [
            0x3b6a_57b2,
            0x2650_8e6d,
            0x1ea1_19fa,
            0x3d42_33dd,
            0x2a14_62b3,
        ];
        let mut chk: u32 = 1;
        for &v in values {
            let top = chk >> 25;
            chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
            for (i, &g) in GEN.iter().enumerate() {
                if ((top >> i) & 1) != 0 {
                    chk ^= g;
                }
            }
        }
        chk
    }
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let valid_b32m = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &hash);
    let sep = valid_b32m.rfind('1').unwrap();
    let hrp = &valid_b32m[..sep];
    let payload_vals: Vec<u8> = valid_b32m[sep + 1..valid_b32m.len() - 6]
        .bytes()
        .map(|b| CHARSET.iter().position(|&c| c == b).unwrap() as u8)
        .collect();
    let mut hrp_exp = Vec::new();
    for b in hrp.bytes() {
        hrp_exp.push(b >> 5);
    }
    hrp_exp.push(0);
    for b in hrp.bytes() {
        hrp_exp.push(b & 31);
    }
    let mut vals = hrp_exp;
    vals.extend_from_slice(&payload_vals);
    vals.extend_from_slice(&[0u8; 6]);
    let bip173_polymod = bech32_polymod(&vals) ^ 1u32; // BIP-173 constant = 1 (NOT 0x2bc830a3!)
    let mut bip173_addr = format!("{hrp}1");
    for d in payload_vals {
        bip173_addr.push(CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let c = ((bip173_polymod >> (5 * (5 - i))) & 31) as u8;
        bip173_addr.push(CHARSET[c as usize] as char);
    }
    assert!(
        parse_address(&bip173_addr).is_err(),
        "BIP-173 Bech32 checksum must be rejected by BIP-350 Bech32m parser"
    );

    // 2. Multisig v2 Bech32m addresses across all 3 networks, invalid chars, and cross-network rejection.
    for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        let ms_b32 = format_address_bech32m(net, ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash);
        assert_eq!(
            parse_address_with_network(&ms_b32).unwrap(),
            (Some(net), ADDR_VERSION_MULTISIG_SQISIGN_L1, hash)
        );
        assert_eq!(
            parse_address_for_network(&ms_b32, net).unwrap(),
            (ADDR_VERSION_MULTISIG_SQISIGN_L1, hash, false)
        );
        // Replacing a character with invalid Bech32 chars ('b', 'i', 'o', '1') must fail.
        for bad_ch in ['b', 'i', 'o'] {
            let mut bad = ms_b32.clone().into_bytes();
            let mid = bad.len() / 2;
            bad[mid] = bad_ch as u8;
            assert!(parse_address(&String::from_utf8(bad).unwrap()).is_err());
        }
    }

    // 3. Wallet label normalization works case-insensitively for both Bech32m and legacy addresses.
    let (mut w, _) = Wallet::create_new();
    let upper_b32 = valid_b32m.to_ascii_uppercase();
    w.set_label(&upper_b32, "Cold Multisig");
    assert_eq!(w.get_label(&valid_b32m), Some("Cold Multisig"));
    assert_eq!(w.get_label(&upper_b32), Some("Cold Multisig"));
    assert_eq!(
        w.remove_label(&valid_b32m).as_deref(),
        Some("Cold Multisig")
    );
    assert_eq!(w.get_label(&upper_b32), None);

    // 4. Sign & verify sanity: wrong pubkey or empty secret key fails cleanly without panicking.
    let (pk_a, sk_a) = scruple::crypto::generate_keypair();
    let (pk_b, _sk_b) = scruple::crypto::generate_keypair();
    let msg = b"scruple-crypto-domain-check";
    let sig = sign_message(&sk_a, msg).unwrap();
    assert!(verify_signature(&pk_a, msg, &sig).is_ok());
    assert!(verify_signature(&pk_b, msg, &sig).is_err());
    assert!(sign_message(&[], msg).is_err());
}
