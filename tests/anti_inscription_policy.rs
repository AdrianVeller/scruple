//! Integration tests for non-consensus anti-inscription mempool/relay policy:
//!
//! - Unused `TxAuth::Multisig` cosigner pubkeys stuffed with arbitrary JPEG/text bytes are rejected
//!   by `add_to_mempool` and `add_rbf_bump`, while remaining consensus-valid if mined into a block
//!   (zero fork).
//! - Genuine M-of-N multisig transactions (including `1-of-3` with non-signing genuine cosigners)
//!   remain fully accepted by mempool and mining.
//! - Standard transactions are capped at `MAX_STANDARD_TX_OUTPUTS` (64) in mempool/RBF/wallet while
//!   consensus still accepts up to `MAX_TX_IO` (1,024) outputs in mined blocks (zero fork).

use scruple::chain::{ChainError, ChainState};
use scruple::crypto::{
    generate_keypair_from_seed, multisig_address_hash, sign_message, Hash32, PK_LEN,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, DUST_FLOOR,
    MAX_MULTISIG_KEYS, MAX_STANDARD_TX_OUTPUTS, MIN_RELAY_FEE_PER_BYTE,
};
use scruple::pow::RandomXEngine;
use scruple::types::{Block, Output, Transaction, TxAuth, TxBump};
use scruple::wallet::Wallet;

fn devnet_params() -> NetworkParams {
    NetworkParams::for_network(Network::Devnet)
}

fn make_fake_data_pubkey(seq: u8, payload: &[u8]) -> [u8; PK_LEN] {
    let mut pk = [0u8; PK_LEN];
    pk[0] = seq;
    let copy_len = payload.len().min(39);
    pk[1..1 + copy_len].copy_from_slice(&payload[..copy_len]);
    // Keep MSBs of both 41-byte Fp coordinates zero so raw `PublicKey::from_bytes` would accept it.
    pk[40] = 0x00;
    pk[81] = 0x00;
    pk[82] = seq;
    pk
}

fn mine_custom_block(
    chain: &mut ChainState,
    reward_addr: Hash32,
    extra_txs: Vec<Transaction>,
    pow: &mut RandomXEngine,
) -> Block {
    let (mut block, seed, height) = chain.build_block_template(reward_addr);
    let mut total_fees: u64 = 0;
    for tx in &extra_txs {
        let mut total_in: u64 = 0;
        for op in &tx.inputs {
            total_in += chain.get_utxo(op).expect("input utxo exists").output.amount;
        }
        let total_out: u64 = tx.outputs.iter().map(|o| o.amount).sum();
        total_fees += total_in - total_out;
    }
    block.transactions[0] = Transaction::new_coinbase(
        height,
        reward_addr,
        scruple::params::BLOCK_REWARD + total_fees,
    );
    block.transactions.extend(extra_txs);
    block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
    while !pow.verify_header(seed, &block.header).unwrap() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    block
}

#[test]
fn fake_multisig_cosigner_inscription_blocked_in_mempool_but_consensus_compatible() {
    let params = devnet_params();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let (miner, _) = Wallet::create_new();
    let miner_addr = miner.keys[0].addr_hash().unwrap();

    // Build a 1-of-15 multisig address: 1 genuine SQIsign key + 14 fake JPEG/text chunks.
    let (real_pk, real_sk) = generate_keypair_from_seed([0x42u8; 32]);
    let mut pubkeys: Vec<[u8; PK_LEN]> = Vec::with_capacity(MAX_MULTISIG_KEYS);
    pubkeys.push(real_pk);
    let mut seq = 1u8;
    while pubkeys.len() < MAX_MULTISIG_KEYS {
        if seq == real_pk[0] {
            seq = seq.wrapping_add(1);
            continue;
        }
        pubkeys.push(make_fake_data_pubkey(
            seq,
            b"\xff\xd8\xff\xe0\x00\x10JFIF-fake-jpg-payload",
        ));
        seq = seq.wrapping_add(1);
    }
    pubkeys.sort();
    let real_idx = pubkeys
        .iter()
        .position(|pk| pk == &real_pk)
        .expect("real pk present") as u8;

    let vault_hash = multisig_address_hash(1, &pubkeys).expect("valid v2 vault hash");

    // Mine a coinbase directly to the 1-of-15 vault and mature it.
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    for _ in 0..params.coinbase_maturity {
        chain.mine_one_block(miner_addr, &mut pow).unwrap();
    }

    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 1);
    let (op, utxo) = vault_utxos[0].clone();

    // Construct a consensus-valid 1-of-15 spend carrying 14 fake data slots.
    let fee = 10_000;
    let mut tx = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs: vec![Output::new_v1(miner_addr, utxo.output.amount - fee)],
        auth: Vec::new(),
    };
    let sighash = tx.sighash(&[utxo]);
    let sig = sign_message(&real_sk, &sighash).unwrap();
    tx.auth
        .push(TxAuth::multisig(1, pubkeys, vec![(real_idx, sig)]));

    // 0. Non-signing cosigner curve policy MUST run before `verify_tx_sigs` so an attacker
    //    cannot pack many valid SQIsign signatures alongside one invalid cosigner pubkey to
    //    amplify CPU load with zero ban score (BBH-2026-1-000181). Replays hit the bounded
    //    rejected non-standard cache in `preflight_mempool_tx` with zero crypto work.
    let mut forged_tx = tx.clone();
    if let TxAuth::Multisig { ref mut sigs, .. } = forged_tx.auth[0] {
        sigs[0].1[0] ^= 0xff;
    }
    let forged_err = chain
        .add_to_mempool(forged_tx)
        .expect_err("fake-pubkey multisig must be rejected before signature verification");
    match forged_err {
        ChainError::InvalidTx(msg) => assert!(
            msg.starts_with("non-standard tx:") && msg.contains("invalid SQIsign curve"),
            "expected non-standard curve rejection before signature check, got: {msg}"
        ),
        other => panic!("expected InvalidTx(non-standard tx: ...), got {other:?}"),
    }

    // 1. Standard mempool admission MUST reject the fake cosigner pubkeys as non-standard.
    let err = chain
        .add_to_mempool(tx.clone())
        .expect_err("1-of-15 fake-pubkey inscription must be rejected by mempool");
    match err {
        ChainError::InvalidTx(msg) => assert!(
            msg.starts_with("non-standard tx:") && msg.contains("invalid SQIsign curve"),
            "unexpected error message: {msg}"
        ),
        other => panic!("expected InvalidTx(non-standard tx: ...), got {other:?}"),
    }
    assert!(!chain.mempool_contains(&tx.txid()));

    // 2. RBF bump path MUST also reject it.
    let rbf_err = chain
        .add_rbf_bump(TxBump {
            tx: tx.clone(),
            shrink_proofs: Vec::new(),
        })
        .expect_err("RBF bump must also reject fake-pubkey multisig");
    assert!(matches!(rbf_err, ChainError::InvalidTx(ref m) if m.starts_with("non-standard tx:")));

    // 3. Zero-fork proof: a mined block containing this consensus-valid tx MUST still be accepted.
    let block = mine_custom_block(&mut chain, miner_addr, vec![tx.clone()], &mut pow);
    let (_h, became_tip) = chain
        .add_block(block, &mut pow)
        .expect("consensus-valid non-standard tx in a mined block must still be accepted");
    assert!(became_tip);
    assert!(chain.get_utxo(&op).is_none(), "vault UTXO spent on-chain");
}

#[test]
fn genuine_1of3_multisig_with_non_signing_cosigners_is_accepted_in_mempool() {
    let params = devnet_params();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let (miner, _) = Wallet::create_new();
    let miner_addr = miner.keys[0].addr_hash().unwrap();

    let (pk1, sk1) = generate_keypair_from_seed([0x11u8; 32]);
    let (pk2, _sk2) = generate_keypair_from_seed([0x22u8; 32]);
    let (pk3, _sk3) = generate_keypair_from_seed([0x33u8; 32]);
    let mut pubkeys = vec![pk1, pk2, pk3];
    pubkeys.sort();
    let idx1 = pubkeys.iter().position(|pk| pk == &pk1).unwrap() as u8;

    let vault_hash = multisig_address_hash(1, &pubkeys).unwrap();
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    for _ in 0..params.coinbase_maturity {
        chain.mine_one_block(miner_addr, &mut pow).unwrap();
    }

    let (op, utxo) = chain.utxos_for_addresses(&[vault_hash])[0].clone();
    let fee = 5_000;
    let mut tx = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs: vec![Output::new_v1(miner_addr, utxo.output.amount - fee)],
        auth: Vec::new(),
    };
    let sighash = tx.sighash(&[utxo]);
    let sig = sign_message(&sk1, &sighash).unwrap();
    tx.auth
        .push(TxAuth::multisig(1, pubkeys, vec![(idx1, sig)]));

    let (txid, admitted_fee) = chain
        .add_to_mempool(tx)
        .expect("genuine 1-of-3 multisig with 2 non-signing real cosigners must pass");
    assert_eq!(admitted_fee, fee);
    assert!(chain.mempool_contains(&txid));
}

#[test]
fn standard_output_cap_blocks_excess_outputs_in_mempool_rbf_and_wallet_without_fork() {
    let params = devnet_params();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let (mut sender, _) = Wallet::create_new();
    let sender_addr = sender.keys[0].addr_hash().unwrap();

    for _ in 0..(params.coinbase_maturity + 2) {
        chain.mine_one_block(sender_addr, &mut pow).unwrap();
    }

    let spendable = chain.utxos_for_addresses(&[sender_addr]);
    assert!(spendable.len() >= 2);
    let (op1, utxo1) = spendable[0].clone();
    let (op2, utxo2) = spendable[1].clone();

    // Helper to sign a single-input v1 tx with `n` distinct >= DUST_FLOOR outputs.
    let build_n_output_tx =
        |w: &Wallet, op: scruple::types::OutPoint, utxo: scruple::types::Utxo, n: usize| {
            let mut outputs = Vec::with_capacity(n);
            for i in 0..n {
                let mut h = [0u8; 32];
                h[0] = (i >> 8) as u8;
                h[1] = (i & 0xff) as u8;
                h[2] = 0xAA;
                outputs.push(Output::new_v1(h, DUST_FLOOR));
            }
            outputs.sort();
            // Leave plenty of fee (> 1 grain/B) by not taking change back.
            let mut tx = Transaction {
                coinbase_height: None,
                inputs: vec![op],
                outputs,
                auth: Vec::new(),
            };
            let sighash = tx.sighash(std::slice::from_ref(&utxo));
            let rec = &w.keys[0];
            let pk = rec.pubkey_bytes().unwrap();
            let sig = sign_message(&rec.secret_key_bytes().unwrap(), &sighash).unwrap();
            tx.auth.push(TxAuth::single_sig(pk, sig));
            tx
        };

    // 1. Exactly MAX_STANDARD_TX_OUTPUTS (64) outputs MUST be accepted in mempool.
    let tx_64 = build_n_output_tx(&sender, op1, utxo1.clone(), MAX_STANDARD_TX_OUTPUTS);
    let (tx64_id, _) = chain
        .add_to_mempool(tx_64)
        .expect("64 outputs must be accepted by standard mempool policy");
    assert!(chain.mempool_contains(&tx64_id));

    // 2. MAX_STANDARD_TX_OUTPUTS + 1 (65) outputs MUST be rejected by mempool as non-standard.
    let tx_65 = build_n_output_tx(&sender, op2, utxo2, MAX_STANDARD_TX_OUTPUTS + 1);
    let err = chain
        .add_to_mempool(tx_65.clone())
        .expect_err("65 outputs must be rejected by mempool policy");
    match err {
        ChainError::InvalidTx(msg) => assert!(
            msg.starts_with("non-standard tx:") && msg.contains("output count"),
            "unexpected error: {msg}"
        ),
        other => panic!("expected InvalidTx(non-standard tx: ...), got {other:?}"),
    }
    assert!(!chain.mempool_contains(&tx_65.txid()));

    // 2b. An RBF bump attempting to replace `tx_64` with a 65-output tx MUST also be rejected,
    //     leaving `tx_64` intact in the mempool.
    let tx_65_rbf = build_n_output_tx(&sender, op1, utxo1, MAX_STANDARD_TX_OUTPUTS + 1);
    let rbf_err = chain
        .add_rbf_bump(TxBump {
            tx: tx_65_rbf,
            shrink_proofs: Vec::new(),
        })
        .expect_err("RBF bump with 65 outputs must be rejected by mempool policy");
    assert!(matches!(rbf_err, ChainError::InvalidTx(ref m) if m.starts_with("non-standard tx:")));
    assert!(chain.mempool_contains(&tx64_id));

    // 3. Wallet batch builder MUST also refuse > MAX_STANDARD_TX_OUTPUTS recipients.
    let recipients_65: Vec<(u8, Hash32, u64)> = (0..=(MAX_STANDARD_TX_OUTPUTS))
        .map(|i| {
            let mut h = [0u8; 32];
            h[0] = (i & 0xff) as u8;
            (ADDR_VERSION_SQISIGN_L1, h, DUST_FLOOR)
        })
        .collect();
    let wallet_err = sender
        .build_and_sign_multi_recipient_tx(
            &spendable,
            None,
            &recipients_65,
            MIN_RELAY_FEE_PER_BYTE,
            None,
            |_| false,
        )
        .expect_err("wallet must refuse > MAX_STANDARD_TX_OUTPUTS batch recipients");
    assert!(
        wallet_err.to_string().contains("recipient count"),
        "unexpected wallet error: {wallet_err}"
    );

    // 4. Zero-fork proof: a block containing the 65-output consensus-valid tx MUST still be accepted.
    let block = mine_custom_block(&mut chain, sender_addr, vec![tx_65], &mut pow);
    let (_h, became_tip) = chain
        .add_block(block, &mut pow)
        .expect("consensus-valid 65-output tx in a mined block must remain accepted");
    assert!(became_tip);
    assert!(chain.get_utxo(&op2).is_none());
}

#[test]
fn rbf_bump_64_output_tx_refuses_large_extra_input_burn_and_uses_small_utxo_when_available() {
    let params = devnet_params();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let (mut sender, _) = Wallet::create_new();
    let sender_addr = sender.keys[0].addr_hash().unwrap();

    // Mine mature coinbases so sender can create exact-sized UTXOs.
    for _ in 0..(params.coinbase_maturity + 3) {
        chain.mine_one_block(sender_addr, &mut pow).unwrap();
    }

    // Split one coinbase into:
    // - one funding UTXO sized for a 64-output batch tx (~2,510 B fee + 320,000 sent + 1,500 sub-dust)
    // - one small extra UTXO (6,000 grains) that can fund a +1 gr/B RBF bump with < DUST_FLOOR absorbed
    // - remaining change (~99.6 XSL)
    let init_spendable = chain.utxos_for_addresses(&[sender_addr]);
    let batch_utxo_amount = (MAX_STANDARD_TX_OUTPUTS as u64) * DUST_FLOOR + 4_000;
    let small_extra_amount = 6_000;
    let (split_tx, _) = sender
        .build_and_sign_multi_recipient_tx(
            &init_spendable,
            Some(&[init_spendable[0].clone()]),
            &[
                (ADDR_VERSION_SQISIGN_L1, sender_addr, batch_utxo_amount),
                (ADDR_VERSION_SQISIGN_L1, sender_addr, small_extra_amount),
            ],
            MIN_RELAY_FEE_PER_BYTE,
            None,
            |_| false,
        )
        .unwrap();
    chain.add_to_mempool(split_tx).unwrap();
    chain.mine_one_block(sender_addr, &mut pow).unwrap();

    // Build a 64-output batch tx spending ONLY the exact-sized `batch_utxo_amount` UTXO (0 change).
    let spendable = chain.utxos_for_addresses(&[sender_addr]);
    let batch_coin = spendable
        .iter()
        .find(|(_, u)| u.output.amount == batch_utxo_amount)
        .expect("batch funding UTXO")
        .clone();
    let small_extra_coin = spendable
        .iter()
        .find(|(_, u)| u.output.amount == small_extra_amount)
        .expect("small extra UTXO")
        .clone();
    let huge_coin = spendable
        .iter()
        .find(|(_, u)| u.output.amount == scruple::params::BLOCK_REWARD)
        .expect("1 XSL UTXO")
        .clone();

    let recipients_64: Vec<(u8, Hash32, u64)> = (0..MAX_STANDARD_TX_OUTPUTS)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0] = (i & 0xff) as u8;
            h[1] = 0x55;
            (ADDR_VERSION_SQISIGN_L1, h, DUST_FLOOR)
        })
        .collect();
    let (old_tx, old_prev) = sender
        .build_and_sign_multi_recipient_tx(
            &spendable,
            Some(std::slice::from_ref(&batch_coin)),
            &recipients_64,
            MIN_RELAY_FEE_PER_BYTE,
            None,
            |_| false,
        )
        .unwrap();
    assert_eq!(old_tx.outputs.len(), MAX_STANDARD_TX_OUTPUTS);
    assert_eq!(old_prev.change_amount, 0);
    let (old_txid, _) = chain.add_to_mempool(old_tx.clone()).unwrap();

    // 1. With ONLY the 1 XSL extra UTXO available, RBF bump MUST refuse rather than silently
    //    burning ~0.9999 XSL as excess fee when MAX_STANDARD_TX_OUTPUTS blocks adding change.
    let burn_err = sender
        .build_fee_bump_tx(
            &old_tx,
            &[batch_coin.clone(), huge_coin.clone()],
            MIN_RELAY_FEE_PER_BYTE + 1,
            |_| false,
        )
        .expect_err("must refuse to silently burn 1 XSL extra input on 64-output RBF bump");
    assert!(
        burn_err.to_string().contains("MAX_STANDARD_TX_OUTPUTS")
            && burn_err.to_string().contains("refusing to burn"),
        "unexpected error: {burn_err}"
    );

    // 2. When BOTH the small 6,000-grain UTXO and the 1 XSL UTXO are available, RBF bump picks
    //    the small UTXO first (smallest-first), absorbs < DUST_FLOOR, and succeeds in mempool.
    let (bump, bump_prev) = sender
        .build_fee_bump_tx(
            &old_tx,
            &[batch_coin, huge_coin, small_extra_coin],
            MIN_RELAY_FEE_PER_BYTE + 1,
            |_| false,
        )
        .expect("64-output RBF bump with small extra UTXO (< DUST_FLOOR absorbed) must succeed");
    assert_eq!(bump.tx.outputs.len(), MAX_STANDARD_TX_OUTPUTS);
    assert!(bump_prev.change_absorbed_as_fee < DUST_FLOOR);
    assert!(bump_prev.fee < 15_000, "fee must not burn large UTXO");

    let (new_txid, _, replaced) = chain
        .add_rbf_bump(bump)
        .expect("valid 64-output RBF bump must replace original in mempool");
    assert_eq!(replaced, vec![old_txid]);
    assert!(chain.mempool_contains(&new_txid));
}

#[test]
fn bbh_000181_rbf_bump_and_nonstandard_multisig_preflight_short_circuit_replays() {
    let params = devnet_params();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let (mut sender, _) = Wallet::create_new();
    let sender_addr = sender.keys[0].addr_hash().unwrap();
    let (recip_a, _) = Wallet::create_new();
    let (recip_b, _) = Wallet::create_new();
    let recip_a_addr = recip_a.keys[0].addr_hash().unwrap();
    let recip_b_addr = recip_b.keys[0].addr_hash().unwrap();

    // --- Vector A: unauthorized MSG_TX_BUMP replay must short-circuit after DSProof recorded ---
    chain.mine_one_block(sender_addr, &mut pow).unwrap();
    for _ in 0..params.coinbase_maturity {
        chain.mine_one_block(recip_a_addr, &mut pow).unwrap();
    }
    let utxos = chain.utxos_for_addresses(&[sender_addr]);
    let (op, utxo) = utxos[0].clone();
    let (t1, _) = sender
        .build_and_sign_tx_coin_control(
            &[(op, utxo.clone())],
            ADDR_VERSION_SQISIGN_L1,
            recip_a_addr,
            Some(utxo.output.amount - 10_000),
            MIN_RELAY_FEE_PER_BYTE,
            None,
            |_| false,
        )
        .unwrap();
    chain.add_to_mempool(t1).unwrap();

    // Conflicting tx redirecting payment to recip_b with higher fee & no shrink proof.
    let (t2, _) = sender
        .build_and_sign_tx_coin_control(
            &[(op, utxo)],
            ADDR_VERSION_SQISIGN_L1,
            recip_b_addr,
            Some(scruple::params::BLOCK_REWARD - 30_000),
            MIN_RELAY_FEE_PER_BYTE + 5,
            None,
            |_| false,
        )
        .unwrap();
    let bad_bump = TxBump {
        tx: t2,
        shrink_proofs: Vec::new(),
    };

    // First preflight returns NeedsVerify so the node can record a 0-conf DSProof.
    assert!(matches!(
        chain.preflight_rbf_bump(&bad_bump),
        Ok(scruple::chain::RbfBumpPreflight::NeedsVerify { .. })
    ));
    // Committing rejects the unauthorized bump AND records the DSProof on `op`.
    assert!(chain.add_rbf_bump(bad_bump.clone()).is_err());
    assert!(!chain.take_pending_dsproofs().is_empty());

    // Subsequent replays MUST short-circuit in `preflight_rbf_bump` with Err (0 SQIsign work).
    let replay_res = chain.preflight_rbf_bump(&bad_bump);
    assert!(
        matches!(replay_res, Err(ChainError::InvalidTx(_))),
        "replayed unauthorized RBF bump must short-circuit after DSProof recorded, got: {replay_res:?}"
    );

    // --- Vector B: non-standard multisig pubkey cached across wtxid & mutated outputs, cleared on tip ---
    let (real_pk, real_sk) = generate_keypair_from_seed([0x77u8; 32]);
    let mut bad_pk = [0u8; 83];
    bad_pk[0] = 0xDE;
    bad_pk[1] = 0xAD;
    let mut pubkeys = vec![real_pk, bad_pk];
    pubkeys.sort();
    let real_idx = pubkeys.iter().position(|pk| pk == &real_pk).unwrap() as u8;
    let vault_hash = multisig_address_hash(1, &pubkeys).unwrap();

    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    for _ in 0..params.coinbase_maturity {
        chain.mine_one_block(recip_a_addr, &mut pow).unwrap();
    }
    let (v_op, v_utxo) = chain.utxos_for_addresses(&[vault_hash])[0].clone();

    let make_bad_ms_tx = |fee: u64| {
        let mut tx = Transaction {
            coinbase_height: None,
            inputs: vec![v_op],
            outputs: vec![Output::new_v1(recip_a_addr, v_utxo.output.amount - fee)],
            auth: Vec::new(),
        };
        let sighash = tx.sighash(std::slice::from_ref(&v_utxo));
        let sig = sign_message(&real_sk, &sighash).unwrap();
        tx.auth
            .push(TxAuth::multisig(1, pubkeys.clone(), vec![(real_idx, sig)]));
        tx
    };

    let ms_tx1 = make_bad_ms_tx(10_000);
    // First sight runs off-lock verification (curve check before sig check), rejects & records cache.
    let err1 = chain
        .add_to_mempool(ms_tx1.clone())
        .expect_err("non-standard multisig must be rejected");
    assert!(matches!(err1, ChainError::InvalidTx(ref m) if m.starts_with("non-standard tx:")));

    // Exact wtxid replay MUST short-circuit in `preflight_mempool_tx` without `NeedsVerify`.
    assert!(matches!(
        chain.preflight_mempool_tx(&ms_tx1),
        Err(ChainError::InvalidTx(ref m)) if m.starts_with("non-standard tx:")
    ));

    // Even a mutated output (different txid & wtxid) spending the same bad multisig UTXO MUST
    // short-circuit in `preflight_mempool_tx` via `rejected_nonstandard_multisig_addrs`.
    let ms_tx2 = make_bad_ms_tx(12_000);
    assert_ne!(ms_tx1.wtxid(), ms_tx2.wtxid());
    assert!(matches!(
        chain.preflight_mempool_tx(&ms_tx2),
        Err(ChainError::InvalidTx(ref m)) if m.starts_with("non-standard tx:")
    ));

    // Advancing the tip clears the non-standard caches.
    chain.mine_one_block(recip_a_addr, &mut pow).unwrap();
    assert!(matches!(
        chain.preflight_mempool_tx(&ms_tx2),
        Ok(scruple::chain::MempoolTxPreflight::NeedsVerify { .. })
    ));
}
