//! Comprehensive integration tests for native `xsl2:` M-of-N SQIsign multisig:
//! - 2-of-3 address derivation, v1 -> v2 funding, mining directly to an `xsl2:` coinbase vault,
//!   and offline `PartialTx` propose -> sign -> sign -> finalize -> mempool -> block confirmation.
//! - Mixed transaction spending both an `xsl1:` input and an `xsl2:` input in one transaction.
//! - Adversarial consensus & wire-decode rejections and non-malleability verification.
//! - Explorer RPC (`get_tx` & `get_block verbose: true`) displaying `xsl2:` inputs & outputs.
//! - Full CLI end-to-end smoke test (`wallet pubkey`, `multisig address`, `propose`, `sign`, `finalize --broadcast`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainConfig, ChainError, ChainState};
use scruple::codec::{CodecError, Decoder, Encoder};
use scruple::crypto::{
    format_address, multisig_address_hash, parse_address, sign_message, CryptoError, PK_LEN,
    SIG_LEN,
};
use scruple::p2p::NodeContext;
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, MAX_MULTISIG_KEYS,
};
use scruple::pow::RandomXEngine;
use scruple::rpc::{call_rpc, start_rpc_with_addr};
use scruple::types::{Output, Transaction, TxAuth};
use scruple::wallet::{MultisigDescriptor, PartialTx, Wallet};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_it_multisig_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn multisig_2of3_full_lifecycle_fund_mine_and_spend() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let (bob, _) = Wallet::create_new();
    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();

    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = bob.keys[0].addr_hash().unwrap();

    let pk1 = c1.keys[0].pubkey_bytes().unwrap();
    let pk2 = c2.keys[0].pubkey_bytes().unwrap();
    let pk3 = c3.keys[0].pubkey_bytes().unwrap();

    // 1. Canonical 2-of-3 xsl2: address derivation (order-independent across cosigners).
    let desc = MultisigDescriptor::new(2, vec![pk3, pk1, pk2]).expect("2-of-3 descriptor");
    let desc_reordered =
        MultisigDescriptor::new(2, vec![pk2, pk3, pk1]).expect("reordered descriptor");
    assert_eq!(desc, desc_reordered);
    let vault_addr = desc.address().unwrap();
    let vault_hash = desc.addr_hash().unwrap();
    assert!(vault_addr.starts_with("xsl2:"));
    assert_eq!(
        parse_address(&vault_addr).unwrap(),
        (ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash)
    );

    // 2. Mine Block 1 directly to the xsl2: coinbase vault, then Blocks 2..=4 to Alice so
    //    both the vault coinbase (height 1) and Alice's coinbase (height 2) are mature.
    let (b1, h1, _) = chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .expect("mine directly to xsl2: vault");
    assert_eq!(h1, 1);
    assert_eq!(
        b1.transactions[0].outputs[0].addr_version,
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(b1.transactions[0].outputs[0].addr_hash, vault_hash);
    assert_eq!(b1.transactions[0].outputs[0].amount, BLOCK_REWARD);

    for _ in 0..3 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    assert_eq!(chain.height(), 4);

    // 3. Send 0.6 XSL from single-sig Alice (xsl1:) to the 2-of-3 vault (xsl2:).
    let mut alice_utxos = chain.utxos_for_addresses(&[alice_hash]);
    alice_utxos.sort_by_key(|(op, _)| *op);
    let fund_tx = alice
        .build_and_sign_tx_to(
            &[alice_utxos[0].clone()],
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            vault_hash,
            60_000_000,
            100_000,
        )
        .expect("single-sig wallet send to xsl2:");
    assert!(fund_tx
        .outputs
        .iter()
        .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
            && o.addr_hash == vault_hash
            && o.amount == 60_000_000));
    let (fund_txid, fund_fee) = chain
        .add_to_mempool(fund_tx.clone())
        .expect("mempool accept v1->v2 funding tx");
    assert_eq!(fund_fee, 100_000);
    let (b5, h5, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
    assert_eq!(h5, 5);
    assert!(b5.transactions.iter().any(|t| t.txid() == fund_txid));

    // Vault now holds 2 UTXOs: 1.0 XSL (mature coinbase from block 1) + 0.6 XSL (from block 5) = 1.6 XSL.
    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 2);
    let vault_balance: u64 = vault_utxos.iter().map(|(_, u)| u.output.amount).sum();
    assert_eq!(vault_balance, BLOCK_REWARD + 60_000_000);

    // 4. Propose spending 1.25 XSL (forces consuming BOTH the coinbase vault UTXO and the funded UTXO,
    //    with 0.348 XSL change returning to the xsl2: vault, 0.002 XSL fee) via offline JSON handoff.
    let dir = temp_dir("lifecycle_json");
    let partial_path = dir.join("partial.json");
    let send_amount = 125_000_000u64;
    let fee = 200_000u64;
    let partial = PartialTx::propose(
        desc.clone(),
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        bob_hash,
        send_amount,
        fee,
    )
    .expect("propose 2-input vault spend");
    assert_eq!(partial.spent_inputs.len(), 2);
    assert_eq!(partial.inputs().len(), 2);
    assert_eq!(partial.outputs.len(), 2);
    assert!(partial.finalize().is_err(), "0-of-3 must not finalize");
    partial.save(&partial_path).unwrap();

    // Cosigner 1 signs offline.
    let mut step1 = PartialTx::load(&partial_path).unwrap();
    assert_eq!(step1.sign_with_wallet(&c1).unwrap(), 1);
    assert_eq!(
        step1.sign_with_wallet(&c1).unwrap(),
        0,
        "re-signing must be idempotent"
    );
    assert!(step1.finalize().is_err(), "1-of-3 must not finalize");
    step1.save(&partial_path).unwrap();

    // Non-cosigner (Alice) adds 0 signatures.
    let mut step_non = PartialTx::load(&partial_path).unwrap();
    assert_eq!(step_non.sign_with_wallet(&alice).unwrap(), 0);

    // Cosigner 2 signs offline -> 2-of-3 satisfied -> finalize!
    let mut step2 = PartialTx::load(&partial_path).unwrap();
    assert_eq!(step2.sign_with_wallet(&c2).unwrap(), 1);
    let final_tx = step2.finalize().expect("finalize 2-of-3");
    assert_eq!(final_tx.txid(), partial.txid());
    // Spending 2 UTXOs belonging to the SAME xsl2: vault requires only ONE deduplicated TxAuth::Multisig entry!
    assert_eq!(final_tx.auth.len(), 1);
    match &final_tx.auth[0] {
        TxAuth::Multisig {
            threshold,
            pubkeys,
            sigs,
        } => {
            assert_eq!(*threshold, 2);
            assert_eq!(pubkeys.len(), 3);
            assert_eq!(sigs.len(), 2);
            assert!(sigs[0].0 < sigs[1].0);
        }
        other => panic!("expected Multisig auth, got {other:?}"),
    }

    // Exact wire roundtrip.
    let raw = final_tx.to_bytes();
    assert_eq!(Transaction::from_bytes(&raw).unwrap(), final_tx);

    // 5. Submit to mempool and confirm in Block 6!
    let (ms_txid, ms_fee) = chain
        .add_to_mempool(final_tx.clone())
        .expect("mempool accept multisig spend");
    assert_eq!(ms_fee, fee);
    let (b6, h6, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
    assert_eq!(h6, 6);
    assert!(b6.transactions.iter().any(|t| t.txid() == ms_txid));

    // Verify final UTXO balances: Bob received 1.25 XSL; vault received exact change back as xsl2:.
    let bob_utxos = chain.utxos_for_addresses(&[bob_hash]);
    assert_eq!(bob_utxos.len(), 1);
    assert_eq!(bob_utxos[0].1.output.addr_version, ADDR_VERSION_SQISIGN_L1);
    assert_eq!(bob_utxos[0].1.output.amount, send_amount);

    let vault_after = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_after.len(), 1);
    assert_eq!(
        vault_after[0].1.output.addr_version,
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(
        vault_after[0].1.output.amount,
        vault_balance - send_amount - fee
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multisig_mixed_v1_and_v2_inputs_in_single_tx() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (dave, _) = Wallet::create_new();

    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let dave_hash = dave.keys[0].addr_hash().unwrap();

    let desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
            c3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_hash = desc.addr_hash().unwrap();

    // Block 1 -> xsl2: vault; Block 2 -> xsl1: Alice; Blocks 3 & 4 -> maturity padding.
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    chain.mine_one_block(dave_hash, &mut pow).unwrap();
    chain.mine_one_block(dave_hash, &mut pow).unwrap();

    let alice_utxos = chain.utxos_for_addresses(&[alice_hash]);
    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(alice_utxos.len(), 1);
    assert_eq!(vault_utxos.len(), 1);

    // Build a mixed transaction spending BOTH Alice's xsl1: UTXO and the xsl2: vault UTXO,
    // paying 1.5 XSL to Dave (xsl1:) and 0.498 XSL back to the xsl2: vault (0.002 XSL fee).
    let mixed_inputs = vec![alice_utxos[0].clone(), vault_utxos[0].clone()];
    let total_in = 2 * BLOCK_REWARD;
    let fee = 200_000u64;
    let dave_amt = 150_000_000u64;
    let vault_change = total_in - dave_amt - fee;

    let base_partial = PartialTx::new_custom(
        &mixed_inputs,
        vec![
            Output::new_v1(dave_hash, dave_amt),
            Output::new_v2(vault_hash, vault_change),
        ],
        vec![desc.clone()],
    )
    .expect("build mixed v1+v2 PartialTx");

    // Test parallel signing & signature merging: branch A signed by Alice + c1, branch B signed by c3.
    let mut branch_a = base_partial.clone();
    let mut branch_b = base_partial.clone();
    assert_eq!(branch_a.sign_with_wallet(&alice).unwrap(), 1);
    assert_eq!(branch_a.sign_with_wallet(&c1).unwrap(), 1);
    assert_eq!(branch_b.sign_with_wallet(&c3).unwrap(), 1);

    assert!(branch_a.finalize().is_err());
    assert_eq!(branch_a.merge_signatures(&branch_b).unwrap(), 1);

    let mixed_tx = branch_a.finalize().expect("finalize merged mixed v1+v2 tx");
    assert_eq!(mixed_tx.inputs.len(), 2);
    assert_eq!(mixed_tx.auth.len(), 2);
    // Auth entries MUST be strictly sorted by (addr_version, addr_hash): v1 first, then v2!
    assert_eq!(mixed_tx.auth[0].addr_version(), ADDR_VERSION_SQISIGN_L1);
    assert_eq!(mixed_tx.auth[0].addr_hash(), alice_hash);
    assert_eq!(
        mixed_tx.auth[1].addr_version(),
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(mixed_tx.auth[1].addr_hash(), vault_hash);

    // Wire roundtrip of mixed tx.
    let raw = mixed_tx.to_bytes();
    assert_eq!(Transaction::from_bytes(&raw).unwrap(), mixed_tx);

    // Mempool accept & confirm in block 5.
    let (txid, paid_fee) = chain
        .add_to_mempool(mixed_tx.clone())
        .expect("mempool accept mixed v1+v2 tx");
    assert_eq!(paid_fee, fee);
    let (b5, h5, _) = chain.mine_one_block(dave_hash, &mut pow).unwrap();
    assert_eq!(h5, 5);
    assert!(b5.transactions.iter().any(|t| t.txid() == txid));

    assert!(chain.utxos_for_addresses(&[alice_hash]).is_empty());
    let vault_after = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_after.len(), 1);
    assert_eq!(vault_after[0].1.output.amount, vault_change);
}

#[test]
fn multisig_adversarial_rejections_and_non_malleability() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (other1, _) = Wallet::create_new();
    let (other2, _) = Wallet::create_new();
    let (other3, _) = Wallet::create_new();
    let (recipient, _) = Wallet::create_new();
    let recipient_hash = recipient.keys[0].addr_hash().unwrap();

    // Canonical 2-of-3 vault descriptor.
    let desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
            c3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_hash = desc.addr_hash().unwrap();

    // Mine Block 1 to xsl2: vault, then 2 padding blocks so Block 1 is mature at height 4.
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    chain.mine_one_block(recipient_hash, &mut pow).unwrap();
    chain.mine_one_block(recipient_hash, &mut pow).unwrap();

    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 1);

    // Build a valid 2-of-3 finalized transaction to mutate in adversarial tests.
    let mut partial = PartialTx::propose(
        desc.clone(),
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        recipient_hash,
        40_000_000,
        100_000,
    )
    .unwrap();
    // Sign with all 3 so we can pick specific indices, or sign with 2: let's find which wallet is index 0, 1, 2.
    let cosigners = [&c1, &c2, &c3];
    let sorted_wallets: Vec<&Wallet> = desc
        .pubkeys
        .iter()
        .map(|pk| {
            *cosigners
                .iter()
                .find(|w| w.keys[0].pubkey_bytes().unwrap() == *pk)
                .unwrap()
        })
        .collect();
    assert_eq!(partial.sign_with_wallet(sorted_wallets[0]).unwrap(), 1);
    assert_eq!(partial.sign_with_wallet(sorted_wallets[2]).unwrap(), 1);
    let valid_tx = partial.finalize().expect("valid 2-of-3 tx");
    let valid_sighash = valid_tx.sighash(&[vault_utxos[0].1.clone()]);

    let (valid_sig0, valid_sig2) = match &valid_tx.auth[0] {
        TxAuth::Multisig { sigs, .. } => {
            assert_eq!(sigs[0].0, 0);
            assert_eq!(sigs[1].0, 2);
            (sigs[0].1, sigs[1].1)
        }
        other => panic!("expected Multisig, got {other:?}"),
    };

    // --- 1. 1-of-3 sig when 2-of-3 required ---
    let mut only_one_sig = valid_tx.clone();
    only_one_sig.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0)],
    )];
    // Raw encoding has only 1 sig (< threshold * 177 bytes), so pre-alloc bounds check rejects with UnexpectedEof;
    // padding trailing bytes so remaining >= min_needed hits the explicit m != threshold OutOfBounds check.
    assert!(matches!(
        Transaction::from_bytes(&only_one_sig.to_bytes()),
        Err(CodecError::UnexpectedEof)
    ));
    let mut padded_m1 = only_one_sig.to_bytes();
    padded_m1.extend_from_slice(&[0u8; 1 + SIG_LEN]);
    assert!(matches!(
        Transaction::from_bytes(&padded_m1),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(only_one_sig),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 2. Duplicate signer index (0, sig0), (0, sig0) attempting to satisfy 2-of-3 with 1 key ---
    let mut dup_signer = valid_tx.clone();
    dup_signer.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0), (0, valid_sig0)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&dup_signer.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(dup_signer),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 3. Unsorted pubkeys ---
    let mut unsorted_pks = desc.pubkeys.clone();
    unsorted_pks.swap(0, 1);
    assert!(matches!(
        multisig_address_hash(2, &unsorted_pks),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut unsorted_pks_tx = valid_tx.clone();
    unsorted_pks_tx.auth = vec![TxAuth::multisig(
        2,
        unsorted_pks,
        vec![(1, valid_sig0), (2, valid_sig2)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&unsorted_pks_tx.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(unsorted_pks_tx),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 4. Unsorted signer indices [(2, sig2), (0, sig0)] ---
    let mut unsorted_idxs = valid_tx.clone();
    unsorted_idxs.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(2, valid_sig2), (0, valid_sig0)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&unsorted_idxs.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(unsorted_idxs),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 5. threshold = 0 ---
    assert!(matches!(
        multisig_address_hash(0, &desc.pubkeys),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut zero_thresh = valid_tx.clone();
    zero_thresh.auth = vec![TxAuth::multisig(0, desc.pubkeys.clone(), vec![])];
    assert!(matches!(
        Transaction::from_bytes(&zero_thresh.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(zero_thresh),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 6. threshold > n (4-of-3) ---
    assert!(matches!(
        multisig_address_hash(4, &desc.pubkeys),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut thresh_gt_n = valid_tx.clone();
    thresh_gt_n.auth = vec![TxAuth::multisig(
        4,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0), (2, valid_sig2)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&thresh_gt_n.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(thresh_gt_n),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 7. n = 16 > MAX_MULTISIG_KEYS (15) ---
    let sixteen_pks: Vec<[u8; PK_LEN]> = (1u8..=(MAX_MULTISIG_KEYS as u8 + 1))
        .map(|i| [i; PK_LEN])
        .collect();
    assert_eq!(sixteen_pks.len(), 16);
    assert!(matches!(
        multisig_address_hash(2, &sixteen_pks),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut too_many_keys = valid_tx.clone();
    too_many_keys.auth = vec![TxAuth::multisig(
        2,
        sixteen_pks,
        vec![(0, valid_sig0), (1, valid_sig2)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&too_many_keys.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(too_many_keys),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 8. Wrong pubkey set not matching addr_hash (valid 2-of-3 sigs from unrelated keys) ---
    let wrong_desc = MultisigDescriptor::new(
        2,
        vec![
            other1.keys[0].pubkey_bytes().unwrap(),
            other2.keys[0].pubkey_bytes().unwrap(),
            other3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let other_wallets = [&other1, &other2, &other3];
    let other_sorted: Vec<&Wallet> = wrong_desc
        .pubkeys
        .iter()
        .map(|pk| {
            *other_wallets
                .iter()
                .find(|w| w.keys[0].pubkey_bytes().unwrap() == *pk)
                .unwrap()
        })
        .collect();
    let wrong_sig0 = sign_message(
        &other_sorted[0].keys[0].secret_key_bytes().unwrap(),
        &valid_sighash,
    )
    .unwrap();
    let wrong_sig1 = sign_message(
        &other_sorted[1].keys[0].secret_key_bytes().unwrap(),
        &valid_sighash,
    )
    .unwrap();
    let mut wrong_keyset_tx = valid_tx.clone();
    wrong_keyset_tx.auth = vec![TxAuth::multisig(
        2,
        wrong_desc.pubkeys.clone(),
        vec![(0, wrong_sig0), (1, wrong_sig1)],
    )];
    // Structurally canonical on the wire, but MUST be rejected by consensus because addr_hash mismatches!
    assert_eq!(
        Transaction::from_bytes(&wrong_keyset_tx.to_bytes()).unwrap(),
        wrong_keyset_tx
    );
    assert!(matches!(
        chain.add_to_mempool(wrong_keyset_tx),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 9. Non-malleability: mutating a multisig signature byte preserves txid, changes wtxid, and is rejected ---
    let mut mutated_sig = valid_tx.clone();
    match &mut mutated_sig.auth[0] {
        TxAuth::Multisig { sigs, .. } => sigs[1].1[0] ^= 0xff,
        other => panic!("expected Multisig, got {other:?}"),
    }
    assert_eq!(mutated_sig.txid(), valid_tx.txid());
    assert_ne!(mutated_sig.wtxid(), valid_tx.wtxid());
    assert!(matches!(
        chain.add_to_mempool(mutated_sig),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 10. Invalid SQIsign signature (signer 0's sig assigned to signer_idx 1) rejected ---
    let mut wrong_slot_sig = valid_tx.clone();
    wrong_slot_sig.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0), (1, valid_sig0)],
    )];
    assert!(matches!(
        chain.add_to_mempool(wrong_slot_sig),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 11. SingleSig auth cannot spend an xsl2: UTXO ---
    let mut v1_auth_on_v2 = valid_tx.clone();
    v1_auth_on_v2.auth = vec![TxAuth::single_sig(desc.pubkeys[0], valid_sig0)];
    assert!(matches!(
        chain.add_to_mempool(v1_auth_on_v2),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 12. Unsupported output addr_version (e.g. v3) rejected ---
    let mut bad_out_ver = valid_tx.clone();
    bad_out_ver.outputs[0].addr_version = 3;
    bad_out_ver.outputs.sort();
    assert!(matches!(
        chain.add_to_mempool(bad_out_ver),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 13. Bounded allocation / unknown tag wire decode checks ---
    let mut huge_header = Encoder::new();
    huge_header.write_u8(2); // tag = Multisig
    huge_header.write_u8(15); // threshold = 15
    huge_header.write_u8(15); // n = 15 (valid max, but only 10 bytes follow)
    huge_header.write_bytes(&[0u8; 10]);
    assert!(matches!(
        TxAuth::decode(&mut Decoder::new(huge_header.as_slice())),
        Err(CodecError::UnexpectedEof)
    ));
    for bad_tag in [0u8, 3u8, 255u8] {
        let buf = [bad_tag; 1 + PK_LEN + SIG_LEN];
        assert!(matches!(
            TxAuth::decode(&mut Decoder::new(&buf)),
            Err(CodecError::OutOfBounds(_))
        ));
    }

    // Finally, confirm the unmutated valid_tx still succeeds cleanly in the mempool!
    chain
        .add_to_mempool(valid_tx)
        .expect("genuine 2-of-3 tx still accepted after all adversarial attempts");
}

#[test]
fn multisig_rpc_get_tx_and_get_block_verbose() {
    let dir = temp_dir("rpc_verbose");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (alice, _) = Wallet::create_new();
    let alice_addr = alice.keys[0].address.clone();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    let desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
            c3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_addr = desc.address().unwrap();
    let vault_hash = desc.addr_hash().unwrap();
    let vault_hash_hex = hex::encode(vault_hash);

    let chain = ChainState::open_with_config(
        params,
        &dir,
        ChainConfig {
            txindex: true,
            ..Default::default()
        },
        &mut pow,
    )
    .unwrap();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. Mine Block 1 directly to the xsl2: vault via the `mine` RPC, then Blocks 2..=3 to Alice.
    let m1 = call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": vault_addr, "blocks": 1 }),
        Some(&cookie),
    )
    .expect("mine RPC directly to xsl2:");
    assert_eq!(m1["mined"].as_array().unwrap().len(), 1);
    call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": alice_addr, "blocks": 2 }),
        Some(&cookie),
    )
    .unwrap();

    // Verify `get_block(height: 1, verbose: true)` displays the xsl2: coinbase output properly.
    let b1_verbose = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 1, "verbose": true }),
        Some(&cookie),
    )
    .unwrap();
    let b1_cb = &b1_verbose["txs"][0];
    assert_eq!(b1_cb["is_coinbase"], true);
    assert_eq!(b1_cb["outputs"][0]["address"], vault_addr);
    assert_eq!(
        b1_cb["outputs"][0]["addr_version"],
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(b1_cb["outputs"][0]["addr_hash"], vault_hash_hex);
    assert_eq!(b1_cb["outputs"][0]["amount"], BLOCK_REWARD);

    // 2. Propose, sign (2-of-3), finalize, and submit_tx a spend of the xsl2: coinbase UTXO.
    let vault_utxos = ctx.chain.lock().unwrap().utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 1);
    let send_amount = 45_000_000u64;
    let fee = 150_000u64;
    let expected_change = BLOCK_REWARD - send_amount - fee;
    let mut partial = PartialTx::propose(
        desc,
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        alice_hash,
        send_amount,
        fee,
    )
    .unwrap();
    assert_eq!(partial.sign_with_wallet(&c1).unwrap(), 1);
    assert_eq!(partial.sign_with_wallet(&c3).unwrap(), 1);
    let ms_tx = partial.finalize().unwrap();
    let ms_txid = hex::encode(ms_tx.txid());

    call_rpc(
        &addr_str,
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(ms_tx.to_bytes()) }),
        Some(&cookie),
    )
    .expect("submit_tx RPC for 2-of-3 multisig");

    // 3. Verify `get_tx` while in mempool resolves the xsl2: input and both outputs cleanly.
    let mp_tx = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": ms_txid }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(mp_tx["status"], "mempool");
    assert_eq!(mp_tx["fee"], fee);
    let mp_in = &mp_tx["inputs"][0];
    assert_eq!(mp_in["address"], vault_addr);
    assert_eq!(mp_in["addr_version"], ADDR_VERSION_MULTISIG_SQISIGN_L1);
    assert_eq!(mp_in["addr_hash"], vault_hash_hex);
    assert_eq!(mp_in["amount"], BLOCK_REWARD);
    let mp_outs = mp_tx["outputs"].as_array().unwrap();
    assert_eq!(mp_outs.len(), 2);
    assert!(mp_outs.iter().any(|o| {
        o["address"] == alice_addr
            && o["addr_version"] == ADDR_VERSION_SQISIGN_L1
            && o["amount"] == send_amount
    }));
    assert!(mp_outs.iter().any(|o| {
        o["address"] == vault_addr
            && o["addr_version"] == ADDR_VERSION_MULTISIG_SQISIGN_L1
            && o["amount"] == expected_change
    }));

    // 4. Confirm in Block 4, then verify both `get_tx` (confirmed) and `get_block(verbose: true)`.
    call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": alice_addr, "blocks": 1 }),
        Some(&cookie),
    )
    .unwrap();

    let conf_tx = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": ms_txid }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(conf_tx["status"], "confirmed");
    assert_eq!(conf_tx["block_height"], 4);
    assert_eq!(conf_tx["confirmations"], 1);
    assert_eq!(conf_tx["fee"], fee);
    assert_eq!(conf_tx["inputs"][0]["address"], vault_addr);
    assert_eq!(
        conf_tx["inputs"][0]["addr_version"],
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(conf_tx["inputs"][0]["amount"], BLOCK_REWARD);

    let b4_verbose = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 4, "verbose": true }),
        Some(&cookie),
    )
    .unwrap();
    let b4_txs = b4_verbose["txs"].as_array().unwrap();
    assert_eq!(b4_txs.len(), 2);
    let b4_ms = &b4_txs[1];
    assert_eq!(b4_ms["txid"], ms_txid);
    assert_eq!(b4_ms["fee"], fee);
    assert_eq!(b4_ms["inputs"][0]["address"], vault_addr);
    assert_eq!(
        b4_ms["inputs"][0]["addr_version"],
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(b4_ms["inputs"][0]["amount"], BLOCK_REWARD);
    let b4_outs = b4_ms["outputs"].as_array().unwrap();
    assert!(b4_outs.iter().any(|o| {
        o["address"] == alice_addr
            && o["addr_version"] == ADDR_VERSION_SQISIGN_L1
            && o["amount"] == send_amount
    }));
    assert!(b4_outs.iter().any(|o| {
        o["address"] == vault_addr
            && o["addr_version"] == ADDR_VERSION_MULTISIG_SQISIGN_L1
            && o["amount"] == expected_change
    }));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multisig_cli_end_to_end_smoke_test() {
    let bin = env!("CARGO_BIN_EXE_scruple");
    let dir = temp_dir("cli_smoke");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();

    // Start an in-process Devnet RPC server bound to an ephemeral loopback port.
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let chain = ChainState::open(params, &data_dir, &mut pow).unwrap();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // 1. Create 3 cosigner wallets and 1 recipient wallet via `scruple wallet new`.
    let w1_path = dir.join("cosigner1.json");
    let w2_path = dir.join("cosigner2.json");
    let w3_path = dir.join("cosigner3.json");
    for wp in [&w1_path, &w2_path, &w3_path] {
        let out = Command::new(bin)
            .args(["wallet", "new", "--wallet"])
            .arg(wp)
            .output()
            .expect("spawn scruple wallet new");
        assert!(
            out.status.success(),
            "wallet new failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let (recipient_w, _) = Wallet::create_new();
    let recipient_hash = recipient_w.keys[0].addr_hash().unwrap();
    let recipient_addr = format_address(ADDR_VERSION_SQISIGN_L1, &recipient_hash);

    // 2. Extract 83-byte pubkey hex for each cosigner via `scruple wallet pubkey`.
    let mut pks = Vec::new();
    for wp in [&w1_path, &w2_path, &w3_path] {
        let out = Command::new(bin)
            .args(["wallet", "pubkey", "--wallet"])
            .arg(wp)
            .args(["--index", "0"])
            .output()
            .expect("spawn scruple wallet pubkey");
        assert!(
            out.status.success(),
            "wallet pubkey failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pk_hex = String::from_utf8(out.stdout).unwrap().trim().to_string();
        assert_eq!(pk_hex.len(), PK_LEN * 2, "expected 166 hex chars");
        pks.push(pk_hex);
    }

    // 3. Derive canonical 2-of-3 xsl2: address via `scruple multisig address` (and verify order independence).
    let addr_out1 = Command::new(bin)
        .args([
            "multisig",
            "address",
            "--threshold",
            "2",
            "--pubkey",
            &pks[0],
            "--pubkey",
            &pks[1],
            "--pubkey",
            &pks[2],
        ])
        .output()
        .expect("spawn scruple multisig address");
    assert!(
        addr_out1.status.success(),
        "multisig address failed: {}",
        String::from_utf8_lossy(&addr_out1.stderr)
    );
    let vault_addr = String::from_utf8(addr_out1.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(vault_addr.starts_with("xsl2:"));
    let (vault_ver, vault_hash) = parse_address(&vault_addr).unwrap();
    assert_eq!(vault_ver, ADDR_VERSION_MULTISIG_SQISIGN_L1);

    let addr_out2 = Command::new(bin)
        .args([
            "multisig",
            "address",
            "--threshold",
            "2",
            "--pubkey",
            &pks[2],
            "--pubkey",
            &pks[0],
            "--pubkey",
            &pks[1],
        ])
        .output()
        .unwrap();
    assert!(addr_out2.status.success());
    assert_eq!(
        String::from_utf8(addr_out2.stdout).unwrap().trim(),
        vault_addr
    );

    // 4. Mine 3 blocks directly to the xsl2: vault so Block 1's coinbase is mature (devnet maturity = 2).
    let mine_out = Command::new(bin)
        .args(["mine", "--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .args(["--to", &vault_addr, "--blocks", "3"])
        .output()
        .expect("spawn scruple mine to xsl2:");
    assert!(
        mine_out.status.success(),
        "mine to xsl2: failed: {}",
        String::from_utf8_lossy(&mine_out.stderr)
    );

    // 5. Propose spending 0.4 XSL (fee 0.001 XSL) via `scruple multisig propose`.
    let partial_path = dir.join("partial.json");
    let prop_out = Command::new(bin)
        .args(["multisig", "propose", "--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .args([
            "--threshold",
            "2",
            "--pubkey",
            &pks[0],
            "--pubkey",
            &pks[1],
            "--pubkey",
            &pks[2],
            "--to",
            &recipient_addr,
            "--amount",
            "0.4",
            "--fee",
            "0.001",
            "--out",
        ])
        .arg(&partial_path)
        .output()
        .expect("spawn scruple multisig propose");
    assert!(
        prop_out.status.success(),
        "multisig propose failed: {}",
        String::from_utf8_lossy(&prop_out.stderr)
    );
    assert!(partial_path.exists());

    // 6. Cosigner 1 signs offline.
    let sign1 = Command::new(bin)
        .args(["multisig", "sign", "--yes", "--in"])
        .arg(&partial_path)
        .arg("--wallet")
        .arg(&w1_path)
        .arg("--out")
        .arg(&partial_path)
        .output()
        .expect("spawn scruple multisig sign 1");
    assert!(
        sign1.status.success(),
        "multisig sign 1 failed: {}",
        String::from_utf8_lossy(&sign1.stderr)
    );
    let sign1_stdout = String::from_utf8_lossy(&sign1.stdout);
    assert!(
        sign1_stdout.contains("1 new signature(s)"),
        "{sign1_stdout}"
    );
    assert!(sign1_stdout.contains("1/2"), "{sign1_stdout}");

    // Finalizing with only 1-of-2 signatures MUST fail.
    let fin_early = Command::new(bin)
        .args(["multisig", "finalize", "--in"])
        .arg(&partial_path)
        .output()
        .unwrap();
    assert!(!fin_early.status.success(), "1/2 finalize must fail");

    // 7. Cosigner 3 signs offline (in-place update, omitting --out).
    let sign2 = Command::new(bin)
        .args(["multisig", "sign", "--yes", "--in"])
        .arg(&partial_path)
        .arg("--wallet")
        .arg(&w3_path)
        .output()
        .expect("spawn scruple multisig sign 2");
    assert!(
        sign2.status.success(),
        "multisig sign 2 failed: {}",
        String::from_utf8_lossy(&sign2.stderr)
    );
    let sign2_stdout = String::from_utf8_lossy(&sign2.stdout);
    assert!(
        sign2_stdout.contains("1 new signature(s)"),
        "{sign2_stdout}"
    );
    assert!(sign2_stdout.contains("2/2"), "{sign2_stdout}");

    // 8. Finalize & broadcast via `scruple multisig finalize --broadcast --yes`.
    let fin_out = Command::new(bin)
        .args(["multisig", "finalize", "--yes", "--in"])
        .arg(&partial_path)
        .args(["--broadcast", "--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("spawn scruple multisig finalize --broadcast");
    assert!(
        fin_out.status.success(),
        "multisig finalize --broadcast failed: {}",
        String::from_utf8_lossy(&fin_out.stderr)
    );
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 1);

    // 9. Mine 1 confirmation block and verify recipient + vault change balances on-chain!
    call_rpc(
        &rpc_str,
        "mine",
        serde_json::json!({ "address": recipient_addr, "blocks": 1 }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 0);

    let recip_utxos = ctx
        .chain
        .lock()
        .unwrap()
        .utxos_for_addresses(&[recipient_hash]);
    assert!(recip_utxos
        .iter()
        .any(|(_, u)| u.output.amount == 40_000_000));

    let vault_utxos_after = ctx.chain.lock().unwrap().utxos_for_addresses(&[vault_hash]);
    // Block 1 coinbase spent (59,900,000 change back to vault) + untouched Block 2 & Block 3 coinbases!
    assert!(vault_utxos_after.iter().any(|(_, u)| {
        u.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 && u.output.amount == 59_900_000
    }));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multisig_vault_persistence_encrypted_roundtrip_and_tamper_rejection() {
    use scruple::multisig_qr::{CosignerRole, FinalVaultPayload};
    use scruple::wallet::MultisigVault;

    let dir = temp_dir("vault_persist");
    let wallet_path = dir.join("vaults.json");
    let pass = "correct-horse-battery-staple";

    let (mut pc, _) = Wallet::create_new();
    let (phone, _) = Wallet::create_new();
    let (backup, _) = Wallet::create_new();

    let pc_pk = pc
        .ensure_primary_cosigner_key()
        .unwrap()
        .pubkey_bytes()
        .unwrap();
    let phone_pk = phone.keys[0].pubkey_bytes().unwrap();
    let backup_pk = backup.keys[0].pubkey_bytes().unwrap();

    // Unsorted input order MUST be canonicalized strictly ascending by pubkey bytes.
    let vault = MultisigVault::new(
        "Savings Vault".into(),
        2,
        vec![
            (
                "Paper Backup".into(),
                CosignerRole::OfflineBackup,
                backup_pk,
            ),
            ("Desktop PC".into(), CosignerRole::Desktop, pc_pk),
            ("My Phone".into(), CosignerRole::Phone, phone_pk),
        ],
        1_733_530_000,
    )
    .expect("create canonical vault");
    assert_eq!(vault.cosigners.len(), 3);
    assert!(
        vault.cosigners[0].pubkey_bytes().unwrap() < vault.cosigners[1].pubkey_bytes().unwrap()
    );
    assert!(
        vault.cosigners[1].pubkey_bytes().unwrap() < vault.cosigners[2].pubkey_bytes().unwrap()
    );

    pc.upsert_multisig_vault(vault.clone()).unwrap();
    pc.save_with_passphrase(&wallet_path, Some(pass)).unwrap();

    // Reload encrypted wallet and verify exact vault metadata & standalone export QR parity.
    let reloaded = Wallet::load(&wallet_path, Some(pass)).expect("reload encrypted wallet");
    assert_eq!(reloaded.multisig_vaults, vec![vault.clone()]);
    let export_qr = reloaded.multisig_vaults[0]
        .to_final_vault_payload(Network::Mainnet, [0u8; 8])
        .unwrap()
        .encode()
        .unwrap();
    let decoded = scruple::multisig_qr::MultisigQrMessage::decode(&export_qr).unwrap();
    match decoded {
        scruple::multisig_qr::MultisigQrMessage::FinalVault(FinalVaultPayload {
            session_id,
            threshold,
            cosigners,
            ..
        }) => {
            assert_eq!(session_id, [0u8; 8]);
            assert_eq!(threshold, 2);
            assert_eq!(cosigners.len(), 3);
        }
        other => panic!("expected FinalVault, got {other:?}"),
    }

    // Legacy plaintext wallet JSON lacking `multisig_vaults` still loads cleanly.
    let legacy_path = dir.join("legacy.json");
    let (legacy, _) = Wallet::create_new();
    legacy.save_with_passphrase(&legacy_path, None).unwrap();
    let raw_legacy = fs::read_to_string(&legacy_path).unwrap();
    assert!(!raw_legacy.contains("multisig_vaults"));
    let loaded_legacy = Wallet::load(&legacy_path, None).unwrap();
    assert!(loaded_legacy.multisig_vaults.is_empty());

    // Tampered vault id in plaintext wallet JSON MUST be rejected on Wallet::load.
    let tamper_path = dir.join("tampered.json");
    let mut bad = pc.clone();
    bad.multisig_vaults[0].id = "00".repeat(32);
    bad.save_with_passphrase(&tamper_path, None).unwrap();
    assert!(Wallet::load(&tamper_path, None).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multisig_2of3_paper_backup_emergency_recovery_on_chain() {
    use scruple::multisig_qr::{verify_ephemeral_backup_phrase, CosignerRole, EphemeralBackupKey};
    use scruple::wallet::MultisigVault;

    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut pc, _) = Wallet::create_new();
    let (phone, _) = Wallet::create_new();
    let (dest, _) = Wallet::create_new();

    let pc_pk = pc
        .ensure_primary_cosigner_key()
        .unwrap()
        .pubkey_bytes()
        .unwrap();
    let phone_pk = phone.keys[0].pubkey_bytes().unwrap();

    // Generate ephemeral offline paper backup key, verify phrase cryptographically, then drop!
    let ephem = EphemeralBackupKey::generate_from_entropy_32([0x77u8; 32]).unwrap();
    let paper_phrase = ephem.mnemonic_phrase().to_string();
    let backup_pk = ephem.pubkey();
    verify_ephemeral_backup_phrase(&backup_pk, &paper_phrase).unwrap();
    drop(ephem);

    let vault = MultisigVault::new(
        "Emergency Test Vault".into(),
        2,
        vec![
            ("Desktop PC".into(), CosignerRole::Desktop, pc_pk),
            ("Phone".into(), CosignerRole::Phone, phone_pk),
            (
                "Paper Backup".into(),
                CosignerRole::OfflineBackup,
                backup_pk,
            ),
        ],
        1_733_530_123,
    )
    .unwrap();
    let desc = vault.descriptor().unwrap();
    let vault_hash = vault.addr_hash().unwrap();

    // Mine Block 1 directly to the 2-of-3 vault and mature it with 2 more blocks.
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    chain
        .mine_one_block(dest.keys[0].addr_hash().unwrap(), &mut pow)
        .unwrap();
    chain
        .mine_one_block(dest.keys[0].addr_hash().unwrap(), &mut pow)
        .unwrap();

    // Phone is "lost"! Recover Paper Backup via standard 24-word Wallet::from_mnemonic and cosign with PC!
    let recovered_paper = Wallet::from_mnemonic(&paper_phrase, 1).unwrap();
    assert_eq!(recovered_paper.keys[0].pubkey_bytes().unwrap(), backup_pk);

    let utxos = chain.utxos_for_addresses(&[vault_hash]);
    let mut partial = PartialTx::propose(
        desc,
        &utxos,
        ADDR_VERSION_SQISIGN_L1,
        dest.keys[0].addr_hash().unwrap(),
        50_000_000,
        200_000,
    )
    .unwrap();
    assert_eq!(partial.sign_with_wallet(&pc).unwrap(), 1);
    assert_eq!(partial.sign_with_wallet(&recovered_paper).unwrap(), 1);
    let tx = partial
        .finalize()
        .expect("PC + Paper Backup satisfies 2-of-3");

    let (txid, _) = chain
        .add_to_mempool(tx)
        .expect("mempool accept emergency recovery tx");
    let (blk, _, _) = chain
        .mine_one_block(dest.keys[0].addr_hash().unwrap(), &mut pow)
        .unwrap();
    assert!(blk.transactions.iter().any(|t| t.txid() == txid));
}

#[test]
fn xslms1_golden_vectors_and_adversarial_rejections() {
    use scruple::multisig_qr::{
        CosignerRole, FinalVaultPayload, MultisigQrError, MultisigQrMessage, PairingInvite,
        PairingResponse, VaultCosignerEntry,
    };

    // Exact cross-platform golden vectors shared with Android
    let invite_no_cb = "xslms1:i:AQABI0VniavN7wIDDVNhdmluZ3MgVmF1bHQACkRlc2t0b3AgUEPTEMOjVaAtntd5cPl6YHzX0KeI28aR9TXSLdOJ8QF13lP0S2SMPemSJ9HJ0U-XXE0kojWHsutc-HjNVlMwiHcrvOCqKbjt69xLqtSVGDvQKkAtBQCMF1BFys7WmQ";
    let invite_with_cb = "xslms1:i:AQABI0VniavN7wIDDVNhdmluZ3MgVmF1bHQACkRlc2t0b3AgUEPTEMOjVaAtntd5cPl6YHzX0KeI28aR9TXSLdOJ8QF13lP0S2SMPemSJ9HJ0U-XXE0kojWHsutc-HjNVlMwiHcrvOCqKbjt69xLqtSVGDvQKkAtBR5odHRwOi8vMTkyLjE2OC4xLjQyOjQ5MTUyL3BhaXIDOGqD8mnXoA";
    let golden_vault = "xslms1:v:AQABI0VniavN7wIDDVNhdmluZ3MgVmF1bHQBCE15IFBob25lY9eHYO1UeYj2ZhEnCXPZkgsZlBo9HxtDgJX9X76GArgkbRZVojguUi0T53tgCNkfYMI5ig7tmQBlNSOuC8FC7HjQV99Nsc16F0IdH_wAZUbPJQICDFBhcGVyIEJhY2t1cLHglSJe0hXp95y4mQpCMtE_MWGrl2t4YO_JHxizUaGJBQfbFyfIcVAdu_bepqGY8UGFFL7_FAitB-NQVX3b_d_ILjcJ9ms4MNQ2_35ZuHWmDCgHAApEZXNrdG9wIFBD0xDDo1WgLZ7XeXD5emB819CniNvGkfU10i3TifEBdd5T9EtkjD3pkifRydFPl1xNJKI1h7LrXPh4zVZTMIh3K7zgqim47evcS6rUlRg70CpALQVxEbJG6XbmDQ";

    let inv0 = match MultisigQrMessage::decode(invite_no_cb).unwrap() {
        MultisigQrMessage::Invite(i) => i,
        other => panic!("expected Invite, got {other:?}"),
    };
    assert_eq!(inv0.callback_url, None);
    assert_eq!(inv0.encode().unwrap(), invite_no_cb);

    let inv1 = match MultisigQrMessage::decode(invite_with_cb).unwrap() {
        MultisigQrMessage::Invite(i) => i,
        other => panic!("expected Invite, got {other:?}"),
    };
    assert_eq!(
        inv1.callback_url.as_deref(),
        Some("http://192.168.1.42:49152/pair")
    );
    assert_eq!(inv1.encode().unwrap(), invite_with_cb);

    let v = match MultisigQrMessage::decode(golden_vault).unwrap() {
        MultisigQrMessage::FinalVault(v) => v,
        other => panic!("expected FinalVault, got {other:?}"),
    };
    v.validate_pubkeys().unwrap();
    assert_eq!(
        hex::encode(v.addr_hash().unwrap()),
        "a0cdfb523fa65128be2be9c63bf4323bdd61c14181879c0769ac6fc8c523bec3"
    );
    assert_eq!(
        v.bech32m_address().unwrap(),
        "xsl1z5rxlk53l5egj303ta8rrhapj80wkrs2psxrecpmf43hu33frhmpsc63agn"
    );
    assert_eq!(v.security_code().unwrap(), "7719-9035");
    assert_eq!(v.encode().unwrap(), golden_vault);

    // Adversarial checks: zero session_id in Invite rejected
    let bad_zero_sess = PairingInvite {
        session_id: [0u8; 8],
        ..inv0.clone()
    };
    assert!(bad_zero_sess.encode().is_err());

    // Non-RFC1918 callback URL rejected
    let bad_cb = PairingInvite {
        callback_url: Some("http://1.2.3.4:8080/pair".into()),
        ..inv0.clone()
    };
    assert!(matches!(
        bad_cb.encode(),
        Err(MultisigQrError::InvalidCallbackUrl(_))
    ));

    // Bogus non-curve pubkey stuffed into Response or FinalVault rejected by curve validation
    let mut bogus_pk = [0u8; PK_LEN];
    bogus_pk[0] = 2; // singular curve
    let bogus_resp = PairingResponse {
        network: Network::Mainnet,
        session_id: inv0.session_id,
        cosigner_role: CosignerRole::Phone,
        cosigner_label: "Evil".into(),
        cosigner_pubkey: bogus_pk,
        pop_sig: [0u8; SIG_LEN],
        extra_pubkeys: Vec::new(),
    };
    assert!(matches!(
        bogus_resp.verify_for_session(Network::Mainnet, &inv0.session_id, &inv0.initiator_pubkey),
        Err(MultisigQrError::InvalidPublicKeyCurve)
    ));

    let bogus_vault = FinalVaultPayload::new(
        Network::Mainnet,
        [0u8; 8],
        1,
        "Bad".into(),
        vec![VaultCosignerEntry::single(
            CosignerRole::Other,
            "Evil".into(),
            bogus_pk,
        )],
    )
    .unwrap();
    assert!(matches!(
        bogus_vault.validate_pubkeys(),
        Err(MultisigQrError::InvalidPublicKeyCurve)
    ));
}

#[test]
fn rotating_vault_multi_address_spend_backup_and_dual_recovery() {
    use scruple::multisig_qr::{CosignerRole, EphemeralBackupKey};
    use scruple::wallet::{recover_vault_from_mnemonics, MultisigVault, VaultBackupConfig};
    use std::collections::{BTreeMap, HashMap, HashSet};

    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut pc, pc_phrase) = Wallet::create_new();
    let (mut phone, phone_phrase) = Wallet::create_new();
    let (dest, _) = Wallet::create_new();
    let ephem = EphemeralBackupKey::generate_from_entropy_32([0x99u8; 32]).unwrap();
    let paper_phrase = ephem.mnemonic_phrase().to_string();

    // Pre-derive small rotating pool (6 addresses: even 0,2,4 receive; odd 1,3,5 change)
    // plus 4 extra Paper Backup reserve keys (indices 6..10).
    let pc_pool = pc.derive_multisig_pubkey_pool(0, 0, 6).unwrap();
    let phone_pool = phone.derive_multisig_pubkey_pool(0, 0, 6).unwrap();
    let paper_all = ephem.derive_pubkey_pool(0, 0, 10).unwrap();
    drop(ephem);

    let vault = MultisigVault::new_with_pools(
        "Rotating Vault".into(),
        2,
        0,
        vec![
            (
                "Desktop PC".into(),
                CosignerRole::Desktop,
                pc_pool.clone(),
                None,
            ),
            (
                "Phone".into(),
                CosignerRole::Phone,
                phone_pool.clone(),
                None,
            ),
            (
                "Paper Backup".into(),
                CosignerRole::OfflineBackup,
                paper_all[..6].to_vec(),
                Some(paper_all[6..].to_vec()),
            ),
        ],
        1_733_540_000,
    )
    .unwrap();
    assert_eq!(vault.pool_size(), 6);
    assert_eq!(vault.backup_reserve_size(), 4);

    // Save the rotating vault inside both PC and Phone wallets (zero extra secret keys stored!).
    pc.upsert_multisig_vault(vault.clone()).unwrap();
    phone.upsert_multisig_vault(vault.clone()).unwrap();

    // Receive funds on two DIFFERENT even receive addresses: #0 and #2!
    let addr0 = vault.addr_hash_at(0).unwrap();
    let addr2 = vault.addr_hash_at(2).unwrap();
    let change1 = vault.addr_hash_at(1).unwrap();
    assert_ne!(addr0, addr2);
    assert_ne!(addr0, change1);

    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, addr0, &mut pow)
        .unwrap();
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, addr2, &mut pow)
        .unwrap();
    // Mature both coinbases
    for _ in 0..3 {
        chain
            .mine_one_block(dest.keys[0].addr_hash().unwrap(), &mut pow)
            .unwrap();
    }

    // Verify next_unused_receive_index skips #0 and #2 -> picks #4!
    let used: HashSet<_> = [addr0, addr2].into_iter().collect();
    assert_eq!(vault.next_unused_receive_index(&used).unwrap(), 4);
    assert_eq!(vault.next_unused_change_index(&used).unwrap(), 1);

    // Propose a multi-address spend consuming BOTH addr0 AND addr2, routing change to odd #1!
    let all_descs = vault.all_descriptors_up_to(vault.pool_size()).unwrap();
    let desc_map: BTreeMap<_, _> = all_descs.iter().map(|(_, h, d)| (*h, d.clone())).collect();
    let all_hashes: Vec<_> = all_descs.iter().map(|(_, h, _)| *h).collect();
    let utxos = chain.utxos_for_addresses(&all_hashes);
    assert_eq!(utxos.len(), 2);
    let total_in: u64 = utxos.iter().map(|(_, u)| u.output.amount).sum();
    let send_amt = total_in - 50_000_000;

    let (mut ptx, preview) = PartialTx::propose_multi_with_fee_rate(
        &desc_map,
        change1,
        &utxos,
        ADDR_VERSION_SQISIGN_L1,
        dest.keys[0].addr_hash().unwrap(),
        Some(send_amt),
        1,
        None,
        false,
    )
    .unwrap();
    assert_eq!(preview.input_count, 2);
    assert_eq!(ptx.multisig_descriptors.len(), 2);
    assert!(ptx.outputs.iter().any(|o| o.addr_hash == change1));

    // PC signs both #0 AND #2 on-the-fly from HD master seed (2 signatures added!)
    assert_eq!(ptx.sign_with_wallet(&pc).unwrap(), 2);
    // Phone signs both #0 AND #2 on-the-fly from HD master seed (2 signatures added!)
    assert_eq!(ptx.sign_with_wallet(&phone).unwrap(), 2);

    let tx = ptx
        .finalize()
        .expect("finalize multi-address rotating vault spend");
    let (txid, _) = chain
        .add_to_mempool(tx)
        .expect("mempool accept multi-address spend");
    let (blk, _, _) = chain
        .mine_one_block(dest.keys[0].addr_hash().unwrap(), &mut pow)
        .unwrap();
    assert!(blk.transactions.iter().any(|t| t.txid() == txid));
    // Change landed on odd address #1!
    let change_utxos = chain.utxos_for_addresses(&[change1]);
    assert_eq!(change_utxos.len(), 1);

    // Now test Disaster Recovery Method A: Phone AND its seed are LOST!
    // Restore from zero-secret `.scruple-vault.json` + PC wallet + Paper Backup phrase in volatile RAM!
    let backup_cfg = VaultBackupConfig::from_vault(Network::Devnet, &vault).unwrap();
    let backup_json = backup_cfg.to_json_pretty().unwrap();
    assert!(!backup_json.contains(&pc_phrase));
    assert!(!backup_json.contains(&paper_phrase));
    let restored_a = VaultBackupConfig::from_json(&backup_json)
        .unwrap()
        .into_validated_vault(Network::Devnet)
        .unwrap();
    assert_eq!(restored_a, vault);

    // Tampered config MUST be rejected.
    let mut bad_cfg = backup_cfg.clone();
    bad_cfg.vault.account = 7;
    assert!(bad_cfg.into_validated_vault(Network::Devnet).is_err());

    // Spend the change UTXO sitting on odd address #1 using PC + Paper Backup (volatile RAM)!
    let change_desc_map: BTreeMap<_, _> = [(change1, restored_a.descriptor_at(1).unwrap())]
        .into_iter()
        .collect();
    let (mut emergency_ptx, _) = PartialTx::propose_multi_with_fee_rate(
        &change_desc_map,
        restored_a.addr_hash_at(3).unwrap(),
        &change_utxos,
        ADDR_VERSION_SQISIGN_L1,
        dest.keys[0].addr_hash().unwrap(),
        None, // send max
        1,
        None,
        false,
    )
    .unwrap();
    assert_eq!(emergency_ptx.sign_with_wallet(&pc).unwrap(), 1);
    assert_eq!(
        emergency_ptx
            .sign_with_ephemeral_mnemonic(&paper_phrase, &restored_a)
            .unwrap(),
        1
    );
    let emergency_tx = emergency_ptx
        .finalize()
        .expect("PC + volatile Paper Backup signs odd change index #1");
    let (etxid, _) = chain
        .add_to_mempool(emergency_tx)
        .expect("mempool accept emergency recovery tx");
    let (blk2, _, _) = chain
        .mine_one_block(dest.keys[0].addr_hash().unwrap(), &mut pow)
        .unwrap();
    assert!(blk2.transactions.iter().any(|t| t.txid() == etxid));

    // Now test Disaster Recovery Method B: NO `.scruple-vault.json` file at all — ONLY all 3 seed phrases!
    let known_used: HashSet<_> = [addr0, addr2, change1].into_iter().collect();
    let (restored_b, highest_used, used_count) = recover_vault_from_mnemonics(
        "Recovered From Seeds".into(),
        2,
        0,
        &[
            ("Paper".into(), CosignerRole::OfflineBackup, paper_phrase),
            ("Phone".into(), CosignerRole::Phone, phone_phrase),
            ("PC".into(), CosignerRole::Desktop, pc_phrase),
        ],
        6,
        2,
        1_733_540_100,
        |hashes| {
            Ok(hashes
                .iter()
                .copied()
                .filter(|h| known_used.contains(h))
                .collect())
        },
    )
    .unwrap();
    assert_eq!(restored_b.id, vault.id);
    assert_eq!(
        restored_b.security_code(Network::Devnet).unwrap(),
        vault.security_code(Network::Devnet).unwrap()
    );
    assert_eq!(highest_used, Some(2));
    assert_eq!(used_count, 3);
    assert_eq!(restored_b.next_receive_index, 4);
    assert_eq!(restored_b.next_change_index, 3);
    for idx in 0..6 {
        assert_eq!(
            restored_b.addr_hash_at(idx).unwrap(),
            vault.addr_hash_at(idx).unwrap()
        );
    }

    // Finally test Pool Extension (+4 keys) using Paper Backup's pre-derived reserve (no paper phrase needed!)
    let mut extended = vault.clone();
    let pc_extra = pc.derive_multisig_pubkey_pool(0, 6, 4).unwrap();
    let phone_extra = phone.derive_multisig_pubkey_pool(0, 6, 4).unwrap();
    let mut extras = HashMap::new();
    extras.insert(pc_pool[0], pc_extra);
    extras.insert(phone_pool[0], phone_extra);
    let new_size = extended.extend_pool(&extras, 4).unwrap();
    assert_eq!(new_size, 10);
    assert_eq!(extended.pool_size(), 10);
    assert_eq!(extended.backup_reserve_size(), 0);
    // Index 9 matches the paper backup's 10th key!
    assert!(extended.descriptor_at(9).is_ok());
}

/// SEC-05 CLI regression test:
/// - `multisig show` prints full Bech32m inputs/outputs, `[vault change]` vs `[external]`, fee/rate,
///   signature progress, and a loud high-fee warning when fee > 5% of spend or > 0.01 XSL.
/// - `multisig sign` and `multisig finalize --broadcast` print the full inspection summary and
///   refuse to sign/broadcast non-interactively without `--yes`, then succeed cleanly with `--yes`.
#[test]
fn sec05_cli_multisig_show_sign_and_finalize_confirmation_safety() {
    use scruple::crypto::format_address_bech32m;
    use scruple::params::ADDR_VERSION_SQISIGN_L1;

    let bin = env!("CARGO_BIN_EXE_scruple");
    let dir = temp_dir("sec05_cli_safety");
    let data_dir = dir.join("node");
    fs::create_dir_all(&data_dir).unwrap();

    let (mut w1, _) = Wallet::create_new();
    let (w2, _) = Wallet::create_new();
    let (recip, _) = Wallet::create_new();
    let w1_path = dir.join("w1.json");
    let w2_path = dir.join("w2.json");

    let desc = MultisigDescriptor::from_hex(
        2,
        &[w1.keys[0].pubkey_hex.clone(), w2.keys[0].pubkey_hex.clone()],
    )
    .unwrap();
    let saved_vault = scruple::wallet::MultisigVault::new(
        "Test Vault".into(),
        2,
        vec![
            (
                "W1".into(),
                scruple::multisig_qr::CosignerRole::Desktop,
                w1.keys[0].pubkey_bytes().unwrap(),
            ),
            (
                "W2".into(),
                scruple::multisig_qr::CosignerRole::Phone,
                w2.keys[0].pubkey_bytes().unwrap(),
            ),
        ],
        1_733_530_000,
    )
    .unwrap();
    w1.upsert_multisig_vault(saved_vault).unwrap();
    w1.save(&w1_path).unwrap();
    w2.save(&w2_path).unwrap();
    let vault_hash = desc.addr_hash().unwrap();
    let recip_hash = recip.keys[0].addr_hash().unwrap();
    let recip_bech32m =
        format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &recip_hash);
    let vault_bech32m = format_address_bech32m(
        Network::Devnet,
        ADDR_VERSION_MULTISIG_SQISIGN_L1,
        &vault_hash,
    );

    // Boot a devnet node and mine mature coins to the 2-of-2 vault.
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    for _ in 0..3 {
        chain
            .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
            .unwrap();
    }
    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    let mature_utxo = vault_utxos
        .iter()
        .find(|(op, _)| op.height == 1)
        .cloned()
        .expect("mature vault UTXO at height 1");

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_sock, _cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_sock.to_string();

    // 1. Build a normal PartialTx (0.4 XSL to external recipient, ~0.5999 XSL vault change, 10k gr fee)
    //    and a high-fee PartialTx (0.05 XSL fee > 0.01 XSL and > 5% of spend).
    let partial = PartialTx::propose(
        desc.clone(),
        std::slice::from_ref(&mature_utxo),
        ADDR_VERSION_SQISIGN_L1,
        recip_hash,
        40_000_000,
        10_000,
    )
    .unwrap();
    let partial_path = dir.join("normal.partial.json");
    partial.save(&partial_path).unwrap();

    let high_fee_partial = PartialTx::propose(
        desc,
        std::slice::from_ref(&mature_utxo),
        ADDR_VERSION_SQISIGN_L1,
        recip_hash,
        40_000_000,
        5_000_000,
    )
    .unwrap();
    let high_fee_path = dir.join("high_fee.partial.json");
    high_fee_partial.save(&high_fee_path).unwrap();

    // 2a. `scruple multisig show` WITHOUT `--wallet` prints Bech32m addresses and MUST NOT
    //     blindly tag untrusted descriptor outputs as `[vault change]`.
    let show_no_wallet = Command::new(bin)
        .args(["multisig", "show", "--network", "devnet", "--in"])
        .arg(&partial_path)
        .output()
        .expect("spawn multisig show without wallet");
    assert!(
        show_no_wallet.status.success(),
        "multisig show failed: {}",
        String::from_utf8_lossy(&show_no_wallet.stderr)
    );
    let show_no_wallet_stdout = String::from_utf8_lossy(&show_no_wallet.stdout);
    assert!(
        show_no_wallet_stdout.contains(&recip_bech32m),
        "{show_no_wallet_stdout}"
    );
    assert!(
        show_no_wallet_stdout.contains(&vault_bech32m),
        "{show_no_wallet_stdout}"
    );
    assert!(
        show_no_wallet_stdout.contains("[external]"),
        "{show_no_wallet_stdout}"
    );
    assert!(
        !show_no_wallet_stdout.contains("[vault change]"),
        "without --wallet, untrusted descriptors must not be labeled [vault change]: {show_no_wallet_stdout}"
    );

    // 2b. `scruple multisig show` WITH `--wallet` classifies the locally saved vault's change
    //     as `[vault change]`, prints fee/rate, and shows signature progress.
    let show_out = Command::new(bin)
        .args(["multisig", "show", "--network", "devnet", "--in"])
        .arg(&partial_path)
        .arg("--wallet")
        .arg(&w1_path)
        .output()
        .expect("spawn multisig show with wallet");
    assert!(
        show_out.status.success(),
        "multisig show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(show_stdout.contains(&recip_bech32m), "{show_stdout}");
    assert!(show_stdout.contains(&vault_bech32m), "{show_stdout}");
    assert!(show_stdout.contains("[external]"), "{show_stdout}");
    assert!(show_stdout.contains("[vault change]"), "{show_stdout}");
    assert!(show_stdout.contains("10000 grains"), "{show_stdout}");
    assert!(show_stdout.contains("gr/B"), "{show_stdout}");
    assert!(show_stdout.contains("0/2 signatures"), "{show_stdout}");
    assert!(!show_stdout.contains("HIGH FEE"), "{show_stdout}");

    // High-fee `multisig show` MUST emit loud HIGH FEE warning.
    let show_hi = Command::new(bin)
        .args(["multisig", "show", "--network", "devnet", "--in"])
        .arg(&high_fee_path)
        .output()
        .expect("spawn multisig show high fee");
    assert!(show_hi.status.success());
    let show_hi_stdout = String::from_utf8_lossy(&show_hi.stdout);
    assert!(show_hi_stdout.contains("HIGH FEE"), "{show_hi_stdout}");
    assert!(
        show_hi_stdout.contains("5000000 grains"),
        "{show_hi_stdout}"
    );

    // 3. `multisig sign` WITHOUT `--yes` on non-interactive stdin MUST refuse, still print the full
    //    Bech32m inspection summary, and leave the PartialTx file untouched (0 signatures).
    let sign_refused = Command::new(bin)
        .args(["multisig", "sign", "--network", "devnet", "--in"])
        .arg(&partial_path)
        .arg("--wallet")
        .arg(&w1_path)
        .output()
        .expect("spawn multisig sign without --yes");
    assert!(
        !sign_refused.status.success(),
        "non-interactive multisig sign without --yes must fail"
    );
    let sign_refused_stdout = String::from_utf8_lossy(&sign_refused.stdout);
    let sign_refused_stderr = String::from_utf8_lossy(&sign_refused.stderr);
    assert!(
        sign_refused_stdout.contains(&recip_bech32m)
            && sign_refused_stdout.contains("10000 grains")
            && sign_refused_stdout.contains("[external]"),
        "stdout must show inspection summary before refusal: {sign_refused_stdout}"
    );
    assert!(
        sign_refused_stderr.contains("non-interactive") && sign_refused_stderr.contains("--yes"),
        "stderr must explain --yes requirement: {sign_refused_stderr}"
    );
    assert!(
        PartialTx::load(&partial_path)
            .unwrap()
            .signatures
            .is_empty(),
        "refused sign must not modify PartialTx on disk"
    );

    // 4. `multisig sign --yes` prints full summary and signs cleanly for both w1 and w2.
    for wp in [&w1_path, &w2_path] {
        let s = Command::new(bin)
            .args(["multisig", "sign", "--yes", "--network", "devnet", "--in"])
            .arg(&partial_path)
            .arg("--wallet")
            .arg(wp)
            .output()
            .expect("spawn multisig sign --yes");
        assert!(
            s.status.success(),
            "multisig sign --yes failed: {}",
            String::from_utf8_lossy(&s.stderr)
        );
        let s_stdout = String::from_utf8_lossy(&s.stdout);
        assert!(s_stdout.contains(&recip_bech32m), "{s_stdout}");
        assert!(s_stdout.contains("10000 grains"), "{s_stdout}");
    }
    assert_eq!(PartialTx::load(&partial_path).unwrap().signatures.len(), 2);

    // 5. `multisig finalize --broadcast` WITHOUT `--yes` MUST refuse non-interactively, print full
    //    summary, and NOT broadcast to mempool.
    let fin_refused = Command::new(bin)
        .args([
            "multisig",
            "finalize",
            "--broadcast",
            "--network",
            "devnet",
            "--in",
        ])
        .arg(&partial_path)
        .args(["--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("spawn finalize --broadcast without --yes");
    assert!(
        !fin_refused.status.success(),
        "non-interactive finalize --broadcast without --yes must fail"
    );
    let fin_refused_stdout = String::from_utf8_lossy(&fin_refused.stdout);
    let fin_refused_stderr = String::from_utf8_lossy(&fin_refused.stderr);
    assert!(
        fin_refused_stdout.contains(&recip_bech32m)
            && fin_refused_stdout.contains("10000 grains")
            && fin_refused_stdout.contains("2/2 signatures"),
        "finalize --broadcast must print inspection summary before refusal: {fin_refused_stdout}"
    );
    assert!(
        fin_refused_stderr.contains("non-interactive") && fin_refused_stderr.contains("--yes"),
        "stderr must explain --yes requirement: {fin_refused_stderr}"
    );
    assert_eq!(
        ctx.chain.lock().unwrap().mempool_len(),
        0,
        "refused finalize --broadcast must not submit tx"
    );

    // 6. `multisig finalize --broadcast --yes` prints full summary and broadcasts cleanly!
    let fin_ok = Command::new(bin)
        .args([
            "multisig",
            "finalize",
            "--broadcast",
            "--yes",
            "--network",
            "devnet",
            "--in",
        ])
        .arg(&partial_path)
        .args(["--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("spawn finalize --broadcast --yes");
    assert!(
        fin_ok.status.success(),
        "finalize --broadcast --yes failed: {}",
        String::from_utf8_lossy(&fin_ok.stderr)
    );
    let fin_ok_stdout = String::from_utf8_lossy(&fin_ok.stdout);
    assert!(fin_ok_stdout.contains(&recip_bech32m), "{fin_ok_stdout}");
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 1);

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
