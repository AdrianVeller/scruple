//! Round-3 adversarial hardening integration tests (hardening-verifier).
//!
//! End-to-end verification of fixes for:
//! - #1 (HIGH): Invalid-body header poisoning persists across `redb` restarts; honest equal-work
//!   block immediately becomes active tip & best header.
//! - #2 & #8 (HIGH/MEDIUM): `PartialTx` structural `outpoint <-> utxo` pairing guarantees node
//!   sighash match; poisoned/invalid cosigner signatures do not block finalization when threshold
//!   valid signatures exist; `sign_with_wallet` replaces stale invalid signatures.
//! - #3 (MEDIUM): Invalid multisig transactions sent over live TCP P2P increment misbehavior score
//!   and ban the peer.
//! - #6 (MEDIUM): `address_history` RPC pagination (`offset`, `limit`) returns accurate slices.
//! - #7 (MEDIUM): P2P broadcast respects `MAX_PEER_QUEUED_BYTES` backpressure without stalling
//!   healthy peers.
//! - #10 & #19 (MEDIUM/LOW): Reorg re-queues disconnected txs into mempool and re-fluffs them over
//!   live TCP P2P even if previously fluffed; confirmed txs are pruned from the Dandelion stem pool.
//! - #9 (MEDIUM): CLI `multisig propose` / `finalize --broadcast` tracks pending vault outpoints
//!   and supports `--exclude` / `--ignore-pending` so concurrent proposals do not double-select.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainError, ChainState};
use scruple::crypto::{format_address, parse_address, sign_message, SIG_LEN};
use scruple::p2p::{
    encode_hello, read_frame_with_magic, start_p2p_with_addr, write_frame_with_magic,
    DandelionConfig, NodeContext, MAX_PEER_QUEUED_BYTES, MSG_BLOCK, MSG_HELLO, MSG_PING, MSG_PONG,
    MSG_TX_FLUFF,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, BLOCK_VERSION, MAX_BLOCK_SIZE,
};
use scruple::pow::{next_target_bits, RandomXEngine};
use scruple::rpc::{call_rpc, start_rpc_with_addr, AddressHistoryEntry};
use scruple::types::{Block, BlockHeader, OutPoint, Output, Transaction, TxAuth, Utxo};
use scruple::wallet::{MultisigDescriptor, PartialSig, PartialTx, Wallet};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_adv3_{tag}_{}_{}",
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

fn sorted_utxos(chain: &ChainState, addr: [u8; 32]) -> Vec<(OutPoint, Utxo)> {
    let mut u = chain.utxos_for_addresses(&[addr]);
    u.sort_by_key(|(op, _)| *op);
    u
}

fn seal_block(chain: &ChainState, pow: &mut RandomXEngine, txs: Vec<Transaction>) -> Block {
    let (tmpl, seed, _h) = chain.build_block_template([0x11; 32]);
    let mut block = Block {
        header: tmpl.header,
        transactions: txs,
    };
    block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
    while !pow.verify_header(seed, &block.header).unwrap() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    block
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// #1 (HIGH): Valid-PoW header with invalid body (both inflated coinbase and invalid tx) is marked
/// invalid, excluded from `best_header_entry`, persists as invalid across `redb` restart, and an
/// honest equal-work block at the same height immediately becomes active tip & best header.
#[test]
fn finding1_invalid_body_header_poisoning_persists_and_honest_equal_work_wins() {
    let dir = temp_dir("f1_header_poison");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let evil_hash = [0xee; 32];

    let b3_hash;
    let evil_cb_b4;
    let evil_cb_hash;
    let evil_tx_b4;
    let evil_tx_hash;
    let evil_h5;
    let honest_b4;
    let withheld_h4;

    {
        let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
        // Mine 3 honest blocks so Block 1's coinbase is mature at height 4.
        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        assert_eq!(chain.height(), 3);
        b3_hash = chain.tip_hash();

        // 1) Valid-PoW block at height 4 with inflated coinbase (consensus-invalid body).
        evil_cb_b4 = seal_block(
            &chain,
            &mut pow,
            vec![Transaction::new_coinbase(4, evil_hash, BLOCK_REWARD + 1)],
        );
        evil_cb_hash = evil_cb_b4.header.block_hash();

        // 2) Valid-PoW block at height 4 with a bad SQIsign transaction (consensus-invalid body).
        let u = sorted_utxos(&chain, alice_hash);
        let mut bad_tx = alice
            .build_and_sign_tx(&[u[0].clone()], [0x55; 32], 30_000_000, 100_000)
            .unwrap();
        match &mut bad_tx.auth[0] {
            TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
            other => panic!("expected SingleSig, got {other:?}"),
        }
        evil_tx_b4 = seal_block(
            &chain,
            &mut pow,
            vec![
                Transaction::new_coinbase(4, evil_hash, BLOCK_REWARD + 100_000),
                bad_tx,
            ],
        );
        evil_tx_hash = evil_tx_b4.header.block_hash();

        // 3) Honest equal-work block at height 4.
        honest_b4 = seal_block(
            &chain,
            &mut pow,
            vec![Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD)],
        );

        // 4) Another valid-PoW header at height 4 whose body is never delivered (withheld).
        withheld_h4 = seal_block(
            &chain,
            &mut pow,
            vec![Transaction::new_coinbase(4, [0x99; 32], BLOCK_REWARD)],
        )
        .header;

        // Feed evil_cb_b4 header -> becomes best header (height 4).
        let (h, best) = chain
            .add_header(evil_cb_b4.header.clone(), &mut pow)
            .unwrap();
        assert_eq!((h, best), (4, true));
        assert_eq!(chain.best_header_hash(), evil_cb_hash);

        // Extend evil_cb_b4 with a valid-PoW descendant header at height 5 (evil_h5).
        let seed_5 = chain.randomx_seed_for(5, evil_cb_hash);
        let mut recent = Vec::new();
        for hh in 0..=3 {
            recent.push(chain.get_header_by_height(hh).unwrap());
        }
        recent.push(evil_cb_b4.header.clone());
        let bits_5 = next_target_bits(&params, &recent);
        let mut h5 = BlockHeader {
            version: BLOCK_VERSION,
            prev_hash: evil_cb_hash,
            merkle_root: [0x55; 32],
            timestamp: now_unix_secs().max(evil_cb_b4.header.timestamp + 1),
            target_bits: bits_5,
            nonce: 0,
        };
        while !pow.verify_header(seed_5, &h5).unwrap() {
            h5.nonce = h5.nonce.wrapping_add(1);
        }
        evil_h5 = h5;
        let (h5_num, best5) = chain.add_header(evil_h5.clone(), &mut pow).unwrap();
        assert_eq!((h5_num, best5), (5, true));
        assert_eq!(chain.best_header_hash(), evil_h5.block_hash());
        assert_eq!(chain.header_height(), 5);

        // Delivering evil_cb_b4's invalid body marks evil_cb_hash invalid and immediately rolls
        // best_header back to b3 (excluding both evil_cb_b4 and its descendant evil_h5).
        assert!(matches!(
            chain.add_block(evil_cb_b4.clone(), &mut pow),
            Err(ChainError::BadCoinbase(_))
        ));
        assert!(chain.is_header_invalid(&evil_cb_hash));
        assert_eq!(chain.best_header_hash(), b3_hash);
        assert_eq!(chain.header_height(), 3);
        assert!(chain.missing_blocks_on_best_header_chain(10).is_empty());

        // Same for evil_tx_b4 (invalid SQIsign tx in body).
        assert_eq!(
            chain
                .add_header(evil_tx_b4.header.clone(), &mut pow)
                .unwrap(),
            (4, true)
        );
        assert_eq!(chain.best_header_hash(), evil_tx_hash);
        assert!(matches!(
            chain.add_block(evil_tx_b4.clone(), &mut pow),
            Err(ChainError::InvalidTx(_))
        ));
        assert!(chain.is_header_invalid(&evil_tx_hash));
        assert_eq!(chain.best_header_hash(), b3_hash);
        assert_eq!(chain.header_height(), 3);
    }

    // Reopen from redb on disk: invalidation must persist across restart!
    {
        let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
        assert!(chain.is_header_invalid(&evil_cb_hash));
        assert!(chain.is_header_invalid(&evil_tx_hash));
        assert_eq!(chain.best_header_hash(), b3_hash);
        assert_eq!(chain.header_height(), 3);

        // Re-submitting invalidated headers, blocks, or descendants is rejected immediately.
        assert!(matches!(
            chain.add_header(evil_cb_b4.header.clone(), &mut pow),
            Err(ChainError::InvalidBlock(_))
        ));
        assert!(matches!(
            chain.add_block(evil_cb_b4, &mut pow),
            Err(ChainError::InvalidBlock(_))
        ));
        assert!(matches!(
            chain.add_header(evil_h5, &mut pow),
            Err(ChainError::InvalidBlock(_))
        ));
        assert!(matches!(
            chain.add_block(evil_tx_b4, &mut pow),
            Err(ChainError::InvalidBlock(_))
        ));

        // Even if a header-only equal-work block (withheld_h4) is currently best_header,
        // an honest equal-work block (honest_b4) immediately becomes BOTH active tip & best header!
        assert_eq!(
            chain.add_header(withheld_h4.clone(), &mut pow).unwrap(),
            (4, true)
        );
        assert_eq!(chain.best_header_hash(), withheld_h4.block_hash());

        let (h4, became_tip) = chain.add_block(honest_b4.clone(), &mut pow).unwrap();
        assert_eq!((h4, became_tip), (4, true));
        assert_eq!(chain.tip_hash(), honest_b4.header.block_hash());
        assert_eq!(chain.best_header_hash(), honest_b4.header.block_hash());
        assert!(chain.missing_blocks_on_best_header_chain(10).is_empty());
    }

    let _ = fs::remove_dir_all(&dir);
}

/// #2 & #8 (HIGH/MEDIUM): `PartialTx` pairing guarantees sighash matches node; a poisoned/invalid
/// signature from cosigner 3 does NOT block finalization when cosigners 1 & 2 provide valid
/// signatures; `sign_with_wallet` replaces a stale invalid signature.
#[test]
fn finding2_and_8_partial_tx_pairing_and_poisoned_cosigner_sig_recovery() {
    let dir = temp_dir("f2_f8_partial");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (bob, _) = Wallet::create_new();
    let bob_hash = bob.keys[0].addr_hash().unwrap();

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

    // Mine 4 blocks to the 2-of-3 vault so Block 1 & Block 2 coinbases are both mature at height 4.
    for _ in 0..4 {
        chain
            .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
            .unwrap();
    }
    let vault_utxos = sorted_utxos(&chain, vault_hash);
    assert!(vault_utxos.len() >= 2);
    // Deliberately pass UTXOs in reversed order; PartialTx must bind each outpoint to its UTXO
    // in strictly ascending OutPoint order.
    let reversed_two = vec![vault_utxos[1].clone(), vault_utxos[0].clone()];

    let mut partial = PartialTx::propose(
        desc.clone(),
        &reversed_two,
        ADDR_VERSION_SQISIGN_L1,
        bob_hash,
        150_000_000, // 1.5 XSL -> requires BOTH UTXOs!
        200_000,
    )
    .expect("propose 2-input vault spend");
    assert_eq!(partial.spent_inputs.len(), 2);
    assert_eq!(partial.spent_inputs[0].outpoint, vault_utxos[0].0);
    assert_eq!(partial.spent_inputs[0].utxo, vault_utxos[0].1);
    assert_eq!(partial.spent_inputs[1].outpoint, vault_utxos[1].0);
    assert_eq!(partial.spent_inputs[1].utxo, vault_utxos[1].1);

    // Sighash MUST match the node's sighash over the canonically ordered spent UTXOs.
    let node_sighash = partial
        .unsigned_tx()
        .sighash(&[vault_utxos[0].1.clone(), vault_utxos[1].1.clone()]);
    assert_eq!(partial.sighash().unwrap(), node_sighash);

    // Reordering `spent_inputs` or loading legacy unpaired JSON MUST be rejected.
    let mut swapped = partial.clone();
    swapped.spent_inputs.swap(0, 1);
    assert!(swapped.validate().is_err());
    assert!(swapped.sighash().is_err());
    assert!(swapped.sign_with_wallet(&c1).is_err());
    assert!(swapped.finalize().is_err());
    let bad_path = dir.join("swapped.json");
    swapped.save(&bad_path).unwrap();
    assert!(PartialTx::load(&bad_path).is_err());

    let legacy_path = dir.join("legacy_unpaired.json");
    let legacy_json = serde_json::json!({
        "inputs": [vault_utxos[0].0, vault_utxos[1].0],
        "outputs": partial.outputs,
        "spent_utxos": [vault_utxos[1].1, vault_utxos[0].1],
        "multisig_descriptors": partial.multisig_descriptors,
        "signatures": [],
    });
    fs::write(&legacy_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
    assert!(PartialTx::load(&legacy_path).is_err());

    // #8: Inject a poisoned/invalid signature from cosigner 3, a stale/invalid signature for
    // cosigner 1, and a malformed hex entry.
    partial.signatures.push(PartialSig {
        addr_hash_hex: hex::encode(vault_hash),
        pubkey_hex: c3.keys[0].pubkey_hex.clone(),
        sig_hex: hex::encode([0xAAu8; SIG_LEN]),
    });
    partial.signatures.push(PartialSig {
        addr_hash_hex: hex::encode(vault_hash),
        pubkey_hex: c1.keys[0].pubkey_hex.clone(),
        sig_hex: hex::encode([0xBBu8; SIG_LEN]),
    });
    partial.signatures.push(PartialSig {
        addr_hash_hex: "not-hex".into(),
        pubkey_hex: "not-hex".into(),
        sig_hex: "not-hex".into(),
    });

    // Progress must report 0 valid signatures despite 3 entries present.
    let prog0 = partial.signature_progress().unwrap();
    assert_eq!(prog0.len(), 1);
    assert_eq!(prog0[0].1, 0);
    assert_eq!(prog0[0].2, 2);
    assert!(partial.finalize().is_err());

    // `sign_with_wallet(&c1)` MUST replace cosigner 1's stale invalid signature with a valid one!
    assert_eq!(partial.sign_with_wallet(&c1).unwrap(), 1);
    assert_eq!(
        partial.sign_with_wallet(&c1).unwrap(),
        0,
        "subsequent sign with valid sig must be idempotent"
    );
    let prog1 = partial.signature_progress().unwrap();
    assert_eq!(prog1[0].1, 1);
    assert!(partial.finalize().is_err());

    // Cosigner 2 adds the 2nd valid signature; cosigner 3's poisoned signature is STILL present,
    // yet `finalize()` MUST ignore it and produce a valid consensus transaction!
    assert_eq!(partial.sign_with_wallet(&c2).unwrap(), 1);
    let final_tx = partial
        .finalize()
        .expect("poisoned cosigner 3 sig must not block valid 2-of-3 finalization");

    // Verify the node itself accepts and confirms the finalized multisig transaction!
    let (txid, fee) = chain
        .add_to_mempool(final_tx)
        .expect("node mempool must accept finalized 2-of-3 tx");
    assert_eq!(fee, 200_000);
    let (b5, h5, _) = chain.mine_one_block(bob_hash, &mut pow).unwrap();
    assert_eq!(h5, 5);
    assert!(b5.transactions.iter().any(|t| t.txid() == txid));
    assert!(chain
        .utxos_for_addresses(&[bob_hash])
        .iter()
        .any(|(_, u)| u.output.amount == 150_000_000));

    let _ = fs::remove_dir_all(&dir);
}

/// #3 (MEDIUM): Sending an invalid multisig transaction over live TCP P2P increments peer
/// misbehavior score and bans the peer (tested for both corrupted SQIsign multisig signature
/// and mismatched pubkey set / auth entries).
#[test]
fn finding3_invalid_multisig_tx_over_tcp_p2p_scores_and_bans_peer() {
    let params = NetworkParams::for_network(Network::Devnet);
    let local_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (evil1, _) = Wallet::create_new();
    let (evil2, _) = Wallet::create_new();
    let (evil3, _) = Wallet::create_new();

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

    // Shared helper to build a chain with a mature xsl2: vault UTXO and a valid finalized tx.
    let build_fixture = || {
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        for _ in 0..3 {
            chain
                .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
                .unwrap();
        }
        let u = sorted_utxos(&chain, vault_hash);
        let mut p = PartialTx::propose(
            desc.clone(),
            &[u[0].clone()],
            ADDR_VERSION_SQISIGN_L1,
            [0x77; 32],
            40_000_000,
            100_000,
        )
        .unwrap();
        p.sign_with_wallet(&c1).unwrap();
        p.sign_with_wallet(&c2).unwrap();
        let valid_tx = p.finalize().unwrap();
        (chain, u[0].1.clone(), valid_tx)
    };

    // Case A: Corrupted SQIsign multisig signature bytes -> score increases & peer banned.
    {
        let (chain, _utxo, mut bad_sig_tx) = build_fixture();
        match &mut bad_sig_tx.auth[0] {
            TxAuth::Multisig { sigs, .. } => sigs[0].1[0] ^= 0xff,
            other => panic!("expected Multisig auth, got {other:?}"),
        }

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut peer = TcpStream::connect(addr).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut peer, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut peer,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(3, [0u8; 32], ""),
        )
        .unwrap();

        write_frame_with_magic(
            &mut peer,
            params.p2p_magic,
            MSG_TX_FLUFF,
            &bad_sig_tx.to_bytes(),
        )
        .unwrap();

        assert!(
            wait_until(Duration::from_secs(5), || ctx.is_banned(local_ip)),
            "corrupted SQIsign multisig tx must ban peer (score={})",
            ctx.misbehavior_score(local_ip)
        );
        assert!(ctx.misbehavior_score(local_ip) >= 100);
        ctx.shutdown();
    }

    // Case B: Structurally valid 2-of-3 multisig signed by an unrelated keyset
    // ("auth entries do not match spent UTXO addresses") -> score increases & peer banned.
    {
        let (chain, spent_utxo, mut wrong_keyset_tx) = build_fixture();
        let wrong_desc = MultisigDescriptor::new(
            2,
            vec![
                evil1.keys[0].pubkey_bytes().unwrap(),
                evil2.keys[0].pubkey_bytes().unwrap(),
                evil3.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let sh = wrong_keyset_tx.sighash(&[spent_utxo]);
        let evil_wallets = [&evil1, &evil2, &evil3];
        let sorted_evil: Vec<&Wallet> = wrong_desc
            .pubkeys
            .iter()
            .map(|pk| {
                *evil_wallets
                    .iter()
                    .find(|w| w.keys[0].pubkey_bytes().unwrap() == *pk)
                    .unwrap()
            })
            .collect();
        let sig0 = sign_message(&sorted_evil[0].keys[0].secret_key_bytes().unwrap(), &sh).unwrap();
        let sig1 = sign_message(&sorted_evil[1].keys[0].secret_key_bytes().unwrap(), &sh).unwrap();
        wrong_keyset_tx.auth = vec![TxAuth::multisig(
            2,
            wrong_desc.pubkeys,
            vec![(0, sig0), (1, sig1)],
        )];

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut peer = TcpStream::connect(addr).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut peer, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut peer,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(3, [0u8; 32], ""),
        )
        .unwrap();

        write_frame_with_magic(
            &mut peer,
            params.p2p_magic,
            MSG_TX_FLUFF,
            &wrong_keyset_tx.to_bytes(),
        )
        .unwrap();

        assert!(
            wait_until(Duration::from_secs(5), || ctx.is_banned(local_ip)),
            "mismatched multisig keyset tx must ban peer (score={})",
            ctx.misbehavior_score(local_ip)
        );
        assert!(ctx.misbehavior_score(local_ip) >= 100);
        ctx.shutdown();
    }
}

/// #6 (MEDIUM): `address_history` RPC pagination (`offset`, `limit`) returns accurate slices
/// across confirmed and unconfirmed mempool entries.
#[test]
fn finding6_address_history_rpc_pagination() {
    let dir = temp_dir("f6_addr_hist");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let alice_hex = hex::encode(alice_hash);
    let bob_hash = [0x66; 32];

    // Mine 6 blocks to Alice + submit 1 unconfirmed mempool tx -> 7 history entries total.
    for _ in 0..6 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let u = sorted_utxos(&chain, alice_hash);
    let tx = alice
        .build_and_sign_tx(&[u[0].clone()], bob_hash, 35_000_000, 100_000)
        .unwrap();
    let mempool_txid = hex::encode(tx.txid());
    chain.add_to_mempool(tx).unwrap();

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // Unpaginated default returns all 7 entries: mempool first, then blocks 6..=1.
    let all: Vec<AddressHistoryEntry> = serde_json::from_value(
        call_rpc(
            &addr_str,
            "address_history",
            serde_json::json!({ "addr_hashes": [&alice_hex] }),
            Some(&cookie),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(all.len(), 7);
    assert_eq!(all[0].txid, mempool_txid);
    assert_eq!(all[0].block_height, None);
    assert_eq!(all[1].block_height, Some(6));
    assert_eq!(all[6].block_height, Some(1));

    // Paginate in slices of 2 (offsets 0, 2, 4, 6 -> lengths 2, 2, 2, 1).
    let expected_lens = [(0usize, 2usize), (2, 2), (4, 2), (6, 1)];
    let mut reconstructed = Vec::new();
    for (offset, exp_len) in expected_lens {
        let page: Vec<AddressHistoryEntry> = serde_json::from_value(
            call_rpc(
                &addr_str,
                "address_history",
                serde_json::json!({
                    "addr_hashes": [&alice_hex],
                    "limit": 2,
                    "offset": offset,
                }),
                Some(&cookie),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            page.len(),
            exp_len,
            "unexpected page len at offset {offset}"
        );
        reconstructed.extend(page);
    }
    let all_ids: Vec<&str> = all.iter().map(|e| e.txid.as_str()).collect();
    let rec_ids: Vec<&str> = reconstructed.iter().map(|e| e.txid.as_str()).collect();
    assert_eq!(rec_ids, all_ids);

    // Offset past end returns empty; huge limit clamps cleanly; invalid limit=0 errors.
    let empty: Vec<AddressHistoryEntry> = serde_json::from_value(
        call_rpc(
            &addr_str,
            "address_history",
            serde_json::json!({
                "addr_hashes": [&alice_hex],
                "limit": 10_000,
                "offset": 50,
            }),
            Some(&cookie),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(empty.is_empty());

    assert!(call_rpc(
        &addr_str,
        "address_history",
        serde_json::json!({ "addr_hashes": [&alice_hex], "limit": 0 }),
        Some(&cookie),
    )
    .is_err());

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/// #7 (MEDIUM): P2P broadcast respects `MAX_PEER_QUEUED_BYTES` backpressure — a stalled peer that
/// stops reading cannot cause unbounded memory queuing or block broadcasts to a healthy peer.
#[test]
fn finding7_p2p_broadcast_respects_max_peer_queued_bytes_backpressure() {
    let params = NetworkParams::for_network(Network::Devnet);
    let chain = ChainState::new_in_memory(params);
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let p2p_addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    // Build a ~900 KB block payload (well under MAX_BLOCK_SIZE = 1 MB so it encodes as a valid frame).
    let big_outputs = vec![Output::new_v1([0x22; 32], 100_000); 1_024];
    let dummy_tx = Transaction {
        coinbase_height: None,
        inputs: vec![OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        }],
        outputs: big_outputs,
        auth: vec![],
    };
    let mut txs = vec![Transaction::new_coinbase(1, [0x11; 32], BLOCK_REWARD)];
    for _ in 0..24 {
        txs.push(dummy_tx.clone());
    }
    let big_block = Block {
        header: ctx
            .chain
            .lock()
            .unwrap()
            .build_block_template([0x11; 32])
            .0
            .header,
        transactions: txs,
    };
    let block_len = big_block.to_bytes().len();
    assert!(
        block_len > 800_000 && block_len < MAX_BLOCK_SIZE,
        "expected ~900KB test block, got {block_len} bytes"
    );

    // 1) Connect stalled peer: complete HELLO, then stop reading from its socket completely.
    let mut stalled = TcpStream::connect(p2p_addr).unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert_eq!(
        read_frame_with_magic(&mut stalled, params.p2p_magic)
            .unwrap()
            .0,
        MSG_HELLO
    );
    write_frame_with_magic(
        &mut stalled,
        params.p2p_magic,
        MSG_HELLO,
        &encode_hello(0, [0u8; 32], ""),
    )
    .unwrap();

    // 2) Connect healthy peer: complete HELLO and drain frames continuously on a background thread.
    let mut healthy = TcpStream::connect(p2p_addr).unwrap();
    healthy
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    assert_eq!(
        read_frame_with_magic(&mut healthy, params.p2p_magic)
            .unwrap()
            .0,
        MSG_HELLO
    );
    write_frame_with_magic(
        &mut healthy,
        params.p2p_magic,
        MSG_HELLO,
        &encode_hello(0, [0u8; 32], ""),
    )
    .unwrap();

    assert!(wait_until(Duration::from_secs(3), || {
        ctx.connected_peer_count() == 2
    }));

    let healthy_blocks = Arc::new(AtomicUsize::new(0));
    let healthy_stop = Arc::new(AtomicBool::new(false));
    let hb = Arc::clone(&healthy_blocks);
    let hs = Arc::clone(&healthy_stop);
    let magic = params.p2p_magic;
    let healthy_reader = thread::spawn(move || {
        while !hs.load(Ordering::Relaxed) {
            match read_frame_with_magic(&mut healthy, magic) {
                Ok((MSG_BLOCK, _)) => {
                    hb.fetch_add(1, Ordering::Relaxed);
                }
                Ok(_) => {}
                Err(scruple::p2p::FrameError::Io(ref e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
    });

    // Broadcast enough ~900 KB blocks (> 3.5x MAX_PEER_QUEUED_BYTES = 28+ MB) to exceed both the
    // loopback TCP socket buffer and MAX_PEER_QUEUED_BYTES (8 MB) on the stalled peer.
    // Pace slightly (5 ms between 900 KB bursts = ~185 ms total) so a healthy reader on a loaded
    // 2-vCPU CI runner isn't starved by an instantaneous 33 MB zero-yield burst, while the
    // stalled peer (which reads nothing) still hits MAX_PEER_QUEUED_BYTES backpressure cleanly.
    let total_broadcasts = ((MAX_PEER_QUEUED_BYTES * 4) / block_len).max(32);
    let start = Instant::now();
    for _ in 0..total_broadcasts {
        ctx.broadcast_block(&big_block);
        thread::sleep(Duration::from_millis(5));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "broadcast_block must never block on stalled peer (took {elapsed:?})"
    );

    // Healthy peer MUST receive every single broadcasted block!
    assert!(
        wait_until(Duration::from_secs(10), || {
            healthy_blocks.load(Ordering::Relaxed) == total_broadcasts
        }),
        "healthy peer only received {}/{total_broadcasts} blocks",
        healthy_blocks.load(Ordering::Relaxed)
    );

    // Now verify stalled peer dropped excess blocks due to MAX_PEER_QUEUED_BYTES backpressure
    // (and still responds to PING after draining, proving control frames stay intact).
    write_frame_with_magic(
        &mut stalled,
        params.p2p_magic,
        MSG_PING,
        &99u64.to_le_bytes(),
    )
    .unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    let mut stalled_blocks = 0usize;
    let mut got_pong = false;
    loop {
        match read_frame_with_magic(&mut stalled, params.p2p_magic) {
            Ok((MSG_BLOCK, _)) => stalled_blocks += 1,
            Ok((MSG_PONG, _)) => {
                got_pong = true;
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert!(
        stalled_blocks < total_broadcasts,
        "expected backpressure to drop blocks on stalled peer, but it received all {stalled_blocks}/{total_broadcasts}"
    );
    assert!(
        got_pong,
        "control frame (MSG_PONG) must still succeed after backpressure"
    );

    healthy_stop.store(true, Ordering::Relaxed);
    ctx.shutdown();
    let _ = healthy_reader.join();
}

/// #10 & #19 (MEDIUM/LOW): After a reorg disconnects a block containing valid txs, those txs are
/// re-added to mempool and re-fluffed over live TCP P2P to peers (even if previously fluffed),
/// and confirmed txs are pruned from the Dandelion stem pool.
#[test]
fn finding10_and_19_reorg_refluffs_txs_and_prunes_dandelion_stem_pool() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x71; 32];
    let carol_hash = [0x72; 32];
    let fork_miner = [0x99; 32];

    // Build shared 4-block base chain across Node A, Node B, and a private competing fork miner.
    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);
    let mut chain_fork = ChainState::new_in_memory(params);
    for _ in 0..4 {
        let (blk, _, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        chain_b.add_block(blk.clone(), &mut pow).unwrap();
        chain_fork.add_block(blk, &mut pow).unwrap();
    }

    let u = sorted_utxos(&chain_a, alice_hash);
    let tx_fluffed = alice
        .build_and_sign_tx(&[u[0].clone()], bob_hash, 30_000_000, 100_000)
        .unwrap();
    let tx_stemmed = alice
        .build_and_sign_tx(&[u[1].clone()], carol_hash, 30_000_000, 100_000)
        .unwrap();
    let tx_fluffed_id = tx_fluffed.txid();
    let tx_stemmed_id = tx_stemmed.txid();

    let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![]);
    ctx_b.set_dandelion_config(DandelionConfig {
        epoch_duration: Duration::from_secs(600),
        embargo_duration: Duration::from_secs(60),
        stem_probability: 1.0,
    });
    let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![addr_b.to_string()]);
    ctx_a.set_dandelion_config(DandelionConfig {
        epoch_duration: Duration::from_secs(600),
        embargo_duration: Duration::from_secs(60),
        stem_probability: 1.0,
    });
    let _addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        ctx_a.connected_peer_count() == 1 && ctx_b.connected_peer_count() == 1
    }));

    // Submit both txs to Node A: `tx_fluffed` via fluff, `tx_stemmed` via stem.
    {
        let mut c = ctx_a.chain.lock().unwrap();
        c.add_to_mempool(tx_fluffed.clone()).unwrap();
        c.add_to_mempool(tx_stemmed.clone()).unwrap();
    }
    ctx_a.relay_tx(&tx_fluffed, false);
    ctx_a.relay_tx(&tx_stemmed, true);
    assert!(ctx_a.dandelion_is_fluffed(&tx_fluffed_id));
    assert_eq!(ctx_a.dandelion_stem_pool_len(), 1);

    // Wait for Node B to receive tx_fluffed over TCP.
    assert!(wait_until(Duration::from_secs(5), || {
        ctx_b.chain.lock().unwrap().mempool_contains(&tx_fluffed_id)
    }));

    // Mine Block 5A confirming BOTH txs on Node A, submit via `submit_local_block`.
    let block_5a = {
        let (mut tpl, seed, _) = ctx_a
            .chain
            .lock()
            .unwrap()
            .try_build_block_template_to(ADDR_VERSION_SQISIGN_L1, alice_hash)
            .unwrap();
        while !pow.verify_header(seed, &tpl.header).unwrap() {
            tpl.header.nonce = tpl.header.nonce.wrapping_add(1);
        }
        tpl
    };
    assert_eq!(block_5a.transactions.len(), 3);
    assert_eq!(ctx_a.submit_local_block(block_5a).unwrap(), (5, true));

    // #19: Confirmed tx MUST be immediately pruned from Node A's Dandelion stem pool!
    assert_eq!(
        ctx_a.dandelion_stem_pool_len(),
        0,
        "confirmed tx must be pruned from Dandelion stem_pool"
    );

    // Wait for Node B to confirm Block 5A (and prune both txs from its mempool).
    assert!(wait_until(Duration::from_secs(5), || {
        let c = ctx_b.chain.lock().unwrap();
        c.height() == 5 && c.mempool_len() == 0
    }));

    // Now build a heavier competing 2-block fork (5B -> 6B) WITHOUT either tx, and submit to A!
    let (block_5b, _, _) = chain_fork.mine_one_block(fork_miner, &mut pow).unwrap();
    let (block_6b, _, _) = chain_fork.mine_one_block(fork_miner, &mut pow).unwrap();
    let tip_6b = block_6b.header.block_hash();

    // Also deliver 5B to Node B so when Node A broadcasts 6B, Node B can connect 6B immediately.
    assert_eq!(
        ctx_a.submit_local_block(block_5b.clone()).unwrap(),
        (5, false)
    );
    assert_eq!(ctx_b.submit_local_block(block_5b).unwrap(), (5, false));

    // Submitting 6B to Node A triggers the reorg on A -> broadcasts 6B -> re-fluffs BOTH txs to B!
    assert_eq!(ctx_a.submit_local_block(block_6b).unwrap(), (6, true));
    {
        let c = ctx_a.chain.lock().unwrap();
        assert_eq!(c.tip_hash(), tip_6b);
        assert!(c.mempool_contains(&tx_fluffed_id));
        assert!(c.mempool_contains(&tx_stemmed_id));
    }

    // #10: Node B MUST reorg to 6B AND receive BOTH re-fluffed txs in its mempool over live TCP
    // (including `tx_fluffed`, even though it was previously fluffed before Block 5A!).
    assert!(
        wait_until(Duration::from_secs(10), || {
            let c = ctx_b.chain.lock().unwrap();
            c.tip_hash() == tip_6b
                && c.mempool_contains(&tx_fluffed_id)
                && c.mempool_contains(&tx_stemmed_id)
        }),
        "Node B did not receive re-fluffed txs after reorg (height={}, has_fluffed={}, has_stemmed={})",
        ctx_b.chain.lock().unwrap().height(),
        ctx_b.chain.lock().unwrap().mempool_contains(&tx_fluffed_id),
        ctx_b.chain.lock().unwrap().mempool_contains(&tx_stemmed_id),
    );

    ctx_a.shutdown();
    ctx_b.shutdown();
}

/// #9 (MEDIUM): CLI `multisig propose` / `finalize --broadcast` tracks pending vault outpoints in
/// `<data-dir>/pending-multisig.json` and supports `--exclude` / `--ignore-pending` so a second
/// proposal does not double-select a pending vault UTXO.
#[test]
fn finding9_cli_multisig_pending_outpoints_and_exclude_flag() {
    let bin = env!("CARGO_BIN_EXE_scruple");
    let dir = temp_dir("f9_cli_pending");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();

    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let chain = ChainState::open(params, &data_dir, &mut pow).unwrap();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // 1. Create 3 cosigner wallets and derive a 2-of-3 xsl2: vault.
    let w1 = dir.join("c1.json");
    let w2 = dir.join("c2.json");
    let w3 = dir.join("c3.json");
    let mut pks = Vec::new();
    for wp in [&w1, &w2, &w3] {
        let out = Command::new(bin)
            .args(["wallet", "new", "--wallet"])
            .arg(wp)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pk_out = Command::new(bin)
            .args(["wallet", "pubkey", "--wallet"])
            .arg(wp)
            .args(["--index", "0"])
            .output()
            .unwrap();
        assert!(pk_out.status.success());
        pks.push(String::from_utf8(pk_out.stdout).unwrap().trim().to_string());
    }

    let addr_out = Command::new(bin)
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
        .unwrap();
    assert!(addr_out.status.success());
    let vault_addr = String::from_utf8(addr_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    let (_, vault_hash) = parse_address(&vault_addr).unwrap();

    let (recip_w, _) = Wallet::create_new();
    let recip_addr = format_address(
        ADDR_VERSION_SQISIGN_L1,
        &recip_w.keys[0].addr_hash().unwrap(),
    );

    // 2. Mine 2 blocks directly to the vault + 2 padding blocks to recipient so EXACTLY 2 vault
    //    UTXOs (heights 1 & 2) are mature at tip height 4 (devnet maturity = 2 -> spend_height 5).
    call_rpc(
        &rpc_str,
        "mine",
        serde_json::json!({ "address": vault_addr, "blocks": 2 }),
        Some(&cookie),
    )
    .unwrap();
    call_rpc(
        &rpc_str,
        "mine",
        serde_json::json!({ "address": recip_addr, "blocks": 2 }),
        Some(&cookie),
    )
    .unwrap();

    let propose_cmd = |out_path: &PathBuf, extra_args: &[&str]| {
        let mut cmd = Command::new(bin);
        cmd.args(["multisig", "propose", "--rpc", &rpc_str, "--data-dir"])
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
                &recip_addr,
                "--amount",
                "0.4",
                "--fee",
                "0.001",
                "--out",
            ])
            .arg(out_path)
            .args(extra_args);
        cmd.output().unwrap()
    };

    // 3. First proposal selects one mature vault UTXO and records it in pending-multisig.json.
    let p1_path = dir.join("partial1.json");
    let out1 = propose_cmd(&p1_path, &[]);
    assert!(
        out1.status.success(),
        "propose 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(data_dir.join("pending-multisig.json").exists());
    let p1 = PartialTx::load(&p1_path).unwrap();
    assert_eq!(p1.spent_inputs.len(), 1);
    let op1 = p1.spent_inputs[0].outpoint;

    // 4. Second back-to-back proposal MUST skip op1 and select the OTHER mature vault UTXO!
    let p2_path = dir.join("partial2.json");
    let out2 = propose_cmd(&p2_path, &[]);
    assert!(
        out2.status.success(),
        "propose 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let p2 = PartialTx::load(&p2_path).unwrap();
    assert_eq!(p2.spent_inputs.len(), 1);
    let op2 = p2.spent_inputs[0].outpoint;
    assert_ne!(
        op1, op2,
        "second proposal must not double-select pending outpoint {op1:?}"
    );

    // 5. Third proposal has no unreserved mature UTXOs left -> fails with helpful pending message!
    let p3_path = dir.join("partial3.json");
    let out3 = propose_cmd(&p3_path, &[]);
    assert!(
        !out3.status.success(),
        "3rd proposal must fail while both UTXOs are pending"
    );
    let err3 = String::from_utf8_lossy(&out3.stderr);
    assert!(
        err3.contains("pending-multisig.json") || err3.contains("--ignore-pending"),
        "expected helpful pending-UTXO error, got: {err3}"
    );

    // 6. Test `--ignore-pending` + explicit `--exclude <op1>`: must select op2 (not op1)!
    let p_excl_path = dir.join("partial_excl.json");
    let excl_arg = format!("{}:{}:{}", op1.height, op1.tx_index, op1.out_index);
    let out_excl = propose_cmd(&p_excl_path, &["--ignore-pending", "--exclude", &excl_arg]);
    assert!(
        out_excl.status.success(),
        "propose with --exclude failed: {}",
        String::from_utf8_lossy(&out_excl.stderr)
    );
    let p_excl = PartialTx::load(&p_excl_path).unwrap();
    assert_eq!(p_excl.spent_inputs[0].outpoint, op2);

    // 7. Sign & broadcast BOTH p1 and p2 concurrently -> BOTH must enter mempool cleanly!
    for p_path in [&p1_path, &p2_path] {
        for wp in [&w1, &w2] {
            let s = Command::new(bin)
                .args(["multisig", "sign", "--yes", "--in"])
                .arg(p_path)
                .arg("--wallet")
                .arg(wp)
                .output()
                .unwrap();
            assert!(
                s.status.success(),
                "sign failed: {}",
                String::from_utf8_lossy(&s.stderr)
            );
        }
        let f = Command::new(bin)
            .args(["multisig", "finalize", "--yes", "--in"])
            .arg(p_path)
            .args(["--broadcast", "--rpc", &rpc_str, "--data-dir"])
            .arg(&data_dir)
            .output()
            .unwrap();
        assert!(
            f.status.success(),
            "finalize --broadcast failed: {}",
            String::from_utf8_lossy(&f.stderr)
        );
    }
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 2);

    // 8. Confirm both spends in Block 5 -> next proposal auto-reconciles pending-multisig.json
    //    and succeeds cleanly using the newly available UTXOs!
    call_rpc(
        &rpc_str,
        "mine",
        serde_json::json!({ "address": recip_addr, "blocks": 1 }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 0);
    let live_ops: HashSet<OutPoint> = ctx
        .chain
        .lock()
        .unwrap()
        .utxos_for_addresses(&[vault_hash])
        .into_iter()
        .map(|(op, _)| op)
        .collect();
    assert!(!live_ops.contains(&op1) && !live_ops.contains(&op2));

    let p4_path = dir.join("partial4.json");
    let out4 = propose_cmd(&p4_path, &[]);
    assert!(
        out4.status.success(),
        "post-confirmation propose should auto-reconcile pending store: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    let p4 = PartialTx::load(&p4_path).unwrap();
    assert!(live_ops.contains(&p4.spent_inputs[0].outpoint));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
