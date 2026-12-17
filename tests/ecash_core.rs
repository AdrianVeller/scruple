use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::crypto::{format_address, format_address_bech32m, generate_keypair_from_seed};
use scruple::ecash::{
    decode_token_preview, ecash_network_dir, normalize_token_input, parse_mint_urls,
    rekey_ecash_passphrase, CustodyMode, EcashActivityKind, EcashActivityRecord, EcashError,
    EcashSession, FederationStatus, MeltSpeed, MeltState, MintQuoteState, OutgoingTokenRecord,
    OutgoingTokenStatus, DEFAULT_SOFT_BALANCE_CAP_GRAINS, OUTGOING_FILE,
};
use scruple::params::{
    Network, ADDR_VERSION_SQISIGN_L1, DEFAULT_MAINNET_MINT_NAME, DEFAULT_MAINNET_MINT_URL,
    DEFAULT_TESTNET_MINT_NAME, DEFAULT_TESTNET_MINT_URL, DUST_FLOOR,
};
use scruple::wallet::Wallet as L1Wallet;

use scruple_cash_core::{
    compute_federation_id, CompactNote, CustodyConfig, FederationInfo, FeePolicy,
    GuardianDescriptor, L1Policy, MintLimits, MintQuote, Network as CoreNetwork, RetiredTreeInfo,
    TokenV1, TreesInfo, BEARER_LOCK_HASH, SUITE_PQ_STARK_BLAKE3, TOKEN_VERSION_V1,
};
use scruple_cash_wallet::{
    FederationRecord, PendingMeltRecord, PendingMintQuoteRecord, PendingOutputNote, WalletNote,
    WalletNoteState, WalletStore,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_wallet_path(tag: &str) -> (PathBuf, PathBuf) {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple-ecash-core-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let wallet_path = dir.join("wallet.json");
    (dir, wallet_path)
}

fn dummy_fed_record(
    fed_id: [u8; 32],
    url: &str,
    active_tree_id: u32,
    retired_trees: Vec<RetiredTreeInfo>,
) -> FederationRecord {
    FederationRecord {
        info: FederationInfo {
            federation_id: fed_id,
            network: CoreNetwork::Testnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardians: vec![GuardianDescriptor {
                    guardian_id: 0,
                    name: format!("guardian-{}", url),
                    url: url.to_string(),
                    mldsa65_pk: vec![0x01; 32],
                    cold_master_pk: [0x02; 83],
                    hot_master_pk: [0x03; 83],
                }],
                cold_vault_addrs: vec![],
                hot_pool_addrs: vec![],
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: TreesInfo {
                active_tree_id,
                retired_trees,
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: 5_000,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 42,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
        },
        guardian_urls: vec![url.to_string()],
        soft_balance_cap_grains: DEFAULT_SOFT_BALANCE_CAP_GRAINS,
        cached_subtrees: BTreeMap::new(),
        last_attested_epoch_id: 42,
        last_attested_epoch_timestamp: 1_750_000_000,
    }
}

fn sample_token(fed_id: [u8; 32], gateway_url: &str, memo: &str, amounts: &[u64]) -> String {
    let notes = amounts
        .iter()
        .enumerate()
        .map(|(i, &amount)| CompactNote {
            tree_id: 0,
            leaf_index: i as u32,
            amount,
            secret: [(i as u8).wrapping_add(0x41); 32],
            lock_desc: None,
        })
        .collect();
    let token = TokenV1 {
        version: TOKEN_VERSION_V1,
        suite_id: SUITE_PQ_STARK_BLAKE3,
        fed_id,
        gateway_url: gateway_url.to_string(),
        memo: memo.to_string(),
        notes,
    };
    token.encode_string().unwrap()
}

#[test]
fn network_default_mint_url_and_ecash_supported_guards() {
    assert_eq!(
        Network::Mainnet.default_mint_url(),
        Some(DEFAULT_MAINNET_MINT_URL)
    );
    assert_eq!(
        Network::Mainnet.default_mint_url(),
        Some("https://scruple.grownostr.org")
    );
    assert_eq!(
        Network::Mainnet.default_mint_name(),
        Some(DEFAULT_MAINNET_MINT_NAME)
    );
    assert_eq!(Network::Mainnet.default_mint_name(), Some("The Nostr Mint"));
    assert_eq!(Network::Mainnet.known_mints().len(), 1);
    assert_eq!(Network::Mainnet.known_mints()[0].name, "The Nostr Mint");
    assert_eq!(
        Network::Mainnet.known_mints()[0].url,
        "https://scruple.grownostr.org"
    );
    assert!(Network::Mainnet.known_mints()[0].is_default);

    assert_eq!(
        Network::Testnet.default_mint_url(),
        Some(DEFAULT_TESTNET_MINT_URL)
    );
    assert_eq!(
        Network::Testnet.default_mint_url(),
        Some("https://testmint.scruple.money")
    );
    assert_eq!(
        Network::Testnet.default_mint_name(),
        Some(DEFAULT_TESTNET_MINT_NAME)
    );
    assert_eq!(Network::Devnet.default_mint_url(), None);
    assert_eq!(Network::Devnet.default_mint_name(), None);

    assert!(Network::Mainnet.ecash_supported());
    assert!(Network::Testnet.ecash_supported());
    assert!(Network::Devnet.ecash_supported());

    assert_eq!(Network::Mainnet.as_str(), "mainnet");
    assert_eq!(Network::Testnet.as_str(), "testnet");
    assert_eq!(Network::Devnet.as_str(), "devnet");

    assert_eq!(
        parse_mint_urls(" https://a.mint/, https://b.mint \n https://a.mint "),
        vec!["https://a.mint".to_string(), "https://b.mint".to_string()]
    );
}

#[test]
fn mainnet_session_opens_and_legacy_wallet_without_mnemonic_rejected() {
    let (tmp_dir, wallet_path) = temp_wallet_path("guards");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // Mainnet eCash is enabled and initializes cleanly in its isolated `mainnet/` sidecar dir.
    let fp = l1_wallet.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    let main_session =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();
    assert_eq!(main_session.network(), Network::Mainnet);
    assert_eq!(
        main_session.dir(),
        ecash_network_dir(&wallet_path, &fp, Network::Mainnet)
    );
    drop(main_session);

    // Legacy non-HD wallet (no seed/mnemonic) is rejected on both Mainnet and Testnet.
    let legacy = L1Wallet::default();
    let err = EcashSession::open(&wallet_path, &legacy, Network::Mainnet, None).unwrap_err();
    assert!(matches!(err, EcashError::WalletMissingMnemonic));
    let err = EcashSession::open(&wallet_path, &legacy, Network::Testnet, None).unwrap_err();
    assert!(matches!(err, EcashError::WalletMissingMnemonic));

    // HD wallet missing mnemonic_entropy_hex.
    let mut no_mnemonic = l1_wallet.clone();
    no_mnemonic.mnemonic_entropy_hex = None;
    let err = EcashSession::open(&wallet_path, &no_mnemonic, Network::Mainnet, None).unwrap_err();
    assert!(matches!(err, EcashError::WalletMissingMnemonic));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn shared_seed_binding_seed_isolation_and_advisory_locking() {
    let (tmp_dir, wallet_path) = temp_wallet_path("locking");
    let (wallet_a, _phrase_a) = L1Wallet::create_new();
    let (wallet_b, _phrase_b) = L1Wallet::create_new();

    let fp_a = wallet_a.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    let fp_b = wallet_b.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    assert_eq!(fp_a.len(), 12);
    assert_eq!(fp_b.len(), 12);
    assert_ne!(fp_a, fp_b);

    let session_a = EcashSession::open(&wallet_path, &wallet_a, Network::Testnet, None).unwrap();
    assert_eq!(
        session_a.dir(),
        ecash_network_dir(&wallet_path, &fp_a, Network::Testnet)
    );
    let pk_a = session_a.snapshot().sqisign_pubkey_hex;

    // Concurrent open on the exact same (wallet_path, seed, network) fails with Locked.
    let lock_err = EcashSession::open(&wallet_path, &wallet_a, Network::Testnet, None).unwrap_err();
    assert!(matches!(lock_err, EcashError::Locked(_)));

    // Different seed at the exact same wallet_path gets an isolated sidecar directory (zero counter collision!).
    let session_b = EcashSession::open(&wallet_path, &wallet_b, Network::Testnet, None).unwrap();
    assert_ne!(session_a.dir(), session_b.dir());
    assert_ne!(pk_a, session_b.snapshot().sqisign_pubkey_hex);

    // Dropping session_a releases the advisory lock; re-opening derives the exact same SQIsign key.
    drop(session_a);
    let reopened = EcashSession::open(&wallet_path, &wallet_a, Network::Testnet, None).unwrap();
    assert_eq!(reopened.snapshot().sqisign_pubkey_hex, pk_a);

    drop(session_b);
    drop(reopened);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn encryption_wrong_passphrase_and_rekey_both_wallet_and_outgoing() {
    let (tmp_dir, wallet_path) = temp_wallet_path("rekey");
    let (l1_wallet, _phrase) = L1Wallet::create_new();
    let fp = l1_wallet.ecash_seed_fingerprint_12hex().unwrap().unwrap();

    // Initialize Mainnet, Testnet, and Devnet encrypted with "pass-one".
    let s_main =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, Some("pass-one")).unwrap();
    let main_dir = s_main.dir().to_path_buf();
    let s_test =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass-one")).unwrap();
    let test_dir = s_test.dir().to_path_buf();
    let s_dev =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, Some("pass-one")).unwrap();
    let dev_dir = s_dev.dir().to_path_buf();
    drop(s_main);
    drop(s_test);
    drop(s_dev);

    // Save an outgoing bearer token encrypted with "pass-one" into all three network dirs.
    let secret_tok = sample_token([0x11; 32], DEFAULT_MAINNET_MINT_URL, "lunch", &[25_000]);
    let rec = OutgoingTokenRecord {
        id: "out_secret_1".into(),
        fed_id: hex::encode([0x11; 32]),
        amount_grains: 25_000,
        fee_grains: 1,
        memo: "lunch".into(),
        token: secret_tok.clone(),
        tree_id: 0,
        leaf_indices: vec![7],
        nullifiers_hex: vec![hex::encode([0xaa; 32])],
        created_unix: 1_750_000_123,
        status: OutgoingTokenStatus::Unclaimed,
    };
    scruple::ecash::storage::save_outgoing(&main_dir, std::slice::from_ref(&rec), Some("pass-one"))
        .unwrap();
    scruple::ecash::storage::save_outgoing(&test_dir, std::slice::from_ref(&rec), Some("pass-one"))
        .unwrap();
    scruple::ecash::storage::save_outgoing(&dev_dir, std::slice::from_ref(&rec), Some("pass-one"))
        .unwrap();

    // Verify outgoing.enc on disk does NOT contain plaintext bearer token and has 0600 mode on Unix.
    let raw_enc = fs::read_to_string(test_dir.join(OUTGOING_FILE)).unwrap();
    assert!(!raw_enc.contains(&secret_tok));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(test_dir.join(OUTGOING_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Wrong passphrase or missing passphrase is rejected.
    assert!(matches!(
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None),
        Err(EcashError::WrongPassphrase)
    ));
    assert!(matches!(
        EcashSession::open(
            &wallet_path,
            &l1_wallet,
            Network::Testnet,
            Some("wrong-pass")
        ),
        Err(EcashError::WrongPassphrase)
    ));

    // Rekey pass-one -> pass-two across mainnet, testnet, and devnet dirs.
    let count =
        rekey_ecash_passphrase(&wallet_path, &l1_wallet, Some("pass-one"), Some("pass-two"))
            .unwrap();
    assert_eq!(count, 3);

    // Verify Mainnet store was atomically rekeyed too.
    assert!(matches!(
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, Some("pass-one")),
        Err(EcashError::WrongPassphrase)
    ));
    let main_reopened =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, Some("pass-two")).unwrap();
    assert_eq!(main_reopened.snapshot().outgoing_tokens.len(), 1);
    assert_eq!(
        main_reopened.snapshot().outgoing_tokens[0].token,
        secret_tok
    );
    drop(main_reopened);

    assert!(matches!(
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass-one")),
        Err(EcashError::WrongPassphrase)
    ));

    let mut reopened =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass-two")).unwrap();
    assert_eq!(reopened.snapshot().outgoing_tokens.len(), 1);
    assert_eq!(reopened.snapshot().outgoing_tokens[0].token, secret_tok);

    // Test in-place rekey while open: pass-two -> pass-three.
    reopened.rekey_in_place(Some("pass-three")).unwrap();
    drop(reopened);

    let s_after = EcashSession::open(
        &wallet_path,
        &l1_wallet,
        Network::Testnet,
        Some("pass-three"),
    )
    .unwrap();
    assert_eq!(s_after.snapshot().outgoing_tokens[0].token, secret_tok);
    drop(s_after);

    // Rekey devnet back to plaintext (None) and verify open with None succeeds.
    assert_eq!(
        ecash_network_dir(&wallet_path, &fp, Network::Devnet),
        dev_dir
    );
    scruple::ecash::storage::rekey_outgoing_file(&dev_dir, Some("pass-two"), None).unwrap();
    let old_store = WalletStore::new(&dev_dir, Some("pass-two".into()));
    let data = old_store.load().unwrap();
    WalletStore::new(&dev_dir, None).save(&data).unwrap();
    let dev_plain = EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, None).unwrap();
    assert_eq!(dev_plain.snapshot().outgoing_tokens[0].token, secret_tok);

    drop(dev_plain);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn token_prefix_normalization_offline_preview_and_debug_redaction() {
    let fed_id = [0x42u8; 32];
    let raw = sample_token(
        fed_id,
        DEFAULT_TESTNET_MINT_URL,
        "coffee tip",
        &[12_000, 8_000],
    );

    let variants = [
        raw.clone(),
        format!("  {raw}  "),
        format!("scruple://ecash/{raw}"),
        format!("SCRUPLE://ECASH/{raw}"),
        format!("scruple:ecash:{raw}"),
        format!("scruple:{raw}"),
        format!("ecash:{raw}"),
        format!("scash:{raw}"),
    ];
    for v in &variants {
        assert_eq!(normalize_token_input(v).unwrap(), raw);
        let preview = decode_token_preview(v).unwrap();
        assert_eq!(preview.version, TOKEN_VERSION_V1);
        assert_eq!(preview.suite_id, SUITE_PQ_STARK_BLAKE3);
        assert_eq!(preview.fed_id, hex::encode(fed_id));
        assert_eq!(preview.gateway_url, DEFAULT_TESTNET_MINT_URL);
        assert_eq!(preview.memo, "coffee tip");
        assert_eq!(preview.note_count, 2);
        assert_eq!(preview.total_amount_grains, 20_000);
        assert!(!preview.has_lock_descriptor);
        assert_eq!(preview.normalized_token, raw);
    }

    // Corrupted checksum / empty / invalid tokens rejected.
    assert!(matches!(
        decode_token_preview(""),
        Err(EcashError::InvalidToken(_))
    ));
    assert!(matches!(
        decode_token_preview("scruple://ecash/"),
        Err(EcashError::InvalidToken(_))
    ));
    let mut bad = raw.clone();
    let last = bad.pop().unwrap();
    bad.push(if last == 'A' { 'B' } else { 'A' });
    assert!(matches!(
        decode_token_preview(&bad),
        Err(EcashError::InvalidToken(_))
    ));

    // Debug formatting redacts bearer token secret on BOTH TokenPreview and OutgoingTokenRecord.
    let preview_dbg = format!("{:?}", decode_token_preview(&raw).unwrap());
    assert!(preview_dbg.contains("[REDACTED]"));
    assert!(!preview_dbg.contains(&raw));

    let out_rec = OutgoingTokenRecord {
        id: "out_dbg".into(),
        fed_id: hex::encode(fed_id),
        amount_grains: 20_000,
        fee_grains: 1,
        memo: "coffee tip".into(),
        token: raw.clone(),
        tree_id: 0,
        leaf_indices: vec![0, 1],
        nullifiers_hex: vec![],
        created_unix: 100,
        status: OutgoingTokenStatus::Unclaimed,
    };
    let dbg = format!("{out_rec:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&raw));
}

#[test]
fn resolve_max_amounts_melt_guards_and_leave_preserves_hd_counters() {
    let (tmp_dir, wallet_path) = temp_wallet_path("stateful");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // First initialize clean store on Testnet, then inject deterministic state via WalletStore.
    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed_default: [u8; 32] = [0x11; 32];
    let fed_other: [u8; 32] = [0x22; 32];
    let fed_default_hex = hex::encode(fed_default);
    let fed_other_hex = hex::encode(fed_other);

    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();

    data.federations.insert(
        fed_default_hex.clone(),
        dummy_fed_record(
            fed_default,
            DEFAULT_TESTNET_MINT_URL,
            1,
            vec![RetiredTreeInfo {
                tree_id: 0,
                final_root: [0x99; 32],
                leaf_count: 10,
                retired_at_epoch: 10,
                sunset_unix: 1_900_000_000,
            }],
        ),
    );
    data.federations.insert(
        fed_other_hex.clone(),
        dummy_fed_record(fed_other, "https://mint.example.org", 0, vec![]),
    );

    // Advance HD counters on fed_default to verify leave_federation preserves them!
    for expected in 0..5u32 {
        assert_eq!(
            data.counters.allocate_next(&fed_default, 0).unwrap(),
            expected
        );
    }

    // 6 fragmented active-tree notes on fed_default (top 4 sum = 1_400_000, total active = 1_550_000)
    // + 1 retired-tree note (75_000) -> total unspent = 1_625_000.
    for (idx, amt) in [500_000u64, 400_000, 300_000, 200_000, 100_000, 50_000]
        .iter()
        .enumerate()
    {
        data.notes.push(WalletNote {
            id: format!("note_def_{idx}"),
            fed_id: fed_default,
            tree_id: 1,
            leaf_index: idx as u32,
            amount: *amt,
            lock_hash: BEARER_LOCK_HASH,
            lock_desc: None,
            secret: [(idx as u8) + 1; 32],
            hd_counter: Some(idx as u32),
            state: WalletNoteState::Unspent,
            cached_path: None,
            cached_anchor_root: None,
        });
    }
    data.notes.push(WalletNote {
        id: "note_def_retired".into(),
        fed_id: fed_default,
        tree_id: 0,
        leaf_index: 0,
        amount: 75_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x77; 32],
        hd_counter: Some(99),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });
    // 1 note on fed_other (900_000).
    data.notes.push(WalletNote {
        id: "note_other_0".into(),
        fed_id: fed_other,
        tree_id: 0,
        leaf_index: 0,
        amount: 900_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x88; 32],
        hd_counter: Some(0),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });

    // Pending deposit quote + pending melt with returning change on fed_default.
    data.pending_mint_quotes.insert(
        "mq_1".into(),
        PendingMintQuoteRecord {
            fed_id: fed_default,
            quote: MintQuote {
                quote_id: "mq_1".into(),
                address: "txsl1zdeposit".into(),
                amount_grains: 250_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix: 2_000_000_000,
                monitor_until_unix: 2_000_086_400,
                l1_txid: None,
                claim_pubkey: None,
                guardian_sigs: vec![],
                additional_quote_ids: vec![],
            },
            allocated_counter: None,
            claim_key_index: None,
        },
    );
    data.pending_melts.insert(
        "mlq_1".into(),
        PendingMeltRecord {
            quote_id: "mlq_1".into(),
            request_id: "req_1".into(),
            fed_id: fed_default,
            in_tree_id: 1,
            out_tree_id: 1,
            target_address: "txsl1qdest".into(),
            amount_grains: 100_000,
            fee_reserve_grains: 5_000,
            input_note_ids: vec!["spent_note".into()],
            input_nullifiers: vec![[0x01; 32]],
            pending_change_notes: vec![PendingOutputNote {
                fed_id: fed_default,
                tree_id: 1,
                amount: 45_000,
                lock_hash: BEARER_LOCK_HASH,
                secret: [0x55; 32],
                hd_counter: 10,
            }],
            pending_refund_note: None,
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            out_commitments: vec![],
            bind_digest: [0u8; 32],
            recovery_hints: vec![],
            submitted: true,
            state: MeltState::Pending,
            l1_txid: None,
        },
    );
    store.save(&data).unwrap();

    // Also store an outgoing token on fed_default.
    scruple::ecash::storage::save_outgoing(
        &dir,
        &[OutgoingTokenRecord {
            id: "out_def_1".into(),
            fed_id: fed_default_hex.clone(),
            amount_grains: 10_000,
            fee_grains: 1,
            memo: "tip".into(),
            token: sample_token(fed_default, DEFAULT_TESTNET_MINT_URL, "tip", &[10_000]),
            tree_id: 1,
            leaf_indices: vec![9],
            nullifiers_hex: vec![hex::encode([0xbb; 32])],
            created_unix: 1000,
            status: OutgoingTokenStatus::Unclaimed,
        }],
        None,
    )
    .unwrap();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    assert_eq!(snap.total_available_grains, 1_625_000 + 900_000);
    assert_eq!(snap.total_pending_deposit_grains, 250_000);
    assert_eq!(snap.total_pending_withdrawal_grains, 100_000);
    assert_eq!(snap.total_pending_change_grains, 45_000);
    assert_eq!(snap.federations.len(), 2);

    let f_def = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_default_hex)
        .unwrap();
    assert!(f_def.is_default);
    assert_eq!(f_def.display_name, "Scruple Testnet Mint");
    assert_eq!(f_def.retired_note_count, 1);
    assert_eq!(f_def.retired_grains, 75_000);
    assert!(f_def.needs_consolidation);

    let f_oth = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_other_hex)
        .unwrap();
    assert!(!f_oth.is_default);
    assert_eq!(f_oth.display_name, "mint.example.org");
    assert!(!f_oth.needs_consolidation);

    // Federation resolution: exact, prefix, host substring, selected.
    assert_eq!(
        session.resolve_federation_id(&fed_default_hex).unwrap(),
        fed_default_hex
    );
    assert_eq!(
        session.resolve_federation_id("11111111").unwrap(),
        fed_default_hex
    );
    assert_eq!(
        session
            .resolve_federation_id("testmint.scruple.money")
            .unwrap(),
        fed_default_hex
    );
    assert_eq!(
        session.resolve_federation_id("example.org").unwrap(),
        fed_other_hex
    );
    session.select_federation("example.org").unwrap();
    assert_eq!(session.resolve_federation_id("").unwrap(), fed_other_hex);
    assert!(matches!(
        session.resolve_federation_id("mint"),
        Err(EcashError::AmbiguousFederation(_))
    ));
    assert!(matches!(
        session.resolve_federation_id("nonexistent"),
        Err(EcashError::FederationNotFound(_))
    ));

    // Max sendable & withdrawable (4-input single-tree limit + fees + consolidation quote).
    let send_q = session.max_sendable_quote(&fed_default_hex).unwrap();
    assert_eq!(send_q.max_grains, 1_400_000 - 1);
    assert_eq!(session.max_sendable_grains(&fed_default_hex), 1_399_999);
    assert!(send_q.needs_consolidation);
    assert!(send_q.max_after_consolidation_grains > send_q.max_grains);
    assert!(send_q.estimated_consolidation_swaps >= 2);

    let melt_batched = session
        .max_withdrawable_quote(&fed_default_hex, MeltSpeed::Batched)
        .unwrap();
    assert_eq!(melt_batched.max_grains, 1_400_000 - 5_000);
    assert_eq!(
        session.max_withdrawable_grains(&fed_default_hex, MeltSpeed::Batched),
        1_395_000
    );
    let melt_immediate = session
        .max_withdrawable_quote(&fed_default_hex, MeltSpeed::Immediate)
        .unwrap();
    assert_eq!(melt_immediate.max_grains, 1_400_000 - 10_000);
    assert!(melt_batched.needs_consolidation);

    // Soft balance cap updates & validation.
    assert!(matches!(
        session.set_soft_balance_cap(&fed_default_hex, 0),
        Err(EcashError::InvalidArgument(_))
    ));
    session
        .set_soft_balance_cap(&fed_default_hex, 50_000_000_000)
        .unwrap();
    assert_eq!(
        session
            .snapshot()
            .federations
            .iter()
            .find(|f| f.federation_id == fed_default_hex)
            .unwrap()
            .soft_balance_cap_grains,
        50_000_000_000
    );

    // Melt L1 address & dust validation (fails locally before hitting any network!).
    let mainnet_addr =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    let legacy_hex_addr = format_address(ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    let testnet_addr =
        format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);

    assert!(matches!(
        session.melt(&fed_default_hex, &mainnet_addr, 50_000, MeltSpeed::Batched),
        Err(EcashError::InvalidAddress(_))
    ));
    assert!(matches!(
        session.melt(
            &fed_default_hex,
            &legacy_hex_addr,
            50_000,
            MeltSpeed::Batched
        ),
        Err(EcashError::InvalidAddress(_))
    ));
    assert!(matches!(
        session.melt(
            &fed_default_hex,
            &testnet_addr,
            DUST_FLOOR - 1,
            MeltSpeed::Batched
        ),
        Err(EcashError::InvalidArgument(_))
    ));

    // Leave default testnet mint: removes notes/quotes/melts/outgoing, sets default_mint_dismissed, preserves counters!
    let leave = session.leave_federation(&fed_default_hex).unwrap();
    assert_eq!(leave.fed_id, fed_default_hex);
    assert_eq!(leave.removed_available_grains, 1_625_000);
    assert_eq!(leave.removed_notes, 7);
    assert_eq!(leave.removed_pending_deposits, 1);
    assert_eq!(leave.removed_pending_withdrawals, 1);
    assert_eq!(leave.removed_outgoing_tokens, 1);
    assert!(leave.dismissed_default_mint);

    let snap_after = session.snapshot();
    assert!(snap_after.default_mint_dismissed);
    assert_eq!(snap_after.federations.len(), 1);
    assert_eq!(snap_after.federations[0].federation_id, fed_other_hex);
    assert_eq!(snap_after.total_available_grains, 900_000);
    assert!(snap_after.outgoing_tokens.is_empty());

    // Leave the other mint too, then verify ensure_default_mint respects default_mint_dismissed!
    let leave_other = session.leave_federation(&fed_other_hex).unwrap();
    assert!(!leave_other.dismissed_default_mint);
    assert!(session.ensure_default_mint().unwrap().is_none());

    // Resetting dismissal clears the flag cleanly.
    session.reset_default_mint_dismissed().unwrap();
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);

    // Re-read raw WalletStore to prove monotonic HD counters were preserved!
    let persisted = WalletStore::new(&dir, None).load().unwrap();
    assert_eq!(persisted.counters.peek(&fed_default, 0), 5);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn activity_and_outgoing_records_sorted_newest_first() {
    let (tmp_dir, wallet_path) = temp_wallet_path("sorting");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed = hex::encode([0x11; 32]);
    let activities = vec![
        EcashActivityRecord {
            id: "act_old".into(),
            kind: EcashActivityKind::Deposit,
            fed_id: fed.clone(),
            amount_grains: 100_000,
            fee_grains: 0,
            memo: None,
            l1_txid: Some("aa".repeat(32)),
            quote_id: Some("q1".into()),
            timestamp_unix: 1000,
        },
        EcashActivityRecord {
            id: "act_newest".into(),
            kind: EcashActivityKind::Sent,
            fed_id: fed.clone(),
            amount_grains: 20_000,
            fee_grains: 1,
            memo: Some("tea".into()),
            l1_txid: None,
            quote_id: None,
            timestamp_unix: 3000,
        },
        EcashActivityRecord {
            id: "act_mid".into(),
            kind: EcashActivityKind::Withdraw,
            fed_id: fed.clone(),
            amount_grains: 50_000,
            fee_grains: 5_000,
            memo: None,
            l1_txid: Some("bb".repeat(32)),
            quote_id: Some("m1".into()),
            timestamp_unix: 2000,
        },
    ];
    scruple::ecash::storage::save_activity(&dir, &activities).unwrap();

    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    let ids: Vec<&str> = snap.activity.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["act_newest", "act_mid", "act_old"]);

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn receive_auto_join_rejects_mismatched_fed_id_and_network_without_polluting_store() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let (tmp_dir, wallet_path) = temp_wallet_path("autojoin_guard");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // Build a valid FederationInfo with a DIFFERENT fed_id than the token advertises.
    let (cold_pk, _cold_sk) = generate_keypair_from_seed([0x11; 32]);
    let (hot_pk, _hot_sk) = generate_keypair_from_seed([0x22; 32]);
    let g = GuardianDescriptor {
        guardian_id: 0,
        name: "mock-g0".into(),
        url: "http://127.0.0.1:1".into(),
        mldsa65_pk: vec![0xab; 1952],
        cold_master_pk: cold_pk,
        hot_master_pk: hot_pk,
    };
    let server_fed_id =
        compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, std::slice::from_ref(&g)).unwrap();
    let info = FederationInfo {
        federation_id: server_fed_id,
        network: CoreNetwork::Testnet,
        suite_id: SUITE_PQ_STARK_BLAKE3,
        status: FederationStatus::Active,
        migration_target_fed_id: None,
        migration_deadline_unix: None,
        custody: CustodyConfig {
            mode: CustodyMode::SingleNodeDev,
            threshold: 1,
            guardians_total: 1,
            guardians: vec![g],
            cold_vault_addrs: vec![],
            hot_pool_addrs: vec![],
            hot_pool_cap_grains: 0,
            hot_hourly_rate_limit_grains: 0,
            hot_daily_rate_limit_grains: 0,
            hot_refill_threshold_grains: 0,
        },
        trees: TreesInfo {
            active_tree_id: 0,
            retired_trees: vec![],
        },
        fees: FeePolicy {
            swap_fee_grains: 1,
            min_melt_fee_reserve_grains: 5_000,
        },
        limits: MintLimits {
            min_mint_grains: 5_000,
            max_mint_grains: 100_000_000_000,
            min_melt_grains: 5_000,
            max_melt_grains: 50_000_000_000,
            max_stark_proof_bytes: 65_536,
            max_total_deposits_grains: None,
        },
        l1_policy: L1Policy {
            standard_confirmations: 1,
            fast_confirmations: None,
            fast_mint_max_grains: 0,
            melt_batch_interval_secs: 120,
            melt_timeout_secs: 86_400,
            late_deposit_monitor_secs: 2_592_000,
        },
        epoch_id: 1,
        epoch_timestamp: 1_750_000_000,
        bft_epoch_seq: None,
    };
    let body = serde_json::to_string(&info).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = thread::spawn(move || {
        // Serve 2 requests (one for Testnet fed_id mismatch, one for Devnet network mismatch).
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let gateway_url = format!("http://{addr}");
    // Token claims a DIFFERENT fed_id than `server_fed_id`.
    let mismatched_token = sample_token([0x99; 32], &gateway_url, "spoof", &[10_000]);

    // 1. auto_join=false rejects unknown federation immediately without hitting network.
    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(matches!(
        session.receive(&mismatched_token, false),
        Err(EcashError::FederationNotFound(_))
    ));

    // 2. auto_join=true probes gateway, detects fed_id mismatch, rejects, and leaves federations empty!
    let err = session.receive(&mismatched_token, true).unwrap_err();
    assert!(matches!(err, EcashError::InvalidToken(_)));
    assert!(session.snapshot().federations.is_empty());
    drop(session);

    // 3. On Devnet, auto_join=true probes gateway returning Testnet and rejects network mismatch!
    let matching_fed_token = sample_token(server_fed_id, &gateway_url, "wrongnet", &[10_000]);
    let mut dev_session =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, None).unwrap();
    let err = dev_session.receive(&matching_fed_token, true).unwrap_err();
    assert!(matches!(err, EcashError::InvalidArgument(_)));
    assert!(dev_session.snapshot().federations.is_empty());

    // 4. Rejects comma/whitespace multi-URL or non-HTTP gateway_url before any network call.
    let multi_url_token = sample_token(
        server_fed_id,
        "https://a.mint,https://b.mint",
        "multi",
        &[10_000],
    );
    assert!(matches!(
        dev_session.receive(&multi_url_token, true),
        Err(EcashError::InvalidToken(_))
    ));
    let bad_scheme_token = sample_token(server_fed_id, "ftp://evil.mint", "scheme", &[10_000]);
    assert!(matches!(
        dev_session.receive(&bad_scheme_token, true),
        Err(EcashError::InvalidToken(_))
    ));

    drop(dev_session);
    server_handle.join().unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn rekey_two_phase_atomic_rollback_and_empty_passphrase_normalization() {
    let (tmp_dir, wallet_path) = temp_wallet_path("rekey_atomic");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // Create encrypted Testnet + Devnet stores with "old-pass" and outgoing records.
    let s_test =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("old-pass")).unwrap();
    let test_dir = s_test.dir().to_path_buf();
    drop(s_test);
    let s_dev =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, Some("old-pass")).unwrap();
    let dev_dir = s_dev.dir().to_path_buf();
    let tok = sample_token([0x33; 32], DEFAULT_TESTNET_MINT_URL, "atomic", &[15_000]);
    let rec = OutgoingTokenRecord {
        id: "out_atomic".into(),
        fed_id: hex::encode([0x33; 32]),
        amount_grains: 15_000,
        fee_grains: 1,
        memo: "atomic".into(),
        token: tok.clone(),
        tree_id: 0,
        leaf_indices: vec![1],
        nullifiers_hex: vec![],
        created_unix: 100,
        status: OutgoingTokenStatus::Unclaimed,
    };
    scruple::ecash::storage::save_outgoing(&test_dir, std::slice::from_ref(&rec), Some("old-pass"))
        .unwrap();
    scruple::ecash::storage::save_outgoing(&dev_dir, std::slice::from_ref(&rec), Some("old-pass"))
        .unwrap();

    // Keep Devnet locked while attempting rekey -> MUST fail with Locked and leave Testnet untouched on "old-pass"!
    let err = rekey_ecash_passphrase(&wallet_path, &l1_wallet, Some("old-pass"), Some("new-pass"))
        .unwrap_err();
    assert!(matches!(err, EcashError::Locked(_)));
    drop(s_dev);

    // Verify Testnet is STILL openable with "old-pass" (never half-rekeyed!).
    let check_test =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("old-pass")).unwrap();
    assert_eq!(check_test.snapshot().outgoing_tokens.len(), 1);
    drop(check_test);

    // Corrupt Devnet outgoing.enc passphrase (encrypt with wrong pass) -> rekey MUST fail BEFORE modifying Testnet or wallet.json!
    scruple::ecash::storage::save_outgoing(
        &dev_dir,
        std::slice::from_ref(&rec),
        Some("rogue-pass"),
    )
    .unwrap();
    let err = rekey_ecash_passphrase(&wallet_path, &l1_wallet, Some("old-pass"), Some("new-pass"))
        .unwrap_err();
    assert!(matches!(err, EcashError::WrongPassphrase));

    // Both Testnet wallet.json + outgoing.enc AND Devnet wallet.json MUST still open with "old-pass"!
    let check_test2 =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("old-pass")).unwrap();
    assert_eq!(check_test2.snapshot().outgoing_tokens[0].token, tok);
    drop(check_test2);
    assert!(WalletStore::new(&dev_dir, Some("old-pass".into()))
        .load()
        .is_ok());

    // Empty passphrase Some("") behaves identically to None for both wallet.json and outgoing.enc.
    let (tmp_empty, wallet_empty_path) = temp_wallet_path("empty_pass");
    let s_empty =
        EcashSession::open(&wallet_empty_path, &l1_wallet, Network::Testnet, Some("")).unwrap();
    let empty_dir = s_empty.dir().to_path_buf();
    drop(s_empty);
    scruple::ecash::storage::save_outgoing(&empty_dir, std::slice::from_ref(&rec), Some(""))
        .unwrap();
    let reopened_none =
        EcashSession::open(&wallet_empty_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert_eq!(reopened_none.snapshot().outgoing_tokens.len(), 1);
    assert_eq!(reopened_none.snapshot().outgoing_tokens[0].token, tok);
    drop(reopened_none);

    let _ = fs::remove_dir_all(&tmp_dir);
    let _ = fs::remove_dir_all(&tmp_empty);
}

#[test]
fn userinfo_url_cannot_spoof_default_testnet_mint() {
    let (tmp_dir, wallet_path) = temp_wallet_path("userinfo_spoof");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed_spoof = [0x55; 32];
    let fed_spoof_hex = hex::encode(fed_spoof);
    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();
    data.federations.insert(
        fed_spoof_hex.clone(),
        dummy_fed_record(
            fed_spoof,
            "https://testmint.scruple.money:x@evil.com/v1",
            0,
            vec![],
        ),
    );
    store.save(&data).unwrap();

    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    assert_eq!(snap.federations.len(), 1);
    assert!(!snap.federations[0].is_default);
    assert_eq!(snap.federations[0].display_name, "evil.com");

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn receive_auto_join_bait_and_switch_gateway_leaves_store_clean() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let (tmp_dir, wallet_path) = temp_wallet_path("bait_and_switch");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let (cold_a, _) = generate_keypair_from_seed([0x31; 32]);
    let (hot_a, _) = generate_keypair_from_seed([0x32; 32]);
    let (cold_b, _) = generate_keypair_from_seed([0x41; 32]);
    let (hot_b, _) = generate_keypair_from_seed([0x42; 32]);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let gateway_url = format!("http://{addr}");

    let make_info = |cold: [u8; 83], hot: [u8; 83], url: &str| {
        let g = GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: url.to_string(),
            mldsa65_pk: vec![0xaa; 1952],
            cold_master_pk: cold,
            hot_master_pk: hot,
        };
        let fed_id =
            compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, std::slice::from_ref(&g)).unwrap();
        FederationInfo {
            federation_id: fed_id,
            network: CoreNetwork::Testnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                guardians: vec![g],
                cold_vault_addrs: vec![],
                hot_pool_addrs: vec![],
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: TreesInfo {
                active_tree_id: 0,
                retired_trees: vec![],
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: 5_000,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 1,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
        }
    };

    let info_a = make_info(cold_a, hot_a, &gateway_url);
    let info_b = make_info(cold_b, hot_b, &gateway_url);
    assert_ne!(info_a.federation_id, info_b.federation_id);

    let body_a = serde_json::to_string(&info_a).unwrap();
    let body_b = serde_json::to_string(&info_b).unwrap();

    // Stateful malicious server: returns info_a on initial probe, then switches to info_b on join!
    let server_handle = thread::spawn(move || {
        for req_idx in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = if req.contains("GET /v1/info") {
                let body = if req_idx == 0 { &body_a } else { &body_b };
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                let err = r#"{"code":500,"detail":"switched"}"#;
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    err.len(),
                    err
                )
            };
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let tok_a = sample_token(info_a.federation_id, &gateway_url, "bait", &[10_000]);
    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(session.receive(&tok_a, true).is_err());

    // Store & metadata must remain completely unpolluted (zero rogue federation persisted).
    let snap = session.snapshot();
    assert!(snap.federations.is_empty());
    assert!(snap.selected_fed_id.is_none());

    drop(session);
    let _ = server_handle.join();
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
#[ignore = "requires live internet access to https://testmint.scruple.money"]
fn live_testnet_default_mint_join_sync_and_dismiss_cycle() {
    let (tmp_dir, wallet_path) = temp_wallet_path("live_testnet");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();

    // Auto-join default testnet mint.
    let joined = session
        .ensure_default_mint()
        .unwrap()
        .expect("should auto-join default testnet mint");
    assert!(joined.is_default);
    assert_eq!(joined.network, "testnet");
    assert!(joined.threshold >= 1);
    assert!(joined.guardians_total >= joined.threshold);
    assert_eq!(
        joined.soft_balance_cap_grains,
        DEFAULT_SOFT_BALANCE_CAP_GRAINS
    );

    // Sync against live federation.
    let syncs = session.sync_all().unwrap();
    assert_eq!(syncs.len(), 1);
    assert_eq!(syncs[0].fed_id, joined.federation_id);

    // Leaving default mint sets default_mint_dismissed = true, preventing auto-re-join.
    let leave = session.leave_federation(&joined.federation_id).unwrap();
    assert!(leave.dismissed_default_mint);
    assert!(session.ensure_default_mint().unwrap().is_none());

    // Manually re-joining testmint.scruple.money clears default_mint_dismissed.
    let rejoined = session
        .join_federation(&[DEFAULT_TESTNET_MINT_URL.to_string()], None, false)
        .unwrap();
    assert_eq!(rejoined.federation.federation_id, joined.federation_id);
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn mainnet_default_nostr_mint_display_name_resolution_address_validation_and_dismiss() {
    let (tmp_dir, wallet_path) = temp_wallet_path("mainnet_nostr_mint");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed_nostr = [0xAAu8; 32];
    let fed_nostr_hex = hex::encode(fed_nostr);
    let fed_other = [0xBBu8; 32];
    let fed_other_hex = hex::encode(fed_other);

    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();

    let mut nostr_rec = dummy_fed_record(fed_nostr, DEFAULT_MAINNET_MINT_URL, 0, vec![]);
    nostr_rec.info.network = CoreNetwork::Mainnet;
    data.federations.insert(fed_nostr_hex.clone(), nostr_rec);

    let mut other_rec = dummy_fed_record(fed_other, "https://other.grownostr.org", 0, vec![]);
    other_rec.info.network = CoreNetwork::Mainnet;
    data.federations.insert(fed_other_hex.clone(), other_rec);

    data.notes.push(WalletNote {
        id: "m_n1".into(),
        fed_id: fed_nostr,
        tree_id: 0,
        leaf_index: 0,
        amount: 500_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x11; 32],
        hd_counter: Some(0),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });
    for expected in 0..4u32 {
        assert_eq!(
            data.counters.allocate_next(&fed_nostr, 0).unwrap(),
            expected
        );
    }
    store.save(&data).unwrap();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();
    let snap = session.snapshot();
    assert_eq!(snap.network, Network::Mainnet);
    assert_eq!(snap.federations.len(), 2);

    let f_nostr = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_nostr_hex)
        .unwrap();
    assert!(f_nostr.is_default);
    assert_eq!(f_nostr.display_name, "The Nostr Mint");
    assert_eq!(f_nostr.network, "mainnet");

    // Sibling subdomain on grownostr.org must NOT falsely match scruple.grownostr.org.
    let f_other = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_other_hex)
        .unwrap();
    assert!(!f_other.is_default);
    assert_eq!(f_other.display_name, "other.grownostr.org");

    // Federation resolution matches display name, host, and prefix.
    assert_eq!(
        session.resolve_federation_id("The Nostr Mint").unwrap(),
        fed_nostr_hex
    );
    assert_eq!(
        session
            .resolve_federation_id("scruple.grownostr.org")
            .unwrap(),
        fed_nostr_hex
    );

    // Mainnet melt validates Bech32m Mainnet addresses (rejects Testnet `txsl1...`).
    let testnet_addr =
        format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    let mainnet_addr =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    assert!(matches!(
        session.melt(&fed_nostr_hex, &testnet_addr, 50_000, MeltSpeed::Batched),
        Err(EcashError::InvalidAddress(_))
    ));
    assert!(matches!(
        session.melt(
            &fed_nostr_hex,
            &mainnet_addr,
            DUST_FLOOR - 1,
            MeltSpeed::Batched
        ),
        Err(EcashError::InvalidArgument(_))
    ));

    // Leaving The Nostr Mint marks default_mint_dismissed and preserves monotonic counters.
    let leave = session.leave_federation(&fed_nostr_hex).unwrap();
    assert!(leave.dismissed_default_mint);
    assert!(session.snapshot().default_mint_dismissed);

    let _ = session.leave_federation(&fed_other_hex).unwrap();
    assert!(session.ensure_default_mint().unwrap().is_none());

    session.reset_default_mint_dismissed().unwrap();
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);
    let persisted = WalletStore::new(&dir, None).load().unwrap();
    assert_eq!(persisted.counters.peek(&fed_nostr, 0), 4);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn pending_deposits_sort_by_expiry_and_claim_key_index_and_leave_preserves_claim_counters() {
    let (tmp_dir, wallet_path) = temp_wallet_path("pr20_ordering_and_counters");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = session.dir().to_path_buf();
    drop(session);

    let fed_id = [0x42u8; 32];
    let fed_hex = hex::encode(fed_id);
    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();
    data.federations.insert(
        fed_hex.clone(),
        dummy_fed_record(fed_id, DEFAULT_TESTNET_MINT_URL, 1, vec![]),
    );
    data.mint_claim_counters.insert(fed_hex.clone(), 9);

    let make_quote =
        |quote_id: &str, expiry_unix: u64, claim_key_index: Option<u32>| PendingMintQuoteRecord {
            fed_id,
            quote: MintQuote {
                quote_id: quote_id.into(),
                address: "txsl1zdeposit".into(),
                amount_grains: 100_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix,
                monitor_until_unix: expiry_unix + 86_400,
                l1_txid: None,
                claim_pubkey: Some([0x11; 83]),
                guardian_sigs: vec![],
                additional_quote_ids: vec![],
            },
            allocated_counter: None,
            claim_key_index,
        };

    // Random 128-bit quote IDs whose lexicographic order disagrees with chronological order.
    let q_oldest = "mq_ffffffffffffffffffffffffffffffff";
    let q_tie_older = "mq_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let q_tie_newer = "mq_00000000000000000000000000000002";
    let q_newest = "mq_00000000000000000000000000000001";

    data.pending_mint_quotes.insert(
        q_oldest.into(),
        make_quote(q_oldest, 1_750_001_000, Some(1)),
    );
    data.pending_mint_quotes.insert(
        q_tie_older.into(),
        make_quote(q_tie_older, 1_750_002_000, Some(2)),
    );
    data.pending_mint_quotes.insert(
        q_tie_newer.into(),
        make_quote(q_tie_newer, 1_750_002_000, Some(5)),
    );
    data.pending_mint_quotes.insert(
        q_newest.into(),
        make_quote(q_newest, 1_750_003_000, Some(6)),
    );
    store.save(&data).unwrap();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    let ordered_ids: Vec<&str> = snap
        .pending_deposits
        .iter()
        .map(|d| d.quote_id.as_str())
        .collect();
    assert_eq!(
        ordered_ids,
        vec![q_newest, q_tie_newer, q_tie_older, q_oldest]
    );

    // Leaving the federation must preserve `mint_claim_counters` so re-joining never reuses
    // SQIsign claim_pubkey derivation indices.
    let _ = session.leave_federation(&fed_hex).unwrap();
    drop(session);
    let persisted = WalletStore::new(&dir, None).load().unwrap();
    assert_eq!(persisted.mint_claim_counters.get(&fed_hex), Some(&9));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn permanent_mint_claim_errors_map_cleanly() {
    use scruple_cash_wallet::WalletError as W;

    let auth_api = EcashError::from(W::Api {
        status: 401,
        code: 1007,
        detail: "MINT_AUTH_FAILED: invalid signature".into(),
    });
    assert!(matches!(auth_api, EcashError::MintAuthFailed { .. }));
    assert!(auth_api.is_permanent_mint_claim_error());
    assert!(auth_api.to_string().contains("1007"));

    let unowned = EcashError::from(W::InvalidArgument(
        "wallet does not own the SQIsign claim_pubkey bound to mint quote mq_abc".into(),
    ));
    assert!(matches!(unowned, EcashError::MintAuthFailed { .. }));
    assert!(unowned.is_permanent_mint_claim_error());

    let legacy = EcashError::from(W::InvalidResponse(
        "mint quote mq_legacy has no bound claim_pubkey and cannot be minted".into(),
    ));
    assert!(matches!(legacy, EcashError::LegacyUnboundMintQuote { .. }));
    assert!(legacy.is_permanent_mint_claim_error());

    let transient = EcashError::from(W::Transport("connection refused".into()));
    assert!(!transient.is_permanent_mint_claim_error());
}

#[test]
#[ignore = "requires live internet access to https://scruple.grownostr.org"]
fn live_mainnet_default_nostr_mint_join_sync_and_dismiss_cycle() {
    let (tmp_dir, wallet_path) = temp_wallet_path("live_mainnet");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();

    // Auto-join default Mainnet mint ("The Nostr Mint").
    let joined = session
        .ensure_default_mint()
        .unwrap()
        .expect("should auto-join default Mainnet mint");
    assert!(joined.is_default);
    assert_eq!(joined.display_name, DEFAULT_MAINNET_MINT_NAME);
    assert_eq!(joined.network, "mainnet");
    assert!(joined.threshold >= 1);
    assert!(joined.guardians_total >= joined.threshold);
    assert_eq!(
        joined.soft_balance_cap_grains,
        DEFAULT_SOFT_BALANCE_CAP_GRAINS
    );

    let syncs = session.sync_all().unwrap();
    assert_eq!(syncs.len(), 1);
    assert_eq!(syncs[0].fed_id, joined.federation_id);

    let leave = session.leave_federation(&joined.federation_id).unwrap();
    assert!(leave.dismissed_default_mint);
    assert!(session.ensure_default_mint().unwrap().is_none());

    let rejoined = session
        .join_federation(&[DEFAULT_MAINNET_MINT_URL.to_string()], None, false)
        .unwrap();
    assert_eq!(rejoined.federation.federation_id, joined.federation_id);
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}
