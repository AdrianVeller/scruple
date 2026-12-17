use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use scruple_cash_core::{
    Hash32, MeltQuote, MeltSpeed, MeltState, MintQuote, MintQuoteState, NullifierState, TokenV1,
    BEARER_LOCK_HASH, DEFAULT_RESTORE_GAP_LIMIT, MAX_MEMO_LEN, MAX_SWAP_INPUTS,
};
use scruple_cash_wallet::{
    FederationBalance, FederationClient, Wallet as CashWallet, WalletData, WalletNote,
    WalletNoteState, WalletStore, DEFAULT_SOFT_BALANCE_CAP_GRAINS, WALLET_STATE_FILE,
};

use crate::crypto::parse_address_for_network;
use crate::params::{Network, DUST_FLOOR};
use crate::wallet::Wallet as L1Wallet;

use super::error::EcashError;
use super::storage::{
    ecash_network_dir, ensure_private_dir, load_activity, load_meta, load_outgoing,
    normalize_passphrase, save_activity, save_meta, save_outgoing, write_file_atomic_0600,
    EcashDirLock, OUTGOING_FILE,
};
use super::token::{compute_token_nullifiers, decode_token_preview};
use super::types::{
    ClaimResult, EcashActivityKind, EcashActivityRecord, EcashMeta, EcashSnapshot,
    FederationSummary, JoinResult, LeaveSummary, MaxAmountQuote, MigrateResult, NoteSummary,
    OutgoingTokenRecord, OutgoingTokenStatus, PendingDepositView, PendingWithdrawalView,
    ReceiveTokenResult, RecoveryReport, RestoreResult, SendTokenResult, SyncSummary, TokenPreview,
};

static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn runtime() -> Result<&'static tokio::runtime::Runtime, EcashError> {
    if let Some(rt) = TOKIO_RT.get() {
        return Ok(rt);
    }
    let built = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("scruple-ecash-rt")
        .build()
        .map_err(|e| EcashError::Wallet(format!("failed to create Tokio runtime: {e}")))?;
    let _ = TOKIO_RT.set(built);
    TOKIO_RT
        .get()
        .ok_or_else(|| EcashError::Wallet("failed to initialize Tokio runtime".into()))
}

fn to_core_network(network: Network) -> scruple_cash_core::Network {
    match network {
        Network::Mainnet => scruple_cash_core::Network::Mainnet,
        Network::Testnet => scruple_cash_core::Network::Testnet,
        Network::Devnet => scruple_cash_core::Network::Devnet,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

fn parse_hash32(hex_str: &str) -> Result<Hash32, EcashError> {
    let trimmed = hex_str.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|e| EcashError::InvalidArgument(format!("invalid hex '{trimmed}': {e}")))?;
    bytes.try_into().map_err(|_| {
        EcashError::InvalidArgument(format!(
            "expected 32-byte (64-hex) federation id, got '{trimmed}'"
        ))
    })
}

fn extract_host(url: &str) -> String {
    let trimmed = url.trim();
    let without_scheme = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host.trim().to_ascii_lowercase()
}

fn validate_single_gateway_url(raw: &str) -> Result<String, EcashError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(EcashError::InvalidToken(
            "token does not include a gateway_url to auto-join its mint".into(),
        ));
    }
    if trimmed.contains(',') || trimmed.chars().any(char::is_whitespace) {
        return Err(EcashError::InvalidToken(
            "token gateway_url must be a single URL without commas or whitespace".into(),
        ));
    }
    let has_http_scheme = (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
        || (trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://"));
    if !has_http_scheme || extract_host(trimmed).is_empty() {
        return Err(EcashError::InvalidToken(format!(
            "token gateway_url '{trimmed}' must be a valid http:// or https:// URL"
        )));
    }
    Ok(trimmed.to_string())
}

fn url_matches_mint_host(mint_url: &str, urls: &[String]) -> bool {
    let target_host = extract_host(mint_url);
    if target_host.is_empty() {
        return false;
    }
    let suffix = format!(".{target_host}");
    urls.iter().any(|u| {
        let host = extract_host(u);
        host == target_host || host.ends_with(&suffix)
    })
}

fn is_default_mint_urls(network: Network, urls: &[String]) -> bool {
    let Some(default_url) = network.default_mint_url() else {
        return false;
    };
    url_matches_mint_host(default_url, urls)
}

fn display_name_for_federation(network: Network, urls: &[String], fed_hex: &str) -> String {
    if let Some(known) = network
        .known_mints()
        .iter()
        .find(|m| url_matches_mint_host(m.url, urls))
    {
        return known.name.to_string();
    }
    if let Some(first_url) = urls.first() {
        let host = extract_host(first_url);
        if !host.is_empty() {
            return host;
        }
    }
    fed_hex.chars().take(12).collect()
}

fn mint_quote_to_view(fed_id_hex: String, q: &MintQuote) -> PendingDepositView {
    PendingDepositView {
        fed_id: fed_id_hex,
        quote_id: q.quote_id.clone(),
        address: q.address.clone(),
        amount_grains: q.amount_grains,
        credited_grains: q.credited_grains,
        confirmations: q.confirmations,
        required_confirmations: q.required_confirmations,
        state: q.state,
        expiry_unix: q.expiry_unix,
        monitor_until_unix: q.monitor_until_unix,
        l1_txid: q.l1_txid.map(hex::encode),
        additional_quote_ids: q.additional_quote_ids.clone(),
    }
}

fn melt_quote_to_view(
    fed_id_hex: String,
    request_id: String,
    pending_change_grains: u64,
    q: &MeltQuote,
) -> PendingWithdrawalView {
    PendingWithdrawalView {
        fed_id: fed_id_hex,
        quote_id: q.quote_id.clone(),
        request_id,
        target_address: q.address.clone(),
        amount_grains: q.amount_grains,
        fee_reserve_grains: q.fee_reserve_grains,
        pending_change_grains,
        state: q.state,
        l1_txid: q.l1_txid.map(hex::encode),
        confirmations: q.confirmations,
        required_confirmations: q.required_confirmations,
    }
}

/// Synchronous, locked, encrypted SIP-0002 eCash session shared by CLI and GUI.
///
/// Backed by a deterministic per-wallet, per-seed, per-network sidecar directory next to
/// the L1 wallet file, deriving all eCash keys from the L1 wallet's shared 24-word BIP-39
/// recovery phrase.
pub struct EcashSession {
    dir: PathBuf,
    network: Network,
    passphrase: Option<Zeroizing<String>>,
    _lock: EcashDirLock,
    wallet: CashWallet,
    meta: EcashMeta,
    activity: Vec<EcashActivityRecord>,
    outgoing: Vec<OutgoingTokenRecord>,
}

impl std::fmt::Debug for EcashSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcashSession")
            .field("dir", &self.dir)
            .field("network", &self.network)
            .field("encrypted", &self.passphrase.is_some())
            .field("federations", &self.wallet.data().federations.len())
            .finish()
    }
}

impl EcashSession {
    /// Open (or initialize from the L1 wallet's shared 24-word BIP-39 mnemonic) the eCash store
    /// bound to `(wallet_path, l1_wallet, network)`.
    ///
    /// - Returns [`EcashError::WalletMissingMnemonic`] for legacy wallets without a stored 24-word phrase.
    /// - Acquires an exclusive advisory `.lock` file in the sidecar directory so CLI and GUI cannot race.
    pub fn open(
        wallet_path: &Path,
        l1_wallet: &L1Wallet,
        network: Network,
        passphrase: Option<&str>,
    ) -> Result<Self, EcashError> {
        let seed_fp = l1_wallet
            .ecash_seed_fingerprint_12hex()?
            .ok_or(EcashError::WalletMissingMnemonic)?;
        let mnemonic = l1_wallet
            .recovery_mnemonic()?
            .ok_or(EcashError::WalletMissingMnemonic)?;

        let dir = ecash_network_dir(wallet_path, &seed_fp, network);
        ensure_private_dir(&dir)?;
        let lock = EcashDirLock::acquire(&dir)?;

        let core_net = to_core_network(network);
        let norm_pass = normalize_passphrase(passphrase);
        let pass_opt = norm_pass.map(|s| s.to_string());
        let store = WalletStore::new(&dir, pass_opt.clone());
        let wallet = if store.exists() {
            CashWallet::open(&dir, core_net, pass_opt.clone())?
        } else {
            CashWallet::from_mnemonic(
                &dir,
                core_net,
                &mnemonic,
                pass_opt.clone(),
                Some(DEFAULT_SOFT_BALANCE_CAP_GRAINS),
            )?
        };

        let mut meta = load_meta(&dir)?;
        let activity = load_activity(&dir)?;
        let outgoing = load_outgoing(&dir, norm_pass)?;

        // Ensure selected_fed_id points to a currently joined federation (if any).
        let needs_selection_fix = match meta.selected_fed_id.as_deref() {
            Some(sel) => !wallet.data().federations.contains_key(sel),
            None => !wallet.data().federations.is_empty(),
        };
        if needs_selection_fix {
            meta.selected_fed_id = wallet.data().federations.keys().next().cloned();
            save_meta(&dir, &meta)?;
        }

        Ok(Self {
            dir,
            network,
            passphrase: norm_pass.map(|s| Zeroizing::new(s.to_string())),
            _lock: lock,
            wallet,
            meta,
            activity,
            outgoing,
        })
    }

    /// Sidecar directory backing this eCash session.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Network this session is bound to (`Mainnet`, `Testnet`, or `Devnet`).
    pub fn network(&self) -> Network {
        self.network
    }

    /// Offline zero-network preview of a `scashA...` token (or URI-prefixed variant).
    pub fn decode_token_preview(raw_input: &str) -> Result<TokenPreview, EcashError> {
        decode_token_preview(raw_input)
    }

    /// On networks with a configured default mint (`Mainnet` -> `https://scruple.grownostr.org`,
    /// `Testnet` -> `https://testmint.scruple.money`), if no federations are joined and the user
    /// has not dismissed the default mint, automatically join it with the default soft balance
    /// cap (`100 XSL` = `10_000_000_000` grains).
    pub fn ensure_default_mint(&mut self) -> Result<Option<FederationSummary>, EcashError> {
        let Some(default_url) = self.network.default_mint_url() else {
            return Ok(None);
        };
        if !self.wallet.data().federations.is_empty() || self.meta.default_mint_dismissed {
            return Ok(None);
        }
        let urls = vec![default_url.to_string()];
        let joined = self.join_federation(&urls, Some(DEFAULT_SOFT_BALANCE_CAP_GRAINS), false)?;
        Ok(Some(joined.federation))
    }

    /// Clear the `default_mint_dismissed` flag so `ensure_default_mint` may auto-join again.
    pub fn reset_default_mint_dismissed(&mut self) -> Result<(), EcashError> {
        if self.meta.default_mint_dismissed {
            self.meta.default_mint_dismissed = false;
            save_meta(&self.dir, &self.meta)?;
        }
        Ok(())
    }

    /// Re-encrypt (or remove encryption from) this currently open session in place without
    /// releasing its advisory lock, rolling back both `wallet.json` and `outgoing.enc` if any
    /// write fails. Use [`rekey_ecash_passphrase`] for closed sessions or all networks.
    pub fn rekey_in_place(&mut self, new_passphrase: Option<&str>) -> Result<(), EcashError> {
        let norm_new = normalize_passphrase(new_passphrase);
        let new_pass_opt = norm_new.map(|s| s.to_string());

        let wallet_path = self.dir.join(WALLET_STATE_FILE);
        let outgoing_path = self.dir.join(OUTGOING_FILE);
        let wallet_backup = if wallet_path.exists() {
            Some(Zeroizing::new(fs::read(&wallet_path)?))
        } else {
            None
        };
        let outgoing_backup = if outgoing_path.exists() {
            Some(Zeroizing::new(fs::read(&outgoing_path)?))
        } else {
            None
        };

        let commit_res: Result<CashWallet, EcashError> = (|| {
            let new_store = WalletStore::new(&self.dir, new_pass_opt.clone());
            new_store.save(self.wallet.data())?;
            if outgoing_backup.is_some() || !self.outgoing.is_empty() {
                save_outgoing(&self.dir, &self.outgoing, norm_new)?;
            }
            let core_net = to_core_network(self.network);
            Ok(CashWallet::open(&self.dir, core_net, new_pass_opt)?)
        })();

        match commit_res {
            Ok(reopened) => {
                self.wallet = reopened;
                self.passphrase = norm_new.map(|s| Zeroizing::new(s.to_string()));
                Ok(())
            }
            Err(err) => {
                if let Some(orig) = wallet_backup.as_deref() {
                    let _ = write_file_atomic_0600(&wallet_path, orig);
                }
                if let Some(orig) = outgoing_backup.as_deref() {
                    let _ = write_file_atomic_0600(&outgoing_path, orig);
                } else {
                    let _ = fs::remove_file(&outgoing_path);
                }
                Err(err)
            }
        }
    }

    /// Build a complete point-in-time [`EcashSnapshot`] for CLI display and GUI rendering.
    pub fn snapshot(&self) -> EcashSnapshot {
        let data = self.wallet.data();
        let balances: Vec<FederationBalance> = self.wallet.balances();
        let bal_by_fed: HashMap<&str, &FederationBalance> = balances
            .iter()
            .map(|b| (b.federation_id.as_str(), b))
            .collect();

        let mut total_available: u64 = 0;
        let mut total_pending_melt: u64 = 0;
        let mut total_pending_change: u64 = 0;
        let mut total_pending_withdrawal: u64 = 0;
        let mut federations = Vec::with_capacity(data.federations.len());

        for (fed_hex, rec) in &data.federations {
            let summary = self.build_federation_summary(
                fed_hex,
                rec,
                bal_by_fed.get(fed_hex.as_str()).copied(),
            );
            total_available = total_available.saturating_add(summary.available_grains);
            total_pending_melt = total_pending_melt.saturating_add(summary.pending_melt_grains);
            total_pending_change =
                total_pending_change.saturating_add(summary.pending_change_grains);
            total_pending_withdrawal =
                total_pending_withdrawal.saturating_add(summary.pending_withdrawal_grains);
            federations.push(summary);
        }

        let mut notes = Vec::with_capacity(data.notes.len());
        for note in &data.notes {
            let fed_hex = hex::encode(note.fed_id);
            let active_tree = data
                .federations
                .get(&fed_hex)
                .map(|r| r.info.trees.active_tree_id)
                .unwrap_or(note.tree_id);
            let (state_str, pending_quote) = match &note.state {
                WalletNoteState::Unspent => ("UNSPENT".to_string(), None),
                WalletNoteState::PendingSend { request_id } => {
                    ("PENDING_SEND".to_string(), Some(request_id.clone()))
                }
                WalletNoteState::PendingMelt { quote_id } => {
                    ("PENDING_MELT".to_string(), Some(quote_id.clone()))
                }
                WalletNoteState::Spent => ("SPENT".to_string(), None),
            };
            notes.push(NoteSummary {
                id: note.id.clone(),
                fed_id: fed_hex,
                tree_id: note.tree_id,
                leaf_index: note.leaf_index,
                amount_grains: note.amount,
                state: state_str,
                pending_melt_quote_id: pending_quote,
                is_bearer: note.lock_hash == BEARER_LOCK_HASH,
                is_retired_tree: note.tree_id != active_tree,
            });
        }
        notes.reverse();

        let mut total_pending_deposit: u64 = 0;
        let mut pending_deposit_entries: Vec<(u64, Option<u32>, PendingDepositView)> = data
            .pending_mint_quotes
            .values()
            .map(|rec| {
                if !matches!(
                    rec.quote.state,
                    MintQuoteState::Issued
                        | MintQuoteState::Expired
                        | MintQuoteState::DoubleSpendDetected
                ) {
                    let pending_amt = if rec.quote.credited_grains > 0 {
                        rec.quote.credited_grains
                    } else {
                        rec.quote.amount_grains
                    };
                    total_pending_deposit = total_pending_deposit.saturating_add(pending_amt);
                }
                (
                    rec.quote.expiry_unix,
                    rec.claim_key_index,
                    mint_quote_to_view(hex::encode(rec.fed_id), &rec.quote),
                )
            })
            .collect();
        pending_deposit_entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.quote_id.cmp(&a.2.quote_id))
        });
        let pending_deposits: Vec<PendingDepositView> = pending_deposit_entries
            .into_iter()
            .map(|(_, _, view)| view)
            .collect();

        let mut pending_withdrawals: Vec<PendingWithdrawalView> = data
            .pending_melts
            .values()
            .map(|rec| {
                let change_sum = rec
                    .pending_change_notes
                    .iter()
                    .fold(0u64, |acc, n| acc.saturating_add(n.amount));
                PendingWithdrawalView {
                    fed_id: hex::encode(rec.fed_id),
                    quote_id: rec.quote_id.clone(),
                    request_id: rec.request_id.clone(),
                    target_address: rec.target_address.clone(),
                    amount_grains: rec.amount_grains,
                    fee_reserve_grains: rec.fee_reserve_grains,
                    pending_change_grains: change_sum,
                    state: rec.state,
                    l1_txid: rec.l1_txid.map(hex::encode),
                    confirmations: 0,
                    required_confirmations: data
                        .federations
                        .get(&hex::encode(rec.fed_id))
                        .map(|f| f.info.l1_policy.standard_confirmations)
                        .unwrap_or(1),
                }
            })
            .collect();
        pending_withdrawals.reverse();

        let mut outgoing_tokens = self.outgoing.clone();
        outgoing_tokens.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| b.id.cmp(&a.id))
        });

        let mut activity = self.activity.clone();
        activity.sort_by(|a, b| {
            b.timestamp_unix
                .cmp(&a.timestamp_unix)
                .then_with(|| b.id.cmp(&a.id))
        });

        EcashSnapshot {
            network: self.network,
            sqisign_pubkey_hex: hex::encode(self.wallet.sqisign_pubkey()),
            default_soft_balance_cap_grains: data.default_soft_balance_cap_grains,
            total_available_grains: total_available,
            total_pending_change_grains: total_pending_change,
            total_pending_deposit_grains: total_pending_deposit,
            total_pending_withdrawal_grains: total_pending_withdrawal,
            total_pending_melt_grains: total_pending_melt,
            selected_fed_id: self.meta.selected_fed_id.clone(),
            default_mint_dismissed: self.meta.default_mint_dismissed,
            federations,
            notes,
            pending_deposits,
            pending_withdrawals,
            outgoing_tokens,
            activity,
        }
    }

    /// Resolve a federation selector query to its canonical 64-char lowercase hex `fed_id`.
    ///
    /// Matching priority:
    /// 1. Empty query -> currently selected federation, or the sole joined federation if only one exists.
    /// 2. Exact 64-hex `fed_id` match (case-insensitive).
    /// 3. Unique `fed_id` prefix match (case-insensitive).
    /// 4. Unique guardian URL, hostname, display name, or guardian name substring match (case-insensitive).
    pub fn resolve_federation_id(&self, query: &str) -> Result<String, EcashError> {
        let trimmed = query.trim();
        let feds = &self.wallet.data().federations;

        if trimmed.is_empty() {
            if let Some(sel) = &self.meta.selected_fed_id {
                if feds.contains_key(sel) {
                    return Ok(sel.clone());
                }
            }
            return match feds.len() {
                0 => Err(EcashError::NoFederationSelected),
                1 => Ok(feds.keys().next().unwrap().clone()),
                _ => Err(EcashError::AmbiguousFederation(
                    "multiple mints joined; select a default mint or specify --mint".into(),
                )),
            };
        }

        let needle = trimmed.to_ascii_lowercase();

        // 1. Exact fed_id match.
        if feds.contains_key(&needle) {
            return Ok(needle);
        }

        // 2. Prefix match on fed_id.
        let prefix_matches: Vec<String> = feds
            .keys()
            .filter(|k| k.starts_with(&needle))
            .cloned()
            .collect();
        if prefix_matches.len() == 1 {
            return Ok(prefix_matches.into_iter().next().unwrap());
        }
        if prefix_matches.len() > 1 {
            return Err(EcashError::AmbiguousFederation(trimmed.to_string()));
        }

        // 3. URL / host / display name / guardian name substring match.
        let needle_host = extract_host(trimmed);
        let sub_matches: Vec<String> = feds
            .iter()
            .filter(|(fed_hex, rec)| {
                let disp = display_name_for_federation(self.network, &rec.guardian_urls, fed_hex)
                    .to_ascii_lowercase();
                if disp.contains(&needle) {
                    return true;
                }
                if rec.guardian_urls.iter().any(|u| {
                    let ul = u.to_ascii_lowercase();
                    ul.contains(&needle)
                        || (!needle_host.is_empty() && extract_host(u).contains(&needle_host))
                }) {
                    return true;
                }
                rec.info
                    .custody
                    .guardians
                    .iter()
                    .any(|g| g.name.to_ascii_lowercase().contains(&needle))
            })
            .map(|(k, _)| k.clone())
            .collect();

        match sub_matches.len() {
            0 => Err(EcashError::FederationNotFound(trimmed.to_string())),
            1 => Ok(sub_matches.into_iter().next().unwrap()),
            _ => Err(EcashError::AmbiguousFederation(trimmed.to_string())),
        }
    }

    /// Convenience wrapper around [`Self::resolve_federation_id`] accepting `Option<&str>`.
    pub fn resolve_optional_federation_id(
        &self,
        query: Option<&str>,
    ) -> Result<String, EcashError> {
        self.resolve_federation_id(query.unwrap_or(""))
    }

    /// Select the active federation for subsequent UI/CLI actions and persist in `meta.json`.
    pub fn select_federation(&mut self, fed_id: &str) -> Result<String, EcashError> {
        let resolved = self.resolve_federation_id(fed_id)?;
        self.meta.selected_fed_id = Some(resolved.clone());
        save_meta(&self.dir, &self.meta)?;
        Ok(resolved)
    }

    /// Join a SIP-0002 federation mint by one or more bootstrap guardian URLs.
    ///
    /// - Optionally configures a custom `soft_cap_grains` (defaults to `100 XSL`).
    /// - Automatically clears `default_mint_dismissed` if joining the network's default mint.
    /// - When `restore` is `true`, immediately runs deterministic BIP-39 balance restoration.
    pub fn join_federation(
        &mut self,
        urls: &[String],
        soft_cap_grains: Option<u64>,
        restore: bool,
    ) -> Result<JoinResult, EcashError> {
        let cleaned: Vec<String> = urls
            .iter()
            .flat_map(|s| s.split(|c: char| c == ',' || c.is_whitespace()))
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            return Err(EcashError::InvalidArgument(
                "at least one mint guardian URL is required".into(),
            ));
        }
        if matches!(soft_cap_grains, Some(0)) {
            return Err(EcashError::InvalidArgument(
                "soft balance cap must be greater than 0 grains".into(),
            ));
        }

        let rt = runtime()?;
        let info = rt.block_on(self.wallet.join_federation(&cleaned, soft_cap_grains))?;
        let fed_hex = hex::encode(info.federation_id);

        let is_default = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .map(|r| is_default_mint_urls(self.network, &r.guardian_urls))
            .unwrap_or(false)
            || is_default_mint_urls(self.network, &cleaned);
        if is_default {
            self.meta.default_mint_dismissed = false;
        }
        self.meta.selected_fed_id = Some(fed_hex.clone());
        save_meta(&self.dir, &self.meta)?;

        let restore_res = if restore {
            Some(self.restore_federation(&fed_hex, DEFAULT_RESTORE_GAP_LIMIT)?)
        } else {
            None
        };

        let federation = self
            .federation_summary(&fed_hex)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;
        Ok(JoinResult {
            federation,
            restore: restore_res,
        })
    }

    /// Leave / remove a joined federation with atomic rollback on save failure.
    ///
    /// **Preserves `data.counters`** (monotonic HD derivation counters per `(fed_id, tree_id)`)
    /// so re-joining the same mint later never reuses HD counters. Sets `default_mint_dismissed`
    /// if leaving the network's default mint.
    pub fn leave_federation(&mut self, fed_id: &str) -> Result<LeaveSummary, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let fed_prefix = format!("{fed_hex}:");

        let is_default = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .map(|r| is_default_mint_urls(self.network, &r.guardian_urls))
            .unwrap_or(false);
        let removed_available_grains = self.wallet.balance_for_federation(&fed_hash);

        let backup = self.wallet.data().clone();
        let data = self.wallet.data_mut();

        let removed_fed = data.federations.remove(&fed_hex).is_some();

        let notes_before = data.notes.len();
        data.notes.retain(|n| n.fed_id != fed_hash);
        let removed_notes = notes_before - data.notes.len();

        let mint_quotes_before = data.pending_mint_quotes.len();
        data.pending_mint_quotes.retain(|_, r| r.fed_id != fed_hash);
        let removed_pending_deposits = mint_quotes_before - data.pending_mint_quotes.len();

        let sends_before = data.pending_sends.len();
        data.pending_sends.retain(|_, r| r.fed_id != fed_hash);
        let removed_sends = sends_before - data.pending_sends.len();

        let melts_before = data.pending_melts.len();
        data.pending_melts.retain(|_, r| r.fed_id != fed_hash);
        let removed_pending_withdrawals = melts_before - data.pending_melts.len();

        let receives_before = data.pending_receives.len();
        data.pending_receives
            .retain(|k, _| !k.to_ascii_lowercase().starts_with(&fed_prefix));
        let removed_receives = receives_before - data.pending_receives.len();

        // Intentionally preserve `data.counters` so re-joining never reuses HD counters.

        if !removed_fed
            && removed_notes == 0
            && removed_pending_deposits == 0
            && removed_sends == 0
            && removed_pending_withdrawals == 0
            && removed_receives == 0
        {
            return Err(EcashError::FederationNotFound(fed_hex));
        }

        if let Err(e) = self.wallet.save() {
            *self.wallet.data_mut() = backup;
            return Err(e.into());
        }

        let outgoing_before = self.outgoing.len();
        self.outgoing.retain(|r| r.fed_id != fed_hex);
        let removed_outgoing_tokens = outgoing_before - self.outgoing.len();
        if removed_outgoing_tokens > 0 {
            save_outgoing(
                &self.dir,
                &self.outgoing,
                self.passphrase.as_deref().map(String::as_str),
            )?;
        }

        if is_default {
            self.meta.default_mint_dismissed = true;
        }
        if self.meta.selected_fed_id.as_deref() == Some(fed_hex.as_str()) {
            self.meta.selected_fed_id = self.wallet.data().federations.keys().next().cloned();
        }
        save_meta(&self.dir, &self.meta)?;

        Ok(LeaveSummary {
            fed_id: fed_hex,
            removed_available_grains,
            removed_notes,
            removed_pending_deposits,
            removed_pending_withdrawals,
            removed_outgoing_tokens,
            dismissed_default_mint: is_default,
        })
    }

    /// Update the per-federation soft balance cap (pocket-change discipline limit).
    pub fn set_soft_balance_cap(
        &mut self,
        fed_id: &str,
        cap_grains: u64,
    ) -> Result<(), EcashError> {
        if cap_grains == 0 {
            return Err(EcashError::InvalidArgument(
                "soft balance cap must be positive".into(),
            ));
        }
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        self.wallet.set_soft_balance_cap(&fed_hash, cap_grains)?;
        Ok(())
    }

    /// Sync a federation: refresh info/quorum epoch, reconcile note states, poll non-terminal
    /// deposits & withdrawals (recording newly confirmed withdrawals in `activity.json`),
    /// and check whether any unclaimed outgoing tokens have been claimed by their recipients.
    pub fn sync_federation(&mut self, fed_id: &str) -> Result<SyncSummary, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rt = runtime()?;

        rt.block_on(self.wallet.sync_federation(&fed_hash))?;
        let updated_notes = rt.block_on(self.wallet.sync_note_states(&fed_hash))?;

        // Poll non-terminal mint quotes for this federation.
        let mint_quote_ids: Vec<String> = self
            .wallet
            .data()
            .pending_mint_quotes
            .values()
            .filter(|r| {
                r.fed_id == fed_hash
                    && !matches!(
                        r.quote.state,
                        MintQuoteState::Issued | MintQuoteState::DoubleSpendDetected
                    )
            })
            .map(|r| r.quote.quote_id.clone())
            .collect();
        let mut polled_deposits = 0usize;
        for qid in mint_quote_ids {
            if rt
                .block_on(self.wallet.poll_mint_quote(&fed_hash, &qid))
                .is_ok()
            {
                polled_deposits += 1;
            }
        }

        // Poll non-terminal melts for this federation.
        let melt_quote_ids: Vec<String> = self
            .wallet
            .data()
            .pending_melts
            .values()
            .filter(|r| {
                r.fed_id == fed_hash
                    && !matches!(
                        r.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    )
            })
            .map(|r| r.quote_id.clone())
            .collect();
        let mut polled_withdrawals = 0usize;
        let mut newly_confirmed_withdrawals = 0usize;
        for qid in melt_quote_ids {
            if let Ok(quote) = rt.block_on(self.wallet.poll_melt(&fed_hash, &qid)) {
                polled_withdrawals += 1;
                if quote.state == MeltState::Confirmed
                    && self.record_withdraw_activity_if_new(&fed_hex, &quote)?
                {
                    newly_confirmed_withdrawals += 1;
                }
            }
        }

        // Check whether any Unclaimed outgoing bearer tokens on this federation were spent by recipient.
        let outgoing_claimed_count = self.sync_outgoing_statuses_for_fed(&fed_hex, &fed_hash)?;

        Ok(SyncSummary {
            fed_id: fed_hex,
            updated_notes,
            polled_deposits,
            polled_withdrawals,
            outgoing_claimed_count,
            newly_confirmed_withdrawals,
        })
    }

    /// Sync all joined federations, returning summaries for each (fails fast on error).
    pub fn sync_all(&mut self) -> Result<Vec<SyncSummary>, EcashError> {
        let fed_ids: Vec<String> = self.wallet.data().federations.keys().cloned().collect();
        let mut results = Vec::with_capacity(fed_ids.len());
        for fed_hex in fed_ids {
            results.push(self.sync_federation(&fed_hex)?);
        }
        Ok(results)
    }

    /// Sync all joined federations best-effort, returning `(succeeded, errors)` so one offline
    /// mint never blocks syncing other online mints in the GUI.
    pub fn sync_all_lenient(&mut self) -> (Vec<SyncSummary>, Vec<(String, String)>) {
        let fed_ids: Vec<String> = self.wallet.data().federations.keys().cloned().collect();
        let mut succeeded = Vec::new();
        let mut errors = Vec::new();
        for fed_hex in fed_ids {
            match self.sync_federation(&fed_hex) {
                Ok(s) => succeeded.push(s),
                Err(e) => errors.push((fed_hex, e.to_string())),
            }
        }
        (succeeded, errors)
    }

    /// Request a new L1 -> eCash deposit quote on `fed_id` for `amount_grains`.
    pub fn mint_quote(
        &mut self,
        fed_id: &str,
        amount_grains: u64,
    ) -> Result<PendingDepositView, EcashError> {
        if amount_grains < DUST_FLOOR {
            return Err(EcashError::InvalidArgument(format!(
                "deposit amount {amount_grains} grains is below dust floor ({DUST_FLOOR} grains)"
            )));
        }
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;

        if let Some(rec) = self.wallet.data().federations.get(&fed_hex) {
            let min_m = rec.info.limits.min_mint_grains;
            let max_m = rec.info.limits.max_mint_grains;
            if amount_grains < min_m {
                return Err(EcashError::InvalidArgument(format!(
                    "deposit amount {amount_grains} grains is below mint minimum ({min_m} grains)"
                )));
            }
            if max_m > 0 && amount_grains > max_m {
                return Err(EcashError::InvalidArgument(format!(
                    "deposit amount {amount_grains} grains exceeds mint maximum ({max_m} grains)"
                )));
            }
        }

        let rt = runtime()?;
        let quote = rt.block_on(self.wallet.mint_quote(&fed_hash, amount_grains))?;
        Ok(mint_quote_to_view(fed_hex, &quote))
    }

    /// Poll an existing L1 -> eCash deposit quote for confirmation/payment progress.
    pub fn poll_mint_quote(
        &mut self,
        fed_id: &str,
        quote_id: &str,
    ) -> Result<PendingDepositView, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rt = runtime()?;
        let quote = rt.block_on(self.wallet.poll_mint_quote(&fed_hash, quote_id.trim()))?;
        Ok(mint_quote_to_view(fed_hex, &quote))
    }

    /// Claim a `PAID` deposit quote into a shielded eCash note and record a `Deposit` activity entry.
    pub fn mint_claim(&mut self, fed_id: &str, quote_id: &str) -> Result<ClaimResult, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let qid = quote_id.trim();

        let l1_txid_before = self
            .wallet
            .data()
            .pending_mint_quotes
            .get(qid)
            .and_then(|r| r.quote.l1_txid)
            .map(hex::encode);

        let rt = runtime()?;
        let (note, _resp) = rt.block_on(self.wallet.mint(&fed_hash, qid))?;

        let l1_txid = self
            .wallet
            .data()
            .pending_mint_quotes
            .get(qid)
            .and_then(|r| r.quote.l1_txid)
            .map(hex::encode)
            .or(l1_txid_before);

        self.append_activity_dedup_quote(EcashActivityRecord {
            id: random_id("act"),
            kind: EcashActivityKind::Deposit,
            fed_id: hex::encode(note.fed_id),
            amount_grains: note.amount,
            fee_grains: 0,
            memo: None,
            l1_txid,
            quote_id: Some(qid.to_string()),
            timestamp_unix: now_unix(),
        })?;

        Ok(ClaimResult {
            fed_id: hex::encode(note.fed_id),
            quote_id: qid.to_string(),
            amount_grains: note.amount,
            tree_id: note.tree_id,
            leaf_index: note.leaf_index,
        })
    }

    /// Maximum amount (in grains) sendable in a single swap right now (accounting for swap fee
    /// and the 4-input single-tree limit). See [`Self::max_sendable_quote`] for consolidation info.
    pub fn max_sendable_grains(&self, fed_id: &str) -> u64 {
        self.max_sendable_quote(fed_id)
            .map(|q| q.max_grains)
            .unwrap_or(0)
    }

    /// Maximum amount (in grains) withdrawable to L1 in a single melt right now (accounting for
    /// speed-dependent fee reserve, dust floor, mint limits, and the 4-input single-tree limit).
    pub fn max_withdrawable_grains(&self, fed_id: &str, speed: MeltSpeed) -> u64 {
        self.max_withdrawable_quote(fed_id, speed)
            .map(|q| q.max_grains)
            .unwrap_or(0)
    }

    /// Detailed sendable-balance breakdown including whether note consolidation is needed to
    /// sweep the full federation balance.
    pub fn max_sendable_quote(&self, fed_id: &str) -> Result<MaxAmountQuote, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rec = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;

        let swap_fee = rec.info.fees.swap_fee_grains;
        let active_tree_id = rec.info.trees.active_tree_id;
        let (max_single_in, total_in, consolidation_swaps, consolidation_fees) =
            self.compute_input_capacity(&fed_hash, active_tree_id, swap_fee);

        let max_grains = max_single_in.saturating_sub(swap_fee);
        let post_consolidate_in = total_in.saturating_sub(consolidation_fees);
        let max_after_consolidation_grains =
            post_consolidate_in.saturating_sub(swap_fee).max(max_grains);

        Ok(MaxAmountQuote {
            max_grains,
            fee_grains: swap_fee,
            needs_consolidation: total_in > max_single_in,
            max_after_consolidation_grains,
            estimated_consolidation_swaps: consolidation_swaps,
        })
    }

    /// Detailed withdrawable-balance breakdown including speed-dependent fee reserve, dust floor,
    /// melt cap, and whether note consolidation is needed.
    pub fn max_withdrawable_quote(
        &self,
        fed_id: &str,
        speed: MeltSpeed,
    ) -> Result<MaxAmountQuote, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rec = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;

        let swap_fee = rec.info.fees.swap_fee_grains;
        let fee_reserve = match speed {
            MeltSpeed::Batched => rec.info.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => rec.info.fees.min_melt_fee_reserve_grains.saturating_mul(2),
        };
        let min_melt = rec.info.limits.min_melt_grains.max(DUST_FLOOR);
        let max_melt = if rec.info.limits.max_melt_grains > 0 {
            rec.info.limits.max_melt_grains
        } else {
            u64::MAX
        };
        let active_tree_id = rec.info.trees.active_tree_id;
        let (max_single_in, total_in, consolidation_swaps, consolidation_fees) =
            self.compute_input_capacity(&fed_hash, active_tree_id, swap_fee);

        let calc = |avail: u64| -> u64 {
            let net = avail.saturating_sub(fee_reserve).min(max_melt);
            if net >= min_melt {
                net
            } else {
                0
            }
        };

        let max_grains = calc(max_single_in);
        let post_consolidate_in = total_in.saturating_sub(consolidation_fees);
        let max_after_consolidation_grains = calc(post_consolidate_in).max(max_grains);

        Ok(MaxAmountQuote {
            max_grains,
            fee_grains: fee_reserve,
            needs_consolidation: total_in > max_single_in
                && max_after_consolidation_grains > max_grains,
            max_after_consolidation_grains,
            estimated_consolidation_swaps: consolidation_swaps,
        })
    }

    /// Consolidate fragmented notes (migrating retired trees first, then merging batches of up
    /// to 4 active-tree notes into 1) so larger sends and withdrawals succeed cleanly.
    /// Returns the number of consolidation/migration rounds executed.
    pub fn consolidate_notes(&mut self, fed_id: &str) -> Result<usize, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        self.consolidate_until(&fed_hex, &fed_hash, None)
    }

    /// Send an exact `amount_grains` bearer token (`scashA...`) on `fed_id`.
    ///
    /// - Automatically consolidates fragmented notes if >4 inputs would prevent coin selection.
    /// - Persists an encrypted [`OutgoingTokenRecord`] in `outgoing.enc` so the user can re-copy
    ///   or 1-click reclaim the token until claimed by the recipient.
    /// - Records a `Sent` entry in `activity.json`.
    pub fn send(
        &mut self,
        fed_id: &str,
        amount_grains: u64,
        memo: Option<&str>,
    ) -> Result<SendTokenResult, EcashError> {
        if amount_grains == 0 {
            return Err(EcashError::InvalidArgument(
                "send amount must be at least 1 grain".into(),
            ));
        }
        let memo_str = memo.unwrap_or("").trim();
        if memo_str.len() > MAX_MEMO_LEN {
            return Err(EcashError::InvalidArgument(format!(
                "memo length {} bytes exceeds maximum {MAX_MEMO_LEN} bytes",
                memo_str.len()
            )));
        }

        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;

        let swap_fee = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .map(|r| r.info.fees.swap_fee_grains)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;
        let needed = amount_grains
            .checked_add(swap_fee)
            .ok_or_else(|| EcashError::InvalidArgument("send amount overflow".into()))?;

        let mut consolidated_swaps = 0usize;
        if !self.can_select_in_single_tree(&fed_hash, needed) {
            let quote = self.max_sendable_quote(&fed_hex)?;
            if quote.max_after_consolidation_grains < amount_grains {
                return Err(EcashError::InsufficientBalance {
                    needed,
                    available: self.wallet.balance_for_federation(&fed_hash),
                });
            }
            consolidated_swaps = self.consolidate_until(&fed_hex, &fed_hash, Some(needed))?;
        }

        let rt = runtime()?;
        let send_res = rt.block_on(self.wallet.send(&fed_hash, amount_grains, memo_str))?;

        let parsed = TokenV1::decode_string(&send_res.token)
            .map_err(|e| EcashError::InvalidToken(e.to_string()))?;
        let (tree_id, leaf_indices, nullifiers) = compute_token_nullifiers(&parsed)?;
        let outgoing_id = random_id("out");
        let now = now_unix();

        let record = OutgoingTokenRecord {
            id: outgoing_id.clone(),
            fed_id: fed_hex.clone(),
            amount_grains: send_res.amount_grains,
            fee_grains: send_res.fee_grains,
            memo: memo_str.to_string(),
            token: send_res.token.clone(),
            tree_id,
            leaf_indices,
            nullifiers_hex: nullifiers.into_iter().map(hex::encode).collect(),
            created_unix: now,
            status: OutgoingTokenStatus::Unclaimed,
        };
        self.outgoing.push(record);
        save_outgoing(
            &self.dir,
            &self.outgoing,
            self.passphrase.as_deref().map(String::as_str),
        )?;

        self.append_activity(EcashActivityRecord {
            id: random_id("act"),
            kind: EcashActivityKind::Sent,
            fed_id: fed_hex.clone(),
            amount_grains: send_res.amount_grains,
            fee_grains: send_res.fee_grains,
            memo: if memo_str.is_empty() {
                None
            } else {
                Some(memo_str.to_string())
            },
            l1_txid: None,
            quote_id: None,
            timestamp_unix: now,
        })?;

        Ok(SendTokenResult {
            outgoing_id,
            fed_id: fed_hex,
            token: send_res.token,
            amount_grains: send_res.amount_grains,
            fee_grains: send_res.fee_grains,
            change_grains: send_res.change_grains,
            memo: memo_str.to_string(),
            consolidated_swaps,
        })
    }

    /// Claim an incoming `scashA...` bearer token (or URI-prefixed variant) via mandatory
    /// swap-on-receipt, optionally auto-joining its advertised `gateway_url` after verifying
    /// `federation_id` and `network` match. Records a `Received` entry in `activity.json`.
    pub fn receive(
        &mut self,
        raw_input: &str,
        auto_join: bool,
    ) -> Result<ReceiveTokenResult, EcashError> {
        let preview = decode_token_preview(raw_input)?;
        let expected_fed_hash = parse_hash32(&preview.fed_id)?;
        let mut auto_joined = false;

        if !self.wallet.data().federations.contains_key(&preview.fed_id) {
            if !auto_join {
                return Err(EcashError::FederationNotFound(preview.fed_id.clone()));
            }
            let gateway_url = validate_single_gateway_url(&preview.gateway_url)?;
            let rt = runtime()?;
            let probe_client = FederationClient::new(vec![gateway_url.clone()])?;
            let probed = rt.block_on(probe_client.info())?;
            if probed.network != to_core_network(self.network) {
                return Err(EcashError::InvalidArgument(format!(
                    "token mint network '{}' does not match active network '{}'",
                    probed.network,
                    self.network.as_str()
                )));
            }
            if probed.federation_id != expected_fed_hash {
                return Err(EcashError::InvalidToken(format!(
                    "gateway '{gateway_url}' returned federation_id {} which does not match token fed_id {}",
                    hex::encode(probed.federation_id),
                    preview.fed_id
                )));
            }

            // Guard against TOCTOU bait-and-switch between probe and join: snapshot state before
            // joining and roll back if the joined federation does not match the token's fed_id & network.
            let wallet_backup = self.wallet.data().clone();
            let meta_backup = self.meta.clone();
            let joined = match self.join_federation(std::slice::from_ref(&gateway_url), None, false)
            {
                Ok(j) => j,
                Err(e) => {
                    *self.wallet.data_mut() = wallet_backup;
                    let _ = self.wallet.save();
                    self.meta = meta_backup;
                    let _ = save_meta(&self.dir, &self.meta);
                    return Err(e);
                }
            };
            if joined.federation.federation_id != preview.fed_id
                || joined.federation.network != self.network.as_str()
            {
                *self.wallet.data_mut() = wallet_backup;
                let _ = self.wallet.save();
                self.meta = meta_backup;
                let _ = save_meta(&self.dir, &self.meta);
                return Err(EcashError::InvalidToken(format!(
                    "gateway '{gateway_url}' switched federation on join (expected {} on {}, got {} on {})",
                    preview.fed_id,
                    self.network.as_str(),
                    joined.federation.federation_id,
                    joined.federation.network
                )));
            }
            auto_joined = true;
        }

        let rt = runtime()?;
        let (note, _swap) = rt.block_on(self.wallet.receive(&preview.normalized_token))?;
        let fee_grains = preview.total_amount_grains.saturating_sub(note.amount);

        // If user pasted one of their own unclaimed outgoing tokens into Receive, mark it Reclaimed.
        let mut matched_own_outgoing = false;
        for rec in &mut self.outgoing {
            if rec.status == OutgoingTokenStatus::Unclaimed && rec.token == preview.normalized_token
            {
                rec.status = OutgoingTokenStatus::Reclaimed;
                matched_own_outgoing = true;
            }
        }
        if matched_own_outgoing {
            save_outgoing(
                &self.dir,
                &self.outgoing,
                self.passphrase.as_deref().map(String::as_str),
            )?;
        }

        self.append_activity(EcashActivityRecord {
            id: random_id("act"),
            kind: if matched_own_outgoing {
                EcashActivityKind::Reclaimed
            } else {
                EcashActivityKind::Received
            },
            fed_id: preview.fed_id.clone(),
            amount_grains: note.amount,
            fee_grains,
            memo: if preview.memo.is_empty() {
                None
            } else {
                Some(preview.memo.clone())
            },
            l1_txid: None,
            quote_id: None,
            timestamp_unix: now_unix(),
        })?;

        Ok(ReceiveTokenResult {
            fed_id: preview.fed_id.clone(),
            amount_grains: note.amount,
            gross_amount_grains: preview.total_amount_grains,
            fee_grains,
            memo: preview.memo.clone(),
            tree_id: note.tree_id,
            leaf_index: note.leaf_index,
            auto_joined,
        })
    }

    /// 1-click reclaim of an unspent outgoing bearer token previously created by this wallet.
    /// Marks the outgoing record `Reclaimed` and logs a `Reclaimed` entry in `activity.json`.
    pub fn reclaim_outgoing(
        &mut self,
        outgoing_id: &str,
    ) -> Result<ReceiveTokenResult, EcashError> {
        let idx = self
            .outgoing
            .iter()
            .position(|r| r.id == outgoing_id)
            .ok_or_else(|| EcashError::OutgoingTokenNotFound(outgoing_id.to_string()))?;

        if self.outgoing[idx].status != OutgoingTokenStatus::Unclaimed {
            return Err(EcashError::OutgoingTokenAlreadyResolved(
                outgoing_id.to_string(),
            ));
        }

        let token = Zeroizing::new(self.outgoing[idx].token.clone());
        let fed_hex = self.outgoing[idx].fed_id.clone();
        let fed_hash = parse_hash32(&fed_hex)?;
        let tree_id = self.outgoing[idx].tree_id;
        let nfs: Vec<Hash32> = self.outgoing[idx]
            .nullifiers_hex
            .iter()
            .filter_map(|h| parse_hash32(h).ok())
            .collect();
        let preview = decode_token_preview(&token)?;

        let rt = runtime()?;
        let receive_res = rt.block_on(self.wallet.receive(&token));
        match receive_res {
            Ok((note, _swap)) => {
                let fee_grains = preview.total_amount_grains.saturating_sub(note.amount);
                self.outgoing[idx].status = OutgoingTokenStatus::Reclaimed;
                save_outgoing(
                    &self.dir,
                    &self.outgoing,
                    self.passphrase.as_deref().map(String::as_str),
                )?;

                self.append_activity(EcashActivityRecord {
                    id: random_id("act"),
                    kind: EcashActivityKind::Reclaimed,
                    fed_id: fed_hex.clone(),
                    amount_grains: note.amount,
                    fee_grains,
                    memo: if preview.memo.is_empty() {
                        None
                    } else {
                        Some(preview.memo.clone())
                    },
                    l1_txid: None,
                    quote_id: None,
                    timestamp_unix: now_unix(),
                })?;

                Ok(ReceiveTokenResult {
                    fed_id: fed_hex,
                    amount_grains: note.amount,
                    gross_amount_grains: preview.total_amount_grains,
                    fee_grains,
                    memo: preview.memo.clone(),
                    tree_id: note.tree_id,
                    leaf_index: note.leaf_index,
                    auto_joined: false,
                })
            }
            Err(err) => {
                // Check if the recipient already claimed the token so we can update local state accurately.
                if !nfs.is_empty() {
                    if let Ok(states) =
                        rt.block_on(self.wallet.checkstate_private(&fed_hash, tree_id, &nfs))
                    {
                        if !states.is_empty()
                            && states.iter().all(|s| {
                                matches!(s, NullifierState::Spent | NullifierState::Pruned)
                            })
                        {
                            self.outgoing[idx].status = OutgoingTokenStatus::Claimed;
                            let _ = save_outgoing(
                                &self.dir,
                                &self.outgoing,
                                self.passphrase.as_deref().map(String::as_str),
                            );
                            return Err(EcashError::OutgoingTokenAlreadyClaimed);
                        }
                    }
                }
                Err(err.into())
            }
        }
    }

    /// Withdraw (melt) eCash from `fed_id` to a network-validated L1 Bech32m address.
    ///
    /// - Validates `l1_address` matches `self.network` and is Bech32m (not legacy hex).
    /// - Validates `amount_grains >= DUST_FLOOR` and mint min/max melt bounds.
    /// - Automatically consolidates fragmented notes if >4 inputs would prevent coin selection.
    pub fn melt(
        &mut self,
        fed_id: &str,
        l1_address: &str,
        amount_grains: u64,
        speed: MeltSpeed,
    ) -> Result<PendingWithdrawalView, EcashError> {
        let trimmed_addr = l1_address.trim();
        let (_ver, _hash, is_legacy) = parse_address_for_network(trimmed_addr, self.network)
            .map_err(EcashError::InvalidAddress)?;
        if is_legacy {
            return Err(EcashError::InvalidAddress(
                "withdrawals require a checksummed Bech32m address (txsl1.../dxsl1...), not legacy hex"
                    .into(),
            ));
        }
        if amount_grains < DUST_FLOOR {
            return Err(EcashError::InvalidArgument(format!(
                "withdrawal amount {amount_grains} grains is below dust floor ({DUST_FLOOR} grains)"
            )));
        }

        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;

        let est_fee_reserve = if let Some(rec) = self.wallet.data().federations.get(&fed_hex) {
            let min_m = rec.info.limits.min_melt_grains;
            let max_m = rec.info.limits.max_melt_grains;
            if amount_grains < min_m {
                return Err(EcashError::InvalidArgument(format!(
                    "withdrawal amount {amount_grains} grains is below mint minimum ({min_m} grains)"
                )));
            }
            if max_m > 0 && amount_grains > max_m {
                return Err(EcashError::InvalidArgument(format!(
                    "withdrawal amount {amount_grains} grains exceeds mint maximum ({max_m} grains)"
                )));
            }
            match speed {
                MeltSpeed::Batched => rec.info.fees.min_melt_fee_reserve_grains,
                MeltSpeed::Immediate => rec.info.fees.min_melt_fee_reserve_grains.saturating_mul(2),
            }
        } else {
            return Err(EcashError::FederationNotFound(fed_hex));
        };

        let est_needed = amount_grains
            .checked_add(est_fee_reserve)
            .ok_or_else(|| EcashError::InvalidArgument("withdrawal amount overflow".into()))?;
        if !self.can_select_in_single_tree(&fed_hash, est_needed) {
            let quote = self.max_withdrawable_quote(&fed_hex, speed)?;
            if quote.max_after_consolidation_grains < amount_grains {
                return Err(EcashError::InsufficientBalance {
                    needed: est_needed,
                    available: self.wallet.balance_for_federation(&fed_hash),
                });
            }
            let _ = self.consolidate_until(&fed_hex, &fed_hash, Some(est_needed))?;
        }

        let rt = runtime()?;
        let sub =
            rt.block_on(
                self.wallet
                    .melt(&fed_hash, trimmed_addr, amount_grains, speed, false),
            )?;

        if sub.response.state == MeltState::Confirmed {
            let mut confirmed_quote = sub.quote.clone();
            confirmed_quote.state = MeltState::Confirmed;
            confirmed_quote.l1_txid = sub.response.l1_txid;
            self.record_withdraw_activity_if_new(&fed_hex, &confirmed_quote)?;
        }

        Ok(PendingWithdrawalView {
            fed_id: fed_hex,
            quote_id: sub.quote.quote_id,
            request_id: sub.response.request_id,
            target_address: sub.quote.address,
            amount_grains: sub.quote.amount_grains,
            fee_reserve_grains: sub.quote.fee_reserve_grains,
            pending_change_grains: sub.change_grains,
            state: sub.response.state,
            l1_txid: sub.response.l1_txid.map(hex::encode),
            confirmations: sub.response.confirmations,
            required_confirmations: sub.response.required_confirmations,
        })
    }

    /// Poll a pending eCash -> L1 withdrawal (melt). Records a `Withdraw` activity entry
    /// once the melt reaches [`MeltState::Confirmed`].
    pub fn poll_melt(
        &mut self,
        fed_id: &str,
        quote_id: &str,
    ) -> Result<PendingWithdrawalView, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let qid = quote_id.trim();

        let (request_id, pending_change_before) = self
            .wallet
            .data()
            .pending_melts
            .get(qid)
            .map(|m| {
                let ch = m
                    .pending_change_notes
                    .iter()
                    .fold(0u64, |acc, n| acc.saturating_add(n.amount));
                (m.request_id.clone(), ch)
            })
            .unwrap_or_default();

        let rt = runtime()?;
        let quote = rt.block_on(self.wallet.poll_melt(&fed_hash, qid))?;

        if quote.state == MeltState::Confirmed {
            self.record_withdraw_activity_if_new(&fed_hex, &quote)?;
        }

        let pending_change_after = self
            .wallet
            .data()
            .pending_melts
            .get(qid)
            .map(|m| {
                if matches!(
                    m.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                ) {
                    0
                } else {
                    m.pending_change_notes
                        .iter()
                        .fold(0u64, |acc, n| acc.saturating_add(n.amount))
                }
            })
            .unwrap_or(
                if matches!(
                    quote.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                ) {
                    0
                } else {
                    pending_change_before
                },
            );

        Ok(melt_quote_to_view(
            fed_hex,
            request_id,
            pending_change_after,
            &quote,
        ))
    }

    /// Migrate unspent notes in retired trees into the federation's active commitment tree.
    pub fn migrate_retired_notes(&mut self, fed_id: &str) -> Result<MigrateResult, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rt = runtime()?;
        let migrated_count = rt.block_on(self.wallet.migrate_retired_notes(&fed_hash))?;
        Ok(MigrateResult {
            fed_id: fed_hex,
            migrated_count,
        })
    }

    /// Deterministically restore all unspent BIP-39 seed-derived notes on `fed_id`.
    pub fn restore_federation(
        &mut self,
        fed_id: &str,
        gap_limit: u32,
    ) -> Result<RestoreResult, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let gap = if gap_limit == 0 {
            DEFAULT_RESTORE_GAP_LIMIT
        } else {
            gap_limit
        };
        let rt = runtime()?;
        let summary = rt.block_on(self.wallet.restore_federation(&fed_hash, gap))?;
        Ok(RestoreResult {
            fed_id: summary.federation_id,
            trees_scanned: summary.trees_scanned,
            total_hints_found: summary.total_hints_found,
            unspent_notes_restored: summary.unspent_notes_restored,
            restored_balance_grains: summary.restored_balance_grains,
        })
    }

    /// Resume any write-ahead pending sends, mints, receives, or melts left over from a crash
    /// or dropped network connection, saving any recovered outgoing bearer tokens into `outgoing.enc`.
    pub fn recover_pending(&mut self) -> Result<RecoveryReport, EcashError> {
        let rt = runtime()?;
        let summary = rt.block_on(self.wallet.recover_pending())?;
        let mut recovered_sends = 0usize;

        for send_res in &summary.recovered_sends {
            if let Ok(parsed) = TokenV1::decode_string(&send_res.token) {
                if let Ok((tree_id, leaf_indices, nfs)) = compute_token_nullifiers(&parsed) {
                    let already_tracked = self.outgoing.iter().any(|r| r.token == send_res.token);
                    if !already_tracked {
                        let fed_hex = hex::encode(parsed.fed_id);
                        let now = now_unix();
                        self.outgoing.push(OutgoingTokenRecord {
                            id: random_id("out"),
                            fed_id: fed_hex.clone(),
                            amount_grains: send_res.amount_grains,
                            fee_grains: send_res.fee_grains,
                            memo: parsed.memo.clone(),
                            token: send_res.token.clone(),
                            tree_id,
                            leaf_indices,
                            nullifiers_hex: nfs.into_iter().map(hex::encode).collect(),
                            created_unix: now,
                            status: OutgoingTokenStatus::Unclaimed,
                        });
                        let _ = self.append_activity(EcashActivityRecord {
                            id: random_id("act"),
                            kind: EcashActivityKind::Sent,
                            fed_id: fed_hex,
                            amount_grains: send_res.amount_grains,
                            fee_grains: send_res.fee_grains,
                            memo: if parsed.memo.is_empty() {
                                None
                            } else {
                                Some(parsed.memo)
                            },
                            l1_txid: None,
                            quote_id: None,
                            timestamp_unix: now,
                        });
                    }
                }
            }
            recovered_sends += 1;
        }
        if recovered_sends > 0 {
            save_outgoing(
                &self.dir,
                &self.outgoing,
                self.passphrase.as_deref().map(String::as_str),
            )?;
        }

        Ok(RecoveryReport {
            recovered_sends,
            recovered_mints: summary.recovered_mints.len(),
            recovered_receives: summary.recovered_receives.len(),
            recovered_melts: summary.recovered_melts.len(),
            errors: summary.errors,
        })
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn federation_summary(&self, fed_hex: &str) -> Option<FederationSummary> {
        let rec = self.wallet.data().federations.get(fed_hex)?;
        let balances = self.wallet.balances();
        let bal = balances.iter().find(|b| b.federation_id == fed_hex);
        Some(self.build_federation_summary(fed_hex, rec, bal))
    }

    fn build_federation_summary(
        &self,
        fed_hex: &str,
        rec: &scruple_cash_wallet::FederationRecord,
        bal: Option<&FederationBalance>,
    ) -> FederationSummary {
        let data = self.wallet.data();
        let info = &rec.info;
        let unspent_grains = bal.map(|b| b.unspent_grains).unwrap_or(0);
        let pending_melt_grains = bal.map(|b| b.pending_melt_grains).unwrap_or(0);
        let unspent_note_count = bal.map(|b| b.unspent_note_count).unwrap_or(0);

        let mut fed_pending_change: u64 = 0;
        let mut fed_pending_withdrawal: u64 = 0;
        for m in data.pending_melts.values() {
            if hex::encode(m.fed_id) == *fed_hex
                && !matches!(
                    m.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                )
            {
                let change_sum = m
                    .pending_change_notes
                    .iter()
                    .fold(0u64, |acc, n| acc.saturating_add(n.amount));
                fed_pending_change = fed_pending_change.saturating_add(change_sum);
                fed_pending_withdrawal = fed_pending_withdrawal.saturating_add(m.amount_grains);
            }
        }

        let active_tree_id = info.trees.active_tree_id;
        let mut retired_note_count = 0usize;
        let mut retired_grains = 0u64;
        for note in &data.notes {
            if hex::encode(note.fed_id) == *fed_hex
                && matches!(note.state, WalletNoteState::Unspent)
                && note.tree_id != active_tree_id
            {
                retired_note_count += 1;
                retired_grains = retired_grains.saturating_add(note.amount);
            }
        }

        let earliest_retired_sunset_unix =
            info.trees.retired_trees.iter().map(|t| t.sunset_unix).min();

        let guardian_names = info
            .custody
            .guardians
            .iter()
            .map(|g| g.name.clone())
            .collect();

        let (max_single_in, total_bearer_in, _, _) = self.compute_input_capacity(
            &info.federation_id,
            active_tree_id,
            info.fees.swap_fee_grains,
        );

        FederationSummary {
            federation_id: fed_hex.to_string(),
            display_name: display_name_for_federation(self.network, &rec.guardian_urls, fed_hex),
            network: info.network.to_string(),
            status: info.status,
            migration_target_fed_id: info.migration_target_fed_id.map(hex::encode),
            migration_deadline_unix: info.migration_deadline_unix,
            custody_mode: info.custody.mode,
            threshold: info.custody.threshold,
            guardians_total: info.custody.guardians_total,
            guardian_urls: rec.guardian_urls.clone(),
            guardian_names,
            active_tree_id,
            retired_tree_count: info.trees.retired_trees.len(),
            earliest_retired_sunset_unix,
            retired_note_count,
            retired_grains,
            swap_fee_grains: info.fees.swap_fee_grains,
            min_melt_fee_reserve_grains: info.fees.min_melt_fee_reserve_grains,
            min_mint_grains: info.limits.min_mint_grains,
            max_mint_grains: info.limits.max_mint_grains,
            min_melt_grains: info.limits.min_melt_grains,
            max_melt_grains: info.limits.max_melt_grains,
            standard_confirmations: info.l1_policy.standard_confirmations,
            melt_batch_interval_secs: info.l1_policy.melt_batch_interval_secs,
            epoch_id: info.epoch_id,
            epoch_timestamp: info.epoch_timestamp,
            available_grains: unspent_grains,
            pending_melt_grains,
            pending_change_grains: fed_pending_change,
            pending_withdrawal_grains: fed_pending_withdrawal,
            unspent_note_count,
            soft_balance_cap_grains: rec.soft_balance_cap_grains,
            is_default: is_default_mint_urls(self.network, &rec.guardian_urls),
            needs_consolidation: total_bearer_in > max_single_in,
        }
    }

    /// Compute `(max_single_tx_inputs_sum, total_bearer_sum, estimated_consolidation_swaps, estimated_consolidation_fees)`
    /// across all unspent bearer notes for `fed_hash`.
    fn compute_input_capacity(
        &self,
        fed_hash: &Hash32,
        active_tree_id: u32,
        swap_fee: u64,
    ) -> (u64, u64, usize, u64) {
        let mut by_tree: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        for n in &self.wallet.data().notes {
            if n.fed_id == *fed_hash
                && n.state == WalletNoteState::Unspent
                && n.lock_hash == BEARER_LOCK_HASH
            {
                by_tree.entry(n.tree_id).or_default().push(n.amount);
            }
        }

        let mut max_single_tx_in = 0u64;
        let mut total_in = 0u64;
        let mut retired_migration_swaps = 0usize;
        let mut active_count_after_migration = 0usize;

        for (tid, mut amounts) in by_tree {
            amounts.sort_unstable_by(|a, b| b.cmp(a));
            let tree_sum = amounts.iter().fold(0u64, |acc, &a| acc.saturating_add(a));
            total_in = total_in.saturating_add(tree_sum);
            let top4_sum = amounts
                .iter()
                .take(MAX_SWAP_INPUTS)
                .fold(0u64, |acc, &a| acc.saturating_add(a));
            max_single_tx_in = max_single_tx_in.max(top4_sum);

            if tid == active_tree_id {
                active_count_after_migration += amounts.len();
            } else {
                let mig_rounds = amounts.len().div_ceil(MAX_SWAP_INPUTS);
                retired_migration_swaps += mig_rounds;
                active_count_after_migration += mig_rounds;
            }
        }

        let active_consolidation_rounds = if active_count_after_migration > MAX_SWAP_INPUTS {
            (active_count_after_migration - MAX_SWAP_INPUTS).div_ceil(MAX_SWAP_INPUTS - 1)
        } else {
            0
        };

        let total_swaps = retired_migration_swaps + active_consolidation_rounds;
        let total_fees = (retired_migration_swaps as u64)
            .saturating_mul(swap_fee)
            .saturating_add(
                (active_consolidation_rounds as u64).saturating_mul(swap_fee.saturating_mul(2)),
            );

        (max_single_tx_in, total_in, total_swaps, total_fees)
    }

    fn can_select_in_single_tree(&self, fed_hash: &Hash32, needed: u64) -> bool {
        let mut by_tree: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        for n in &self.wallet.data().notes {
            if n.fed_id == *fed_hash
                && n.state == WalletNoteState::Unspent
                && n.lock_hash == BEARER_LOCK_HASH
            {
                by_tree.entry(n.tree_id).or_default().push(n.amount);
            }
        }
        for mut amounts in by_tree.into_values() {
            amounts.sort_unstable_by(|a, b| b.cmp(a));
            let top4: u64 = amounts
                .iter()
                .take(MAX_SWAP_INPUTS)
                .fold(0u64, |acc, &a| acc.saturating_add(a));
            if top4 >= needed {
                return true;
            }
        }
        false
    }

    fn unspent_bearer_notes_in_tree(&self, fed_hash: &Hash32, tree_id: u32) -> Vec<WalletNote> {
        self.wallet
            .data()
            .notes
            .iter()
            .filter(|n| {
                n.fed_id == *fed_hash
                    && n.tree_id == tree_id
                    && n.state == WalletNoteState::Unspent
                    && n.lock_hash == BEARER_LOCK_HASH
            })
            .cloned()
            .collect()
    }

    /// Consolidate fragmented notes on `fed_hash`:
    /// - Migrates any retired-tree notes first (1 swap fee per batch of 4).
    /// - Merges batches of up to 4 active-tree notes into 1 via crash-safe WAL `send` + `receive`.
    /// - If `target_needed` is `Some(needed)`, stops as soon as `needed` fits in <=4 inputs on one tree.
    /// - If `target_needed` is `None`, consolidates until <=1 unspent bearer note remains.
    fn consolidate_until(
        &mut self,
        fed_hex: &str,
        fed_hash: &Hash32,
        target_needed: Option<u64>,
    ) -> Result<usize, EcashError> {
        let rt = runtime()?;
        let mut rounds = 0usize;

        // Step 1: Migrate retired-tree notes into active tree first if present.
        let has_retired = self
            .wallet
            .data()
            .federations
            .get(fed_hex)
            .map(|rec| {
                let active_tid = rec.info.trees.active_tree_id;
                self.wallet.data().notes.iter().any(|n| {
                    n.fed_id == *fed_hash
                        && n.state == WalletNoteState::Unspent
                        && n.lock_hash == BEARER_LOCK_HASH
                        && n.tree_id != active_tid
                })
            })
            .unwrap_or(false);

        if has_retired {
            let migrated = rt.block_on(self.wallet.migrate_retired_notes(fed_hash))?;
            if migrated > 0 {
                rounds += migrated.div_ceil(MAX_SWAP_INPUTS);
            }
        }

        // Step 2: Consolidate active-tree notes in batches of up to 4.
        let max_rounds = 64usize;
        for _ in 0..max_rounds {
            if let Some(needed) = target_needed {
                if self.can_select_in_single_tree(fed_hash, needed) {
                    break;
                }
            }

            let (active_tree_id, swap_fee, original_cap) =
                match self.wallet.data().federations.get(fed_hex) {
                    Some(rec) => (
                        rec.info.trees.active_tree_id,
                        rec.info.fees.swap_fee_grains,
                        rec.soft_balance_cap_grains,
                    ),
                    None => return Err(EcashError::FederationNotFound(fed_hex.to_string())),
                };

            let mut notes = self.unspent_bearer_notes_in_tree(fed_hash, active_tree_id);
            if notes.len() <= 1 {
                break;
            }
            if target_needed.is_some() && notes.len() <= MAX_SWAP_INPUTS {
                break;
            }

            notes.sort_by_key(|n| std::cmp::Reverse(n.amount));
            let batch: Vec<WalletNote> = notes.into_iter().take(MAX_SWAP_INPUTS).collect();
            let batch_sum: u64 = batch
                .iter()
                .fold(0u64, |acc, n| acc.saturating_add(n.amount));
            let min_required = swap_fee.saturating_mul(2).saturating_add(1);
            if batch_sum < min_required {
                break;
            }
            let send_amount = batch_sum - swap_fee;

            let send_res = rt.block_on(self.wallet.send(fed_hash, send_amount, "consolidate"))?;

            // Crash-safety: persist temporary outgoing token before calling `receive`, so even a
            // transient network error between `send` and `receive` never loses user funds.
            let safety_id = random_id("consolidate");
            if let Ok(parsed) = TokenV1::decode_string(&send_res.token) {
                if let Ok((tree_id, leaf_indices, nfs)) = compute_token_nullifiers(&parsed) {
                    self.outgoing.push(OutgoingTokenRecord {
                        id: safety_id.clone(),
                        fed_id: fed_hex.to_string(),
                        amount_grains: send_res.amount_grains,
                        fee_grains: send_res.fee_grains,
                        memo: "Self-consolidation recovery token".to_string(),
                        token: send_res.token.clone(),
                        tree_id,
                        leaf_indices,
                        nullifiers_hex: nfs.into_iter().map(hex::encode).collect(),
                        created_unix: now_unix(),
                        status: OutgoingTokenStatus::Unclaimed,
                    });
                    let _ = save_outgoing(
                        &self.dir,
                        &self.outgoing,
                        self.passphrase.as_deref().map(String::as_str),
                    );
                }
            }

            // Self-consolidation never increases balance; temporarily raise soft cap only to the
            // exact sum needed to re-absorb our own consolidated note if the user lowered their cap.
            let current_bal = self.wallet.balance_for_federation(fed_hash);
            let temp_cap = current_bal
                .saturating_add(send_res.amount_grains)
                .max(original_cap);
            if let Some(rec) = self.wallet.data_mut().federations.get_mut(fed_hex) {
                rec.soft_balance_cap_grains = temp_cap;
            }
            let recv_res = rt.block_on(self.wallet.receive(&send_res.token));
            if let Some(rec) = self.wallet.data_mut().federations.get_mut(fed_hex) {
                rec.soft_balance_cap_grains = original_cap;
            }
            let _ = self.wallet.save();

            match recv_res {
                Ok(_) => {
                    self.outgoing.retain(|r| r.id != safety_id);
                    let _ = save_outgoing(
                        &self.dir,
                        &self.outgoing,
                        self.passphrase.as_deref().map(String::as_str),
                    );
                    rounds += 1;
                }
                Err(e) => {
                    return Err(e.into());
                }
            }
        }

        Ok(rounds)
    }

    fn sync_outgoing_statuses_for_fed(
        &mut self,
        fed_hex: &str,
        fed_hash: &Hash32,
    ) -> Result<usize, EcashError> {
        let mut by_tree: BTreeMap<u32, Vec<(usize, Vec<Hash32>)>> = BTreeMap::new();
        for (idx, rec) in self.outgoing.iter().enumerate() {
            if rec.fed_id == fed_hex && rec.status == OutgoingTokenStatus::Unclaimed {
                let nfs: Vec<Hash32> = rec
                    .nullifiers_hex
                    .iter()
                    .filter_map(|h| parse_hash32(h).ok())
                    .collect();
                if !nfs.is_empty() {
                    by_tree.entry(rec.tree_id).or_default().push((idx, nfs));
                }
            }
        }
        if by_tree.is_empty() {
            return Ok(0);
        }

        let rt = runtime()?;
        let mut newly_claimed = 0usize;

        for (tree_id, entries) in by_tree {
            let mut flat_nfs = Vec::new();
            let mut spans = Vec::with_capacity(entries.len());
            for (idx, nfs) in entries {
                let start = flat_nfs.len();
                flat_nfs.extend_from_slice(&nfs);
                spans.push((idx, start, flat_nfs.len()));
            }
            if flat_nfs.is_empty() {
                continue;
            }
            let Ok(states) =
                rt.block_on(self.wallet.checkstate_private(fed_hash, tree_id, &flat_nfs))
            else {
                continue;
            };
            for (idx, start, end) in spans {
                if let Some(slice) = states.get(start..end) {
                    if !slice.is_empty()
                        && slice
                            .iter()
                            .all(|s| matches!(s, NullifierState::Spent | NullifierState::Pruned))
                    {
                        self.outgoing[idx].status = OutgoingTokenStatus::Claimed;
                        newly_claimed += 1;
                    }
                }
            }
        }

        if newly_claimed > 0 {
            save_outgoing(
                &self.dir,
                &self.outgoing,
                self.passphrase.as_deref().map(String::as_str),
            )?;
        }
        Ok(newly_claimed)
    }

    fn append_activity(&mut self, record: EcashActivityRecord) -> Result<(), EcashError> {
        self.activity.push(record);
        save_activity(&self.dir, &self.activity)
    }

    fn append_activity_dedup_quote(
        &mut self,
        record: EcashActivityRecord,
    ) -> Result<bool, EcashError> {
        if let Some(qid) = &record.quote_id {
            if self
                .activity
                .iter()
                .any(|a| a.kind == record.kind && a.quote_id.as_deref() == Some(qid.as_str()))
            {
                return Ok(false);
            }
        }
        self.append_activity(record)?;
        Ok(true)
    }

    fn record_withdraw_activity_if_new(
        &mut self,
        fed_hex: &str,
        quote: &MeltQuote,
    ) -> Result<bool, EcashError> {
        self.append_activity_dedup_quote(EcashActivityRecord {
            id: random_id("act"),
            kind: EcashActivityKind::Withdraw,
            fed_id: fed_hex.to_string(),
            amount_grains: quote.amount_grains,
            fee_grains: quote.fee_reserve_grains,
            memo: None,
            l1_txid: quote.l1_txid.map(hex::encode),
            quote_id: Some(quote.quote_id.clone()),
            timestamp_unix: now_unix(),
        })
    }
}

/// Re-encrypt (or remove/add encryption on) all existing eCash sidecar network directories
/// (`mainnet`, `testnet`, `devnet`) for `wallet_path` + `l1_wallet` — atomically rekeying BOTH `wallet.json`
/// (via `WalletStore`) and `outgoing.enc` using two-phase commit (all locks acquired and all
/// files decrypted & snapshotted before any write occurs; any write failure rolls back all files).
///
/// Returns the number of network directories rekeyed.
/// Note: close any open [`EcashSession`] on those directories first (or use
/// [`EcashSession::rekey_in_place`] for an open session).
pub fn rekey_ecash_passphrase(
    wallet_path: &Path,
    l1_wallet: &L1Wallet,
    old_pass: Option<&str>,
    new_pass: Option<&str>,
) -> Result<usize, EcashError> {
    let Some(seed_fp) = l1_wallet.ecash_seed_fingerprint_12hex()? else {
        return Ok(0);
    };
    let norm_old = normalize_passphrase(old_pass);
    let norm_new = normalize_passphrase(new_pass);
    let old_opt = norm_old.map(|s| s.to_string());
    let new_opt = norm_new.map(|s| s.to_string());

    struct StagedDir {
        dir: PathBuf,
        _lock: EcashDirLock,
        wallet_data: Option<WalletData>,
        wallet_orig_bytes: Option<Zeroizing<Vec<u8>>>,
        outgoing_records: Option<Vec<OutgoingTokenRecord>>,
        outgoing_orig_bytes: Option<Zeroizing<Vec<u8>>>,
    }

    // Phase 1: Acquire all locks, snapshot raw bytes, and verify/decrypt every file before writing anything.
    let mut staged = Vec::new();
    for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        let dir = ecash_network_dir(wallet_path, &seed_fp, net);
        if !dir.exists() {
            continue;
        }
        let lock = EcashDirLock::acquire(&dir)?;

        let wallet_file = dir.join(WALLET_STATE_FILE);
        let (wallet_data, wallet_orig_bytes) = if wallet_file.exists() {
            let orig = Zeroizing::new(fs::read(&wallet_file)?);
            let old_store = WalletStore::new(&dir, old_opt.clone());
            let data = old_store.load()?;
            (Some(data), Some(orig))
        } else {
            (None, None)
        };

        let outgoing_file = dir.join(OUTGOING_FILE);
        let (outgoing_records, outgoing_orig_bytes) = if outgoing_file.exists() {
            let orig = Zeroizing::new(fs::read(&outgoing_file)?);
            let records = load_outgoing(&dir, norm_old)?;
            (Some(records), Some(orig))
        } else {
            (None, None)
        };

        if wallet_data.is_some() || outgoing_records.is_some() {
            staged.push(StagedDir {
                dir,
                _lock: lock,
                wallet_data,
                wallet_orig_bytes,
                outgoing_records,
                outgoing_orig_bytes,
            });
        }
    }

    // Phase 2: Commit all writes, tracking every modified file so any failure rolls back cleanly.
    let mut written_backups: Vec<(PathBuf, Zeroizing<Vec<u8>>)> = Vec::new();
    let commit_res: Result<usize, EcashError> = (|| {
        for item in &staged {
            if let (Some(data), Some(orig)) = (&item.wallet_data, &item.wallet_orig_bytes) {
                let wallet_file = item.dir.join(WALLET_STATE_FILE);
                let new_store = WalletStore::new(&item.dir, new_opt.clone());
                new_store.save(data)?;
                written_backups.push((wallet_file, orig.clone()));
            }
            if let (Some(records), Some(orig)) = (&item.outgoing_records, &item.outgoing_orig_bytes)
            {
                let outgoing_file = item.dir.join(OUTGOING_FILE);
                save_outgoing(&item.dir, records, norm_new)?;
                written_backups.push((outgoing_file, orig.clone()));
            }
        }
        Ok(staged.len())
    })();

    match commit_res {
        Ok(count) => Ok(count),
        Err(err) => {
            for (path, orig_bytes) in written_backups.into_iter().rev() {
                let _ = write_file_atomic_0600(&path, &orig_bytes);
            }
            Err(err)
        }
    }
}

/// Remove duplicate or empty URLs from a comma/whitespace-separated user input string.
pub fn parse_mint_urls(raw: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let clean = part.trim().trim_end_matches('/').to_string();
        if !clean.is_empty() && seen.insert(clean.clone()) {
            out.push(clean);
        }
    }
    out
}
