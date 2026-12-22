use clap::ValueEnum;
use serde::{Deserialize, Serialize};

/// Human-readable currency name, ticker, Unicode symbol (U+2108), and base unit.
pub const NAME: &str = "Scruple";
pub const TICKER: &str = "XSL";
pub const SYMBOL: &str = "℈";
pub const BASE_UNIT: &str = "grains";

/// 1 full Scruple (℈ / XSL) in grains (8 decimal places).
pub const GRAINS_PER_SCRUPLE: u64 = 100_000_000;

/// Fixed emission: 1 Scruple (1 ℈ = 100,000,000 grains) per block forever (no halvings).
pub const BLOCK_REWARD: u64 = GRAINS_PER_SCRUPLE;

/// Strict maximum serialized block size in bytes (1 MB, no witness discount).
pub const MAX_BLOCK_SIZE: usize = 1_000_000;

/// Maximum serialized transaction size (keep comfortably under max block size).
pub const MAX_TX_SIZE: usize = 100_000;

/// Consensus minimum output value: 1 grain (forbids 0-value spam outputs without permanently
/// hard-coding a high fiat floor as supply remains scarce).
pub const CONSENSUS_MIN_OUTPUT: u64 = 1;

/// Non-consensus mempool/relay & wallet dust floor: 0.00005 XSL (5,000 grains) minimum standard
/// output (~14x the ~341-grain minimum spend fee at `MIN_RELAY_FEE_PER_BYTE = 1`) to prevent UTXO bloat.
pub const DUST_FLOOR: u64 = 5_000;

/// Non-consensus mempool/relay & wallet standardness cap on outputs per transaction.
/// Caps fake-`addr_hash` UTXO-bloat spam while keeping `MAX_TX_IO` (1,024) for inputs so
/// wallet UTXO consolidation remains unrestricted (zero consensus change).
pub const MAX_STANDARD_TX_OUTPUTS: usize = 64;

/// Maximum inputs/outputs per transaction (keeps validation bounded).
pub const MAX_TX_IO: usize = 1_024;

/// Minimum transaction relay fee rate in grains per serialized byte (mempool DoS protection).
pub const MIN_RELAY_FEE_PER_BYTE: u64 = 1;

/// Maximum total serialized transaction bytes held in the local mempool (50 MB).
pub const MAX_MEMPOOL_BYTES: usize = 50_000_000;

/// Number of blocks in the LWMA difficulty window.
pub const LWMA_WINDOW: usize = 60;

/// RandomX seed key epoch length (rotates automatically without hard forks).
pub const RANDOMX_EPOCH_LENGTH: u64 = 2_048;

/// Lag (in blocks) before a new RandomX epoch activates its seed block hash.
pub const RANDOMX_EPOCH_LAG: u64 = 64;

/// Maximum seconds a block timestamp may be ahead of local wall clock (20 minutes).
pub const MAX_FUTURE_BLOCK_TIME: u64 = 1_200;

/// Default mempool transaction expiration TTL in seconds (72 hours).
pub const DEFAULT_MEMPOOL_TTL_SECS: u64 = 72 * 3_600;

/// Supported block version (v1).
pub const BLOCK_VERSION: u8 = 1;

/// Address version 1: SQIsign Round-3 Level 1 single-key (`xsl1:<64-hex>`, 83 B pubkey, 176 B compressed sig).
pub const ADDR_VERSION_SQISIGN_L1: u8 = 1;

/// Address version 2: Native M-of-N SQIsign Round-3 Level 1 multisig (`xsl2:<64-hex>`).
pub const ADDR_VERSION_MULTISIG_SQISIGN_L1: u8 = 2;

/// Maximum number of cosigner public keys allowed in a v2 multisig address / auth entry.
pub const MAX_MULTISIG_KEYS: usize = 15;

/// Returns `true` iff `v` is a consensus-supported address version (`v1` single-sig or `v2` multisig).
pub fn is_supported_addr_version(v: u8) -> bool {
    v == ADDR_VERSION_SQISIGN_L1 || v == ADDR_VERSION_MULTISIG_SQISIGN_L1
}

/// Protocol magic bytes for Scruple Mainnet P2P framing (kept for backward compatibility).
pub const P2P_MAGIC: [u8; 4] = *b"XSL1";

/// Protocol magic bytes for Scruple Testnet P2P framing.
pub const TESTNET_P2P_MAGIC: [u8; 4] = *b"XSLT";

/// Protocol magic bytes for Scruple Devnet P2P framing.
pub const DEVNET_P2P_MAGIC: [u8; 4] = *b"XSLD";

/// Default DNS seed host:port entries for Mainnet.
pub const MAINNET_DNS_SEEDS: &[&str] = &[
    "seed1.scruple.money:18333",
    "seed2.scruple.money:18333",
    "seed3.scruple.money:18333",
];

/// Default DNS seed host:port entries for Testnet.
pub const TESTNET_DNS_SEEDS: &[&str] = &[
    "seed1.testnet.scruple.money:28333",
    "seed2.testnet.scruple.money:28333",
    "seed3.testnet.scruple.money:28333",
    "seed-testnet.shaving.kiwi:28333",
];

/// Metadata for a built-in / known SIP-0002 eCash mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownMint {
    pub name: &'static str,
    pub url: &'static str,
    pub is_default: bool,
}

/// Default Mainnet SIP-0002 eCash federation gateway URL ("The Nostr Mint").
pub const DEFAULT_MAINNET_MINT_URL: &str = "https://scruple.grownostr.org";

/// Human-readable display name for the default Mainnet SIP-0002 eCash mint.
pub const DEFAULT_MAINNET_MINT_NAME: &str = "The Nostr Mint";

/// Default Testnet SIP-0002 eCash federation gateway URL.
pub const DEFAULT_TESTNET_MINT_URL: &str = "https://testmint.scruple.money";

/// Human-readable display name for the default Testnet SIP-0002 eCash mint.
pub const DEFAULT_TESTNET_MINT_NAME: &str = "Scruple Testnet Mint";

/// Built-in Mainnet SIP-0002 eCash mint directory.
pub const MAINNET_KNOWN_MINTS: &[KnownMint] = &[KnownMint {
    name: DEFAULT_MAINNET_MINT_NAME,
    url: DEFAULT_MAINNET_MINT_URL,
    is_default: true,
}];

/// Built-in Testnet SIP-0002 eCash mint directory.
pub const TESTNET_KNOWN_MINTS: &[KnownMint] = &[KnownMint {
    name: DEFAULT_TESTNET_MINT_NAME,
    url: DEFAULT_TESTNET_MINT_URL,
    is_default: true,
}];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Production parameters (5-minute blocks, higher initial difficulty).
    Mainnet,
    /// Public testnet (5-minute target, fast initial difficulty then LWMA adapts, dedicated ports/magic).
    Testnet,
    /// Local/alpha development network (5-minute target, easy initial difficulty for instant laptop mining).
    Devnet,
}

impl Network {
    /// Canonical lowercase network identifier (`"mainnet"`, `"testnet"`, or `"devnet"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Devnet => "devnet",
        }
    }

    /// Built-in known SIP-0002 eCash mints for this network.
    pub fn known_mints(&self) -> &'static [KnownMint] {
        match self {
            Network::Mainnet => MAINNET_KNOWN_MINTS,
            Network::Testnet => TESTNET_KNOWN_MINTS,
            Network::Devnet => &[],
        }
    }

    /// Default SIP-0002 eCash mint metadata for this network, if one is configured.
    pub fn default_mint(&self) -> Option<&'static KnownMint> {
        self.known_mints().iter().find(|m| m.is_default)
    }

    /// Default SIP-0002 eCash mint URL for this network, if one is configured.
    pub fn default_mint_url(&self) -> Option<&'static str> {
        self.default_mint().map(|m| m.url)
    }

    /// Human-readable display name for this network's default SIP-0002 eCash mint, if configured.
    pub fn default_mint_name(&self) -> Option<&'static str> {
        self.default_mint().map(|m| m.name)
    }

    /// Whether SIP-0002 eCash is enabled on this network.
    pub fn ecash_supported(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkParams {
    pub network: Network,
    pub target_block_time_secs: u64,
    pub coinbase_maturity: u64,
    pub initial_target_bits: u32,
    pub max_target_bits: u32,
    pub genesis_timestamp: u64,
    pub genesis_seed: &'static [u8],
    /// Per-network 4-byte P2P framing magic (`XSL1` mainnet, `XSLT` testnet, `XSLD` devnet).
    pub p2p_magic: [u8; 4],
    /// Default TCP P2P listening port for this network.
    pub default_p2p_port: u16,
    /// Default HTTP JSON-RPC listening port for this network.
    pub default_rpc_port: u16,
    /// Built-in DNS seed endpoints (`host:port`) resolved on startup when DNS seeding is enabled.
    pub default_dns_seeds: &'static [&'static str],
}

impl NetworkParams {
    pub fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => Self {
                network,
                target_block_time_secs: 300, // 5 minutes
                coinbase_maturity: 24,       // ~2 hours
                // Compact target: 0x1e0fffff (~1,048,577 expected RandomX hashes, ~2^20)
                initial_target_bits: 0x1e0f_ffff,
                max_target_bits: 0x1f7f_ffff,
                genesis_timestamp: 1_796_421_600, // 2026-12-04 22:00:00 UTC (2026-12-04 17:00:00 EST)
                genesis_seed: b"scruple-mainnet-genesis-v1",
                p2p_magic: P2P_MAGIC,
                default_p2p_port: 18333,
                default_rpc_port: 18332,
                default_dns_seeds: MAINNET_DNS_SEEDS,
            },
            Network::Testnet => Self {
                network,
                target_block_time_secs: 300, // 5 minutes
                coinbase_maturity: 6,        // ~30 minutes
                // Compact target: 0x1f0fffff (~4,096 expected RandomX hashes, 2^12; fast start then LWMA adapts)
                initial_target_bits: 0x1f0f_ffff,
                max_target_bits: 0x207f_ffff,
                genesis_timestamp: 1_796_256_000, // 2026-12-03 00:00:00 UTC
                genesis_seed: b"scruple-testnet-genesis-v1",
                p2p_magic: TESTNET_P2P_MAGIC,
                default_p2p_port: 28333,
                default_rpc_port: 28332,
                default_dns_seeds: TESTNET_DNS_SEEDS,
            },
            Network::Devnet => Self {
                network,
                target_block_time_secs: 300, // 5 minutes target (same rules!)
                coinbase_maturity: 2,        // Fast spendability for playtesting
                // Very easy target: top byte <= 0x0f (~16 RandomX hashes on average -> <0.5s on CPU)
                initial_target_bits: 0x200f_ffff,
                max_target_bits: 0x207f_ffff,
                genesis_timestamp: 1_796_256_000,
                genesis_seed: b"scruple-devnet-genesis-v1",
                p2p_magic: DEVNET_P2P_MAGIC,
                default_p2p_port: 18333,
                default_rpc_port: 18332,
                default_dns_seeds: &[],
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_network_magic_ports_dns_seeds_and_testnet_consensus() {
        let main = NetworkParams::for_network(Network::Mainnet);
        let test = NetworkParams::for_network(Network::Testnet);
        let dev = NetworkParams::for_network(Network::Devnet);

        // Distinct per-network P2P magic bytes (Mainnet keeps P2P_MAGIC = "XSL1").
        assert_eq!(main.p2p_magic, *b"XSL1");
        assert_eq!(main.p2p_magic, P2P_MAGIC);
        assert_eq!(test.p2p_magic, *b"XSLT");
        assert_eq!(dev.p2p_magic, *b"XSLD");
        assert_ne!(main.p2p_magic, test.p2p_magic);
        assert_ne!(test.p2p_magic, dev.p2p_magic);
        assert_ne!(main.p2p_magic, dev.p2p_magic);

        // Default P2P & RPC ports.
        assert_eq!(main.default_p2p_port, 18333);
        assert_eq!(main.default_rpc_port, 18332);
        assert_eq!(test.default_p2p_port, 28333);
        assert_eq!(test.default_rpc_port, 28332);
        assert_eq!(dev.default_p2p_port, 18333);
        assert_eq!(dev.default_rpc_port, 18332);

        // Built-in DNS seeds.
        assert_eq!(
            main.default_dns_seeds,
            &[
                "seed1.scruple.money:18333",
                "seed2.scruple.money:18333",
                "seed3.scruple.money:18333",
            ]
        );
        assert_eq!(
            test.default_dns_seeds,
            &[
                "seed1.testnet.scruple.money:28333",
                "seed2.testnet.scruple.money:28333",
                "seed3.testnet.scruple.money:28333",
                "seed-testnet.shaving.kiwi:28333",
            ]
        );
        assert!(dev.default_dns_seeds.is_empty());

        // Mainnet & Testnet consensus genesis parameters.
        assert_eq!(main.genesis_timestamp, 1_796_421_600);
        assert_eq!(main.genesis_seed, b"scruple-mainnet-genesis-v1");
        assert_eq!(test.target_block_time_secs, 300);
        assert_eq!(test.coinbase_maturity, 6);
        assert_eq!(test.initial_target_bits, 0x1f0f_ffff);
        assert_eq!(test.max_target_bits, 0x207f_ffff);
        assert_eq!(test.genesis_timestamp, 1_796_256_000);
        assert_eq!(test.genesis_seed, b"scruple-testnet-genesis-v1");

        // NetworkParams remains Copy.
        let copy_check: NetworkParams = test;
        assert_eq!(copy_check, test);

        // Verify dust floor and minimum relay fee constants.
        assert_eq!(DUST_FLOOR, 5_000);
        assert_eq!(MIN_RELAY_FEE_PER_BYTE, 1);

        // Verify expected RandomX hashes (work_from_bits) match documented comments.
        assert_eq!(
            crate::pow::work_from_bits(main.initial_target_bits).unwrap(),
            crate::pow::U256::from_u64(1_048_577)
        );
        assert_eq!(
            crate::pow::work_from_bits(test.initial_target_bits).unwrap(),
            crate::pow::U256::from_u64(4_096)
        );
        assert_eq!(
            crate::pow::work_from_bits(dev.initial_target_bits).unwrap(),
            crate::pow::U256::from_u64(16)
        );

        // Verify per-network eCash support and default mint metadata.
        assert!(Network::Mainnet.ecash_supported());
        assert!(Network::Testnet.ecash_supported());
        assert!(Network::Devnet.ecash_supported());
        assert_eq!(
            Network::Mainnet.default_mint_url(),
            Some(DEFAULT_MAINNET_MINT_URL)
        );
        assert_eq!(
            Network::Mainnet.default_mint_name(),
            Some(DEFAULT_MAINNET_MINT_NAME)
        );
        assert_eq!(
            Network::Testnet.default_mint_url(),
            Some(DEFAULT_TESTNET_MINT_URL)
        );
        assert_eq!(
            Network::Testnet.default_mint_name(),
            Some(DEFAULT_TESTNET_MINT_NAME)
        );
        assert_eq!(Network::Devnet.default_mint_url(), None);
        assert_eq!(Network::Devnet.default_mint_name(), None);

        // Mainnet DNS seeds must use project-owned `scruple.money` hostnames only.
        assert!(!MAINNET_DNS_SEEDS.is_empty());
        for seed in MAINNET_DNS_SEEDS {
            let host = seed.split(':').next().unwrap_or("");
            assert!(
                host.ends_with(".scruple.money"),
                "unexpected third-party mainnet DNS seed: {seed}"
            );
        }
    }
}
