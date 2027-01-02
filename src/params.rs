//! Consensus and network parameters for QuantaCore (`QCR`).

use serde::{Deserialize, Serialize};
use std::fmt;

/// Human-readable coin name.
pub const COIN_NAME: &str = "QuantaCore";
/// Ticker symbol.
pub const COIN_TICKER: &str = "QCR";
/// Human-readable prefix for Bech32m addresses (`qcr1...`).
pub const ADDRESS_HRP: &str = "qcr";

/// Number of smallest units (`quanta`) in 1 QCR (8 decimal places).
pub const QUANTA_PER_QCR: u64 = 100_000_000;

/// Fixed maximum supply: 10,000,000,000 QCR = 10^18 quanta.
/// Fits comfortably inside `u64` (max ~1.84 * 10^19).
pub const MAX_SUPPLY_QCR: u64 = 10_000_000_000;
pub const MAX_SUPPLY: u64 = MAX_SUPPLY_QCR * QUANTA_PER_QCR;

/// Target block interval in seconds.
pub const TARGET_BLOCK_TIME_SECS: u64 = 60;

/// Initial block reward: 2,500 QCR.
/// With halving every 2,000,000 blocks:
/// 2,500 * 2,000,000 * (1 + 1/2 + 1/4 + ...) = 10,000,000,000 QCR.
pub const INITIAL_BLOCK_REWARD: u64 = 2_500 * QUANTA_PER_QCR;

/// Number of blocks per halving epoch (~3.8 years at 60s target time).
pub const HALVING_INTERVAL: u64 = 2_000_000;

/// Retarget difficulty every N blocks.
pub const RETARGET_INTERVAL: u64 = 10;
/// Activation height for `mul_div_u256` v2 (48-byte intermediate product buffer),
/// fixing the overflow that could trap difficulty at `pow_limit_bits` (`0x1fffffff`).
/// Blocks below this height keep the original v1 calculation so history remains valid.
pub const RETARGET_V2_HEIGHT: u64 = 350;
/// Activation height for mandatory coinbase height binding (`lock_time == height` and
/// `QCR-CB:<height_le>` tag), preventing duplicate coinbase TxID collisions (BIP-34 style).
/// Duplicate coinbase TxIDs are rejected immediately at all heights (BIP-30 style).
pub const COINBASE_UNIQUE_HEIGHT: u64 = 7_500;

/// Maximum serialized transaction size (bytes) to protect nodes from DoS.
/// Set to 2 MiB to accommodate multi-input post-quantum ML-DSA-65 transactions
/// (~5.3 KB per input: 1,952B pubkey + 3,309B signature) while staying safely
/// under the 8 MiB P2P frame limit.
pub const MAX_TX_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of transactions per block (including coinbase).
pub const MAX_BLOCK_TXS: usize = 500;
/// Maximum serialized byte size of all transactions in a single block (2.5 MiB).
/// Ensures even worst-case `SLH-DSA` blocks stay comfortably below the 8 MiB P2P frame limit
/// (including JSON/hex transport overhead).
pub const MAX_BLOCK_BYTES: usize = 2_500 * 1024;
/// Anti-spam mempool limits.
pub const MAX_MEMPOOL_TXS: usize = 1_000;
pub const MAX_MEMPOOL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
/// Minimum relay fee required to enter the mempool (`0.00001000 QCR`).
pub const MIN_RELAY_FEE: u64 = 1_000;
/// Maximum allowed clock drift into the future for block timestamps (seconds).
pub const MAX_FUTURE_DRIFT_SECS: u64 = 120;
/// Maximum allowed competing-fork reorganization depth (blocks).
/// Protects confirmed history against deep 51% rewrites while allowing normal
/// short forks and full initial sync from genesis (`height == 0`).
pub const MAX_REORG_DEPTH: u64 = 100;

/// Default P2P listen port for QuantaCore nodes.
pub const DEFAULT_P2P_PORT: u16 = 9333;

/// Locked official genesis block hashes (extra tamper guard, just like Bitcoin Core).
pub const MAINNET_GENESIS_HASH: &str =
    "a69abe1ebd0b132cfcb0d8c50624297eff86be38c6280015605f23f386aa3b14";
pub const DEVNET_GENESIS_HASH: &str =
    "775830bdde75e691c14878da2768e19c40623d0312a23be90b8dc9a9b0585970";

/// Default bootstrap seed nodes for the official public QuantaCore mainnet.
pub const DEFAULT_MAINNET_SEEDS: &[&str] = &["157.20.183.142:9333"];
pub const DEFAULT_DEVNET_SEEDS: &[&str] = &[];

/// Maximum allowed number of halvings before reward drops to zero.
const MAX_HALVINGS: u64 = 64;

/// Supported network profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Production-parameters network (64 MiB Argon2id PoW, 100-block maturity).
    Mainnet,
    /// Local development / testing network (1 MiB Argon2id PoW, 2-block maturity).
    Devnet,
}

impl Network {
    pub fn id_byte(self) -> u8 {
        match self {
            Network::Mainnet => 0x01,
            Network::Devnet => 0x02,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Devnet => "devnet",
        }
    }

    /// Argon2id memory cost in KiB for PoW.
    pub fn pow_memory_kib(self) -> u32 {
        match self {
            Network::Mainnet => 65_536, // 64 MiB — ASIC-resistant, friendly to normal Windows PCs
            Network::Devnet => 1_024,   // 1 MiB — fast local mining and tests
        }
    }

    /// Argon2id iteration (time) cost for PoW.
    pub fn pow_time_cost(self) -> u32 {
        1
    }

    /// Argon2id parallelism (lanes) for PoW.
    pub fn pow_lanes(self) -> u32 {
        1
    }

    /// Number of confirmations required before a coinbase output can be spent.
    pub fn coinbase_maturity(self) -> u64 {
        match self {
            Network::Mainnet => 100,
            Network::Devnet => 2,
        }
    }

    /// Initial difficulty target in compact bits format.
    ///
    /// Format: `(exponent << 24) | mantissa`, identical to Bitcoin's compact target encoding
    /// (but applied to a big-endian 256-bit unsigned integer).
    pub fn initial_bits(self) -> u32 {
        match self {
            // Calibrated via `quantacore bench` on a normal 4-thread Windows CPU
            // (~30 H/s at 64 MiB Argon2id -> ~1,800 hashes/block -> ~60s block time).
            Network::Mainnet => 0x1f_24_ff_ff,
            // Very easy difficulty for instant local devnet mining on any Windows CPU (~4 leading zero bits).
            Network::Devnet => 0x20_0f_ff_ff,
        }
    }

    /// Maximum (easiest) allowed target in compact bits format.
    pub fn pow_limit_bits(self) -> u32 {
        match self {
            Network::Mainnet => 0x1f_ff_ff_ff,
            Network::Devnet => 0x20_7f_ff_ff,
        }
    }

    /// Target block time in seconds.
    pub fn target_block_time_secs(self) -> u64 {
        TARGET_BLOCK_TIME_SECS
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Computes the consensus block subsidy at `height`, strictly clamped so
/// `already_issued + reward <= MAX_SUPPLY`.
pub fn block_reward(height: u64, already_issued: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL;
    if halvings >= MAX_HALVINGS {
        return 0;
    }
    let subsidy = INITIAL_BLOCK_REWARD >> halvings;
    let remaining = MAX_SUPPLY.saturating_sub(already_issued);
    subsidy.min(remaining)
}

/// Formats `quanta` as a human-readable string like `"2500.00000000"`.
pub fn format_qcr(quanta: u64) -> String {
    let whole = quanta / QUANTA_PER_QCR;
    let frac = quanta % QUANTA_PER_QCR;
    format!("{whole}.{frac:08}")
}

/// Parses a decimal QCR string (e.g. `"12.5"` or `"100"`) into `quanta`.
pub fn parse_qcr(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("amount cannot be empty".into());
    }
    if s.starts_with('-') {
        return Err("amount cannot be negative".into());
    }
    let mut parts = s.split('.');
    let whole_str = parts.next().unwrap_or("0");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(format!("invalid amount '{s}': multiple decimal points"));
    }

    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse()
            .map_err(|_| format!("invalid whole number in amount '{s}'"))?
    };

    let frac: u64 = match frac_str {
        None | Some("") => 0,
        Some(f) => {
            if f.len() > 8 {
                return Err(format!(
                    "invalid amount '{s}': at most 8 decimal places allowed"
                ));
            }
            if !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid fractional digits in amount '{s}'"));
            }
            let padded = format!("{f:0<8}");
            padded
                .parse()
                .map_err(|_| format!("invalid fractional part in amount '{s}'"))?
        }
    };

    whole
        .checked_mul(QUANTA_PER_QCR)
        .and_then(|w| w.checked_add(frac))
        .filter(|&v| v <= MAX_SUPPLY)
        .ok_or_else(|| format!("amount '{s}' exceeds MAX_SUPPLY"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supply_fits_in_u64_and_emission_is_capped() {
        assert_eq!(MAX_SUPPLY, 1_000_000_000_000_000_000u64);
        assert_eq!(block_reward(0, 0), 2_500 * QUANTA_PER_QCR);
        assert_eq!(block_reward(HALVING_INTERVAL, 0), 1_250 * QUANTA_PER_QCR);
        assert_eq!(block_reward(HALVING_INTERVAL * 2, 0), 625 * QUANTA_PER_QCR);
        // Clamp when near cap
        assert_eq!(block_reward(0, MAX_SUPPLY - 42), 42);
        assert_eq!(block_reward(0, MAX_SUPPLY), 0);
        // Verify geometric series sums to exact MAX_SUPPLY (within rounding)
        let mut total = 0u64;
        for epoch in 0..64u64 {
            let r = INITIAL_BLOCK_REWARD >> epoch;
            if r == 0 {
                break;
            }
            total = total.saturating_add(r.saturating_mul(HALVING_INTERVAL));
        }
        assert!(total <= MAX_SUPPLY);
        // At most ~1 quanta truncation per block per halving epoch (< 1 QCR across 10B supply).
        assert!(MAX_SUPPLY - total < QUANTA_PER_QCR);
    }

    #[test]
    fn format_and_parse_roundtrip() {
        assert_eq!(format_qcr(0), "0.00000000");
        assert_eq!(format_qcr(QUANTA_PER_QCR), "1.00000000");
        assert_eq!(format_qcr(parse_qcr("123.45678901").unwrap()), "123.45678901");
        assert_eq!(parse_qcr("2500").unwrap(), 2_500 * QUANTA_PER_QCR);
        assert_eq!(parse_qcr("0.5").unwrap(), QUANTA_PER_QCR / 2);
        assert!(parse_qcr("1.123456789").is_err());
        assert!(parse_qcr("-1").is_err());
        assert!(parse_qcr("10000000001").is_err());
    }
}
