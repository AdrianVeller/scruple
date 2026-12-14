use scruple::params::{GRAINS_PER_SCRUPLE, MAX_BLOCK_SIZE, MIN_RELAY_FEE_PER_BYTE};

/// Auto-suggested presets are never allowed above this multiple of the min relay fee, so a
/// handful of extreme-fee mempool transactions cannot steer users into overpaying.
pub const MAX_AUTO_FEE_MULTIPLIER: u64 = 100;

/// Absolute fee above which `ConfirmSend` shows a high-fee warning (0.01 XSL).
pub const HIGH_FEE_ABSOLUTE_GRAINS: u64 = GRAINS_PER_SCRUPLE / 100;

/// Returns `true` when `fee` is suspiciously high relative to the send: more than 5% of
/// `amount` or more than [`HIGH_FEE_ABSOLUTE_GRAINS`] (0.01 XSL).
pub fn is_high_fee(fee: u64, amount: u64) -> bool {
    if fee > HIGH_FEE_ABSOLUTE_GRAINS {
        return true;
    }
    // fee > 5% of amount  <=>  fee * 20 > amount (u128 avoids overflow).
    (fee as u128) * 20 > amount as u128
}

#[derive(Debug, Clone, Default)]
pub struct MempoolEntrySummary {
    pub txid: String,
    pub fee: u64,
    pub bytes: usize,
    pub fee_per_byte: f64,
    pub inputs: usize,
    pub outputs: usize,
}

#[derive(Debug, Clone, Default)]
pub struct MempoolSummary {
    pub count: usize,
    pub bytes: usize,
    pub txs: Vec<MempoolEntrySummary>,
}

/// Live fee-rate presets in `grains/byte` derived from the embedded node's mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRatePresets {
    pub min: u64,
    pub normal: u64,
    pub priority: u64,
    pub mempool_txs: usize,
}

impl Default for FeeRatePresets {
    fn default() -> Self {
        Self {
            min: MIN_RELAY_FEE_PER_BYTE,
            normal: (MIN_RELAY_FEE_PER_BYTE * 2).max(2),
            priority: (MIN_RELAY_FEE_PER_BYTE * 5).max(5),
            mempool_txs: 0,
        }
    }
}

impl FeeRatePresets {
    /// Compute `Min`, `Normal` (median), and `Priority` (90th percentile + 1) fee rates
    /// from the live mempool, always clamped to `>= MIN_RELAY_FEE_PER_BYTE`.
    ///
    /// When the mempool is less than half a block (no real competition for block space),
    /// presets stay anchored at `1x / 2x / 5x` the min relay fee regardless of what a few
    /// outlier transactions pay. Auto presets are always capped at
    /// `MAX_AUTO_FEE_MULTIPLIER x MIN_RELAY_FEE_PER_BYTE`.
    pub fn from_mempool(summary: &MempoolSummary) -> Self {
        let min = MIN_RELAY_FEE_PER_BYTE.max(1);
        let quiet = summary.bytes < MAX_BLOCK_SIZE / 2;
        if summary.txs.is_empty() || quiet {
            return Self {
                min,
                normal: (min * 2).max(2),
                priority: (min * 5).max(5),
                mempool_txs: summary.count.max(summary.txs.len()),
            };
        }
        let mut rates: Vec<f64> = summary
            .txs
            .iter()
            .map(|t| {
                if t.fee_per_byte.is_finite() && t.fee_per_byte > 0.0 {
                    t.fee_per_byte
                } else {
                    (t.fee as f64) / (t.bytes.max(1) as f64)
                }
            })
            .collect();
        rates.sort_by(|a, b| a.total_cmp(b));

        let p50 = percentile(&rates, 0.50);
        let p90 = percentile(&rates, 0.90);

        let cap = min.saturating_mul(MAX_AUTO_FEE_MULTIPLIER);
        let normal = (p50.ceil() as u64).max(min).min(cap);
        let priority = (p90.ceil() as u64)
            .max(normal.saturating_add(1))
            .max(min)
            .min(cap);

        Self {
            min,
            normal,
            priority,
            mempool_txs: summary.count.max(summary.txs.len()),
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return MIN_RELAY_FEE_PER_BYTE as f64;
    }
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).ceil() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_presets_empty_mempool_respect_min_relay() {
        let summary = MempoolSummary::default();
        let presets = FeeRatePresets::from_mempool(&summary);
        assert_eq!(presets.min, MIN_RELAY_FEE_PER_BYTE);
        assert!(presets.normal >= presets.min);
        assert!(presets.priority >= presets.normal);
        assert_eq!(presets.mempool_txs, 0);
    }

    #[test]
    fn fee_presets_from_congested_mempool() {
        let txs = vec![1.0, 2.0, 3.0, 5.0, 10.0, 12.0, 20.0]
            .into_iter()
            .enumerate()
            .map(|(i, rate)| MempoolEntrySummary {
                txid: format!("{i:064x}"),
                fee: (rate as u64) * 350,
                bytes: 350,
                fee_per_byte: rate,
                inputs: 1,
                outputs: 2,
            })
            .collect();
        let summary = MempoolSummary {
            count: 7,
            bytes: MAX_BLOCK_SIZE,
            txs,
        };
        let presets = FeeRatePresets::from_mempool(&summary);
        assert_eq!(presets.min, MIN_RELAY_FEE_PER_BYTE);
        assert_eq!(presets.normal, 5);
        assert_eq!(presets.priority, 20);
        assert_eq!(presets.mempool_txs, 7);
    }

    fn summary_with_rates(rates: &[f64], bytes: usize) -> MempoolSummary {
        let txs: Vec<MempoolEntrySummary> = rates
            .iter()
            .enumerate()
            .map(|(i, &rate)| MempoolEntrySummary {
                txid: format!("{i:064x}"),
                fee: (rate as u64) * 350,
                bytes: 350,
                fee_per_byte: rate,
                inputs: 1,
                outputs: 2,
            })
            .collect();
        MempoolSummary {
            count: txs.len(),
            bytes,
            txs,
        }
    }

    #[test]
    fn sec18_quiet_mempool_outlier_does_not_spike_presets() {
        // One spammy 10,000 gr/B tx in an otherwise empty mempool.
        let presets = FeeRatePresets::from_mempool(&summary_with_rates(&[10_000.0], 350));
        assert!(presets.normal <= 5, "normal={}", presets.normal);
        assert!(presets.priority <= 5, "priority={}", presets.priority);
        assert_eq!(presets.normal, 2 * MIN_RELAY_FEE_PER_BYTE.max(1));
        assert_eq!(presets.mempool_txs, 1);

        // Just under half a block is still "quiet".
        let presets = FeeRatePresets::from_mempool(&summary_with_rates(
            &[10_000.0, 9_000.0, 8_000.0],
            MAX_BLOCK_SIZE / 2 - 1,
        ));
        assert!(presets.normal <= 5);
    }

    #[test]
    fn sec18_congested_presets_are_capped() {
        let presets = FeeRatePresets::from_mempool(&summary_with_rates(
            &[50_000.0, 60_000.0, 70_000.0],
            MAX_BLOCK_SIZE,
        ));
        let cap = MIN_RELAY_FEE_PER_BYTE.max(1) * MAX_AUTO_FEE_MULTIPLIER;
        assert_eq!(presets.normal, cap);
        assert_eq!(presets.priority, cap);
        assert!(presets.priority >= presets.normal);
    }

    #[test]
    fn sec18_high_fee_detection() {
        let xsl = GRAINS_PER_SCRUPLE;
        // 0.005 XSL on a 1 XSL send: fine.
        assert!(!is_high_fee(xsl / 200, xsl));
        // > 0.01 XSL absolute: warn, even on a large send.
        assert!(is_high_fee(xsl / 100 + 1, 1_000 * xsl));
        assert!(!is_high_fee(xsl / 100, 1_000 * xsl));
        // > 5% of amount: warn.
        assert!(is_high_fee(51, 1_000));
        assert!(!is_high_fee(50, 1_000));
        // Zero amount with any fee warns; no overflow on extremes.
        assert!(is_high_fee(1, 0));
        assert!(is_high_fee(u64::MAX, u64::MAX));
    }
}
