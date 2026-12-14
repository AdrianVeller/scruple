use zeroize::{Zeroize, Zeroizing};

use scruple::wallet::{
    entropy_from_coin_flips, entropy_from_dice_rolls, entropy_from_hex, entropy_from_text,
    estimate_coin_entropy_bits, estimate_dice_entropy_bits, MIN_COIN_FLIPS_PURE,
    MIN_DICE_ROLLS_PURE,
};

pub const TARGET_ENTROPY_BITS: f64 = 256.0;
pub const MIN_FREEFORM_BYTES_PURE: usize = 32;
/// Below this estimate freeform text is flagged as weak even when mixed with OS RNG.
pub const WEAK_FREEFORM_BITS: f64 = 128.0;

/// Conservative entropy estimate (in bits) for user-typed freeform text.
///
/// Uses the empirical per-character Shannon entropy `H` of the input, multiplied by the
/// smaller of the character count and the number of distinct overlapping bigrams (+1), so
/// that repeated characters (`"aaaa…"` → 0 bits) and repeated patterns (`"abcabc…"`) are
/// not credited as fresh entropy. Capped at [`TARGET_ENTROPY_BITS`]. This is an upper-bound
/// style heuristic, never a guarantee — human text is far more predictable than its
/// character frequencies suggest.
pub fn estimate_freeform_text_bits(text: &str) -> f64 {
    use std::collections::{HashMap, HashSet};
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    if n == 0 {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in &chars {
        *freq.entry(*c).or_insert(0) += 1;
    }
    let n_f = n as f64;
    let h: f64 = freq
        .values()
        .map(|&k| {
            let p = k as f64 / n_f;
            -p * p.log2()
        })
        .sum();
    let distinct_bigrams: HashSet<(char, char)> = chars.windows(2).map(|w| (w[0], w[1])).collect();
    let effective_len = n.min(distinct_bigrams.len() + 1) as f64;
    let bits = (effective_len * h).max(0.0);
    if bits.is_finite() {
        bits.min(TARGET_ENTROPY_BITS)
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropySource {
    OsRandom,
    DiceRolls,
    CoinFlips,
    RawHex,
    FreeformText,
}

impl EntropySource {
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::OsRandom => "OS Random",
            Self::DiceRolls => "Dice Rolls (1-6)",
            Self::CoinFlips => "Coin Flips (H/T)",
            Self::RawHex => "Raw Hex (64)",
            Self::FreeformText => "Freeform Text",
        }
    }
}

/// Live status for rendering progress bars and validation hints in the Create Wallet dialog.
#[derive(Debug, Clone)]
pub struct EntropyStatus {
    pub valid: bool,
    pub bits: f64,
    pub ready: bool,
    pub message: String,
}

/// State for the Bring-Your-Own-Entropy (BYOE) seed wizard inside the Create Wallet dialog.
///
/// Automatically zeroizes user-entered entropy on drop.
pub struct ByoeWizardState {
    pub source: EntropySource,
    pub input: String,
    pub mix_os_rng: bool,
}

impl Default for ByoeWizardState {
    fn default() -> Self {
        Self {
            source: EntropySource::OsRandom,
            input: String::new(),
            mix_os_rng: true,
        }
    }
}

impl Drop for ByoeWizardState {
    fn drop(&mut self) {
        self.input.zeroize();
    }
}

impl ByoeWizardState {
    pub fn switch_source(&mut self, source: EntropySource) {
        if self.source != source {
            self.input.zeroize();
            self.source = source;
        }
    }

    pub fn clear_input(&mut self) {
        self.input.zeroize();
    }

    /// Evaluate live count, estimated Shannon entropy bits, and readiness for the UI.
    pub fn status(&self) -> EntropyStatus {
        match self.source {
            EntropySource::OsRandom => EntropyStatus {
                valid: true,
                bits: TARGET_ENTROPY_BITS,
                ready: true,
                message: "256-bit OS CSPRNG (recommended default)".into(),
            },
            EntropySource::DiceRolls => match estimate_dice_entropy_bits(&self.input) {
                Ok((count, bits)) => {
                    let ready = if self.mix_os_rng {
                        count > 0
                    } else {
                        count >= MIN_DICE_ROLLS_PURE
                    };
                    let msg = if self.mix_os_rng {
                        format!("{count} rolls ({bits:.1} / 256 bits) + 256-bit OS RNG")
                    } else if count >= MIN_DICE_ROLLS_PURE {
                        format!(
                            "{count} / {MIN_DICE_ROLLS_PURE} rolls ({bits:.1} bits) — ready (deterministic)"
                        )
                    } else {
                        format!(
                            "{count} / {MIN_DICE_ROLLS_PURE} rolls ({bits:.1} / 256 bits) — need {} more",
                            MIN_DICE_ROLLS_PURE - count
                        )
                    };
                    EntropyStatus {
                        valid: true,
                        bits: bits.min(TARGET_ENTROPY_BITS),
                        ready,
                        message: msg,
                    }
                }
                Err(e) => EntropyStatus {
                    valid: false,
                    bits: 0.0,
                    ready: false,
                    message: e.to_string(),
                },
            },
            EntropySource::CoinFlips => match estimate_coin_entropy_bits(&self.input) {
                Ok((count, bits)) => {
                    let ready = if self.mix_os_rng {
                        count > 0
                    } else {
                        count >= MIN_COIN_FLIPS_PURE
                    };
                    let msg = if self.mix_os_rng {
                        format!("{count} flips ({bits:.0} / 256 bits) + 256-bit OS RNG")
                    } else if count >= MIN_COIN_FLIPS_PURE {
                        format!(
                            "{count} / {MIN_COIN_FLIPS_PURE} flips ({bits:.0} bits) — ready (deterministic)"
                        )
                    } else {
                        format!(
                            "{count} / {MIN_COIN_FLIPS_PURE} flips ({bits:.0} / 256 bits) — need {} more",
                            MIN_COIN_FLIPS_PURE - count
                        )
                    };
                    EntropyStatus {
                        valid: true,
                        bits: bits.min(TARGET_ENTROPY_BITS),
                        ready,
                        message: msg,
                    }
                }
                Err(e) => EntropyStatus {
                    valid: false,
                    bits: 0.0,
                    ready: false,
                    message: e.to_string(),
                },
            },
            EntropySource::RawHex => {
                let cleaned = Zeroizing::new(
                    self.input
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>(),
                );
                let cleaned_hex = cleaned
                    .strip_prefix("0x")
                    .or_else(|| cleaned.strip_prefix("0X"))
                    .unwrap_or(cleaned.as_str());
                let bad_char = cleaned_hex.chars().any(|c| !c.is_ascii_hexdigit());
                let len = cleaned_hex.len();
                let bits = ((len as f64) * 4.0).min(TARGET_ENTROPY_BITS);
                if bad_char {
                    EntropyStatus {
                        valid: false,
                        bits: 0.0,
                        ready: false,
                        message: "Invalid hex character (expected 0-9, a-f)".into(),
                    }
                } else {
                    let ready = len == 64;
                    let msg = if ready {
                        if self.mix_os_rng {
                            "64 / 64 hex chars (256 bits) + 256-bit OS RNG".into()
                        } else {
                            "64 / 64 hex chars (256 bits) — exact BIP-39 vector (deterministic)"
                                .into()
                        }
                    } else {
                        format!("{len} / 64 hex chars ({bits:.0} / 256 bits)")
                    };
                    EntropyStatus {
                        valid: true,
                        bits,
                        ready,
                        message: msg,
                    }
                }
            }
            EntropySource::FreeformText => {
                let bytes = self.input.len();
                let bits = estimate_freeform_text_bits(&self.input);
                let weak = bits < WEAK_FREEFORM_BITS;
                let ready = if self.mix_os_rng {
                    bytes > 0
                } else {
                    bytes >= MIN_FREEFORM_BYTES_PURE && bits >= TARGET_ENTROPY_BITS
                };
                let msg = if self.mix_os_rng {
                    if bytes > 0 && weak {
                        format!(
                            "{bytes} bytes (~{bits:.0} bits est., WEAK text) + 256-bit OS RNG — security relies on OS RNG"
                        )
                    } else {
                        format!("{bytes} bytes (~{bits:.0} bits est.) + 256-bit OS RNG")
                    }
                } else if ready {
                    format!("{bytes} bytes (~{bits:.0} bits est.) — ready (deterministic)")
                } else if bytes > 0 && weak {
                    format!(
                        "WEAK: ~{bits:.0} / 256 bits estimated — repeated or low-variety text; add much more random text or enable OS RNG mixing"
                    )
                } else {
                    format!(
                        "~{bits:.0} / 256 bits estimated ({bytes} bytes) — pure deterministic mode needs 256 bits"
                    )
                };
                EntropyStatus {
                    valid: true,
                    bits,
                    ready,
                    message: msg,
                }
            }
        }
    }

    /// Derive the final 32-byte BIP-39 entropy (returns `Ok(None)` when `OsRandom` is selected,
    /// signaling the caller to use `Wallet::create_new()` directly).
    pub fn derive_entropy(&self) -> Result<Option<[u8; 32]>, String> {
        match self.source {
            EntropySource::OsRandom => Ok(None),
            EntropySource::DiceRolls => entropy_from_dice_rolls(&self.input, self.mix_os_rng)
                .map(Some)
                .map_err(|e| e.to_string()),
            EntropySource::CoinFlips => entropy_from_coin_flips(&self.input, self.mix_os_rng)
                .map(Some)
                .map_err(|e| e.to_string()),
            EntropySource::RawHex => {
                let cleaned = Zeroizing::new(
                    self.input
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>(),
                );
                entropy_from_hex(cleaned.as_str(), self.mix_os_rng)
                    .map(Some)
                    .map_err(|e| e.to_string())
            }
            EntropySource::FreeformText => {
                if !self.mix_os_rng
                    && estimate_freeform_text_bits(&self.input) < TARGET_ENTROPY_BITS
                {
                    return Err(
                        "freeform text is too weak for pure deterministic mode (estimated < 256 bits); add more random text or enable OS RNG mixing"
                            .into(),
                    );
                }
                entropy_from_text(&self.input, self.mix_os_rng)
                    .map(Some)
                    .map_err(|e| e.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_dice_requires_99_rolls_and_is_deterministic() {
        let mut wiz = ByoeWizardState {
            source: EntropySource::DiceRolls,
            input: "123456".repeat(10), // 60 rolls
            mix_os_rng: false,
        };
        assert!(!wiz.status().ready);
        assert!(wiz.derive_entropy().is_err());

        wiz.input = "123456".repeat(17); // 102 rolls
        assert!(wiz.status().ready);
        let e1 = wiz.derive_entropy().unwrap().unwrap();
        let e2 = wiz.derive_entropy().unwrap().unwrap();
        assert_eq!(e1, e2);
    }

    #[test]
    fn pure_coins_requires_256_flips_and_is_deterministic() {
        let mut wiz = ByoeWizardState {
            source: EntropySource::CoinFlips,
            input: "HT".repeat(64), // 128 flips
            mix_os_rng: false,
        };
        assert!(!wiz.status().ready);
        assert!(wiz.derive_entropy().is_err());

        wiz.input = "HT".repeat(128); // 256 flips
        assert!(wiz.status().ready);
        let e1 = wiz.derive_entropy().unwrap().unwrap();
        let e2 = wiz.derive_entropy().unwrap().unwrap();
        assert_eq!(e1, e2);
    }

    #[test]
    fn raw_hex_pure_vector_exact() {
        let wiz = ByoeWizardState {
            source: EntropySource::RawHex,
            input: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".into(),
            mix_os_rng: false,
        };
        assert!(wiz.status().ready);
        let ent = wiz.derive_entropy().unwrap().unwrap();
        assert_eq!(ent[0], 0x00);
        assert_eq!(ent[31], 0x1f);
    }

    #[test]
    fn raw_hex_with_internal_whitespace_matches_status_and_vector() {
        let spaced = ByoeWizardState {
            source: EntropySource::RawHex,
            input: "00010203 04050607 08090a0b 0c0d0e0f\n10111213 14151617 18191a1b 1c1d1e1f"
                .into(),
            mix_os_rng: false,
        };
        let status = spaced.status();
        assert!(status.valid);
        assert!(status.ready);
        let ent = spaced.derive_entropy().unwrap().unwrap();
        assert_eq!(ent[0], 0x00);
        assert_eq!(ent[15], 0x0f);
        assert_eq!(ent[16], 0x10);
        assert_eq!(ent[31], 0x1f);
    }

    #[test]
    fn mixed_os_rng_produces_distinct_entropy() {
        let wiz = ByoeWizardState {
            source: EntropySource::FreeformText,
            input: "my seed phrase salt".into(),
            mix_os_rng: true,
        };
        assert!(wiz.status().ready);
        let e1 = wiz.derive_entropy().unwrap().unwrap();
        let e2 = wiz.derive_entropy().unwrap().unwrap();
        assert_ne!(e1, e2);
    }

    #[test]
    fn sec31_freeform_repeated_text_is_not_256_bits() {
        let a32 = "a".repeat(32);
        assert_eq!(estimate_freeform_text_bits(&a32), 0.0);
        assert!(estimate_freeform_text_bits(&"ab".repeat(64)) < WEAK_FREEFORM_BITS);
        assert!(estimate_freeform_text_bits(&"abcdefgh".repeat(40)) < WEAK_FREEFORM_BITS);
        assert_eq!(estimate_freeform_text_bits(""), 0.0);

        // Pure mode: 32 identical bytes must NOT be accepted or reported as 256 bits.
        let wiz = ByoeWizardState {
            source: EntropySource::FreeformText,
            input: a32.clone(),
            mix_os_rng: false,
        };
        let st = wiz.status();
        assert!(st.bits < TARGET_ENTROPY_BITS, "bits={}", st.bits);
        assert!(!st.ready);
        assert!(st.message.contains("WEAK"), "msg={}", st.message);
        assert!(wiz.derive_entropy().is_err());

        // Mixed mode is still allowed (OS RNG provides security) but clearly warns.
        let mixed = ByoeWizardState {
            source: EntropySource::FreeformText,
            input: a32,
            mix_os_rng: true,
        };
        let st = mixed.status();
        assert!(st.ready);
        assert!(st.message.contains("WEAK"), "msg={}", st.message);
    }

    #[test]
    fn sec31_freeform_high_variety_text_can_reach_pure_mode() {
        let text = "Q7#vL2!mZ9@xR4$kT1%pW8^nB3&cY6*hJ0(dF5)gS-+=_[]{}|;:',.<>/?`~aEiOuMNbVCXzlkjhgfdsqwertyuiop";
        let bits = estimate_freeform_text_bits(text);
        assert!(bits >= TARGET_ENTROPY_BITS, "bits={bits}");
        let wiz = ByoeWizardState {
            source: EntropySource::FreeformText,
            input: text.into(),
            mix_os_rng: false,
        };
        assert!(wiz.status().ready);
        let e1 = wiz.derive_entropy().unwrap().unwrap();
        let e2 = wiz.derive_entropy().unwrap().unwrap();
        assert_eq!(e1, e2);
    }
}
