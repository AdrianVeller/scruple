use scruple_cash_core::{
    compute_commitment, compute_note_id, compute_nullifier, Hash32, LockDescriptor, TokenV1,
    BEARER_LOCK_HASH,
};

use super::error::EcashError;
use super::types::TokenPreview;

const TOKEN_URI_PREFIXES: &[&str] = &[
    "scruple://ecash/",
    "scruple:ecash:",
    "scruple:",
    "ecash:",
    "scash:",
];

fn strip_prefix_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len() && input[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

/// Strip surrounding whitespace and any supported URI prefix (`scruple://ecash/`, `scruple:ecash:`,
/// `scruple:`, `ecash:`, `scash:`) from a raw token input string.
pub fn normalize_token_input(raw_input: &str) -> Result<String, EcashError> {
    let mut s = raw_input.trim();
    loop {
        let mut stripped = false;
        for prefix in TOKEN_URI_PREFIXES {
            if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
                s = rest.trim_start_matches('/').trim();
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    if s.is_empty() {
        return Err(EcashError::InvalidToken("token input is empty".into()));
    }
    Ok(s.to_string())
}

/// Decode a `scashA...` bearer token (or URI-prefixed variant) offline with zero network calls.
pub fn decode_token_preview(raw_input: &str) -> Result<TokenPreview, EcashError> {
    let normalized = normalize_token_input(raw_input)?;
    let parsed =
        TokenV1::decode_string(&normalized).map_err(|e| EcashError::InvalidToken(e.to_string()))?;
    let total_amount_grains = parsed
        .notes
        .iter()
        .try_fold(0u64, |acc, n| acc.checked_add(n.amount))
        .ok_or_else(|| EcashError::InvalidToken("token note amounts overflow u64".into()))?;
    let has_lock_descriptor = parsed.notes.iter().any(|n| n.lock_desc.is_some());

    Ok(TokenPreview {
        version: parsed.version,
        suite_id: parsed.suite_id,
        fed_id: hex::encode(parsed.fed_id),
        gateway_url: parsed.gateway_url,
        memo: parsed.memo,
        note_count: parsed.notes.len(),
        total_amount_grains,
        has_lock_descriptor,
        normalized_token: normalized,
    })
}

/// Compute `(tree_id, leaf_indices, nullifiers)` for all notes inside a decoded `TokenV1`.
pub(crate) fn compute_token_nullifiers(
    token: &TokenV1,
) -> Result<(u32, Vec<u32>, Vec<Hash32>), EcashError> {
    let Some(first) = token.notes.first() else {
        return Err(EcashError::InvalidToken("token contains no notes".into()));
    };
    let tree_id = first.tree_id;
    let mut leaf_indices = Vec::with_capacity(token.notes.len());
    let mut nullifiers = Vec::with_capacity(token.notes.len());

    for note in &token.notes {
        let lock_hash = match &note.lock_desc {
            Some(raw) => LockDescriptor::from_bytes(raw)
                .map_err(|e| EcashError::InvalidToken(e.to_string()))?
                .lock_hash(),
            None => BEARER_LOCK_HASH,
        };
        let note_id = compute_note_id(&note.secret);
        let cm = compute_commitment(
            &token.fed_id,
            note.tree_id,
            note.amount,
            &lock_hash,
            &note_id,
        )
        .map_err(|e| EcashError::InvalidToken(e.to_string()))?;
        let nf = compute_nullifier(&token.fed_id, note.tree_id, &cm, &note.secret);
        leaf_indices.push(note.leaf_index);
        nullifiers.push(nf);
    }

    Ok((tree_id, leaf_indices, nullifiers))
}
