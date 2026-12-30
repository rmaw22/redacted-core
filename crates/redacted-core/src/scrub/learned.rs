//! Learned tier: secrets `init` stored as a sha256 and length, matched exactly
//! or by their derived shape, and the markers that replace them.

use std::borrow::Cow;
use std::collections::HashSet;

use sha2::{Digest, Sha256};

use super::{Replacement, ScanState, Scrubber, last_chars};
use crate::config::LearnedSecret;

/// Compact set of learned byte lengths: O(1) bitmask for `< 128` bytes, set above.
#[derive(Default)]
pub(super) struct LengthSet {
    low_mask: u128,
    high: HashSet<usize>,
    min_len: usize,
    initialized: bool,
}

impl LengthSet {
    pub(super) fn insert(&mut self, len: usize) {
        if !self.initialized || len < self.min_len {
            self.min_len = len;
            self.initialized = true;
        }
        if len < 128 {
            self.low_mask |= 1u128 << len;
        } else {
            self.high.insert(len);
        }
    }

    pub(super) fn contains(&self, len: usize) -> bool {
        if len < 128 {
            (self.low_mask & (1u128 << len)) != 0
        } else {
            self.high.contains(&len)
        }
    }

    pub(super) fn min_len(&self) -> usize {
        self.min_len
    }
}

/// Decodes a strict 64-character lowercase hex SHA-256 string into raw bytes.
pub(super) fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut digest = [0u8; 32];
    for (i, slot) in digest.iter_mut().enumerate() {
        let high = hex_nibble(bytes[i * 2])?;
        let low = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Some(digest)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl Scrubber {
    /// Shapes first, then exact hashes on the rewritten text, so a span a shape
    /// already redacted is a marker and cannot match again.
    pub(super) fn scrub_learned(&self, state: &mut ScanState<'_>) {
        for (name, shape) in &self.learned_shapes {
            let spans = shape
                .find_iter(&state.text)
                .map(|found| (found.start(), found.end(), name.as_str()))
                .collect();
            redact_spans(state, spans);
        }
        if self.learned_name_by_digest.is_empty() {
            return;
        }
        // A value holding `@`, `(` or quotes spans several value-char runs, so
        // non-whitespace runs go second, on the rewritten text so a marker is never matched again.
        for run_regex in [&self.value_char_run, &self.non_whitespace_run] {
            let spans = self.spans_matching_learned_hashes(&state.text, run_regex);
            redact_spans(state, spans);
        }
    }

    fn spans_matching_learned_hashes(
        &self,
        text: &str,
        run_regex: &regex::Regex,
    ) -> Vec<(usize, usize, &str)> {
        let mut spans = Vec::new();
        let min_len = self.learned_lengths.min_len();
        'runs: for found in run_regex.find_iter(text) {
            let (run_start, run_end) = (found.start(), found.end());
            if run_end - run_start < min_len {
                continue;
            }
            if let Some(hit) = self.first_hash_match(text, run_start, run_end, min_len) {
                spans.push(hit);
                continue 'runs;
            }
        }
        spans
    }

    fn first_hash_match(
        &self,
        text: &str,
        run_start: usize,
        run_end: usize,
        min_len: usize,
    ) -> Option<(usize, usize, &str)> {
        let run = &text[run_start..run_end];
        // `KEY=value` is one run, so also try each suffix after `=` or `:`.
        let starts = std::iter::once(run_start).chain(
            run.match_indices(['=', ':'])
                .map(|(i, _)| run_start + i + 1),
        );
        for start in starts {
            if run_end - start < min_len {
                break;
            }
            if let Some(hit) = self.match_peeled_candidates(text, start, run_end) {
                return Some(hit);
            }
        }
        None
    }

    fn match_peeled_candidates(
        &self,
        text: &str,
        start: usize,
        run_end: usize,
    ) -> Option<(usize, usize, &str)> {
        let mut seen = [(0usize, 0usize); 4];
        let mut seen_len = 0;
        for span @ (candidate_start, candidate_end) in peeled_candidate_spans(text, start, run_end)
        {
            if seen[..seen_len].contains(&span) {
                continue;
            }
            seen[seen_len] = span;
            seen_len += 1;
            if candidate_start >= candidate_end
                || !self
                    .learned_lengths
                    .contains(candidate_end - candidate_start)
            {
                continue;
            }
            let digest: [u8; 32] =
                Sha256::digest(&text.as_bytes()[candidate_start..candidate_end]).into();
            if let Some(name) = self.learned_name_by_digest.get(&digest) {
                return Some((candidate_start, candidate_end, name.as_str()));
            }
        }
        None
    }
}

/// Punctuation and quotes around a value stay inside its run, so try each stage of
/// peeling them: trailing `.:!?,;)}]`, then one matching quote pair, then trailing again.
/// Every stage is a candidate, so a quoted value ending in `)` still matches.
fn peeled_candidate_spans(text: &str, start: usize, end: usize) -> [(usize, usize); 4] {
    const TRAILING_PUNCTUATION: [char; 9] = ['.', ':', '!', '?', ',', ';', ')', '}', ']'];
    let trimmed_end = start
        + text[start..end]
            .trim_end_matches(TRAILING_PUNCTUATION)
            .len();
    // Slice pattern: the first and last byte are the same quote character.
    let (inner_start, inner_end) = match text.as_bytes()[start..trimmed_end] {
        [quote @ (b'"' | b'\''), .., last] if quote == last => (start + 1, trimmed_end - 1),
        _ => (start, trimmed_end),
    };
    let inner_trimmed_end = inner_start
        + text[inner_start..inner_end]
            .trim_end_matches(TRAILING_PUNCTUATION)
            .len();
    [
        (start, end),
        (start, trimmed_end),
        (inner_start, inner_end),
        (inner_start, inner_trimmed_end),
    ]
}

pub fn sha256_hex(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// The 4-char hint, or None when it would be a third or more of the value.
pub fn learned_value_hint(value: &str) -> Option<&str> {
    if value.chars().count() < 12 {
        return None;
    }
    Some(last_chars(value, 4))
}

/// Turns a name and its secret value into a `LearnedSecret`: the value's sha256
/// and byte length, never the raw value. No shape: its regex keeps the value's
/// prefix in plain text, so a caller adds `derive_shape` only on the user's
/// opt-in. Rejects values with whitespace or under eight characters.
pub fn learn(key: &str, value: &str) -> Result<LearnedSecret, &'static str> {
    if value.contains(char::is_whitespace) {
        return Err("cannot match (contains spaces)");
    }
    if value.chars().count() < 8 {
        return Err("too short");
    }
    Ok(LearnedSecret {
        name: key.to_lowercase(),
        sha256: sha256_hex(value),
        byte_len: value.len(),
        shape: None,
    })
}

/// A regex for the value's shape: its literal prefix (ending at the last `_`/`-`
/// in the first 13 chars) plus the character classes and a length window around
/// the tail, so a rotated key of the same shape still matches. None when there is
/// no short separated prefix or the tail holds non-token characters.
pub fn derive_shape(sample: &str) -> Option<String> {
    let prefix = shape_prefix(sample)?;
    let rest = &sample[prefix.len()..];
    let charset: String = [
        (rest.chars().any(|c| c.is_ascii_lowercase()), "a-z"),
        (rest.chars().any(|c| c.is_ascii_uppercase()), "A-Z"),
        (rest.chars().any(|c| c.is_ascii_digit()), "0-9"),
        (rest.contains('_'), "_"),
        (rest.contains('-'), "-"),
    ]
    .iter()
    .filter(|(present, _)| *present)
    .map(|(_, class)| *class)
    .collect();
    let rest_len = rest.chars().count();
    Some(format!(
        r"\b{}[{charset}]{{{},{}}}\b",
        regex::escape(prefix),
        rest_len.saturating_sub(4).max(1),
        rest_len + 4
    ))
}

/// The literal prefix `derive_shape` would store in plain text, so a caller can
/// show it before the user opts in. None when the value gets no shape.
pub fn shape_prefix(sample: &str) -> Option<&str> {
    // Byte index of the 13th char, so the slice never splits a multi-byte char.
    let head_end = sample
        .char_indices()
        .nth(12)
        .map_or(sample.len(), |(i, _)| i);
    let prefix_end = sample[..head_end].rfind(['_', '-'])? + 1;
    let (prefix, rest) = sample.split_at(prefix_end);
    if prefix.chars().count() < 3 || rest.is_empty() {
        return None;
    }
    if !rest
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(prefix)
}

/// Rewrites sorted, non-overlapping spans as learned markers.
fn redact_spans(state: &mut ScanState<'_>, spans: Vec<(usize, usize, &str)>) {
    if spans.is_empty() {
        return;
    }
    let text = state.text.as_ref();
    let mut out = String::with_capacity(text.len());
    let mut copied_until = 0;
    let mut replacements = Vec::with_capacity(spans.len());
    for &(start, end, name) in &spans {
        out.push_str(&text[copied_until..start]);
        let marker = match learned_value_hint(&text[start..end]) {
            Some(hint) => format!("[REDACTED:{name} ...{hint}]"),
            None => format!("[REDACTED:{name}]"),
        };
        out.push_str(&marker);
        copied_until = end;
        replacements.push(Replacement {
            name,
            start,
            end,
            written: marker.len(),
            lead: 0,
        });
    }
    out.push_str(&text[copied_until..]);
    state.text = Cow::Owned(out);
    state.markers.record(&replacements);
    for (_, _, name) in spans {
        state.add_redactions(name, 1);
    }
}

#[cfg(test)]
mod tests;
