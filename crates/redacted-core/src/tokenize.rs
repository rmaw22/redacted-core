//! Lock-free reversible tokenization and streaming rehydration primitives.
//! Pure Rust and `Send + Sync`, suitable for CLI proxies and `wasm32` bindings.

use std::collections::{BTreeMap, HashMap};

use crate::scrub::{Finding, ScrubResult, Scrubber};

pub const TOKEN_PREFIX: &str = "__REDACTED_";
const TOKEN_SUFFIX: &str = "__";

/// Bidirectional session map turning detected spans into deterministic tokens.
#[derive(Debug, Default, Clone)]
pub struct TokenVault {
    original_to_token: HashMap<String, String>,
    token_to_original: HashMap<String, String>,
    counters: HashMap<String, usize>,
    max_token_len: usize,
}

impl TokenVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.token_to_original.is_empty()
    }

    pub fn len(&self) -> usize {
        self.token_to_original.len()
    }

    pub fn max_token_len(&self) -> usize {
        self.max_token_len
    }

    pub fn tokens(&self) -> &HashMap<String, String> {
        &self.token_to_original
    }

    /// Returns the existing token for `raw`, or mints `__REDACTED_<PATTERN>_<N>__`.
    /// Passing an already-issued vault token returns it unchanged.
    pub fn token_for(&mut self, pattern_name: &str, raw: &str) -> String {
        if self.token_to_original.contains_key(raw) {
            return raw.to_string();
        }
        if let Some(existing) = self.original_to_token.get(raw) {
            return existing.clone();
        }
        let label = normalize_pattern_name(pattern_name);
        let counter = self.counters.entry(label.clone()).or_insert(0);
        *counter += 1;
        let token = format!("{TOKEN_PREFIX}{label}_{counter}{TOKEN_SUFFIX}");
        self.max_token_len = self.max_token_len.max(token.len());
        self.original_to_token
            .insert(raw.to_string(), token.clone());
        self.token_to_original
            .insert(token.clone(), raw.to_string());
        token
    }

    /// Replaces sorted, non-overlapping finding spans with session tokens.
    /// Existing vault tokens echoed back in later turns stay untouched.
    pub fn tokenize_text(
        &mut self,
        text: &str,
        findings: &[Finding],
    ) -> (String, BTreeMap<String, usize>) {
        let mut out = String::with_capacity(text.len());
        let mut counts = BTreeMap::new();
        let mut cursor = 0;
        for finding in findings {
            out.push_str(&text[cursor..finding.start]);
            let raw = &text[finding.start..finding.end];
            if self.token_to_original.contains_key(raw) {
                out.push_str(raw);
            } else {
                let token = self.token_for(&finding.name, raw);
                out.push_str(&token);
                *counts.entry(finding.name.clone()).or_insert(0) += 1;
            }
            cursor = finding.end;
        }
        out.push_str(&text[cursor..]);
        (out, counts)
    }

    /// Runs `scrubber` over `text` and replaces each newly matched span with a token.
    pub fn tokenize(&mut self, scrubber: &Scrubber, text: &str) -> ScrubResult {
        scrubber.scrub_with(text, |finding, raw| {
            if self.token_to_original.contains_key(raw) {
                None
            } else {
                Some(self.token_for(&finding.name, raw))
            }
        })
    }

    pub fn rehydrate(&self, text: &str) -> String {
        rehydrate_with_map(text, &self.token_to_original)
    }

    pub fn stream_rehydrator(&self) -> StreamRehydrator {
        StreamRehydrator::new(self.token_to_original.clone(), self.max_token_len)
    }
}

/// Uppercases ASCII alphanumeric characters and collapses separator runs to `_`.
fn normalize_pattern_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_was_underscore = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            last_was_underscore = false;
        } else if !last_was_underscore && !out.is_empty() {
            out.push('_');
            last_was_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "SECRET".to_string()
    } else {
        out
    }
}

/// Single-pass replacement of known `__REDACTED_...__` tokens; unknown lookalikes stay verbatim.
pub fn rehydrate_with_map(text: &str, tokens: &HashMap<String, String>) -> String {
    if tokens.is_empty() || !text.contains(TOKEN_PREFIX) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(prefix_at) = rest.find(TOKEN_PREFIX) {
        out.push_str(&rest[..prefix_at]);
        let candidate_start = &rest[prefix_at..];
        let after_prefix = &candidate_start[TOKEN_PREFIX.len()..];
        if let Some(end_rel) = after_prefix.find(TOKEN_SUFFIX) {
            let total_len = TOKEN_PREFIX.len() + end_rel + TOKEN_SUFFIX.len();
            let token = &candidate_start[..total_len];
            if let Some(original) = tokens.get(token) {
                out.push_str(original);
                rest = &candidate_start[total_len..];
                continue;
            }
        }
        out.push_str(TOKEN_PREFIX);
        rest = after_prefix;
    }
    out.push_str(rest);
    out
}

/// Incremental rehydrator that holds back partial token prefixes across chunks.
#[derive(Debug, Clone)]
pub struct StreamRehydrator {
    tokens: HashMap<String, String>,
    max_token_len: usize,
    pending: String,
}

impl StreamRehydrator {
    pub fn new(tokens: HashMap<String, String>, max_token_len: usize) -> Self {
        Self {
            tokens,
            max_token_len,
            pending: String::new(),
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let replaced = rehydrate_with_map(&self.pending, &self.tokens);
        let emit_until = safe_emit_len(&replaced, self.max_token_len);
        let emitted = replaced[..emit_until].to_string();
        self.pending = replaced[emit_until..].to_string();
        emitted
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn tokens(&self) -> &HashMap<String, String> {
        &self.tokens
    }

    pub fn flush(&mut self) -> String {
        let remaining = std::mem::take(&mut self.pending);
        rehydrate_with_map(&remaining, &self.tokens)
    }
}

fn safe_emit_len(text: &str, max_token_len: usize) -> usize {
    if max_token_len == 0 || text.is_empty() {
        return text.len();
    }
    let mut window_start = text.len().saturating_sub(max_token_len);
    while !text.is_char_boundary(window_start) {
        window_start += 1;
    }
    for (rel, _) in text[window_start..].match_indices(TOKEN_PREFIX) {
        let pos = window_start + rel;
        if is_partial_token(&text[pos..], max_token_len) {
            return pos;
        }
    }
    trailing_prefix_start(text)
}

fn is_partial_token(slice: &str, max_token_len: usize) -> bool {
    if slice.len() >= max_token_len {
        return false;
    }
    let after = &slice[TOKEN_PREFIX.len()..];
    if after.ends_with(TOKEN_SUFFIX) {
        return false;
    }
    after
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn trailing_prefix_start(text: &str) -> usize {
    let bytes = text.as_bytes();
    let max_prefix = (TOKEN_PREFIX.len() - 1).min(bytes.len());
    for len in (1..=max_prefix).rev() {
        if bytes.ends_with(&TOKEN_PREFIX.as_bytes()[..len]) {
            return text.len() - len;
        }
    }
    text.len()
}

#[cfg(test)]
mod tests;
