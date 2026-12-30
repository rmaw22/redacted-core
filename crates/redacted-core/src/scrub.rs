//! Detection tiers: vendor signatures (engine.yml `patterns:` plus user patterns),
//! learned secrets, and the opt-in entropy heuristic.

// Child modules add `impl Scrubber` blocks and read its private fields; what this
// file calls from them (and the shared test helpers) is marked `pub(super)`.
#[cfg(test)]
mod benchmark;
mod engine_yml;
mod findings;
mod go_regex;
mod guards;
mod learned;
#[cfg(test)]
mod learned_benchmark;
mod pii;
mod prefilter;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use regex::Regex;

use crate::config::{Config, CustomPattern, EngineConfig, HeuristicConfig, PiiConfig};
use engine_yml::BuiltinPattern;
pub use findings::Finding;
use findings::{MarkerLog, Replacement};
use go_regex::go_to_rust_regex;
// Re-exported so callers write `scrub::sha256_hex`, not `scrub::learned::sha256_hex`.
pub use guards::percent_decode;
use learned::{LengthSet, decode_sha256_hex};
pub use learned::{derive_shape, learn, learned_value_hint, sha256_hex, shape_prefix};
use prefilter::{PatternPrefilter, PrefilterSpec};

pub(super) const BUILTIN_ENGINE_YML: &str = include_str!("engine.yml");

struct Pattern {
    name: String,
    regex: Regex,
    includes_key: bool,
    is_heuristic: bool,
    /// Whether the marker ends with the last four characters of the match.
    shows_hint: bool,
}

impl Pattern {
    /// No key handling, as user patterns from engine.yml run.
    fn unkeyed(name: String, regex: Regex) -> Self {
        Pattern {
            name,
            regex,
            includes_key: false,
            is_heuristic: false,
            shows_hint: true,
        }
    }
}

/// Every tier compiled once from the config, then reused for each scrub.
pub struct Scrubber {
    patterns: Vec<Pattern>,
    prefilter: PatternPrefilter,
    /// A match containing one of these key names is left alone.
    allowed_keys_upper: Vec<String>,
    /// A match whose value fits one of these is left alone.
    allow_values: Vec<Regex>,
    /// Learned name and the regex derived from its sample.
    learned_shapes: Vec<(String, Regex)>,
    learned_name_by_digest: HashMap<[u8; 32], String>,
    /// Only candidates whose byte length sits here are hashed.
    learned_lengths: LengthSet,
    /// Runs of the characters a value can hold (engine.yml `value_safe_char`).
    value_char_run: Regex,
    /// For values holding `@`, `(` or quotes, which split a `value_char_run`.
    non_whitespace_run: Regex,
    heuristic_pattern: Option<Pattern>,
    heuristic_thresholds: HeuristicConfig,
}

/// Borrow-friendly scan accumulator: clean inputs never allocate a copy.
struct ScanState<'a> {
    text: Cow<'a, str>,
    count: usize,
    counts_by_pattern: BTreeMap<String, usize>,
    markers: MarkerLog,
}

impl<'a> ScanState<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text: Cow::Borrowed(text),
            count: 0,
            counts_by_pattern: BTreeMap::new(),
            markers: MarkerLog::default(),
        }
    }

    fn add_redactions(&mut self, name: &str, redactions: usize) {
        if redactions == 0 {
            return;
        }
        *self.counts_by_pattern.entry(name.to_string()).or_default() += redactions;
        self.count += redactions;
    }
}

/// The rewritten text, how many redactions each pattern made, and where each
/// one sat in the text that was passed in.
#[derive(Debug, Default)]
pub struct ScrubResult {
    pub text: String,
    pub count: usize,
    pub counts_by_pattern: BTreeMap<String, usize>,
    /// In text order, never overlapping. Offsets are bytes into the original.
    pub findings: Vec<Finding>,
}

impl ScrubResult {
    pub fn has_redactions(&self) -> bool {
        self.count > 0
    }
}

fn compile_go_regex(expr: &str) -> Result<Regex, String> {
    Regex::new(&go_to_rust_regex(expr)).map_err(|e| format!("invalid regex {expr:?}: {e}"))
}

/// Enabled engine.yml patterns followed by user patterns, with their combined prefilter.
fn compile_vendor_patterns(
    builtin: Vec<BuiltinPattern>,
    user: &[CustomPattern],
    pii: &PiiConfig,
    disabled: &HashSet<&str>,
) -> Result<(Vec<Pattern>, PatternPrefilter), String> {
    let mut patterns = Vec::new();
    let mut filter_storage: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    for pattern in builtin {
        if (pattern.opt_in && !pii.is_on(&pattern.name)) || disabled.contains(pattern.name.as_str())
        {
            continue;
        }
        patterns.push(Pattern {
            regex: compile_go_regex(&pattern.regex)?,
            name: pattern.name,
            includes_key: pattern.includes_key,
            is_heuristic: false,
            shows_hint: pattern.hint,
        });
        filter_storage.push((pattern.prefilters, pattern.prefilters_ignore_case));
    }
    for pattern in user {
        if disabled.contains(pattern.name.as_str()) {
            continue;
        }
        patterns.push(Pattern::unkeyed(
            pattern.name.clone(),
            compile_go_regex(&pattern.regex)?,
        ));
        filter_storage.push((Vec::new(), Vec::new()));
    }
    let prefilter = build_prefilter(&filter_storage);
    Ok((patterns, prefilter))
}

fn build_prefilter(storage: &[(Vec<String>, Vec<String>)]) -> PatternPrefilter {
    let exact_refs: Vec<Vec<&str>> = storage
        .iter()
        .map(|(exact, _)| exact.iter().map(String::as_str).collect())
        .collect();
    let icase_refs: Vec<Vec<&str>> = storage
        .iter()
        .map(|(_, icase)| icase.iter().map(String::as_str).collect())
        .collect();
    let specs: Vec<PrefilterSpec<'_>> = exact_refs
        .iter()
        .zip(&icase_refs)
        .map(|(prefilters, prefilters_ignore_case)| PrefilterSpec {
            prefilters,
            prefilters_ignore_case,
        })
        .collect();
    PatternPrefilter::build(&specs)
}

impl Scrubber {
    pub fn new(config: &Config, user_engine: &EngineConfig) -> Result<Self, String> {
        let builtin = engine_yml::parse(BUILTIN_ENGINE_YML)?;
        let disabled: HashSet<&str> = config
            .disabled_patterns
            .iter()
            .map(String::as_str)
            .collect();
        let (patterns, prefilter) = compile_vendor_patterns(
            builtin.patterns,
            &user_engine.patterns,
            &config.pii,
            &disabled,
        )?;
        let allow_values = builtin
            .allow_values
            .iter()
            .chain(&user_engine.allow_values)
            .map(|expr| compile_go_regex(expr))
            .collect::<Result<_, _>>()?;
        let heuristic_pattern = compile_heuristic(&config.heuristic, &builtin.value_safe_char)?;
        let learned = compile_learned(&config.learned)?;
        Ok(Scrubber {
            patterns,
            prefilter,
            allowed_keys_upper: config
                .allowed_keys
                .iter()
                .map(|a| a.to_uppercase())
                .collect(),
            allow_values,
            learned_shapes: learned.shapes,
            learned_name_by_digest: learned.name_by_digest,
            learned_lengths: learned.lengths,
            value_char_run: compile_go_regex(&format!("{}+", builtin.value_safe_char))?,
            non_whitespace_run: compile_go_regex(r"[^ \t\n\x0C\r]+")?,
            heuristic_pattern,
            heuristic_thresholds: config.heuristic.clone(),
        })
    }

    /// Scrubs `text`, replacing matches with `[REDACTED:...]` markers.
    pub fn scrub(&self, text: &str) -> ScrubResult {
        let state = self.scan(text);
        ScrubResult {
            text: state.text.into_owned(),
            count: state.count,
            counts_by_pattern: state.counts_by_pattern,
            findings: state.markers.into_findings(),
        }
    }

    /// Returns all non-overlapping findings in text order without allocating a
    /// copy of `text` when nothing matches.
    pub fn find(&self, text: &str) -> Vec<Finding> {
        self.scan(text).markers.into_findings()
    }

    /// Scans `text` and lets `replace` choose the replacement for each finding.
    /// Returning `None` keeps the original slice and excludes it from counts.
    pub fn scrub_with<F>(&self, text: &str, mut replace: F) -> ScrubResult
    where
        F: FnMut(&Finding, &str) -> Option<String>,
    {
        let findings = self.find(text);
        if findings.is_empty() {
            return ScrubResult {
                text: text.to_string(),
                ..Default::default()
            };
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        let mut kept = Vec::with_capacity(findings.len());
        let mut counts = BTreeMap::new();
        for finding in findings {
            let (start, end) = (finding.start, finding.end);
            out.push_str(&text[cursor..start]);
            let raw = &text[start..end];
            if let Some(replacement) = replace(&finding, raw) {
                out.push_str(&replacement);
                *counts.entry(finding.name.clone()).or_insert(0) += 1;
                kept.push(finding);
            } else {
                out.push_str(raw);
            }
            cursor = end;
        }
        out.push_str(&text[cursor..]);
        let count = kept.len();
        ScrubResult {
            text: out,
            count,
            counts_by_pattern: counts,
            findings: kept,
        }
    }

    fn scan<'a>(&self, text: &'a str) -> ScanState<'a> {
        let mut state = ScanState::new(text);
        let active = self.prefilter.active_patterns(text);
        for (index, pattern) in self.patterns.iter().enumerate() {
            if active.get(index) {
                self.redact_matches(pattern, &mut state);
            }
        }
        self.scrub_learned(&mut state);
        if let Some(pattern) = &self.heuristic_pattern {
            self.redact_matches(pattern, &mut state);
        }
        state
    }

    /// Rewrites every match the guards let through; `state.text` stays borrowed when none match.
    fn redact_matches(&self, pattern: &Pattern, state: &mut ScanState<'_>) {
        let text = state.text.as_ref();
        let mut out = String::new();
        let mut copied_until = 0;
        let mut replacements = Vec::new();
        for (found, value_start) in matches_with_value_start(&pattern.regex, text) {
            if self.should_skip_match(pattern, found.as_str(), text, found.end()) {
                continue;
            }
            let end = match pattern.name.as_str() {
                // The row takes every capitalised word; the name may end sooner.
                "person_name" => value_start + pii::name_len(&text[value_start..found.end()]),
                _ => found.end(),
            };
            if end == value_start {
                continue;
            }
            if out.is_empty() {
                out.reserve(text.len());
            }
            let (kept, marker) = marker_for(pattern, &text[value_start..end]);
            let start = value_start + kept;
            out.push_str(&text[copied_until..start]);
            out.push_str(&marker);
            copied_until = end;
            let replaced = &text[start..end];
            replacements.push(Replacement {
                name: &pattern.name,
                start,
                end,
                written: marker.len(),
                lead: replaced.len() - replaced.trim_start_matches([' ', '\t']).len(),
            });
        }
        if replacements.is_empty() {
            return;
        }
        out.push_str(&text[copied_until..]);
        state.text = Cow::Owned(out);
        state.markers.record(&replacements);
        state.add_redactions(&pattern.name, replacements.len());
    }
}

struct CompiledLearned {
    shapes: Vec<(String, Regex)>,
    name_by_digest: HashMap<[u8; 32], String>,
    lengths: LengthSet,
}

fn compile_learned(entries: &[crate::config::LearnedSecret]) -> Result<CompiledLearned, String> {
    let mut shapes = Vec::new();
    let mut name_by_digest = HashMap::new();
    let mut lengths = LengthSet::default();
    for learned in entries {
        if let Some(digest) = decode_sha256_hex(&learned.sha256) {
            name_by_digest.insert(digest, learned.name.clone());
            lengths.insert(learned.byte_len);
        }
        if let Some(shape) = &learned.shape {
            shapes.push((learned.name.clone(), compile_go_regex(shape)?));
        }
    }
    Ok(CompiledLearned {
        shapes,
        name_by_digest,
        lengths,
    })
}

/// Every match with where its redacted part begins. A row whose regex names a
/// `value` group is matched by the words before it (`passport A1234567`): the
/// group, which must end the match, is redacted and the label stays. Without
/// the group, or in an alternative that does not use it, that is the whole match.
fn matches_with_value_start<'t>(regex: &Regex, text: &'t str) -> Vec<(regex::Match<'t>, usize)> {
    if !regex.capture_names().flatten().any(|name| name == "value") {
        return regex
            .find_iter(text)
            .map(|found| (found, found.start()))
            .collect();
    }
    regex
        .captures_iter(text)
        .filter_map(|captures| {
            let found = captures.get(0)?;
            let value_start = captures.name("value").map_or(found.start(), |v| v.start());
            Some((found, value_start))
        })
        .collect()
}

/// How many leading bytes of the match stay as they are, and the marker written
/// over the rest. A keyed match keeps its key and separator.
fn marker_for(pattern: &Pattern, matched: &str) -> (usize, String) {
    let name = &pattern.name;
    if pattern.includes_key
        && let Some(separator_at) = matched.find(['=', ':'])
    {
        let value = matched[separator_at + 1..].trim_start_matches([' ', '\t']);
        let marker = format!(" [REDACTED ...{}]", last_chars(value, 4));
        return (separator_at + 1, marker);
    }
    if !pattern.shows_hint {
        return (0, format!("[REDACTED:{name}]"));
    }
    (
        0,
        format!("[REDACTED:{name} ...{}]", last_chars(matched, 4)),
    )
}

fn last_chars(text: &str, count: usize) -> &str {
    match text.char_indices().rev().nth(count - 1) {
        Some((start, _)) => &text[start..],
        None => text,
    }
}

/// The opt-in entropy pattern, or None while the heuristic is off.
fn compile_heuristic(
    heuristic: &HeuristicConfig,
    safe_char: &str,
) -> Result<Option<Pattern>, String> {
    if !heuristic.enabled {
        return Ok(None);
    }
    let regex = compile_go_regex(&heuristic_regex(heuristic.min_length, safe_char))?;
    Ok(Some(Pattern {
        includes_key: true,
        is_heuristic: true,
        ..Pattern::unkeyed("secret_value".into(), regex)
    }))
}

/// KEY=value with a value of min_length+ chars that can't start with `/`, so a
/// URL scheme isn't read as one.
fn heuristic_regex(min_length: usize, safe_char: &str) -> String {
    let first_char_class = match safe_char.strip_suffix(']') {
        Some(class) if safe_char.starts_with("[^") => format!("{class}/]"),
        _ => safe_char.to_string(),
    };
    format!(
        r#"(?i)\b[A-Za-z0-9_\-]*[A-Za-z][A-Za-z0-9_\-]*["']?[ \t]*(?:=>?|:)[ \t]*["']?{first_char_class}{safe_char}{{{},}}"#,
        min_length.max(1) - 1
    )
}

#[cfg(test)]
mod tests;
