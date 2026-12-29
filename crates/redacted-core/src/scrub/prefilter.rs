//! Single-pass Aho-Corasick prefilter for built-in pattern literals.
//! Uses a stack bitmask for up to 128 patterns, DFA search, and early exit.

use std::collections::{HashMap, HashSet};

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};

pub(super) struct PrefilterSpec<'a> {
    pub prefilters: &'a [&'a str],
    pub prefilters_ignore_case: &'a [&'a str],
}

/// Compact activation mask: inline `u128` for normal configs, `Vec<bool>` above 128.
pub(super) enum PatternMask {
    Inline(u128),
    Heap(Vec<bool>),
}

impl PatternMask {
    pub(super) fn new(len: usize) -> Self {
        if len <= 128 {
            Self::Inline(0)
        } else {
            Self::Heap(vec![false; len])
        }
    }

    /// Marks `index` active and returns `true` only when it flipped from inactive.
    pub(super) fn set(&mut self, index: usize) -> bool {
        match self {
            Self::Inline(bits) => {
                let bit = 1u128 << index;
                let was_set = (*bits & bit) != 0;
                *bits |= bit;
                !was_set
            }
            Self::Heap(flags) => {
                let was_set = flags[index];
                flags[index] = true;
                !was_set
            }
        }
    }

    pub(super) fn get(&self, index: usize) -> bool {
        match self {
            Self::Inline(bits) => (*bits & (1u128 << index)) != 0,
            Self::Heap(flags) => flags[index],
        }
    }

    fn fill_from(&mut self, indices: &[usize]) {
        for &index in indices {
            self.set(index);
        }
    }
}

struct AutomatonGroup {
    ac: AhoCorasick,
    targets: Vec<Vec<usize>>,
    target_count: usize,
}

pub(super) struct PatternPrefilter {
    pattern_count: usize,
    always_run: Vec<usize>,
    exact: Option<AutomatonGroup>,
    icase: Option<AutomatonGroup>,
    exact_required: PatternMask,
    icase_required: PatternMask,
    has_combined: bool,
}

impl PatternPrefilter {
    pub(super) fn build(specs: &[PrefilterSpec<'_>]) -> Self {
        let count = specs.len();
        let mut always_run = Vec::new();
        let mut exact_map: HashMap<String, Vec<usize>> = HashMap::new();
        let mut icase_map: HashMap<String, Vec<usize>> = HashMap::new();
        let mut exact_required = PatternMask::new(count);
        let mut icase_required = PatternMask::new(count);
        let mut has_combined = false;

        for (index, spec) in specs.iter().enumerate() {
            let no_filters = spec.prefilters.is_empty() && spec.prefilters_ignore_case.is_empty();
            let non_ascii_icase = spec.prefilters_ignore_case.iter().any(|s| !s.is_ascii());
            if no_filters || non_ascii_icase {
                always_run.push(index);
                continue;
            }
            let needs_exact = record_literals(
                spec.prefilters,
                index,
                false,
                &mut exact_required,
                &mut exact_map,
            );
            let needs_icase = record_literals(
                spec.prefilters_ignore_case,
                index,
                true,
                &mut icase_required,
                &mut icase_map,
            );
            has_combined |= needs_exact && needs_icase;
        }

        Self {
            pattern_count: count,
            always_run,
            exact: build_group(exact_map, false),
            icase: build_group(icase_map, true),
            exact_required,
            icase_required,
            has_combined,
        }
    }

    pub(super) fn active_patterns(&self, text: &str) -> PatternMask {
        let mut active = PatternMask::new(self.pattern_count);
        if !self.has_combined {
            if let Some(group) = &self.exact {
                mark_group_hits(group, text, self.pattern_count, &mut active);
            }
            if let Some(group) = &self.icase {
                mark_group_hits(group, text, self.pattern_count, &mut active);
            }
            active.fill_from(&self.always_run);
            return active;
        }
        let mut exact_hit = PatternMask::new(self.pattern_count);
        if let Some(group) = &self.exact {
            mark_group_hits(group, text, self.pattern_count, &mut exact_hit);
        }
        let mut icase_hit = PatternMask::new(self.pattern_count);
        if let Some(group) = &self.icase {
            mark_group_hits(group, text, self.pattern_count, &mut icase_hit);
        }
        for i in 0..self.pattern_count {
            let exact_ok = !self.exact_required.get(i) || exact_hit.get(i);
            let icase_ok = !self.icase_required.get(i) || icase_hit.get(i);
            if exact_ok && icase_ok {
                active.set(i);
            }
        }
        active.fill_from(&self.always_run);
        active
    }
}

fn record_literals(
    literals: &[&str],
    index: usize,
    lowercase: bool,
    required: &mut PatternMask,
    map: &mut HashMap<String, Vec<usize>>,
) -> bool {
    if literals.is_empty() {
        return false;
    }
    required.set(index);
    for &literal in literals {
        let key = if lowercase {
            literal.to_ascii_lowercase()
        } else {
            literal.to_string()
        };
        map.entry(key).or_default().push(index);
    }
    true
}

fn build_group(map: HashMap<String, Vec<usize>>, ignore_case: bool) -> Option<AutomatonGroup> {
    if map.is_empty() {
        return None;
    }
    let mut entries: Vec<(String, Vec<usize>)> = map.into_iter().collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let literals: Vec<String> = entries.iter().map(|(lit, _)| lit.clone()).collect();
    let targets: Vec<Vec<usize>> = entries.into_iter().map(|(_, ids)| ids).collect();
    let target_count = targets
        .iter()
        .flatten()
        .copied()
        .collect::<HashSet<_>>()
        .len();
    let ac = AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::DFA))
        .match_kind(MatchKind::Standard)
        .ascii_case_insensitive(ignore_case)
        .build(literals)
        .expect("literal Aho-Corasick automaton always builds");
    Some(AutomatonGroup {
        ac,
        targets,
        target_count,
    })
}

fn mark_group_hits(
    group: &AutomatonGroup,
    text: &str,
    pattern_count: usize,
    out: &mut PatternMask,
) {
    let mut seen = PatternMask::new(pattern_count);
    let mut remaining = group.target_count;
    // Always use overlapping iteration so cross-boundary pairs like `aws` + `spaces` both fire.
    for found in group.ac.find_overlapping_iter(text) {
        for &target in &group.targets[found.pattern().as_usize()] {
            if seen.set(target) {
                out.set(target);
                remaining -= 1;
            }
        }
        if remaining == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests;
