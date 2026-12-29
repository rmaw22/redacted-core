//! Unit tests for the single-pass Aho-Corasick pattern prefilter.

use super::{PatternPrefilter, PrefilterSpec};

fn spec<'a>(exact: &'a [&'a str], icase: &'a [&'a str]) -> PrefilterSpec<'a> {
    PrefilterSpec {
        prefilters: exact,
        prefilters_ignore_case: icase,
    }
}

fn active_vec(prefilter: &PatternPrefilter, count: usize, text: &str) -> Vec<bool> {
    let mask = prefilter.active_patterns(text);
    (0..count).map(|i| mask.get(i)).collect()
}

#[test]
fn overlapping_literals_activate_every_matching_pattern() {
    let specs = [
        spec(&["sk-"], &[]),
        spec(&["sk-ant-"], &[]),
        spec(&["sk-or-v1-"], &[]),
    ];
    let prefilter = PatternPrefilter::build(&specs);
    assert_eq!(
        active_vec(&prefilter, 3, "token sk-ant-abc"),
        vec![true, true, false]
    );
    assert_eq!(
        active_vec(&prefilter, 3, "token sk-or-v1-xyz"),
        vec![true, false, true]
    );
    assert_eq!(
        active_vec(&prefilter, 3, "token sk-1234"),
        vec![true, false, false]
    );
    assert_eq!(
        active_vec(&prefilter, 3, "clean text"),
        vec![false, false, false]
    );
}

#[test]
fn ascii_case_insensitive_literals_match_without_lowercasing_input() {
    let specs = [spec(&[], &["aws"]), spec(&[], &["password"])];
    let prefilter = PatternPrefilter::build(&specs);
    assert_eq!(active_vec(&prefilter, 2, "AWS_SECRET"), vec![true, false]);
    assert_eq!(active_vec(&prefilter, 2, "Password=x"), vec![false, true]);
    assert_eq!(active_vec(&prefilter, 2, "hello world"), vec![false, false]);
}

#[test]
fn unfiltered_patterns_always_run_and_combined_filters_require_both() {
    let specs = [spec(&[], &[]), spec(&["AKIA"], &["secret"])];
    let prefilter = PatternPrefilter::build(&specs);
    assert_eq!(active_vec(&prefilter, 2, "clean"), vec![true, false]);
    assert_eq!(active_vec(&prefilter, 2, "AKIA only"), vec![true, false]);
    assert_eq!(active_vec(&prefilter, 2, "SECRET only"), vec![true, false]);
    assert_eq!(
        active_vec(&prefilter, 2, "AKIA and Secret"),
        vec![true, true]
    );
}

#[test]
fn cross_boundary_overlaps_activate_both_patterns() {
    let icase_specs = [spec(&[], &["aws"]), spec(&[], &["spaces"])];
    let icase_prefilter = PatternPrefilter::build(&icase_specs);
    assert_eq!(
        active_vec(&icase_prefilter, 2, "awspaces"),
        vec![true, true]
    );

    let exact_specs = [spec(&["AC"], &[]), spec(&["CCIPAT_"], &[])];
    let exact_prefilter = PatternPrefilter::build(&exact_specs);
    assert_eq!(
        active_vec(&exact_prefilter, 2, "ACCIPAT_"),
        vec![true, true]
    );
}
