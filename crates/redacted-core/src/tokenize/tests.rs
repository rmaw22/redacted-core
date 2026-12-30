//! Unit tests for the lock-free `tokenize` module.

use super::{StreamRehydrator, TOKEN_PREFIX, TokenVault, rehydrate_with_map};
use crate::config::{Config, EngineConfig, LearnedSecret};
use crate::fake_secrets;
use crate::scrub::{Scrubber, learn};

fn scrubber_with_learned(entries: Vec<LearnedSecret>) -> Scrubber {
    let cfg = Config {
        learned: entries,
        ..Default::default()
    };
    Scrubber::new(&cfg, &EngineConfig::default()).unwrap()
}

#[test]
fn assigns_deterministic_tokens_and_normalizes_pattern_names() {
    let mut vault = TokenVault::new();
    let t1 = vault.token_for("aws_access_key", "secret_one");
    let t2 = vault.token_for("aws_access_key", "secret_two");
    let t3 = vault.token_for("aws_access_key", "secret_one");
    assert_eq!(t1, "__REDACTED_AWS_ACCESS_KEY_1__");
    assert_eq!(t2, "__REDACTED_AWS_ACCESS_KEY_2__");
    assert_eq!(t3, t1);
    assert_eq!(vault.len(), 2);
    assert!(!vault.is_empty());

    let norm = vault.token_for("custom--key.v1", "val");
    assert_eq!(norm, format!("{TOKEN_PREFIX}CUSTOM_KEY_V1_1__"));
}

#[test]
fn tokenize_works_end_to_end_and_is_idempotent_on_echoed_tokens() {
    let aws = fake_secrets::aws_access_key();
    let learned_val = format!("tok_{}", fake_secrets::alnum(16));
    let scrubber = scrubber_with_learned(vec![learn("CUSTOM_TOKEN", &learned_val).unwrap()]);
    let mut vault = TokenVault::new();

    let turn1 = format!("aws={aws} DB_PASSWORD=Tr0ub4dor-99 custom={learned_val}");
    let r1 = vault.tokenize(&scrubber, &turn1);
    assert_eq!(r1.count, 3);
    assert!(!r1.text.contains(&aws));
    assert!(!r1.text.contains("Tr0ub4dor-99"));
    assert!(!r1.text.contains(&learned_val));
    assert!(
        r1.text
            .contains("DB_PASSWORD=__REDACTED_PASSWORD_ASSIGNMENT_1__")
    );
    assert_eq!(vault.rehydrate(&r1.text), turn1);

    // Echoing tokens back on turn 2 must not double-tokenize or recount them.
    let turn2 = format!("repeat {}", r1.text);
    let r2 = vault.tokenize(&scrubber, &turn2);
    assert_eq!(r2.count, 0);
    assert_eq!(r2.text, turn2);
    assert!(r2.findings.is_empty());
}

#[test]
fn rehydrate_restores_special_chars_and_leaves_unknown_lookalikes() {
    let mut vault = TokenVault::new();
    let secret = "line1\"quoted\\slash\nline2";
    let tok = vault.token_for("custom", secret);
    let mixed = format!("got {tok} and __REDACTED_OTHER_9__");
    assert_eq!(
        rehydrate_with_map(&mixed, vault.tokens()),
        format!("got {secret} and __REDACTED_OTHER_9__")
    );
}

#[test]
fn stream_rehydrator_handles_splits_utf8_and_false_alarm_prefixes() {
    let mut vault = TokenVault::new();
    let tok = vault.token_for("aws_access_key", "AKIA_FAKE_KEY");
    let mut stream: StreamRehydrator = vault.stream_rehydrator();

    assert_eq!(
        format!("{}{}", stream.push(&format!("ok {tok}!")), stream.flush()),
        "ok AKIA_FAKE_KEY!"
    );

    let mut out = String::new();
    out.push_str(&stream.push("halo 🔑 __RED"));
    assert_eq!(out, "halo 🔑 ");
    out.push_str(&stream.push("ACTED_AWS_"));
    assert_eq!(out, "halo 🔑 ");
    out.push_str(&stream.push("ACCESS_KEY_1__ é"));
    out.push_str(&stream.flush());
    assert_eq!(out, "halo 🔑 AKIA_FAKE_KEY é");

    assert_eq!(stream.push("end __RED"), "end ");
    assert!(stream.has_pending());
    assert_eq!(stream.flush(), "__RED");
    assert!(!stream.has_pending());
}
