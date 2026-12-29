//! Unit tests for the zero-dependency built-in `engine.yml` parser.

use super::parse;
use crate::scrub::BUILTIN_ENGINE_YML;

#[test]
fn parses_builtin_engine_yml_completely() {
    let engine = parse(BUILTIN_ENGINE_YML).unwrap();
    assert_eq!(engine.value_safe_char, r#"[^\s\[\]()@,;"'`{}<>\\]"#);
    assert_eq!(engine.allow_values.len(), 10);
    assert_eq!(engine.allow_values[0], "^(toolu|msg|req)_[A-Za-z0-9_]+$");

    let aws = engine
        .patterns
        .iter()
        .find(|p| p.name == "aws_access_key")
        .unwrap();
    assert_eq!(aws.regex, "A(?:KIA|SIA)[0-9A-Z]{16}");
    assert_eq!(aws.prefilters, vec!["AKIA", "ASIA"]);
    assert!(!aws.includes_key);
    assert!(!aws.opt_in);
    assert!(aws.hint);

    let gcp = engine
        .patterns
        .iter()
        .find(|p| p.name == "gcp_sa_private_key")
        .unwrap();
    assert_eq!(gcp.prefilters, vec![r#""private_key""#]);
    assert!(gcp.includes_key);

    let ssn = engine.patterns.iter().find(|p| p.name == "us_ssn").unwrap();
    assert!(ssn.opt_in);
    assert!(!ssn.hint);
}

#[test]
fn supports_single_double_bare_scalars_and_block_or_flow_lists() {
    let yaml = r#"
# comment line
value_safe_char: '[^''\s]'
allow_values:
  - "foo\"bar\\baz\n"
  - bare_value # inline comment
patterns:
  - name: flow_example
    regex: 'a,b'
    prefilters: ['x,y', "z\"w"]
    includes_key: true
  - name: block_example
    regex: 'abc'
    prefilters_ignore_case:
      - 'one'
      - 'two'
    opt_in: true
    hint: false
"#;
    let engine = parse(yaml).unwrap();
    assert_eq!(engine.value_safe_char, r"[^'\s]");
    assert_eq!(engine.allow_values, vec!["foo\"bar\\baz\n", "bare_value"]);
    assert_eq!(engine.patterns.len(), 2);
    assert_eq!(engine.patterns[0].prefilters, vec!["x,y", "z\"w"]);
    assert!(engine.patterns[0].includes_key);
    assert!(engine.patterns[0].hint);
    assert_eq!(
        engine.patterns[1].prefilters_ignore_case,
        vec!["one", "two"]
    );
    assert!(engine.patterns[1].opt_in);
    assert!(!engine.patterns[1].hint);
}

#[test]
fn rejects_unknown_keys_and_malformed_syntax_with_line_numbers() {
    let bad_top = "unknown_key: 'x'\n";
    assert!(parse(bad_top).unwrap_err().contains("line 1"));

    let bad_field = "value_safe_char: 'x'\npatterns:\n  - name: a\n    bogus: true\n";
    assert!(parse(bad_field).unwrap_err().contains("line 4"));

    let bad_bool =
        "value_safe_char: 'x'\npatterns:\n  - name: a\n    regex: 'b'\n    opt_in: maybe\n";
    assert!(parse(bad_bool).unwrap_err().contains("line 5"));

    let unclosed = "value_safe_char: 'unterminated\n";
    assert!(parse(unclosed).unwrap_err().contains("line 1"));

    let missing_regex = "value_safe_char: 'x'\npatterns:\n  - name: a\n";
    assert!(parse(missing_regex).is_err());
}
