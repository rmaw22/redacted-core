//! Unit tests for the transcript audit.

use super::*;
use redacted_core::config::{Config, EngineConfig, PiiConfig};
use redacted_core::fake_secrets;
use serde_json::json;

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("redacted-audit-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(root: &Path, file: &str, text: &str) {
    let path = root.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn jsonl(records: &[Value]) -> String {
    records.iter().map(|record| format!("{record}\n")).collect()
}

fn audit_with(root: &Path, config: &Config) -> Report {
    let scrubber = Scrubber::new(config, &EngineConfig::default()).unwrap();
    let mut unreadable = Vec::new();
    let files = transcript_files(root, &mut unreadable);
    assert!(unreadable.is_empty());
    scan_files(root, &files, &scrubber).unwrap()
}

fn audit(root: &Path) -> Report {
    audit_with(root, &Config::default())
}

fn only_leak(report: &Report) -> &Leak {
    assert_eq!(report.leaks.len(), 1, "{:?}", report.leaks);
    report.leaks.values().next().unwrap()
}

fn names(set: &BTreeSet<String>) -> Vec<&str> {
    set.iter().map(String::as_str).collect()
}

fn token() -> String {
    format!(
        "ghp_{}",
        fake_secrets::base64url(36).replace(['-', '_'], "a")
    )
}

fn prompt(text: &str, timestamp: &str) -> Value {
    json!({"type": "user", "cwd": "/work/app", "timestamp": timestamp,
        "message": {"role": "user", "content": text}})
}

#[test]
fn one_secret_in_many_places_is_one_leak() {
    let root = temp_root("merge");
    let token = token();
    let call = json!({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "env"}}]}});
    let result = json!({"type": "user", "cwd": "/work/app", "timestamp": "2026-12-14T08:00:00Z",
        "message": {"content": [{"type": "tool_result", "tool_use_id": "t1", "content": token}]},
        "toolUseResult": {"stdout": token}});
    write(&root, "-work-app/s1.jsonl", &jsonl(&[call, result]));
    let early = prompt(&format!("use {token} please"), "2026-12-12T08:00:00Z");
    write(&root, "-work-app/s2.jsonl", &jsonl(&[early]));

    let report = audit(&root);
    assert_eq!(report.files, 2);
    let leak = only_leak(&report);
    assert_eq!(names(&leak.sources), ["Bash output", "prompt"]);
    assert_eq!(names(&leak.projects), ["/work/app"]);
    assert_eq!(leak.sessions.len(), 2);
    assert_eq!(day(&leak.first_seen), "2026-12-12");
    assert_eq!(day(&leak.last_seen), "2026-12-14");
    assert!(leak.latest.ends_with("s1.jsonl:2"), "{}", leak.latest);
}

#[test]
fn subagent_and_saved_output_belong_to_their_session() {
    let root = temp_root("nested");
    let token = token();
    write(&root, "p/s1.jsonl", &jsonl(&[prompt(&token, "")]));
    write(
        &root,
        "p/s1/subagents/agent-a.jsonl",
        &jsonl(&[prompt(&token, "")]),
    );
    write(&root, "p/s1/tool-results/x.txt", &token);
    write(&root, "p/s1/notes.txt", &fake_secrets::base64url(9));

    let report = audit(&root);
    assert_eq!(report.files, 3, "a .txt outside tool-results is not read");
    let leak = only_leak(&report);
    assert_eq!(names(&leak.sessions), ["p/s1"]);
    assert!(leak.sources.contains("saved tool output"));
}

#[test]
fn bang_command_output_is_named() {
    let root = temp_root("bang");
    let text = format!("<bash-stdout>{}</bash-stdout>", token());
    write(&root, "p/s.jsonl", &jsonl(&[prompt(&text, "")]));
    assert_eq!(names(&only_leak(&audit(&root)).sources), ["! command"]);
}

#[test]
fn a_cut_off_line_is_still_scanned() {
    let root = temp_root("cut");
    write(&root, "p/s.jsonl", &format!("{{\"text\":\"{} and", token()));
    only_leak(&audit(&root));
}

#[test]
fn image_data_and_signatures_are_skipped() {
    let root = temp_root("skip");
    let record = json!({"type": "assistant", "message": {"content": [
        {"type": "thinking", "thinking": "", "signature": token()},
        {"type": "image", "source": {"type": "base64", "data": token()}}]}});
    // The Read tool's own shape, and an MCP image block.
    let read = json!({"type": "user", "toolUseResult":
        {"type": "image", "file": {"type": "image/png", "base64": token()}}});
    let mcp = json!({"type": "user", "toolUseResult":
        [{"type": "image", "mimeType": "image/png", "data": token()}]});
    write(&root, "p/s.jsonl", &jsonl(&[record, read, mcp]));
    assert!(audit(&root).leaks.is_empty());
}

#[test]
fn report_never_holds_the_value_or_control_characters() {
    let root = temp_root("render");
    let token = token();
    let mut record = prompt(&token, "2026-12-12T08:00:00Z");
    record["cwd"] = json!("/work/\u{1b}[31mapp");
    write(&root, "p/s.jsonl", &jsonl(&[record]));

    let out = render(&audit(&root), &root, &root);
    assert!(!out.contains(&token), "{out}");
    assert!(!out.contains('\u{1b}'), "{out}");
    let hint = &token[token.len() - 4..];
    let head = format!("Scanned 1 file in ~/\n\n1 secret found:\n\ngithub_token  ...{hint}\n");
    assert!(out.starts_with(&head), "{out}");
    assert!(out.contains("  latest   ~/p/s.jsonl:1\n"), "{out}");
}

#[test]
fn a_row_whose_marker_has_no_hint_shows_none() {
    let root = temp_root("no-hint");
    let text = "Nama: Budi Santoso Wijaya";
    write(&root, "p/s.jsonl", &jsonl(&[prompt(text, "")]));
    let config = Config {
        pii: PiiConfig {
            person_name: true,
            ..PiiConfig::default()
        },
        ..Config::default()
    };
    assert_eq!(only_leak(&audit_with(&root, &config)).hint, None);
}

#[test]
fn missing_and_clean_transcripts_are_told_apart() {
    let root = temp_root("empty");
    let missing = root.join("none");
    let out = render(&audit(&missing), &missing, &root);
    assert_eq!(out, "No Claude Code transcripts in ~/none.\n");
    write(&root, "p/s.jsonl", &jsonl(&[prompt("hello there", "")]));
    let out = render(&audit(&root), &root, &root);
    assert!(out.ends_with("\n\nNo secrets found.\n"), "{out}");
}
