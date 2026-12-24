//! End-to-end checks of the binary: raw-text mode, payload mode, config, stats.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Built at runtime so no secret-shaped literal sits in the source.
fn fake_aws_access_key() -> String {
    format!("AKIA{}", "Q7".repeat(8))
}

fn sandbox(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("redacted-cli-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("home/.config/redacted")).unwrap();
    fs::create_dir_all(dir.join("proj")).unwrap();
    dir
}

fn run_redacted(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_redacted"))
        .args(args)
        .current_dir(dir.join("proj"))
        .env("HOME", dir.join("home"))
        .env_remove("CLAUDE_CONFIG_DIR")
        .env("REDACTED_STATS_FILE", dir.join("stats.jsonl"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A test that makes the child exit early (e.g. a parse error) closes its stdin
    // before we finish writing; a BrokenPipe here is expected, not a failure.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn raw_mode_scrubs_text_and_reports_on_stderr() {
    let dir = sandbox("raw");
    let output = run_redacted(
        &dir,
        &["scrub"],
        &format!("key {}\n", fake_aws_access_key()),
    );
    assert!(output.status.success());
    assert_eq!(stdout(&output), "key [REDACTED:aws_access_key ...Q7Q7]\n");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "[redacted] 1 secret(s) scrubbed\n"
    );
    assert!(
        !dir.join("stats.jsonl").exists(),
        "raw mode is manual testing, not a hook run"
    );
}

#[test]
fn raw_mode_passes_clean_text_through_unchanged() {
    let dir = sandbox("clean");
    let input = "{\"SID\"=>\"not json\"}\nplain\r\n";
    let output = run_redacted(&dir, &["scrub"], input);
    assert!(output.status.success());
    assert_eq!(stdout(&output), input);
    assert!(output.stderr.is_empty());
}

#[test]
fn payload_mode_blocks_and_records_stats() {
    let dir = sandbox("payload");
    let payload = format!(
        r#"{{"tool_name":"Bash","tool_response":{{"stdout":"k {}","stderr":""}}}}"#,
        fake_aws_access_key()
    );
    let output = run_redacted(&dir, &["scrub"], &payload);
    assert!(output.status.success());
    assert!(stdout(&output).contains(
        r#""updatedToolOutput":{"stderr":"","stdout":"k [REDACTED:aws_access_key ...Q7Q7]"}"#
    ));
    let stats = fs::read_to_string(dir.join("stats.jsonl")).unwrap();
    assert!(stats.ends_with("\"tool\":\"Bash\",\"by\":{\"aws_access_key\":1}}\n"));

    let output = run_redacted(&dir, &["stats"], "");
    assert_eq!(
        stdout(&output),
        "Redactions: 1 across 1 hook runs\n\nBy pattern:\n  aws_access_key         1\n"
    );
}

#[test]
fn clean_payload_prints_nothing_so_the_original_output_stands() {
    let dir = sandbox("payload-clean");
    let output = run_redacted(
        &dir,
        &["scrub"],
        r#"{"tool_name":"Read","tool_response":"fine"}"#,
    );
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn ignore_internal_tools_from_the_payload_cwd_skips_non_bash() {
    let dir = sandbox("ignore");
    fs::write(
        dir.join("proj/.redacted.yaml"),
        "ignore_internal_tools: true\n",
    )
    .unwrap();
    let cwd = dir.join("proj");
    let payload = format!(
        r#"{{"cwd":{:?},"tool_name":"Read","tool_response":"k {}"}}"#,
        cwd.to_str().unwrap(),
        fake_aws_access_key()
    );
    assert!(run_redacted(&dir, &["scrub"], &payload).stdout.is_empty());
}

#[test]
fn an_empty_or_missing_payload_cwd_never_reads_the_process_cwd_config() {
    // The process runs in proj/, so a cwd read as "" would find this file.
    let dir = sandbox("no-cwd");
    fs::write(
        dir.join("proj/.redacted.yaml"),
        "ignore_internal_tools: true\n",
    )
    .unwrap();
    for cwd in [r#""cwd":"","#, ""] {
        let payload = format!(
            r#"{{{cwd}"tool_name":"Read","tool_response":"k {}"}}"#,
            fake_aws_access_key()
        );
        let out = stdout(&run_redacted(&dir, &["scrub"], &payload));
        assert!(out.contains("[REDACTED:aws_access_key"), "{cwd}: {out}");
    }
}

#[test]
fn ignore_internal_tools_never_skips_a_missing_or_bad_tool_name() {
    let dir = sandbox("ignore-bad");
    fs::write(
        dir.join("home/.config/redacted/config.yaml"),
        "ignore_internal_tools: true\n",
    )
    .unwrap();
    let bad = format!(
        r#"{{"tool_name":5,"tool_response":"k {}"}}"#,
        fake_aws_access_key()
    );
    assert!(stdout(&run_redacted(&dir, &["scrub"], &bad)).contains("tool output withheld"));

    let missing = format!(r#"{{"tool_response":"k {}"}}"#, fake_aws_access_key());
    let out = stdout(&run_redacted(&dir, &["scrub"], &missing));
    assert!(out.contains("[REDACTED:aws_access_key"), "{out}");
    assert!(!out.contains(&fake_aws_access_key()));
}

#[test]
fn bad_user_regex_fails_closed() {
    let dir = sandbox("badregex");
    fs::write(
        dir.join("home/.config/redacted/engine.yml"),
        "patterns: [{name: bad, regex: '('}]\n",
    )
    .unwrap();
    let output = run_redacted(
        &dir,
        &["scrub"],
        r#"{"tool_name":"Read","tool_response":"anything"}"#,
    );
    assert!(
        stdout(&output).contains("tool output withheld"),
        "{}",
        stdout(&output)
    );

    let output = run_redacted(&dir, &["scrub"], "anything");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn deeply_nested_payload_is_withheld_not_treated_as_text() {
    let dir = sandbox("deep");
    let payload = format!(
        r#"{{"tool_name":"Read","tool_response":{}"k {}"{}}}"#,
        "[".repeat(200),
        fake_aws_access_key(),
        "]".repeat(200)
    );
    assert!(stdout(&run_redacted(&dir, &["scrub"], &payload)).contains("tool output withheld"));
}

#[test]
fn version_flag_prints_the_cargo_version() {
    let dir = sandbox("version");
    let output = run_redacted(&dir, &["--version"], "");
    // release.yml checks the tag against Cargo.toml; this checks the binary against it.
    let expected = format!("redacted version {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(stdout(&output), expected);
}

#[test]
fn verify_reports_checks_and_fails_without_a_hook() {
    let dir = sandbox("verify");
    // A PostToolUse that is not a list holds no hooks; it is not a JSON error.
    let settings = dir.join("home/.claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(&settings, r#"{"hooks":{"PostToolUse":{}}}"#).unwrap();
    let output = run_redacted(&dir, &["verify"], "");
    let out = stdout(&output);
    assert!(!output.status.success());
    let no_hooks = format!(
        "[FAIL] global hook - no PostToolUse hooks in {}, run: redacted init",
        settings.display()
    );
    for line in [
        no_hooks.as_str(),
        "[PASS] binary - ",
        "[FAIL] hook registered",
        "[PASS] config files - none found (using built-in defaults)",
        "[PASS] patterns load - all patterns compiled",
        "[PASS] test scrub - caught 1 secret(s) in test input",
        "[PASS] learned secrets - config version 1, 0 learned, heuristic disabled",
        "[WARN] protection - vendor signatures only, no learned secrets, heuristic off; run `redacted init --env PATH` to learn yours",
        "[FAIL] monitor hook - no PreToolUse Monitor entry in either settings file, run: redacted init",
        "5 passed, 4 failed",
    ] {
        assert!(out.contains(line), "missing {line:?} in:\n{out}");
    }
}

#[test]
fn verify_summary_says_check_s_failed_in_plain_words() {
    let dir = sandbox("verify-summary");
    let output = run_redacted(&dir, &["verify"], "");
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(err.contains("4 check(s) failed"), "{err}");
}

#[test]
fn verify_reports_learned_config_and_warns_on_project_hashes() {
    let dir = sandbox("verify-learned");
    fs::write(
        dir.join("home/.config/redacted/config.yaml"),
        "version: 2\nlearned: [{name: a, sha256: ab, len: 9}, {name: b, sha256: cd, len: 9}]\nheuristic: {enabled: true}\n",
    )
    .unwrap();
    fs::write(
        dir.join("proj/.redacted.yaml"),
        "learned: [{name: c, sha256: ef, len: 9}]\n",
    )
    .unwrap();
    let out = stdout(&run_redacted(&dir, &["verify"], ""));
    assert!(!out.contains("[WARN] protection"), "{out}");
    assert!(
        !out.contains("learned shapes"),
        "no shape, no warning:\n{out}"
    );
    for line in [
        "[PASS] learned secrets - config version 2, 2 learned, heuristic enabled",
        "[WARN] project learned - .redacted.yaml has 1 learned entry, ignored: learned secrets belong in ~/.config/redacted/config.yaml",
    ] {
        assert!(out.contains(line), "missing {line:?} in:\n{out}");
    }
}

#[test]
fn verify_warns_on_a_stored_shape_and_keeps_it() {
    let dir = sandbox("verify-shape");
    let config = r#"version: 2
learned: [{name: a, sha256: ab, len: 9}, {name: db_pass, sha256: cd, len: 17, shape: '\bKopi\-Susu\-[a-z0-9-]{3,11}\b'}]
"#;
    let path = dir.join("home/.config/redacted/config.yaml");
    fs::write(&path, config).unwrap();
    let output = run_redacted(&dir, &["verify"], "");
    let out = stdout(&output);
    let line = "[WARN] learned shapes - db_pass: shape keeps the start of the value in plain text; fine if ticked under Also catch rotated keys, otherwise delete the shape: line in ~/.config/redacted/config.yaml";
    assert!(out.contains(line), "missing {line:?} in:\n{out}");
    assert!(
        out.contains("2 learned"),
        "an old config still loads:\n{out}"
    );
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        config,
        "never removed for the user"
    );
}

#[test]
fn init_refuses_without_a_terminal_and_writes_nothing() {
    let dir = sandbox("init-notty");
    fs::write(dir.join("proj/.env"), "A=1\n").unwrap();
    let output = run_redacted(&dir, &["init", "--env", ".env", "--local"], "");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "init needs an interactive terminal\n"
    );
    assert!(!dir.join("home/.config/redacted/config.yaml").exists());
    assert!(!dir.join("proj/.claude").exists());
}

#[test]
fn verify_passes_with_a_registered_hook() {
    let dir = sandbox("verify-ok");
    let bin = env!("CARGO_BIN_EXE_redacted");
    fs::create_dir_all(dir.join("home/.claude")).unwrap();
    fs::write(
        dir.join("home/.claude/settings.json"),
        format!(
            r#"{{"hooks":{{"PostToolUse":[{{"matcher":"","hooks":[{{"type":"command","command":"{bin} scrub"}}]}}],"PreToolUse":[{{"matcher":"Monitor","hooks":[{{"type":"command","command":"{bin} scrub"}}]}}]}}}}"#
        ),
    )
    .unwrap();
    let output = run_redacted(&dir, &["verify"], "");
    let out = stdout(&output);
    assert!(output.status.success(), "{out}");
    assert!(
        out.contains("[PASS] global hook") && out.contains("[SKIP] local hook"),
        "{out}"
    );
    assert!(out.contains("[PASS] monitor hook"), "{out}");
}

#[test]
fn verify_fails_a_post_tool_use_only_install_so_a_1_1_user_reruns_init_for_monitor() {
    let dir = sandbox("verify-no-monitor");
    let bin = env!("CARGO_BIN_EXE_redacted");
    fs::create_dir_all(dir.join("home/.claude")).unwrap();
    fs::write(
        dir.join("home/.claude/settings.json"),
        format!(r#"{{"hooks":{{"PostToolUse":[{{"hooks":[{{"type":"command","command":"{bin} scrub"}}]}}]}}}}"#),
    )
    .unwrap();
    let output = run_redacted(&dir, &["verify"], "");
    let out = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("[PASS] global hook"), "{out}");
    assert!(
        out.contains("[FAIL] monitor hook - no PreToolUse Monitor entry in either settings file, run: redacted init"),
        "{out}"
    );
}

#[test]
fn a_monitor_pre_tool_use_payload_gets_a_command_whose_output_comes_back_scrubbed() {
    let dir = sandbox("monitor");
    // A space and a quote in the project path must survive the shell quoting.
    let project = dir.join("bob's proj");
    fs::create_dir_all(&project).unwrap();
    let key = fake_aws_access_key();
    // A trailing comment or a heredoc terminator must not swallow the closing `)`.
    for command in [
        format!("echo k {key} >&2 # note"),
        format!("cat <<EOF\nk {key}\nEOF"),
    ] {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Monitor",
            "cwd": project.to_str().unwrap(),
            "tool_input": {"command": command, "description": "keys", "timeout_ms": 40000},
        });
        let output = run_redacted(&dir, &["scrub"], &payload.to_string());
        assert!(output.status.success());
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let decision = &response["hookSpecificOutput"];
        assert!(decision.get("permissionDecision").is_none(), "{command}");
        assert_eq!(decision["updatedInput"]["description"], "keys");

        // Run the rewritten command as Monitor would: stderr included, secret scrubbed.
        let monitored = Command::new("sh")
            .arg("-c")
            .arg(decision["updatedInput"]["command"].as_str().unwrap())
            .env("HOME", dir.join("home"))
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&monitored.stdout),
            "k [REDACTED:aws_access_key ...Q7Q7]\n",
            "{command}"
        );
        assert!(monitored.stderr.is_empty(), "{command}");
    }
}

#[test]
fn uninstall_removes_both_scopes_keeps_config_and_is_idempotent() {
    let dir = sandbox("uninstall");
    let ours = r#"{"hooks":[{"type":"command","command":"/opt/bin/redacted scrub"}]}"#;
    let other = r#"{"hooks":[{"type":"command","command":"/opt/bin/other-hook"}]}"#;
    let global = dir.join("home/.claude/settings.json");
    let local = dir.join("proj/.claude/settings.local.json");
    for (path, entries) in [
        (&global, format!("{ours},{other}")),
        (&local, ours.to_string()),
    ] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            format!(r#"{{"hooks":{{"PostToolUse":[{entries}]}}}}"#),
        )
        .unwrap();
    }
    let config = dir.join("home/.config/redacted/config.yaml");
    fs::write(&config, "version: 2\n").unwrap();
    // current_dir() is canonical (/private/var on macOS).
    let local_shown = local
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("settings.local.json");

    let output = run_redacted(&dir, &["uninstall"], "");
    let out = stdout(&output);
    assert!(output.status.success(), "{out}");
    for line in [
        format!("Removed redacted hook from {}", global.display()),
        format!("Removed redacted hook from {}", local_shown.display()),
        format!("Config kept at {}", config.display()),
    ] {
        assert!(out.contains(&line), "missing {line:?} in:\n{out}");
    }
    assert!(fs::read_to_string(&global).unwrap().contains("other-hook"));
    assert!(config.exists());

    let out = stdout(&run_redacted(&dir, &["uninstall"], ""));
    assert!(out.contains("No redacted hooks found."), "{out}");
}

#[test]
fn uninstall_local_leaves_the_global_hook() {
    let dir = sandbox("uninstall-local");
    let settings = r#"{"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"/opt/bin/redacted scrub"}]}]}}"#;
    let global = dir.join("home/.claude/settings.json");
    let local = dir.join("proj/.claude/settings.local.json");
    for path in [&global, &local] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, settings).unwrap();
    }
    let output = run_redacted(&dir, &["uninstall", "--local"], "");
    assert!(output.status.success());
    assert_eq!(fs::read_to_string(&global).unwrap(), settings);
    assert!(
        !fs::read_to_string(&local)
            .unwrap()
            .contains("redacted scrub")
    );
}

const PRE_V2_NOTICE: &str = "[redacted] config is v1: run `redacted init` to learn your secrets.";

fn hook_output(dir: &Path, session: &str, stdout_text: &str) -> serde_json::Value {
    let payload = serde_json::json!({
        "session_id": session,
        "tool_name": "Bash",
        "tool_response": {"stdout": stdout_text, "stderr": ""},
    });
    let output = run_redacted(dir, &["scrub"], &payload.to_string());
    serde_json::from_slice(&output.stdout).unwrap_or(serde_json::Value::Null)
}

fn reason(response: &serde_json::Value) -> &str {
    response["reason"].as_str().unwrap_or("")
}

#[test]
fn v1_config_notice_rides_the_reason_once_per_session() {
    let dir = sandbox("v1-notice");
    fs::write(
        dir.join("home/.config/redacted/config.yaml"),
        "whitelist: [jwt]\nallow: [FOO]\n",
    )
    .unwrap();
    let hit = format!("k {}", fake_aws_access_key());

    // A clean call must not use up the session's one notice.
    assert!(hook_output(&dir, "s1", "clean").is_null());
    let first = hook_output(&dir, "s1", &hit);
    assert!(
        reason(&first).starts_with(&format!("{PRE_V2_NOTICE}\n[redacted] 1 secret(s)")),
        "{first}"
    );
    let updated = first["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
        .as_str()
        .unwrap();
    assert!(!updated.contains("config is v1"), "{updated}");

    let second = hook_output(&dir, "s1", &hit);
    assert!(
        reason(&second).starts_with("[redacted] 1 secret(s)"),
        "{second}"
    );
    assert!(reason(&hook_output(&dir, "s2", &hit)).starts_with(PRE_V2_NOTICE));
}

#[test]
fn an_empty_home_never_reads_config_under_the_working_directory() {
    // HOME="" once turned ~/.config/redacted/config.yaml into a path under the cwd.
    let dir = sandbox("no-home");
    fs::create_dir_all(dir.join("proj/.config/redacted")).unwrap();
    fs::write(
        dir.join("proj/.config/redacted/config.yaml"),
        "allow: [FOO]\n",
    )
    .unwrap();
    let payload = serde_json::json!({
        "tool_name": "Bash",
        "tool_response": {"stdout": format!("k {}", fake_aws_access_key()), "stderr": ""},
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_redacted"))
        .arg("scrub")
        .current_dir(dir.join("proj"))
        .env("HOME", "")
        .env("REDACTED_STATS_FILE", dir.join("stats.jsonl"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload.to_string().as_bytes()).unwrap();
    drop(stdin);
    let out: serde_json::Value =
        serde_json::from_slice(&child.wait_with_output().unwrap().stdout).unwrap();
    assert!(reason(&out).starts_with("[redacted] 1 secret(s)"), "{out}");
}

#[test]
fn v2_config_or_no_config_never_carries_the_notice() {
    let dir = sandbox("v2-notice");
    let hit = format!("k {}", fake_aws_access_key());
    let none = hook_output(&dir, "s1", &hit);
    assert!(
        reason(&none).starts_with("[redacted] 1 secret(s)"),
        "{none}"
    );

    fs::write(
        dir.join("home/.config/redacted/config.yaml"),
        "version: 2\n",
    )
    .unwrap();
    let v2 = hook_output(&dir, "s2", &hit);
    assert!(reason(&v2).starts_with("[redacted] 1 secret(s)"), "{v2}");
}

#[test]
fn the_global_pii_toggle_reaches_the_hook_so_addresses_leave_the_transcript() {
    // redacted.my.id is the author's domain, so the address reaches no one else.
    let address = format!("{}@redacted.my.id", "q7".repeat(4));
    let dir = sandbox("pii");
    let line = format!("mail sent to {address}");
    assert!(
        hook_output(&dir, "s1", &line).is_null(),
        "PII is off by default"
    );

    fs::write(
        dir.join("home/.config/redacted/config.yaml"),
        "version: 2\npii: {email: true}\n",
    )
    .unwrap();
    let response = hook_output(&dir, "s1", &line);
    assert_eq!(
        response["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
        "mail sent to [REDACTED:email ...y.id]"
    );
}

#[test]
fn stream_mode_prints_each_line_before_stdin_closes_so_a_tail_f_monitor_sees_it_live() {
    let dir = sandbox("stream");
    let mut child = Command::new(env!("CARGO_BIN_EXE_redacted"))
        .args(["scrub", "--stream"])
        .current_dir(dir.join("proj"))
        .env("HOME", dir.join("home"))
        .env("REDACTED_STATS_FILE", dir.join("stats.jsonl"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // stdin stays open until the line comes back: closing it would let a read-to-EOF pass.
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "key {}", fake_aws_access_key()).unwrap();
    let mut child_stdout = BufReader::new(child.stdout.take().unwrap());
    let (sender, receiver) = mpsc::channel();
    // A thread does the blocking read, so a regression fails in seconds instead of hanging.
    thread::spawn(move || {
        let mut line = String::new();
        let _ = child_stdout.read_line(&mut line);
        let _ = sender.send(line);
    });
    let Ok(first_line) = receiver.recv_timeout(Duration::from_secs(5)) else {
        let _ = child.kill();
        panic!("no line came back while stdin was still open");
    };
    assert_eq!(first_line, "key [REDACTED:aws_access_key ...Q7Q7]\n");

    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty(), "stream mode prints no count");
    assert!(
        !dir.join("stats.jsonl").exists(),
        "stream mode records no stats"
    );
}

#[test]
fn stream_mode_reads_the_project_engine_config_from_cwd_like_the_hook_does() {
    let dir = sandbox("stream-cwd");
    // Outside the process cwd, so only --cwd can find it.
    let project = dir.join("elsewhere");
    fs::create_dir_all(&project).unwrap();
    fs::write(
        project.join(".redacted.engine.yml"),
        "patterns: [{name: canary, regex: 'canary-[0-9]{6}'}]\n",
    )
    .unwrap();
    let line = "seen canary-424242\n";

    let without_cwd = run_redacted(&dir, &["scrub", "--stream"], line);
    assert_eq!(stdout(&without_cwd), line, "global config only by default");

    let with_cwd = run_redacted(
        &dir,
        &["scrub", "--stream", "--cwd", project.to_str().unwrap()],
        line,
    );
    assert!(with_cwd.status.success());
    let out = stdout(&with_cwd);
    assert!(out.contains("[REDACTED:canary"), "{out}");
    assert!(!out.contains("424242"));
}

/// Runs `redacted <args>` with `editor` as $EDITOR and no $VISUAL, so no test reaches a real vi.
fn run_config(dir: &Path, args: &[&str], editor: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_redacted"))
        .args(args)
        .current_dir(dir.join("proj"))
        .env("HOME", dir.join("home"))
        .env_remove("VISUAL")
        .env("EDITOR", editor)
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn config_opens_the_file_in_the_editor_keeps_it_owner_only_and_checks_it_before_the_next_hook_call()
{
    use std::os::unix::fs::PermissionsExt;
    let dir = sandbox("config-edit");
    // Appends a line, then loosens the mode the way an editor that saves through a new file does.
    let editor = dir.join("editor.sh");
    fs::write(
        &editor,
        "#!/bin/sh\necho 'version: 2' >> \"$1\"\nchmod 644 \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();

    let output = run_config(&dir, &["config", "--edit"], &editor);
    let out = stdout(&output);
    assert!(output.status.success(), "{out}");
    let config = dir.join("home/.config/redacted/config.yaml");
    assert_eq!(fs::read_to_string(&config).unwrap(), "version: 2\n");
    // The file holds hashes of the user's secrets.
    let mode = fs::metadata(&config).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(out.trim_end().ends_with("PASS"), "{out}");
}

#[test]
fn config_names_the_editor_it_could_not_start_so_the_user_can_fix_visual_or_editor() {
    let dir = sandbox("config-no-editor");
    let missing = dir.join("no-such-editor");
    let output = run_config(&dir, &["config", "--edit"], &missing);
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        err.starts_with(&format!(
            "config: cannot start editor {}",
            missing.display()
        )),
        "{err}"
    );
    assert_eq!(err.lines().count(), 1, "{err}");
}

#[cfg(unix)]
#[test]
fn config_reports_a_file_that_no_longer_parses_because_the_hook_would_silently_drop_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = sandbox("config-bad-yaml");
    let editor = dir.join("editor.sh");
    fs::write(&editor, "#!/bin/sh\necho 'learned: [' > \"$1\"\n").unwrap();
    fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();

    let output = run_config(&dir, &["config", "--edit"], &editor);
    let err = String::from_utf8_lossy(&output.stderr);
    let config = dir.join("home/.config/redacted/config.yaml");
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(
        err.starts_with(&format!("config: {}: ", config.display())),
        "{err}"
    );
    assert!(
        err.contains("line"),
        "a YAML parse message points at a line: {err}"
    );
    let mode = fs::metadata(&config).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn config_prints_the_global_file_as_written_so_the_user_can_read_it_without_an_editor() {
    let dir = sandbox("config-show");
    let text = "version: 2\n# my note\nheuristic: {enabled: true}\n";
    fs::write(dir.join("home/.config/redacted/config.yaml"), text).unwrap();
    let output = run_config(&dir, &["config"], Path::new("true"));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), text);
}

#[test]
fn config_without_a_file_points_the_user_at_init() {
    let dir = sandbox("config-show-missing");
    let output = run_config(&dir, &["config"], Path::new("true"));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "config: no file at {}; run redacted init\n",
            dir.join("home/.config/redacted/config.yaml").display()
        )
    );
}

/// A sandbox whose global config does not parse; returns the dir and the file.
fn sandbox_with_malformed_global_config(tag: &str) -> (PathBuf, PathBuf) {
    let dir = sandbox(tag);
    let config = dir.join("home/.config/redacted/config.yaml");
    fs::write(&config, "learned: [\n").unwrap();
    (dir, config)
}

#[test]
fn hook_mode_withholds_even_clean_output_when_the_config_does_not_parse_and_says_why() {
    // Defaults would drop the learned secrets without a word; withholding makes the user fix the file.
    let (dir, config) = sandbox_with_malformed_global_config("hook-bad-config");
    let payload = r#"{"tool_name":"Read","tool_response":"clean"}"#;
    // A serde message quotes the offending value, which may be a secret pasted in by mistake.
    fs::write(&config, "whitelist: quoted-config-value\n").unwrap();
    let output = run_redacted(&dir, &["scrub"], payload);
    assert!(output.status.success(), "hook mode never fails the hook");
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let notice = reason(&response);
    let fixed_line = format!(
        "[redacted] config file does not parse: {}; run redacted verify\n",
        config.display()
    );
    assert!(notice.starts_with(&fixed_line), "{notice}");
    assert!(
        !stdout(&output).contains("quoted-config-value"),
        "the model must not read the file's text: {notice}"
    );
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.starts_with(&format!("{}: ", config.display())) && err.contains("quoted-config-value"),
        "the full error goes to stderr for the user: {err}"
    );
    assert!(notice.contains("tool output withheld"), "{notice}");
    let updated = response["hookSpecificOutput"]["updatedToolOutput"].to_string();
    assert!(!updated.contains("clean"), "{updated}");
}

#[test]
fn raw_mode_exits_1_with_the_parse_error_so_nothing_is_scrubbed_on_defaults_that_drop_learned_secrets()
 {
    let (dir, config) = sandbox_with_malformed_global_config("raw-bad-config");
    let output = run_redacted(&dir, &["scrub"], "plain text\n");
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "nothing unscrubbed reaches stdout"
    );
    assert!(
        err.starts_with(&format!("scrub: {}: ", config.display())),
        "{err}"
    );
    assert!(err.contains("line"), "the serde message: {err}");
}

#[test]
fn stream_mode_exits_1_with_the_parse_error_so_nothing_is_scrubbed_on_defaults_that_drop_learned_secrets()
 {
    let (dir, config) = sandbox_with_malformed_global_config("stream-bad-config");
    let output = run_redacted(&dir, &["scrub", "--stream"], "plain text\n");
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "nothing unscrubbed reaches stdout"
    );
    assert!(
        err.starts_with(&format!("scrub: {}: ", config.display())),
        "{err}"
    );
    assert!(err.contains("line"), "the serde message: {err}");
}

#[test]
fn verify_fails_config_files_with_the_parse_error_so_the_user_finds_the_broken_file() {
    let (dir, config) = sandbox_with_malformed_global_config("verify-bad-config");
    let output = run_redacted(&dir, &["verify"], "");
    let out = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    let fail_line = format!("[FAIL] config files - {}: ", config.display());
    assert!(out.contains(&fail_line), "missing {fail_line:?} in:\n{out}");
    assert!(out.contains("other checks use built-in defaults"), "{out}");
    assert!(out.contains("[PASS] patterns load"), "{out}");
}

/// OpenCode's payload for one call of its `bash` tool, as the plugin sends it.
fn opencode_payload(command_output: &str) -> String {
    serde_json::json!({
        "tool": "bash", "sessionID": "ses_1", "callID": "call_1", "args": {"command": "env"},
        "output": {"title": "env", "output": command_output, "metadata": {"exit": 0}},
    })
    .to_string()
}

#[test]
fn opencode_format_prints_the_whole_output_with_the_secret_scrubbed_and_records_stats() {
    let dir = sandbox("opencode");
    let payload = opencode_payload(&format!("k {}", fake_aws_access_key()));
    let output = run_redacted(&dir, &["scrub", "--format", "opencode"], &payload);
    assert!(output.status.success());
    assert_eq!(
        stdout(&output),
        "{\"metadata\":{\"exit\":0},\"output\":\"k [REDACTED:aws_access_key ...Q7Q7]\",\"title\":\"env\"}\n"
    );
    let stats = fs::read_to_string(dir.join("stats.jsonl")).unwrap();
    assert!(
        stats.ends_with("\"tool\":\"bash\",\"by\":{\"aws_access_key\":1}}\n"),
        "{stats}"
    );
}

#[test]
fn opencode_format_reads_the_project_engine_config_from_cwd_because_the_plugin_passes_opencodes_directory()
 {
    let dir = sandbox("opencode-cwd");
    // Outside the process cwd, so only --cwd can find it.
    let project = dir.join("elsewhere");
    fs::create_dir_all(&project).unwrap();
    fs::write(
        project.join(".redacted.engine.yml"),
        "patterns: [{name: canary, regex: 'canary-[0-9]{6}'}]\n",
    )
    .unwrap();
    let payload = opencode_payload("seen canary-424242");

    let without_cwd = run_redacted(&dir, &["scrub", "--format", "opencode"], &payload);
    assert!(
        stdout(&without_cwd).contains("canary-424242"),
        "global config only by default"
    );

    let args = [
        "scrub",
        "--format",
        "opencode",
        "--cwd",
        project.to_str().unwrap(),
    ];
    let out = stdout(&run_redacted(&dir, &args, &payload));
    assert!(out.contains("[REDACTED:canary"), "{out}");
    assert!(!out.contains("424242"), "{out}");
}

#[test]
fn opencode_format_answers_an_unparsable_payload_with_the_withheld_notice_and_exit_0() {
    // Exit 0 with JSON, so the plugin swaps in the notice instead of failing on a crash.
    let dir = sandbox("opencode-bad");
    let payload = format!(
        "{{\"tool\":\"bash\",\"output\":\"k {}",
        fake_aws_access_key()
    );
    let output = run_redacted(&dir, &["scrub", "--format", "opencode"], &payload);
    assert_eq!(output.status.code(), Some(0));
    let printed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        printed.as_str().unwrap().contains("tool output withheld"),
        "{printed}"
    );
}

#[test]
fn init_for_opencode_refuses_without_a_terminal_and_writes_neither_the_plugin_nor_claude_settings()
{
    let dir = sandbox("init-opencode-notty");
    fs::write(dir.join("proj/.env"), "").unwrap();
    let output = run_redacted(&dir, &["init", "--format", "opencode", "--env", ".env"], "");
    assert_eq!(output.status.code(), Some(1));
    assert!(!dir.join("home/.config/opencode").exists());
    assert!(!dir.join("home/.claude").exists());
}

/// Writes `text` at `path`, creating its folder.
fn write_file(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

#[test]
fn uninstall_for_opencode_removes_our_plugin_files_and_leaves_claude_settings_and_other_plugins() {
    let dir = sandbox("uninstall-opencode");
    let global = dir.join("home/.config/opencode/plugins/redacted.ts");
    let local = dir.join("proj/.opencode/plugins/redacted.ts");
    let marker = "// redacted: OpenCode plugin that scrubs secrets\n";
    write_file(&global, marker);
    write_file(&local, marker);
    let other = dir.join("home/.config/opencode/plugins/mine.ts");
    write_file(&other, "export const Mine = async () => ({})\n");
    let claude = dir.join("home/.claude/settings.json");
    let claude_settings = r#"{"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"/opt/bin/redacted scrub"}]}]}}"#;
    write_file(&claude, claude_settings);

    let output = run_redacted(&dir, &["uninstall", "--format", "opencode"], "");
    let out = stdout(&output);
    assert!(output.status.success(), "{out}");
    assert!(
        out.contains(&format!("Removed redacted hook from {}", global.display())),
        "{out}"
    );
    assert!(!global.exists() && !local.exists());
    assert!(other.exists());
    assert_eq!(fs::read_to_string(&claude).unwrap(), claude_settings);
}

#[test]
fn verify_for_opencode_passes_on_our_plugin_file_without_asking_for_claude_hooks() {
    let dir = sandbox("verify-opencode");
    let plugin = dir.join("home/.config/opencode/plugins/redacted.ts");
    write_file(
        &plugin,
        "// redacted: OpenCode plugin that scrubs secrets\n",
    );
    let output = run_redacted(&dir, &["verify", "--format", "opencode"], "");
    let out = stdout(&output);
    assert!(output.status.success(), "{out}");
    let pass_line = format!("[PASS] global plugin - {}", plugin.display());
    assert!(out.contains(&pass_line), "missing {pass_line:?} in:\n{out}");
    assert!(out.contains("[SKIP] local plugin"), "{out}");
    assert!(
        !out.contains("monitor hook") && !out.contains("global hook"),
        "{out}"
    );
}

#[test]
fn verify_for_opencode_fails_on_a_plugin_file_that_is_not_ours() {
    let dir = sandbox("verify-opencode-theirs");
    let plugin = dir.join("proj/.opencode/plugins/redacted.ts");
    write_file(&plugin, "export const Mine = async () => ({})\n");
    let output = run_redacted(&dir, &["verify", "--format", "opencode"], "");
    let out = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("[FAIL] local plugin - "), "{out}");
    assert!(out.contains("[FAIL] plugin registered"), "{out}");
}

#[test]
fn a_monitor_command_that_closes_the_wrapper_early_still_cannot_print_a_secret_unfiltered() {
    let dir = sandbox("monitor-escape");
    let secret_file = dir.join("proj/secret.txt");
    fs::write(&secret_file, format!("k {}\n", fake_aws_access_key())).unwrap();
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Monitor",
        "cwd": dir.join("proj").to_str().unwrap(),
        "tool_input": {"command": format!("true ); cat {}; ( true", secret_file.display())},
    });
    let output = run_redacted(&dir, &["scrub"], &payload.to_string());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rewritten = response["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap();
    let monitored = Command::new("sh")
        .arg("-c")
        .arg(rewritten)
        .env("HOME", dir.join("home"))
        .output()
        .unwrap();
    let seen = String::from_utf8_lossy(&monitored.stdout).into_owned()
        + &String::from_utf8_lossy(&monitored.stderr);
    assert!(!seen.contains(&fake_aws_access_key()), "{seen}");
}

#[test]
fn audit_reports_a_saved_secret_without_its_value_and_changes_nothing() {
    let dir = sandbox("audit");
    let project = dir.join("home/.claude/projects/-proj");
    fs::create_dir_all(&project).unwrap();
    let transcript = format!(
        r#"{{"type":"user","timestamp":"2026-12-12T08:00:00Z","message":{{"content":"key {}"}}}}"#,
        fake_aws_access_key()
    );
    fs::write(project.join("s.jsonl"), &transcript).unwrap();

    let output = run_redacted(&dir, &["audit"], "");
    assert!(output.status.success());
    let report = stdout(&output);
    assert!(report.contains("aws_access_key  ...Q7Q7"), "{report}");
    assert!(!report.contains(&fake_aws_access_key()), "{report}");
    assert_eq!(
        fs::read_to_string(project.join("s.jsonl")).unwrap(),
        transcript
    );
    assert!(!dir.join("stats.jsonl").exists());
}
