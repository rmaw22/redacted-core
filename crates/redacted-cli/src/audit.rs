//! `redacted audit`: finds secrets that already sit in Claude Code's saved transcripts.
//! Read-only. The report names a secret by its pattern and last characters, never its value.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, IsTerminal};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::Value;

use crate::config;
use redacted_core::scrub::{Finding, Scrubber, learned_value_hint, sha256_hex};

/// Where and when one secret was seen. Holds nothing that reveals the value
/// beyond the hint a redaction marker would show.
#[derive(Debug, Default, Clone, PartialEq)]
struct Leak {
    hint: Option<String>,
    first_seen: String,
    last_seen: String,
    /// `file:line` of the latest sighting.
    latest: String,
    sources: BTreeSet<String>,
    projects: BTreeSet<String>,
    sessions: BTreeSet<String>,
}

impl Leak {
    fn merge(&mut self, other: Leak) {
        if self.sessions.is_empty() {
            *self = other;
            return;
        }
        // An empty timestamp means unknown, so it never counts as the earliest.
        if self.first_seen.is_empty()
            || (!other.first_seen.is_empty() && other.first_seen < self.first_seen)
        {
            self.first_seen = other.first_seen;
        }
        // The path breaks ties, so the report does not depend on thread order.
        if (&other.last_seen, &other.latest) > (&self.last_seen, &self.latest) {
            self.last_seen = other.last_seen;
            self.latest = other.latest;
        }
        self.hint = self.hint.take().or(other.hint);
        self.sources.extend(other.sources);
        self.projects.extend(other.projects);
        self.sessions.extend(other.sessions);
    }
}

/// Keyed by pattern name and the value's sha256, so one secret is one entry.
type Leaks = BTreeMap<(String, String), Leak>;

#[derive(Default)]
struct Report {
    files: usize,
    unreadable: Vec<String>,
    leaks: Leaks,
}

impl Report {
    fn merge(&mut self, other: Report) {
        self.files += other.files;
        self.unreadable.extend(other.unreadable);
        for (key, leak) in other.leaks {
            self.leaks.entry(key).or_default().merge(leak);
        }
    }
}

pub fn run() -> Result<(), String> {
    let home = config::home_dir().ok_or("audit: cannot determine home directory")?;
    let root = std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| home.join(".claude"), PathBuf::from)
        .join("projects");
    let config = config::load(Some(&home), None).map_err(|e| format!("audit: {e}"))?;
    let engine = config::load_engine(Some(&home), None).map_err(|e| format!("audit: {e}"))?;
    let scrubber = Scrubber::new(&config, &engine).map_err(|e| format!("audit: {e}"))?;

    let mut unreadable = Vec::new();
    let files = transcript_files(&root, &mut unreadable);
    if io::stderr().is_terminal() {
        eprintln!("Scanning {} transcript files...", files.len());
    }
    let mut report = scan_files(&root, &files, &scrubber)?;
    report.unreadable.extend(unreadable);
    print!("{}", render(&report, &root, &home));
    if report.unreadable.is_empty() {
        return Ok(());
    }
    report.unreadable.sort();
    Err(format!(
        "audit: incomplete, could not read:\n  {}",
        report.unreadable.join("\n  ")
    ))
}

/// Every session and subagent `.jsonl`, plus the text files Claude Code moves
/// long tool output into. Symlinks are not followed. A missing root is no files.
fn transcript_files(root: &Path, unreadable: &mut Vec<String>) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                unreadable.push(printable(&format!("{}: {e}", dir.display())));
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => dirs.push(path),
                Ok(kind) if kind.is_file() && is_transcript(&path) => files.push(path),
                _ => {}
            }
        }
    }
    files
}

fn is_transcript(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("jsonl") => true,
        Some("txt") => is_tool_result_file(path),
        _ => false,
    }
}

fn is_tool_result_file(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "txt")
        && path
            .parent()
            .is_some_and(|dir| dir.ends_with("tool-results"))
}

/// Spreads the files over the CPUs: transcripts can add up to gigabytes.
fn scan_files(root: &Path, files: &[PathBuf], scrubber: &Scrubber) -> Result<Report, String> {
    let workers = thread::available_parallelism().map_or(1, |n| n.get());
    let next = AtomicUsize::new(0);
    let scan_until_done = || {
        let mut report = Report::default();
        while let Some(path) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
            let mut scan = FileScan::new(root, path, scrubber);
            match scan.run() {
                Ok(()) => report.files += 1,
                Err(e) => report
                    .unreadable
                    .push(printable(&format!("{}: {e}", path.display()))),
            }
            // What was found before a read error still counts.
            report.merge(Report {
                leaks: scan.leaks,
                ..Report::default()
            });
        }
        report
    };
    thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.min(files.len()))
            .map(|_| scope.spawn(scan_until_done))
            .collect();
        let mut total = Report::default();
        for handle in handles {
            total.merge(handle.join().map_err(|_| "audit: a scan thread failed")?);
        }
        Ok(total)
    })
}

/// One file's scan: the context a finding is reported with, and what was found.
struct FileScan<'a> {
    path: &'a Path,
    scrubber: &'a Scrubber,
    session: String,
    /// The working directory last recorded, else the transcript folder's name.
    project: String,
    /// The last timestamp seen; some records carry none of their own.
    timestamp: String,
    line: usize,
    /// Tool name by `tool_use` id, to label the result that answers it.
    tools: HashMap<String, String>,
    leaks: Leaks,
}

impl<'a> FileScan<'a> {
    fn new(root: &Path, path: &'a Path, scrubber: &'a Scrubber) -> Self {
        // <project>/<session>.jsonl, or <project>/<session>/... for what belongs to it.
        let mut parts = path
            .strip_prefix(root)
            .unwrap_or(path)
            .iter()
            .map(|part| part.to_string_lossy().into_owned());
        let project = parts.next().unwrap_or_default();
        let session = parts.next().unwrap_or_default();
        let session = session.strip_suffix(".jsonl").unwrap_or(&session);
        FileScan {
            path,
            scrubber,
            session: format!("{project}/{session}"),
            project,
            timestamp: String::new(),
            line: 0,
            tools: HashMap::new(),
            leaks: Leaks::new(),
        }
    }

    fn run(&mut self) -> io::Result<()> {
        if is_tool_result_file(self.path) {
            let bytes = fs::read(self.path)?;
            self.line = 1;
            self.scan_text(&String::from_utf8_lossy(&bytes), "saved tool output");
            return Ok(());
        }
        let mut reader = BufReader::new(File::open(self.path)?);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? > 0 {
            self.line += 1;
            match serde_json::from_slice::<Value>(&line) {
                Ok(record) => self.scan_record(&record),
                // A line cut off mid-write can still hold a secret.
                Err(_) => self.scan_text(&String::from_utf8_lossy(&line), "other"),
            }
            line.clear();
        }
        Ok(())
    }

    fn scan_record(&mut self, record: &Value) {
        if let Some(timestamp) = record["timestamp"].as_str() {
            self.timestamp = timestamp.to_string();
        }
        if let Some(cwd) = record["cwd"].as_str().filter(|cwd| !cwd.is_empty()) {
            self.project = cwd.to_string();
        }
        let content = &record["message"]["content"];
        let mut record_source = "other".to_string();
        if let Some(blocks) = content.as_array() {
            for block in blocks {
                record_source = self.block_source(record, block);
                self.scan_value(block, &record_source);
            }
        } else if let Some(text) = content.as_str() {
            record_source = text_source(record, text).to_string();
            self.scan_text(text, &record_source);
        }
        // Everything else in the record, such as `toolUseResult`, which repeats
        // the result in the tool's own shape.
        let Some(fields) = record.as_object() else {
            return self.scan_value(record, "other");
        };
        for (key, value) in fields {
            match (key.as_str(), value) {
                ("message", Value::Object(message)) => {
                    for (_, value) in message.iter().filter(|(key, _)| *key != "content") {
                        self.scan_value(value, "other");
                    }
                }
                ("toolUseResult", _) => self.scan_value(value, &record_source),
                _ => self.scan_value(value, "other"),
            }
        }
    }

    /// Names where a content block came from, and remembers the tools called.
    fn block_source(&mut self, record: &Value, block: &Value) -> String {
        let text = |key: &str| block[key].as_str().unwrap_or("");
        match text("type") {
            "tool_use" => {
                let tool = text("name").to_string();
                self.tools.insert(text("id").to_string(), tool.clone());
                format!("{tool} input")
            }
            "tool_result" => match self.tools.get(text("tool_use_id")) {
                Some(tool) => format!("{tool} output"),
                None => "tool output".to_string(),
            },
            _ => text_source(record, text("text")).to_string(),
        }
    }

    /// Scans every string and object key. Encoded media and thinking
    /// signatures are left out: megabytes of random text match key rules by chance.
    fn scan_value(&mut self, value: &Value, source: &str) {
        match value {
            Value::String(text) => self.scan_text(text, source),
            Value::Array(items) => items.iter().for_each(|item| self.scan_value(item, source)),
            Value::Object(map) => {
                let holds_media = matches!(
                    map.get("type").and_then(Value::as_str),
                    Some("base64" | "image" | "audio")
                );
                for (key, value) in map {
                    self.scan_text(key, source);
                    let is_encoded = matches!(key.as_str(), "signature" | "base64")
                        || (holds_media && key == "data");
                    if is_encoded && value.is_string() {
                        continue;
                    }
                    self.scan_value(value, source);
                }
            }
            _ => {}
        }
    }

    fn scan_text(&mut self, text: &str, source: &str) {
        // No rule matches fewer than 8 characters; most strings are short ids or flags.
        if text.len() < 8 {
            return;
        }
        let result = self.scrubber.scrub(text);
        for finding in &result.findings {
            self.record(
                finding,
                &text[finding.start..finding.end],
                source,
                &result.text,
            );
        }
    }

    fn record(&mut self, finding: &Finding, value: &str, source: &str, scrubbed: &str) {
        // Shown only when the engine's own marker shows it: some rows keep it out.
        let hint = learned_value_hint(value)
            .filter(|hint| scrubbed.contains(&format!(" ...{hint}]")))
            .map(str::to_string);
        let leak = Leak {
            hint,
            first_seen: self.timestamp.clone(),
            last_seen: self.timestamp.clone(),
            latest: format!("{}:{}", self.path.display(), self.line),
            sources: BTreeSet::from([source.to_string()]),
            projects: BTreeSet::from([self.project.clone()]),
            sessions: BTreeSet::from([self.session.clone()]),
        };
        let key = (finding.name.clone(), sha256_hex(value));
        self.leaks.entry(key).or_default().merge(leak);
    }
}

/// The source of plain message text.
fn text_source(record: &Value, text: &str) -> &'static str {
    let is = |key: &str| record[key] == true;
    if record["type"] == "assistant" {
        "assistant reply"
    } else if record["type"] != "user" {
        "other"
    } else if text.starts_with("<bash-") {
        // `<bash-input>` and `<bash-stdout>`: typed with `!`, which no hook sees.
        "! command"
    } else if is("isMeta") {
        "added context"
    } else if is("isSidechain") {
        "subagent prompt"
    } else {
        "prompt"
    }
}

fn render(report: &Report, root: &Path, home: &Path) -> String {
    let root = short_path(&root.display().to_string(), home);
    if report.files == 0 && report.unreadable.is_empty() {
        return format!("No Claude Code transcripts in {root}.\n");
    }
    let mut out = format!("Scanned {} in {root}\n\n", counted(report.files, "file"));
    if report.leaks.is_empty() {
        out.push_str("No secrets found.\n");
        return out;
    }
    let mut leaks: Vec<_> = report.leaks.iter().collect();
    // Latest first: the most recent leak is the likeliest to still be in use.
    leaks.sort_by(|(a_key, a), (b_key, b)| {
        b.last_seen.cmp(&a.last_seen).then_with(|| a_key.cmp(b_key))
    });
    out.push_str(&format!("{} found:\n", counted(leaks.len(), "secret")));
    for ((pattern, _), leak) in leaks {
        out.push_str(&render_leak(pattern, leak, home));
    }
    out.push_str(
        "\nRotate the ones still in use. Deleting a transcript does not undo what was already sent.\n",
    );
    out
}

fn render_leak(pattern: &str, leak: &Leak, home: &Path) -> String {
    let hint = leak.hint.as_deref().map(|hint| format!("  ...{hint}"));
    let (first, last) = (day(&leak.first_seen), day(&leak.last_seen));
    let seen = if first == last {
        last.to_string()
    } else {
        format!("{first} to {last}")
    };
    // "other" says nothing once a real source is known.
    let mut sources: Vec<_> = leak.sources.iter().map(String::as_str).collect();
    if sources.len() > 1 {
        sources.retain(|source| *source != "other");
    }
    let projects: Vec<_> = leak.projects.iter().map(|p| short_path(p, home)).collect();
    let rows = [
        (
            "seen",
            format!("{seen}, {}", counted(leak.sessions.len(), "session")),
        ),
        ("in", sources.join(", ")),
        ("project", projects.join(", ")),
        ("latest", short_path(&leak.latest, home)),
    ];
    let mut out = printable(&format!("{pattern}{}", hint.unwrap_or_default()));
    out.insert(0, '\n');
    out.push('\n');
    for (label, value) in rows {
        out.push_str(&format!("  {label:<8} {}\n", printable(&value)));
    }
    out
}

fn counted(count: usize, noun: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

/// The date of an RFC 3339 timestamp.
fn day(timestamp: &str) -> &str {
    match timestamp.get(..10) {
        Some(day) => day,
        None => "unknown date",
    }
}

fn short_path(path: &str, home: &Path) -> String {
    match Path::new(path).strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.to_string(),
    }
}

/// Transcripts hold untrusted text: drops control characters, so a tool name or
/// path cannot send escape codes to the terminal.
fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod tests;
