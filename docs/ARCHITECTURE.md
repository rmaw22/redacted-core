# Architecture

`redacted` reads tool output on stdin, removes secrets and writes the result on stdout. Code is referenced by file and function name, not line number.

## Data flow

```
stdin -> cli::run_scrub -> looks_like_hook_payload?
  yes (JSON object) -> hook::scrub_payload_or_withhold -> hook::scrub_payload -> Scrubber::scrub
                    -> block envelope on stdout, or nothing
  no                -> cli::scrub_raw_text -> Scrubber::scrub
                    -> scrubbed text on stdout, count on stderr
```

1. `main` calls `cli::run`, which parses arguments with clap and dispatches the subcommand.
2. `cli::run_scrub` reads all of stdin, then loads config with `config::load` and `config::load_engine` and builds a `Scrubber`.
3. `looks_like_hook_payload` picks the mode:
   - Hook mode: stdin, after leading space, tab, CR or LF, starts with `{` and parses as JSON (or only fails the JSON depth limit).
   - Raw-text mode: anything else.

| | Hook mode | Raw-text mode |
| --- | --- | --- |
| Project config | from the payload's `cwd` | none (global files only) |
| `ignore_internal_tools` | honored | not applied |
| Output on a hit | block envelope (JSON) | scrubbed text, `[redacted] N secret(s) scrubbed` on stderr |
| Output with no hit | nothing | the input, unchanged for UTF-8 input |
| Scrubber fails to build | withheld envelope, exit 0 | error on stderr, exit 1 |
| Stats and pre-v2 notice | yes | no |

## Module map

| File | Contents |
| --- | --- |
| `src/main.rs` | Module list and `fn main() -> ExitCode`. |
| `src/cli.rs` | clap commands, `scrub` (mode choice, stats, pre-v2 notice), `show_stats`, the one place an `Err` becomes exit 1. |
| `src/config.rs` | `Config`, `LearnedSecret`, `HeuristicConfig`, `EngineConfig`; global and project loading and merging; `is_vendor_only`. |
| `src/settings.rs` | Claude Code `settings.json`: read, `install_hook`, `remove_hook`, find our entry. |
| `src/init.rs` | `redacted init` (env file pick, `parse_dotenv`, `with_url_passwords`, the secrets picker, the rotated-keys opt-in, `merge_learned_into_config`, hook install) and `uninstall`. |
| `src/verify.rs` | `redacted verify`: one `Check` per line, exit 1 on any FAIL. |
| `src/scrub.rs` | `Scrubber`: builds every tier, runs vendor patterns and the heuristic, exposes `scrub`, `find`, and `scrub_with`. |
| `src/scrub/engine_yml.rs` | Zero-dependency parser for the embedded `src/engine.yml` ruleset (keeps `redacted-core` free of `serde_yaml`). |
| `src/scrub/prefilter.rs` | `PatternPrefilter`: single-pass Aho-Corasick scan (overlapping exact and ASCII case-insensitive) that activates only matching patterns. |
| `src/scrub/learned.rs` | Learned tier: shape and exact-hash matching (`LengthSet` bitmask and raw SHA-256 digests), `sha256_hex`, `learned_value_hint`. |
| `src/scrub/guards.rs` | `should_skip_match`: allow lists and the guards that keep identifiers, code and URLs. |
| `src/scrub/pii.rs` | Validators for the PII rows: card, IBAN, SSN, NIK, bank account, address, and where a labeled name ends. |
| `src/scrub/findings.rs` | `Finding` and `MarkerLog`: where each redaction sat in the original text. |
| `src/scrub/go_regex.rs` | `go_to_rust_regex`: rewrites Go RE2 syntax so patterns keep their 0.7 meaning under Rust `regex`. |
| `src/tokenize.rs` | Lock-free `TokenVault` and `StreamRehydrator` for reversible tokenization and streaming rehydration across chunks. |
| `src/scrub/benchmark.rs` | Test only (`#[cfg(test)]`): detection benchmark that plants each built-in pattern in 17 placements and writes `docs/BENCHMARK.md`. |
| `src/engine.yml` | Built-in patterns and `allow_values`, compiled in with `include_str!`. |
| `src/hook.rs` | PostToolUse protocol: payload parsing, block envelope, fail closed. |
| `src/opencode.rs` | `redacted scrub --format opencode`: OpenCode's `tool.execute.after` contract, fail closed with the withheld shape; the plugin file `init --format opencode` writes. |
| `src/stream.rs` | `redacted scrub --stream`: line-by-line scrub with PEM block buffering, fail closed per line. |
| `src/pre_hook.rs` | PreToolUse protocol: rewrites a Monitor command to pipe through `scrub --stream`, denies `ws` monitors, fails closed with a deny. |
| `src/audit.rs` | `redacted audit`: scans saved Claude Code transcripts in parallel and reports each distinct secret once. Read-only. |
| `src/stats.rs` | `stats.jsonl`: `record`, `aggregate`, `render`. |
| `src/fake_secrets.rs` | Test only (`#[cfg(test)]`): synthetic secret generators. |
| `src/<module>/tests.rs` | Unit tests for `src/<module>.rs`, declared there as `#[cfg(test)] mod tests;` (for example `src/scrub/tests.rs`, `src/scrub/guards/tests.rs`). |

Other paths:

| Path | Contents |
| --- | --- |
| `tests/cli.rs` | End-to-end tests of the binary. |
| `plugins/opencode/redacted.ts` | The OpenCode plugin, compiled into the binary with `include_str!`; `smoke.mjs` runs it under Bun. |
| `tests/golden.rs`, `tests/fixtures/` | Raw-mode output pinned to goldens. |
| `corpus/clean/` | Clean text for the precision and recall tests. |
| `scripts/migration-check.sh` | Fresh install, v1 upgrade and v2 config in a throwaway `HOME`. |

## Config loading

- `config::load` merges `~/.config/redacted/config.yaml` with `<cwd>/.redacted.yaml`.
- `config::load_engine` merges `~/.config/redacted/engine.yml` with `<cwd>/.redacted.engine.yml`.
- Merge rules: lists concatenate, `ignore_internal_tools` is ORed, a project `override: true` drops the global file.
- `version`, `learned`, `heuristic` and `pii` always come from the global config, even under `override`.
- A missing file is treated as absent. One that exists but does not read or parse is an error naming the file: hook mode withholds and names only the file in the notice (the message, which can quote the file, goes to stderr), raw-text and stream modes exit 1, `verify` fails `config files`.
- `config::home_dir` returns `None` for an unset or empty `HOME`, so no path is built under the working directory.
- `EngineConfig` ignores the 0.7 keys `keywords`, `heuristic` and `value_safe_char` like any unknown key.

## Detection tiers

`Scrubber::scrub`, `Scrubber::find`, and `Scrubber::scrub_with` share one scan pipeline (`Cow<'_, str>`, so clean inputs never copy the input text) and run the tiers in this order. Each tier sees the markers of the one before.

1. Vendor signatures: every enabled pattern from `src/engine.yml`, then user `patterns` from `engine.yml`.
   - A name in `whitelist` is dropped when building the scrubber.
   - `PatternPrefilter` scans once with Aho-Corasick overlapping search for `prefilters` (case-sensitive) and `prefilters_ignore_case` (ASCII case-insensitive, without lowercasing the input) and skips any regex whose literals do not appear.
   - `redact_matches` replaces each match unless `should_skip_match` keeps it.
   - PII rows (`kk`, `npwp`, `nik`, `bpjs`, `credit_card`, `iban`, `us_ssn`, `passport`, `bank_account`, `email`, `phone`, `address`, `person_name`) carry `opt_in: true` and sit last. `compile_vendor_patterns` drops each one unless its `pii` toggle is on (`kk` follows `nik`), and `is_pii_lookalike` skips reserved domains, URL logins and numbers glued to versions, IPs or timestamps.
   - The identity and payment rows match a shape only. The validators in `src/scrub/pii.rs` then check the fields and check digits (Luhn and network prefix, IBAN mod-97, NIK region and birth date, SSN ranges). They run before `phone`, which would otherwise take the zero-led groups of a spaced card number. `kk` and `npwp` run before `nik`, which would otherwise label their 16 digits, and `person_name` runs last so `passport` can still read a name between its label and number.
   - A row whose regex names a `value` group is matched by the words before the number (`passport A1234567`, `SSN 536904399`). `matches_with_value_start` hands `redact_matches` the group's start, so the label stays and the marker and the finding cover the number alone.
   - `person_name` matches every capitalised word after its label. `pii::name_len` then tells `redact_matches` where the name ends: before a weekday, month or company word, or nowhere when the words open with a title.
2. Learned secrets: `scrub_learned` in `src/scrub/learned.rs`.
3. Entropy heuristic: the `secret_value` pattern, built by `compile_heuristic` only when `heuristic.enabled` is true.

`marker_for` writes the marker:

| Match | Marker |
| --- | --- |
| value-only pattern | `[REDACTED:<name> ...<last 4>]` |
| value-only pattern with `hint: false` (`us_ssn`) | `[REDACTED:<name>]` |
| keyed pattern (`includes_key: true`) or heuristic | `<key><sep> [REDACTED ...<last 4>]` |
| learned, value of 12+ characters | `[REDACTED:<name> ...<last 4>]` |
| learned, shorter value | `[REDACTED:<name>]` |

The hint counts characters, not bytes.

## Findings

`ScrubResult.findings` lists every redaction as a `Finding`: the pattern name and the byte range it replaced in the text passed to `scrub`. They come in text order and never overlap.

- Each tier runs on the text the tier before it rewrote, so a match sits at an offset in half-redacted text. `MarkerLog` in `src/scrub/findings.rs` keeps every marker's place in that text next to the original range it stands for, and `record` translates each tier's rewrites back through them.
- A keyed finding is the value alone. The key, the separator and the blanks after it are outside the range.
- A rewrite that covers or cuts into an earlier marker takes that marker's original bytes as its own and the earlier finding is dropped, so `findings` can be shorter than `count`.
- Offsets are bytes. A caller with UTF-16 strings, such as the WASM binding, converts them.

## Learned matching

Before the picker, `init::with_url_passwords` expands the parsed pairs:

- A value that is a URL with `user:password@` adds a `<KEY>_PASSWORD` pair right after it.
- `url_password` reads the password from the userinfo, up to the last `@` before the first `/`, `?` or `#`.
- The password is percent-decoded with `scrub::percent_decode`. Invalid UTF-8 keeps it as written.

`scrub::learn` turns a picked `.env` value into `LearnedSecret {name, sha256, byte_len, shape}` with `shape: None`; `init` sets the shape only for rows the user ticks under `Also catch rotated keys for:`, since it keeps the value's prefix in plain text:

- `name` is the key lowercased, `byte_len` (YAML key `len`) is the byte length. The value is never written.
- Values under 8 characters or with whitespace are refused.
- `derive_shape` (and `shape_prefix`, the prefix it would store) returns a shape only when the value has a literal prefix of 3+ characters ending in the last `_` or `-` of its first 12 characters, and the rest holds only `[A-Za-z0-9_-]`.
- The shape is `\b<prefix>[<charset of the rest>]{n-4,n+4}\b`, lower bound at least 1.

`Scrubber::scrub_learned` then:

1. Runs every shape regex and replaces its matches.
2. Returns early when there are no exact hashes.
3. Collects candidate runs from the rewritten text, twice:
   - `value_char_run`: runs of `value_safe_char` from `src/engine.yml`;
   - `non_whitespace_run`: whitespace-delimited runs, for values holding `@`, `(` or quotes.
4. For each run, `spans_matching_learned_hashes` tries the run start and every position after `=` or `:`.
5. `peeled_candidate_spans` gives four stages per start: as is; trailing `.:!?,;)}]` removed; one matching pair of `"` or `'` removed; trailing punctuation removed again.
6. A candidate is hashed only when its byte length is in `learned_byte_lengths`. The first hit ends that run (`continue 'runs`).

## Heuristic and skip guards

`heuristic_regex` matches `KEY=value`, `KEY: value` or `KEY => value`, with an optional quote around the key or value. The key must contain a letter. The value has at least `min_length` characters from `value_safe_char` and cannot start with `/`.

`should_skip_match` keeps a match unredacted when any of these holds:

| Guard | Applies to |
| --- | --- |
| text contains an `allow` name (`contains_allowed_key`) | all regex tiers |
| value fits an `allow_values` regex (`matches_allow_values`) | all regex tiers |
| followed by `(` or `[` | keyed and heuristic |
| key equals value, ignoring case | keyed and heuristic |
| `looks_like_identifier`, or `looks_like_code_reference` without a random segment | keyed and heuristic |
| code-style separator (`:`, `=>`, ` = `) with `looks_like_code_expression` | keyed and heuristic |
| 1 to 12 lowercase ASCII letters | keyed and heuristic |
| `should_skip_heuristic_match` | heuristic only |

`should_skip_heuristic_match` keeps the value when:

- the key names an id (`is_id_key`), or the match sits inside a URL (`is_inside_url`); or
- `looks_random` fails and `is_long_hex_under_key_name` does not apply.

`looks_random` checks the percent-decoded value against the `heuristic` thresholds:

| Threshold | Default |
| --- | --- |
| `min_length` | 16 |
| `max_length` | 128 |
| `min_char_classes` (of lowercase, uppercase, digit) | 3 |
| `min_entropy` (bits per character) | 3.5 |

- An absent threshold takes its default (`#[serde(default = "...")]`). An explicit 0 is used as written.
- `has_random_segment` uses the fixed constants `MIN_CHAR_CLASSES` and `MIN_ENTROPY`, whatever the config says.

## Hook protocol

`hook::scrub_payload` reads these payload fields:

| Field | Use |
| --- | --- |
| `tool_name` | `"Bash"` takes `scrub_bash_response`; anything else `scrub_tool_response`. A non-string fails closed. |
| `tool_response` | The text to scrub. |
| `cwd` | Read by `cli::run_scrub` for project config. |
| `session_id` | Read by `cli::run_scrub` for the pre-v2 notice. |

- `scrub_bash_response` scrubs `tool_response.stdout` and `.stderr` separately.
- `scrub_tool_response` scrubs a string response directly. For structured responses it collects every string leaf and object key (`collect_strings`) and rewrites them in place (`scrub_json`).

A hit prints one line:

```json
{"decision":"block","reason":"[redacted] N secret(s) scrubbed from <command|tool_name> output: <pattern ×k, ...>\n\n- <line holding a marker>","hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":<tool_response with its strings scrubbed>}}
```

- `updatedToolOutput` replaces the tool result the model reads. It mirrors the `tool_response` shape, because Claude Code applies it only when it matches the tool's output schema (a string is ignored on Bash).
- Bash: the incoming object with `stdout` and `stderr` replaced by their scrubbed text. Other fields (`interrupted`, `isImage`) stay. Other tools: the scrubbed JSON value, or the scrubbed string for a string response.
- `reason` only names the hits, since `updatedToolOutput` already carries the output. Header: per-pattern counts, most hits first then by name, `×k` only when k > 1. Claude Code shows it collapsed. Body: each line holding a marker, prefixed `- ` (Bash: stdout lines, then stderr).
- Key order and escaping match the Go 0.7 encoder: typed `Serialize` structs, U+2028 and U+2029 escaped, trailing newline.
- No hit: nothing is printed and Claude Code keeps the original output.
- Fail closed: a parse error, a wrong field type, a scrubber that failed to build, or a panic (`catch_unwind` in `scrub_payload_or_withhold`) prints `withheld_output(stdin)`, an envelope whose `reason` and `updatedToolOutput` carry no tool output. `updatedToolOutput` mirrors `tool_response` with every string leaf withheld (object keys are kept); unparsable input or no `tool_response` gets the bare `WITHHELD` sentence.
- `ignore_internal_tools` skips only a `tool_name` that is a string other than `"Bash"`. A missing or bad name is still scrubbed or fails closed.
- Exit code: always 0 once stdin is read. Only a failed stdin read exits 1.
- PreToolUse: `cli::run_scrub` sends a payload whose `hook_event_name` is `"PreToolUse"` to `pre_hook::respond` before any config loads. Only `tool_name` `"Monitor"` gets an answer; any other prints nothing. The rewrite (no `permissionDecision`, so Claude Code still asks as usual):
  ```json
  {"hookSpecificOutput":{"hookEventName":"PreToolUse","updatedInput":{<tool_input with command = "bash -c '<command>' 2>&1 | '<exe>' scrub --stream --cwd '<cwd>'">}}}
  ```
  A `ws` call, or one that cannot be rewritten (bad `tool_input`, no `command`, no `cwd`, no binary path), gets `"permissionDecision":"deny"` with a `permissionDecisionReason` that names fields only, never payload content. The command is one single-quoted word (`shell_quote`), never interpolated into shell syntax, and every Monitor command is wrapped.
- Pre-v2 notice: when the global config exists with no `version`, the first hit in each `session_id` gets `[redacted] config is v1: run `redacted init` to learn your secrets.` above its `reason` (`hook::prepend_reason`). Seen sessions are stored in `notified.txt` next to the stats file.

## OpenCode format

`--format <claude|opencode>` on `scrub`, `init`, `uninstall` and `verify` picks the tool; `claude` is the default.

- stdin: `{"tool", "sessionID", "callID", "args", "output"}` from the plugin. `--cwd` loads the project config, as `scrub --stream` does.
- stdout: `output` as JSON, hit or not, with every string leaf and key scrubbed by `hook::scrub_json`. Exit 0.
- `ignore_internal_tools` passes every tool but `bash` through unchanged.
- Fail closed: a bad payload, a config or scrubber error, or a panic prints `output` with every string withheld (`hook::withhold_strings`), or the bare `WITHHELD` string without a usable `output`.
- Stats record `tool`. No pre-v2 notice: OpenCode has no field for it.
- The plugin throws on a non-zero exit or unparsable stdout, which fails the tool call.

## Stats file

- Path: `~/.config/redacted/stats.jsonl`, or `REDACTED_STATS_FILE`.
- `cli::record_stats` calls `stats::record` after each hook run with at least one hit.
- One JSON line per run: `{"t":"<RFC 3339 UTC>","tool":"<tool_name>","by":{"<pattern>":<count>}}`. Created with mode 0600.
- Every write error is ignored, so stats never break the hook.
- `stats::aggregate` skips malformed lines. `stats::render` sorts by count, then name.

## Testing

| Layer | Where | What it pins |
| --- | --- | --- |
| Unit | `src/<module>/tests.rs`, a sibling of each implementation file | one case per built-in pattern (`builtin_pattern_cases`), learned matching, shape derivation, config merge, settings round trip, hook envelope bytes, fail closed |
| CLI | `tests/cli.rs` | the binary end to end: raw mode, hook mode, stats, audit, verify, init without a terminal, uninstall, pre-v2 notice, empty `HOME` |
| Golden | `tests/golden.rs`, `tests/fixtures/` | raw-mode stdout and stderr byte for byte against goldens recorded from the Go 0.7 binary |
| Corpus | `corpus/clean/*.txt`, tests in `src/scrub/tests.rs` | precision: no redaction in clean files; recall: every `builtin_pattern_cases` secret and learned secret is caught when planted in each file |
| Benchmark | `src/scrub/benchmark.rs`, `docs/BENCHMARK.md` | default config: 100% recall on plain placements and no redaction in clean files; the page is regenerated with `REDACTED_BENCHMARK_REPORT=docs/BENCHMARK.md cargo test detection_benchmark` |
| Migration | `scripts/migration-check.sh` | fresh install, v1 upgrade (notice once per session), v2 config |

- `src/fake_secrets.rs` builds synthetic secrets at test time, so no real-looking secret is committed.
- Golden fixtures are templates (`{{alnum:40}}`) expanded with a PRNG seeded from the file name.
- `every_builtin_pattern_has_a_test_case` fails when a pattern in `src/engine.yml` has no `builtin_pattern_cases` entry.

## Reading order

For someone learning Rust from this repo, read in this order. Each line names an idiom the file shows.

1. `src/main.rs`: `mod` declarations, `#[cfg(test)]` on a module, `fn main() -> ExitCode`.
2. `src/cli.rs`: clap derive (`Parser`, `Subcommand`); commands return `Result<(), String>` and `run` maps it to `ExitCode`; `?` with `map_err`; `matches!` with an `if` guard.
3. `src/config.rs`: `#[serde(default)]` and per-field `#[serde(default = "fn")]`; a hand-written `impl Default`; a generic `fn read_yaml<T: DeserializeOwned>`; `match` on a tuple with a guard; struct update syntax (`..merged`).
4. `src/settings.rs`: `serde_json::Value` instead of a typed struct, so unknown keys survive a rewrite; `let ... else`; `Value::take`; a match guard on `io::ErrorKind`.
5. `src/stats.rs`: importing a trait (`OpenOptionsExt`) to get its methods, behind `#[cfg(unix)]`; `BTreeMap` for sorted keys; ignoring errors with `let _ =`.
6. `src/verify.rs`: a `Copy` enum with a method; a parameter of type `impl Into<String>`.
7. `src/init.rs`: `Result<LearnedSecret, &'static str>`; `char_indices` to slice UTF-8 safely; `split_once` and `strip_prefix`; `serde_yaml::Value` to edit a file and keep unknown keys.
8. `src/scrub.rs`: child modules (`mod learned;`) and a `pub use` re-export; `include_str!`; `collect::<Result<_, _>>()`; `Option::get_or_insert_with`; `entry().or_default()`.
9. `src/scrub/go_regex.rs`: a `Peekable` char iterator driven by `while let`; returning `Option<&'static str>`.
10. `src/scrub/learned.rs`: an `impl Scrubber` block in a child module, with `pub(super)` methods; a labeled `continue 'runs`; slice patterns with bindings (`[quote @ (b'"' | b'\''), .., last]`).
11. `src/scrub/guards.rs`: a child module using its parent's private items (`use super::{Pattern, Scrubber}`); `matches!` on bytes; destructuring assignment (`(lower, letter) = (true, true)`).
12. `src/hook.rs`: `panic::catch_unwind` with `AssertUnwindSafe`; `#[derive(Serialize)]` structs with a lifetime `'a` and `#[serde(rename)]`; `&dyn Fn`; a `type` alias.
13. `src/fake_secrets.rs`: `thread_local!` with a `Cell<u64>` for a tiny PRNG.
14. `tests/cli.rs`: integration tests with `env!("CARGO_BIN_EXE_redacted")` and `Command` with piped stdin.
15. `tests/golden.rs`: a `move` closure that owns mutable PRNG state.
