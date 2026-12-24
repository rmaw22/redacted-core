# redacted reference

Everything about installing, configuring and running `redacted`. The [README](../README.md) is the short version.

- [Install](#install)
- [Setup: `redacted init`](#setup-redacted-init)
- [What it detects](#what-it-detects)
- [Configuration](#configuration)
- [Verify](#verify)
- [Stats](#stats)
- [Audit](#audit)
- [Uninstall](#uninstall)
- [Upgrading from 0.7](#upgrading-from-07)
- [Other tools](#other-tools)
- [Known limitations](#known-limitations)
- [Development](#development)

## Install

### curl (recommended)

```bash
curl -sSL https://raw.githubusercontent.com/svn-arv/redacted/main/install.sh | sh
redacted init
```

### Homebrew

```bash
brew tap svn-arv/tap
brew install redacted
redacted init
```

### Cargo

```bash
cargo install redacted-cli
redacted init
```

### Pre-built binaries

Download from [GitHub Releases](https://github.com/svn-arv/redacted/releases) for Linux and macOS (amd64/arm64) and Windows (amd64).

## Setup: `redacted init`

```bash
redacted init                      # learn from .env*, hook in ~/.claude/settings.json
redacted init --local              # hook in .claude/settings.local.json instead
redacted init --env .env.production
```

| Flag | Effect |
| --- | --- |
| *(none)* | Hook goes to `~/.claude/settings.json` (all projects). |
| `--local` | Hook goes to `.claude/settings.local.json` (this project). Learned entries still go to the global config. |
| `--env PATH` | Learn from this file and skip the `.env*` search. |

What `init` does, in order:

1. Requires an interactive terminal. Without one it exits 1 with `init needs an interactive terminal`.
2. Picks the env file: `--env PATH`, or the `.env*` files in the current directory.
   - Names containing `example`, `sample` or `template` are skipped.
   - One file is used directly. Several open a picker.
   - None found: it installs the hook only.
3. Reads `KEY=value` lines. Handles `export` and quotes. Commented-out assignments are offered too, since they leak like live ones; prose comments are skipped. Skips empty values.
4. Shows a multi-select, `Secrets to learn:`. Each row shows the key and the last 4 characters (values of 12+ characters only). Never the value.
   - Pre-ticked: values with at least 2 of {lowercase, uppercase, digit, other}. So `development` and `3000` start unticked.
   - On a re-run, rows already in the global config start ticked: `learned` (same key and value), `learned as <name>` (same value under another key) or `new value, kept as <name>_2` (same key, new value). Unticking one never removes the stored entry.
   - Not learnable, shown with the reason: under 8 characters (`too short`) or containing whitespace (`cannot match (contains spaces)`).
5. When a ticked value has a literal prefix, shows a second multi-select, `Also catch rotated keys for:`. Each row shows the key and the prefix a shape would store in plain text, for example `DB_PASS  stores "Kopi-Susu-" in plain text`. Nothing is ticked by default; a row left unticked is learned by hash only. Values already in the config are not offered.
6. Prints the merged `~/.config/redacted/config.yaml` and asks `Write it?` (default No).
   - No: exits 1 with `init: nothing written`. The hook is not installed.
   - Yes: writes the file with mode 0600, sets `version: 2`, merges `learned` entries by name and keeps every other key.
7. Registers `<absolute path of this binary> scrub` as a PostToolUse hook and as a PreToolUse hook with matcher `Monitor` ([Background commands](#background-commands-monitor)). An existing `redacted scrub` entry is replaced. Other hooks and settings are kept.
8. Prints a notice when only vendor signatures are active (no learned entries, heuristic off).

Safe to run again.

## What it detects

Three tiers run in this order on the same text. Each tier sees the markers the previous one wrote, so a span is never redacted twice.

| Tier | Source | Default | Marker |
| --- | --- | --- | --- |
| 1. Vendor signatures | built-in `src/engine.yml`, then your `engine.yml` `patterns` | on | `[REDACTED:<name> ...abcd]`; keyed patterns write `KEY= [REDACTED ...abcd]` |
| 2. Learned secrets | `learned` in `~/.config/redacted/config.yaml` | on once `init` writes entries | `[REDACTED:<name> ...abcd]`, no hint for values under 12 characters |
| 3. Entropy heuristic | `heuristic` in `~/.config/redacted/config.yaml` | off | `KEY= [REDACTED ...abcd]` |

The 0.7 keyword tier (`env_secret`, `yaml_secret`) is removed. Learned secrets replace it.

Recall by placement and precision on the clean corpus: see [docs/BENCHMARK.md](BENCHMARK.md).

### Vendor signatures

The `name` column is what `whitelist` takes. Keyed patterns match `KEY=value` or `KEY: value` and keep the key in the output.

| `name` | Matches |
| --- | --- |
| `aws_access_key` | `AKIA` or `ASIA` + 16 uppercase letters or digits |
| `aws_secret_key` | `aws_secret_access_key=` + 40 characters (keyed) |
| `github_fine_grained` | `github_pat_...` |
| `github_token` | `ghp_`, `ghs_`, `ghu_` |
| `github_oauth` | `gho_` |
| `github_refresh` | `ghr_` |
| `stripe_live` | `sk_live_`, `pk_live_`, `rk_live_` |
| `stripe_test` | `sk_test_`, `pk_test_`, `rk_test_` |
| `stripe_webhook_secret` | `whsec_` |
| `twilio_api_key` | `SK` + 32 hex |
| `twilio_account_sid` | `AC` + 32 hex |
| `digitalocean_token` | `dop_v1_` + 64 hex |
| `digitalocean_spaces` | `SPACES_ACCESS_KEY=`, `SPACES_SECRET_KEY=` (keyed) |
| `sentry_dsn` | `https://<32 hex>@<host>.ingest.sentry.io/<id>` |
| `sentry_user_token` | `sntryu_` |
| `slack_token` | `xoxa-`, `xoxb-`, `xoxe-`, `xoxp-`, `xoxr-`, `xoxs-` |
| `slack_webhook` | `https://hooks.slack.com/services/...` |
| `sendgrid_key` | `SG.<22+>.<22+>` |
| `hubspot_key` | `pat-<region>-<uuid>` |
| `anthropic_key` | `sk-ant-` |
| `openai_key` | `sk-proj-`, `sk-svcacct-`, `sk-admin-` |
| `openai_classic_key` | `sk-` + exactly 48 letters or digits |
| `google_api_key` | `AIza` + 35 characters |
| `google_api_key_v2` | `AQ.` + 40+ characters |
| `huggingface_token` | `hf_` |
| `groq_key` | `gsk_` |
| `openrouter_key` | `sk-or-v1-` |
| `xai_key` | `xai-` |
| `perplexity_key` | `pplx-` |
| `tavily_key` | `tvly-`, `tvly-dev-` |
| `langsmith_key` | `lsv2_pt_`, `lsv2_sk_` |
| `circleci_token` | `CCIPAT_` |
| `rubygems_key` | `rubygems_` |
| `newrelic_key` | `NRAK-` |
| `gitlab_pat` | `glpat-` |
| `npm_token` | `npm_` + 36 characters |
| `pypi_token` | `pypi-` |
| `private_key` | PEM block from `-----BEGIN ... PRIVATE KEY-----` to its END line |
| `private_key_truncated` | PEM block cut off before its END line |
| `gcp_sa_private_key` | `private_key` field of service-account JSON whose value starts with `-----BEGIN` (keyed) |
| `gcp_sa_key_id` | `"private_key_id": "<hex>"` (keyed) |
| `jwt` | `eyJ...` with three base64url segments |
| `auth_header` | `Authorization:` or `Proxy-Authorization:` + `Bearer`, `Basic` or `Token` + value (keyed) |
| `database_url` | `postgres://`, `postgresql://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`, `amqp://`, `amqps://` |
| `credentialed_url` | `scheme://user:pass@host` for any other scheme (for example `postgis://`) |
| `password_assignment` | a key ending in `password` or `passwd`, then `=` or `:`, then a value of 8+ characters (keyed). Covers `DB_PASSWORD=`, `db.password=`, `password: `, `"password": ` and libpq `password=` |

Built-in `allow_values` leave these alone: Anthropic transcript ids (`toolu_`, `msg_`, `req_`), placeholder URL passwords (`pass`, `password`, `USER:PASSWORD`, `<password>`), `org/repo#123` refs, version strings, credential-free localhost database URLs, and filler password values (`********`, `your-password-here`, lowercase `password` followed by digits).

### Learned secrets

- `init` stores, per value: `name` (the env key, lowercased), `sha256` of the value, `len` in bytes and, only for rows ticked under `Also catch rotated keys for:`, a `shape`. Never the value.
- A URL value with a password, such as `DATABASE_URL=postgres://admin:pw@host/db`, adds a second row, `database_url_password`. It holds the password alone, percent-decoded, so a log that prints only the password is caught too.
- Two values under one name are both kept. The newcomer gets the first free numeric suffix (`db_password_2`, `db_password_3`), and the redaction label shows which one matched. A value already learned is never added twice, whatever its key. `init` never removes an entry.
- A `shape` keeps the value's prefix in plain text, so it is opt-in. It is offered when the value has a literal prefix of 3+ characters ending in `_` or `-` within its first 12 characters, and the rest holds only letters, digits, `_` and `-`.
- The shape is the prefix, the rest's character set and a length band of plus or minus 4, for example `\bsk_live_[a-zA-Z0-9]{20,28}\b`. It also catches a rotated key with the same prefix.
- Matching runs shapes first, then exact hashes.
- Exact candidates: whole tokens, the part after each `=` or `:`, with trailing punctuation and one pair of quotes removed. A candidate is hashed only when its byte length equals some learned `len`.
- Learned entries are read from the global config only. `learned` in a project `.redacted.yaml` is ignored, and `verify` warns about it.

### Entropy heuristic (opt-in)

Off by default. With `heuristic.enabled: true` in the global config, a `KEY=value`, `KEY: value` or `KEY => value` is redacted when the value passes every threshold:

| Key | Default | Check |
| --- | --- | --- |
| `min_length` | 16 | value has at least this many characters |
| `max_length` | 128 | value has at most this many characters |
| `min_char_classes` | 3 | value has at least this many of {lowercase, uppercase, digit} |
| `min_entropy` | 3.5 | Shannon entropy of the value, in bits per character, is at least this |

- Each absent threshold takes its default. An explicit value is used as written, so an explicit 0 means 0, not the default.
- Read from the global config only.
- Skipped even when the thresholds pass:
  - keys that name an id: `id`, `uuid`, `*_id`, `*-id`, `*Id`, `*_uuid`, `*Uuid`
  - values inside a URL, values followed by `(` or `[`, and values equal to the key
  - values shaped like identifiers or code (`spaces.secret_key`, `Foo::Bar`)
  - lowercase words of 12 characters or fewer, and percent-encoded text that decodes to spaces
- A hex value of 24+ characters under a key ending in `_KEY` or `-KEY` is redacted even though hex has only 2 character classes.

### PII (opt-in)

Off by default. Catches customer contact data in tool output: it reduces exposure, never prevents it. Turn each type on in the global config:

```yaml
pii:
  email: true # marker [REDACTED:email ...y.id]
  phone: true # marker [REDACTED:phone ...0123]
  credit_card: true # marker [REDACTED:credit_card ...6467]
  iban: true # marker [REDACTED:iban ...5432]
  us_ssn: true # marker [REDACTED:us_ssn]
  nik: true # marker [REDACTED:nik ...0004]
  npwp: true # marker [REDACTED:npwp ....000]
  passport: true # marker [REDACTED:passport ...4567]
  bpjs: true # marker [REDACTED:bpjs ...7891]
  bank_account: true # marker [REDACTED:bank_account ...1946]
  address: true # marker [REDACTED:address]
  person_name: true # marker [REDACTED:person_name]
```

- `email` catches `local@domain.tld` anywhere in the text.
- `phone` catches E.164 (`+6281234567890`), `+` country code with spaced or dashed groups (`+44 20 7946 0958`), North American `(415) 555-0123` and `415-555-0123`, Indonesian local `0812-3456-7890` or `0812 3456 7890`, Indonesian mobile typed as one run (`081234567890`, 10 to 13 digits), and a landline with a bracketed area code (`(021) 5551234`). A number under an id key (`order_id: 081234567890`) is left alone.
- `credit_card` catches a payment card of 13 to 19 digits, as one run or in groups split by a space or dash (`4539 1488 0343 6467`, American Express `3400 000000 00009`). The number must start with a Visa, Mastercard, American Express, Discover, JCB, Diners Club or UnionPay prefix at that network's length and pass the Luhn check. The networks' published test numbers (`4242 4242 4242 4242`, `4111 1111 1111 1111` and the like) are left alone.
- `iban` catches an IBAN as one run (`DE89370400440532013000`) or in print form (`GB82 WEST 1234 5698 7654 32`). The country must be in the IBAN registry, the length must be that country's, and the mod-97 check digits must hold.
- `us_ssn` catches a dashed US Social Security number (`536-90-4399`), or nine bare digits right after the words `SSN` or `Social Security` (`number`, `no.`), as in `SSN: 536904399`. Either way the area must not be `000`, `666` or `900`-`999`, the group not `00` and the serial not `0000`. Its marker has no last-four hint, since those digits identify a person on their own.
- `nik` catches an Indonesian national identity number: 16 digits that open with a province code, hold a non-zero regency and district code and a birth date as `DDMMYY` (a woman's day is stored plus 40), and end in a non-zero serial. The same toggle catches a family card number (KK), which has the same layout: right after the words `KK` or `Kartu Keluarga` (`no.`, `nomor`) it is labeled `kk`, anywhere else `nik`.
- `npwp` catches an Indonesian taxpayer number in its dotted form, `01.234.567.8-901.000`, or 15 or 16 bare digits right after the word `NPWP` (`no.`, `nomor`), as in `NPWP 012345678901000`.
- `passport` catches a passport number only after the word `passport` or `paspor`: one or two letters and 6 to 8 digits, or 8 to 9 digits, as in `Passport No: A1234567`. Up to three words may sit between the word and a number that has letters (`Paspor Bu Siti nomor C7654321`); an all-digit number must follow the word directly or after `no.`, `number` or `nomor`. Formats differ by country and none can be checked, so the word is what makes it a passport.
- `bpjs` catches an Indonesian social security number right after the word `BPJS`, `JKN` or `KPJ` (`Kesehatan`, `Ketenagakerjaan`, `no.`, `nomor`): 13 digits or 11, as in `BPJS Kesehatan: 0001234567891`.
- `bank_account` catches an Indonesian bank account number of 10 to 16 digits, as one run or in groups split by a space or dash. It must follow the word `rekening`, `rek` or `norek` with up to three words between (`Rekening gaji: BCA 5270381946`), or come right after a bank's name: BCA, BNI, BRI, BSI, BTN, Mandiri, CIMB, Permata, Danamon, Maybank, Panin, OCBC, Jago or SeaBank.
- `address` catches an Indonesian street address: `Jl.`, `Jln.` or `Jalan`, then up to seven capitalised words and house numbers, then any run of `RT`, `RW`, `Kelurahan`, `Kecamatan` (`Kel.`, `Kec.`) and `Desa` parts, as in `Jl. Melati Raya No. 17, RT 004/RW 009, Kelurahan Jatiasih`. An `RT 004/RW 009` pair on its own is caught too. The match must hold a digit, so a street named in passing (`Jalan Sudirman macet`) is left alone, and so is a count (`Jalan Kaki 15 menit`). Its marker has no hint.
- `person_name` catches a name only where a label says it is one: after `Nama:` (also `Nama lengkap:`, and `Nama` with `karyawan`, `pegawai`, `pemohon`, `penerima`, `pengirim`, `pemilik`, `nasabah`, `pasien` or `peserta`), after `a.n.`, `a/n` or `atas nama`, or after `Pak`, `Bu`, `Bapak` or `Ibu`. The name is one to four capitalised words or initials. It ends before a weekday, a month or a company word (`PT`, `CV`, `Bank`), and a title is no name (`Pak RT`, `Bu Guru`, `Ibu Kota`). There is no name list and no model. Its marker has no hint.
- In the labeled forms the word stays and only the value is redacted. Up to four blanks or `: # = -` may sit between them.
- Limits of the identity and payment rows:
  - a 9-digit SSN, a 15-digit NPWP, a BPJS number, a bank account number or a passport number with no word naming it;
  - a 16-digit number that happens to pass the NIK field checks, such as some microsecond timestamps, is redacted as a NIK. The 16-digit NPWP that individuals now use is their NIK: it is labeled `npwp` right after the word NPWP and `nik` anywhere else;
  - a card that also reads as a NIK is labeled `nik` when both are on. It is still redacted;
  - an IBAN in print form directly followed by a four-character uppercase word is read as one longer number and fails the length check;
  - a BPJS or bank account number cannot be checked: any run of the right length after the word is redacted, a mobile number after a bank's name included (it is labeled `bank_account`);
  - driving licences, bank account numbers of other countries outside IBAN, and national ids of other countries.
- Limits of `address` and `person_name`:
  - a name with no label (`Siti minta cuti`), a name typed in lowercase, and a name after a title (`Pak Haji Ahmad`);
  - a street typed in lowercase (`jl. melati no 5`), a street with no number, RT or RW, and the city and postcode after the address;
  - capitalised words that directly follow a name or street on the same line are taken with it (`Pak Budi Jakarta`).
- Not caught by `email` and `phone`:
  - documentation and bot addresses: `example.com`, `example.net`, `example.org`, the `.example`, `.test`, `.invalid` and `.localhost` TLDs, `noreply@` and `no-reply@` senders, `*.noreply.github.com`;
  - the `user@host` part of a URL login (`scheme://user:pass@host`), which the URL patterns own;
  - ssh-style logins: `user@host:path` with the path right after the colon (scp, git remotes, shell prompts) and `user@host` after `ssh`, `scp`, `sftp`, `rsync` or `ssh-copy-id`. A bare `user@host` with neither is still redacted;
  - a `+` number at the start of a line in text holding a diff hunk header (`@@ `). Phones on added lines were never caught anyway: their own `+` follows the diff's `+`;
  - bare digit runs other than an Indonesian mobile number, and numbers glued to a word, version, IP or timestamp. A spaced `+` number in code, such as `x = y +12345678`, is still redacted;
  - dotted `415.555.0123`, which the version allow-list claims first, and `1-415-555-0123` without a `+`;
  - names and postal addresses.
- Read from the global config only. `whitelist: [email]` or `whitelist: [phone]` turns one off again, and so does any other row name.
- To keep your own address visible, add it to `allow_values` in `engine.yml`, for example `'^jane@acme\.dev$'`.

## Configuration

Two kinds of file. Each has a global copy and a project copy.

| File | Global | Project | Keys |
| --- | --- | --- | --- |
| config.yaml | `~/.config/redacted/config.yaml` | `.redacted.yaml` | `version`, `learned`, `heuristic`, `pii`, `whitelist`, `allow`, `ignore_internal_tools`, `override` |
| engine.yml | `~/.config/redacted/engine.yml` | `.redacted.engine.yml` | `patterns`, `allow_values`, `override` |

- The project file is read from the hook payload's `cwd`. Raw-text mode has no `cwd` and reads the global files only.
- A project file adds to the global one: lists are concatenated, `ignore_internal_tools` is on if either file sets it.
- `override: true` in a project file drops the global file. `version`, `learned`, `heuristic` and `pii` still come from the global file.
- A missing file is skipped. A file that does not parse withholds every hook output. The notice names the file; the parse error goes to stderr only, because it can quote the file. Raw-text and stream modes exit 1 with it.

Full examples: [config.example.yaml](../config.example.yaml), [engine.example.yml](../engine.example.yml).

`redacted config` prints `~/.config/redacted/config.yaml` as written. `redacted config --edit` opens it in `$VISUAL`, `$EDITOR` or `vi`, creating it with mode 0600 when missing. After the editor exits, a file that no longer parses or a pattern that no longer compiles is reported, with exit 1.

### config.yaml

```yaml
version: 2
learned: # written by `redacted init`, global file only
  - name: db_password
    sha256: <hex>
    len: 12
heuristic:
  enabled: true # thresholds use the defaults above
whitelist: # turn off built-in patterns by name
  - jwt
allow: # skip keyed matches that contain these names
  - SPACES_SECRET_KEY
ignore_internal_tools: false
```

| Key | Effect |
| --- | --- |
| `version` | `2` once `init` has run. A global file without it is a 0.7 config (see Upgrading from 0.7). |
| `learned` | List of `{name, sha256, len, shape}`. Global file only. |
| `heuristic` | `enabled` plus the four thresholds above. Global file only. |
| `whitelist` | Vendor or `engine.yml` pattern names to turn off. No effect on learned names or the heuristic (`secret_value`). |
| `allow` | Skips a vendor or heuristic match whose text contains one of these names (case-insensitive). Only keyed matches contain the key, so value-only patterns and learned secrets ignore this list. |
| `ignore_internal_tools` | Scrub Bash output only; every other tool passes through. |
| `override` | Project file only, see above. |

### engine.yml

```yaml
patterns: # run after the built-in patterns
  - name: acme_key
    regex: 'acme_[A-Za-z0-9]{32,}'
allow_values: # a match whose value fits one of these is kept
  - '^svc_[A-Za-z0-9]+$'
```

- `patterns` use Go RE2 syntax, as in 0.7. They are value-only: the whole match is replaced.
- `allow_values` is checked against the value of a keyed match, or the whole match of a value-only pattern. It does not apply to learned secrets.
- A pattern that fails to compile withholds every hook output. `redacted verify` reports it.
- `keywords`, `heuristic` and `value_safe_char` from a 0.7 `engine.yml` are ignored.

## Verify

```bash
redacted verify
```

Prints one line per check and exits 1 when any check fails.

| Check | Result |
| --- | --- |
| `binary` | Path of the running binary. |
| `global hook`, `local hook` | FAIL when the settings file is missing or invalid JSON, has no `redacted scrub` entry, or the entry's binary is gone. When one passes, the other shows SKIP. |
| `hook registered` | FAIL when neither file has the hook. |
| `monitor hook` | FAIL when neither file has the PreToolUse `Monitor` entry. Run `redacted init` again. |
| `config files` | Which of the four files exist. FAIL with the parse error when one does not parse. |
| `patterns load` | FAIL when a pattern or learned shape does not compile. |
| `test scrub` | FAIL when the built-in patterns miss a sample database URL. |
| `learned secrets` | Config version, number of learned entries, heuristic on or off. |
| `protection` | WARN when only vendor signatures are active. |
| `learned shapes` | WARN, naming the entries, when learned entries hold a `shape`, which keeps the start of the value in plain text. Expected for rows ticked under `Also catch rotated keys for:`; configs from earlier versions stored one for every prefixed value. The config cannot tell the two apart. Delete the `shape:` line to keep only the hash; `verify` never removes it. |
| `project learned` | WARN when `.redacted.yaml` holds `learned` entries, which are ignored. |

## Stats

```bash
redacted stats
```

```
Redactions: 1 across 1 hook runs

By pattern:
  aws_access_key         1
```

- Each hook run with a hit appends one line to `~/.config/redacted/stats.jsonl`: `{"t":"<UTC time>","tool":"<tool_name>","by":{"<pattern>":<count>}}`.
- Pattern names and counts only, never values. The file is created with mode 0600.
- `REDACTED_STATS_FILE` overrides the path.
- Raw-text mode records nothing.

## Audit

```bash
redacted audit
```

```
Scanned 42 files in ~/.claude/projects

1 secret found:

aws_access_key  ...0001
  seen     2026-12-12 to 2026-12-14, 2 sessions
  in       ! command, Bash output
  project  ~/code/myapp
  latest   ~/.claude/projects/-Users-me-code-myapp/<session>.jsonl:128
```

Finds secrets that are already saved in Claude Code transcripts, so you know which to rotate. It covers what the hooks missed: sessions from before the install and commands typed with `!`.

- Reads every session and subagent `.jsonl` and the `.txt` files in `tool-results` under `~/.claude/projects`, or `$CLAUDE_CONFIG_DIR/projects`. Other assistants are not covered.
- Read-only. It changes no transcript, sends nothing and records no stats.
- The same value counts as one secret however often it appears. The value is never printed, only the hint its redaction marker would show.
- Uses the global config and `engine.yml`. Project files are not read.
- Being in a transcript does not prove the model read it. Treat it as exposed anyway.
- Images and other base64 attachments are skipped, so a secret visible in a screenshot is not found.
- Example keys and test fixtures are reported too when they have the shape of a real key.
- Exits 0 whether or not it finds secrets, and 1 when a file could not be read.

## Uninstall

```bash
redacted uninstall           # both settings files
redacted uninstall --local   # .claude/settings.local.json only
```

- Removes the `redacted scrub` entries (PostToolUse and PreToolUse) from `~/.claude/settings.json` and `./.claude/settings.local.json`.
- Other hooks and settings are kept. A `PostToolUse`, `PreToolUse` or `hooks` key left empty is removed.
- The binary and `~/.config/redacted/config.yaml` stay.

## Upgrading from 0.7

1. Update the binary: run `install.sh` again or `brew upgrade redacted`.
2. Run `redacted verify`. If `global hook` says the hook's binary does not exist, `redacted init` registers the current one.
3. A global config without `version` is a v1 config. It has no `learned` entries, so only vendor signatures run.
4. While the config is v1, the first redaction in each session puts this line above the block `reason` (not in `updatedToolOutput`):
   ```
   [redacted] config is v1: run `redacted init` to learn your secrets.
   ```
5. Run `redacted init` to learn your secrets. It writes `version: 2` and keeps your other keys.

- The entropy heuristic now lives in `config.yaml` and stays off until `heuristic.enabled: true`.
- A 0.7 `engine.yml` still loads. Its `keywords`, `heuristic` thresholds and `value_safe_char` are ignored.

## Other tools

`redacted scrub` has two modes, picked from stdin:

| Mode | Input | Output | Exit |
| --- | --- | --- | --- |
| Hook (JSON) | a JSON object | block envelope on a hit, nothing otherwise | 0 once stdin is read |
| Raw text | anything else | scrubbed text on stdout, `[redacted] N secret(s) scrubbed` on stderr | 0, or 1 when a pattern does not compile |

- The JSON mode is Claude Code's PostToolUse contract. Other tools speak other contracts.
- Raw-text mode is the portable path: pipe text in, read scrubbed text out.
- Raw-text mode reads global config only, records no stats and ignores `ignore_internal_tools`.
- Text that is itself a JSON object is read as a hook payload. Without a `tool_response` field nothing is printed, even when it holds a secret. Wrap such text first, for example `{"tool_response":"<text>"}`, and read `hookSpecificOutput.updatedToolOutput`.

```bash
printf 'key AKIAEXAMPLEKEYID0001\n' | redacted scrub
# key [REDACTED:aws_access_key ...0001]
# stderr: [redacted] 1 secret(s) scrubbed
```

| Tool | Status |
| --- | --- |
| Claude Code | Works today. |
| OpenCode | Works through the plugin below. |
| Gemini CLI, GitHub Copilot CLI, Codex CLI, Amp | Hooks can replace tool output. Adapters are planned. |
| Cursor | Hooks can replace MCP tool output only. |
| Windsurf, Cline, Roo Code, Kiro, Zed | No hook can replace tool output. |

The 0.7 OpenCode plugin was a separate TypeScript port of the patterns. 1.0.0 removed it: the `redacted` binary is the only scrubber. The OpenCode plugin below calls the binary instead.

### OpenCode

```bash
redacted init --format opencode           # ~/.config/opencode/plugins/redacted.ts
redacted init --format opencode --local   # .opencode/plugins/redacted.ts
```

- `init --format opencode` learns from `.env` as usual, then writes the plugin file instead of touching Claude Code settings. Copying [`plugins/opencode/redacted.ts`](../plugins/opencode/redacted.ts) into either folder works too.
- `init` pins the absolute path of the binary it runs from, as it does for the Claude Code hook, so a writable `PATH` directory cannot swap the scrubber. A hand-copied file runs `redacted` from `PATH`. `REDACTED_BIN` overrides either.
- After every tool call it pipes the output through `redacted scrub --format opencode --cwd <project>` and puts the result in place of the output the model reads. The project config in that folder applies, as in hook mode.
- Every string in the output is scrubbed: built-in tools' `title`, `output` and `metadata`, and an MCP tool's raw result as a whole.
- With `ignore_internal_tools: true`, only the `bash` tool is scrubbed.
- If the binary is missing, crashes or prints no JSON, the plugin throws and OpenCode fails the tool call, so no raw output shows. A config that does not parse withholds every string instead.
- `redacted verify --format opencode` checks the plugin file is ours. `redacted uninstall --format opencode` removes it and leaves other plugins alone.

### Streaming

`redacted scrub --stream [--cwd DIR]` scrubs stdin line by line and prints each line as soon as it is complete, so `tail -f app.log | redacted scrub --stream` stays live.

- It never switches to hook mode: a line that is a JSON object is scrubbed as text.
- `--cwd DIR` also reads the project config in `DIR`, as hook mode does with the payload's `cwd`. Without it, global config only.
- A line containing `-----BEGIN` is held until a line containing `-----END`, so a PEM key is redacted as one block. With no END line, the block is released once 64 lines are held.
- If the scrubber fails on a line, `[redacted] line withheld` replaces it and the stream goes on.
- No stats are recorded and nothing is printed on stderr.
- Claude Code's Monitor tool is the reason: its events skip PostToolUse, so the filter must run inside the monitored command ([#58](https://github.com/svn-arv/redacted/issues/58)).

### Background commands (Monitor)

`redacted init` also registers `redacted scrub` as a PreToolUse hook with matcher `Monitor`. Before a Monitor command runs, the hook rewrites it to:

```
bash -c '<command>' 2>&1 | '<redacted binary>' scrub --stream --cwd '<project dir>'
```

The command is passed to `bash -c` as one quoted word, so nothing in it can close the wrapper and run outside the filter.

- Each output line reaches the model only after the stream filter, line by line.
- `2>&1` is deliberate: Monitor turns only stdout into events, but stderr lands in an output file the model can read.
- Other `tool_input` fields (`description`, `timeout_ms`) are kept. Every Monitor command is wrapped; with both a global and a local hook it is filtered twice, which is harmless.
- A WebSocket monitor (`ws`) is denied: its frames never pass through a shell.
- A Monitor call the hook cannot rewrite is denied, never run unfiltered.
- The hook never approves the call. Claude Code applies the rewrite and then runs its usual permission check on the new command, so a permission rule written for the bare command may now prompt.
- Bash `run_in_background` is not covered.
- Installed before this hook existed? Run `redacted init` again; `redacted verify` fails `monitor hook` until you do.

## Known limitations

- Learned secrets match as whole tokens. One embedded mid-token, such as in a URL path, passes unless a vendor pattern catches it.
- A learned shape also matches a non-secret with the same prefix and similar length. Tick a rotated key in `init` only when the prefix it shows is not itself secret.
- With the heuristic on, a high-entropy identifier that mixes case and digits (some tool or request ids) may be redacted. The 4-character hint makes these easy to spot.
- Every pattern scans the full output in turn, after a substring prefilter. Multi-megabyte output adds noticeable latency per call.
- Commands typed at the Claude Code prompt with `!` are not tool calls. Their output reaches the model unscrubbed.

## Development

```bash
git clone https://github.com/svn-arv/redacted.git
cd redacted
cargo build --release
cargo test
```

- How the code fits together: [docs/ARCHITECTURE.md](ARCHITECTURE.md).
- Checks, tests and adding a detection rule: [CONTRIBUTING.md](../CONTRIBUTING.md).
