//! Zero-dependency parser for the embedded `engine.yml` ruleset.
//! Keeps `redacted-core` free of `serde_yaml` and `unsafe-libyaml`.

#[derive(Debug)]
pub(super) struct BuiltinEngine {
    pub value_safe_char: String,
    pub allow_values: Vec<String>,
    pub patterns: Vec<BuiltinPattern>,
}

#[derive(Debug)]
pub(super) struct BuiltinPattern {
    pub name: String,
    pub regex: String,
    pub includes_key: bool,
    pub prefilters: Vec<String>,
    pub prefilters_ignore_case: Vec<String>,
    pub opt_in: bool,
    pub hint: bool,
}

impl BuiltinPattern {
    fn new() -> Self {
        Self {
            name: String::new(),
            regex: String::new(),
            includes_key: false,
            prefilters: Vec::new(),
            prefilters_ignore_case: Vec::new(),
            opt_in: false,
            hint: true,
        }
    }
}

#[derive(Default, PartialEq, Eq)]
enum Section {
    #[default]
    None,
    AllowValues,
    Patterns,
}

#[derive(Clone, Copy)]
enum ListField {
    Prefilters,
    PrefiltersIgnoreCase,
}

#[derive(Default)]
struct Parser {
    value_safe_char: Option<String>,
    allow_values: Vec<String>,
    patterns: Vec<BuiltinPattern>,
    section: Section,
    active_list: Option<ListField>,
}

pub(super) fn parse(input: &str) -> Result<BuiltinEngine, String> {
    let mut parser = Parser::default();
    for (index, raw_line) in input.lines().enumerate() {
        parser.parse_line(index + 1, raw_line)?;
    }
    parser.finish()
}

impl Parser {
    fn parse_line(&mut self, line_no: usize, raw_line: &str) -> Result<(), String> {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            return self.parse_top_level(trimmed, line_no);
        }
        match self.section {
            Section::AllowValues => {
                let item = trimmed
                    .strip_prefix("- ")
                    .ok_or_else(|| err(line_no, "expected list item under allow_values"))?;
                self.allow_values.push(parse_scalar(item, line_no)?);
                Ok(())
            }
            Section::Patterns => self.parse_pattern_line(indent, trimmed, line_no),
            Section::None => Err(err(line_no, "unexpected indentation")),
        }
    }

    fn parse_top_level(&mut self, line: &str, line_no: usize) -> Result<(), String> {
        self.active_list = None;
        let (key, value) = split_key_value(line, line_no)?;
        match key {
            "value_safe_char" => {
                self.value_safe_char = Some(parse_scalar(value, line_no)?);
                self.section = Section::None;
            }
            "allow_values" if value.is_empty() => self.section = Section::AllowValues,
            "patterns" if value.is_empty() => self.section = Section::Patterns,
            "allow_values" | "patterns" => {
                return Err(err(line_no, "expected block sequence"));
            }
            other => return Err(err(line_no, &format!("unknown key {other:?}"))),
        }
        Ok(())
    }

    fn parse_pattern_line(
        &mut self,
        indent: usize,
        trimmed: &str,
        line_no: usize,
    ) -> Result<(), String> {
        if let Some(after_dash) = trimmed.strip_prefix("- ") {
            if indent <= 2 {
                self.active_list = None;
                self.patterns.push(BuiltinPattern::new());
                return self.parse_pattern_field(after_dash, line_no);
            }
            return self.push_active_list_item(after_dash, line_no);
        }
        self.active_list = None;
        self.parse_pattern_field(trimmed, line_no)
    }

    fn push_active_list_item(&mut self, raw: &str, line_no: usize) -> Result<(), String> {
        let Some(field) = self.active_list else {
            return Err(err(line_no, "unexpected list item"));
        };
        let value = parse_scalar(raw, line_no)?;
        let pattern = self
            .patterns
            .last_mut()
            .ok_or_else(|| err(line_no, "list item without parent pattern"))?;
        match field {
            ListField::Prefilters => pattern.prefilters.push(value),
            ListField::PrefiltersIgnoreCase => pattern.prefilters_ignore_case.push(value),
        }
        Ok(())
    }

    fn parse_pattern_field(&mut self, kv: &str, line_no: usize) -> Result<(), String> {
        let (key, value) = split_key_value(kv, line_no)?;
        let pattern = self
            .patterns
            .last_mut()
            .ok_or_else(|| err(line_no, "pattern field before '- name:'"))?;
        match key {
            "name" => pattern.name = parse_scalar(value, line_no)?,
            "regex" => pattern.regex = parse_scalar(value, line_no)?,
            "includes_key" => pattern.includes_key = parse_bool(value, line_no)?,
            "opt_in" => pattern.opt_in = parse_bool(value, line_no)?,
            "hint" => pattern.hint = parse_bool(value, line_no)?,
            "prefilters" => {
                self.set_list_field(ListField::Prefilters, value, line_no)?;
            }
            "prefilters_ignore_case" => {
                self.set_list_field(ListField::PrefiltersIgnoreCase, value, line_no)?;
            }
            other => return Err(err(line_no, &format!("unknown pattern field {other:?}"))),
        }
        Ok(())
    }

    fn set_list_field(
        &mut self,
        field: ListField,
        raw_value: &str,
        line_no: usize,
    ) -> Result<(), String> {
        if raw_value.is_empty() {
            self.active_list = Some(field);
            return Ok(());
        }
        let items = parse_flow_list(raw_value, line_no)?;
        let pattern = self
            .patterns
            .last_mut()
            .ok_or_else(|| err(line_no, "list field without parent pattern"))?;
        match field {
            ListField::Prefilters => pattern.prefilters = items,
            ListField::PrefiltersIgnoreCase => pattern.prefilters_ignore_case = items,
        }
        Ok(())
    }

    fn finish(self) -> Result<BuiltinEngine, String> {
        let value_safe_char = self
            .value_safe_char
            .ok_or_else(|| "engine.yml: missing value_safe_char".to_string())?;
        for pattern in &self.patterns {
            if pattern.name.is_empty() {
                return Err("engine.yml: pattern missing name".to_string());
            }
            if pattern.regex.is_empty() {
                return Err(format!(
                    "engine.yml: pattern {} missing regex",
                    pattern.name
                ));
            }
        }
        Ok(BuiltinEngine {
            value_safe_char,
            allow_values: self.allow_values,
            patterns: self.patterns,
        })
    }
}

fn err(line_no: usize, message: &str) -> String {
    format!("engine.yml line {line_no}: {message}")
}

fn split_key_value(line: &str, line_no: usize) -> Result<(&str, &str), String> {
    let (key, rest) = line
        .split_once(':')
        .ok_or_else(|| err(line_no, "expected 'key: value'"))?;
    Ok((key.trim(), rest.trim()))
}

fn parse_bool(raw: &str, line_no: usize) -> Result<bool, String> {
    match strip_inline_comment(raw) {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(err(line_no, &format!("expected boolean, got {other:?}"))),
    }
}

fn parse_scalar(raw: &str, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return parse_single_quoted(rest, line_no);
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        return parse_double_quoted(rest, line_no);
    }
    Ok(strip_inline_comment(trimmed).to_string())
}

fn parse_single_quoted(rest: &str, line_no: usize) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
                continue;
            }
            let tail: String = chars.collect();
            ensure_comment_or_empty(&tail, line_no)?;
            return Ok(out);
        }
        out.push(ch);
    }
    Err(err(line_no, "unterminated single-quoted string"))
}

fn parse_double_quoted(rest: &str, line_no: usize) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                let tail: String = chars.collect();
                ensure_comment_or_empty(&tail, line_no)?;
                return Ok(out);
            }
            '\\' => out.push(unescape_double(chars.next(), line_no)?),
            other => out.push(other),
        }
    }
    Err(err(line_no, "unterminated double-quoted string"))
}

fn unescape_double(escaped: Option<char>, line_no: usize) -> Result<char, String> {
    match escaped {
        Some('"') => Ok('"'),
        Some('\\') => Ok('\\'),
        Some('n') => Ok('\n'),
        Some('r') => Ok('\r'),
        Some('t') => Ok('\t'),
        Some(other) => Err(err(line_no, &format!("unsupported escape \\{other}"))),
        None => Err(err(line_no, "unterminated escape sequence")),
    }
}

fn parse_flow_list(raw: &str, line_no: usize) -> Result<Vec<String>, String> {
    let stripped = raw
        .strip_prefix('[')
        .ok_or_else(|| err(line_no, "expected '[' for flow list"))?;
    let (inner, tail) = split_flow_bounds(stripped, line_no)?;
    ensure_comment_or_empty(tail, line_no)?;
    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }
    split_flow_items(inner)
        .into_iter()
        .map(|item| parse_scalar(item, line_no))
        .collect()
}

fn split_flow_bounds(stripped: &str, line_no: usize) -> Result<(&str, &str), String> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in stripped.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            ']' => return Ok((&stripped[..idx], &stripped[idx + 1..])),
            _ => {}
        }
    }
    Err(err(line_no, "unterminated flow list"))
}

fn split_flow_items(inner: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            ',' => {
                items.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    items.push(&inner[start..]);
    items
}

fn ensure_comment_or_empty(tail: &str, line_no: usize) -> Result<(), String> {
    let trimmed = tail.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        Ok(())
    } else {
        Err(err(
            line_no,
            &format!("unexpected trailing text {trimmed:?}"),
        ))
    }
}

fn strip_inline_comment(raw: &str) -> &str {
    for (idx, ch) in raw.char_indices() {
        if ch == '#' && (idx == 0 || raw.as_bytes()[idx - 1].is_ascii_whitespace()) {
            return raw[..idx].trim_end();
        }
    }
    raw.trim_end()
}

#[cfg(test)]
mod tests;
