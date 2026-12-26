use super::{parse_line, Directive, MAX_BYTES, MAX_LINE};
use anyhow::{ensure, Context, Result};
use std::collections::BTreeMap;
use std::sync::Arc;

/// A named Surge script declaration. URLs and arguments may contain secrets.
pub struct Script {
    pub line: usize,
    pub name: String,
    /// Display provenance from an expanded profile or the enclosing module.
    pub from_module: Option<Arc<str>>,
    pub kind: String,
    pub script_path: String,
    pub pattern: Option<String>,
    pub requires_body: Option<bool>,
    pub max_size: Option<u64>,
    pub debug: Option<bool>,
    pub options: BTreeMap<String, String>,
}

/// Parse a standalone list or a pasted Surge [Script] section. No other
/// section can introduce rules or change the profile's HTTPS policy here.
pub fn parse_scripts<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    os: &str,
) -> Result<Vec<Script>> {
    let mut scripts = Vec::new();
    let mut remaining = MAX_BYTES;
    let arguments = BTreeMap::new();
    for (i, line) in lines.into_iter().enumerate() {
        let number = i + 1;
        let location = || format!("script line {number}");
        ensure!(
            line.len() <= MAX_LINE && !line.contains(['\r', '\n']),
            "script line {number}: expected a single line up to 64 KiB"
        );
        let line = line.trim();
        if line.eq_ignore_ascii_case("[Script]") {
            continue;
        }
        ensure!(
            !line.starts_with('['),
            "script line {number}: expected [Script]"
        );
        if let Some(directive) =
            parse_line(line, &arguments, os, &mut remaining).with_context(location)?
        {
            scripts.push(Script::parse(number, &directive).with_context(location)?);
        }
    }
    Ok(scripts)
}

impl std::fmt::Debug for Script {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Script")
            .field("line", &self.line)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Script {
    pub(super) fn parse(line: usize, directive: &Directive<'_>) -> Result<Self> {
        let (name, fields) = directive
            .value
            .split_once('=')
            .context("expected named script")?;
        let name = name.trim();
        ensure!(!name.is_empty(), "missing script name");
        let mut options = BTreeMap::new();
        let mut rest = fields.trim();
        while !rest.is_empty() {
            let (key, tail) = rest.split_once('=').context("expected script option")?;
            let key = key.trim().to_ascii_lowercase();
            ensure!(
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "invalid script option"
            );
            let (value, next) = read_value(tail.trim_start())?;
            ensure!(
                options.insert(key, value).is_none(),
                "duplicate script option"
            );
            rest = next.trim_start();
        }
        let kind = options
            .remove("type")
            .filter(|v| !v.is_empty())
            .context("missing script type")?;
        let script_path = options
            .remove("script-path")
            .filter(|v| !v.is_empty())
            .context("missing script-path")?;
        let pattern = options.remove("pattern");
        if matches!(kind.as_str(), "http-request" | "http-response") {
            ensure!(
                pattern.as_ref().is_some_and(|v| !v.is_empty()),
                "missing script pattern"
            );
        }
        let requires_body = options
            .remove("requires-body")
            .as_deref()
            .map(flag)
            .transpose()?;
        let debug = options.remove("debug").as_deref().map(flag).transpose()?;
        let max_size = match options.remove("max-size").as_deref() {
            None => None,
            Some("-1") => Some(u64::MAX),
            Some(value) => Some(value.parse().context("invalid script max-size")?),
        };
        Ok(Self {
            line,
            name: name.to_owned(),
            from_module: directive.from_module.map(Arc::from),
            kind,
            script_path,
            pattern,
            requires_body,
            max_size,
            debug,
            options,
        })
    }
}

fn flag(value: &str) -> Result<bool> {
    match value {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => anyhow::bail!("invalid script flag"),
    }
}

// Preserve regex escapes and commas in quantifiers. Quoted values may
// contain entire assignments, e.g. argument="a=1,b=2".
fn read_value(input: &str) -> Result<(String, &str)> {
    if let Some(quoted) = input.strip_prefix('"') {
        let mut value = String::new();
        let mut chars = quoted.chars();
        while let Some(ch) = chars.next() {
            if ch == '"' {
                let rest = chars.as_str().trim_start();
                let next = if rest.is_empty() {
                    ""
                } else {
                    rest.strip_prefix(',')
                        .context("expected comma after quoted script option")?
                };
                return Ok((value, next));
            }
            if ch == '\\' && chars.as_str().starts_with(['"', '\\']) {
                value.push(chars.next().unwrap());
            } else {
                value.push(ch);
            }
        }
        anyhow::bail!("unterminated script option");
    }
    for (i, _) in input.match_indices(',') {
        let tail = input[i + 1..].trim_start();
        let key = tail.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '-');
        if key.len() < tail.len() && key.trim_start().starts_with('=') {
            return Ok((input[..i].trim_end().to_owned(), tail));
        }
    }
    Ok((input.trim_end().to_owned(), ""))
}
