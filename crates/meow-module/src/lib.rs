//! Surge profile patches. Parsing is independent of the filesystem, network and tunnel.
//! HTTPS directives retain their original line numbers for admission diagnostics.

use std::collections::BTreeMap;

use anyhow::{bail, ensure, Context, Result};

mod script;
pub use script::{parse_scripts, Script};

pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Default)]
pub struct Module {
    pub metadata: BTreeMap<String, String>,
    pub rules: Vec<RuleLine>,
    pub https: Vec<HttpsLine>,
    /// Entries appear in declaration order, even across repeated sections.
    pub scripts: Vec<Script>,
    pub ignored_sections: Vec<(usize, String)>,
    pub platform_mismatch: bool,
}

#[derive(Debug)]
pub struct RuleLine {
    pub line: usize,
    pub translated: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsSection {
    Mitm,
    HeaderRewrite,
}

#[derive(Debug)]
pub struct HttpsLine {
    pub section: HttpsSection,
    pub line: usize,
    pub value: String,
}

/// Parse a single module for a target OS (e.g. "linux", "macos", "ios" or "tvos").
/// Diagnostic locations are one-based and refer to the original module.
pub fn parse(text: &str, arguments: &BTreeMap<String, String>, os: &str) -> Result<Module> {
    ensure!(text.len() <= MAX_BYTES, "module exceeds 4 MiB");
    let text = text.trim_start_matches('\u{feff}');
    let mut module = Module::default();
    let mut defaults = BTreeMap::new();
    let mut lines = text.lines().enumerate().peekable();
    while let Some(&(index, line)) = lines.peek() {
        let number = index + 1;
        ensure!(line.len() <= MAX_LINE, "line {number}: too long");
        let line = line.trim();
        if line.starts_with('[') {
            break;
        }
        lines.next();
        if let Some(meta) = line.strip_prefix("#!") {
            let Some((key, value)) = meta.split_once('=') else {
                bail!("line {number}: malformed metadata");
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "system" => {
                    module.platform_mismatch |=
                        !value.split(',').any(|item| same_system(item.trim(), os));
                }
                "requirement" => {
                    module.platform_mismatch |=
                        !requirement(value, os).with_context(|| format!("line {number}"))?;
                }
                "arguments" => {
                    for entry in value.split(',') {
                        let (name, default) = entry.split_once(':').unwrap_or((entry, ""));
                        let name = name.trim();
                        ensure!(
                            !name.is_empty()
                                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                            "line {number}: invalid argument name"
                        );
                        ensure!(
                            defaults.insert(name, default.trim()).is_none(),
                            "line {number}: duplicate argument"
                        );
                    }
                }
                _ => {}
            }
            module.metadata.insert(key, value.to_owned());
        } else {
            ensure!(is_comment(line), "line {number}: expected section header");
        }
    }
    ensure!(lines.peek().is_some(), "module has no sections");
    if module.platform_mismatch {
        return Ok(module);
    }
    for (key, value) in arguments {
        let slot = defaults
            .get_mut(key.as_str())
            .context("undeclared module argument")?;
        ensure!(
            !value.contains(['\r', '\n', '\0']),
            "invalid argument value"
        );
        *slot = value;
    }

    enum Section {
        Rules,
        Scripts,
        Https(HttpsSection),
        Ignored,
    }
    let mut active = Section::Ignored;
    let mut remaining = MAX_BYTES;
    let module_name = module
        .metadata
        .get("name")
        .map(|name| std::sync::Arc::<str>::from(name.as_str()));
    for (index, line) in lines {
        let number = index + 1;
        ensure!(line.len() <= MAX_LINE, "line {number}: too long");
        let line = line.trim();
        if let Some(header) = line.strip_prefix('[') {
            let section = header
                .strip_suffix(']')
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains(['[', ']']))
                .with_context(|| format!("line {number}: invalid section header"))?;
            active = match section.to_ascii_lowercase().as_str() {
                "rule" => Section::Rules,
                "script" => Section::Scripts,
                "mitm" => Section::Https(HttpsSection::Mitm),
                "header rewrite" => Section::Https(HttpsSection::HeaderRewrite),
                _ => {
                    module.ignored_sections.push((number, section.to_owned()));
                    Section::Ignored
                }
            };
            continue;
        }
        if matches!(active, Section::Ignored) {
            continue;
        }
        let location = || format!("line {number}");
        let Some(directive) =
            parse_line(line, &defaults, os, &mut remaining).with_context(location)?
        else {
            continue;
        };
        match active {
            Section::Rules => module.rules.push(RuleLine {
                line: number,
                translated: translate(&directive.value).with_context(location)?,
            }),
            Section::Scripts => {
                let mut script = Script::parse(number, &directive).with_context(location)?;
                if script.from_module.is_none() {
                    script.from_module.clone_from(&module_name);
                }
                module.scripts.push(script);
            }
            Section::Https(section) => module.https.push(HttpsLine {
                section,
                line: number,
                value: directive.value,
            }),
            Section::Ignored => unreachable!(),
        }
    }
    Ok(module)
}

fn same_system(value: &str, os: &str) -> bool {
    value.eq_ignore_ascii_case(os)
        || (value.eq_ignore_ascii_case("mac") && os.eq_ignore_ascii_case("macos"))
}

// Never infer a Surge CORE_VERSION from a Meow version.
fn requirement(expression: &str, os: &str) -> Result<bool> {
    let expression = expression.trim().trim_matches('"');
    let compare = expression
        .strip_prefix("SYSTEM")
        .context("unsupported requirement")?
        .trim_start();
    let (negative, value) = if let Some(value) = compare.strip_prefix("!=") {
        (true, value)
    } else {
        (
            false,
            compare
                .strip_prefix("==")
                .or_else(|| compare.strip_prefix('='))
                .context("unsupported SYSTEM comparison")?,
        )
    };
    let value = value.trim();
    let value = value
        .strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric()))
        .context("expected a quoted SYSTEM value")?;
    Ok(same_system(value, os) != negative)
}

fn is_comment(line: &str) -> bool {
    line.is_empty() || line.starts_with('#') || line.starts_with("//") || line.starts_with(';')
}

struct Directive<'a> {
    value: String,
    from_module: Option<&'a str>,
}

// A literal " #" or " //" inside a quoted script argument is data.
fn split_comment(line: &str) -> (&str, &str) {
    let mut quoted = false;
    let mut escaped = false;
    let mut space = false;
    for (i, ch) in line.char_indices() {
        if !quoted && space && (matches!(ch, '#' | ';') || line[i..].starts_with("//")) {
            return (line[..i].trim_end(), &line[i..]);
        }
        if ch == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = ch == '\\' && !escaped;
        space = ch.is_whitespace();
    }
    (line, "")
}

fn parse_line<'a>(
    line: &'a str,
    arguments: &BTreeMap<&str, &str>,
    os: &str,
    remaining: &mut usize,
) -> Result<Option<Directive<'a>>> {
    let mut line = line;
    if let Some(rest) = line.strip_prefix("#!REQUIREMENT ") {
        let rest = rest.trim_start();
        let (condition, rule) = if let Some(quoted) = rest.strip_prefix('"') {
            quoted.split_once('"')
        } else {
            rest.split_once(char::is_whitespace)
        }
        .context("missing conditional rule")?;
        if !requirement(condition, os)? {
            return Ok(None);
        }
        line = rule.trim();
    } else if is_comment(line) {
        return Ok(None);
    }
    let (mut line, comment) = split_comment(line);
    if let Some(condition) = comment
        .strip_prefix("#!REQUIREMENT ")
        .or_else(|| comment.strip_prefix("//!REQUIREMENT "))
    {
        if !requirement(condition, os)? {
            return Ok(None);
        }
    }
    let from_module = comment
        .strip_prefix("#!FROM-MODULE:")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut expanded = String::new();
    while let Some((prefix, tail)) = line.split_once("{{{") {
        let (name, rest) = tail.split_once("}}}").context("unclosed argument")?;
        let value = arguments.get(name).context("undeclared argument")?;
        ensure!(
            expanded.len() + prefix.len() + value.len() <= MAX_LINE,
            "expanded line too long"
        );
        expanded.push_str(prefix);
        expanded.push_str(value);
        line = rest;
    }
    expanded.push_str(line);
    ensure!(expanded.len() <= MAX_LINE, "expanded line too long");
    *remaining = remaining
        .checked_sub(expanded.len())
        .context("expanded module exceeds 4 MiB")?;
    Ok(Some(Directive {
        value: expanded,
        from_module,
    }))
}

fn translate(line: &str) -> Result<String> {
    let mut fields = line.split(',').map(str::trim);
    let kind = fields.next().unwrap_or_default().to_ascii_uppercase();
    let payload = fields
        .next()
        .filter(|v| !v.is_empty())
        .context("missing rule payload")?;
    let policy = fields
        .next()
        .filter(|v| !v.is_empty())
        .context("missing policy")?;
    let target = match kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR"
        | "PROCESS-NAME" | "SRC-PORT" | "IN-PORT" => kind.as_str(),
        "SRC-IP" => "SRC-IP-CIDR",
        "DEST-PORT" => "DST-PORT",
        "PROTOCOL"
            if payload.eq_ignore_ascii_case("tcp") || payload.eq_ignore_ascii_case("udp") =>
        {
            "NETWORK"
        }
        _ => bail!("unsupported Surge rule type or protocol"),
    };
    let suffix = match fields.next() {
        None => "",
        Some(flag)
            if matches!(target, "IP-CIDR" | "IP-CIDR6")
                && flag.eq_ignore_ascii_case("no-resolve") =>
        {
            ",no-resolve"
        }
        _ => bail!("unsupported rule modifier"),
    };
    ensure!(fields.next().is_none(), "unexpected trailing rule fields");
    if target == "SRC-IP-CIDR" && !payload.contains('/') {
        let ip: std::net::IpAddr = payload.parse().context("invalid source address")?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        return Ok(format!("{target},{ip}/{bits},{policy}"));
    }
    if matches!(target, "DST-PORT" | "SRC-PORT" | "IN-PORT") && payload.starts_with(['<', '>']) {
        let (comparison, value) = payload.split_at(
            payload
                .find(|c: char| c.is_ascii_digit())
                .context("missing port")?,
        );
        let port: u16 = value.parse().context("invalid port comparison")?;
        let range = match comparison {
            "<" => format!("0-{}", port.checked_sub(1).context("empty port range")?),
            "<=" => format!("0-{port}"),
            ">" => format!("{}-65535", port.checked_add(1).context("empty port range")?),
            ">=" => format!("{port}-65535"),
            _ => bail!("invalid port comparison"),
        };
        return Ok(format!("{target},{range},{policy}"));
    }
    Ok(format!("{target},{payload},{policy}{suffix}"))
}

#[cfg(test)]
mod tests;
