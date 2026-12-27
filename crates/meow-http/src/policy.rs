use anyhow::{bail, ensure, Context, Result};
use http::{HeaderMap, HeaderName, HeaderValue};
use meow_module::{HttpsLine, HttpsSection};
use regex::{RegexSet, RegexSetBuilder};

#[derive(Default)]
pub struct PolicyBuilder {
    pub(crate) history: super::diagnostics::History,
    hosts: Vec<(String, bool)>,
    urls: Vec<String>,
    headers: Vec<HeaderRule>,
    #[cfg(all(
        feature = "scripts",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    pub(crate) scripts: crate::script::Scripts,
}

pub(crate) struct Policy {
    pub(crate) history: super::diagnostics::History,
    hosts: RegexSet,
    included: Vec<bool>,
    urls: RegexSet,
    headers: Vec<HeaderRule>,
    #[cfg(all(
        feature = "scripts",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    pub(crate) scripts: crate::script::Scripts,
}

struct HeaderRule {
    response: bool,
    field: HeaderName,
    action: Action,
}

enum Action {
    Add(HeaderValue),
    Delete,
    Replace(HeaderValue),
}

impl PolicyBuilder {
    pub fn extend(&mut self, lines: &[HttpsLine]) -> Result<()> {
        for line in lines {
            match line.section {
                HttpsSection::Mitm => self.hosts(&line.value),
                HttpsSection::HeaderRewrite => self.header(&line.value),
            }
            .with_context(|| format!("line {}", line.line))?;
        }
        Ok(())
    }

    fn hosts(&mut self, line: &str) -> Result<()> {
        let (name, value) = line
            .split_once('=')
            .context("expected hostname assignment")?;
        ensure!(
            name.trim().eq_ignore_ascii_case("hostname"),
            "only hostname is supported in [MITM]"
        );
        let value = value.trim();
        let (insert, list) = if let Some(tail) = value.strip_prefix("%INSERT%") {
            (true, tail)
        } else if let Some(tail) = value.strip_prefix("%APPEND%") {
            (false, tail)
        } else {
            self.hosts.clear();
            (false, value)
        };
        let start = self.hosts.len();
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            ensure!(self.hosts.len() < 4096, "too many MITM hosts");
            let pattern = item.strip_prefix('-').unwrap_or(item);
            let (host, port) = pattern.split_once(':').unwrap_or((pattern, "443"));
            let port = port.parse::<u16>().context("invalid MITM port")?;
            let host = super::dns_name(host);
            ensure!(
                !host.is_empty()
                    && !host.ends_with('.')
                    && host.len() <= 253
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.*?".contains(&b)),
                "invalid MITM hostname"
            );
            let glob = regex::escape(host)
                .replace(r"\*", "[a-z0-9._-]*")
                .replace(r"\?", "[a-z0-9._-]");
            let ports = if port == 0 {
                "[0-9]+".to_owned()
            } else {
                port.to_string()
            };
            self.hosts
                .push((format!(r"\A{glob}:{ports}\z"), !item.starts_with('-')));
        }
        if insert {
            self.hosts.rotate_left(start);
        }
        Ok(())
    }

    fn header(&mut self, mut line: &str) -> Result<()> {
        ensure!(self.headers.len() < 1024, "too many header rules");
        let first = token(&mut line)?;
        let (response, url) = match first {
            "http-request" => (false, token(&mut line)?),
            "http-response" => (true, token(&mut line)?),
            _ => (false, first),
        };
        let operation = token(&mut line)?;
        let field: HeaderName = token(&mut line)?.parse().context("invalid header name")?;
        ensure!(
            !protected(field.as_str()),
            "cannot rewrite routing, framing or connection headers"
        );
        let action = match operation {
            "header-del" if line.is_empty() => Action::Delete,
            "header-add" if !line.is_empty() => Action::Add(HeaderValue::from_str(line)?),
            "header-replace" if !line.is_empty() => Action::Replace(HeaderValue::from_str(line)?),
            _ => bail!("invalid or unsupported header operation"),
        };
        self.urls.push(url.to_owned());
        self.headers.push(HeaderRule {
            response,
            field,
            action,
        });
        Ok(())
    }

    pub(crate) fn compile(self) -> Result<Policy> {
        let (patterns, included): (Vec<_>, Vec<_>) = self.hosts.into_iter().unzip();
        let hosts = RegexSetBuilder::new(patterns)
            .case_insensitive(true)
            .unicode(false)
            .size_limit(2 << 20)
            .build()
            .map_err(|_| anyhow::anyhow!("MITM host list exceeds regex limit"))?;
        let urls = RegexSetBuilder::new(self.urls)
            .size_limit(2 << 20)
            .build()
            .map_err(|_| anyhow::anyhow!("invalid or oversized header URL regex set"))?;
        Ok(Policy {
            history: self.history,
            hosts,
            included,
            urls,
            headers: self.headers,
            #[cfg(all(
                feature = "scripts",
                not(target_env = "ohos"),
                any(target_os = "linux", target_os = "macos", target_os = "ios")
            ))]
            scripts: self.scripts,
        })
    }
}

fn token<'a>(line: &mut &'a str) -> Result<&'a str> {
    ensure!(!line.is_empty(), "missing header rewrite field");
    let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    *line = rest.trim_start();
    Ok(word)
}

pub(crate) fn protected(field: &str) -> bool {
    matches!(
        field,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "keep-alive"
            | "te"
            | "trailer"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

impl Policy {
    pub(crate) fn matches(&self, host: &str, port: u16) -> bool {
        let selected = self.selected(host, port);
        // Avoid retaining the browsing history of hosts outside this policy.
        if let Some(included) = selected {
            let mut event = self.history.event(host, "hostname");
            event.result = if included { "matched" } else { "excluded" };
        }
        selected == Some(true)
    }

    pub(crate) fn selected(&self, host: &str, port: u16) -> Option<bool> {
        if !meow_common::is_valid_host(host)
            || host.parse::<std::net::IpAddr>().is_ok()
            || host.contains(':')
        {
            return None;
        }
        self.hosts
            .matches(&format!("{}:{port}", super::dns_name(host)))
            .into_iter()
            .next()
            .map(|i| self.included[i])
    }

    pub(crate) fn rewrite(&self, url: &str, response: bool, headers: &mut HeaderMap) -> Result<()> {
        for index in self.urls.matches(url) {
            let rule = &self.headers[index];
            if rule.response != response {
                continue;
            }
            match &rule.action {
                Action::Delete => {
                    headers.remove(&rule.field);
                }
                Action::Replace(value) => {
                    if headers.contains_key(&rule.field) {
                        headers.try_insert(&rule.field, value.clone())?;
                    }
                }
                Action::Add(value) => {
                    headers.try_append(&rule.field, value.clone())?;
                }
            }
        }
        check_headers(headers)
    }
}

pub(crate) fn check_headers(headers: &HeaderMap) -> Result<()> {
    ensure!(
        headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 4)
            .sum::<usize>()
            <= 65536,
        "rewritten headers too large"
    );
    Ok(())
}
