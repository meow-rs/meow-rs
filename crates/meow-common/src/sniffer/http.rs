use super::SniffResult;
use smol_str::SmolStr;

/// Parse the HTTP `Host:` header from the first request bytes.
///
/// Returns `None` if the buffer does not look like HTTP/1.x or has no Host
/// header — or has more than one: a duplicated `Host:` makes the authority
/// ambiguous (RFC 9110 §5.4 permits refusing it outright, and the HTTP
/// listener does refuse it with 400), so no name is adopted rather than
/// guessing which of the two the peer honoured.
/// `httparse::Status::Partial` is treated as success — as long as we've seen
/// the Host line we don't need the full request.
///
/// Returns `SmolStr` so typical hostnames (≤ 23 bytes) are inlined without
/// a heap allocation per sniffed request.
pub fn sniff_http(buf: &[u8]) -> Option<SmolStr> {
    inspect_http(buf).into_host()
}

pub fn inspect_http(buf: &[u8]) -> SniffResult {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    // Both Complete and Partial are fine; an Err means the buffer isn't HTTP.
    let Ok(status) = req.parse(buf) else {
        return SniffResult::NoMatch;
    };
    if req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("host"))
    {
        return header_host(req.headers).map_or(SniffResult::NoMatch, SniffResult::Host);
    }
    // Do not delay unrelated protocols just because their initial bytes
    // could still be an unfinished method token.
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"CONNECT ",
        b"OPTIONS ",
        b"TRACE ",
        b"PATCH ",
    ];
    if status.is_partial()
        && !buf.is_empty()
        && (req.method.is_some()
            || METHODS
                .iter()
                .any(|m| m.starts_with(buf) || buf.starts_with(m)))
    {
        SniffResult::NeedMore
    } else {
        SniffResult::NoMatch
    }
}

fn header_host(headers: &[httparse::Header<'_>]) -> Option<SmolStr> {
    let mut host_value: Option<SmolStr> = None;
    for h in headers {
        if h.name.eq_ignore_ascii_case("host") {
            // A second Host header makes the authority ambiguous — the
            // listener refuses it with 400, so the sniffer adopts nothing.
            if host_value.is_some() {
                return None;
            }
            let s = std::str::from_utf8(h.value).ok()?.trim();
            // Strip optional `:port` suffix while preserving bracketed IPv6.
            // RFC 9110 §7.2: `Host = uri-host [":" port]` where uri-host may
            // be an `IP-literal` in `[...]`. Validate any port or trailing
            // bytes strictly so `good.com:80@evil.com` or `[::1]evil` cannot
            // bypass `is_valid_host` (issue #734).
            let host = if let Some(rest) = s.strip_prefix('[') {
                let (addr, tail) = rest.split_once(']')?;
                addr.parse::<std::net::Ipv6Addr>().ok()?;
                if let Some(port) = tail.strip_prefix(':') {
                    if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                        return None;
                    }
                } else if !tail.is_empty() {
                    return None;
                }
                addr
            } else if let Some((h, port)) = s.split_once(':') {
                if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                    return None;
                }
                h
            } else {
                s
            };
            // `a@evil.com`, `evil.com/x`, ... would steer the rules by a
            // name the peer parses differently (issue #734).
            if host.is_empty() || !crate::is_valid_host(host) {
                return None;
            }
            // Hostnames are usually already lowercase — only pay for a
            // char-mapped rebuild when one actually contains uppercase.
            host_value = Some(if host.bytes().any(|b| b.is_ascii_uppercase()) {
                host.chars().map(|c| c.to_ascii_lowercase()).collect()
            } else {
                SmolStr::new(host)
            });
        }
    }
    host_value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_http_basic_host_header() {
        let buf = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(sniff_http(buf).as_deref(), Some("example.com"));
    }

    #[test]
    fn sniff_http_host_with_port_stripped() {
        let buf = b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        assert_eq!(sniff_http(buf).as_deref(), Some("example.com"));
    }

    #[test]
    fn sniff_http_case_insensitive_header_name() {
        let buf = b"GET / HTTP/1.1\r\nHOST: example.com\r\n\r\n";
        assert_eq!(sniff_http(buf).as_deref(), Some("example.com"));
    }

    #[test]
    fn sniff_http_partial_request_ok() {
        // No trailing \r\n\r\n — httparse returns Partial, which we treat as success.
        let buf = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
        assert_eq!(sniff_http(buf).as_deref(), Some("example.com"));
    }

    #[test]
    fn sniff_http_binary_garbage_none() {
        let buf = b"\x00\x01\x02\x03\x04\x05";
        assert_eq!(sniff_http(buf), None);
    }

    #[test]
    fn sniff_http_no_host_header_none() {
        let buf = b"GET / HTTP/1.0\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(sniff_http(buf), None);
    }

    #[test]
    fn sniff_http_ipv6_host_brackets_stripped() {
        let buf = b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n";
        assert_eq!(sniff_http(buf).as_deref(), Some("::1"));
    }

    #[test]
    fn sniff_http_ipv6_host_no_port() {
        // Bracketed IPv6 host without a `:port` suffix is still recognised.
        let buf = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n";
        assert_eq!(sniff_http(buf).as_deref(), Some("2001:db8::1"));
    }

    /// A duplicated `Host:` header makes the authority ambiguous — the
    /// HTTP listener refuses the request with 400, and the sniffer must
    /// not adopt either name under the other one's cover.
    #[test]
    fn sniff_http_duplicate_host_returns_none() {
        let buf = b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n";
        assert_eq!(sniff_http(buf), None);
        // Same-name case variants count too.
        let buf = b"GET / HTTP/1.1\r\nHost: a.example\r\nHOST: b.example\r\n\r\n";
        assert_eq!(sniff_http(buf), None);
    }

    #[test]
    fn sniff_http_empty_host_value_returns_none() {
        // RFC 7230 §5.4 forbids an empty Host value; we drop it rather than
        // returning an empty `sniff_host`.
        let buf = b"GET / HTTP/1.1\r\nHost: \r\n\r\n";
        assert_eq!(sniff_http(buf), None);
    }

    #[test]
    fn sniff_http_host_with_surrounding_whitespace() {
        // Field-value LWS must be trimmed.
        let buf = b"GET / HTTP/1.1\r\nHost:    example.com   \r\n\r\n";
        assert_eq!(sniff_http(buf).as_deref(), Some("example.com"));
    }

    /// Issue #734: a Host header carrying userinfo, a path or other
    /// non-hostname bytes is not a sniffed name.
    #[test]
    fn sniff_http_rejects_non_hostname_host_header() {
        for host in [
            "a@evil.com",
            "evil.com/x",
            "evil.com?q",
            "evil%2ecom",
            "ev il.com",
        ] {
            let buf = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            assert_eq!(sniff_http(buf.as_bytes()), None, "{host:?}");
        }
        let buf = b"GET / HTTP/1.1\r\nHost: a@evil.com:443\r\n\r\n";
        assert_eq!(sniff_http(buf), None);
    }

    #[test]
    fn sniff_http_rejects_port_confusion_and_trailing_garbage() {
        for host in [
            "good.com:80@evil.com",
            "[::1]evil.com",
            "[::1]:80@evil.com",
            "example.com:+80",
            "example.com:99999",
            "example.com:",
            "[not-ipv6]:80",
            "::1",
        ] {
            let buf = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            assert_eq!(sniff_http(buf.as_bytes()), None, "{host:?}");
        }
    }
}
