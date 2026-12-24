#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls",
    feature = "restls",
    feature = "kcptun",
    feature = "ech-tls-tunnel"
))]
use meow_common::error::{MeowError, Result};
#[cfg(any(feature = "kcptun", feature = "ech-tls-tunnel"))]
use tracing::warn;

/// Parses `;`-separated `key=value` SIP003 opts (bare keys -> `"true"`; unescapes `\;`/`\=`/`\\`, preserving other backslashes; keys lowercased for upstream parity).
pub(crate) fn sip003_opts(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars();
    let mut token = String::new();
    let mut split_eq: Option<usize> = None;

    let push_token = |out: &mut Vec<(String, String)>, tok: &mut String, eq: &mut Option<usize>| {
        if let Some(pos) = eq.take() {
            let k = tok[..pos].trim().to_ascii_lowercase();
            let v = tok[pos + 1..].trim().to_string();
            if !k.is_empty() {
                out.push((k, v));
            }
        } else {
            let k = tok.trim().to_ascii_lowercase();
            if !k.is_empty() {
                out.push((k, "true".to_string()));
            }
        }
        tok.clear();
    };

    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(esc @ (';' | '=' | '\\')) => token.push(esc),
                Some(other) => {
                    token.push('\\');
                    token.push(other);
                }
                None => token.push('\\'),
            },
            ';' => push_token(&mut out, &mut token, &mut split_eq),
            '=' if split_eq.is_none() => {
                split_eq = Some(token.len());
                token.push('=');
            }
            other => token.push(other),
        }
    }
    push_token(&mut out, &mut token, &mut split_eq);
    out
}

/// Rejects control/space/`#` chars without echoing the raw path (may carry an auth token).
#[cfg(any(feature = "ss-v2ray-plugin", feature = "gost-plugin"))]
pub(crate) fn normalize_ws_path(plugin: &str, value: &str) -> Result<String> {
    if value
        .chars()
        .any(|c| c.is_ascii_control() || c == ' ' || c == '#')
    {
        return Err(MeowError::Config(format!(
            "{plugin}: 'path' contains an invalid character"
        )));
    }
    if value.is_empty() {
        Ok("/".to_string())
    } else if value.starts_with('/') {
        Ok(value.to_string())
    } else {
        Ok(format!("/{value}"))
    }
}

/// Extracts the bare TLS SNI host from a WebSocket authority (`host:port` or `[ipv6]:port`).
#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "ech-tls-tunnel"
))]
pub(crate) fn sni_from_authority(authority: &str) -> &str {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, after)) = rest.split_once(']') {
            if after.is_empty() || after.starts_with(':') {
                return ip;
            }
        }
        return trimmed;
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') && port.parse::<u16>().is_ok() {
            return host;
        }
    }
    trimmed
}

/// Brackets bare IPv6 literals and rejects URI-smuggling bytes (`/`, `?`, `#`, `@`, `\`, control/space).
#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "ech-tls-tunnel"
))]
pub(crate) fn format_ws_authority(plugin: &str, host: &str) -> Result<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(MeowError::Config(format!(
            "{plugin}: host/authority must not be empty"
        )));
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(format!("[{trimmed}]"));
    }
    if trimmed
        .bytes()
        .any(|b| b <= b' ' || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(MeowError::Config(format!(
            "{plugin}: host/authority contains an invalid character"
        )));
    }
    Ok(trimmed.to_string())
}

/// Lenient bool for legacy plugins; use `parse_bool_strict` for security-sensitive flags.
#[cfg(any(feature = "kcptun", feature = "ech-tls-tunnel"))]
pub(crate) fn parse_bool(s: &str, plugin: &str, key: &str) -> bool {
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "" | "0" | "false" | "no" | "off" => false,
        other => {
            warn!("{plugin}: unrecognised bool '{other}' for '{key}' — treating as false");
            false
        }
    }
}

/// Rejects unrecognized values so typos cannot silently disable TLS or verification.
#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls",
    feature = "restls",
    feature = "kcptun"
))]
pub(crate) fn parse_bool_strict(s: &str, plugin: &str, key: &str) -> Result<bool> {
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(MeowError::Config(format!(
            "{plugin}: '{key}' expects a boolean, got '{s}'"
        ))),
    }
}

#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls",
    feature = "restls"
))]
pub(crate) use crate::certificate_pin::parse_cert_pin;

#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls"
))]
mod pem {
    use meow_common::error::{MeowError, Result};

    /// Inline `-----BEGIN` PEM or path resolved against meow home dir (matches upstream `NewTLSKeyPairLoader`;
    /// also reachable from provider feeds, though private key bytes never leave the host).
    pub(crate) fn load_pem_or_path(value: &str, opt: &str, plugin: &str) -> Result<Vec<u8>> {
        match pem_source(value) {
            PemSource::Inline => Ok(value.as_bytes().to_vec()),
            PemSource::File(resolved) => {
                // Reject non-regular files so provider-supplied paths cannot block on FIFOs or devices.
                if !resolved.is_file() {
                    return Err(MeowError::Config(format!(
                        "{plugin}: '{opt}' is neither inline PEM nor a readable file: \
                         not a regular file"
                    )));
                }
                read_cert_file(&resolved).map_err(|e| {
                    MeowError::Config(format!(
                        "{plugin}: '{opt}' is neither inline PEM nor a readable file: {e}"
                    ))
                })
            }
        }
    }

    /// Caps provider-controlled PEM file reads to prevent unbounded allocation.
    const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

    /// Opens with `O_NONBLOCK` on unix so a FIFO swapped after `is_file` cannot wedge the caller.
    pub(crate) fn read_cert_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NONBLOCK);
        }
        let f = opts.open(path)?;
        // Re-verify opened fd to close the stat-to-open TOCTOU against swapped FIFOs/devices.
        if !f.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let mut buf = Vec::new();
        let mut take = std::io::Read::take(f, MAX_PEM_FILE_BYTES + 1);
        let read = std::io::Read::read_to_end(&mut take, &mut buf)?;
        if read as u64 > MAX_PEM_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("file exceeds {MAX_PEM_FILE_BYTES} bytes"),
            ));
        }
        Ok(buf)
    }

    pub(crate) enum PemSource {
        Inline,
        File(std::path::PathBuf),
    }

    impl PemSource {
        #[cfg(feature = "gost-plugin")]
        pub(crate) fn into_path(self) -> Option<std::path::PathBuf> {
            match self {
                PemSource::File(p) => Some(p),
                PemSource::Inline => None,
            }
        }
    }

    pub(crate) fn pem_source(value: &str) -> PemSource {
        if value.contains("-----BEGIN") {
            PemSource::Inline
        } else {
            let path = std::path::Path::new(value);
            PemSource::File(if path.is_absolute() {
                path.to_path_buf()
            } else {
                meow_common::resolved_home_dir().join(path)
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn read_cert_file_caps_oversized_files() {
            let dir =
                std::env::temp_dir().join(format!("meow-pem-cap-test-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let big = dir.join("big.pem");
            std::fs::write(&big, vec![b'x'; (MAX_PEM_FILE_BYTES + 1) as usize]).unwrap();
            assert!(read_cert_file(&big).is_err());
            let small = dir.join("small.pem");
            std::fs::write(
                &small,
                b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
            )
            .unwrap();
            assert!(read_cert_file(&small).is_ok());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls"
))]
pub(crate) use pem::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sip003_opts_tokenizes_and_lowercases_keys() {
        let got = sip003_opts(" Host=example.com ;TLS; path = /x ;");
        assert_eq!(
            got,
            [
                ("host".to_string(), "example.com".to_string()),
                ("tls".to_string(), "true".to_string()),
                ("path".to_string(), "/x".to_string()),
            ]
        );
        assert_eq!(
            sip003_opts("k=a=b=c"),
            [("k".to_string(), "a=b=c".to_string())]
        );
        // SIP003 backslash escaping preserves `;`, `=`, `\` inside values while
        // keeping ordinary backslash sequences (e.g. Windows paths) intact.
        assert_eq!(
            sip003_opts(r"password=a\;b\\c\=d;path=C:\certs\ca.pem;tls"),
            [
                ("password".to_string(), r"a;b\c=d".to_string()),
                ("path".to_string(), r"C:\certs\ca.pem".to_string()),
                ("tls".to_string(), "true".to_string()),
            ]
        );
        assert!(sip003_opts("  ;; ").is_empty());
    }

    #[cfg(any(feature = "kcptun", feature = "ech-tls-tunnel"))]
    #[test]
    fn parse_bool_lenient_values() {
        assert!(parse_bool("YES", "p", "k"));
        assert!(!parse_bool("bogus", "p", "k"));
    }

    #[cfg(any(
        feature = "ss-v2ray-plugin",
        feature = "gost-plugin",
        feature = "shadow-tls",
        feature = "restls",
        feature = "kcptun"
    ))]
    #[test]
    fn parse_bool_strict_rejects_non_bool() {
        assert!(parse_bool_strict("on", "p", "k").unwrap());
        assert!(parse_bool_strict("bogus", "p", "k").is_err());
        assert!(parse_bool_strict("", "p", "k").is_err());
    }

    #[cfg(any(
        feature = "ss-v2ray-plugin",
        feature = "gost-plugin",
        feature = "ech-tls-tunnel"
    ))]
    #[test]
    fn sni_from_authority_strips_port_and_brackets() {
        assert_eq!(
            sni_from_authority("cdn.example.com:8443"),
            "cdn.example.com"
        );
        assert_eq!(sni_from_authority("cdn.example.com"), "cdn.example.com");
        assert_eq!(sni_from_authority("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(sni_from_authority("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(sni_from_authority("2001:db8::1"), "2001:db8::1");
    }

    #[cfg(any(feature = "gost-plugin", feature = "shadow-tls", feature = "restls"))]
    #[test]
    fn cert_pin_rejects_utls_names_and_bad_hex() {
        assert!(parse_cert_pin("chrome", "p").is_err());
        assert!(parse_cert_pin("zz".repeat(32).as_str(), "p").is_err());
        assert!(parse_cert_pin(&"ab".repeat(31), "p").is_err());
        assert!(
            parse_cert_pin(&"ab".repeat(32), "p").is_ok(),
            "64 hex chars without colons"
        );
        assert!(parse_cert_pin(&"ab:".repeat(32)[..95], "p").is_ok());
    }
}
