//! Helpers shared by the in-process SIP003 plugin parsers:
//! `v2ray_plugin`, `gost_plugin`, `shadow_tls_plugin`, `restls_plugin`,
//! `jls_plugin`, `kcptun_plugin`, `ech_tls_tunnel`.

// `MeowError`/`Result` are only needed by the helpers whose consumers sit
// behind the per-plugin features — under an `ss`-only build nothing here
// returns `Result`.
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

/// SIP003 `plugin-opts` tokenizer shared by every built-in plugin parser:
/// unescaped `;`-separated `key=value` tokens, trimmed; a bare key parses as
/// `key=true`. Recognizes SIP003 backslash escapes (`\;`, `\=`, `\\`) while
/// preserving unescaped Windows path separators (`\` followed by other chars).
/// Keys are lowercased — upstream decodes the opts map through mapstructure,
/// which matches case-insensitively.
pub(crate) fn sip003_opts(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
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
            '\\' => match chars.peek().copied() {
                Some(esc @ (';' | '=' | '\\')) => {
                    chars.next();
                    token.push(esc);
                }
                _ => token.push('\\'),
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

/// Normalize and validate a WebSocket upgrade `path` option: empty becomes `"/"`,
/// relative paths get a leading `'/'`, and control/space characters are rejected
/// without echoing the raw path (which may carry an auth token).
#[cfg(any(feature = "ss-v2ray-plugin", feature = "gost-plugin"))]
pub(crate) fn normalize_ws_path(plugin: &str, value: &str) -> Result<String> {
    if value.chars().any(|c| c.is_ascii_control() || c == ' ') {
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

/// Validate an HTTP `Host` authority for WebSocket upgrade requests and bracket
/// bare IPv6 literals so `ws://{host}{path}` never fails `InvalidUri` or allows
/// path/userinfo/query smuggling (`/`, `?`, `#`, `@`, whitespace, control bytes).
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

/// SIP003 boolean convention: `1`/`true`/`yes`/`on` (case-insensitive).
/// Unknown non-empty values warn and coerce to false — the lenient
/// stance `v2ray-plugin`/`ech-tls-tunnel` have always taken; keep it
/// there for compatibility and use `parse_bool_strict` for knobs
/// where a typo would silently weaken security (enabling TLS,
/// skipping verification).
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

/// Strict bool for security-relevant knobs: an unrecognized value is a
/// config error — silently coercing `tls=bogus` to `false` would produce
/// a plaintext transport the operator believes is TLS.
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

/// Certificate-pin parsing lives in [`crate::certificate_pin`] so the
/// anytls adapter can share it without the `ss` feature.
#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls",
    feature = "restls"
))]
pub(crate) use crate::certificate_pin::parse_cert_pin;

/// PEM cert/key loading shared by the v2ray-plugin, gost-plugin and shadow-tls
/// parsers.
#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls"
))]
mod pem {
    use meow_common::error::{MeowError, Result};

    /// Upstream `NewTLSKeyPairLoader` accepts PEM content or a file path for
    /// `certificate`/`private-key`.  A `-----BEGIN` marker means inline PEM;
    /// anything else is read from the filesystem once at config load —
    /// callers that want upstream's fswatch-style reload (gost-plugin) use
    /// [`pem_source`] to keep the resolved path.
    ///
    /// Note: provider/subscription nodes reach this too (in-process plugins
    /// are not gated by `allow-external-plugin`), so a remote feed can point
    /// `certificate`/`private-key` at a local path — a file-existence oracle
    /// and a way to plant a cert into the TLS config.  That is upstream's
    /// semantics verbatim (`NewTLSKeyPairLoader` behaves identically); a
    /// deployment accepting untrusted providers should treat these two opts
    /// accordingly.  Only the certificate is ever transmitted — private key
    /// bytes never leave the host — and the value must still parse as PEM.
    /// Relative paths resolve against the meow home dir (upstream `C.Path`),
    /// not the process CWD — `resolved_home_dir` carries the `-d` override or
    /// the shared XDG config-dir default when no home is set.
    pub(crate) fn load_pem_or_path(value: &str, opt: &str, plugin: &str) -> Result<Vec<u8>> {
        match pem_source(value) {
            PemSource::Inline => Ok(value.as_bytes().to_vec()),
            PemSource::File(resolved) => {
                // Never read a non-regular file — a FIFO or device would
                // block the read indefinitely, and a subscription-supplied
                // opt reaches this path (issue #621 review).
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

    /// Bound on PEM cert/key file reads — provider-controlled paths reach this
    /// (issue #648), and a PEM bundle is a few KiB in practice. 1 MiB leaves
    /// generous headroom for stacked chains while capping a swapped-in huge
    /// regular file.
    const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

    /// Read a cert/key file that an `is_file` check already proved regular.
    /// On unix the open carries `O_NONBLOCK` — a path swapped to a FIFO
    /// between the stat and this read can't wedge the caller (a nonblocking
    /// FIFO read errors instead of blocking; regular files ignore the flag).
    /// Reads are capped at [`MAX_PEM_FILE_BYTES`].
    pub(crate) fn read_cert_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NONBLOCK);
        }
        let f = opts.open(path)?;
        // Re-verify regular-file type on the opened fd (closes the pre-open
        // stat TOCTOU against swapped FIFOs / device nodes such as /dev/zero).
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

    /// Where a `certificate`/`private-key` opt value's PEM bytes live —
    /// classified by the same `-----BEGIN` rule [`load_pem_or_path`] uses.
    /// Consumers that support hot reload (gost-plugin; upstream
    /// `NewTLSKeyPairLoader` + fswatch) keep the [`PemSource::File`] path so
    /// they can re-stat and re-read it per dial.
    pub(crate) enum PemSource {
        /// PEM content inline in the opt value — immutable.
        Inline,
        /// Filesystem path, already resolved against the meow home dir.
        File(std::path::PathBuf),
    }

    impl PemSource {
        /// The resolved path when the value named a file, else `None`.
        /// Only gost-plugin keeps the path (for its per-dial re-stat reload).
        #[cfg(feature = "gost-plugin")]
        pub(crate) fn into_path(self) -> Option<std::path::PathBuf> {
            match self {
                PemSource::File(p) => Some(p),
                PemSource::Inline => None,
            }
        }
    }

    /// Classify a PEM opt value without reading it (see [`PemSource`]).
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
            // A provider-controlled `certificate`/`private-key` path reaches this
            // read — a swapped-in huge regular file must not exhaust memory
            // (issue #648).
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
        // A value may itself contain `=` (base64, query strings).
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
        // Strict also rejects the lenient empty-string coercion.
        assert!(parse_bool_strict("", "p", "k").is_err());
    }

    #[cfg(any(feature = "gost-plugin", feature = "shadow-tls", feature = "restls"))]
    #[test]
    fn cert_pin_rejects_utls_names_and_bad_hex() {
        assert!(parse_cert_pin("chrome", "p").is_err());
        assert!(parse_cert_pin("zz".repeat(32).as_str(), "p").is_err());
        assert!(parse_cert_pin(&"ab".repeat(31), "p").is_err()); // 31 bytes
        assert!(
            parse_cert_pin(&"ab".repeat(32), "p").is_ok(),
            "64 hex chars without colons"
        );
        assert!(parse_cert_pin(&"ab:".repeat(32)[..95], "p").is_ok());
    }
}
