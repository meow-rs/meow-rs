#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls",
    feature = "restls",
    feature = "kcptun"
))]
use meow_common::error::{MeowError, Result};
#[cfg(any(feature = "kcptun", feature = "ech-tls-tunnel"))]
use tracing::warn;

/// Parses `;`-separated `key=value` SIP003 opts (bare keys -> `"true"`; keys lowercased for upstream parity).
pub(crate) fn sip003_opts(s: &str) -> impl Iterator<Item = (String, String)> + '_ {
    s.split(';')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|token| match token.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
            None => (token.to_ascii_lowercase(), "true".to_string()),
        })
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

#[cfg(any(feature = "gost-plugin", feature = "shadow-tls", feature = "restls"))]
pub(crate) use crate::certificate_pin::parse_cert_pin;

#[cfg(any(feature = "gost-plugin", feature = "shadow-tls"))]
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

#[cfg(any(feature = "gost-plugin", feature = "shadow-tls"))]
pub(crate) use pem::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sip003_opts_tokenizes_and_lowercases_keys() {
        let got: Vec<_> = sip003_opts(" Host=example.com ;TLS; path = /x ;").collect();
        assert_eq!(
            got,
            [
                ("host".to_string(), "example.com".to_string()),
                ("tls".to_string(), "true".to_string()),
                ("path".to_string(), "/x".to_string()),
            ]
        );
        assert_eq!(
            sip003_opts("k=a=b=c").collect::<Vec<_>>(),
            [("k".to_string(), "a=b=c".to_string())]
        );
        assert_eq!(sip003_opts("  ;; ").next(), None);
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
