#![cfg(feature = "tuic")]

use super::*;

/// mihomo `TuicOption` keys accepted for config parity but not wired into
/// this phase (Class B per ADR-0002: same route and crypto, warn-once).
const TUIC_IGNORED_KEYS: &[&str] = &[
    "bbr-profile",
    "request-timeout",
    "fast-open",
    "max-open-streams",
    "cwnd",
    "max-udp-relay-packet-size",
    "recv-window-conn",
    "recv-window",
    "disable-mtu-discovery",
    "max-datagram-frame-size",
];

/// Options that promise a TLS security property we cannot enforce
/// (certificate pin, extra cert-name check, client certificate, ECH) —
/// Class A per ADR-0002: hard-error instead of silently weakening TLS.
fn reject_unsupported_tuic_security_options(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<(), String> {
    for key in [
        "certificate",
        "private-key",
        "cert-fingerprint",
        "ca",
        "ca-str",
    ] {
        if let Some(value) = config.get(key).filter(|v| !v.is_null()) {
            let requested = match value {
                serde_json::Value::String(s) => !s.trim().is_empty(),
                _ => true,
            };
            if requested {
                return Err(format!(
                    "tuic[{name}]: '{key}' is not supported by the Rust backend \
                     (refusing rather than dialing without enforcing '{key}')"
                ));
            }
        }
    }
    if let Some(value) = config.get("fingerprint").filter(|v| !v.is_null()) {
        let requested = match value {
            serde_json::Value::String(s) => !s.trim().is_empty(),
            _ => true,
        };
        if requested {
            return Err(format!(
                "tuic[{name}]: 'fingerprint' certificate pinning is not supported by the \
                 Rust backend (mihomo enforces the pin; refusing rather than dropping it)"
            ));
        }
    }
    if let Some(value) = config.get("name-cert-verify").filter(|v| !v.is_null()) {
        let requested = match value {
            serde_json::Value::Bool(enabled) => *enabled,
            serde_json::Value::String(s) => !s.trim().is_empty(),
            _ => true,
        };
        if requested {
            return Err(format!(
                "tuic[{name}]: 'name-cert-verify' is not supported by the Rust backend \
                 (mihomo applies the extra certificate-name check; refusing rather than \
                 skipping it)"
            ));
        }
    }
    if let Some(value) = config.get("ech-opts").filter(|v| !v.is_null()) {
        let enabled = value
            .as_object()
            .and_then(|map| map.get("enable"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        if enabled {
            return Err(format!(
                "tuic[{name}]: 'ech-opts' is not supported by the Rust backend \
                 (mihomo applies ECH here; refusing rather than silently leaking SNI)"
            ));
        }
    }
    Ok(())
}

fn tuic_nonempty_str(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    key: &str,
) -> std::result::Result<Option<String>, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .map(|s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            })
            .ok_or_else(|| format!("tuic[{name}]: '{key}' must be a string")),
    }
}

fn tuic_bool(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    key: &str,
    default: bool,
) -> std::result::Result<bool, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("tuic[{name}]: '{key}' must be a boolean")),
    }
}

fn tuic_alpn(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Option<Vec<String>>, String> {
    let Some(value) = config.get("alpn").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let values: Vec<String> = match value {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(format!("tuic[{name}]: 'alpn' entries must be strings"));
                };
                out.push(s.to_string());
            }
            out
        }
        _ => {
            return Err(format!(
                "tuic[{name}]: 'alpn' must be a string or string array"
            ));
        }
    };
    if values.is_empty() {
        return Ok(None);
    }
    if values.iter().any(|v| v.trim().is_empty() || v.len() > 255) {
        return Err(format!("tuic[{name}]: invalid 'alpn' value"));
    }
    Ok(Some(values))
}

/// `heartbeat-interval` is an integer number of milliseconds (mihomo default
/// 10000).
fn tuic_heartbeat_interval(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Option<u64>, String> {
    let Some(value) = config.get("heartbeat-interval").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let ms = value.as_u64().ok_or_else(|| {
        format!(
            "tuic[{name}]: 'heartbeat-interval' must be a positive integer number of milliseconds"
        )
    })?;
    if ms == 0 {
        return Err(format!(
            "tuic[{name}]: 'heartbeat-interval' must be positive"
        ));
    }
    Ok(Some(ms))
}

fn tuic_uot_version(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Option<u64>, String> {
    match config.get("udp-over-stream-version") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("tuic[{name}]: 'udp-over-stream-version' must be an integer")),
    }
}

/// Parse a `type: tuic` proxy block (TUIC v5 only).
///
/// Required fields: `server`, `port`, `uuid`, `password`. Optional fields:
/// `sni`, `disable-sni`, `skip-cert-verify`, `alpn`, `udp-relay-mode`,
/// `congestion-controller`, `heartbeat-interval` (milliseconds), `reduce-rtt`,
/// `udp-over-stream` + `udp-over-stream-version` (v2 only). TUIC v4
/// (`token`) is rejected with an explicit error.
///
/// upstream: `adapter/outbound/tuic.go`
pub(super) fn parse_tuic(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<meow_proxy::TuicAdapter, String> {
    if let Some(value) = config.get("token").filter(|v| !v.is_null()) {
        let token = value
            .as_str()
            .ok_or_else(|| format!("tuic[{name}]: 'token' must be a string"))?;
        if !token.trim().is_empty() {
            return Err(format!(
                "tuic[{name}]: TUIC v4 (`token`) is not supported; only TUIC v5 \
                 (`uuid` + `password`) is accepted"
            ));
        }
    }
    let server = config
        .get("server")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("tuic[{name}]: missing server"))?
        .to_string();
    let port = match config.get("port") {
        Some(value) => parse_endpoint_port(value, &format!("tuic[{name}]"))?,
        None => return Err(format!("tuic[{name}]: missing port")),
    };
    if port == 0 {
        return Err(format!("tuic[{name}]: port must be non-zero"));
    }
    let uuid = config
        .get("uuid")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("tuic[{name}]: missing uuid"))?
        .to_string();
    let password = config
        .get("password")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("tuic[{name}]: missing password"))?
        .to_string();
    if password.is_empty() {
        return Err(format!("tuic[{name}]: password must not be empty"));
    }
    let sni = tuic_nonempty_str(name, config, "sni")?;
    let disable_sni = tuic_bool(name, config, "disable-sni", false)?;
    let skip_cert_verify = tuic_bool(name, config, "skip-cert-verify", false)?;
    // mihomo's TUIC ignores `udp: false` (UDP relay is always available); the
    // key is still accepted so subscriptions do not warn.
    let _ = tuic_bool(name, config, "udp", true)?;
    let alpn = tuic_alpn(name, config)?;
    let ip = match tuic_nonempty_str(name, config, "ip")? {
        Some(raw) => {
            let bare = raw
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(&raw);
            Some(bare.parse::<std::net::IpAddr>().map_err(|_| {
                format!("tuic[{name}]: 'ip' must be an IPv4 or IPv6 address literal")
            })?)
        }
        None => None,
    };
    let congestion_controller = match tuic_nonempty_str(name, config, "congestion-controller")?
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("cubic") => meow_proxy::TuicCongestionController::Cubic,
        Some("new_reno" | "reno") => meow_proxy::TuicCongestionController::NewReno,
        Some("bbr" | "bbr2" | "bbr2_gcongestion") => meow_proxy::TuicCongestionController::Bbr,
        Some("bbr_meta_v1") => meow_proxy::TuicCongestionController::BbrMetaV1,
        Some("bbr_meta_v2") => meow_proxy::TuicCongestionController::BbrMetaV2,
        Some(other) => {
            return Err(format!(
                "tuic[{name}]: unsupported congestion-controller: {other} (valid: cubic, \
                 new_reno, bbr, bbr_meta_v1, bbr_meta_v2; mihomo leaves the default on \
                 unknown values)"
            ));
        }
    };
    let relay_mode_raw = tuic_nonempty_str(name, config, "udp-relay-mode")?;
    let udp_over_stream = tuic_bool(name, config, "udp-over-stream", false)?;
    let udp_over_stream_version = tuic_uot_version(name, config)?;
    let udp_relay_mode = if udp_over_stream {
        if udp_over_stream_version != Some(2) {
            return Err(format!(
                "tuic[{name}]: 'udp-over-stream' requires 'udp-over-stream-version: 2' \
                 (mihomo defaults to legacy v1; only UoT v2 is supported)"
            ));
        }
        if relay_mode_raw.is_some() {
            tracing::warn!(
                "tuic[{name}]: 'udp-relay-mode' is ignored when 'udp-over-stream' is true"
            );
        }
        meow_proxy::TuicUdpRelayMode::UdpOverStream
    } else {
        match relay_mode_raw
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("native") => meow_proxy::TuicUdpRelayMode::Native,
            Some("quic") => meow_proxy::TuicUdpRelayMode::Quic,
            Some(other) => {
                return Err(format!(
                    "tuic[{name}]: invalid udp-relay-mode: {other} (valid: native, quic; \
                     mihomo treats any non-`quic` value as `native`; use `udp-over-stream` \
                     with `udp-over-stream-version: 2` for UoT)"
                ));
            }
        }
    };
    let reduce_rtt = tuic_bool(name, config, "reduce-rtt", false)?;
    let heartbeat_interval = tuic_heartbeat_interval(name, config)?;
    reject_unsupported_tuic_security_options(name, config)?;
    for key in TUIC_IGNORED_KEYS {
        if config.get(*key).is_some_and(|v| !v.is_null()) {
            tracing::warn!("tuic[{name}]: `{key}` is not supported yet; ignored");
        }
    }

    meow_proxy::TuicAdapter::new(
        meow_proxy::TuicOptions {
            name: name.to_string(),
            server,
            port,
            ip,
            uuid,
            password,
            sni,
            disable_sni,
            skip_cert_verify,
            alpn,
            congestion_controller,
            udp_relay_mode,
            zero_rtt: reduce_rtt,
            heartbeat_interval,
        },
        Some(Arc::clone(dialer)),
    )
}
