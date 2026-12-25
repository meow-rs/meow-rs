#![cfg(feature = "hysteria2")]

use super::*;

/// Parse a `type: hysteria2` proxy block.
///
/// Required fields: `server`, `password`, and a port source — either `port`
/// or a concrete `ports` hopping range (mihomo accepts either, and airport
/// subscriptions commonly omit `port` when `ports` is set; issue #377).
/// Optional fields follow the mihomo surface supported by the in-tree Rust
/// backend: `up`, `down`, `obfs: salamander | gecko`, `obfs-password`,
/// `obfs-min-packet-size` / `obfs-max-packet-size` (gecko only), `ports`,
/// `hop-interval`, `sni`, `skip-cert-verify`, `fingerprint`, `udp`,
/// `fast-open`, the four `*-receive-window` keys (bytes; `0`/absent
/// is unset — a present non-integer value is a hard error), and
/// `quic-connections` — a meow-rs extension with no mihomo equivalent.
///
/// # Hard errors (Class A per ADR-0002)
///
/// - missing `server` or `password`.
/// - no usable port: `port` absent (or 0) and `ports` absent or wildcard.
/// - `port == 0` with no `ports` (mihomo: "invalid port").
/// - empty `password` — caught downstream by `Hy2Adapter::new`.
/// - gecko packet sizes outside `min <= max <= 2048`.
/// - unsupported security/transport options (mTLS, ECH, realm).
///
/// upstream: `adapter/outbound/hysteria2.go`
#[cfg(feature = "hysteria2")]
pub(super) fn parse_hysteria2(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<meow_proxy::Hy2Adapter, String> {
    use meow_proxy::{Hy2HopInterval, Hy2Options};

    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("hysteria2[{name}]: missing server"))?;
    let ports = parse_hy2_ports(name, config.get("ports"))?;
    if let Some(ports) = &ports {
        validate_hy2_ports(name, ports)?;
    }
    let port = hy2_dial_port(name, config, ports.as_deref())?;
    let password = config
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("hysteria2[{name}]: missing password"))?;
    let sni = config.get("sni").and_then(|v| v.as_str());
    let proto = format!("hysteria2[{name}]");
    let skip_cert_verify = parse_optional_bool(config, "skip-cert-verify", &proto, false)?;
    let udp = parse_optional_bool(config, "udp", &proto, true)?;
    let up_bps = parse_hy2_bandwidth_field(name, "up", config.get("up"))?;
    let down_bps = parse_hy2_bandwidth_field(name, "down", config.get("down"))?;

    let obfs = parse_hy2_obfs(name, config)?;
    let obfs_password = optional_nonempty_str(config, "obfs-password");
    if obfs.is_some() && obfs_password.is_none() {
        return Err(format!("hysteria2[{name}]: missing obfs-password"));
    }

    let mut hop_interval = parse_hy2_hop_interval(name, config.get("hop-interval"))?;
    let mut ports = ports;
    // A `dialer-proxy` chain binds the QUIC connection to one front UDP
    // association — a connected endpoint has no second port to hop to.
    // Hopping config is legal beside it, so warn and drop it rather than
    // reject: the driver also skips `HopState` on an injected endpoint.
    if dialer.is_proxy() && (ports.is_some() || hop_interval.is_some()) {
        tracing::warn!(
            "hysteria2[{name}]: `ports`/`hop-interval` are ignored with `dialer-proxy` \
             — a front association is bound to a single peer port and cannot hop"
        );
        ports = None;
        hop_interval = None;
    }
    let fingerprint = parse_hy2_fingerprint(name, config.get("fingerprint"))?;
    let fast_open = parse_optional_bool(config, "fast-open", &proto, true)?;
    validate_hy2_alpn(name, config.get("alpn"))?;
    reject_unsupported_hy2_options(name, config)?;
    // mihomo treats an absent or zero window as unset; a present value of
    // the wrong type is a config error, not a silent default.
    const MAX_HY2_STREAM_WINDOW: u64 = 32 * 1024 * 1024;
    const MAX_HY2_CONN_WINDOW: u64 = 64 * 1024 * 1024;
    let window = |key: &str, max: u64| -> std::result::Result<Option<u64>, String> {
        let Some(value) = config.get(key).filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let n = value.as_u64().ok_or_else(|| {
            format!("hysteria2[{name}]: '{key}' must be an unsigned integer (bytes)")
        })?;
        if n > max {
            return Err(format!(
                "hysteria2[{name}]: '{key}' ({n} bytes) exceeds ceiling {max} bytes"
            ));
        }
        Ok((n > 0).then_some(n))
    };
    let windows = meow_proxy::Hy2ReceiveWindows {
        initial_stream: window("initial-stream-receive-window", MAX_HY2_STREAM_WINDOW)?,
        max_stream: window("max-stream-receive-window", MAX_HY2_STREAM_WINDOW)?,
        initial_conn: window("initial-connection-receive-window", MAX_HY2_CONN_WINDOW)?,
        max_conn: window("max-connection-receive-window", MAX_HY2_CONN_WINDOW)?,
    };
    let quic_connections = parse_hy2_quic_connections(name, config.get("quic-connections"))?;

    meow_proxy::Hy2Adapter::new(
        Hy2Options {
            name: name.to_string(),
            server: server.to_string(),
            port,
            password: password.to_string(),
            sni: sni.map(str::to_string),
            skip_cert_verify,
            udp,
            up_bps,
            down_bps,
            obfs,
            obfs_password,
            ports,
            hop_interval: hop_interval
                .map(|(min_secs, max_secs)| Hy2HopInterval { min_secs, max_secs }),
            fingerprint,
            fast_open,
            windows,
            quic_connections,
        },
        Some(Arc::clone(dialer)),
    )
}

/// `quic-connections` (performance spec ITEM A): the K-way QUIC
/// connection-pool width — `K` independent connections, each with its own
/// quiche driver task, round-robin new streams and UDP sessions. Absent
/// resolves to [`meow_proxy::DEFAULT_QUIC_CONNECTIONS`]; a present
/// non-integer is a hard error. The value clamps to
/// `1..=`[`meow_proxy::MAX_QUIC_CONNECTIONS`], warning when the clamp
/// bites or above 4 — extra driver tasks rarely pay off past that.
///
/// Constraint worth repeating at the config surface: a single flow still
/// rides one connection — this widens *aggregate* throughput only.
#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_quic_connections(
    name: &str,
    value: Option<&serde_json::Value>,
) -> std::result::Result<Option<usize>, String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let n = value.as_u64().ok_or_else(|| {
        format!("hysteria2[{name}]: 'quic-connections' must be an unsigned integer")
    })?;
    let n = usize::try_from(n).unwrap_or(usize::MAX);
    let clamped = n.clamp(1, meow_proxy::MAX_QUIC_CONNECTIONS);
    if clamped != n {
        tracing::warn!(
            "hysteria2[{name}]: 'quic-connections' {n} out of range, clamped to {clamped}"
        );
    }
    if clamped > 4 {
        tracing::warn!(
            "hysteria2[{name}]: 'quic-connections' {clamped} exceeds 4 — each connection \
             costs a driver task; larger pools rarely add aggregate throughput"
        );
    }
    Ok(Some(clamped))
}

#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_obfs(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Option<meow_proxy::Hy2Obfs>, String> {
    use meow_proxy::Hy2Obfs;

    match optional_nonempty_str(config, "obfs").as_deref() {
        None => Ok(None),
        Some("salamander") => Ok(Some(Hy2Obfs::Salamander)),
        Some("gecko") => Ok(Some(Hy2Obfs::Gecko {
            min_packet_size: parse_hy2_packet_size(name, config, "obfs-min-packet-size")?,
            max_packet_size: parse_hy2_packet_size(name, config, "obfs-max-packet-size")?,
        })),
        Some(_other) => Err(format!("hysteria2[{name}]: unknown obfs type")),
    }
}

/// `obfs-min-packet-size` / `obfs-max-packet-size`: absent or `0` keeps the
/// default; `Hy2Adapter::new` resolves and range-checks the pair.
#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_packet_size(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    key: &str,
) -> std::result::Result<u16, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|size| u16::try_from(size).ok())
            .ok_or_else(|| format!("hysteria2[{name}]: {key} must be a byte count")),
    }
}

#[cfg(feature = "hysteria2")]
const HY2_MIN_HOP_INTERVAL_SECS: u64 = 5;
#[cfg(feature = "hysteria2")]
const HY2_DEFAULT_HOP_INTERVAL_SECS: u64 = 30;

#[cfg(feature = "hysteria2")]
pub(super) fn optional_nonempty_str(
    config: &HashMap<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    config
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_bandwidth_field(
    name: &str,
    field: &str,
    value: Option<&serde_json::Value>,
) -> std::result::Result<u64, String> {
    let Some(value) = value else {
        return Ok(0);
    };
    if let Some(v) = value.as_u64() {
        return Ok(mbps_to_bytes_per_second(v));
    }
    if let Some(s) = value.as_str() {
        return parse_hy2_bandwidth(s).map_err(|e| format!("hysteria2[{name}]: {field}: {e}"));
    }
    Err(format!(
        "hysteria2[{name}]: {field} must be a string like '30 Mbps' or an integer Mbps value"
    ))
}

#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_bandwidth(input: &str) -> std::result::Result<u64, String> {
    static RATE_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(\d+)\s*([KMGTkmgt]?)([Bb])ps$").expect("valid rate regex")
    });

    let s = input.trim();
    if s.is_empty() || s == "0" {
        return Ok(0);
    }
    if let Ok(mbps) = s.parse::<u64>() {
        return Ok(mbps_to_bytes_per_second(mbps));
    }

    let Some(caps) = RATE_RE.captures(s) else {
        return Err("invalid bandwidth, expected integer Mbps or e.g. '30 Mbps'".to_string());
    };
    let value = caps[1]
        .parse::<u64>()
        .map_err(|e| format!("invalid number: {e}"))?;
    let multiplier = match caps[2].to_ascii_uppercase().as_str() {
        "" => 1,
        "K" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        _ => unreachable!("regex restricts unit prefix"),
    };
    let bytes = value
        .checked_mul(multiplier)
        .ok_or_else(|| "bandwidth overflows u64".to_string())?;
    if &caps[3] == "b" {
        Ok(bytes / 8)
    } else {
        Ok(bytes)
    }
}

#[cfg(feature = "hysteria2")]
pub(super) fn mbps_to_bytes_per_second(mbps: u64) -> u64 {
    mbps.saturating_mul(1_000_000) / 8
}

/// Resolve the dial port for a hysteria2 outbound. `port` wins when present
/// and non-zero; otherwise the first concrete port in the (already validated)
/// `ports` hopping spec stands in — the hopping socket rewrites every send to
/// the dial port with the current hop port, so the value is a placeholder
/// whenever hopping is active. Mirrors mihomo, which errors only when both
/// `port` and `ports` fail to yield a port (issue #377).
#[cfg(feature = "hysteria2")]
pub(super) fn hy2_dial_port(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    ports: Option<&str>,
) -> std::result::Result<u16, String> {
    let explicit = match config.get("port") {
        None => None,
        Some(value) => {
            let port = parse_endpoint_port(value, &format!("hysteria2[{name}]"))?;
            if port == 0 && ports.is_none() {
                return Err(format!("hysteria2[{name}]: port must be non-zero"));
            }
            (port != 0).then_some(port)
        }
    };
    if let Some(port) = explicit {
        return Ok(port);
    }
    ports.and_then(first_hy2_port).ok_or_else(|| {
        format!("hysteria2[{name}]: missing port — set 'port' or a concrete 'ports' range")
    })
}

/// Parse hysteria2 `ports` — accepts a port/range string or a bare unsigned
/// integer scalar (matching mihomo's weak decoder, e.g. `ports: 443`), treats
/// absent/null/whitespace-only string as unset, and rejects any other type
/// explicitly instead of silently disabling port hopping (issue #1068).
#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_ports(
    name: &str,
    value: Option<&serde_json::Value>,
) -> std::result::Result<Option<String>, String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(Some(u.to_string()))
            } else {
                Err(format!("hysteria2[{name}]: invalid ports"))
            }
        }
        _ => Err(format!(
            "hysteria2[{name}]: 'ports' must be a port string or integer"
        )),
    }
}

/// First concrete port in a validated `ports` spec; `None` for the `*`/`all`
/// wildcard, which names no dialable port.
#[cfg(feature = "hysteria2")]
pub(super) fn first_hy2_port(ports: &str) -> Option<u16> {
    let ports = ports.trim();
    if ports == "*" || ports.eq_ignore_ascii_case("all") {
        return None;
    }
    let part = ports.split(',').next()?.trim();
    let first = match part.split_once('-') {
        Some((start, _)) => start.trim(),
        None => part,
    };
    first.parse::<u16>().ok().filter(|p| *p != 0)
}

/// Mirror of `HopPorts::parse`'s expansion bound (`hysteria2/obfs.rs`) —
/// the port space holds at most this many distinct values, so a spec that
/// expands past it can never dial; reject at config load (issue #648).
#[cfg(feature = "hysteria2")]
const MAX_HOP_PORT_ENTRIES: usize = u16::MAX as usize;

#[cfg(feature = "hysteria2")]
pub(super) fn validate_hy2_ports(name: &str, ports: &str) -> std::result::Result<(), String> {
    let ports = ports.trim();
    if ports == "*" || ports.eq_ignore_ascii_case("all") {
        return Ok(());
    }
    let mut total = 0usize;
    for part in ports.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("hysteria2[{name}]: invalid ports"));
        }
        // Same bound the dial-time `HopPorts::parse` enforces — mirroring it
        // here lets `-t`/load catch specs that could never dial (issue #648).
        let span = if let Some((start, end)) = part.split_once('-') {
            let s = parse_hy2_port_part(name, start)?;
            let e = parse_hy2_port_part(name, end)?;
            if s == 0 || e == 0 {
                return Err(format!("hysteria2[{name}]: port must be non-zero"));
            }
            if s > e {
                return Err(format!("hysteria2[{name}]: invalid port range"));
            }
            e as usize - s as usize + 1
        } else {
            if parse_hy2_port_part(name, part)? == 0 {
                return Err(format!("hysteria2[{name}]: port must be non-zero"));
            }
            1
        };
        total += span;
        if total > MAX_HOP_PORT_ENTRIES {
            return Err(format!(
                "hysteria2[{name}]: ports expand beyond {MAX_HOP_PORT_ENTRIES} entries"
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_port_part(name: &str, value: &str) -> std::result::Result<u16, String> {
    value
        .trim()
        .parse::<u16>()
        .map_err(|e| format!("hysteria2[{name}]: invalid port: {e}"))
}

#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_hop_interval(
    name: &str,
    value: Option<&serde_json::Value>,
) -> std::result::Result<Option<(u64, u64)>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let raw = if let Some(n) = value.as_u64() {
        n.to_string()
    } else {
        value
            .as_str()
            .ok_or_else(|| format!("hysteria2[{name}]: hop-interval must be a number or range"))?
            .trim()
            .to_string()
    };
    if raw.is_empty() {
        return Err(format!("hysteria2[{name}]: hop-interval must not be empty"));
    }
    if raw.contains(',') {
        return Err(format!(
            "hysteria2[{name}]: hop-interval only supports one range"
        ));
    }
    if let Some((start, end)) = raw.split_once('-') {
        let start = parse_hy2_u64(name, "hop-interval", start)?;
        let end = parse_hy2_u64(name, "hop-interval", end)?;
        Ok(Some(normalize_hy2_hop_interval(start, end)))
    } else {
        let start = parse_hy2_u64(name, "hop-interval", &raw)?;
        Ok(Some(normalize_hy2_hop_interval(start, 0)))
    }
}

#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_u64(
    name: &str,
    field: &str,
    value: &str,
) -> std::result::Result<u64, String> {
    let n = value
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("hysteria2[{name}]: invalid {field}: {e}"))?;
    // `hop-interval` feeds `Instant + Duration` at rotate time — an
    // out-of-range u64 (provider-supplied) overflows and, with
    // `panic = "abort"`, crashes the process (issue #648).
    if n > meow_common::MAX_DURATION_SECS {
        return Err(format!(
            "hysteria2[{name}]: {field} {n}s exceeds the {}s ceiling",
            meow_common::MAX_DURATION_SECS
        ));
    }
    Ok(n)
}

#[cfg(feature = "hysteria2")]
pub(super) fn normalize_hy2_hop_interval(start: u64, end: u64) -> (u64, u64) {
    let start = if start == 0 {
        HY2_DEFAULT_HOP_INTERVAL_SECS
    } else {
        start.max(HY2_MIN_HOP_INTERVAL_SECS)
    };
    let end = if end == 0 { start } else { end.max(start) };
    (start, end)
}

#[cfg(feature = "hysteria2")]
pub(super) fn parse_hy2_fingerprint(
    name: &str,
    value: Option<&serde_json::Value>,
) -> std::result::Result<Option<String>, String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let Some(raw) = value.as_str() else {
        return Err(format!("hysteria2[{name}]: fingerprint must be a string"));
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let raw = ["sha256 fingerprint=", "sha256=", "sha256:"]
        .into_iter()
        .find_map(|prefix| {
            raw.get(..prefix.len())
                .filter(|head| head.eq_ignore_ascii_case(prefix))
                .map(|_| raw[prefix.len()..].trim())
        })
        .unwrap_or(raw);
    let hex: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "hysteria2[{name}]: fingerprint must be a SHA-256 hex digest"
        ));
    }
    Ok(Some(hex))
}

#[cfg(feature = "hysteria2")]
pub(super) fn validate_hy2_alpn(
    name: &str,
    value: Option<&serde_json::Value>,
) -> std::result::Result<(), String> {
    let Some(value) = value else {
        return Ok(());
    };
    let mut alpns = Vec::new();
    if let Some(items) = value.as_array() {
        for item in items {
            let alpn = item
                .as_str()
                .ok_or_else(|| format!("hysteria2[{name}]: alpn entries must be strings"))?;
            alpns.push(alpn);
        }
    } else if let Some(alpn) = value.as_str() {
        alpns.push(alpn);
    } else {
        return Err(format!(
            "hysteria2[{name}]: alpn must be a string or string list"
        ));
    }
    if alpns.iter().any(|alpn| *alpn != "h3") {
        return Err(format!(
            "hysteria2[{name}]: custom alpn is unsupported; only 'h3' is allowed"
        ));
    }
    Ok(())
}

#[cfg(feature = "hysteria2")]
pub(super) fn reject_unsupported_hy2_options(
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
        if config.get(key).is_some_and(|v| !v.is_null()) {
            return Err(format!(
                "hysteria2[{name}]: '{key}' is not supported by the Rust backend"
            ));
        }
    }
    reject_enabled_hy2_map(name, config, "ech-opts")?;
    reject_enabled_hy2_map(name, config, "realm-opts")?;
    reject_nonzero_hy2_option(name, config, "cwnd")?;
    reject_nonzero_hy2_option(name, config, "udp-mtu")?;
    if optional_nonempty_str(config, "bbr-profile").is_some() {
        return Err(format!(
            "hysteria2[{name}]: 'bbr-profile' is not supported by the Rust backend"
        ));
    }
    Ok(())
}

#[cfg(feature = "hysteria2")]
pub(super) fn reject_enabled_hy2_map(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    key: &str,
) -> std::result::Result<(), String> {
    if let Some(value) = config.get(key) {
        let enabled = value
            .as_object()
            .and_then(|map| map.get("enable"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        if enabled {
            return Err(format!(
                "hysteria2[{name}]: '{key}' is not supported by the Rust backend"
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "hysteria2")]
pub(super) fn reject_nonzero_hy2_option(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    key: &str,
) -> std::result::Result<(), String> {
    if let Some(value) = config.get(key) {
        let nonzero =
            value.as_u64().is_some_and(|v| v != 0) || value.as_i64().is_some_and(|v| v != 0);
        if nonzero {
            return Err(format!(
                "hysteria2[{name}]: '{key}' is not supported by the Rust backend"
            ));
        }
    }
    Ok(())
}
