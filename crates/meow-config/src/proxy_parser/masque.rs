#![cfg(feature = "masque")]

use super::*;

/// Parse a `type: masque` node (issue #1043, spec §2). Every rejection
/// names the field and a fixed reason; key-material errors never carry
/// DER bytes or base64 payloads into the message.
#[cfg(feature = "masque")]
pub(super) fn parse_masque_with_destination(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<MasqueAdapter, String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let tag = format!("masque[{name}]");
    // Spec §2: an explicit `null` on a protocol-specific field is an
    // error, never the same as omitting the field — a migrated config
    // that writes `ip: null` is malformed input, not a family choice.
    // Generic mihomo scalars (`udp`, `tfo`, `mptcp`) stay lenient.
    for field in [
        "private-key",
        "public-key",
        "ip",
        "ipv6",
        "sni",
        "network",
        "mtu",
        "handshake-timeout",
        "congestion-controller",
        "bbr-profile",
        "remote-dns-resolve",
        "dns",
        "uri",
        "skip-cert-verify",
        "name-cert-verify",
        "cwnd",
        "ip-stack",
    ] {
        if matches!(config.get(field), Some(serde_json::Value::Null)) {
            return Err(format!(
                "{tag}: '{field}' must not be null — omit the field or give it a value"
            ));
        }
    }
    let required_str = |field: &str| -> std::result::Result<&str, String> {
        config
            .get(field)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{tag}: missing {field}"))
    };
    let opt_str = |field: &str| -> std::result::Result<Option<&str>, String> {
        match config.get(field) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => v
                .as_str()
                .map(Some)
                .ok_or_else(|| format!("{tag}: '{field}' must be a string")),
        }
    };
    let boolean = |field: &str, default: bool| -> std::result::Result<bool, String> {
        match config.get(field) {
            None | Some(serde_json::Value::Null) => Ok(default),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| format!("{tag}: '{field}' must be boolean")),
        }
    };
    let opt_u64 = |field: &str, default: u64| -> std::result::Result<u64, String> {
        match config.get(field) {
            None | Some(serde_json::Value::Null) => Ok(default),
            Some(v) => v
                .as_u64()
                .ok_or_else(|| format!("{tag}: '{field}' must be an unsigned integer")),
        }
    };

    // `server`: DNS hostname or IP literal — reject URLs, embedded
    // ports, IPv6 zones and control characters (spec §2).
    let server = required_str("server")?;
    if server.chars().any(char::is_control) || server.contains('/') || server.contains('%') {
        return Err(format!(
            "{tag}: 'server' must be a DNS hostname or IP literal"
        ));
    }
    // A bracketed IPv6 literal (`[::1]`) parses with the brackets
    // stripped — the spec's accepted display form.
    let server_ip = server.parse::<IpAddr>().ok().or_else(|| {
        server
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .and_then(|inner| inner.parse::<IpAddr>().ok())
    });
    if server_ip.is_none() {
        // Hostname shape: no colons (an embedded port or a bare v6
        // literal missing brackets parses as neither), no whitespace.
        if server.contains(':') || server.chars().any(char::is_whitespace) {
            return Err(format!(
                "{tag}: 'server' must be a DNS hostname or IP literal"
            ));
        }
    }
    let port = required_port(config, &tag)?;

    // Key material. The parsers validate curve, scalar consistency and
    // DER shape internally and answer fixed reasons only.
    let private_key = required_str("private-key")?;
    let identity = meow_proxy::masque::ClientIdentity::parse_base64(private_key)
        .map_err(|e| format!("{tag}: 'private-key' {e}"))?;
    let public_key = required_str("public-key")?;
    let pin = meow_proxy::masque::ServerPin::parse_base64(public_key)
        .map_err(|e| format!("{tag}: 'public-key' {e}"))?;

    // `ip`/`ipv6` tunnel addresses: unicast shape enforced, CIDR host
    // bits preserved into the /32 or /128 interface address; at least
    // one family (spec §2).
    let parse_tunnel = |field: &str| -> std::result::Result<Option<IpAddr>, String> {
        let Some(raw) = opt_str(field)? else {
            return Ok(None);
        };
        // Spec §2 compatibility input: an empty string marks the family
        // absent — migrated single-stack nodes carry it verbatim.
        if raw.is_empty() {
            return Ok(None);
        }
        if let Ok(addr) = raw.parse::<IpAddr>() {
            return Ok(Some(addr));
        }
        if let Ok(net) = raw.parse::<ipnet::IpNet>() {
            return Ok(Some(net.addr()));
        }
        Err(format!("{tag}: '{field}' must be an IP address or CIDR"))
    };
    let reject_bad_unicast =
        |tag: &str, field: &str, ip: IpAddr| -> std::result::Result<(), String> {
            let bad = match ip {
                IpAddr::V4(a) => {
                    a.is_unspecified()
                        || a.is_multicast()
                        || a.is_loopback()
                        || a == Ipv4Addr::BROADCAST
                        || a.octets()[0] >= 240
                }
                IpAddr::V6(a) => {
                    a.is_unspecified()
                        || a.is_multicast()
                        || a.is_loopback()
                        || a.to_ipv4_mapped().is_some()
                        || (a.segments()[0] & 0xffc0) == 0xfe80
                }
            };
            if bad {
                return Err(format!(
                    "{tag}: '{field}' must be a unicast address (no unspecified, \
                 multicast, loopback, broadcast, link-local or v4-mapped)"
                ));
            }
            Ok(())
        };
    let src_v4: Option<Ipv4Addr> = match parse_tunnel("ip")? {
        None => None,
        Some(IpAddr::V4(a)) => {
            reject_bad_unicast(&tag, "ip", IpAddr::V4(a))?;
            Some(a)
        }
        Some(IpAddr::V6(_)) => return Err(format!("{tag}: 'ip' must be IPv4")),
    };
    let src_v6: Option<Ipv6Addr> = match parse_tunnel("ipv6")? {
        None => None,
        Some(IpAddr::V6(a)) => {
            reject_bad_unicast(&tag, "ipv6", IpAddr::V6(a))?;
            Some(a)
        }
        Some(IpAddr::V4(_)) => return Err(format!("{tag}: 'ipv6' must be IPv6")),
    };
    if src_v4.is_none() && src_v6.is_none() {
        return Err(format!("{tag}: at least one of 'ip'/'ipv6' is required"));
    }

    let mtu = opt_u64("mtu", 0)?;
    let mtu = if mtu == 0 {
        meow_proxy::masque::DEFAULT_MTU as u64
    } else {
        mtu
    };
    if !(576..=9000).contains(&mtu) {
        return Err(format!("{tag}: 'mtu' must be in 576..=9000"));
    }
    if src_v6.is_some() && mtu < 1280 {
        return Err(format!(
            "{tag}: 'mtu' must be at least 1280 with IPv6 configured"
        ));
    }

    let udp = boolean("udp", false)?;

    // `network`: empty/absent/quic; h2 and h3-l4proxy are known but
    // unimplemented in the first version; anything else is an invalid
    // enum value (spec §2).
    match opt_str("network")? {
        None | Some("") | Some("quic") => {}
        Some(known @ ("h2" | "h3-l4proxy")) => {
            return Err(format!(
                "{tag}: 'network: {known}' is known but not implemented in this version"
            ));
        }
        Some(other) => {
            return Err(format!("{tag}: 'network' {other:?} is not a valid value"));
        }
    }

    // `sni`: overrides the TLS ClientHello SNI only — never the
    // endpoint, the HTTP authority or the pin.
    let sni = match opt_str("sni")? {
        None | Some("") => meow_proxy::masque::DEFAULT_SNI.to_string(),
        Some(s) => {
            // `is_valid_host` also accepts IP literals, which an SNI
            // ClientHello must never carry — reject every repository
            // literal spelling first, bracketed IPv6 included.
            if meow_common::metadata_ip_literal(s).is_some() || !meow_common::is_valid_host(s) {
                return Err(format!("{tag}: 'sni' must be a valid DNS hostname"));
            }
            s.to_string()
        }
    };

    // `ip-stack`: absent/auto/mips select smoltcp; gvisor is
    // unimplemented; a non-empty congestion-controller inside the map
    // earns the fixed ignore diagnostic once per node (spec §2).
    if let Some(v) = config.get("ip-stack") {
        if !v.is_null() {
            let map = v
                .as_object()
                .ok_or_else(|| format!("{tag}: 'ip-stack' must be a mapping"))?;
            // Presence/type/value are checked per field: a wrong-typed
            // nested value is a config error, never silent omission.
            match map.get("mode") {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::String(s)) => match s.as_str() {
                    "" | "auto" | "mips" => {}
                    "gvisor" => {
                        return Err(format!("{tag}: 'ip-stack.mode: gvisor' is not implemented"));
                    }
                    other => {
                        return Err(format!(
                            "{tag}: 'ip-stack.mode' {other:?} is not a valid value"
                        ));
                    }
                },
                Some(_) => {
                    return Err(format!("{tag}: 'ip-stack.mode' must be a string"));
                }
            }
            match map.get("congestion-controller") {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::String(s)) => {
                    if !s.is_empty() {
                        tracing::warn!(
                            "{tag}: 'ip-stack.congestion-controller' is ignored — use \
                             top-level 'congestion-controller'"
                        );
                    }
                }
                Some(_) => {
                    return Err(format!(
                        "{tag}: 'ip-stack.congestion-controller' must be a string"
                    ));
                }
            }
        }
    }

    // `congestion-controller`: bbr/bbr_meta_v2 map to quiche BBRv2
    // (quiche's "bbr" name selects Bbr2Gcongestion), cubic to CUBIC,
    // new_reno to Reno (spec §2).
    let congestion_control: Option<&'static str> = match opt_str("congestion-controller")? {
        None | Some("") => None,
        Some("bbr") | Some("bbr_meta_v2") => Some("bbr"),
        Some("cubic") => Some("cubic"),
        Some("new_reno") => Some("reno"),
        Some(other) => {
            return Err(format!(
                "{tag}: 'congestion-controller' {other:?} is not a valid value"
            ));
        }
    };

    if opt_str("bbr-profile")?.is_some_and(|s| !s.is_empty()) {
        return Err(format!(
            "{tag}: 'bbr-profile' is not implemented — quiche BBRv2 carries no \
             profile semantics"
        ));
    }

    let timeout_secs = opt_u64("handshake-timeout", 0)?;
    let timeout_secs = if timeout_secs == 0 {
        meow_proxy::masque::DEFAULT_HANDSHAKE_TIMEOUT.as_secs()
    } else {
        timeout_secs
    };
    if !(1..=60).contains(&timeout_secs) {
        return Err(format!(
            "{tag}: 'handshake-timeout' must be in 1..=60 seconds"
        ));
    }

    if boolean("remote-dns-resolve", false)? {
        return Err(format!(
            "{tag}: 'remote-dns-resolve' is not implemented in this version"
        ));
    }
    let dns_nonempty = match config.get("dns") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::String(s)) => !s.is_empty(),
        Some(serde_json::Value::Array(list)) => !list.is_empty(),
        Some(_) => true,
    };
    if dns_nonempty {
        return Err(format!("{tag}: 'dns' is not implemented in this version"));
    }
    match opt_str("uri")? {
        None
        | Some("")
        | Some("https://cloudflareaccess.com")
        | Some("https://cloudflareaccess.com/") => {}
        Some(_) => {
            return Err(format!(
                "{tag}: custom 'uri' is not implemented in this version"
            ));
        }
    }
    if boolean("skip-cert-verify", false)? {
        return Err(format!(
            "{tag}: 'skip-cert-verify' is not supported — the pin is the authentication"
        ));
    }
    if opt_str("name-cert-verify")?.is_some_and(|s| !s.is_empty()) {
        return Err(format!(
            "{tag}: 'name-cert-verify' is not supported in this version"
        ));
    }
    if opt_u64("cwnd", 0)? != 0 {
        return Err(format!(
            "{tag}: 'cwnd' override is not supported in this version"
        ));
    }
    // TCP-only accelerants have no meaning on a UDP/QUIC transport —
    // fixed diagnostic, config still loads (spec §2).
    if boolean("tfo", false)? || boolean("mptcp", false)? {
        tracing::warn!("{tag}: 'tfo'/'mptcp' have no effect on a QUIC/UDP transport");
    }

    let adapter = MasqueAdapter::new(meow_proxy::masque::MasqueConfig {
        name: name.to_string(),
        server: server.to_string(),
        port,
        sni,
        identity,
        pin,
        src_v4,
        src_v6,
        mtu: mtu as usize,
        udp,
        handshake_timeout: std::time::Duration::from_secs(timeout_secs),
        congestion_control,
    });
    Ok(match dns_cell {
        Some(cell) => adapter.with_destination_dns_cell(std::sync::Arc::clone(cell)),
        None => adapter,
    })
}

#[cfg(all(feature = "masque", test))]
pub(super) fn parse_masque(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<MasqueAdapter, String> {
    parse_masque_with_destination(name, config, None)
}
