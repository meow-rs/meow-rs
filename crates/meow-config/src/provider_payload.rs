use base64::Engine as _;
use serde_json::{Map, Value};
use std::collections::HashMap;

fn decode_body(content: &str) -> String {
    let trimmed = content.trim();
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    // Go's encoding/base64 ignores interior CR/LF/space; Rust engines do not.
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        let Ok(bytes) = engine.decode(&compact) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        if text.contains("://") {
            return text;
        }
    }
    trimmed.to_string()
}

pub(crate) fn looks_like_share_link_list(content: &str) -> bool {
    let mut saw_uri = false;
    for line in decode_body(content).lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.contains("://") {
            return false;
        }
        saw_uri = true;
    }
    saw_uri
}

pub(crate) fn parse_share_links(content: &str) -> Result<Vec<HashMap<String, Value>>, String> {
    let body = decode_body(content);
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || !line.contains("://") {
            continue;
        }
        match parse_link(line) {
            Ok(node) => nodes.push(node),
            Err(e) => {
                skipped = skipped.saturating_add(1);
                tracing::warn!(error = %e, "skipping an unparsable share link");
            }
        }
    }
    if nodes.is_empty() {
        return Err(format!(
            "no share link could be parsed ({skipped} line(s) rejected)"
        ));
    }
    Ok(nodes)
}

fn parse_link(line: &str) -> Result<HashMap<String, Value>, String> {
    let (scheme, rest) = line
        .split_once("://")
        .ok_or_else(|| "missing scheme separator".to_string())?;
    match scheme.to_ascii_lowercase().as_str() {
        "ss" => parse_ss(rest),
        "vmess" => parse_vmess(rest),
        "vless" => parse_vless(rest),
        "trojan" => parse_trojan(rest),
        "hysteria2" | "hy2" => parse_hysteria2(rest),
        "anytls" => parse_anytls(rest),
        "tuic" => parse_tuic(rest),
        other => Err(format!("scheme '{other}' is not supported")),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn base64_text(input: &str) -> Option<String> {
    let trimmed = input.trim();
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(trimmed) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn split_fragment(input: &str) -> (&str, Option<&str>) {
    match input.split_once('#') {
        Some((head, fragment)) => (head, Some(fragment)),
        None => (input, None),
    }
}

fn split_query(input: &str) -> (&str, Option<&str>) {
    match input.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (input, None),
    }
}

fn query_map(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(query) = query else {
        return map;
    };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(
            percent_decode(key).to_ascii_lowercase(),
            percent_decode(value),
        );
    }
    map
}

/// Strip trailing `/...` from an authority (e.g. SIP002 `host:port/?plugin=`, hy2 `host/?insecure=1`).
fn strip_authority_path(input: &str) -> &str {
    let mut in_brackets = false;
    for (i, c) in input.char_indices() {
        match c {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            '/' if !in_brackets => return &input[..i],
            _ => {}
        }
    }
    input
}

fn split_host_port(input: &str) -> Result<(String, u16), String> {
    split_host_port_opt(input, None)
}

fn split_host_port_opt(input: &str, default_port: Option<u16>) -> Result<(String, u16), String> {
    let input = strip_authority_path(input);
    if let Some(rest) = input.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!("'{input}' is not a valid host:port"));
        };
        if host.is_empty() {
            return Err("empty host".to_string());
        }
        if after.is_empty() {
            let port = default_port.ok_or_else(|| format!("'{input}' has no port"))?;
            return Ok((host.to_string(), port));
        }
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| format!("'{input}' is not a valid host:port"))?;
        let port: u16 = port
            .parse()
            .map_err(|_| format!("'{port}' is not a valid port"))?;
        return Ok((host.to_string(), port));
    }
    match input.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            let port: u16 = port
                .parse()
                .map_err(|_| format!("'{port}' is not a valid port"))?;
            Ok((host.to_string(), port))
        }
        _ => {
            if input.is_empty() {
                return Err("empty host".to_string());
            }
            let port = default_port.ok_or_else(|| format!("'{input}' has no port"))?;
            Ok((input.to_string(), port))
        }
    }
}

fn node(kind: &str, name: &str, server: &str, port: u16) -> HashMap<String, Value> {
    let mut map = HashMap::new();
    map.insert("name".to_string(), Value::String(name.to_string()));
    map.insert("type".to_string(), Value::String(kind.to_string()));
    map.insert("server".to_string(), Value::String(server.to_string()));
    map.insert("port".to_string(), Value::from(port));
    map
}

fn display_name(fragment: Option<&str>, server: &str, port: u16) -> String {
    match fragment {
        Some(raw) => {
            let decoded = percent_decode(raw);
            if decoded.trim().is_empty() {
                format!("{server}:{port}")
            } else {
                decoded
            }
        }
        None => format!("{server}:{port}"),
    }
}

fn insert_str(map: &mut HashMap<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        map.insert(key.to_string(), Value::String(value.to_string()));
    }
}

fn insert_bool(map: &mut HashMap<String, Value>, key: &str, value: bool) {
    map.insert(key.to_string(), Value::Bool(value));
}

fn truthy(value: Option<&String>) -> bool {
    matches!(value.map(String::as_str), Some("1" | "true" | "yes" | "on"))
}

fn parse_ss(rest: &str) -> Result<HashMap<String, Value>, String> {
    let (body, fragment) = split_fragment(rest);
    let (body, query) = split_query(body);
    let mut params = query_map(query);

    let (credentials, hostport) = match body.rsplit_once('@') {
        Some((credentials, hostport)) => (percent_decode(credentials), hostport.to_string()),
        None => {
            let decoded = base64_text(body.trim_end_matches('/'))
                .ok_or_else(|| "ss link is neither userinfo@host:port nor base64".to_string())?;
            let (decoded_body, embedded_query) = split_query(&decoded);
            if let Some(eq) = embedded_query {
                for (k, v) in query_map(Some(eq)) {
                    params.entry(k).or_insert(v);
                }
            }
            let (credentials, hostport) = decoded_body
                .rsplit_once('@')
                .ok_or_else(|| "ss link has no host".to_string())?;
            (credentials.to_string(), hostport.to_string())
        }
    };

    let (cipher, password) = match credentials.split_once(':') {
        Some((cipher, password)) => (cipher.to_string(), password.to_string()),
        None => {
            let decoded = base64_text(&credentials)
                .ok_or_else(|| "ss userinfo is not method:password".to_string())?;
            let (cipher, password) = decoded
                .split_once(':')
                .ok_or_else(|| "ss userinfo is not method:password".to_string())?;
            (cipher.to_string(), password.to_string())
        }
    };
    if cipher.is_empty() || password.is_empty() {
        return Err("ss link has an empty cipher or password".to_string());
    }

    let (server, port) = split_host_port(&hostport)?;
    let mut map = node("ss", &display_name(fragment, &server, port), &server, port);
    insert_str(&mut map, "cipher", &cipher);
    insert_str(&mut map, "password", &password);
    insert_bool(&mut map, "udp", true);
    apply_ss_plugin(&mut map, params.get("plugin"))?;
    Ok(map)
}

fn apply_ss_plugin(
    map: &mut HashMap<String, Value>,
    plugin: Option<&String>,
) -> Result<(), String> {
    let Some(plugin) = plugin else {
        return Ok(());
    };
    let (raw_name, raw_rest) = plugin.split_once(';').unwrap_or((plugin, ""));
    let name = raw_name.trim().to_ascii_lowercase();
    if name.is_empty() {
        return Ok(());
    }

    let (canonical, is_obfs, is_v2ray) = match name.as_str() {
        "obfs-local" | "simple-obfs" | "obfs" => ("obfs", true, false),
        "v2ray-plugin" => ("v2ray-plugin", false, true),
        "gost-plugin" | "shadow-tls" | "restls" | "jls" | "kcptun" | "ech-tls-tunnel" => {
            (name.as_str(), false, false)
        }
        other => return Err(format!("ss plugin '{other}' is not supported")),
    };

    map.insert("plugin".to_string(), Value::String(canonical.to_string()));
    let mut out = Map::new();
    if is_v2ray {
        out.insert("mode".to_string(), Value::String("websocket".to_string()));
    }
    let mut headers = Map::new();

    for (raw_k, v) in crate::proxy_parser::parse_sip003_string_opts(raw_rest) {
        let k = raw_k.to_ascii_lowercase();
        if is_obfs {
            let Some(val) = v else {
                continue;
            };
            let mapped = match k.as_str() {
                "obfs" | "mode" => "mode",
                "obfs-host" | "host" => "host",
                _ => k.as_str(),
            };
            out.insert(mapped.to_string(), Value::String(val));
            continue;
        }
        if is_v2ray && matches!(k.as_str(), "tls" | "mux" | "skip-cert-verify") {
            let parsed = match v.as_deref() {
                None => true,
                Some(s) if s.eq_ignore_ascii_case("true") || s == "1" => true,
                Some(s) if s.eq_ignore_ascii_case("false") || s == "0" => false,
                Some(s) if k == "mux" => s
                    .parse::<u32>()
                    .map(|n| n > 0)
                    .map_err(|_| format!("ss plugin invalid mux value '{s}'"))?,
                Some(other) => return Err(format!("ss plugin invalid boolean value '{other}'")),
            };
            out.insert(k, Value::Bool(parsed));
            continue;
        }
        if k == "header" {
            if let Some((hk, hv)) = v.as_deref().and_then(|s| s.split_once(':')) {
                headers.insert(hk.trim().to_string(), Value::String(hv.trim().to_string()));
            }
            continue;
        }
        out.insert(k, v.map_or(Value::Bool(true), Value::String));
    }

    if !headers.is_empty() {
        out.insert("headers".to_string(), Value::Object(headers));
    }
    if is_obfs || is_v2ray || !out.is_empty() {
        map.insert("plugin-opts".to_string(), Value::Object(out));
    }
    Ok(())
}

fn parse_vmess(rest: &str) -> Result<HashMap<String, Value>, String> {
    let (body, fragment) = split_fragment(rest);
    let decoded = base64_text(body).ok_or_else(|| "vmess payload is not base64".to_string())?;
    let json: Value =
        serde_json::from_str(&decoded).map_err(|e| format!("vmess payload is not JSON: {e}"))?;
    let field = |key: &str| -> String {
        match json.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        }
    };

    let server = field("add");
    if server.is_empty() {
        return Err("vmess payload has no 'add'".to_string());
    }
    let port: u16 = field("port")
        .parse()
        .map_err(|_| "vmess payload has an invalid 'port'".to_string())?;
    let name = {
        let ps = field("ps");
        if ps.is_empty() {
            display_name(fragment, &server, port)
        } else {
            ps
        }
    };
    let mut map = node("vmess", &name, &server, port);
    insert_str(&mut map, "uuid", &field("id"));
    let alter_id = {
        let raw = field("aid");
        if raw.is_empty() {
            field("alterId")
        } else {
            raw
        }
    };
    if !alter_id.is_empty() {
        map.insert("alterId".to_string(), Value::from(alter_id.as_str()));
    }
    let cipher = {
        let scy = field("scy");
        if scy.is_empty() {
            "auto".to_string()
        } else {
            scy
        }
    };
    insert_str(&mut map, "cipher", &cipher);
    insert_bool(&mut map, "udp", true);

    let network = field("net");
    let host = field("host");
    let path = field("path");
    if !network.is_empty() {
        insert_str(&mut map, "network", &network);
    }
    match network.as_str() {
        "ws" => {
            let mut ws = Map::new();
            if !path.is_empty() {
                ws.insert("path".to_string(), Value::String(path));
            }
            if !host.is_empty() {
                let mut headers = Map::new();
                headers.insert("Host".to_string(), Value::String(host.clone()));
                ws.insert("headers".to_string(), Value::Object(headers));
            }
            map.insert("ws-opts".to_string(), Value::Object(ws));
        }
        "grpc" => {
            if !path.is_empty() {
                let mut grpc = Map::new();
                grpc.insert("grpc-service-name".to_string(), Value::String(path));
                map.insert("grpc-opts".to_string(), Value::Object(grpc));
            }
        }
        "h2" => {
            let mut h2 = Map::new();
            if !host.is_empty() {
                h2.insert(
                    "host".to_string(),
                    Value::Array(vec![Value::String(host.clone())]),
                );
            }
            if !path.is_empty() {
                h2.insert("path".to_string(), Value::String(path));
            }
            map.insert("h2-opts".to_string(), Value::Object(h2));
        }
        _ => {}
    }

    for pin_key in ["pinSHA256", "pinsha256", "pcs", "hpkp", "fingerprint"] {
        if !field(pin_key).trim().is_empty() {
            return Err(
                "vmess link requests a certificate pin this adapter cannot enforce".to_string(),
            );
        }
    }
    let tls_val = field("tls");
    let tls_enabled = match tls_val.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "false" | "0" => false,
        "tls" | "true" | "1" => true,
        other => {
            return Err(format!("vmess link has unsupported tls mode '{other}'"));
        }
    };
    if tls_enabled {
        insert_bool(&mut map, "tls", true);
        let sni = {
            let sni = field("sni");
            if sni.is_empty() {
                host
            } else {
                sni
            }
        };
        insert_str(&mut map, "servername", &sni);
        let alpn = field("alpn");
        if !alpn.is_empty() {
            let values: Vec<Value> = alpn
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect();
            if !values.is_empty() {
                map.insert("alpn".to_string(), Value::Array(values));
            }
        }
        let fingerprint = field("fp");
        insert_str(&mut map, "client-fingerprint", &fingerprint);
        if truthy(Some(&field("allowInsecure"))) || truthy(Some(&field("skip-cert-verify"))) {
            insert_bool(&mut map, "skip-cert-verify", true);
        }
    }
    Ok(map)
}

fn parse_vless(rest: &str) -> Result<HashMap<String, Value>, String> {
    let (body, fragment) = split_fragment(rest);
    let (authority, query) = split_query(body);
    let params = query_map(query);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "vless link has no '@'".to_string())?;
    let uuid = percent_decode(userinfo);
    if uuid.is_empty() {
        return Err("vless link has an empty uuid".to_string());
    }
    let (server, port) = split_host_port(hostport)?;
    let mut map = node(
        "vless",
        &display_name(fragment, &server, port),
        &server,
        port,
    );
    insert_str(&mut map, "uuid", &uuid);
    insert_bool(&mut map, "udp", true);
    let encryption = params.get("encryption").cloned().unwrap_or_default();
    if !encryption.is_empty() {
        insert_str(&mut map, "encryption", &encryption);
    }
    insert_str(
        &mut map,
        "flow",
        params.get("flow").map_or("", String::as_str),
    );

    let security = params.get("security").map_or("", String::as_str);
    match security {
        "" | "none" => {}
        "tls" | "reality" | "xtls" => {
            insert_bool(&mut map, "tls", true);
        }
        other => {
            return Err(format!("vless link has unsupported security '{other}'"));
        }
    }
    if security == "reality" {
        let mut reality = Map::new();
        if let Some(pbk) = params.get("pbk") {
            reality.insert("public-key".to_string(), Value::String(pbk.clone()));
        }
        if let Some(sid) = params.get("sid") {
            reality.insert("short-id".to_string(), Value::String(sid.clone()));
        }
        if let Some(pqv) = params.get("pqv").filter(|value| !value.is_empty()) {
            reality.insert("mldsa65-verify".to_string(), Value::String(pqv.clone()));
        }
        map.insert("reality-opts".to_string(), Value::Object(reality));
    } else if params.get("pqv").is_some_and(|value| !value.is_empty()) {
        return Err("vless link pqv requires security=reality".into());
    }
    apply_tls_common(&mut map, &params, false, "servername")?;
    apply_transport(&mut map, &params)?;
    Ok(map)
}

fn parse_trojan(rest: &str) -> Result<HashMap<String, Value>, String> {
    let (body, fragment) = split_fragment(rest);
    let (authority, query) = split_query(body);
    let params = query_map(query);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "trojan link has no '@'".to_string())?;
    let password = percent_decode(userinfo);
    if password.is_empty() {
        return Err("trojan link has an empty password".to_string());
    }
    let (server, port) = split_host_port(hostport)?;
    let mut map = node(
        "trojan",
        &display_name(fragment, &server, port),
        &server,
        port,
    );
    let security = params.get("security").map_or("", String::as_str).trim();
    if !security.is_empty() && !security.eq_ignore_ascii_case("tls") {
        return Err(format!("trojan link has unsupported security '{security}'"));
    }
    for reality_key in ["pbk", "sid", "pqv"] {
        if params
            .get(reality_key)
            .is_some_and(|v| !v.trim().is_empty())
        {
            return Err("trojan link requests REALITY which is not supported".to_string());
        }
    }
    insert_str(&mut map, "password", &password);
    insert_bool(&mut map, "udp", true);
    apply_tls_common(&mut map, &params, false, "sni")?;
    apply_transport(&mut map, &params)?;
    Ok(map)
}

/// Query keys are lowercased by `query_map`, so hy2 `pinSHA256`, trojan `pcs`, and anytls `hpkp` match here.
fn cert_pin_param(params: &HashMap<String, String>) -> Option<&str> {
    ["pinsha256", "pcs", "hpkp"]
        .into_iter()
        .find_map(|key| params.get(key))
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Shared TLS query mapping: adapters supporting SHA-256 pins use `fingerprint`; `sni_key` differs per parser (`sni` vs `servername`).
fn apply_tls_common(
    map: &mut HashMap<String, Value>,
    params: &HashMap<String, String>,
    pin_supported: bool,
    sni_key: &'static str,
) -> Result<(), String> {
    if let Some(sni) = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .or_else(|| params.get("servername"))
    {
        insert_str(map, sni_key, sni);
    }
    if truthy(params.get("allowinsecure")) || truthy(params.get("insecure")) {
        insert_bool(map, "skip-cert-verify", true);
    }
    if let Some(alpn) = params.get("alpn") {
        let values: Vec<Value> = alpn
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| Value::String(item.to_string()))
            .collect();
        if !values.is_empty() {
            map.insert("alpn".to_string(), Value::Array(values));
        }
    }
    if let Some(fingerprint) = params.get("fp") {
        insert_str(map, "client-fingerprint", fingerprint);
    }
    if let Some(pin) = cert_pin_param(params) {
        if !pin_supported {
            return Err(
                "share link requests a certificate pin this adapter cannot enforce".to_string(),
            );
        }
        insert_str(map, "fingerprint", pin);
    }
    Ok(())
}

fn apply_transport(
    map: &mut HashMap<String, Value>,
    params: &HashMap<String, String>,
) -> Result<(), String> {
    let network = params
        .get("type")
        .map_or_else(String::new, |raw| raw.trim().to_ascii_lowercase());
    let normalized = match network.as_str() {
        "http" => "h2",
        "splithttp" => "xhttp",
        other => other,
    };
    if !matches!(normalized, "" | "tcp") {
        insert_str(map, "network", normalized);
    }
    let path = params.get("path").cloned().unwrap_or_default();
    let host = params.get("host").cloned().unwrap_or_default();
    match normalized {
        "ws" => {
            let mut ws = Map::new();
            if !path.is_empty() {
                ws.insert("path".to_string(), Value::String(path));
            }
            if !host.is_empty() {
                let mut headers = Map::new();
                headers.insert("Host".to_string(), Value::String(host));
                ws.insert("headers".to_string(), Value::Object(headers));
            }
            map.insert("ws-opts".to_string(), Value::Object(ws));
        }
        "grpc" => {
            let service = params
                .get("servicename")
                .cloned()
                .unwrap_or_else(|| path.clone());
            if !service.is_empty() {
                let mut grpc = Map::new();
                grpc.insert("grpc-service-name".to_string(), Value::String(service));
                map.insert("grpc-opts".to_string(), Value::Object(grpc));
            }
        }
        "h2" => {
            let mut h2 = Map::new();
            if !host.is_empty() {
                h2.insert("host".to_string(), Value::Array(vec![Value::String(host)]));
            }
            if !path.is_empty() {
                h2.insert("path".to_string(), Value::String(path));
            }
            map.insert("h2-opts".to_string(), Value::Object(h2));
        }
        "httpupgrade" => {
            let mut hu = Map::new();
            if !path.is_empty() {
                hu.insert("path".to_string(), Value::String(path));
            }
            if !host.is_empty() {
                hu.insert("host".to_string(), Value::String(host));
            }
            map.insert("http-upgrade-opts".to_string(), Value::Object(hu));
        }
        "xhttp" => {
            let mut xhttp = match params
                .get("extra")
                .map(|raw| raw.trim())
                .filter(|raw| !raw.is_empty())
            {
                Some(raw) => {
                    let parsed = serde_json::from_str::<Value>(raw).or_else(|e| {
                        if raw.contains('+') {
                            serde_json::from_str::<Value>(&raw.replace('+', " ")).map_err(|_| e)
                        } else {
                            Err(e)
                        }
                    });
                    match parsed {
                        Ok(Value::Object(mut extra)) => {
                            // Go struct exports emit `""` for unset path/host; drop empty
                            // strings so `/` and SNI/server fallbacks still apply when the
                            // top-level query omits them, while keeping non-string/invalid
                            // values for `parse_vless_xhttp_config` to reject.
                            for key in ["path", "host"] {
                                if extra
                                    .get(key)
                                    .and_then(Value::as_str)
                                    .is_some_and(str::is_empty)
                                {
                                    extra.remove(key);
                                }
                            }
                            extra
                        }
                        Ok(_) => return Err("xhttp link 'extra' must be a JSON object".to_string()),
                        Err(e) => {
                            return Err(format!("xhttp link has invalid JSON in 'extra': {e}"))
                        }
                    }
                }
                None => Map::new(),
            };
            if !path.is_empty() {
                xhttp.insert("path".to_string(), Value::String(path));
            }
            if !host.is_empty() {
                xhttp.insert("host".to_string(), Value::String(host));
            }
            if let Some(mode) = params.get("mode").filter(|m| !m.is_empty()) {
                xhttp.insert("mode".to_string(), Value::String(mode.clone()));
            }
            map.insert("xhttp-opts".to_string(), Value::Object(xhttp));
        }
        _ => {}
    }
    Ok(())
}

fn parse_hysteria2(rest: &str) -> Result<HashMap<String, Value>, String> {
    let (body, fragment) = split_fragment(rest);
    let (authority, query) = split_query(body);
    let params = query_map(query);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "hysteria2 link has no '@'".to_string())?;
    let password = percent_decode(userinfo);
    let (server, port) = split_host_port_opt(hostport, Some(443))?;
    let mut map = node(
        "hysteria2",
        &display_name(fragment, &server, port),
        &server,
        port,
    );
    insert_str(&mut map, "password", &password);
    apply_tls_common(&mut map, &params, true, "sni")?;
    if let Some(obfs) = params.get("obfs") {
        insert_str(&mut map, "obfs", obfs);
    }
    if let Some(obfs_password) = params.get("obfs-password") {
        insert_str(&mut map, "obfs-password", obfs_password);
    }
    if let Some(up) = params.get("up") {
        insert_str(&mut map, "up", up);
    }
    if let Some(down) = params.get("down") {
        insert_str(&mut map, "down", down);
    }
    Ok(map)
}

fn parse_anytls(rest: &str) -> Result<HashMap<String, Value>, String> {
    let (body, fragment) = split_fragment(rest);
    let (authority, query) = split_query(body);
    let params = query_map(query);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "anytls link has no '@'".to_string())?;
    let password = percent_decode(userinfo);
    if password.is_empty() {
        return Err("anytls link has an empty password".to_string());
    }
    let (server, port) = split_host_port(hostport)?;
    let mut map = node(
        "anytls",
        &display_name(fragment, &server, port),
        &server,
        port,
    );
    insert_str(&mut map, "password", &password);
    apply_tls_common(&mut map, &params, true, "sni")?;
    Ok(map)
}

fn parse_tuic(rest: &str) -> Result<HashMap<String, Value>, String> {
    let (body, fragment) = split_fragment(rest);
    let (authority, query) = split_query(body);
    let params = query_map(query);
    let normalized: HashMap<String, String> = params
        .iter()
        .map(|(key, value)| (key.replace('-', "_"), value.clone()))
        .collect();
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| "tuic link has no '@'".to_string())?;
    let (uuid, password) = userinfo
        .split_once(':')
        .ok_or_else(|| "tuic link needs uuid:password userinfo".to_string())?;
    let uuid = percent_decode(uuid);
    let password = percent_decode(password);
    if uuid.is_empty() || password.is_empty() {
        return Err("tuic link has an empty uuid or password".to_string());
    }
    let (server, port) = split_host_port(hostport)?;
    let mut map = node(
        "tuic",
        &display_name(fragment, &server, port),
        &server,
        port,
    );
    insert_str(&mut map, "uuid", &uuid);
    insert_str(&mut map, "password", &password);
    if let Some(sni) = normalized
        .get("sni")
        .or_else(|| normalized.get("peer"))
        .or_else(|| normalized.get("servername"))
        .filter(|v| !v.is_empty())
    {
        insert_str(&mut map, "sni", sni);
    }
    if truthy(normalized.get("allowinsecure"))
        || truthy(normalized.get("allow_insecure"))
        || truthy(normalized.get("insecure"))
    {
        insert_bool(&mut map, "skip-cert-verify", true);
    }
    if truthy(normalized.get("disable_sni")) {
        insert_bool(&mut map, "disable-sni", true);
    }
    if let Some(alpn) = normalized.get("alpn") {
        let values: Vec<Value> = alpn
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| Value::String(item.to_string()))
            .collect();
        if !values.is_empty() {
            map.insert("alpn".to_string(), Value::Array(values));
        }
    }
    if cert_pin_param(&normalized).is_some()
        || normalized
            .get("fingerprint")
            .is_some_and(|v| !v.trim().is_empty())
        || normalized
            .get("pin_sha256")
            .is_some_and(|v| !v.trim().is_empty())
    {
        return Err(
            "share link requests a certificate pin this adapter cannot enforce \
             (mihomo would pin; refusing rather than dropping it)"
                .to_string(),
        );
    }
    for key in [
        "certificate",
        "private_key",
        "name_cert_verify",
        "ca",
        "ca_str",
    ] {
        if normalized.get(key).is_some_and(|v| !v.trim().is_empty()) {
            return Err(format!(
                "share link requests '{key}', which this adapter cannot enforce \
                 (mihomo would apply it; refusing rather than dropping it)"
            ));
        }
    }
    if normalized
        .get("ech_opts")
        .is_some_and(|v| !v.trim().is_empty())
    {
        return Err(
            "share link requests 'ech-opts', which this adapter cannot enforce \
             (refusing rather than leaking SNI)"
                .to_string(),
        );
    }
    if let Some(ip) = normalized.get("ip").filter(|v| !v.trim().is_empty()) {
        insert_str(&mut map, "ip", ip.trim());
    }
    if let Some(cc) = normalized
        .get("congestion_control")
        .or_else(|| normalized.get("congestion_controller"))
        .filter(|v| !v.is_empty())
    {
        insert_str(&mut map, "congestion-controller", cc);
    }
    if let Some(mode) = normalized.get("udp_relay_mode").filter(|v| !v.is_empty()) {
        let lowered = mode.trim().to_ascii_lowercase();
        if lowered == "udp-over-stream" || lowered == "udp_over_stream" {
            return Err(
                "tuic link must use udp_over_stream=1&udp_over_stream_version=2, not \
                 udp_relay_mode=udp-over-stream"
                    .to_string(),
            );
        }
        insert_str(&mut map, "udp-relay-mode", mode.trim());
    }
    if truthy(normalized.get("reduce_rtt")) {
        insert_bool(&mut map, "reduce-rtt", true);
    }
    if let Some(heartbeat) = normalized
        .get("heartbeat_interval")
        .filter(|v| !v.is_empty())
    {
        let ms = heartbeat
            .parse::<u64>()
            .map_err(|_| "tuic heartbeat_interval must be integer milliseconds".to_string())?;
        if ms == 0 {
            return Err("tuic heartbeat_interval must be positive".to_string());
        }
        map.insert("heartbeat-interval".to_string(), Value::Number(ms.into()));
    }
    if truthy(normalized.get("udp_over_stream")) {
        let version = normalized.get("udp_over_stream_version").ok_or_else(|| {
            "tuic udp_over_stream link must set udp_over_stream_version=2 \
                 (mihomo defaults to legacy v1, which is not supported)"
                .to_string()
        })?;
        let version = version
            .parse::<u64>()
            .map_err(|_| "tuic udp_over_stream_version must be an integer".to_string())?;
        if version != 2 {
            return Err("only TUIC udp-over-stream version 2 is supported".to_string());
        }
        insert_bool(&mut map, "udp-over-stream", true);
        map.insert(
            "udp-over-stream-version".to_string(),
            Value::Number(version.into()),
        );
    }
    Ok(map)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn single(content: &str) -> HashMap<String, Value> {
        let mut nodes = parse_share_links(content).expect("payload parses");
        assert_eq!(nodes.len(), 1, "expected a single node");
        nodes.remove(0)
    }

    fn string(map: &HashMap<String, Value>, key: &str) -> String {
        map.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn parses_ss_sip002_with_obfs_plugin() {
        let link = "ss://YWVzLTEyOC1nY206cGFzcw==@example.com:8388\
                    ?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#%E9%A6%99%E6%B8%AF%2001";
        let node = single(link);
        assert_eq!(string(&node, "type"), "ss");
        assert_eq!(string(&node, "server"), "example.com");
        assert_eq!(node.get("port").and_then(Value::as_u64), Some(8388));
        assert_eq!(string(&node, "cipher"), "aes-128-gcm");
        assert_eq!(string(&node, "password"), "pass");
        assert_eq!(string(&node, "name"), "香港 01");
        assert_eq!(string(&node, "plugin"), "obfs");
        let opts = node.get("plugin-opts").and_then(Value::as_object).unwrap();
        assert_eq!(opts.get("mode").and_then(Value::as_str), Some("http"));
        assert_eq!(opts.get("host").and_then(Value::as_str), Some("bing.com"));
    }

    #[test]
    fn parses_ss_legacy_fully_encoded() {
        let body = base64::engine::general_purpose::STANDARD
            .encode("chacha20-ietf-poly1305:secret@127.0.0.1:443");
        let node = single(&format!("ss://{body}#legacy"));
        assert_eq!(string(&node, "server"), "127.0.0.1");
        assert_eq!(node.get("port").and_then(Value::as_u64), Some(443));
        assert_eq!(string(&node, "cipher"), "chacha20-ietf-poly1305");
        assert_eq!(string(&node, "name"), "legacy");

        // Legacy fully-base64 payload with embedded /?plugin=... and integer mux=8.
        let with_plugin = base64::engine::general_purpose::STANDARD.encode(
            "aes-128-gcm:pw@127.0.0.1:8388/?plugin=v2ray-plugin%3Btls%3Bmux%3D8%3Bhost%3Dcdn.example",
        );
        let node = single(&format!("ss://{with_plugin}/#embedded"));
        assert_eq!(string(&node, "plugin"), "v2ray-plugin");
        let opts = node.get("plugin-opts").and_then(Value::as_object).unwrap();
        assert_eq!(opts.get("tls").and_then(Value::as_bool), Some(true));
        assert_eq!(opts.get("mux").and_then(Value::as_bool), Some(true));
        assert_eq!(
            opts.get("host").and_then(Value::as_str),
            Some("cdn.example")
        );
    }

    #[test]
    fn parses_vmess_websocket_tls() {
        let json = r#"{"v":"2","ps":"Tokyo","add":"jp.example.com","port":"443",
            "id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto",
            "net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"sni.example.com"}"#;
        let body = base64::engine::general_purpose::STANDARD.encode(json);
        let node = single(&format!("vmess://{body}"));
        assert_eq!(string(&node, "type"), "vmess");
        assert_eq!(string(&node, "name"), "Tokyo");
        assert_eq!(
            string(&node, "uuid"),
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(string(&node, "network"), "ws");
        assert_eq!(string(&node, "servername"), "sni.example.com");
        assert_eq!(node.get("tls").and_then(Value::as_bool), Some(true));
        let ws = node.get("ws-opts").and_then(Value::as_object).unwrap();
        assert_eq!(ws.get("path").and_then(Value::as_str), Some("/ws"));
    }

    #[test]
    fn parses_vless_reality() {
        let link = "vless://22222222-3333-4444-5555-666666666666@1.2.3.4:443\
                    ?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome\
                    &pbk=PUBKEY&sid=abcd&flow=xtls-rprx-vision&type=tcp#Reality%20HK";
        let node = single(link);
        assert_eq!(string(&node, "type"), "vless");
        assert_eq!(string(&node, "name"), "Reality HK");
        assert_eq!(node.get("tls").and_then(Value::as_bool), Some(true));
        assert_eq!(string(&node, "flow"), "xtls-rprx-vision");
        assert_eq!(string(&node, "client-fingerprint"), "chrome");
        assert_eq!(string(&node, "servername"), "www.microsoft.com");
        assert!(
            !node.contains_key("sni"),
            "vless parser reads servername, not sni"
        );
        let reality = node.get("reality-opts").and_then(Value::as_object).unwrap();
        assert_eq!(
            reality.get("public-key").and_then(Value::as_str),
            Some("PUBKEY")
        );
        assert_eq!(
            reality.get("short-id").and_then(Value::as_str),
            Some("abcd")
        );
        assert!(reality.get("mldsa65-verify").is_none());
    }

    #[test]
    fn vless_pqv_is_the_mldsa65_public_key() {
        let link = "vless://22222222-3333-4444-5555-666666666666@1.2.3.4:443\
                    ?security=reality&pbk=PUBKEY&pqv=PQKEY#pq";
        let node = single(link);
        let reality = node.get("reality-opts").and_then(Value::as_object).unwrap();
        assert_eq!(
            reality.get("mldsa65-verify").and_then(Value::as_str),
            Some("PQKEY")
        );
        let err =
            parse_vless("22222222-3333-4444-5555-666666666666@1.2.3.4:443?security=tls&pqv=PQKEY")
                .unwrap_err();
        assert!(err.contains("pqv"), "{err}");
    }

    #[test]
    fn parses_trojan_grpc() {
        let link = "trojan://pass%40word@example.com:443?type=grpc\
                    &serviceName=svc&sni=example.com&allowInsecure=1#Trojan";
        let node = single(link);
        assert_eq!(string(&node, "password"), "pass@word");
        assert_eq!(string(&node, "network"), "grpc");
        assert_eq!(
            node.get("skip-cert-verify").and_then(Value::as_bool),
            Some(true)
        );
        let grpc = node.get("grpc-opts").and_then(Value::as_object).unwrap();
        assert_eq!(
            grpc.get("grpc-service-name").and_then(Value::as_str),
            Some("svc")
        );
    }

    #[test]
    fn parses_hysteria2_with_obfs() {
        let link = "hysteria2://secret@example.com:8443?sni=example.com\
                    &insecure=1&obfs=salamander&obfs-password=cfn#HY2";
        let node = single(link);
        assert_eq!(string(&node, "type"), "hysteria2");
        assert_eq!(string(&node, "obfs"), "salamander");
        assert_eq!(string(&node, "obfs-password"), "cfn");
        assert_eq!(
            node.get("skip-cert-verify").and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn decodes_url_safe_unpadded_base64_body() {
        let body = "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n\
                    trojan://pw@b.example.com:443#B\n";
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body);
        let nodes = parse_share_links(&encoded).expect("payload parses");
        assert_eq!(nodes.len(), 2);
        assert_eq!(string(&nodes[0], "name"), "A");
        assert_eq!(string(&nodes[1], "name"), "B");
    }

    #[test]
    fn plain_link_list_is_accepted() {
        let nodes = parse_share_links(
            "# comment line\nss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n",
        )
        .expect("payload parses");
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn unsupported_scheme_is_rejected() {
        let err = parse_share_links("ssr://c29tZSBzc3IgYm9keQ").unwrap_err();
        assert!(err.contains("no share link"), "unexpected error: {err}");
    }

    #[test]
    fn malformed_payload_is_not_a_link_list() {
        assert!(parse_share_links("<html><body>blocked</body></html>").is_err());
    }

    #[test]
    fn hysteria2_pinsha256_lands_on_fingerprint_with_insecure() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let link = format!("hy2://pass@hy2.example.com:443?insecure=1&pinSHA256={pin}#HY2");
        let node = single(&link);
        assert_eq!(string(&node, "type"), "hysteria2");
        assert_eq!(string(&node, "fingerprint"), pin);
        assert_eq!(
            node.get("skip-cert-verify").and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn anytls_hpkp_lands_on_fingerprint() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let link = format!("anytls://secret@any.example.com:443?hpkp={pin}#Any");
        let node = single(&link);
        assert_eq!(string(&node, "type"), "anytls");
        assert_eq!(string(&node, "fingerprint"), pin);
    }

    #[test]
    fn trojan_pin_is_rejected_rather_than_dropped() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let err = parse_share_links(&format!("trojan://pw@t.example.com:443?pinSHA256={pin}#T"))
            .unwrap_err();
        assert!(
            err.contains("no share link") || err.contains("pin"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn vless_pin_is_rejected_rather_than_dropped() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let err = parse_share_links(&format!(
            "vless://11111111-2222-3333-4444-555555555555@v.example.com:443\
             ?security=tls&pinSHA256={pin}#V"
        ))
        .unwrap_err();
        assert!(
            err.contains("no share link") || err.contains("pin"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn malformed_ss_link_is_skipped_in_a_mixed_feed() {
        let body = "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n\
                    ss://:@b.example.com:443#Broken\n";
        let nodes = parse_share_links(body).expect("valid line must survive");
        assert_eq!(nodes.len(), 1);
        assert_eq!(string(&nodes[0], "name"), "A");
        assert_eq!(string(&nodes[0], "cipher"), "aes-128-gcm");
    }

    #[test]
    fn empty_ss_credentials_are_not_a_node() {
        let err = parse_share_links("ss://:@b.example.com:443#Broken").unwrap_err();
        assert!(err.contains("no share link"), "unexpected error: {err}");
    }

    #[test]
    fn empty_trojan_password_is_not_a_node() {
        let err = parse_share_links("trojan://@b.example.com:443#Broken").unwrap_err();
        assert!(err.contains("no share link"), "unexpected error: {err}");
    }

    #[test]
    fn empty_vless_uuid_is_not_a_node() {
        let err = parse_share_links("vless://@v.example.com:443#Broken").unwrap_err();
        assert!(err.contains("no share link"), "unexpected error: {err}");
    }

    #[test]
    fn empty_anytls_password_is_not_a_node() {
        let err = parse_share_links("anytls://@a.example.com:443#Broken").unwrap_err();
        assert!(err.contains("no share link"), "unexpected error: {err}");
    }

    #[test]
    fn empty_trojan_link_is_skipped_in_a_mixed_feed() {
        let body = "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n\
                    trojan://@b.example.com:443#Broken\n";
        let nodes = parse_share_links(body).expect("valid SS line must survive");
        assert_eq!(nodes.len(), 1);
        assert_eq!(string(&nodes[0], "name"), "A");
        assert_eq!(string(&nodes[0], "cipher"), "aes-128-gcm");
    }

    #[test]
    fn parses_ss_sip002_with_slash_before_plugin_query() {
        let link = "ss://YWVzLTEyOC1nY206cGFzcw==@example.com:8388/\
                    ?plugin=obfs-local%3Bobfs%3Dhttp#A";
        let node = single(link);
        assert_eq!(string(&node, "server"), "example.com");
        assert_eq!(node.get("port").and_then(Value::as_u64), Some(8388));
        assert_eq!(string(&node, "plugin"), "obfs");
    }

    #[test]
    fn hysteria2_omitted_port_defaults_to_443() {
        let node = single("hysteria2://secret@hy2.example.com?sni=hy2.example.com#HY2");
        assert_eq!(string(&node, "server"), "hy2.example.com");
        assert_eq!(node.get("port").and_then(Value::as_u64), Some(443));
    }

    #[test]
    fn v2ray_plugin_bare_tls_flag_is_true() {
        let link = "ss://YWVzLTEyOC1nY206cGFzcw==@example.com:443\
                    ?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com%3Bpath%3D/ws#WS";
        let node = single(link);
        assert_eq!(string(&node, "plugin"), "v2ray-plugin");
        let opts = node.get("plugin-opts").and_then(Value::as_object).unwrap();
        assert_eq!(opts.get("tls").and_then(Value::as_bool), Some(true));
        assert_eq!(
            opts.get("host").and_then(Value::as_str),
            Some("example.com")
        );
        assert_eq!(opts.get("path").and_then(Value::as_str), Some("/ws"));
    }

    #[test]
    fn decodes_crlf_wrapped_base64_body() {
        let body = "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(body);
        assert!(encoded.len() > 8, "fixture must be long enough to wrap");
        let (head, tail) = encoded.split_at(encoded.len() / 2);
        let wrapped = format!("{head}\r\n{tail}");
        let nodes = parse_share_links(&wrapped).expect("wrapped base64 must decode");
        assert_eq!(nodes.len(), 1);
        assert_eq!(string(&nodes[0], "name"), "A");
    }

    #[test]
    fn vless_share_links_normalize_http_httpupgrade_xhttp_and_reject_unknown_security() {
        let h2 = single(
            "vless://22222222-3333-4444-5555-666666666666@1.2.3.4:443\
             ?security=tls&type=http&host=h2.example.com&path=/v2#H2",
        );
        assert_eq!(string(&h2, "network"), "h2");
        let h2_opts = h2.get("h2-opts").and_then(Value::as_object).unwrap();
        assert_eq!(h2_opts.get("path").and_then(Value::as_str), Some("/v2"));
        assert_eq!(
            h2_opts
                .get("host")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str),
            Some("h2.example.com")
        );

        let hu = single(
            "vless://22222222-3333-4444-5555-666666666666@1.2.3.4:443\
             ?security=tls&type=httpupgrade&host=hu.example.com&path=/up#HU",
        );
        assert_eq!(string(&hu, "network"), "httpupgrade");
        let hu_opts = hu
            .get("http-upgrade-opts")
            .and_then(Value::as_object)
            .unwrap();
        assert_eq!(hu_opts.get("path").and_then(Value::as_str), Some("/up"));
        assert_eq!(
            hu_opts.get("host").and_then(Value::as_str),
            Some("hu.example.com")
        );

        for ty in ["xhttp", "splithttp"] {
            let link = format!(
                "vless://22222222-3333-4444-5555-666666666666@1.2.3.4:443\
                 ?security=tls&type={ty}&host=xh.example.com&path=/xh&mode=stream-one#XH"
            );
            let xh = single(&link);
            assert_eq!(string(&xh, "network"), "xhttp");
            let xh_opts = xh.get("xhttp-opts").and_then(Value::as_object).unwrap();
            assert_eq!(xh_opts.get("path").and_then(Value::as_str), Some("/xh"));
            assert_eq!(
                xh_opts.get("host").and_then(Value::as_str),
                Some("xh.example.com")
            );
            assert_eq!(
                xh_opts.get("mode").and_then(Value::as_str),
                Some("stream-one")
            );
        }

        let err = parse_share_links(
            "vless://22222222-3333-4444-5555-666666666666@1.2.3.4:443?security=bogus#Bad",
        )
        .unwrap_err();
        assert!(err.contains("rejected"), "{err}");
        assert!(
            parse_vless("22222222-3333-4444-5555-666666666666@1.2.3.4:443?security=bogus#Bad")
                .unwrap_err()
                .contains("unsupported security")
        );
    }

    #[test]
    fn ss_plugin_preserves_tls_false_mux_zero_aliases_and_builtins() {
        let v2 = single(
            "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:443\
             /?plugin=v2ray-plugin%3Btls%3Dfalse%3Bmux%3D0%3Bskip-cert-verify%3Dtrue%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws#V2",
        );
        assert_eq!(string(&v2, "plugin"), "v2ray-plugin");
        let opts = v2.get("plugin-opts").and_then(Value::as_object).unwrap();
        assert_eq!(opts.get("tls").and_then(Value::as_bool), Some(false));
        assert_eq!(opts.get("mux").and_then(Value::as_bool), Some(false));
        assert_eq!(
            opts.get("skip-cert-verify").and_then(Value::as_bool),
            Some(true)
        );

        let obfs = single(
            "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:443\
             /?plugin=obfs%3Bmode%3Dtls%3Bhost%3Dbing.com#Obfs",
        );
        let oopts = obfs.get("plugin-opts").and_then(Value::as_object).unwrap();
        assert_eq!(oopts.get("mode").and_then(Value::as_str), Some("tls"));
        assert_eq!(oopts.get("host").and_then(Value::as_str), Some("bing.com"));

        let stls = single(
            "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:443\
             /?plugin=shadow-tls%3Bhost%3Dcover.example.com%3Bpassword%3Dpsk%3Bversion%3D3#STLS",
        );
        assert_eq!(string(&stls, "plugin"), "shadow-tls");
        let sopts = stls.get("plugin-opts").and_then(Value::as_object).unwrap();
        assert_eq!(
            sopts.get("host").and_then(Value::as_str),
            Some("cover.example.com")
        );
        assert_eq!(sopts.get("version").and_then(Value::as_str), Some("3"));
    }

    #[test]
    fn vmess_and_trojan_share_links_fail_closed_on_downgrades_and_pins() {
        use base64::Engine as _;
        let make_vmess = |val: Value| {
            let b64 =
                base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&val).unwrap());
            parse_vmess(&b64)
        };
        let bool_tls = make_vmess(serde_json::json!({
            "add": "v.example.com",
            "port": 443,
            "id": "22222222-3333-4444-5555-666666666666",
            "tls": true,
            "alpn": "h2, ,http/1.1,"
        }))
        .expect("boolean tls: true must enable TLS");
        assert_eq!(bool_tls.get("tls").and_then(Value::as_bool), Some(true));
        assert_eq!(
            bool_tls.get("alpn"),
            Some(&serde_json::json!(["h2", "http/1.1"]))
        );

        let reality_err = make_vmess(serde_json::json!({
            "add": "v.example.com",
            "port": 443,
            "id": "22222222-3333-4444-5555-666666666666",
            "tls": "reality"
        }))
        .unwrap_err();
        assert!(reality_err.contains("unsupported tls"), "{reality_err}");

        let pin_err = make_vmess(serde_json::json!({
            "add": "v.example.com",
            "port": 443,
            "id": "22222222-3333-4444-5555-666666666666",
            "tls": "tls",
            "pinSHA256": "aa"
        }))
        .unwrap_err();
        assert!(pin_err.contains("certificate pin"), "{pin_err}");

        let tr_err =
            parse_trojan("secret@t.example.com:443?security=reality&pbk=abc#T").unwrap_err();
        assert!(tr_err.contains("unsupported security"), "{tr_err}");

        let tr_pbk = parse_trojan("secret@t.example.com:443?pbk=abc#T").unwrap_err();
        assert!(tr_pbk.contains("REALITY"), "{tr_pbk}");

        let tr_ok = parse_trojan("secret@t.example.com:443?alpn=h2,,http/1.1#T").unwrap();
        assert_eq!(
            tr_ok.get("alpn"),
            Some(&serde_json::json!(["h2", "http/1.1"]))
        );
    }

    #[test]
    fn tuic_link_maps_v5_fields() {
        let link = "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
                    ?sni=edge.example.com&congestion_control=bbr&udp_relay_mode=quic\
                    &heartbeat_interval=10000&reduce_rtt=1&disable_sni=1&alpn=h3\
                    &udp_over_stream=1&udp_over_stream_version=2#TUIC";
        let node = single(link);
        assert_eq!(string(&node, "type"), "tuic");
        assert_eq!(
            string(&node, "uuid"),
            "3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40"
        );
        assert_eq!(string(&node, "password"), "pw");
        assert_eq!(string(&node, "sni"), "edge.example.com");
        assert_eq!(string(&node, "congestion-controller"), "bbr");
        assert_eq!(string(&node, "udp-relay-mode"), "quic");
        assert_eq!(
            node.get("heartbeat-interval").and_then(Value::as_u64),
            Some(10000)
        );
        assert_eq!(node.get("reduce-rtt").and_then(Value::as_bool), Some(true));
        assert_eq!(node.get("disable-sni").and_then(Value::as_bool), Some(true));
        assert_eq!(
            node.get("udp-over-stream").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            node.get("udp-over-stream-version").and_then(Value::as_u64),
            Some(2)
        );
    }

    #[test]
    fn tuic_link_normalizes_hyphenated_query_keys() {
        let link = "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
                    ?allow-insecure=1&disable-sni=1&congestion-control=bbr\
                    &udp-relay-mode=quic&heartbeat-interval=5000&reduce-rtt=1\
                    &udp-over-stream=1&udp-over-stream-version=2&ip=203.0.113.7#T";
        let node = single(link);
        assert_eq!(
            node.get("skip-cert-verify").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(node.get("disable-sni").and_then(Value::as_bool), Some(true));
        assert_eq!(string(&node, "congestion-controller"), "bbr");
        assert_eq!(string(&node, "udp-relay-mode"), "quic");
        assert_eq!(
            node.get("heartbeat-interval").and_then(Value::as_u64),
            Some(5000)
        );
        assert_eq!(node.get("reduce-rtt").and_then(Value::as_bool), Some(true));
        assert_eq!(
            node.get("udp-over-stream").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            node.get("udp-over-stream-version").and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(string(&node, "ip"), "203.0.113.7");
    }

    #[test]
    fn tuic_link_filters_empty_alpn_and_maps_ip() {
        let link = "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
                    ?alpn=h3,,&ip=203.0.113.7#T";
        let node = single(link);
        assert_eq!(
            node.get("alpn").and_then(Value::as_array).map(Vec::len),
            Some(1)
        );
        assert_eq!(string(&node, "ip"), "203.0.113.7");
    }

    #[test]
    fn tuic_fingerprint_query_and_uot_mode_bypass_are_rejected() {
        let pin = parse_link(
            "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
             ?fingerprint=abcd#T",
        )
        .unwrap_err();
        assert!(pin.contains("pin"), "{pin}");
        let bypass = parse_link(
            "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
             ?udp_relay_mode=udp-over-stream&udp_over_stream_version=2#T",
        )
        .unwrap_err();
        assert!(bypass.contains("udp_relay_mode"), "{bypass}");
    }

    #[test]
    fn tuic_pin_is_rejected_rather_than_dropped() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let err = parse_link(&format!(
            "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
             ?pinSHA256={pin}#T"
        ))
        .unwrap_err();
        assert!(err.contains("pin"), "{err}");
    }

    #[test]
    fn tuic_share_link_rejects_unenforceable_security_options() {
        for query in [
            "certificate=cert.pem",
            "private-key=key.pem",
            "private_key=key.pem",
            "name-cert-verify=1",
            "name_cert_verify=1",
            "ech-opts=abc",
            "ech_opts=abc",
            "pin-sha256=abcd",
            "pin_sha256=abcd",
        ] {
            let link = format!(
                "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443?{query}#T"
            );
            let err = parse_link(&link)
                .err()
                .unwrap_or_else(|| panic!("{query} must be rejected"));
            assert!(
                err.contains("pin") || err.contains("enforce"),
                "{query}: {err}"
            );
        }
    }

    #[test]
    fn tuic_udp_over_stream_link_requires_version_2() {
        let missing = parse_link(
            "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
             ?udp_over_stream=1#T",
        )
        .unwrap_err();
        assert!(missing.contains("version"), "{missing}");
        let v1 = parse_link(
            "tuic://3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40:pw@tuic.example.com:443\
             ?udp_over_stream=1&udp_over_stream_version=1#T",
        )
        .unwrap_err();
        assert!(v1.contains("version 2"), "{v1}");
    }

    #[test]
    fn xhttp_share_link_decodes_extra_json_and_preserves_query_precedence() {
        let encode_json = |value: Value| -> String {
            serde_json::to_string(&value)
                .expect("serialize json")
                .bytes()
                .map(|b| format!("%{b:02X}"))
                .collect()
        };
        let parse_xh = |query: &str| {
            parse_vless(&format!(
                "22222222-3333-4444-5555-666666666666@1.2.3.4:443?{query}"
            ))
        };
        let extra = encode_json(serde_json::json!({
            "path": "/from-extra",
            "host": "cdn.example.com",
            "mode": "stream-up",
            "noGRPCHeader": true,
            "xPaddingBytes": "120-240",
            "scMaxEachPostBytes": 65536,
            "scMinPostsIntervalMs": 15,
            "headers": {"X-Test": "1"}
        }));
        let from_extra =
            parse_xh(&format!("security=tls&type=xhttp&extra={extra}#Extra")).expect("from extra");
        let opts = from_extra
            .get("xhttp-opts")
            .and_then(Value::as_object)
            .expect("xhttp-opts");
        assert_eq!(
            opts.get("path").and_then(Value::as_str),
            Some("/from-extra")
        );
        assert_eq!(
            opts.get("host").and_then(Value::as_str),
            Some("cdn.example.com")
        );
        assert_eq!(opts.get("mode").and_then(Value::as_str), Some("stream-up"));
        assert_eq!(
            opts.get("noGRPCHeader").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            opts.get("scMaxEachPostBytes").and_then(Value::as_u64),
            Some(65536)
        );

        let overridden = parse_xh(&format!(
            "security=tls&type=splithttp&path=%2Foverride&host=example.com&mode=packet-up&extra={extra}#Override"
        ))
        .expect("overridden");
        let opts = overridden
            .get("xhttp-opts")
            .and_then(Value::as_object)
            .expect("xhttp-opts");
        assert_eq!(opts.get("path").and_then(Value::as_str), Some("/override"));
        assert_eq!(
            opts.get("host").and_then(Value::as_str),
            Some("example.com")
        );
        assert_eq!(opts.get("mode").and_then(Value::as_str), Some("packet-up"));

        let zero_extra = encode_json(serde_json::json!({"path": "", "host": ""}));
        let zero_node = parse_xh(&format!(
            "security=tls&sni=cdn.example.com&type=xhttp&extra={zero_extra}#Zero"
        ))
        .expect("zero extra");
        let zero_opts = zero_node
            .get("xhttp-opts")
            .and_then(Value::as_object)
            .expect("xhttp-opts");
        assert!(!zero_opts.contains_key("path"));
        assert!(!zero_opts.contains_key("host"));

        let bad_type_extra = encode_json(serde_json::json!({"path": 123, "host": false}));
        let bad_type_node = parse_xh(&format!(
            "security=tls&type=xhttp&extra={bad_type_extra}#BadTypes"
        ))
        .expect("bad type extra");
        let bad_type_opts = bad_type_node
            .get("xhttp-opts")
            .and_then(Value::as_object)
            .expect("xhttp-opts");
        assert_eq!(bad_type_opts.get("path"), Some(&Value::from(123)));
        assert_eq!(bad_type_opts.get("host"), Some(&Value::from(false)));

        let plus_encoded = parse_xh(
            "security=tls&type=SplitHTTP&extra=%7B+%22mode%22%3A+%22packet-up%22+%7D#Plus",
        )
        .expect("QueryEscape/urlencode '+' whitespace in extra JSON must decode");
        assert_eq!(string(&plus_encoded, "network"), "xhttp");
        assert_eq!(
            plus_encoded
                .get("xhttp-opts")
                .and_then(|v| v.get("mode"))
                .and_then(Value::as_str),
            Some("packet-up")
        );

        let literal_plus = parse_xh(
            "security=tls&type=XHTTP&extra=%7B%22headers%22%3A%7B%22X-Plus%22%3A%22a%2Bb%22%7D%7D#LitPlus",
        )
        .expect("literal '+' inside valid JSON string must stay intact");
        assert_eq!(
            literal_plus
                .get("xhttp-opts")
                .and_then(|v| v.get("headers"))
                .and_then(|v| v.get("X-Plus"))
                .and_then(Value::as_str),
            Some("a+b")
        );

        for bad_extra in ["%7Bbad", "123", "%5B1%5D", "%22str%22", "null"] {
            assert!(
                parse_xh(&format!(
                    "security=tls&type=xhttp&extra={bad_extra}#BadExtra"
                ))
                .is_err(),
                "malformed/non-object extra {bad_extra} must be rejected"
            );
        }
    }

    #[cfg(feature = "vless")]
    #[test]
    fn xhttp_share_link_extra_builds_valid_adapter_and_fails_closed_on_unsupported_wire_opts() {
        let encode_json = |value: Value| -> String {
            serde_json::to_string(&value)
                .expect("serialize json")
                .bytes()
                .map(|b| format!("%{b:02X}"))
                .collect()
        };
        let parse_xh = |query: &str| {
            parse_vless(&format!(
                "22222222-3333-4444-5555-666666666666@1.2.3.4:443?{query}"
            ))
            .expect("share link parses")
        };

        let valid_extra = encode_json(serde_json::json!({
            "path": "",
            "host": "",
            "mode": "packet-up",
            "noGRPCHeader": true,
            "xPaddingBytes": {"from": 100, "to": 200},
            "scMaxEachPostBytes": 32768,
            "scMinPostsIntervalMs": 10,
            "headers": {"X-Edge": "ok"},
            "xmux": {"maxConcurrency": "16-32"},
            "sessionIDTable": "",
            "sessionIDLength": 0,
            "uplinkChunkSize": 0
        }));
        let valid_node = parse_xh(&format!(
            "security=tls&sni=cdn.example.com&type=xhttp&extra={valid_extra}#ValidExtra"
        ));
        let parsed = crate::proxy_parser::parse_proxy(&valid_node, false)
            .expect("valid xhttp share-link extra must build a VlessAdapter");
        assert_eq!(parsed.name(), "ValidExtra");

        for (label, unsupported) in [
            (
                "downloadSettings",
                serde_json::json!({"downloadSettings": {"address": "127.0.0.1", "port": 1}}),
            ),
            (
                "sessionPlacement=cookie",
                serde_json::json!({"sessionPlacement": "cookie"}),
            ),
            (
                "uplinkHTTPMethod=GET",
                serde_json::json!({"uplinkHTTPMethod": "GET"}),
            ),
            (
                "sessionIDTable=hex",
                serde_json::json!({"sessionIDTable": "hex"}),
            ),
            (
                "sessionIDLength=16",
                serde_json::json!({"sessionIDLength": 16}),
            ),
            ("nested extra", serde_json::json!({"extra": {}})),
            ("non-string path", serde_json::json!({"path": 123})),
        ] {
            let encoded = encode_json(unsupported);
            let node = parse_xh(&format!(
                "security=tls&sni=cdn.example.com&type=xhttp&extra={encoded}#Bad"
            ));
            let err = crate::proxy_parser::parse_proxy(&node, false)
                .err()
                .unwrap_or_else(|| panic!("{label} in share-link extra must fail closed"));
            assert!(
                err.contains("not implemented") || err.contains("must be a string"),
                "{label}: unexpected error {err:?}"
            );
        }
    }
}
