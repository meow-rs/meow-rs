use super::*;

// ── Proxy providers ───────────────────────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProviderInfo {
    name: String,
    #[serde(rename = "type")]
    provider_type: String,
    vehicle_type: String,
    proxies: Vec<ProxyInfo>,
    #[serde(rename = "testUrl")]
    test_url: String,
    #[serde(rename = "expectedStatus")]
    expected_status: String,
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
    /// The plan usage the provider's server reported in its
    /// `subscription-userinfo` header, as mihomo reports it.
    #[serde(rename = "subscriptionInfo", skip_serializing_if = "Option::is_none")]
    subscription_info: Option<ProviderSubscriptionInfo>,
}

/// `subscriptionInfo` of a proxy provider: bytes uploaded, downloaded and
/// allowed on the plan, and its end in Unix seconds. A key the server left
/// out reads 0.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct ProviderSubscriptionInfo {
    upload: u64,
    download: u64,
    total: u64,
    expire: u64,
}

impl From<meow_config::subscription_userinfo::SubscriptionUserinfo> for ProviderSubscriptionInfo {
    fn from(usage: meow_config::subscription_userinfo::SubscriptionUserinfo) -> Self {
        Self {
            upload: usage.upload,
            download: usage.download,
            total: usage.total,
            expire: usage.expire,
        }
    }
}

pub(super) fn unix_rfc3339(seconds: u64) -> Option<String> {
    use time::format_description::well_known::Rfc3339;
    (seconds > 0)
        .then(|| time::OffsetDateTime::from_unix_timestamp(seconds as i64).ok())
        .flatten()
        .and_then(|time| time.format(&Rfc3339).ok())
}

pub(super) fn provider_to_info(name: &str, provider: &ProxyProvider) -> ProviderInfo {
    let proxies = provider
        .proxies()
        .iter()
        .map(|proxy| ProxyInfo::from_proxy(proxy, name))
        .collect();
    ProviderInfo {
        name: name.to_string(),
        provider_type: "Proxy".to_string(),
        vehicle_type: provider.vehicle_type.to_string(),
        proxies,
        test_url: provider
            .health_check
            .as_ref()
            .map_or_else(String::new, |hc| hc.url.clone()),
        expected_status: provider
            .health_check
            .as_ref()
            .map_or_else(String::new, |hc| hc.expected_status.clone()),
        updated_at: unix_rfc3339(provider.updated_at_secs()),
        subscription_info: provider.subscription_userinfo().map(Into::into),
    }
}

pub(super) async fn get_providers(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mut map = serde_json::Map::new();
    for entry in state.proxy_providers.iter() {
        let info = provider_to_info(entry.key(), entry.value());
        map.insert(
            entry.key().clone(),
            serde_json::to_value(info).unwrap_or_default(),
        );
    }
    Json(serde_json::json!({ "providers": map }))
}

pub(super) async fn get_provider(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    match state.proxy_providers.get(&name) {
        Some(entry) => Json(provider_to_info(&name, entry.value())).into_response(),
        None => msg_err(StatusCode::NOT_FOUND, "resource not found"),
    }
}

pub(super) async fn refresh_provider(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let provider = match state.proxy_providers.get(&name) {
        Some(entry) => Arc::clone(entry.value()),
        None => return msg_err(StatusCode::NOT_FOUND, "resource not found"),
    };
    match provider.refresh().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        // Fetch/parser errors can include private URLs, headers or payloads.
        Err(_) => msg_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Proxy provider refresh failed; the last valid proxies are unchanged",
        ),
    }
}

/// Trigger a health check for all proxies in the named provider, using the
/// provider's own `health-check` url/timeout/expected-status. Query params
/// are not accepted — per-proxy overrides live on
/// `/providers/proxies/{provider}/{name}/healthcheck`.
pub(super) async fn provider_healthcheck(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let provider = match state.proxy_providers.get(&name) {
        Some(entry) => Arc::clone(entry.value()),
        None => return msg_err(StatusCode::NOT_FOUND, "resource not found"),
    };

    // mihomo's `execute` skips an empty testUrl ("Health Check has been
    // skipped due to testUrl is empty") — no block or no url both answer
    // 204 without probing. `enable` deliberately does not gate this: a
    // manual request is not the periodic sweep it disables.
    let Some(health) = provider
        .health_check
        .as_ref()
        .filter(|hc| !hc.url.is_empty())
    else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let timeout = Duration::from_millis(health.timeout.max(1));
    let url = health.url.clone();
    let expected = (!health.expected_status.is_empty()).then(|| health.expected_status.clone());

    let members = provider
        .proxies()
        .into_iter()
        .map(|proxy| (proxy.name().to_string(), proxy))
        .collect();

    let _ = meow_proxy::health::probe_many_bounded(
        members,
        &url,
        expected.as_deref(),
        timeout,
        meow_proxy::health::PROVIDER_HEALTHCHECK_CONCURRENCY,
    )
    .await;

    StatusCode::NO_CONTENT.into_response()
}

pub(super) async fn get_provider_proxy(
    State(state): State<Arc<AppState>>,
    Path((provider_name, proxy_name)): Path<(String, String)>,
) -> Response {
    let Some(provider) = state.proxy_providers.get(&provider_name) else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    match provider
        .proxies()
        .into_iter()
        .find(|p| p.name() == proxy_name)
    {
        Some(proxy) => Json(ProxyInfo::from_proxy(&proxy, &provider_name)).into_response(),
        None => msg_err(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

pub(super) async fn provider_proxy_healthcheck(
    State(state): State<Arc<AppState>>,
    Path((provider_name, proxy_name)): Path<(String, String)>,
    Query(params): Query<DelayParams>,
) -> Response {
    let timeout = match parse_delay_params(&params) {
        Ok(timeout) => timeout,
        Err(response) => return *response,
    };
    let Some(provider) = state.proxy_providers.get(&provider_name) else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    let Some(proxy) = provider
        .proxies()
        .into_iter()
        .find(|p| p.name() == proxy_name)
    else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    match probe_and_record(
        &proxy,
        params.url.as_deref().unwrap_or(""),
        params.expected.as_deref(),
        timeout,
    )
    .await
    {
        Ok(delay) => Json(DelayResp { delay }).into_response(),
        Err(meow_proxy::health::UrlTestError::Timeout) => {
            msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        }
        Err(meow_proxy::health::UrlTestError::Transport(_)) => msg_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        ),
    }
}

// ── Rule Providers ────────────────────────────────────────────────────

#[derive(Serialize)]
pub(super) struct RuleProviderInfo {
    name: String,
    #[serde(rename = "type")]
    provider_type: String,
    behavior: String,
    format: &'static str,
    #[serde(rename = "ruleCount")]
    rule_count: usize,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    #[serde(rename = "vehicleType")]
    vehicle_type: String,
}

/// A rule-provider format by the name mihomo reports it under, which
/// panels switch on (an `MrsRule` set is binary, for one).
pub(super) fn rule_format_name(format: meow_rules::RuleSetFormat) -> &'static str {
    use meow_rules::RuleSetFormat;
    match format {
        RuleSetFormat::Yaml => "YamlRule",
        RuleSetFormat::Text => "TextRule",
        RuleSetFormat::Mrs => "MrsRule",
    }
}

impl RuleProviderInfo {
    fn from_provider(p: &Arc<RuleProvider>) -> Self {
        let vehicle_type = match p.provider_type {
            meow_config::rule_provider::ProviderType::Http => "HTTP",
            meow_config::rule_provider::ProviderType::File => "File",
            meow_config::rule_provider::ProviderType::Inline => "Inline",
        };
        Self {
            name: p.name.clone(),
            provider_type: "Rule".to_string(),
            behavior: p.behavior.to_string(),
            format: rule_format_name(p.format()),
            rule_count: p.rule_count(),
            updated_at: unix_rfc3339(p.updated_at_secs()).unwrap_or_default(),
            vehicle_type: vehicle_type.to_string(),
        }
    }
}

#[derive(Serialize)]
pub(super) struct RuleProvidersResponse {
    providers: HashMap<String, RuleProviderInfo>,
}

pub(super) async fn get_rule_providers(
    State(state): State<Arc<AppState>>,
) -> Json<RuleProvidersResponse> {
    let providers = state.rule_providers.read();
    let map: HashMap<String, RuleProviderInfo> = providers
        .iter()
        .map(|(name, p): (&String, &Arc<RuleProvider>)| {
            (name.clone(), RuleProviderInfo::from_provider(p))
        })
        .collect();
    Json(RuleProvidersResponse { providers: map })
}

pub(super) async fn get_rule_provider(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<RuleProviderInfo>, StatusCode> {
    let providers = state.rule_providers.read();
    let p = providers.get(&name).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(RuleProviderInfo::from_provider(p)))
}

pub(super) async fn refresh_rule_provider(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let provider = {
        let providers = state.rule_providers.read();
        providers.get(&name).cloned()
    };
    let Some(p) = provider else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    // The provider re-parses in its own load-time ParserContext, so a
    // classical payload with GEOIP/GEOSITE entries survives the refresh
    // (issue #533 review).
    match p.refresh().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        // Keep the existing last-good owner; only the response changes. Do
        // not echo the error chain, which may contain a private URL/payload.
        Err(_) => {
            tracing::warn!(provider = %name, "rule-provider refresh failed");
            msg_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Rule provider refresh failed; the last valid rules are unchanged",
            )
        }
    }
}

// ── Listeners ─────────────────────────────────────────────────────────

pub(super) async fn get_listeners(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let items: Vec<serde_json::Value> = state
        .listeners
        .iter()
        .map(|l| {
            // A `type: tun` entry owns no socket — report name and type
            // only; `port`/`listen` would claim an endpoint that does not
            // exist.
            let mut item = serde_json::json!({
                "name": l.name,
                "type": l.spec.type_name(),
            });
            if !matches!(l.spec, meow_config::ListenerSpec::Tun(_)) {
                item["port"] = serde_json::json!(l.port);
                item["listen"] = serde_json::json!(l.listen);
            }
            // Multi-address AnyTLS/VLESS entries report every bound target
            // in declaration order — `listen`/`port` above stay the first
            // entry for single-address parity. Only `listen`/`port` is
            // emitted: credentials, certificate material and private keys
            // never appear in API output.
            let multi_addresses = match &l.spec {
                meow_config::ListenerSpec::Anytls(cfg) => Some(&cfg.addresses),
                meow_config::ListenerSpec::Vless(cfg) => Some(&cfg.addresses),
                _ => None,
            };
            if let Some(addresses) = multi_addresses {
                if addresses.len() > 1 {
                    item["addresses"] = serde_json::json!(addresses
                        .iter()
                        .map(|a| serde_json::json!({
                            "listen": a.listen,
                            "port": a.port,
                        }))
                        .collect::<Vec<_>>());
                }
            }
            // TProxy listeners disclose who owns the redirect rules — a
            // deployer checking whether the table/anchor they installed is
            // supposed to coexist with a meow-managed one reads this field
            // (issue #563). `udp`/`udp-timeout` are disclosed for the same
            // reason: external TPROXY rules are only useful if the UDP
            // path is actually enabled (issue #564).
            // `transparent`: TCP by real TPROXY rather than REDIRECT
            // (mihomo `type: tproxy`); a `redir` entry is a tproxy listener
            // with both off.
            if let meow_config::ListenerSpec::TProxy {
                firewall,
                udp,
                udp_timeout,
                transparent,
                ..
            } = &l.spec
            {
                item["firewall"] = serde_json::json!(firewall);
                item["transparent"] = serde_json::json!(transparent);
                item["udp"] = serde_json::json!(udp);
                item["udp-timeout"] = serde_json::json!(udp_timeout);
            }
            item
        })
        .collect();
    Json(serde_json::json!(items))
}
