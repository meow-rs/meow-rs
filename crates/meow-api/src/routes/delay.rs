use super::*;

// ── Delay probe endpoints ────────────────────────────────────────────
//
// Matches upstream mihomo `hub/route/proxies.go::getProxyDelay` and
// `hub/route/groups.go::getGroupDelay`. Error bodies are byte-exact copies
// of upstream's `ErrBadRequest` / `ErrNotFound` / `ErrRequestTimeout` /
// `newError("An error occurred in the delay test")`.

#[derive(Deserialize)]
pub(super) struct DelayParams {
    pub(super) url: Option<String>,
    pub(super) timeout: Option<String>,
    pub(super) expected: Option<String>,
}

#[derive(Serialize)]
pub(super) struct DelayResp {
    pub(super) delay: u16,
}

/// `{"message": "..."}` body matching upstream's error render.
pub(crate) fn msg_err(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "message": message }))).into_response()
}

/// Validate `url` and `timeout`. Returns `timeout` as `Duration` on success,
/// or the `400 Body invalid` response on any validation failure — matching
/// upstream's single "ErrBadRequest" shape for all parse errors.
pub(super) fn parse_delay_params(params: &DelayParams) -> Result<Duration, Box<Response>> {
    // upstream: hub/route/proxies.go::getProxyDelay — url is not strictly
    // validated upstream, but an empty host would panic our prober.
    let url = params.url.as_deref().unwrap_or("").trim();
    if url.is_empty() {
        return Err(Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")));
    }

    // upstream parses `timeout` as int16 and treats parse failure as
    // ErrBadRequest. We reject 0 as well (a zero-budget probe is never useful).
    let timeout_str = params
        .timeout
        .as_deref()
        .ok_or_else(|| Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")))?;
    let timeout_ms: u16 = timeout_str
        .trim()
        .parse()
        .map_err(|_| Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")))?;
    if timeout_ms == 0 {
        return Err(Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")));
    }
    Ok(Duration::from_millis(timeout_ms as u64))
}

/// Probe a single adapter and record the result into its health handle.
/// On success records the measured delay; on any failure records `0` so
/// the proxy's `last_delay` tracks the most recent outcome.
pub(super) async fn probe_and_record(
    proxy: &Arc<dyn meow_common::Proxy>,
    url: &str,
    expected: Option<&str>,
    timeout: Duration,
) -> Result<u16, meow_proxy::health::UrlTestError> {
    meow_proxy::health::probe_and_record(proxy, url, expected, timeout).await
}

pub(super) async fn get_proxy_delay(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
) -> Response {
    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    let url = params.url.as_deref().unwrap_or("").to_string();
    let expected = params.expected.clone();

    let route = state.tunnel.route_snapshot();
    // upstream: hub/route/proxies.go::getProxyDelay — findProxyByName
    // middleware; provider members also resolve here (see `find_proxy`).
    let Some((proxy, _)) = find_proxy(&state, &route.proxies, &name) else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    // `route` stays alive across the probe — it owns this generation's
    // dialer registry, and a mid-probe route swap would fail a chained
    // member closed and report a live node dead (issue #533).

    match probe_and_record(&proxy, &url, expected.as_deref(), timeout).await {
        Ok(delay) => Json(DelayResp { delay }).into_response(),
        // upstream: `render.Status(r, http.StatusGatewayTimeout)` → 504.
        Err(meow_proxy::health::UrlTestError::Timeout) => {
            msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        }
        // upstream: `newError("An error occurred in the delay test")` → 503.
        Err(meow_proxy::health::UrlTestError::Transport(_)) => msg_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        ),
    }
}

pub(super) async fn get_group_delay(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
) -> Response {
    use futures::StreamExt as _;

    let route = state.tunnel.route_snapshot();
    let Some(group) = route.proxies.get(name.as_str()).cloned() else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    // upstream: findProxyByName rejects non-groups with 404 for this route.
    // Resolved through the group rather than the proxies map so `use:` /
    // `include-all` provider members — which are not registry keys — are
    // probed and reported too (issue #543 item 1).
    let Some(member_proxies) = group.member_proxies() else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };

    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };

    // mihomo clears a URLTest/Fallback user pin before every group-wide
    // health check. Moved after query validation so a malformed request
    // does not silently clear user state.
    if let Some(selection) = group.selection().filter(|s| s.can_unfix()) {
        selection.force_set(None);
    }

    let url = params.url.as_deref().unwrap_or("").to_string();
    let expected = params.expected.clone();

    // The spawned tasks hold their own Arc clones, so the route snapshot
    // only needs to outlive the probe — it owns this generation's dialer
    // registry, and a mid-probe route swap would fail chained members
    // closed and report live nodes dead (issue #533).
    let members: Vec<(String, Arc<dyn meow_common::Proxy>)> = member_proxies
        .into_iter()
        .map(|p| (p.name().to_string(), p))
        .collect();

    // One deadline for the whole batch, as in mihomo: a slow member does
    // not get a budget of its own. The answer maps the members whose probe
    // passed by then to their delay; one that failed or was still probing
    // is left out, and only a batch where none passed is a 504.
    let deadline = tokio::time::Instant::now() + timeout;
    let mut probes = std::pin::pin!(meow_proxy::health::probe_stream_bounded(
        members,
        &url,
        expected.as_deref(),
        timeout,
        meow_proxy::health::GROUP_DELAY_CONCURRENCY,
    ));
    let mut result: BTreeMap<String, u16> = BTreeMap::new();
    while let Ok(Some(probe)) = tokio::time::timeout_at(deadline, probes.next()).await {
        if probe.error.is_none() {
            result.insert(probe.name, probe.delay);
        }
    }
    if result.is_empty() {
        return msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout");
    }
    Json(result).into_response()
}

#[derive(Deserialize)]
pub(super) struct ChainHealthParams {
    dialer: Option<String>,
    #[serde(alias = "chain-url")]
    chain_url: Option<String>,
}

/// `GET /proxies/{name}/chain-health`: what [`diagnose_chain`] finds for
/// each member of `dialer`.
///
/// [`diagnose_chain`]: meow_proxy::health::diagnose_chain
#[derive(Serialize)]
pub(super) struct ChainHealthResp {
    proxy: String,
    server: String,
    dialer: String,
    members: Vec<ChainHealthMember>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct ChainHealthMember {
    name: String,
    verdict: &'static str,
    /// Through the chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    delay: Option<u16>,
    /// The member alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    member_delay: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

impl From<meow_proxy::health::MemberDiagnosis> for ChainHealthMember {
    fn from(found: meow_proxy::health::MemberDiagnosis) -> Self {
        use meow_proxy::health::ChainDiagnosis as D;
        let (verdict, delay, member_delay, reason) = match found.diagnosis {
            D::Reached {
                delay,
                member_delay,
            } => ("reached", Some(delay), member_delay, None),
            D::Failed {
                member_delay,
                reason,
            } => ("failed", None, Some(member_delay), Some(reason)),
            D::Inconclusive {
                member_delay,
                reason,
            } => ("inconclusive", None, Some(member_delay), Some(reason)),
            D::Down { reason } => ("down", None, None, Some(reason)),
            D::Skipped { reason } => ("skipped", None, None, Some(reason)),
        };
        Self {
            name: found.name,
            verdict,
            delay,
            member_delay,
            reason,
        }
    }
}

/// Probe proxy `name` as a chained outbound through each member of
/// `dialer`, a group or a single proxy, whether or not `name` sets a
/// `dialer-proxy`. A meow extension: mihomo has no such route. Records
/// nothing, so it is safe to run against the live config.
pub(super) async fn get_chain_health(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
    Query(ChainHealthParams { dialer, chain_url }): Query<ChainHealthParams>,
) -> Response {
    use meow_proxy::health::{diagnose_chain, is_valid_probe_url, ChainDiagnosisError};

    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    let Some(dialer) = dialer.filter(|d| !d.is_empty()) else {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    };
    let query_chain_url = match chain_url.as_deref().map(str::trim) {
        Some(u) if u.is_empty() || !is_valid_probe_url(u) => {
            return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
        }
        other => other,
    };
    let url = params.url.as_deref().unwrap_or("").trim();

    // Held across the probes, as in `get_proxy_delay` (issue #533).
    let route = state.tunnel.route_snapshot();
    let Some((owner, _)) = find_proxy(&state, &route.proxies, &name) else {
        return msg_err(StatusCode::NOT_FOUND, &format!("no proxy named '{name}'"));
    };
    let Some((front, _)) = find_proxy(&state, &route.proxies, &dialer) else {
        return msg_err(
            StatusCode::NOT_FOUND,
            &format!("no proxy or group named '{dialer}'"),
        );
    };
    let members = front
        .member_proxies()
        .unwrap_or_else(|| vec![Arc::clone(&front)]);
    let effective_chain_url = query_chain_url.or_else(|| front.chain_url());

    match diagnose_chain(
        &owner,
        &members,
        url,
        effective_chain_url,
        params.expected.as_deref(),
        timeout,
    )
    .await
    {
        Ok(found) => Json(ChainHealthResp {
            proxy: name,
            server: owner.addr().to_string(),
            dialer,
            members: found.into_iter().map(ChainHealthMember::from).collect(),
        })
        .into_response(),
        Err(ChainDiagnosisError::Group) => msg_err(
            StatusCode::BAD_REQUEST,
            &format!("'{name}' is a group; name one of its proxies"),
        ),
        Err(ChainDiagnosisError::NoServer) => msg_err(
            StatusCode::BAD_REQUEST,
            &format!("'{name}' has no server to dial through '{dialer}'"),
        ),
        Err(ChainDiagnosisError::Unsupported) => msg_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("'{name}' cannot run over another proxy's stream, so it cannot be chained"),
        ),
    }
}
