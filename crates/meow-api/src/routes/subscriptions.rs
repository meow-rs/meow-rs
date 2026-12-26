use super::*;

// ── Subscriptions ────────────────────────────────────────────────────
// Subscriptions merge their payload in as a tracked contribution —
// `applied-*` bookkeeping on the entry records which proxies/groups/rules
// it added, so local content and sibling subscriptions survive
// add/refresh/delete (issue #640).

#[derive(Serialize)]
pub(super) struct SubscriptionInfo {
    name: String,
    url: String,
    interval: Option<u64>,
    last_updated: Option<i64>,
    proxy: Option<String>,
    #[serde(rename = "prepend-rules")]
    prepend_rules: bool,
    proxy_count: usize,
    group_count: usize,
    rule_count: usize,
}

pub(super) async fn get_subscriptions(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<SubscriptionInfo>> {
    let raw = state.raw_config.read();
    let subs = raw.subscriptions.as_deref().unwrap_or(&[]);
    let result: Vec<SubscriptionInfo> = subs
        .iter()
        .map(|s| SubscriptionInfo {
            name: s.name.clone(),
            url: s.url.clone(),
            interval: s.interval,
            last_updated: s.last_updated,
            proxy: s.proxy.clone(),
            prepend_rules: s.prepend_rules.unwrap_or(true),
            // Per-subscription contribution counts (issue #640) — the
            // entries this subscription last applied, not merged section
            // totals (those are identical on every row and in the
            // add/refresh response).
            proxy_count: s.applied_proxies.len(),
            group_count: s.applied_groups.len(),
            rule_count: s.applied_rules.len(),
        })
        .collect();
    Json(result)
}

#[derive(Deserialize)]
pub(super) struct AddSubscriptionRequest {
    name: String,
    url: String,
    interval: Option<u64>,
    proxy: Option<String>,
    #[serde(default, rename = "prepend-rules", alias = "prepend_rules")]
    prepend_rules: Option<bool>,
}

pub(super) async fn add_subscription(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AddSubscriptionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // `strict` follows the daemon's live config — the subscription payload
    // doesn't carry the flag (issue #533).
    let strict = state.raw_config.read().strict.unwrap_or(false);
    // `proxy:` resolves against the live route map — an unknown name fails
    // the request instead of silently fetching direct (issue #625).
    let download_proxy = meow_config::internal_http::resolve_download_proxy(
        &state.provider_dialer_registry,
        body.proxy.as_deref(),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut fetched =
        meow_config::subscription::fetch_subscription(&body.url, strict, download_proxy.as_ref())
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("fetch failed: {e}")))?;
    // Resolve DNS-sourced ECH configs BEFORE the mutation lane — this is
    // async network I/O and must not serialize other config commits; the
    // stored snapshot then carries inline `ech-opts.config` so the in-lane
    // preresolve in `apply_raw_to_tunnel` is a no-op scan (issue #533).
    meow_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("{e} (strict mode)")))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mutation = CONFIG_MUTATION.lock().await;
    let (snapshot, counts) = {
        let mut raw = state.raw_config.read().clone();

        if body.name.trim().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "subscription name must not be empty".into(),
            ));
        }
        if let Some(ref subs) = raw.subscriptions {
            if subs.iter().any(|s| s.name == body.name) {
                return Err((
                    StatusCode::CONFLICT,
                    "subscription name already exists".into(),
                ));
            }
        }

        let sub = RawSubscription {
            name: body.name.clone(),
            url: body.url.clone(),
            interval: body.interval,
            last_updated: Some(now),
            proxy: body
                .proxy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            prepend_rules: body.prepend_rules,
            applied_proxies: Vec::new(),
            applied_groups: Vec::new(),
            applied_rules: Vec::new(),
            extra: Default::default(),
        };
        raw.subscriptions.get_or_insert_with(Vec::new).push(sub);

        // Contribution merge (issue #640): the payload replaces only this
        // subscription's tracked entries — local proxies/groups/rules and
        // other subscriptions' content survive.
        let counts = meow_config::subscription::apply_subscription(&mut raw, &body.name, fetched)
            .expect("the subscription entry was just pushed");

        (raw, counts)
    };
    let change = subscription_event(logbook::kind::CONFIG_CHANGE, "Added", &snapshot, &body.name);
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), change, mutation).await?;

    // Auto-save so subscription data is cached on disk — skipped (with a
    // warning and `persisted: false`) when the daemon was started via
    // `--config-string` and has no backing file (issue #717).
    let persisted = persist_candidate(&state, &snapshot, &body.name).await?;

    Ok(Json(serde_json::json!({
        "message": "subscription added",
        "proxy_count": counts.proxies,
        "group_count": counts.proxy_groups,
        "rule_count": counts.rules,
        "persisted": persisted,
    })))
}

pub(super) async fn delete_subscription(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();

        if raw
            .subscriptions
            .as_ref()
            .is_none_or(|subs| !subs.iter().any(|s| s.name == name))
        {
            return Err((StatusCode::NOT_FOUND, "subscription not found".into()));
        }

        // Drop only what this subscription contributed (issue #640) —
        // local proxies/groups/rules and sibling subscriptions' content
        // stay. A subscription written before contribution tracking
        // existed removes nothing.
        meow_config::subscription::remove_subscription_contribution(&mut raw, &name);
        if let Some(ref mut subs) = raw.subscriptions {
            subs.retain(|s| s.name != name);
            if subs.is_empty() {
                raw.subscriptions = None;
            }
        }

        raw
    };
    let change = config_change(format!("Removed subscription '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), change, mutation).await?;
    persist_candidate(&state, &snapshot, &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn refresh_subscription(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (url, proxy_name, strict) = {
        let raw = state.raw_config.read();
        let (url, proxy_name) = raw
            .subscriptions
            .as_ref()
            .and_then(|subs| subs.iter().find(|s| s.name == name))
            .map(|s| (s.url.clone(), s.proxy.clone()))
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;
        (url, proxy_name, raw.strict.unwrap_or(false))
    };

    let failed = |message: String| {
        subscription_failed(&name, &message);
        (StatusCode::BAD_REQUEST, message)
    };
    let download_proxy = meow_config::internal_http::resolve_download_proxy(
        &state.provider_dialer_registry,
        proxy_name.as_deref(),
    )
    .map_err(|e| failed(e.to_string()))?;
    let mut fetched =
        meow_config::subscription::fetch_subscription(&url, strict, download_proxy.as_ref())
            .await
            .map_err(|e| failed(format!("fetch failed: {e}")))?;
    // Same pre-lane ECH resolution as `add_subscription` (issue #533).
    meow_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict)
        .await
        .map_err(|e| failed(format!("{e} (strict mode)")))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mutation = CONFIG_MUTATION.lock().await;
    let (snapshot, counts) = {
        let mut raw = state.raw_config.read().clone();

        // The subscription may have been deleted while the fetch ran —
        // re-verify inside the lane so a removed subscription's payload
        // cannot resurrect (issue #543).
        let sub_url = raw
            .subscriptions
            .as_ref()
            .and_then(|subs| subs.iter().find(|s| s.name == name))
            .map(|s| s.url.clone())
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;
        // A same-name re-add (or `PUT /configs` rewrite) with a different
        // URL must not inherit the payload fetched from the old one
        // (issue #543 review).
        if sub_url != url {
            return Err((
                StatusCode::CONFLICT,
                "subscription changed while refresh was in flight".into(),
            ));
        }
        if let Some(sub) = raw
            .subscriptions
            .as_mut()
            .and_then(|subs| subs.iter_mut().find(|s| s.name == name))
        {
            sub.last_updated = Some(now);
        }

        // Contribution merge (issue #640): local content and sibling
        // subscriptions' entries survive; only this subscription's tracked
        // contribution is replaced.
        let counts = meow_config::subscription::apply_subscription(&mut raw, &name, fetched)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;

        (raw, counts)
    };
    let update = subscription_update(&state.raw_config.read(), &snapshot, &name);
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), update, mutation)
        .await
        .inspect_err(|(_, message)| subscription_failed(&name, message))?;

    // Auto-save so subscription data is cached on disk — skipped (with a
    // warning and `persisted: false`) when the daemon was started via
    // `--config-string` and has no backing file (issue #717).
    let persisted = persist_candidate(&state, &snapshot, &name).await?;

    Ok(Json(serde_json::json!({
        "message": "subscription refreshed",
        "proxy_count": counts.proxies,
        "group_count": counts.proxy_groups,
        "rule_count": counts.rules,
        "persisted": persisted,
    })))
}

/// Persist a committed subscription candidate to the backing file.
/// Returns `false` without writing when the daemon was started via
/// `--config-string` — there is no file to update, and inventing
/// `./config.yaml` would resurrect as an unrelated backing file next boot
/// (issue #717).
pub(super) async fn persist_candidate(
    state: &AppState,
    snapshot: &RawConfig,
    name: &str,
) -> Result<bool, (StatusCode, String)> {
    match backing_config_path(state) {
        Ok(path) => {
            meow_config::persist_raw_config_async(path, snapshot, &state.disk_baseline)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(true)
        }
        Err(_) => {
            warn!(
                "subscription '{name}' change not persisted — \
                 no backing config file (--config-string)"
            );
            Ok(false)
        }
    }
}

// ── Proxy Groups ─────────────────────────────────────────────────────

#[derive(Serialize)]
pub(super) struct ProxyGroupInfo {
    name: String,
    #[serde(rename = "type")]
    group_type: String,
    proxies: Vec<String>,
    now: Option<String>,
    url: Option<String>,
    interval: Option<u64>,
    tolerance: Option<u16>,
}

pub(super) async fn get_proxy_groups(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<ProxyGroupInfo>> {
    let raw = state.raw_config.read();
    let groups = raw.proxy_groups.as_deref().unwrap_or(&[]);
    let route = state.tunnel.route_snapshot();
    let tunnel_proxies = &route.proxies;

    let result: Vec<ProxyGroupInfo> = groups
        .iter()
        .map(|g| {
            let runtime = tunnel_proxies.get(g.name.as_str());
            let now = runtime.and_then(|p| p.current());
            let proxies = runtime
                .and_then(|p| p.members())
                .unwrap_or_else(|| g.proxies.clone().unwrap_or_default());
            ProxyGroupInfo {
                name: g.name.clone(),
                group_type: g.group_type.clone(),
                proxies,
                now,
                url: g.url.clone(),
                interval: g.interval,
                tolerance: g.tolerance,
            }
        })
        .collect();
    Json(result)
}

#[derive(Deserialize)]
pub(super) struct CreateProxyGroupRequest {
    name: String,
    #[serde(rename = "type")]
    group_type: String,
    proxies: Vec<String>,
    url: Option<String>,
    interval: Option<u64>,
    tolerance: Option<u16>,
}

pub(super) async fn create_proxy_group(
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateProxyGroupRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let group_name = body.name.clone();
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        if let Some(ref groups) = raw.proxy_groups {
            if groups.iter().any(|g| g.name == body.name) {
                return Err((StatusCode::CONFLICT, "group name already exists".into()));
            }
        }
        let group = RawProxyGroup {
            name: body.name,
            group_type: body.group_type,
            proxies: Some(body.proxies),
            url: body.url,
            interval: body.interval,
            tolerance: body.tolerance,
            ..Default::default()
        };
        raw.proxy_groups.get_or_insert_with(Vec::new).push(group);
        raw
    };
    let change =
        config_change(format!("Created proxy group '{group_name}'")).subject(group_name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(Json(
        serde_json::json!({"message": "group created", "name": group_name}),
    ))
}

pub(super) async fn update_proxy_group(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<CreateProxyGroupRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let group = raw
            .proxy_groups
            .as_mut()
            .and_then(|groups| groups.iter_mut().find(|g| g.name == name))
            .ok_or_else(|| (StatusCode::NOT_FOUND, "group not found".into()))?;
        group.group_type = body.group_type;
        group.proxies = Some(body.proxies);
        group.url = body.url;
        group.interval = body.interval;
        group.tolerance = body.tolerance;
        raw
    };
    let change = config_change(format!("Changed proxy group '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_proxy_group(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        if let Some(ref mut groups) = raw.proxy_groups {
            let before = groups.len();
            groups.retain(|g| g.name != name);
            if groups.len() == before {
                return Err((StatusCode::NOT_FOUND, "group not found".into()));
            }
        } else {
            return Err((StatusCode::NOT_FOUND, "no groups".into()));
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        if let Some(ref mut rules) = raw.rules {
            rules.retain(|r| {
                let parts: Vec<&str> = r.split(',').collect();
                parts.last().is_none_or(|target| target.trim() != name)
            });
        }
        // The deletion can orphan a subscription's `applied-*` claim on
        // this group or the pruned rules — release stale claims so a
        // later refresh/`DELETE` cannot eat a user re-created entry
        // (issue #640 review).
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Deleted proxy group '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct SelectProxyRequest {
    name: String,
}

pub(super) async fn select_proxy_in_group(
    State(state): State<Arc<AppState>>,
    Path(group_name): Path<String>,
    Json(body): Json<SelectProxyRequest>,
) -> StatusCode {
    let route = state.tunnel.route_snapshot();
    let Some(proxy) = route.proxies.get(group_name.as_str()).cloned() else {
        return StatusCode::NOT_FOUND;
    };
    let Some(selection) = proxy.selection() else {
        return StatusCode::BAD_REQUEST;
    };
    match selection.set(&body.name).await {
        Ok(()) => {
            info!("Proxy group '{}' switched to '{}'", group_name, body.name);
            StatusCode::NO_CONTENT
        }
        Err(_) => StatusCode::BAD_REQUEST,
    }
}

// ── Rules CRUD ───────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct ReplaceRulesRequest {
    rules: Vec<String>,
}

pub(super) async fn replace_rules(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ReplaceRulesRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let count = body.rules.len();
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // Same contract as `append_rule`: a line the reload would warn
        // and skip fails here — first bad line wins, all-or-nothing.
        for line in &body.rules {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("rule '{trimmed}' failed to parse: {e}"),
                    ));
                }
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        raw.rules = Some(body.rules);
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Replaced the rules ({count})")).field("rules", count);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct UpdateRuleRequest {
    index: usize,
    rule: String,
}

fn editable_rule_index(
    state: &AppState,
    raw: &RawConfig,
    index: usize,
) -> Result<usize, (StatusCode, String)> {
    raw.base_rule_index(index, state.tunnel.route_snapshot().rules.len())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

pub(super) async fn update_rule_at_index(
    State(state): State<Arc<AppState>>,
    Json(body): Json<UpdateRuleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // Same contract as `append_rule`: a line the reload would warn
        // and skip fails here instead of answering 204 to a no-op.
        let trimmed = body.rule.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("rule '{trimmed}' failed to parse: {e}"),
                ));
            }
        }
        let index = editable_rule_index(&state, &raw, body.index)?;
        let prior_rules = raw.rules.clone().unwrap_or_default();
        raw.rules.get_or_insert_with(Vec::new)[index] = body.rule;
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Changed rule {}", body.index)).field("index", body.index);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Placement for `POST /rules/append`. Omitted defaults to `Bottom` so legacy
/// callers keep unchanged append semantics; the built-in UI defaults to
/// `BeforeMatch` so new rules land ahead of a terminal `MATCH,...` catch-all.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RuleInsertPosition {
    Top,
    BeforeMatch,
    #[default]
    Bottom,
}

#[derive(Deserialize)]
pub(super) struct AppendRuleRequest {
    rule: String,
    #[serde(default)]
    position: RuleInsertPosition,
}

fn is_match_rule_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let Some((head, _)) = trimmed.split_once(',') else {
        return false;
    };
    let head = head.trim();
    head.eq_ignore_ascii_case("MATCH")
        || matches!(
            meow_common::RuleType::from_mihomo_name(head),
            Some(meow_common::RuleType::Match)
        )
}

/// `POST /rules/append` (meow): add one line to the config's rules at the
/// requested [`RuleInsertPosition`] (default `bottom`).
pub(super) async fn append_rule(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AppendRuleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // `parse_rules_full` warns and skips a line that fails — an append
        // would answer 204 while the rule never lands (a logic rule's
        // display payload, e.g. `((T,p) && (T,p))`, is one such line).
        // Dry-parse first so the caller hears about it; comments and blank
        // lines parse as nothing by config-file convention and pass.
        let trimmed = body.rule.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("rule '{trimmed}' failed to parse: {e}"),
                ));
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        let rules = raw.rules.get_or_insert_with(Vec::new);
        match body.position {
            RuleInsertPosition::Top => rules.insert(0, body.rule),
            RuleInsertPosition::BeforeMatch => {
                match rules.iter().position(|r| is_match_rule_line(r)) {
                    Some(idx) => rules.insert(idx, body.rule),
                    None => rules.push(body.rule),
                }
            }
            RuleInsertPosition::Bottom => rules.push(body.rule),
        }
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let _mutation = commit_raw_candidate(
        &state,
        snapshot,
        config_change("Appended a rule".into()),
        mutation,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Dry-run one `rules:` line through [`meow_config::rule_parser`]'s
/// per-line path against the inputs the commit's rebuild will use — the
/// live rule-provider sets and the config's sub-rule blocks. The geo
/// context carries empty indexes, the same stand-in the offline `-t`
/// validation uses: a GEOIP/IP-ASN line still parses, and were the real
/// MMDB unreadable the rebuild's own context load would fail the commit
/// anyway.
pub(super) fn dry_parse_rule_line(
    state: &AppState,
    raw: &RawConfig,
    line: &str,
) -> Result<(), String> {
    let providers = meow_config::rule_provider::live_ruleset_map(&state.rule_providers.read());
    let ctx = meow_rules::ParserContext {
        geoip: Some(Arc::new(meow_rules::country_index::CountryIndex::default())),
        asn: Some(Arc::new(meow_rules::asn_index::AsnIndex::default())),
        geosite: None,
    };
    let sub_rules = match raw.sub_rules.as_ref() {
        // A committed `sub-rules:` section always parses — but when it
        // does not, the parse error is the real defect the caller needs,
        // not a phantom "block not defined" under an empty map.
        Some(map) if !map.is_empty() => {
            meow_config::sub_rules_parser::parse_sub_rules(map, &providers, &ctx, false)
                .map_err(|e| format!("sub-rules: {e}"))?
        }
        _ => Default::default(),
    };
    meow_config::rule_parser::parse_one_rule_or_subrule(line, &providers, &ctx, &sub_rules)
        .map(|_| ())
}

pub(super) async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Path(index): Path<usize>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let target = editable_rule_index(&state, &raw, index)?;
        let prior_rules = raw.rules.clone().unwrap_or_default();
        raw.rules.get_or_insert_with(Vec::new).remove(target);
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Deleted rule {index}")).field("index", index);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct ReorderRulesRequest {
    from: usize,
    to: usize,
}

pub(super) async fn reorder_rules(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ReorderRulesRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let from = editable_rule_index(&state, &raw, body.from)?;
        let to = editable_rule_index(&state, &raw, body.to)?;
        let rules = raw.rules.get_or_insert_with(Vec::new);
        let rule = rules.remove(from);
        rules.insert(to, rule);
        raw
    };
    let change = config_change(format!("Moved rule {} to {}", body.from, body.to))
        .field("from", body.from)
        .field("to", body.to);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}
