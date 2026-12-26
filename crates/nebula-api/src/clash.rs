//! Mihomo / Clash Verge compatible REST & WebSocket adapter routes.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::state::{ApiState, GroupInfo, OutboundInfo, PatchConfigRequest, ProviderInfo};

/// `GET /`
pub async fn root() -> impl IntoResponse {
    Json(json!({ "hello": "mihomo" }))
}

/// `GET /version`
pub async fn version() -> impl IntoResponse {
    Json(json!({
        "meta": true,
        "version": "v1.19.33-nebula",
    }))
}

/// `GET /configs`
pub async fn get_configs(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.clash_configs_json())
}

#[derive(Default, Deserialize)]
pub struct PutConfigsQuery {
    #[serde(default)]
    pub force: bool,
}

#[derive(Default, Deserialize)]
pub struct PutConfigsPayload {
    pub path: Option<String>,
    pub payload: Option<String>,
}

/// `PUT /configs?force=true`
pub async fn put_configs(
    State(state): State<ApiState>,
    Query(q): Query<PutConfigsQuery>,
    body: axum::body::Bytes,
) -> Response {
    let req: PutConfigsPayload = if body.is_empty() {
        PutConfigsPayload::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "message": format!("invalid PUT /configs body: {e}") })),
                )
                    .into_response();
            }
        }
    };
    match state
        .control
        .reload_from_path_or_payload(req.path.as_deref(), req.payload.as_deref(), q.force)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `PATCH /configs`
pub async fn patch_configs(
    State(state): State<ApiState>,
    Json(payload): Json<PatchConfigRequest>,
) -> Response {
    match state.control.patch_config(payload).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /restart`
pub async fn restart(State(state): State<ApiState>) -> Response {
    match state.control.restart().await {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

fn format_history(hist: &[(chrono::DateTime<chrono::Utc>, u64)]) -> Vec<Value> {
    hist.iter()
        .map(|(t, d)| json!({ "time": t.to_rfc3339(), "delay": d }))
        .collect()
}

fn proxy_json_from_outbound(o: &OutboundInfo, display_name: &str) -> Value {
    json!({
        "name": display_name,
        "type": clash_proxy_type(&o.kind),
        "alive": o.alive,
        "udp": o.supports_udp,
        "tfo": o.tfo,
        "xudp": o.xudp,
        "mptcp": o.mptcp,
        "smux": o.smux,
        "history": format_history(&o.history),
        "extra": {},
    })
}

fn proxy_json_from_group(g: &GroupInfo) -> Value {
    let mut obj = json!({
        "name": g.tag,
        "type": clash_proxy_type(&g.group_type),
        "alive": true,
        "udp": g.supports_udp,
        "tfo": false,
        "xudp": false,
        "mptcp": false,
        "smux": false,
        "now": g.selected.clone().unwrap_or_default(),
        "all": g.members,
        "hidden": g.hidden,
        "icon": g.icon.clone().unwrap_or_default(),
        "history": format_history(&g.history),
        "extra": {},
    });
    if let Some(url) = &g.test_url {
        obj.as_object_mut()
            .unwrap()
            .insert("testUrl".into(), json!(url));
    }
    if let Some(fixed) = &g.fixed {
        obj.as_object_mut()
            .unwrap()
            .insert("fixed".into(), json!(fixed));
    }
    obj
}

fn canonical_builtin_alias(name: &str) -> Option<&'static str> {
    match name {
        "direct" => Some("DIRECT"),
        "reject" => Some("REJECT"),
        "reject_drop" => Some("REJECT-DROP"),
        "dns" => Some("DNS"),
        _ => None,
    }
}

/// `GET /proxies`
pub async fn get_proxies(State(state): State<ApiState>) -> impl IntoResponse {
    let mut proxies = Map::new();
    let groups = state.control.list_groups();
    let outbounds = state.control.list_outbounds();

    for o in &outbounds {
        if let Some(g) = groups.iter().find(|g| g.tag == o.tag) {
            proxies.insert(g.tag.clone(), proxy_json_from_group(g));
            continue;
        }
        proxies.insert(o.tag.clone(), proxy_json_from_outbound(o, &o.tag));
        if let Some(alias) = canonical_builtin_alias(&o.tag) {
            proxies.insert(alias.to_string(), proxy_json_from_outbound(o, alias));
        }
    }
    // Guarantee built-in Clash entries are always present even if omitted.
    for (name, kind, udp) in [
        ("DIRECT", "direct", true),
        ("REJECT", "reject", true),
        ("REJECT-DROP", "reject_drop", true),
        ("PASS", "pass", true),
        ("COMPATIBLE", "compatible", true),
    ] {
        proxies.entry(name.to_string()).or_insert_with(|| {
            json!({
                "name": name,
                "type": clash_proxy_type(kind),
                "alive": true,
                "udp": udp,
                "tfo": false,
                "xudp": false,
                "mptcp": false,
                "smux": false,
                "history": [],
                "extra": {},
            })
        });
    }
    for g in &groups {
        proxies
            .entry(g.tag.clone())
            .or_insert_with(|| proxy_json_from_group(g));
    }
    Json(json!({ "proxies": proxies }))
}

/// `GET /proxies/{name}`
pub async fn get_proxy(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    let groups = state.control.list_groups();
    if let Some(g) = groups.iter().find(|g| g.tag == name) {
        return Json(proxy_json_from_group(g)).into_response();
    }
    let outbounds = state.control.list_outbounds();
    if let Some(o) = outbounds.iter().find(|o| o.tag == name) {
        return Json(proxy_json_from_outbound(o, &o.tag)).into_response();
    }
    let lookup_lower = match name.to_ascii_uppercase().as_str() {
        "DIRECT" | "COMPATIBLE" | "PASS" => Some("direct"),
        "REJECT" => Some("reject"),
        "REJECT-DROP" => Some("reject_drop"),
        _ => None,
    };
    if let Some(lower) = lookup_lower
        && let Some(o) = outbounds.iter().find(|o| o.tag == lower)
    {
        return Json(proxy_json_from_outbound(o, &name)).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "message": "proxy not found" })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct ClashSelectPayload {
    pub name: String,
}

/// `PUT /proxies/{name}`
pub async fn put_proxy(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(payload): Json<ClashSelectPayload>,
) -> Response {
    match state.control.select_group(&name, &payload.name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `DELETE /proxies/{name}` (clears manual pin / `fixed` on auto groups).
pub async fn delete_proxy(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    match state.control.unfix_group(&name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /group`
pub async fn get_groups(State(state): State<ApiState>) -> impl IntoResponse {
    let proxies: Vec<Value> = state
        .control
        .list_groups()
        .iter()
        .map(proxy_json_from_group)
        .collect();
    Json(json!({ "proxies": proxies }))
}

/// `GET /group/{name}`
pub async fn get_group(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    if let Some(g) = state.control.list_groups().iter().find(|g| g.tag == name) {
        return Json(proxy_json_from_group(g)).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "message": "group not found" })),
    )
        .into_response()
}

#[derive(Default, Deserialize)]
pub struct DelayQuery {
    pub url: Option<String>,
    #[serde(default = "default_delay_timeout")]
    pub timeout: u64,
}

fn default_delay_timeout() -> u64 {
    5000
}

/// `GET /proxies/{name}/delay`
pub async fn get_proxy_delay(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> Response {
    match state
        .control
        .test_outbound(&name, q.url.as_deref(), q.timeout)
        .await
    {
        Ok(Some(ms)) => Json(json!({ "delay": ms })).into_response(),
        Ok(None) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({ "message": "timeout" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /group/{name}/delay`
pub async fn get_group_delay(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> Response {
    match state
        .control
        .test_group(&name, q.url.as_deref(), q.timeout)
        .await
    {
        Ok(delays) => {
            let mut out = Map::new();
            for (k, v) in delays {
                if let Some(ms) = v {
                    out.insert(k, json!(ms));
                }
            }
            Json(Value::Object(out)).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// Shared snapshot builder for both HTTP `GET /connections` and WebSocket `/connections`.
pub fn build_connections_snapshot(state: &ApiState) -> Value {
    let info = state.control.info();
    let mem = state.control.memory_info();
    let conns: Vec<Value> = state
        .control
        .list_connections()
        .into_iter()
        .map(|c| {
            let dst_host = c.metadata.effective_domain().unwrap_or("").to_string();
            let dst_ip = c
                .metadata
                .resolved_ip
                .or_else(|| c.metadata.dst.as_ip())
                .map(|ip| ip.to_string())
                .unwrap_or_default();
            let sniff_host = c
                .metadata
                .sniff
                .as_ref()
                .and_then(|s| s.host.clone())
                .unwrap_or_default();
            let (rule, rule_payload) = match (
                c.metadata.matched_rule_type.as_deref(),
                c.metadata.matched_rule_payload.as_deref(),
            ) {
                (Some(rt), Some(rp)) => (rt.to_string(), rp.to_string()),
                _ => {
                    let raw = c.metadata.matched_rule.as_deref().unwrap_or("");
                    if let Some((t, p)) = raw.split_once(':') {
                        (t.to_ascii_uppercase(), p.to_string())
                    } else {
                        (raw.to_string(), String::new())
                    }
                }
            };
            let proc_name = c
                .metadata
                .process
                .as_ref()
                .and_then(|p| p.name.clone())
                .unwrap_or_default();
            let proc_path = c
                .metadata
                .process
                .as_ref()
                .and_then(|p| p.path.clone())
                .unwrap_or_default();
            let uid = c
                .metadata
                .process
                .as_ref()
                .and_then(|p| p.uid)
                .unwrap_or(0);
            let dns_mode = if c.metadata.fake_ip.is_some() {
                "fake-ip"
            } else {
                "normal"
            };
            json!({
                "id": c.metadata.id.0.to_string(),
                "upload": c.upload_bytes,
                "download": c.download_bytes,
                "start": c.metadata.created_at.to_rfc3339(),
                "chains": c.metadata.outbound_chain,
                "rule": rule,
                "rulePayload": rule_payload,
                "metadata": {
                    "network": c.metadata.network.to_string(),
                    "type": c.metadata.inbound_type,
                    "sourceIP": c.metadata.src_addr.ip().to_string(),
                    "sourcePort": c.metadata.src_addr.port().to_string(),
                    "destinationIP": dst_ip,
                    "destinationPort": c.metadata.dst.port.to_string(),
                    "inboundIP": "",
                    "inboundPort": c.metadata.inbound_port.to_string(),
                    "inboundName": c.metadata.inbound_tag.as_str(),
                    "inboundUser": c.metadata.inbound_user.clone().unwrap_or_default(),
                    "host": dst_host,
                    "dnsMode": dns_mode,
                    "uid": uid,
                    "process": proc_name,
                    "processPath": proc_path,
                    "specialProxy": "",
                    "specialRules": "",
                    "remoteDestination": dst_ip,
                    "dscp": 0,
                    "sniffHost": sniff_host,
                }
            })
        })
        .collect();
    json!({
        "downloadTotal": info.download_total,
        "uploadTotal": info.upload_total,
        "memory": mem.rss_bytes,
        "connections": conns,
    })
}

/// `DELETE /connections`
pub async fn delete_all_connections(State(state): State<ApiState>) -> StatusCode {
    let _ = state.control.close_all_connections();
    StatusCode::NO_CONTENT
}

/// `DELETE /connections/{id}`
pub async fn delete_connection(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> StatusCode {
    if let Ok(num) = id.parse::<u64>()
        && state.control.close_connection(nebula_core::ConnId(num))
    {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

/// `GET /rules`
pub async fn get_rules(State(state): State<ApiState>) -> impl IntoResponse {
    let rules: Vec<Value> = state
        .control
        .list_rules()
        .into_iter()
        .map(|r| {
            let (rtype, payload) = if !r.rule_type.is_empty() {
                (r.rule_type, r.payload)
            } else {
                let (t, p) = r
                    .matcher
                    .split_once(':')
                    .unwrap_or((r.matcher.as_str(), ""));
                (t.to_ascii_uppercase(), p.to_string())
            };
            json!({
                "type": rtype,
                "payload": payload,
                "proxy": r.action,
                "size": r.size,
            })
        })
        .collect();
    Json(json!({ "rules": rules }))
}

fn format_updated_at(unix_secs: Option<u64>) -> String {
    unix_secs
        .and_then(|s| chrono::DateTime::<chrono::Utc>::from_timestamp(s as i64, 0))
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| "0001-01-01T00:00:00Z".into())
}

fn proxy_provider_json(p: &ProviderInfo) -> Value {
    let proxies: Vec<Value> = p
        .proxies
        .iter()
        .map(|o| proxy_json_from_outbound(o, &o.tag))
        .collect();
    let mut obj = json!({
        "name": p.tag,
        "type": "Proxy",
        "vehicleType": if p.source.starts_with("http") { "HTTP" } else { "File" },
        "proxies": proxies,
        "updatedAt": format_updated_at(p.last_updated_unix),
    });
    if let Some(sub) = &p.subscription_info {
        obj.as_object_mut()
            .unwrap()
            .insert("subscriptionInfo".into(), sub.clone());
    }
    obj
}

fn rule_provider_json(p: &ProviderInfo) -> Value {
    json!({
        "name": p.tag,
        "type": "Rule",
        "vehicleType": if p.source.starts_with("http") { "HTTP" } else { "File" },
        "behavior": p.behavior.clone().unwrap_or_else(|| "classical".into()),
        "format": p.format.clone().unwrap_or_else(|| "yaml".into()),
        "ruleCount": p.count,
        "updatedAt": format_updated_at(p.last_updated_unix),
    })
}

/// `GET /providers/proxies`
pub async fn get_proxy_providers(State(state): State<ApiState>) -> impl IntoResponse {
    let mut map = Map::new();
    for p in state.control.list_providers() {
        if p.kind == "proxy" {
            map.insert(p.tag.clone(), proxy_provider_json(&p));
        }
    }
    Json(json!({ "providers": map }))
}

/// `GET /providers/proxies/{name}`
pub async fn get_proxy_provider(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Response {
    if let Some(p) = state
        .control
        .list_providers()
        .into_iter()
        .find(|p| p.kind == "proxy" && p.tag == name)
    {
        return Json(proxy_provider_json(&p)).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "message": "provider not found" })),
    )
        .into_response()
}

/// `PUT /providers/proxies/{name}`
pub async fn refresh_proxy_provider(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Response {
    match state.control.refresh_proxy_provider(&name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /providers/proxies/{name}/healthcheck`
pub async fn healthcheck_proxy_provider(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> Response {
    match state
        .control
        .healthcheck_proxy_provider(&name, q.url.as_deref(), q.timeout)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /providers/rules`
pub async fn get_rule_providers(State(state): State<ApiState>) -> impl IntoResponse {
    let mut map = Map::new();
    for p in state.control.list_providers() {
        if p.kind == "rule" {
            map.insert(p.tag.clone(), rule_provider_json(&p));
        }
    }
    Json(json!({ "providers": map }))
}

/// `PUT /providers/rules/{name}`
pub async fn refresh_rule_provider(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Response {
    match state.control.refresh_rule_provider(&name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /cache/fakeip/flush`
pub async fn flush_fakeip(State(state): State<ApiState>) -> StatusCode {
    state.control.dns_flush_fakeip();
    StatusCode::NO_CONTENT
}

/// `POST /cache/dns/flush`
pub async fn flush_dns(State(state): State<ApiState>) -> StatusCode {
    state.control.dns_flush();
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
pub struct ClashDnsQuery {
    pub name: String,
    #[serde(rename = "type", default = "default_dns_qtype")]
    pub rtype: String,
}

fn default_dns_qtype() -> String {
    "A".into()
}

/// `GET /dns/query?name=...&type=A`
pub async fn clash_dns_query(
    State(state): State<ApiState>,
    Query(q): Query<ClashDnsQuery>,
) -> Response {
    match state.control.clash_dns_query(&q.name, &q.rtype).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /configs/geo`
pub async fn update_geo(State(state): State<ApiState>) -> Response {
    match state.control.update_geodata().await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
    }
}

fn clash_proxy_type(kind: &str) -> &'static str {
    match kind {
        "direct" => "Direct",
        "reject" => "Reject",
        "reject_drop" => "RejectDrop",
        "pass" => "Pass",
        "compatible" => "Compatible",
        "dns" => "Dns",
        "selector" => "Selector",
        "url_test" => "URLTest",
        "fallback" => "Fallback",
        "load_balance" => "LoadBalance",
        "shadowsocks" => "Shadowsocks",
        "trojan" => "Trojan",
        "vmess" => "Vmess",
        "vless" => "Vless",
        "hysteria2" => "Hysteria2",
        "tuic" => "Tuic",
        "wireguard" => "WireGuard",
        "ssh" => "SSH",
        "anytls" => "AnyTLS",
        "snell" => "Snell",
        "mieru" => "Mieru",
        "socks5" => "Socks5",
        "http" => "Http",
        _ => "Unknown",
    }
}
