//! Mihomo / Clash-compatible REST & WebSocket adapter routes enabling dashboards
//! such as MetaCubeXD, Yacd, and Zashboard to manage Nebula seamlessly.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nebula_config::KernelMode;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::state::ApiState;

/// `GET /version`
pub async fn version() -> impl IntoResponse {
    Json(json!({
        "version": format!("Nebula {}", env!("CARGO_PKG_VERSION")),
        "meta": true,
        "premium": true,
    }))
}

/// `GET /configs`
pub async fn get_configs(State(state): State<ApiState>) -> impl IntoResponse {
    let info = state.control.info();
    let cfg = state.control.config_json();
    let ipv6 = cfg
        .pointer("/kernel/ipv6")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let log_level = cfg
        .pointer("/logging/level")
        .and_then(Value::as_str)
        .unwrap_or("info");
    Json(json!({
        "port": 0,
        "socks-port": 0,
        "mixed-port": 7890,
        "allow-lan": false,
        "mode": mode_str(info.mode),
        "log-level": log_level,
        "ipv6": ipv6,
    }))
}

#[derive(Deserialize)]
pub struct PatchConfigsPayload {
    pub mode: Option<String>,
}

/// `PATCH /configs`
pub async fn patch_configs(
    State(state): State<ApiState>,
    Json(payload): Json<PatchConfigsPayload>,
) -> Response {
    if let Some(m) = payload.mode {
        let mode = match m.to_ascii_lowercase().as_str() {
            "global" => KernelMode::Global,
            "direct" => KernelMode::Direct,
            "rule" => KernelMode::Rule,
            other => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "message": format!("unknown mode: {other}") })),
                )
                    .into_response();
            }
        };
        state.control.set_mode(mode);
    }
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /proxies`
pub async fn get_proxies(State(state): State<ApiState>) -> impl IntoResponse {
    let mut proxies = Map::new();
    let groups = state.control.list_groups();
    for o in state.control.list_outbounds() {
        let group = groups.iter().find(|g| g.tag == o.tag);
        let obj = if let Some(g) = group {
            let mut history = Vec::new();
            if let Some(sel) = &g.selected
                && let Some(Some(ms)) = g.delays.get(sel)
            {
                history.push(json!({ "time": chrono::Utc::now().to_rfc3339(), "delay": ms }));
            }
            json!({
                "name": g.tag,
                "type": clash_proxy_type(&g.group_type),
                "udp": o.supports_udp,
                "now": g.selected,
                "all": g.members,
                "history": history,
            })
        } else {
            json!({
                "name": o.tag,
                "type": clash_proxy_type(&o.kind),
                "udp": o.supports_udp,
                "history": [],
            })
        };
        proxies.insert(o.tag, obj);
    }
    Json(json!({ "proxies": proxies }))
}

/// `GET /proxies/{name}`
pub async fn get_proxy(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    let groups = state.control.list_groups();
    if let Some(g) = groups.iter().find(|g| g.tag == name) {
        return Json(json!({
            "name": g.tag,
            "type": clash_proxy_type(&g.group_type),
            "udp": true,
            "now": g.selected,
            "all": g.members,
            "history": [],
        }))
        .into_response();
    }
    if let Some(o) = state
        .control
        .list_outbounds()
        .into_iter()
        .find(|o| o.tag == name)
    {
        return Json(json!({
            "name": o.tag,
            "type": clash_proxy_type(&o.kind),
            "udp": o.supports_udp,
            "history": [],
        }))
        .into_response();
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

/// `GET /connections`
pub async fn get_connections(State(state): State<ApiState>) -> impl IntoResponse {
    let info = state.control.info();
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
            json!({
                "id": c.metadata.id.0.to_string(),
                "upload": c.upload_bytes,
                "download": c.download_bytes,
                "start": c.metadata.created_at.to_rfc3339(),
                "chains": c.metadata.outbound_chain,
                "rule": c.metadata.matched_rule.unwrap_or_default(),
                "metadata": {
                    "network": c.metadata.network.to_string(),
                    "type": c.metadata.inbound_type,
                    "sourceIP": c.metadata.src_addr.ip().to_string(),
                    "sourcePort": c.metadata.src_addr.port().to_string(),
                    "destinationIP": dst_ip,
                    "destinationPort": c.metadata.dst.port.to_string(),
                    "host": dst_host,
                    "process": c.metadata.process.and_then(|p| p.name).unwrap_or_default(),
                }
            })
        })
        .collect();
    Json(json!({
        "downloadTotal": info.download_total,
        "uploadTotal": info.upload_total,
        "connections": conns,
    }))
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
            let (rtype, payload) = r
                .matcher
                .split_once(':')
                .unwrap_or((r.matcher.as_str(), ""));
            json!({
                "type": rtype,
                "payload": payload,
                "proxy": r.action,
            })
        })
        .collect();
    Json(json!({ "rules": rules }))
}

/// `GET /providers/proxies`
pub async fn get_proxy_providers(State(state): State<ApiState>) -> impl IntoResponse {
    let mut map = Map::new();
    for p in state.control.list_providers() {
        if p.kind == "proxy" {
            map.insert(
                p.tag.clone(),
                json!({
                    "name": p.tag,
                    "type": "Proxy",
                    "vehicleType": if p.source.starts_with("http") { "HTTP" } else { "File" },
                    "proxies": [],
                    "updatedAt": p.last_updated_unix,
                }),
            );
        }
    }
    Json(json!({ "providers": map }))
}

/// `GET /providers/rules`
pub async fn get_rule_providers(State(state): State<ApiState>) -> impl IntoResponse {
    let mut map = Map::new();
    for p in state.control.list_providers() {
        if p.kind == "rule" {
            map.insert(
                p.tag.clone(),
                json!({
                    "name": p.tag,
                    "type": "Rule",
                    "vehicleType": if p.source.starts_with("http") { "HTTP" } else { "File" },
                    "ruleCount": p.count,
                    "updatedAt": p.last_updated_unix,
                }),
            );
        }
    }
    Json(json!({ "providers": map }))
}

/// `PUT /providers/proxies/{name}` and `PUT /providers/rules/{name}`
pub async fn refresh_provider_by_name(State(state): State<ApiState>) -> Response {
    match state.control.refresh_providers().await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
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

/// `GET /memory`
pub async fn get_memory(State(state): State<ApiState>) -> impl IntoResponse {
    let mem = state.control.memory_info();
    Json(json!({ "inuse": mem.rss_bytes, "oslimit": 0 }))
}

fn mode_str(mode: KernelMode) -> &'static str {
    match mode {
        KernelMode::Rule => "rule",
        KernelMode::Global => "global",
        KernelMode::Direct => "direct",
    }
}

fn clash_proxy_type(kind: &str) -> &'static str {
    match kind {
        "direct" => "Direct",
        "reject" => "Reject",
        "reject_drop" => "RejectDrop",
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
