//! REST API route handlers and Bearer token authentication middleware.

use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use nebula_config::{ConfigFormat, KernelMode};
use nebula_core::{ConnId, Network, SniffProtocol, TargetAddr};
use nebula_router::ExplainQuery;
use serde::Deserialize;
use serde_json::json;

use crate::state::ApiState;

/// Unauthenticated liveness check.
pub async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// Bearer token auth middleware checking `Authorization: Bearer <secret>` or `?token=<secret>`.
pub async fn auth_middleware(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    let Some(expected) = state.secret.as_deref() else {
        return next.run(req).await;
    };
    if expected.is_empty() {
        return next.run(req).await;
    }

    let header_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .is_some_and(|tok| tok.trim() == expected);

    let query_ok = req.uri().query().is_some_and(|q| {
        q.split('&')
            .filter_map(|pair| pair.split_once('='))
            .any(|(k, v)| k == "token" && v == expected)
    });

    if header_ok || query_ok {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response()
    }
}

pub async fn get_info(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.info())
}

pub async fn get_config(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.config_json())
}

#[derive(Deserialize)]
pub struct ConfigPayload {
    pub raw: String,
    #[serde(default)]
    pub format: Option<String>,
}

fn parse_format(opt: Option<&str>) -> ConfigFormat {
    match opt.unwrap_or("toml").to_ascii_lowercase().as_str() {
        "json" => ConfigFormat::Json,
        "yaml" | "yml" => ConfigFormat::Yaml,
        _ => ConfigFormat::Toml,
    }
}

pub async fn validate_config(
    State(state): State<ApiState>,
    Json(payload): Json<ConfigPayload>,
) -> Response {
    match state
        .control
        .validate_config(&payload.raw, parse_format(payload.format.as_deref()))
    {
        Ok(warnings) => Json(json!({ "valid": true, "warnings": warnings })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "valid": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn reload_config(
    State(state): State<ApiState>,
    Json(payload): Json<ConfigPayload>,
) -> Response {
    match state
        .control
        .reload_config(&payload.raw, parse_format(payload.format.as_deref()))
        .await
    {
        Ok(warnings) => Json(json!({ "reloaded": true, "warnings": warnings })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "reloaded": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_outbounds(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.list_outbounds())
}

pub async fn list_groups(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.list_groups())
}

#[derive(Deserialize)]
pub struct SelectPayload {
    pub member: String,
}

pub async fn select_group(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    Json(payload): Json<SelectPayload>,
) -> Response {
    match state.control.select_group(&name, &payload.member) {
        Ok(()) => Json(json!({ "group": name, "selected": payload.member })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Default, Deserialize)]
pub struct TestGroupPayload {
    pub url: Option<String>,
    #[serde(default = "default_test_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_test_timeout_ms() -> u64 {
    5000
}

pub async fn test_group(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    payload: Option<Json<TestGroupPayload>>,
) -> Response {
    let body = payload.map(|j| j.0).unwrap_or_default();
    match state
        .control
        .test_group(&name, body.url.as_deref(), body.timeout_ms)
        .await
    {
        Ok(delays) => Json(json!({ "group": name, "delays": delays })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_connections(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.list_connections())
}

pub async fn close_connection(State(state): State<ApiState>, Path(id): Path<u64>) -> Response {
    if state.control.close_connection(ConnId(id)) {
        Json(json!({ "closed": id })).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "connection not found" })),
        )
            .into_response()
    }
}

pub async fn close_all_connections(State(state): State<ApiState>) -> impl IntoResponse {
    let count = state.control.close_all_connections();
    Json(json!({ "closed": count }))
}

pub async fn list_rules(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.list_rules())
}

#[derive(Deserialize)]
pub struct ExplainRequest {
    pub target: String,
    #[serde(default)]
    pub network: Option<Network>,
    #[serde(default)]
    pub src_ip: Option<std::net::IpAddr>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub inbound: Option<String>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub sniffed_protocol: Option<SniffProtocol>,
}

pub async fn explain_rule(
    State(state): State<ApiState>,
    Json(req): Json<ExplainRequest>,
) -> Response {
    let host: TargetAddr = match req.target.parse() {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let query = ExplainQuery {
        host,
        network: req.network.unwrap_or(Network::Tcp),
        src_ip: req.src_ip,
        src_port: req.src_port,
        inbound: req.inbound,
        process_name: req.process_name,
        process_path: req.process_path,
        uid: req.uid,
        sniffed_protocol: req.sniffed_protocol,
    };
    match state.control.explain_rule(query).await {
        Ok(decision) => Json(decision).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct DnsQueryParams {
    pub name: String,
    #[serde(default = "default_rtype")]
    pub rtype: String,
}

fn default_rtype() -> String {
    "A".into()
}

pub async fn dns_query(
    State(state): State<ApiState>,
    Query(params): Query<DnsQueryParams>,
) -> Response {
    match state.control.dns_query(&params.name, &params.rtype).await {
        Ok(ips) => Json(json!({ "name": params.name, "type": params.rtype, "answers": ips }))
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn dns_flush(State(state): State<ApiState>) -> impl IntoResponse {
    state.control.dns_flush();
    Json(json!({ "flushed": true }))
}

pub async fn dns_flush_fakeip(State(state): State<ApiState>) -> impl IntoResponse {
    state.control.dns_flush_fakeip();
    Json(json!({ "flushed": true }))
}

#[derive(Deserialize)]
pub struct ModePayload {
    pub mode: KernelMode,
}

pub async fn set_mode(
    State(state): State<ApiState>,
    Json(payload): Json<ModePayload>,
) -> impl IntoResponse {
    state.control.set_mode(payload.mode);
    Json(json!({ "mode": payload.mode }))
}

pub async fn test_outbound(
    State(state): State<ApiState>,
    Path(tag): Path<String>,
    payload: Option<Json<TestGroupPayload>>,
) -> Response {
    let body = payload.map(|j| j.0).unwrap_or_default();
    match state
        .control
        .test_outbound(&tag, body.url.as_deref(), body.timeout_ms)
        .await
    {
        Ok(delay) => Json(json!({ "tag": tag, "delay": delay })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_providers(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.list_providers())
}

pub async fn get_memory(State(state): State<ApiState>) -> impl IntoResponse {
    Json(state.control.memory_info())
}

pub async fn refresh_providers(State(state): State<ApiState>) -> Response {
    match state.control.refresh_providers().await {
        Ok(summary) => Json(summary).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn update_geodata(State(state): State<ApiState>) -> Response {
    match state.control.update_geodata().await {
        Ok(summary) => Json(summary).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
