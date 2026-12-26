//! WebSocket and HTTP streaming endpoints for Nebula `/v1/ws/*` and Mihomo/Clash
//! (`/traffic`, `/memory`, `/logs`, `/connections`).

use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Query, State};
use axum::http::{HeaderMap, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::clash::build_connections_snapshot;
use crate::state::ApiState;

#[derive(Serialize)]
struct TrafficTick {
    upload_per_sec: u64,
    download_per_sec: u64,
    upload_total: u64,
    download_total: u64,
    active_connections: u64,
}

#[derive(Serialize)]
struct ClashTrafficTick {
    up: u64,
    down: u64,
}

/// Returns `true` when the incoming HTTP request is a WebSocket upgrade.
pub fn is_ws_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Streams 1-second Nebula traffic throughput ticks as JSON.
pub async fn ws_traffic(ws: WebSocketUpgrade, State(state): State<ApiState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_traffic_ws(socket, state))
}

async fn handle_traffic_ws(mut socket: WebSocket, state: ApiState) {
    let stats = state.control.tracker().stats();
    let mut prev = stats.snapshot();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));

    loop {
        ticker.tick().await;
        let cur = stats.snapshot();
        let tick = TrafficTick {
            upload_per_sec: cur.upload_total.saturating_sub(prev.upload_total),
            download_per_sec: cur.download_total.saturating_sub(prev.download_total),
            upload_total: cur.upload_total,
            download_total: cur.download_total,
            active_connections: cur.active_connections,
        };
        prev = cur;
        let Ok(json) = serde_json::to_string(&tick) else {
            continue;
        };
        if socket.send(Message::Text(json.into())).await.is_err() {
            break;
        }
    }
}

/// Streams live Nebula connection open/close events (sending an initial snapshot first).
pub async fn ws_connections(
    ws: WebSocketUpgrade,
    State(state): State<ApiState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_connections_ws(socket, state))
}

async fn handle_connections_ws(mut socket: WebSocket, state: ApiState) {
    let tracker = state.control.tracker();
    let mut rx = tracker.subscribe_events();
    let init = serde_json::json!({
        "type": "snapshot",
        "connections": tracker.snapshot_all(),
    });
    if socket
        .send(Message::Text(init.to_string().into()))
        .await
        .is_err()
    {
        return;
    }

    loop {
        match rx.recv().await {
            Ok(ev) => {
                let Ok(json) = serde_json::to_string(&ev) else {
                    continue;
                };
                if socket.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Streams live Nebula kernel log entries.
pub async fn ws_logs(ws: WebSocketUpgrade, State(state): State<ApiState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_logs_ws(socket, state))
}

async fn handle_logs_ws(mut socket: WebSocket, state: ApiState) {
    let mut rx = state.control.subscribe_logs();
    loop {
        match rx.recv().await {
            Ok(entry) => {
                let Ok(json) = serde_json::to_string(&entry) else {
                    continue;
                };
                if socket.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

// ---------- Mihomo / Clash Verge compatible streaming endpoints ----------

/// `GET /traffic` (both WebSocket and HTTP NDJSON stream, exact `{"up": u64, "down": u64}`).
pub async fn clash_traffic(mut parts: Parts, State(state): State<ApiState>) -> Response {
    if is_ws_upgrade(&parts.headers)
        && let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        return upgrade
            .on_upgrade(move |socket| handle_clash_traffic_ws(socket, state))
            .into_response();
    }

    let stats = state.control.tracker().stats();
    let initial = stats.snapshot();
    let ticker = tokio::time::interval(Duration::from_secs(1));
    let stream = futures::stream::unfold(
        (stats, initial, ticker),
        |(stats, prev, mut ticker)| async move {
            ticker.tick().await;
            let cur = stats.snapshot();
            let tick = ClashTrafficTick {
                up: cur.upload_total.saturating_sub(prev.upload_total),
                down: cur.download_total.saturating_sub(prev.download_total),
            };
            let mut line = serde_json::to_string(&tick).unwrap_or_else(|_| "{}".into());
            line.push('\n');
            Some((Ok::<_, std::convert::Infallible>(line), (stats, cur, ticker)))
        },
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn handle_clash_traffic_ws(mut socket: WebSocket, state: ApiState) {
    let stats = state.control.tracker().stats();
    let mut prev = stats.snapshot();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));

    loop {
        ticker.tick().await;
        let cur = stats.snapshot();
        let tick = ClashTrafficTick {
            up: cur.upload_total.saturating_sub(prev.upload_total),
            down: cur.download_total.saturating_sub(prev.download_total),
        };
        prev = cur;
        let Ok(json) = serde_json::to_string(&tick) else {
            continue;
        };
        if socket.send(Message::Text(json.into())).await.is_err() {
            break;
        }
    }
}

/// `GET /memory` (WebSocket stream or plain HTTP JSON `{"inuse": u64, "oslimit": 0}`).
pub async fn clash_memory(mut parts: Parts, State(state): State<ApiState>) -> Response {
    if is_ws_upgrade(&parts.headers)
        && let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        return upgrade
            .on_upgrade(move |socket| handle_clash_memory_ws(socket, state))
            .into_response();
    }
    let mem = state.control.memory_info();
    axum::Json(serde_json::json!({ "inuse": mem.rss_bytes, "oslimit": 0 })).into_response()
}

async fn handle_clash_memory_ws(mut socket: WebSocket, state: ApiState) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        ticker.tick().await;
        let mem = state.control.memory_info();
        let payload = serde_json::json!({ "inuse": mem.rss_bytes, "oslimit": 0 });
        if socket
            .send(Message::Text(payload.to_string().into()))
            .await
            .is_err()
        {
            break;
        }
    }
}

#[derive(Default, Deserialize)]
pub struct LogQuery {
    pub level: Option<String>,
}

fn level_rank(lvl: &str) -> u8 {
    match lvl.trim().to_ascii_lowercase().as_str() {
        "debug" | "trace" => 0,
        "info" => 1,
        "warning" | "warn" => 2,
        "error" => 3,
        "silent" | "off" => 4,
        _ => 1,
    }
}

fn clash_log_type(lvl: &str) -> &'static str {
    match lvl.trim().to_ascii_lowercase().as_str() {
        "debug" | "trace" => "debug",
        "warning" | "warn" => "warning",
        "error" => "error",
        _ => "info",
    }
}

/// `GET /logs?level=info` (both WebSocket and HTTP NDJSON stream, exact `{"type", "payload"}`).
pub async fn clash_logs(
    mut parts: Parts,
    Query(q): Query<LogQuery>,
    State(state): State<ApiState>,
) -> Response {
    let min_rank = level_rank(q.level.as_deref().unwrap_or("info"));
    if is_ws_upgrade(&parts.headers)
        && let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        return upgrade
            .on_upgrade(move |socket| handle_clash_logs_ws(socket, state, min_rank))
            .into_response();
    }

    let rx = state.control.subscribe_logs();
    let stream = futures::stream::unfold((rx, min_rank), |(mut rx, min_rank)| async move {
        loop {
            match rx.recv().await {
                Ok(entry) => {
                    if level_rank(&entry.level) < min_rank {
                        continue;
                    }
                    let obj = serde_json::json!({
                        "type": clash_log_type(&entry.level),
                        "payload": entry.message,
                    });
                    let mut line = obj.to_string();
                    line.push('\n');
                    return Some((Ok::<_, std::convert::Infallible>(line), (rx, min_rank)));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn handle_clash_logs_ws(mut socket: WebSocket, state: ApiState, min_rank: u8) {
    let mut rx = state.control.subscribe_logs();
    loop {
        match rx.recv().await {
            Ok(entry) => {
                if level_rank(&entry.level) < min_rank {
                    continue;
                }
                let obj = serde_json::json!({
                    "type": clash_log_type(&entry.level),
                    "payload": entry.message,
                });
                if socket
                    .send(Message::Text(obj.to_string().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

#[derive(Default, Deserialize)]
pub struct ConnectionsQuery {
    pub interval: Option<u64>,
}

/// `GET /connections` (HTTP snapshot JSON OR WebSocket periodic snapshots with `?interval=ms`).
pub async fn clash_connections(
    mut parts: Parts,
    Query(q): Query<ConnectionsQuery>,
    State(state): State<ApiState>,
) -> Response {
    if is_ws_upgrade(&parts.headers)
        && let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        let interval_ms = q.interval.unwrap_or(1000).clamp(100, 60_000);
        return upgrade
            .on_upgrade(move |socket| handle_clash_connections_ws(socket, state, interval_ms))
            .into_response();
    }
    axum::Json(build_connections_snapshot(&state)).into_response()
}

async fn handle_clash_connections_ws(mut socket: WebSocket, state: ApiState, interval_ms: u64) {
    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    loop {
        ticker.tick().await;
        let snapshot = build_connections_snapshot(&state);
        if socket
            .send(Message::Text(snapshot.to_string().into()))
            .await
            .is_err()
        {
            break;
        }
    }
}
