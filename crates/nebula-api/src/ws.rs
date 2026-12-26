//! WebSocket and HTTP streaming endpoints for Nebula `/v1/ws/*` and Mihomo/Clash
//! (`/traffic`, `/memory`, `/logs`, `/connections`).

use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Query, State};
use axum::http::{HeaderMap, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::MissedTickBehavior;

use crate::clash::build_connections_snapshot_json;
use crate::state::ApiState;

const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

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

#[derive(Serialize)]
struct ClashMemoryTick {
    inuse: u64,
    oslimit: u64,
}

#[derive(Serialize)]
struct ClashLogLine<'a> {
    r#type: &'static str,
    payload: &'a str,
}

/// Returns `true` when the incoming HTTP request is a WebSocket upgrade.
pub fn is_ws_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn try_stream_permit(state: &ApiState) -> Option<OwnedSemaphorePermit> {
    state.stream_permits.clone().try_acquire_owned().ok()
}

fn too_many_streams() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "too many concurrent streams",
    )
        .into_response()
}

async fn send_ws_text(socket: &mut WebSocket, text: String) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(text.into()))).await,
        Ok(Ok(()))
    )
}

async fn handle_client_ws_msg(socket: &mut WebSocket, msg: Option<Result<Message, axum::Error>>) -> bool {
    match msg {
        Some(Ok(Message::Ping(p))) => matches!(
            tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Pong(p))).await,
            Ok(Ok(()))
        ),
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => false,
        Some(Ok(_)) => true,
    }
}

/// Streams 1-second Nebula traffic throughput ticks as JSON.
pub async fn ws_traffic(ws: WebSocketUpgrade, State(state): State<ApiState>) -> Response {
    let Some(permit) = try_stream_permit(&state) else {
        return too_many_streams();
    };
    ws.on_upgrade(move |socket| handle_traffic_ws(socket, state, permit))
        .into_response()
}

async fn handle_traffic_ws(
    mut socket: WebSocket,
    state: ApiState,
    _permit: OwnedSemaphorePermit,
) {
    let stats = state.control.tracker().stats();
    let mut prev = stats.snapshot();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            msg = socket.recv() => {
                if !handle_client_ws_msg(&mut socket, msg).await {
                    break;
                }
            }
            _ = ticker.tick() => {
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
                if !send_ws_text(&mut socket, json).await {
                    break;
                }
            }
        }
    }
}

/// Streams live Nebula connection open/close events (sending an initial snapshot first).
pub async fn ws_connections(ws: WebSocketUpgrade, State(state): State<ApiState>) -> Response {
    let Some(permit) = try_stream_permit(&state) else {
        return too_many_streams();
    };
    ws.on_upgrade(move |socket| handle_connections_ws(socket, state, permit))
        .into_response()
}

async fn handle_connections_ws(
    mut socket: WebSocket,
    state: ApiState,
    _permit: OwnedSemaphorePermit,
) {
    let tracker = state.control.tracker();
    let mut rx = tracker.subscribe_events();
    let init = serde_json::json!({
        "type": "snapshot",
        "connections": tracker.snapshot_all(),
    });
    if !send_ws_text(&mut socket, init.to_string()).await {
        return;
    }

    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            msg = socket.recv() => {
                if !handle_client_ws_msg(&mut socket, msg).await {
                    break;
                }
            }
            ev = rx.recv() => match ev {
                Ok(ev) => {
                    let Ok(json) = serde_json::to_string(&ev) else {
                        continue;
                    };
                    if !send_ws_text(&mut socket, json).await {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    }
}

/// Streams live Nebula kernel log entries.
pub async fn ws_logs(ws: WebSocketUpgrade, State(state): State<ApiState>) -> Response {
    let Some(permit) = try_stream_permit(&state) else {
        return too_many_streams();
    };
    ws.on_upgrade(move |socket| handle_logs_ws(socket, state, permit))
        .into_response()
}

async fn handle_logs_ws(mut socket: WebSocket, state: ApiState, _permit: OwnedSemaphorePermit) {
    let mut rx = state.control.subscribe_logs();
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            msg = socket.recv() => {
                if !handle_client_ws_msg(&mut socket, msg).await {
                    break;
                }
            }
            ev = rx.recv() => match ev {
                Ok(entry) => {
                    let Ok(json) = serde_json::to_string(&entry) else {
                        continue;
                    };
                    if !send_ws_text(&mut socket, json).await {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    }
}

// ---------- Mihomo / Clash Verge compatible streaming endpoints ----------

/// `GET /traffic` (both WebSocket and HTTP NDJSON stream, exact `{"up": u64, "down": u64}`).
pub async fn clash_traffic(mut parts: Parts, State(state): State<ApiState>) -> Response {
    let Some(permit) = try_stream_permit(&state) else {
        return too_many_streams();
    };
    if is_ws_upgrade(&parts.headers)
        && let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        return upgrade
            .on_upgrade(move |socket| handle_clash_traffic_ws(socket, state, permit))
            .into_response();
    }

    let stats = state.control.tracker().stats();
    let initial = stats.snapshot();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let shutdown = state.shutdown.clone();
    let stream = futures::stream::unfold(
        (stats, initial, ticker, shutdown, permit),
        |(stats, prev, mut ticker, shutdown, permit)| async move {
            tokio::select! {
                _ = shutdown.cancelled() => None,
                _ = ticker.tick() => {
                    let cur = stats.snapshot();
                    let tick = ClashTrafficTick {
                        up: cur.upload_total.saturating_sub(prev.upload_total),
                        down: cur.download_total.saturating_sub(prev.download_total),
                    };
                    let mut line = serde_json::to_string(&tick).unwrap_or_else(|_| "{}".into());
                    line.push('\n');
                    Some((
                        Ok::<_, std::convert::Infallible>(line),
                        (stats, cur, ticker, shutdown, permit),
                    ))
                }
            }
        },
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_clash_traffic_ws(
    mut socket: WebSocket,
    state: ApiState,
    _permit: OwnedSemaphorePermit,
) {
    let stats = state.control.tracker().stats();
    let mut prev = stats.snapshot();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            msg = socket.recv() => {
                if !handle_client_ws_msg(&mut socket, msg).await {
                    break;
                }
            }
            _ = ticker.tick() => {
                let cur = stats.snapshot();
                let tick = ClashTrafficTick {
                    up: cur.upload_total.saturating_sub(prev.upload_total),
                    down: cur.download_total.saturating_sub(prev.download_total),
                };
                prev = cur;
                let Ok(json) = serde_json::to_string(&tick) else {
                    continue;
                };
                if !send_ws_text(&mut socket, json).await {
                    break;
                }
            }
        }
    }
}

/// `GET /memory` (WebSocket stream or plain HTTP JSON `{"inuse": u64, "oslimit": 0}`).
pub async fn clash_memory(mut parts: Parts, State(state): State<ApiState>) -> Response {
    if is_ws_upgrade(&parts.headers)
        && let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        let Some(permit) = try_stream_permit(&state) else {
            return too_many_streams();
        };
        return upgrade
            .on_upgrade(move |socket| handle_clash_memory_ws(socket, state, permit))
            .into_response();
    }
    let mem = state.control.memory_info();
    axum::Json(ClashMemoryTick {
        inuse: mem.rss_bytes,
        oslimit: 0,
    })
    .into_response()
}

async fn handle_clash_memory_ws(
    mut socket: WebSocket,
    state: ApiState,
    _permit: OwnedSemaphorePermit,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            msg = socket.recv() => {
                if !handle_client_ws_msg(&mut socket, msg).await {
                    break;
                }
            }
            _ = ticker.tick() => {
                let mem = state.control.memory_info();
                let Ok(json) = serde_json::to_string(&ClashMemoryTick {
                    inuse: mem.rss_bytes,
                    oslimit: 0,
                }) else {
                    continue;
                };
                if !send_ws_text(&mut socket, json).await {
                    break;
                }
            }
        }
    }
}

#[derive(Default, Deserialize)]
pub struct LogQuery {
    pub level: Option<String>,
}

fn level_rank(lvl: &str) -> u8 {
    let t = lvl.trim();
    if t.eq_ignore_ascii_case("debug") || t.eq_ignore_ascii_case("trace") {
        0
    } else if t.eq_ignore_ascii_case("info") {
        1
    } else if t.eq_ignore_ascii_case("warning") || t.eq_ignore_ascii_case("warn") {
        2
    } else if t.eq_ignore_ascii_case("error") {
        3
    } else if t.eq_ignore_ascii_case("silent") || t.eq_ignore_ascii_case("off") {
        4
    } else {
        1
    }
}

fn clash_log_type(lvl: &str) -> &'static str {
    let t = lvl.trim();
    if t.eq_ignore_ascii_case("debug") || t.eq_ignore_ascii_case("trace") {
        "debug"
    } else if t.eq_ignore_ascii_case("warning") || t.eq_ignore_ascii_case("warn") {
        "warning"
    } else if t.eq_ignore_ascii_case("error") {
        "error"
    } else {
        "info"
    }
}

/// `GET /logs?level=info` (both WebSocket and HTTP NDJSON stream, exact `{"type", "payload"}`).
pub async fn clash_logs(
    mut parts: Parts,
    Query(q): Query<LogQuery>,
    State(state): State<ApiState>,
) -> Response {
    let Some(permit) = try_stream_permit(&state) else {
        return too_many_streams();
    };
    let min_rank = level_rank(q.level.as_deref().unwrap_or("info"));
    if is_ws_upgrade(&parts.headers)
        && let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await
    {
        return upgrade
            .on_upgrade(move |socket| handle_clash_logs_ws(socket, state, min_rank, permit))
            .into_response();
    }

    let rx = state.control.subscribe_logs();
    let shutdown = state.shutdown.clone();
    let stream = futures::stream::unfold(
        (rx, min_rank, shutdown, permit),
        |(mut rx, min_rank, shutdown, permit)| async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return None,
                    ev = rx.recv() => match ev {
                        Ok(entry) => {
                            if level_rank(&entry.level) < min_rank {
                                continue;
                            }
                            let Ok(mut line) = serde_json::to_string(&ClashLogLine {
                                r#type: clash_log_type(&entry.level),
                                payload: &entry.message,
                            }) else {
                                continue;
                            };
                            line.push('\n');
                            return Some((
                                Ok::<_, std::convert::Infallible>(line),
                                (rx, min_rank, shutdown, permit),
                            ));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        },
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_clash_logs_ws(
    mut socket: WebSocket,
    state: ApiState,
    min_rank: u8,
    _permit: OwnedSemaphorePermit,
) {
    let mut rx = state.control.subscribe_logs();
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            msg = socket.recv() => {
                if !handle_client_ws_msg(&mut socket, msg).await {
                    break;
                }
            }
            ev = rx.recv() => match ev {
                Ok(entry) => {
                    if level_rank(&entry.level) < min_rank {
                        continue;
                    }
                    let Ok(json) = serde_json::to_string(&ClashLogLine {
                        r#type: clash_log_type(&entry.level),
                        payload: &entry.message,
                    }) else {
                        continue;
                    };
                    if !send_ws_text(&mut socket, json).await {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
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
        let Some(permit) = try_stream_permit(&state) else {
            return too_many_streams();
        };
        let interval_ms = q.interval.unwrap_or(1000).clamp(100, 60_000);
        return upgrade
            .on_upgrade(move |socket| {
                handle_clash_connections_ws(socket, state, interval_ms, permit)
            })
            .into_response();
    }
    match build_connections_snapshot_json(&state) {
        Ok(json) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_clash_connections_ws(
    mut socket: WebSocket,
    state: ApiState,
    interval_ms: u64,
    _permit: OwnedSemaphorePermit,
) {
    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            msg = socket.recv() => {
                if !handle_client_ws_msg(&mut socket, msg).await {
                    break;
                }
            }
            _ = ticker.tick() => {
                let Ok(json) = build_connections_snapshot_json(&state) else {
                    continue;
                };
                if !send_ws_text(&mut socket, json).await {
                    break;
                }
            }
        }
    }
}
