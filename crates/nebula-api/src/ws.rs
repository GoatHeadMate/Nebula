//! WebSocket streaming endpoints for live traffic rates, connection events, and logs.

use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::IntoResponse;
use serde::Serialize;

use crate::state::ApiState;

#[derive(Serialize)]
struct TrafficTick {
    upload_per_sec: u64,
    download_per_sec: u64,
    upload_total: u64,
    download_total: u64,
    active_connections: u64,
}

/// Streams 1-second traffic throughput ticks as JSON.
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

/// Streams live connection open/close events (sending an initial snapshot first).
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

/// Streams live kernel log entries.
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
