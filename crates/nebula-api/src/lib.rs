//! Axum 0.8 REST and WebSocket control API for Nebula.

#![forbid(unsafe_code)]

pub mod routes;
pub mod state;
pub mod ws;

use std::sync::Arc;

use axum::Router;
use axum::middleware;
use axum::routing::{delete, get, post, put};
use tower_http::cors::{Any, CorsLayer};

pub use state::{
    ApiState, ControlPlane, GroupInfo, KernelInfo, LogEntry, OutboundInfo, RuleSummary,
};

/// Builds the Axum router serving all Nebula `/v1` REST and WebSocket endpoints.
pub fn build_router(
    control: Arc<dyn ControlPlane>,
    secret: Option<String>,
    enable_ws: bool,
) -> Router {
    let state = ApiState { control, secret };

    let mut authed = Router::new()
        .route("/v1/info", get(routes::get_info))
        .route("/v1/config", get(routes::get_config))
        .route("/v1/config/validate", post(routes::validate_config))
        .route("/v1/config/reload", post(routes::reload_config))
        .route("/v1/outbounds", get(routes::list_outbounds))
        .route("/v1/groups", get(routes::list_groups))
        .route("/v1/groups/{name}/select", put(routes::select_group))
        .route("/v1/groups/{name}/test", post(routes::test_group))
        .route("/v1/connections", get(routes::list_connections))
        .route("/v1/connections", delete(routes::close_all_connections))
        .route("/v1/connections/{id}", delete(routes::close_connection))
        .route("/v1/rules", get(routes::list_rules))
        .route("/v1/rules/explain", post(routes::explain_rule))
        .route("/v1/dns/query", get(routes::dns_query))
        .route("/v1/dns/flush", post(routes::dns_flush))
        .route("/v1/providers/refresh", post(routes::refresh_providers));

    if enable_ws {
        authed = authed
            .route("/v1/ws/traffic", get(ws::ws_traffic))
            .route("/v1/ws/connections", get(ws::ws_connections))
            .route("/v1/ws/logs", get(ws::ws_logs));
    }

    let authed = authed.layer(middleware::from_fn_with_state(
        state.clone(),
        routes::auth_middleware,
    ));

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .route("/v1/health", get(routes::health))
        .merge(authed)
        .layer(cors)
        .with_state(state)
}
