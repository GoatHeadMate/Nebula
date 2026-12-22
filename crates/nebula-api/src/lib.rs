//! Axum 0.8 REST and WebSocket control API for Nebula.

#![forbid(unsafe_code)]

pub mod clash;
pub mod routes;
pub mod state;
pub mod ws;

use std::sync::Arc;

use axum::Router;
use axum::middleware;
use axum::routing::{delete, get, patch, post, put};
use tower_http::cors::{Any, CorsLayer};

pub use state::{
    ApiState, ControlPlane, GroupInfo, KernelInfo, LogEntry, MemoryInfo, OutboundInfo,
    ProviderInfo, RuleSummary,
};

/// Builds the Axum router serving Nebula `/v1` REST/WS endpoints and (optionally)
/// Mihomo/Clash-compatible adapter routes for dashboards like MetaCubeXD / Yacd / Zashboard.
pub fn build_router(
    control: Arc<dyn ControlPlane>,
    secret: Option<String>,
    enable_ws: bool,
) -> Router {
    build_router_with_compat(control, secret, enable_ws, true)
}

/// Builds the Axum router with explicit control over Mihomo/Clash compatibility routes.
pub fn build_router_with_compat(
    control: Arc<dyn ControlPlane>,
    secret: Option<String>,
    enable_ws: bool,
    clash_compat: bool,
) -> Router {
    let state = ApiState { control, secret };

    let mut authed = Router::new()
        .route("/v1/info", get(routes::get_info))
        .route("/v1/mode", put(routes::set_mode))
        .route("/v1/memory", get(routes::get_memory))
        .route("/v1/config", get(routes::get_config))
        .route("/v1/config/validate", post(routes::validate_config))
        .route("/v1/config/reload", post(routes::reload_config))
        .route("/v1/outbounds", get(routes::list_outbounds))
        .route("/v1/outbounds/{tag}/test", post(routes::test_outbound))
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
        .route("/v1/dns/fakeip/flush", post(routes::dns_flush_fakeip))
        .route("/v1/providers", get(routes::list_providers))
        .route("/v1/providers/refresh", post(routes::refresh_providers))
        .route("/v1/geodata/update", post(routes::update_geodata));

    if enable_ws {
        authed = authed
            .route("/v1/ws/traffic", get(ws::ws_traffic))
            .route("/v1/ws/connections", get(ws::ws_connections))
            .route("/v1/ws/logs", get(ws::ws_logs));
    }

    if clash_compat {
        authed = authed
            .route("/version", get(clash::version))
            .route("/configs", get(clash::get_configs))
            .route("/configs", patch(clash::patch_configs))
            .route("/configs/geo", post(clash::update_geo))
            .route("/proxies", get(clash::get_proxies))
            .route("/proxies/{name}", get(clash::get_proxy))
            .route("/proxies/{name}", put(clash::put_proxy))
            .route("/proxies/{name}/delay", get(clash::get_proxy_delay))
            .route("/group/{name}/delay", get(clash::get_group_delay))
            .route("/connections", get(clash::get_connections))
            .route("/connections", delete(clash::delete_all_connections))
            .route("/connections/{id}", delete(clash::delete_connection))
            .route("/rules", get(clash::get_rules))
            .route("/providers/proxies", get(clash::get_proxy_providers))
            .route(
                "/providers/proxies/{name}",
                put(clash::refresh_provider_by_name),
            )
            .route("/providers/rules", get(clash::get_rule_providers))
            .route(
                "/providers/rules/{name}",
                put(clash::refresh_provider_by_name),
            )
            .route("/cache/fakeip/flush", post(clash::flush_fakeip))
            .route("/memory", get(clash::get_memory));
        if enable_ws {
            authed = authed
                .route("/traffic", get(ws::ws_traffic))
                .route("/logs", get(ws::ws_logs));
        }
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
