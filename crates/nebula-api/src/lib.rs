//! Axum 0.8 REST and WebSocket control API for Nebula, plus full Mihomo / Clash Verge
//! compatibility layer over TCP, Unix domain sockets, and Windows named pipes.

#![forbid(unsafe_code)]

pub mod clash;
pub mod routes;
pub mod state;
pub mod ws;

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;
use tower_http::cors::{Any, CorsLayer};

const DEFAULT_API_BODY_LIMIT: usize = 64 * 1024;
const CONFIG_BODY_LIMIT: usize = 16 * 1024 * 1024;
const MAX_UI_ASSET_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONCURRENT_STREAMS: usize = 64;

pub use state::{
    ApiState, ControlPlane, GroupInfo, KernelInfo, LogEntry, MemoryInfo, OutboundInfo,
    PatchConfigRequest, ProviderInfo, RuleSummary,
};

/// Builds the Axum router serving Nebula `/v1` REST/WS endpoints and Mihomo/Clash adapter routes.
pub fn build_router(
    control: Arc<dyn ControlPlane>,
    secret: Option<String>,
    enable_ws: bool,
) -> Router {
    build_router_with_options(control, secret, enable_ws, true, None)
}

/// Builds the Axum router with explicit control over Mihomo/Clash compatibility routes.
pub fn build_router_with_compat(
    control: Arc<dyn ControlPlane>,
    secret: Option<String>,
    enable_ws: bool,
    clash_compat: bool,
) -> Router {
    build_router_with_options(control, secret, enable_ws, clash_compat, None)
}

/// Builds the Axum router with full control over compat routes and optional static `external-ui`.
pub fn build_router_with_options(
    control: Arc<dyn ControlPlane>,
    secret: Option<String>,
    enable_ws: bool,
    clash_compat: bool,
    external_ui: Option<PathBuf>,
) -> Router {
    build_router_with_shutdown(
        control,
        secret,
        enable_ws,
        clash_compat,
        external_ui,
        CancellationToken::new(),
    )
}

/// Builds the Axum router wired to an explicit shutdown [`CancellationToken`] for live streams.
pub fn build_router_with_shutdown(
    control: Arc<dyn ControlPlane>,
    secret: Option<String>,
    enable_ws: bool,
    clash_compat: bool,
    external_ui: Option<PathBuf>,
    shutdown: CancellationToken,
) -> Router {
    let state = ApiState {
        control,
        secret,
        external_ui: external_ui.clone(),
        shutdown,
        stream_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_STREAMS)),
    };

    let mut authed = Router::new()
        .route("/v1/info", get(routes::get_info))
        .route("/v1/mode", put(routes::set_mode))
        .route("/v1/memory", get(routes::get_memory))
        .route("/v1/config", get(routes::get_config))
        .route(
            "/v1/config/validate",
            post(routes::validate_config).layer(DefaultBodyLimit::max(CONFIG_BODY_LIMIT)),
        )
        .route(
            "/v1/config/reload",
            post(routes::reload_config).layer(DefaultBodyLimit::max(CONFIG_BODY_LIMIT)),
        )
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
            .route(
                "/configs",
                put(clash::put_configs).layer(DefaultBodyLimit::max(CONFIG_BODY_LIMIT)),
            )
            .route("/configs", patch(clash::patch_configs))
            .route("/configs/geo", post(clash::update_geo))
            .route("/restart", post(clash::restart))
            .route("/proxies", get(clash::get_proxies))
            .route("/proxies/{name}", get(clash::get_proxy))
            .route("/proxies/{name}", put(clash::put_proxy))
            .route("/proxies/{name}", delete(clash::delete_proxy))
            .route("/proxies/{name}/delay", get(clash::get_proxy_delay))
            .route("/group", get(clash::get_groups))
            .route("/group/{name}", get(clash::get_group))
            .route("/group/{name}/delay", get(clash::get_group_delay))
            .route("/connections", get(ws::clash_connections))
            .route("/connections", delete(clash::delete_all_connections))
            .route("/connections/{id}", delete(clash::delete_connection))
            .route("/rules", get(clash::get_rules))
            .route("/providers/proxies", get(clash::get_proxy_providers))
            .route("/providers/proxies/{name}", get(clash::get_proxy_provider))
            .route(
                "/providers/proxies/{name}",
                put(clash::refresh_proxy_provider),
            )
            .route(
                "/providers/proxies/{name}/healthcheck",
                get(clash::healthcheck_proxy_provider),
            )
            .route("/providers/rules", get(clash::get_rule_providers))
            .route(
                "/providers/rules/{name}",
                put(clash::refresh_rule_provider),
            )
            .route("/cache/fakeip/flush", post(clash::flush_fakeip))
            .route("/cache/dns/flush", post(clash::flush_dns))
            .route("/dns/query", get(clash::clash_dns_query))
            .route("/memory", get(ws::clash_memory))
            .route("/traffic", get(ws::clash_traffic))
            .route("/logs", get(ws::clash_logs));
    }

    let authed = authed.layer(middleware::from_fn_with_state(
        state.clone(),
        routes::auth_middleware,
    ));

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let mut router = Router::new()
        .route("/v1/health", get(routes::health))
        .route("/", get(clash::root))
        .merge(authed);

    if external_ui.is_some() {
        router = router
            .route("/ui", get(serve_ui_index))
            .route("/ui/", get(serve_ui_index))
            .route("/ui/{*path}", get(serve_ui_asset));
    }

    router
        .layer(DefaultBodyLimit::max(DEFAULT_API_BODY_LIMIT))
        .layer(cors)
        .with_state(state)
}

async fn serve_ui_index(State(state): State<ApiState>) -> Response {
    serve_ui_file(state.external_ui.as_deref(), "index.html").await
}

async fn serve_ui_asset(
    State(state): State<ApiState>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    serve_ui_file(state.external_ui.as_deref(), &path).await
}

async fn serve_ui_file(base: Option<&Path>, rel: &str) -> Response {
    let Some(base) = base else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let clean = Path::new(rel);
    if clean
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(canon_base) = tokio::fs::canonicalize(base).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let full = canon_base.join(clean);
    let Ok(canon_full) = tokio::fs::canonicalize(&full).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canon_full.starts_with(&canon_base) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(meta) = tokio::fs::metadata(&canon_full).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !meta.is_file() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if meta.len() > MAX_UI_ASSET_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    match tokio::fs::File::open(&canon_full).await {
        Ok(file) => {
            let mime = guess_mime(&canon_full);
            let stream = ReaderStream::new(file);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime)
                .header(header::CONTENT_LENGTH, meta.len())
                .body(Body::from_stream(stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Serves the Axum router over a Unix domain socket (`external-controller-unix`).
///
/// Per Mihomo IPC security semantics, callers should pass a router built with `secret = None`.
#[cfg(unix)]
pub async fn serve_ipc_unix(
    path: PathBuf,
    app: Router,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    let listener = tokio::net::UnixListener::bind(&path)?;
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            cancel.cancelled().await;
        })
        .await;
    let _ = std::fs::remove_file(&path);
    result
}

/// Serves the Axum router over a Windows named pipe (`external-controller-pipe`).
///
/// Per Mihomo IPC security semantics, callers should pass a router built with `secret = None`.
#[cfg(windows)]
pub async fn serve_ipc_named_pipe(
    pipe_name: String,
    app: Router,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&pipe_name)?;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = server.connect() => {
                res?;
                let next_server = ServerOptions::new().create(&pipe_name)?;
                let connected = std::mem::replace(&mut server, next_server);
                let app_c = app.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(connected);
                    let svc = hyper_util::service::TowerToHyperService::new(app_c);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await;
                });
            }
        }
    }
}
