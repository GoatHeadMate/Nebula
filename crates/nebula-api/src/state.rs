//! Decoupled control-plane trait and DTOs consumed by the Axum API server.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use nebula_config::{ConfigFormat, KernelMode};
use nebula_core::{ConnId, ConnTracker, ConnectionSnapshot, Result};
use nebula_router::{ExplainQuery, RouteDecision};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Kernel overview payload returned by `GET /v1/info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelInfo {
    /// Kernel version string.
    pub version: String,
    /// Active routing mode.
    pub mode: KernelMode,
    /// Uptime in seconds.
    pub uptime_secs: u64,
    /// Active connections count.
    pub active_connections: u64,
    /// Total uploaded bytes since start.
    pub upload_total: u64,
    /// Total downloaded bytes since start.
    pub download_total: u64,
}

/// Outbound summary entry returned by `GET /v1/outbounds` and Clash `/proxies`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundInfo {
    /// Unique tag.
    pub tag: String,
    /// Protocol kind.
    pub kind: String,
    /// Whether UDP relay is supported.
    pub supports_udp: bool,
    /// Recorded delay test history `(timestamp, delay_ms)`.
    #[serde(default)]
    pub history: Vec<(DateTime<Utc>, u64)>,
    /// Whether the last probe succeeded (defaults to `true` when untested).
    #[serde(default = "default_true")]
    pub alive: bool,
    /// TCP Fast Open capability.
    #[serde(default)]
    pub tfo: bool,
    /// XUDP capability.
    #[serde(default)]
    pub xudp: bool,
    /// MPTCP capability.
    #[serde(default)]
    pub mptcp: bool,
    /// Stream multiplexing capability.
    #[serde(default)]
    pub smux: bool,
}

fn default_true() -> bool {
    true
}

/// Proxy group summary entry returned by `GET /v1/groups` and Clash `/proxies` / `/group`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupInfo {
    /// Group tag.
    pub tag: String,
    /// Group strategy type.
    pub group_type: String,
    /// Ordered member tags.
    pub members: Vec<String>,
    /// Currently active selected member.
    pub selected: Option<String>,
    /// Most recent per-member latency measurements (ms).
    pub delays: HashMap<String, Option<u64>>,
    /// Whether UDP relay is supported by the active member.
    #[serde(default = "default_true")]
    pub supports_udp: bool,
    /// Whether the group is hidden in dashboards.
    #[serde(default)]
    pub hidden: bool,
    /// Optional icon URL for dashboards.
    #[serde(default)]
    pub icon: Option<String>,
    /// Optional health-check test URL.
    #[serde(default)]
    pub test_url: Option<String>,
    /// Optional manually pinned member on auto groups (`url-test` / `fallback`).
    #[serde(default)]
    pub fixed: Option<String>,
    /// Recorded delay test history for the group itself.
    #[serde(default)]
    pub history: Vec<(DateTime<Utc>, u64)>,
}

/// Structured log event streamed over `GET /v1/ws/logs` and Clash `/logs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
    /// Log level string.
    pub level: Cow<'static, str>,
    /// Module target.
    pub target: Cow<'static, str>,
    /// Human-readable message.
    pub message: String,
}

/// Rule listing entry returned by `GET /v1/rules` and Clash `/rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSummary {
    /// Rule index in main table.
    pub index: usize,
    /// Matcher description.
    pub matcher: String,
    /// Clash/Mihomo rule type (`DOMAIN-SUFFIX`, `IP-CIDR`, `MATCH`, etc.).
    #[serde(default)]
    pub rule_type: String,
    /// Clash/Mihomo rule payload.
    #[serde(default)]
    pub payload: String,
    /// Action description.
    pub action: String,
    /// Whether DNS resolution is skipped.
    pub no_resolve: bool,
    /// Number of entries (for `RULE-SET` / `GEOSITE` rules, `-1` when unknown).
    #[serde(default = "default_neg_one")]
    pub size: i64,
}

fn default_neg_one() -> i64 {
    -1
}

/// Provider metadata returned by `GET /v1/providers` and Clash `/providers/*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderInfo {
    /// Unique provider tag.
    pub tag: String,
    /// Provider kind (`"proxy"` or `"rule"`).
    pub kind: String,
    /// Source URL or local file path.
    pub source: String,
    /// Number of loaded proxies or rule-set entries.
    pub count: usize,
    /// Unix timestamp in seconds when last refreshed, if known.
    pub last_updated_unix: Option<u64>,
    /// Rule behavior (`domain`, `ipcidr`, `classical`) for rule providers.
    #[serde(default)]
    pub behavior: Option<String>,
    /// Rule/proxy format (`yaml`, `text`, `nrs`).
    #[serde(default)]
    pub format: Option<String>,
    /// Loaded proxy entries (for proxy providers).
    #[serde(default)]
    pub proxies: Vec<OutboundInfo>,
    /// Parsed `subscription-userinfo` HTTP header metrics, if provided.
    #[serde(default)]
    pub subscription_info: Option<serde_json::Value>,
}

/// Memory usage snapshot returned by `GET /v1/memory` and Clash `/memory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryInfo {
    /// Resident set size in bytes (from `/proc/self/status` on Linux).
    pub rss_bytes: u64,
    /// Number of active tracked connections.
    pub active_connections: usize,
}

/// Patchable runtime configuration payload accepted by `PATCH /configs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PatchConfigRequest {
    pub port: Option<u16>,
    #[serde(rename = "socks-port")]
    pub socks_port: Option<u16>,
    #[serde(rename = "mixed-port")]
    pub mixed_port: Option<u16>,
    #[serde(rename = "redir-port")]
    pub redir_port: Option<u16>,
    #[serde(rename = "tproxy-port")]
    pub tproxy_port: Option<u16>,
    #[serde(rename = "allow-lan")]
    pub allow_lan: Option<bool>,
    #[serde(rename = "bind-address")]
    pub bind_address: Option<String>,
    pub mode: Option<String>,
    #[serde(rename = "log-level")]
    pub log_level: Option<String>,
    pub ipv6: Option<bool>,
    #[serde(rename = "tcp-concurrent")]
    pub tcp_concurrent: Option<bool>,
    #[serde(rename = "unified-delay")]
    pub unified_delay: Option<bool>,
    #[serde(rename = "find-process-mode")]
    pub find_process_mode: Option<String>,
    pub tun: Option<serde_json::Value>,
    pub sniffer: Option<serde_json::Value>,
    #[serde(rename = "interface-name")]
    pub interface_name: Option<String>,
    #[serde(rename = "routing-mark")]
    pub routing_mark: Option<u32>,
}

/// Decoupled control-plane interface implemented by `nebula-runtime::NebulaKernel`.
#[async_trait]
pub trait ControlPlane: Send + Sync {
    /// Returns high-level kernel status and traffic totals.
    fn info(&self) -> KernelInfo;
    /// Serializes the active configuration as JSON.
    fn config_json(&self) -> serde_json::Value;
    /// Serializes the active configuration in Mihomo/Clash `/configs` JSON shape.
    fn clash_configs_json(&self) -> serde_json::Value;
    /// Validates raw configuration text without mutating runtime state.
    fn validate_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>>;
    /// Atomically reloads configuration from raw text.
    async fn reload_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>>;
    /// Applies a Clash `PATCH /configs` update (including live mode/port/TUN reconciliation).
    async fn patch_config(&self, patch: PatchConfigRequest) -> Result<()>;
    /// Handles Clash `PUT /configs?force=true` given a file `path` or inline YAML `payload`.
    async fn reload_from_path_or_payload(
        &self,
        path: Option<&str>,
        payload: Option<&str>,
        force: bool,
    ) -> Result<Vec<String>>;
    /// Lists registered outbounds.
    fn list_outbounds(&self) -> Vec<OutboundInfo>;
    /// Lists proxy groups and their state.
    fn list_groups(&self) -> Vec<GroupInfo>;
    /// Manually selects a member in a selector group (or pins on auto groups).
    fn select_group(&self, name: &str, member: &str) -> Result<()>;
    /// Clears a manual pin (`fixed`) on an auto group (`DELETE /proxies/{name}`).
    fn unfix_group(&self, name: &str) -> Result<()>;
    /// Health-checks all members of a group.
    async fn test_group(
        &self,
        name: &str,
        url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<HashMap<String, Option<u64>>>;
    /// Lists active connection snapshots.
    fn list_connections(&self) -> Vec<ConnectionSnapshot>;
    /// Terminates a single connection by ID.
    fn close_connection(&self, id: ConnId) -> bool;
    /// Terminates all active connections.
    fn close_all_connections(&self) -> usize;
    /// Lists active routing rules.
    fn list_rules(&self) -> Vec<RuleSummary>;
    /// Performs dry-run rule explanation.
    async fn explain_rule(&self, query: ExplainQuery) -> Result<RouteDecision>;
    /// Performs a DNS lookup returning resolved IP strings.
    async fn dns_query(&self, name: &str, rtype: &str) -> Result<Vec<String>>;
    /// Performs a DNS lookup returning Mihomo/Clash `/dns/query` JSON shape.
    async fn clash_dns_query(&self, name: &str, rtype: &str) -> Result<serde_json::Value>;
    /// Flushes the built-in DNS cache.
    fn dns_flush(&self);
    /// Clears the Fake-IP pool mappings.
    fn dns_flush_fakeip(&self);
    /// Switches the active kernel routing mode (`rule`, `global`, `direct`) at runtime.
    fn set_mode(&self, mode: KernelMode);
    /// Tests delay of a single outbound or group tag.
    async fn test_outbound(
        &self,
        tag: &str,
        url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Option<u64>>;
    /// Lists configured proxy and rule providers with load status.
    fn list_providers(&self) -> Vec<ProviderInfo>;
    /// Refreshes all external proxy and rule-set providers.
    async fn refresh_providers(&self) -> Result<serde_json::Value>;
    /// Refreshes a single proxy provider by name.
    async fn refresh_proxy_provider(&self, name: &str) -> Result<()>;
    /// Refreshes a single rule provider by name.
    async fn refresh_rule_provider(&self, name: &str) -> Result<()>;
    /// Runs health checks across all proxies belonging to a proxy provider.
    async fn healthcheck_proxy_provider(
        &self,
        name: &str,
        url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<()>;
    /// Downloads and atomically reloads remote `GeoIP.mmdb` / `geosite.dat` databases.
    async fn update_geodata(&self) -> Result<serde_json::Value>;
    /// Triggers a soft runtime restart (reloading config from disk and closing active connections).
    async fn restart(&self) -> Result<()>;
    /// Returns current process memory usage snapshot.
    fn memory_info(&self) -> MemoryInfo;
    /// Returns the shared connection tracker for WebSocket streaming.
    fn tracker(&self) -> Arc<ConnTracker>;
    /// Subscribes to live kernel log entries.
    fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry>;
}

/// Shared Axum router state.
#[derive(Clone)]
pub struct ApiState {
    /// Control-plane backend.
    pub control: Arc<dyn ControlPlane>,
    /// Optional bearer token secret.
    pub secret: Option<String>,
    /// Optional static web UI directory (`external-ui`).
    pub external_ui: Option<std::path::PathBuf>,
    /// Cancellation token signaling server shutdown to active WS/streaming tasks.
    pub shutdown: tokio_util::sync::CancellationToken,
    /// Global cap on concurrent WS and HTTP NDJSON streaming responses.
    pub stream_permits: Arc<tokio::sync::Semaphore>,
}
