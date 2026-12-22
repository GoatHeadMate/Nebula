//! Decoupled control-plane trait and DTOs consumed by the Axum API server.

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

/// Outbound summary entry returned by `GET /v1/outbounds`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundInfo {
    /// Unique tag.
    pub tag: String,
    /// Protocol kind.
    pub kind: String,
    /// Whether UDP relay is supported.
    pub supports_udp: bool,
}

/// Proxy group summary entry returned by `GET /v1/groups`.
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
}

/// Structured log event streamed over `GET /v1/ws/logs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
    /// Log level string.
    pub level: String,
    /// Module target.
    pub target: String,
    /// Human-readable message.
    pub message: String,
}

/// Rule listing entry returned by `GET /v1/rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSummary {
    /// Rule index in main table.
    pub index: usize,
    /// Matcher description.
    pub matcher: String,
    /// Action description.
    pub action: String,
    /// Whether DNS resolution is skipped.
    pub no_resolve: bool,
}

/// Decoupled control-plane interface implemented by `nebula-runtime::NebulaKernel`.
#[async_trait]
pub trait ControlPlane: Send + Sync {
    /// Returns high-level kernel status and traffic totals.
    fn info(&self) -> KernelInfo;
    /// Serializes the active configuration as JSON.
    fn config_json(&self) -> serde_json::Value;
    /// Validates raw configuration text without mutating runtime state.
    fn validate_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>>;
    /// Atomically reloads configuration from raw text.
    async fn reload_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>>;
    /// Lists registered outbounds.
    fn list_outbounds(&self) -> Vec<OutboundInfo>;
    /// Lists proxy groups and their state.
    fn list_groups(&self) -> Vec<GroupInfo>;
    /// Manually selects a member in a selector group.
    fn select_group(&self, name: &str, member: &str) -> Result<()>;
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
    /// Flushes the built-in DNS cache.
    fn dns_flush(&self);
    /// Refreshes external proxy and rule-set providers.
    async fn refresh_providers(&self) -> Result<serde_json::Value>;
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
}
