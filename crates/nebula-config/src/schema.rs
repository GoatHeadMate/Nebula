//! Complete strongly-typed configuration schema covering all Nebula phases.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use ipnet::{Ipv4Net, Ipv6Net};
use nebula_core::{ResolveStrategy, SniffProtocol};
use serde::{Deserialize, Serialize};

use crate::rule::RuleConfig;

/// Root Nebula configuration document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NebulaConfig {
    /// Global kernel runtime behavior.
    pub kernel: KernelConfig,
    /// Structured logging settings.
    pub logging: LogConfig,
    /// Control API server settings.
    pub api: ApiConfig,
    /// Built-in DNS engine and Fake-IP settings.
    pub dns: DnsConfig,
    /// Protocol sniffer settings.
    pub sniffer: SnifferConfig,
    /// Inbound listener definitions.
    pub inbounds: Vec<InboundConfig>,
    /// Outbound protocol endpoints.
    pub outbounds: Vec<OutboundConfig>,
    /// Proxy selection and balancing groups.
    pub groups: Vec<GroupConfig>,
    /// External proxy and rule-set providers.
    pub providers: ProvidersConfig,
    /// Primary ordered routing rules.
    pub rules: Vec<RuleConfig>,
    /// Named sub-rule chains referenced via `RuleAction::SubRule`.
    pub sub_rules: HashMap<String, Vec<RuleConfig>>,
}

/// Top-level routing operation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelMode {
    /// Evaluate routing rules normally.
    #[default]
    Rule,
    /// Route all traffic through `kernel.default_outbound`.
    Global,
    /// Bypass all proxies and connect directly.
    Direct,
}

/// Policy for resolving local OS processes via `/proc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindProcessMode {
    /// Always attempt local process lookup.
    Always,
    /// Only look up process when rules require it.
    #[default]
    Strict,
    /// Disable local process lookup completely.
    Off,
}

/// Global kernel settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KernelConfig {
    /// Active routing mode.
    pub mode: KernelMode,
    /// Enable IPv6 handling.
    pub ipv6: bool,
    /// Enable concurrent multi-IP TCP racing.
    pub tcp_concurrent: bool,
    /// Measure unified RTT delay excluding handshake overhead.
    pub unified_delay: bool,
    /// Soft maximum concurrent connections.
    pub max_connections: usize,
    /// Default connection idle timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Process lookup mode.
    pub find_process_mode: FindProcessMode,
    /// Directory containing GeoIP/GeoSite databases.
    pub geodata_dir: Option<PathBuf>,
    /// Default outbound or group tag for `global` mode and fallback.
    pub default_outbound: Option<String>,
    /// Optional JSON file path persisting manual selector group choices across restarts/reloads.
    pub store_selected: Option<PathBuf>,
    /// Working/home directory (set via `-d`).
    pub home_dir: Option<PathBuf>,
    /// Allow connections from non-loopback LAN addresses.
    pub allow_lan: bool,
    /// Bind address used for Mihomo-style port listeners (`*` or IP).
    pub bind_address: String,
    /// Use GeoData `.dat` mode instead of MMDB.
    pub geodata_mode: bool,
    /// Default outbound network interface name.
    pub interface_name: Option<String>,
    /// Default Linux routing mark.
    pub routing_mark: Option<u32>,
    /// Allowed LAN client CIDRs when `allow_lan = true`.
    pub lan_allowed_ips: Vec<ipnet::IpNet>,
    /// Disallowed LAN client CIDRs when `allow_lan = true`.
    pub lan_disallowed_ips: Vec<ipnet::IpNet>,
    /// Client IP prefixes exempted from inbound authentication.
    pub skip_auth_prefixes: Vec<ipnet::IpNet>,
    /// Global inbound authentication credentials (Mihomo `authentication`).
    pub authentication: Vec<UserCredential>,
    /// Remote GeoIP/GeoSite auto-update configuration.
    #[serde(default)]
    pub geodata: GeoDataConfig,
}

/// Remote `GeoIP.mmdb` / `geosite.dat` automatic update settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoDataConfig {
    /// Periodically download and atomically swap GeoIP/GeoSite databases.
    pub auto_update: bool,
    /// Update interval in hours (minimum 1).
    pub update_interval_hours: u64,
    /// Remote GeoIP MMDB download URL.
    pub geoip_url: String,
    /// Remote GeoSite `.dat` download URL.
    pub geosite_url: String,
    /// Per-file HTTP download timeout in seconds.
    pub timeout_secs: u64,
}

impl Default for GeoDataConfig {
    fn default() -> Self {
        Self {
            auto_update: false,
            update_interval_hours: 24,
            geoip_url:
                "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/country.mmdb"
                    .into(),
            geosite_url:
                "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geosite.dat"
                    .into(),
            timeout_secs: 60,
        }
    }
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            mode: KernelMode::Rule,
            ipv6: true,
            tcp_concurrent: true,
            unified_delay: true,
            max_connections: 16_384,
            idle_timeout_secs: 300,
            find_process_mode: FindProcessMode::Strict,
            geodata_dir: None,
            default_outbound: None,
            store_selected: None,
            home_dir: None,
            allow_lan: false,
            bind_address: "127.0.0.1".into(),
            geodata_mode: false,
            interface_name: None,
            routing_mark: None,
            lan_allowed_ips: Vec::new(),
            lan_disallowed_ips: Vec::new(),
            skip_auth_prefixes: Vec::new(),
            authentication: Vec::new(),
            geodata: GeoDataConfig::default(),
        }
    }
}

/// Log formatting mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-readable formatted logs.
    #[default]
    Pretty,
    /// Structured JSON lines.
    Json,
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    /// Minimum log level (`trace`, `debug`, `info`, `warn`, `error`).
    pub level: String,
    /// Output log format.
    pub format: LogFormat,
    /// In-memory ring buffer size for API log streaming.
    pub ring_buffer_size: usize,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: LogFormat::Pretty,
            ring_buffer_size: 1024,
        }
    }
}

/// Control API server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// Enable the REST + WebSocket control API.
    pub enabled: bool,
    /// Listen address.
    pub listen: SocketAddr,
    /// Optional bearer token secret.
    pub secret: Option<String>,
    /// Allowed CORS origins.
    pub cors_origins: Vec<String>,
    /// Enable WebSocket streaming endpoints.
    pub enable_ws: bool,
    /// Enable Mihomo/Clash-compatible REST+WS adapter routes (MetaCubeXD / Yacd / Zashboard).
    #[serde(default = "default_true")]
    pub clash_compat: bool,
    /// Optional Unix domain socket path for IPC (`external-controller-unix`).
    pub unix_socket: Option<PathBuf>,
    /// Optional Windows named pipe path for IPC (`external-controller-pipe`).
    pub named_pipe: Option<String>,
    /// Optional static web dashboard directory (`external-ui`).
    pub external_ui: Option<PathBuf>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:9090".parse().unwrap(),
            secret: None,
            cors_origins: vec!["*".into()],
            enable_ws: true,
            clash_compat: true,
            unix_socket: None,
            named_pipe: None,
            external_ui: None,
        }
    }
}

/// Built-in DNS server and resolver configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// Enable the built-in DNS server.
    pub enabled: bool,
    /// Optional bind socket address for the DNS listener.
    pub listen: Option<SocketAddr>,
    /// Also listen on TCP for DNS queries.
    pub enable_tcp: bool,
    /// Default IP family resolution strategy.
    pub strategy: ResolveStrategy,
    /// Maximum cached entries.
    pub cache_size: usize,
    /// Minimum TTL clamp in seconds.
    pub min_ttl: u32,
    /// Maximum TTL clamp in seconds.
    pub max_ttl: u32,
    /// Stale-while-revalidate window in seconds after expiry.
    pub stale_while_revalidate_secs: u64,
    /// Static domain -> IP overrides.
    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// Configured upstream DNS resolvers.
    pub upstreams: Vec<DnsUpstreamConfig>,
    /// Upstream tags queried by default.
    pub default_upstreams: Vec<String>,
    /// Fallback upstream tags used when `fallback_filter` triggers.
    pub fallback_upstreams: Vec<String>,
    /// Optional filter determining when fallback upstreams are consulted.
    pub fallback_filter: Option<DnsFallbackFilter>,
    /// Domain-based upstream policy overrides.
    pub policies: Vec<DnsPolicyRule>,
    /// Fake-IP allocator settings.
    pub fake_ip: FakeIpConfig,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: Some("127.0.0.1:1053".parse().unwrap()),
            enable_tcp: true,
            strategy: ResolveStrategy::PreferIpv4,
            cache_size: 4096,
            min_ttl: 30,
            max_ttl: 3600,
            stale_while_revalidate_secs: 60,
            hosts: HashMap::new(),
            upstreams: Vec::new(),
            default_upstreams: Vec::new(),
            fallback_upstreams: Vec::new(),
            fallback_filter: None,
            policies: Vec::new(),
            fake_ip: FakeIpConfig::default(),
        }
    }
}

/// Definition of a single DNS upstream resolver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsUpstreamConfig {
    /// Unique tag identifying this upstream.
    pub tag: String,
    /// Protocol-specific upstream transport.
    #[serde(flatten)]
    pub kind: DnsUpstreamKind,
    /// Optional proxy outbound tag used to reach this upstream.
    #[serde(default)]
    pub dialer_proxy: Option<String>,
    /// Query timeout in milliseconds.
    #[serde(default = "default_dns_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_dns_timeout_ms() -> u64 {
    3000
}

/// Supported DNS upstream transports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DnsUpstreamKind {
    /// Plain UDP DNS.
    Udp {
        /// Server `ip:port`.
        address: SocketAddr,
    },
    /// Plain TCP DNS (2-byte length prefix).
    Tcp {
        /// Server `ip:port`.
        address: SocketAddr,
    },
    /// DNS-over-TLS (RFC 7858).
    #[serde(rename = "dot")]
    DoT {
        /// Server `ip:port`.
        address: SocketAddr,
        /// TLS server name (SNI).
        server_name: String,
        /// Skip TLS certificate verification.
        #[serde(default)]
        insecure: bool,
    },
    /// DNS-over-HTTPS (RFC 8484).
    #[serde(rename = "doh")]
    DoH {
        /// Full HTTPS endpoint URL.
        url: String,
        /// Optional TLS SNI override.
        #[serde(default)]
        server_name: Option<String>,
        /// Skip TLS certificate verification.
        #[serde(default)]
        insecure: bool,
    },
    /// DNS-over-QUIC (RFC 9250).
    #[serde(rename = "doq")]
    DoQ {
        /// Server `ip:port`.
        address: SocketAddr,
        /// TLS server name (SNI).
        server_name: String,
        /// Skip TLS certificate verification.
        #[serde(default)]
        insecure: bool,
    },
    /// Local OS system resolver (`/etc/resolv.conf`).
    System,
}

/// Filter controlling when DNS fallback upstreams are consulted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsFallbackFilter {
    /// Expected GeoIP countries considered trusted (e.g. `["CN"]`).
    pub geoip_countries: Vec<String>,
    /// IPv4/IPv6 CIDR blocks that trigger fallback if returned by default upstreams.
    pub ip_cidrs: Vec<ipnet::IpNet>,
    /// Domains that should always consult fallback upstreams.
    pub domains: Vec<String>,
}

/// Policy rule mapping domain patterns to specific DNS upstream tags.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsPolicyRule {
    /// Domain patterns (exact, `.suffix`, or `*.suffix`).
    pub domains: Vec<String>,
    /// Target upstream tags for matching queries.
    pub upstreams: Vec<String>,
}

/// Fake-IP allocator configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FakeIpConfig {
    /// Enable Fake-IP allocation for DNS queries.
    pub enabled: bool,
    /// IPv4 CIDR pool (must have prefix length `<= 28`).
    pub ipv4_cidr: Ipv4Net,
    /// Optional IPv6 CIDR pool (must have prefix length `<= 120`).
    pub ipv6_cidr: Option<Ipv6Net>,
    /// Maximum active entries before LRU eviction and IP recycling.
    pub pool_size: usize,
    /// Domain patterns excluded from Fake-IP allocation.
    pub skip_domains: Vec<String>,
    /// Optional JSON file path for persisting Fake-IP mappings across restarts.
    pub persistence_path: Option<PathBuf>,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_cidr: "198.18.0.0/15".parse().unwrap(),
            ipv6_cidr: Some("fc00::/18".parse().unwrap()),
            pool_size: 65_536,
            skip_domains: vec!["localhost".into(), "*.local".into(), "*.lan".into()],
            persistence_path: None,
        }
    }
}

/// Protocol sniffer configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SnifferConfig {
    /// Enable traffic sniffing.
    pub enabled: bool,
    /// Override destination domain with sniffed hostname.
    pub override_destination: bool,
    /// Sniff connections targeting pure IP literals.
    pub parse_pure_ip: bool,
    /// Timeout waiting for initial client bytes in milliseconds.
    pub timeout_ms: u64,
    /// Enabled protocols.
    pub protocols: Vec<SniffProtocol>,
    /// Domain patterns forced to sniff even if otherwise skipped.
    pub force_domains: Vec<String>,
    /// Domain patterns skipped from sniffing override.
    pub skip_domains: Vec<String>,
    /// Destination ports excluded from sniffing.
    pub skip_ports: Vec<u16>,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            override_destination: true,
            parse_pure_ip: true,
            timeout_ms: 300,
            protocols: vec![SniffProtocol::Tls, SniffProtocol::Http, SniffProtocol::Quic],
            force_domains: Vec::new(),
            skip_domains: Vec::new(),
            skip_ports: Vec::new(),
        }
    }
}

/// Inbound listener configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundConfig {
    /// Unique tag for this inbound.
    pub tag: String,
    /// Protocol-specific inbound settings.
    #[serde(flatten)]
    pub kind: InboundKind,
}

/// Supported inbound listener types.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InboundKind {
    /// Combined HTTP + SOCKS5 mixed proxy listener.
    Mixed {
        /// Listen socket address.
        listen: SocketAddr,
        /// Optional username/password auth pairs.
        #[serde(default)]
        users: Vec<UserCredential>,
        /// Enable UDP associate support.
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// SOCKS5 proxy listener.
    Socks5 {
        /// Listen socket address.
        listen: SocketAddr,
        /// Optional authentication users.
        #[serde(default)]
        users: Vec<UserCredential>,
        /// Enable UDP associate support.
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// HTTP/HTTPS CONNECT proxy listener.
    Http {
        /// Listen socket address.
        listen: SocketAddr,
        /// Optional authentication users.
        #[serde(default)]
        users: Vec<UserCredential>,
    },
    /// Dedicated DNS listener.
    Dns {
        /// Listen socket address.
        listen: SocketAddr,
        /// Enable TCP DNS listener.
        #[serde(default = "default_true")]
        enable_tcp: bool,
    },
    /// Fixed destination tunnel/port-forward listener.
    Tunnel {
        /// Listen socket address.
        listen: SocketAddr,
        /// Fixed target host:port.
        target: String,
        /// Forward TCP, UDP, or both.
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// Linux TProxy transparent proxy inbound.
    Tproxy {
        /// Listen socket address.
        listen: SocketAddr,
        /// Enable UDP TProxy.
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// Linux REDIRECT transparent proxy inbound.
    Redirect {
        /// Listen socket address.
        listen: SocketAddr,
    },
    /// Linux TUN virtual network device inbound.
    Tun {
        /// Interface name (e.g., `nebula0`).
        #[serde(default = "default_tun_name")]
        interface_name: String,
        /// IPv4 interface address/prefix.
        #[serde(default = "default_tun_ipv4")]
        ipv4_cidr: Ipv4Net,
        /// Optional IPv6 interface address/prefix.
        #[serde(default)]
        ipv6_cidr: Option<Ipv6Net>,
        /// Interface MTU.
        #[serde(default = "default_mtu")]
        mtu: u16,
        /// Install automatic system routes.
        #[serde(default)]
        auto_route: bool,
        /// Enable strict routing rules.
        #[serde(default)]
        strict_route: bool,
        /// TUN stack metadata (`system`, `gvisor`, `mixed`).
        #[serde(default = "default_tun_stack")]
        stack: String,
        /// DNS hijack rules (e.g. `any:53`).
        #[serde(default)]
        dns_hijack: Vec<String>,
        /// Automatically detect default egress interface.
        #[serde(default)]
        auto_detect_interface: bool,
        /// Excluded CIDRs from auto_route.
        #[serde(default)]
        route_exclude_address: Vec<ipnet::IpNet>,
    },
}

fn default_tun_stack() -> String {
    "system".into()
}

/// Basic username/password credential pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserCredential {
    /// Username.
    pub username: String,
    /// Password.
    pub password: String,
}

fn default_true() -> bool {
    true
}

fn default_tun_name() -> String {
    "nebula0".into()
}

fn default_tun_ipv4() -> Ipv4Net {
    "198.19.0.1/30".parse().unwrap()
}

fn default_mtu() -> u16 {
    1500
}

/// Shared TLS client configuration for transports and outbounds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// Enable TLS encryption.
    pub enabled: bool,
    /// Server name indication (SNI).
    pub server_name: Option<String>,
    /// Skip certificate verification.
    pub insecure: bool,
    /// ALPN protocol list.
    pub alpn: Vec<String>,
    /// Optional path to a custom CA PEM file.
    pub ca_cert_path: Option<PathBuf>,
    /// Optional REALITY configuration.
    pub reality: Option<RealityConfig>,
}

/// REALITY handshake parameters (pure-Rust X25519 TLS 1.3 camouflage).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealityConfig {
    /// Server X25519 public key (base64url).
    pub public_key: String,
    /// Short ID hex string.
    #[serde(default)]
    pub short_id: String,
}

/// Stream transport configuration layered underneath proxy protocols.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransportConfig {
    /// Raw TCP stream.
    #[default]
    Tcp,
    /// WebSocket transport.
    Ws {
        /// Request path.
        #[serde(default = "default_ws_path")]
        path: String,
        /// Optional HTTP headers.
        #[serde(default)]
        headers: HashMap<String, String>,
        /// Maximum early data bytes (`max-early-data`).
        #[serde(default)]
        max_early_data: usize,
        /// Header name carrying early data (`early-data-header-name`, e.g. `Sec-WebSocket-Protocol`).
        #[serde(default)]
        early_data_header_name: Option<String>,
    },
    /// gRPC HTTP/2 framing transport.
    Grpc {
        /// gRPC service name.
        service_name: String,
    },
    /// HTTPUpgrade transport.
    HttpUpgrade {
        /// Request path.
        #[serde(default = "default_ws_path")]
        path: String,
        /// Optional Host header override.
        #[serde(default)]
        host: Option<String>,
    },
}

fn default_ws_path() -> String {
    "/".into()
}

/// Stream multiplexing configuration (`sing-mux` / `smux`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MuxConfig {
    /// Enable stream multiplexing over this outbound.
    pub enabled: bool,
    /// Multiplexing protocol (`"smux"`).
    pub protocol: String,
    /// Maximum number of pooled underlying multiplexed connections.
    pub max_connections: usize,
    /// Target minimum streams before opening additional connections.
    pub min_streams: usize,
    /// Maximum concurrent logical streams per underlying connection (`0` = unlimited).
    pub max_streams: usize,
    /// Enable padding flag negotiation.
    pub padding: bool,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: "smux".into(),
            max_connections: 4,
            min_streams: 4,
            max_streams: 0,
            padding: false,
        }
    }
}

/// Common socket/dialer options shared by outbounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundCommon {
    /// Upstream proxy/group tag to tunnel this outbound through.
    pub dialer_proxy: Option<String>,
    /// Bind outgoing sockets to a specific interface name.
    pub interface: Option<String>,
    /// Linux `SO_MARK` routing mark.
    pub routing_mark: Option<u32>,
    /// Enable UDP relay on this outbound.
    pub udp: bool,
    /// Optional `sing-mux` / `smux` multiplexing wrapper settings.
    pub mux: Option<MuxConfig>,
}

impl Default for OutboundCommon {
    fn default() -> Self {
        Self {
            dialer_proxy: None,
            interface: None,
            routing_mark: None,
            udp: true,
            mux: None,
        }
    }
}

/// Outbound endpoint configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    /// Unique tag for this outbound (shares namespace with proxy groups).
    pub tag: String,
    /// Shared dialer options.
    #[serde(flatten)]
    pub common: OutboundCommon,
    /// Protocol-specific configuration.
    #[serde(flatten)]
    pub kind: OutboundKind,
}

/// Supported outbound protocol configurations across all Nebula phases.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutboundKind {
    /// Direct socket connection.
    Direct,
    /// Reject connection immediately.
    Reject,
    /// Silently drop connection/packets (useful for QUIC/HTTP3 blocking).
    RejectDrop,
    /// Route to built-in DNS engine.
    Dns,
    /// SOCKS5 upstream proxy.
    Socks5 {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Optional username.
        #[serde(default)]
        username: Option<String>,
        /// Optional password.
        #[serde(default)]
        password: Option<String>,
        /// Optional TLS settings.
        #[serde(default)]
        tls: TlsConfig,
    },
    /// HTTP CONNECT upstream proxy.
    Http {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Optional username.
        #[serde(default)]
        username: Option<String>,
        /// Optional password.
        #[serde(default)]
        password: Option<String>,
        /// Optional TLS settings.
        #[serde(default)]
        tls: TlsConfig,
    },
    /// Shadowsocks (AEAD and SS-2022).
    Shadowsocks {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Cipher method (e.g., `aes-256-gcm`, `2022-blake3-aes-128-gcm`).
        method: String,
        /// Pre-shared password or base64 key.
        password: String,
    },
    /// Trojan over TLS/transport.
    Trojan {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Shared password.
        password: String,
        /// TLS settings.
        #[serde(default)]
        tls: TlsConfig,
        /// Underlying transport settings.
        #[serde(default)]
        transport: TransportConfig,
    },
    /// VMess AEAD protocol.
    Vmess {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Client UUID.
        uuid: String,
        /// Cipher (`auto`, `aes-128-gcm`, `chacha20-poly1305`).
        #[serde(default = "default_vmess_cipher")]
        cipher: String,
        /// TLS settings.
        #[serde(default)]
        tls: TlsConfig,
        /// Underlying transport settings.
        #[serde(default)]
        transport: TransportConfig,
    },
    /// VLESS protocol (supports XTLS-Vision and REALITY).
    Vless {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Client UUID.
        uuid: String,
        /// Optional flow control (e.g., `xtls-rprx-vision`).
        #[serde(default)]
        flow: Option<String>,
        /// TLS/REALITY settings.
        #[serde(default)]
        tls: TlsConfig,
        /// Underlying transport settings.
        #[serde(default)]
        transport: TransportConfig,
    },
    /// Hysteria2 QUIC-based protocol.
    Hysteria2 {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Authentication password.
        password: String,
        /// Upload bandwidth target in Mbps.
        #[serde(default)]
        up_mbps: Option<u32>,
        /// Download bandwidth target in Mbps.
        #[serde(default)]
        down_mbps: Option<u32>,
        /// Optional Salamander obfuscation password.
        #[serde(default)]
        obfs_password: Option<String>,
        /// TLS settings.
        #[serde(default)]
        tls: TlsConfig,
    },
    /// TUIC v5 QUIC-based protocol.
    Tuic {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Client UUID.
        uuid: String,
        /// Authentication password.
        password: String,
        /// UDP relay mode (`native` or `quic`).
        #[serde(default = "default_tuic_udp_mode")]
        udp_relay_mode: String,
        /// Congestion control algorithm (`bbr`, `cubic`, `new_reno`).
        #[serde(default = "default_cc")]
        congestion_control: String,
        /// Enable 0-RTT handshake.
        #[serde(default)]
        reduce_rtt: bool,
        /// TLS settings.
        #[serde(default)]
        tls: TlsConfig,
    },
    /// Pure-Rust WireGuard userspace outbound.
    WireGuard {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Client private key (base64).
        private_key: String,
        /// Peer public key (base64).
        public_key: String,
        /// Optional pre-shared key (base64).
        #[serde(default)]
        preshared_key: Option<String>,
        /// Assigned tunnel IP addresses.
        #[serde(default)]
        addresses: Vec<ipnet::IpNet>,
        /// Optional MTU.
        #[serde(default = "default_wg_mtu")]
        mtu: u16,
        /// Optional reserved 3-byte client identifier.
        #[serde(default)]
        reserved: [u8; 3],
    },
    /// SSH tunnel outbound.
    Ssh {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Username.
        user: String,
        /// Optional password.
        #[serde(default)]
        password: Option<String>,
        /// Optional private key path.
        #[serde(default)]
        private_key_path: Option<PathBuf>,
    },
    /// AnyTLS multiplexed padded TLS outbound.
    #[serde(rename = "anytls")]
    AnyTls {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Shared password (hashed with SHA-256 on wire).
        password: String,
        /// Interval in seconds to check idle pooled sessions.
        #[serde(default = "default_anytls_idle_check")]
        idle_session_check_interval_secs: u64,
        /// Idle session timeout in seconds.
        #[serde(default = "default_anytls_idle_timeout")]
        idle_session_timeout_secs: u64,
        /// Minimum idle pooled sessions to keep warm.
        #[serde(default)]
        min_idle_session: usize,
        /// TLS settings.
        #[serde(default)]
        tls: TlsConfig,
    },
    /// Snell v4 encrypted proxy outbound (Argon2id + ChaCha20-Poly1305 + optional simple-obfs).
    Snell {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Pre-shared key.
        psk: String,
        /// Snell protocol version (default `4`).
        #[serde(default = "default_snell_version")]
        version: u8,
        /// Optional obfuscation mode (`"http"`).
        #[serde(default)]
        obfs_mode: Option<String>,
        /// Optional obfuscation `Host` header.
        #[serde(default)]
        obfs_host: Option<String>,
    },
    /// Mieru v3 encrypted TCP/UDP multiplexed outbound.
    Mieru {
        /// Server hostname or IP.
        server: String,
        /// Server port.
        port: u16,
        /// Optional port range (`"start-end"`).
        #[serde(default)]
        port_range: Option<String>,
        /// Account username.
        username: String,
        /// Account password.
        password: String,
        /// Transport protocol (`"TCP"` or `"UDP"`).
        #[serde(default = "default_mieru_transport")]
        transport: String,
        /// Multiplexing profile (`"MULTIPLEXING_OFF"`, `"MULTIPLEXING_LOW"`, `"MULTIPLEXING_MIDDLE"`, `"MULTIPLEXING_HIGH"`).
        #[serde(default = "default_mieru_mux")]
        multiplexing: String,
    },
}

fn default_snell_version() -> u8 {
    4
}

fn default_mieru_transport() -> String {
    "TCP".into()
}

fn default_mieru_mux() -> String {
    "MULTIPLEXING_LOW".into()
}

fn default_anytls_idle_check() -> u64 {
    30
}

fn default_anytls_idle_timeout() -> u64 {
    30
}

fn default_vmess_cipher() -> String {
    "auto".into()
}

fn default_tuic_udp_mode() -> String {
    "native".into()
}

fn default_cc() -> String {
    "bbr".into()
}

fn default_wg_mtu() -> u16 {
    1420
}

/// Proxy group configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupConfig {
    /// Unique group tag (shares namespace with outbounds).
    pub tag: String,
    /// Group selection strategy.
    #[serde(flatten)]
    pub kind: GroupKind,
    /// Member outbound or group tags.
    #[serde(default)]
    pub members: Vec<String>,
    /// Optional proxy provider tags supplying members.
    #[serde(default)]
    pub providers: Vec<String>,
    /// Optional regex filtering members sourced from providers.
    #[serde(default)]
    pub filter_regex: Option<String>,
    /// Optional regex excluding members sourced from providers (`exclude-filter`).
    #[serde(default)]
    pub exclude_filter: Option<String>,
    /// Hide group in Clash UI dashboards (`hidden`).
    #[serde(default)]
    pub hidden: bool,
    /// Optional icon URL for Clash UI dashboards (`icon`).
    #[serde(default)]
    pub icon: Option<String>,
    /// Expected HTTP status code range for health probes (e.g. `"204"` or `"200/301"`).
    #[serde(default)]
    pub expected_status: Option<String>,
    /// Defer periodic health checks until group is used (`lazy`).
    #[serde(default)]
    pub lazy: bool,
    /// Disable UDP relay through this group (`disable-udp`).
    #[serde(default)]
    pub disable_udp: bool,
}

/// Load-balancing hash strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    /// Rotate across members sequentially.
    #[default]
    RoundRobin,
    /// Sticky hash based on destination host.
    ConsistentHash,
}

/// Supported proxy group strategies.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GroupKind {
    /// Manually selectable group.
    Selector {
        /// Default selected member.
        #[serde(default)]
        default: Option<String>,
    },
    /// Automatically selects lowest-latency healthy member.
    UrlTest {
        /// Health-check URL.
        #[serde(default = "default_health_url")]
        url: String,
        /// Check interval in seconds.
        #[serde(default = "default_health_interval")]
        interval_secs: u64,
        /// Hysteresis tolerance in milliseconds.
        #[serde(default = "default_tolerance_ms")]
        tolerance_ms: u64,
    },
    /// Selects first healthy member in order.
    Fallback {
        /// Health-check URL.
        #[serde(default = "default_health_url")]
        url: String,
        /// Check interval in seconds.
        #[serde(default = "default_health_interval")]
        interval_secs: u64,
    },
    /// Distributes connections across healthy members.
    LoadBalance {
        /// Balancing algorithm.
        #[serde(default)]
        strategy: LoadBalanceStrategy,
        /// Health-check URL.
        #[serde(default = "default_health_url")]
        url: String,
        /// Check interval in seconds.
        #[serde(default = "default_health_interval")]
        interval_secs: u64,
    },
}

fn default_health_url() -> String {
    "https://www.gstatic.com/generate_204".into()
}

fn default_health_interval() -> u64 {
    300
}

fn default_tolerance_ms() -> u64 {
    50
}

/// External providers section.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProvidersConfig {
    /// Proxy subscription providers.
    pub proxies: Vec<ProxyProviderConfig>,
    /// External rule-set providers.
    pub rules: Vec<RuleProviderConfig>,
}

/// External proxy subscription provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProviderConfig {
    /// Unique provider tag.
    pub tag: String,
    /// HTTP URL or local file path.
    pub source: String,
    /// Local cache file path.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Refresh interval in seconds.
    #[serde(default = "default_provider_interval")]
    pub interval_secs: u64,
    /// Optional regex filter applied to fetched proxies (`filter`).
    #[serde(default)]
    pub filter: Option<String>,
    /// Optional exclude regex filter applied to fetched proxies (`exclude-filter`).
    #[serde(default)]
    pub exclude_filter: Option<String>,
    /// Skip TLS certificate verification when fetching.
    #[serde(default)]
    pub insecure_tls: bool,
}

/// Format of an external rule-set provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSetFormat {
    /// Compact Nebula binary rule-set (`.nrs`).
    Nrs,
    /// Plain text ruleset.
    #[default]
    Text,
    /// Clash YAML `payload:` rule-set.
    Yaml,
}

/// Behavior/kind of an external rule-set provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSetBehavior {
    /// Domain rules.
    Domain,
    /// IP CIDR rules.
    IpCidr,
    /// Combined domain and IP CIDR rules.
    #[default]
    Mixed,
}

/// External rule-set provider definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleProviderConfig {
    /// Unique rule-set tag.
    pub tag: String,
    /// Format (`nrs`, `text`, or `yaml`).
    #[serde(default)]
    pub format: RuleSetFormat,
    /// Rule content kind.
    #[serde(default)]
    pub behavior: RuleSetBehavior,
    /// HTTP URL or local file path.
    pub source: String,
    /// Optional local cache path.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Refresh interval in seconds.
    #[serde(default = "default_provider_interval")]
    pub interval_secs: u64,
    /// Optional regex filter (`filter`).
    #[serde(default)]
    pub filter: Option<String>,
    /// Optional exclude regex filter (`exclude-filter`).
    #[serde(default)]
    pub exclude_filter: Option<String>,
    /// Skip TLS certificate verification when fetching.
    #[serde(default)]
    pub insecure_tls: bool,
}

fn default_provider_interval() -> u64 {
    3600
}
