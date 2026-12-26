//! DNS upstream transport trait and pure-Rust UDP/TCP/DoT/DoH/DoQ/System implementations.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use nebula_config::{DnsUpstreamConfig, DnsUpstreamKind};
use nebula_core::{
    NebulaError, Network, Outbound, Packet, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use parking_lot::RwLock;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Callback resolving a named outbound or proxy group tag for DNS-over-proxy queries.
pub type OutboundLookupFn = Arc<dyn Fn(&str) -> Option<Arc<dyn Outbound>> + Send + Sync>;

/// Shared late-bound slot storing an [`OutboundLookupFn`].
pub type OutboundLookupSlot = Arc<RwLock<Option<OutboundLookupFn>>>;

/// Async transport capable of exchanging a raw DNS wire query for a raw DNS wire response.
#[async_trait]
pub trait DnsUpstream: Send + Sync {
    /// Configured unique tag.
    fn tag(&self) -> &str;
    /// Exchanges a wire-format DNS query packet for the wire-format reply.
    async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>>;
}

/// Returns the pure-Rust `ring` crypto provider (zero C/CMake dependencies).
#[allow(deprecated)]
pub fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Ensures the process-wide `rustls` `ring` crypto provider is installed.
#[allow(deprecated)]
pub fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Custom certificate verifier used only when a user explicitly configures `insecure = true`.
#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a pure-Rust `rustls::ClientConfig` backed by `ring`.
pub fn build_tls_client_config(
    insecure: bool,
    custom_roots: Option<RootCertStore>,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig> {
    ensure_rustls_provider();
    let mut cfg = if insecure {
        ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| NebulaError::Tls(format!("TLS protocol version error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let roots = match custom_roots {
            Some(store) => store,
            None => RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
        };
        ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| NebulaError::Tls(format!("TLS protocol version error: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    Ok(cfg)
}

/// Constructs a [`DnsUpstream`] instance from configuration.
pub fn build_upstream(
    cfg: &DnsUpstreamConfig,
    custom_roots: Option<RootCertStore>,
) -> Result<Arc<dyn DnsUpstream>> {
    build_upstream_with_dialer(cfg, custom_roots, Arc::new(RwLock::new(None)))
}

/// Constructs a [`DnsUpstream`] instance wired to a late-bound outbound lookup slot
/// so `dialer_proxy` works across TCP, UDP, DoT, and DoH upstreams.
pub fn build_upstream_with_dialer(
    cfg: &DnsUpstreamConfig,
    custom_roots: Option<RootCertStore>,
    outbounds: OutboundLookupSlot,
) -> Result<Arc<dyn DnsUpstream>> {
    let wait = Duration::from_millis(cfg.timeout_ms.max(200));
    match &cfg.kind {
        DnsUpstreamKind::Udp { address } => Ok(Arc::new(UdpUpstream {
            tag: cfg.tag.clone(),
            address: *address,
            timeout: wait,
            dialer_proxy: cfg.dialer_proxy.clone(),
            outbounds,
        })),
        DnsUpstreamKind::Tcp { address } => Ok(Arc::new(TcpUpstream {
            tag: cfg.tag.clone(),
            address: *address,
            timeout: wait,
            dialer_proxy: cfg.dialer_proxy.clone(),
            outbounds,
        })),
        DnsUpstreamKind::DoT {
            address,
            server_name,
            insecure,
        } => {
            let tls = build_tls_client_config(*insecure, custom_roots, vec![b"dot".to_vec()])?;
            Ok(Arc::new(DotUpstream {
                tag: cfg.tag.clone(),
                address: *address,
                server_name: server_name.clone(),
                tls: Arc::new(tls),
                timeout: wait,
                dialer_proxy: cfg.dialer_proxy.clone(),
                outbounds,
            }))
        }
        DnsUpstreamKind::DoH {
            url,
            server_name,
            insecure,
        } => {
            let tls = build_tls_client_config(*insecure, custom_roots, vec![b"http/1.1".to_vec()])?;
            Ok(Arc::new(DohUpstream::new_with_dialer(
                cfg.tag.clone(),
                url.clone(),
                server_name.clone(),
                Arc::new(tls),
                wait,
                cfg.dialer_proxy.clone(),
                outbounds,
            )?))
        }
        DnsUpstreamKind::DoQ {
            address,
            server_name,
            insecure,
        } => {
            let tls = build_tls_client_config(*insecure, custom_roots, vec![b"doq".to_vec()])?;
            Ok(Arc::new(DoqUpstream::new(
                cfg.tag.clone(),
                *address,
                server_name.clone(),
                tls,
                wait,
            )?))
        }
        DnsUpstreamKind::System => Ok(Arc::new(SystemUpstream::from_resolv_conf(
            cfg.tag.clone(),
            wait,
        ))),
    }
}

async fn dial_tcp_via_opt_proxy(
    addr: SocketAddr,
    dialer_proxy: Option<&str>,
    outbounds: &OutboundLookupSlot,
) -> Result<ProxyStream> {
    if let Some(tag) = dialer_proxy {
        let maybe_ob = outbounds.read().as_ref().and_then(|f| f(tag));
        if let Some(ob) = maybe_ob {
            let target = TargetAddr::from_socket_addr(addr);
            let meta = SessionMetadata::new(
                "dns",
                "dns",
                Network::Tcp,
                "127.0.0.1:0".parse().unwrap(),
                target.clone(),
            );
            return ob.dial_tcp(&target, &meta).await;
        }
    }
    Ok(Box::new(TcpStream::connect(addr).await?))
}

async fn dial_tcp_host_via_opt_proxy(
    host: &str,
    port: u16,
    dialer_proxy: Option<&str>,
    outbounds: &OutboundLookupSlot,
) -> Result<ProxyStream> {
    if let Some(tag) = dialer_proxy {
        let maybe_ob = outbounds.read().as_ref().and_then(|f| f(tag));
        if let Some(ob) = maybe_ob {
            let target = TargetAddr::from_domain(host, port);
            let meta = SessionMetadata::new(
                "dns",
                "dns",
                Network::Tcp,
                "127.0.0.1:0".parse().unwrap(),
                target.clone(),
            );
            return ob.dial_tcp(&target, &meta).await;
        }
    }
    Ok(Box::new(TcpStream::connect((host, port)).await?))
}

/// Plain UDP DNS upstream.
pub struct UdpUpstream {
    /// Upstream tag.
    pub tag: String,
    /// Remote server address.
    pub address: SocketAddr,
    /// Query timeout.
    pub timeout: Duration,
    /// Optional outbound/group tag for proxying DNS queries.
    pub dialer_proxy: Option<String>,
    /// Shared late-bound outbound lookup slot.
    pub outbounds: OutboundLookupSlot,
}

#[async_trait]
impl DnsUpstream for UdpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        if query_wire.len() < 2 {
            return Err(NebulaError::Dns("query too short".into()));
        }
        let mut outgoing = query_wire.to_vec();
        let orig_id = [outgoing[0], outgoing[1]];
        let rand_id: [u8; 2] = rand::random();
        outgoing[0] = rand_id[0];
        outgoing[1] = rand_id[1];

        if let Some(tag) = self.dialer_proxy.as_deref() {
            let maybe_ob = self.outbounds.read().as_ref().and_then(|f| f(tag));
            if let Some(ob) = maybe_ob {
                let target = TargetAddr::from_socket_addr(self.address);
                let meta = SessionMetadata::new(
                    "dns",
                    "dns",
                    Network::Udp,
                    "127.0.0.1:0".parse().unwrap(),
                    target.clone(),
                );
                let pc = ob.dial_udp(&target, &meta).await?;
                pc.send_packet(Packet {
                    src: None,
                    dst: target,
                    payload: Bytes::from(outgoing),
                })
                .await?;
                let deadline = tokio::time::Instant::now() + self.timeout;
                let res = loop {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break Err(NebulaError::Timeout(format!(
                            "UDP DNS upstream '{}' timed out",
                            self.tag
                        )));
                    }
                    match timeout(deadline - now, pc.recv_packet()).await {
                        Ok(Ok(pkt)) => {
                            let mut data = pkt.payload.to_vec();
                            if data.len() >= 2 && data[0] == rand_id[0] && data[1] == rand_id[1] {
                                data[0] = orig_id[0];
                                data[1] = orig_id[1];
                                break Ok(data);
                            }
                        }
                        Ok(Err(e)) => break Err(e),
                        Err(_) => {
                            break Err(NebulaError::Timeout(format!(
                                "UDP DNS upstream '{}' timed out",
                                self.tag
                            )));
                        }
                    }
                };
                let _ = pc.close().await;
                return res;
            }
        }

        let bind_addr: SocketAddr = match self.address.ip() {
            IpAddr::V4(v4) if v4.is_loopback() => "127.0.0.1:0".parse().unwrap(),
            IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            IpAddr::V6(v6) if v6.is_loopback() => "[::1]:0".parse().unwrap(),
            IpAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(self.address).await?;
        sock.send(&outgoing).await?;
        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(NebulaError::Timeout(format!(
                    "UDP DNS upstream '{}' timed out",
                    self.tag
                )));
            }
            let step = (deadline - now).min(Duration::from_millis(400));
            let n = match timeout(step, sock.recv(&mut buf)).await {
                Ok(res) => res?,
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(NebulaError::Timeout(format!(
                            "UDP DNS upstream '{}' timed out",
                            self.tag
                        )));
                    }
                    let _ = sock.send(&outgoing).await;
                    continue;
                }
            };
            if n >= 2 && buf[0] == rand_id[0] && buf[1] == rand_id[1] {
                buf[0] = orig_id[0];
                buf[1] = orig_id[1];
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }
}

/// Plain TCP DNS upstream using 2-byte big-endian length framing.
pub struct TcpUpstream {
    /// Upstream tag.
    pub tag: String,
    /// Remote server address.
    pub address: SocketAddr,
    /// Query timeout.
    pub timeout: Duration,
    /// Optional outbound/group tag for proxying DNS queries.
    pub dialer_proxy: Option<String>,
    /// Shared late-bound outbound lookup slot.
    pub outbounds: OutboundLookupSlot,
}

#[async_trait]
impl DnsUpstream for TcpUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let work = async {
            let mut stream =
                dial_tcp_via_opt_proxy(self.address, self.dialer_proxy.as_deref(), &self.outbounds)
                    .await?;
            exchange_len_prefixed(&mut stream, query_wire).await
        };
        timeout(self.timeout, work).await.map_err(|_| {
            NebulaError::Timeout(format!("TCP DNS upstream '{}' timed out", self.tag))
        })?
    }
}

/// DNS-over-TLS (RFC 7858) upstream.
pub struct DotUpstream {
    /// Upstream tag.
    pub tag: String,
    /// Remote server address.
    pub address: SocketAddr,
    /// TLS SNI server name.
    pub server_name: String,
    /// Shared rustls client config.
    pub tls: Arc<ClientConfig>,
    /// Query timeout.
    pub timeout: Duration,
    /// Optional outbound/group tag for proxying DNS queries.
    pub dialer_proxy: Option<String>,
    /// Shared late-bound outbound lookup slot.
    pub outbounds: OutboundLookupSlot,
}

#[async_trait]
impl DnsUpstream for DotUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let work = async {
            let tcp =
                dial_tcp_via_opt_proxy(self.address, self.dialer_proxy.as_deref(), &self.outbounds)
                    .await?;
            let connector = TlsConnector::from(Arc::clone(&self.tls));
            let sni = parse_server_name(&self.server_name)?;
            let mut tls_stream = connector
                .connect(sni, tcp)
                .await
                .map_err(|e| NebulaError::Tls(format!("DoT handshake failed: {e}")))?;
            exchange_len_prefixed(&mut tls_stream, query_wire).await
        };
        timeout(self.timeout, work).await.map_err(|_| {
            NebulaError::Timeout(format!("DoT DNS upstream '{}' timed out", self.tag))
        })?
    }
}

type DohPoolEntry = (
    hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    tokio::task::JoinHandle<()>,
);

/// DNS-over-HTTPS (RFC 8484 POST) upstream over pure-Rust `hyper` + `tokio-rustls`.
pub struct DohUpstream {
    tag: String,
    connect_host: String,
    connect_port: u16,
    authority: String,
    path_and_query: String,
    server_name: String,
    tls: Arc<ClientConfig>,
    timeout: Duration,
    dialer_proxy: Option<String>,
    outbounds: OutboundLookupSlot,
    pool: tokio::sync::Mutex<Option<DohPoolEntry>>,
}

impl DohUpstream {
    /// Creates a new DoH upstream from an HTTPS URL.
    pub fn new(
        tag: String,
        url: String,
        server_name: Option<String>,
        tls: Arc<ClientConfig>,
        timeout: Duration,
    ) -> Result<Self> {
        Self::new_with_dialer(
            tag,
            url,
            server_name,
            tls,
            timeout,
            None,
            Arc::new(RwLock::new(None)),
        )
    }

    /// Creates a new DoH upstream supporting `dialer_proxy`.
    pub fn new_with_dialer(
        tag: String,
        url: String,
        server_name: Option<String>,
        tls: Arc<ClientConfig>,
        timeout: Duration,
        dialer_proxy: Option<String>,
        outbounds: OutboundLookupSlot,
    ) -> Result<Self> {
        let uri: http::Uri = url
            .parse()
            .map_err(|e| NebulaError::Config(format!("invalid DoH URL '{url}': {e}")))?;
        if uri.scheme_str() != Some("https") {
            return Err(NebulaError::Config(format!(
                "DoH URL must use https: {url}"
            )));
        }
        let host = uri
            .host()
            .ok_or_else(|| NebulaError::Config(format!("DoH URL missing host: {url}")))?
            .to_string();
        let port = uri.port_u16().unwrap_or(443);
        let authority = uri
            .authority()
            .map(|a| a.to_string())
            .unwrap_or_else(|| host.clone());
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/dns-query".into());
        let sni = server_name.unwrap_or_else(|| host.trim_matches(['[', ']']).to_string());

        Ok(Self {
            tag,
            connect_host: host.trim_matches(['[', ']']).to_string(),
            connect_port: port,
            authority,
            path_and_query,
            server_name: sni,
            tls,
            timeout,
            dialer_proxy,
            outbounds,
            pool: tokio::sync::Mutex::new(None),
        })
    }
}

#[async_trait]
impl DnsUpstream for DohUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        const MAX_DOH_BODY_BYTES: usize = 65_535;
        let work = async {
            let mut pooled = self.pool.lock().await;
            let need_connect = match pooled.as_ref() {
                Some((s, _)) => s.is_closed(),
                None => true,
            };
            if need_connect {
                if let Some((_, old_task)) = pooled.take() {
                    old_task.abort();
                }
                let tcp = dial_tcp_host_via_opt_proxy(
                    &self.connect_host,
                    self.connect_port,
                    self.dialer_proxy.as_deref(),
                    &self.outbounds,
                )
                .await?;
                let connector = TlsConnector::from(Arc::clone(&self.tls));
                let sni = parse_server_name(&self.server_name)?;
                let tls_stream = connector
                    .connect(sni, tcp)
                    .await
                    .map_err(|e| NebulaError::Tls(format!("DoH TLS handshake failed: {e}")))?;

                let io = TokioIo::new(tls_stream);
                let (sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| NebulaError::Dns(format!("DoH HTTP handshake failed: {e}")))?;
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                *pooled = Some((sender, conn_task));
            }
            let (sender, _) = pooled.as_mut().unwrap();
            let req = Request::builder()
                .method(http::Method::POST)
                .uri(&self.path_and_query)
                .header(header::HOST, &self.authority)
                .header(header::CONTENT_TYPE, "application/dns-message")
                .header(header::ACCEPT, "application/dns-message")
                .body(Full::new(Bytes::copy_from_slice(query_wire)))
                .map_err(|e| NebulaError::Dns(format!("DoH request build failed: {e}")))?;

            let resp = match sender.send_request(req).await {
                Ok(r) => r,
                Err(_) => {
                    // Retry once on a fresh connection if the pooled keep-alive socket closed.
                    if let Some((_, old_task)) = pooled.take() {
                        old_task.abort();
                    }
                    let tcp = dial_tcp_host_via_opt_proxy(
                        &self.connect_host,
                        self.connect_port,
                        self.dialer_proxy.as_deref(),
                        &self.outbounds,
                    )
                    .await?;
                    let connector = TlsConnector::from(Arc::clone(&self.tls));
                    let sni = parse_server_name(&self.server_name)?;
                    let tls_stream = connector
                        .connect(sni, tcp)
                        .await
                        .map_err(|e| NebulaError::Tls(format!("DoH TLS handshake failed: {e}")))?;
                    let io = TokioIo::new(tls_stream);
                    let (mut new_sender, conn) = hyper::client::conn::http1::handshake(io)
                        .await
                        .map_err(|e| NebulaError::Dns(format!("DoH HTTP handshake failed: {e}")))?;
                    let conn_task = tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let req2 = Request::builder()
                        .method(http::Method::POST)
                        .uri(&self.path_and_query)
                        .header(header::HOST, &self.authority)
                        .header(header::CONTENT_TYPE, "application/dns-message")
                        .header(header::ACCEPT, "application/dns-message")
                        .body(Full::new(Bytes::copy_from_slice(query_wire)))
                        .map_err(|e| NebulaError::Dns(format!("DoH request build failed: {e}")))?;
                    let r = new_sender
                        .send_request(req2)
                        .await
                        .map_err(|e| NebulaError::Dns(format!("DoH request failed: {e}")))?;
                    *pooled = Some((new_sender, conn_task));
                    r
                }
            };
            drop(pooled);
            if !resp.status().is_success() {
                return Err(NebulaError::Dns(format!(
                    "DoH server returned HTTP {}",
                    resp.status()
                )));
            }
            let body = Limited::new(resp.into_body(), MAX_DOH_BODY_BYTES)
                .collect()
                .await
                .map_err(|e| {
                    NebulaError::Dns(format!(
                        "DoH body read failed or exceeded {MAX_DOH_BODY_BYTES} bytes: {e}"
                    ))
                })?
                .to_bytes();
            Ok(body.to_vec())
        };
        timeout(self.timeout, work).await.map_err(|_| {
            NebulaError::Timeout(format!("DoH DNS upstream '{}' timed out", self.tag))
        })?
    }
}

/// DNS-over-QUIC (RFC 9250) upstream backed by pure-Rust `quinn`.
pub struct DoqUpstream {
    tag: String,
    address: SocketAddr,
    server_name: String,
    quic_client_config: quinn::ClientConfig,
    timeout: Duration,
    conn_state: tokio::sync::Mutex<Option<(quinn::Endpoint, quinn::Connection)>>,
}

impl DoqUpstream {
    /// Creates a new DoQ upstream.
    pub fn new(
        tag: String,
        address: SocketAddr,
        server_name: String,
        tls: ClientConfig,
        timeout: Duration,
    ) -> Result<Self> {
        let quic_tls = QuicClientConfig::try_from(tls)
            .map_err(|e| NebulaError::Tls(format!("invalid DoQ TLS config: {e}")))?;
        let client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
        Ok(Self {
            tag,
            address,
            server_name,
            quic_client_config: client_config,
            timeout,
            conn_state: tokio::sync::Mutex::new(None),
        })
    }
}

#[async_trait]
impl DnsUpstream for DoqUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        if query_wire.len() < 2 {
            return Err(NebulaError::Dns("query too short".into()));
        }
        let work = async {
            let conn = {
                let mut guard = self.conn_state.lock().await;
                let need_new = match guard.as_ref() {
                    Some((_, c)) => c.close_reason().is_some(),
                    None => true,
                };
                if need_new {
                    let endpoint = match guard.as_ref() {
                        Some((ep, _)) => ep.clone(),
                        None => {
                            let bind_addr: SocketAddr = match self.address.ip() {
                                IpAddr::V4(v4) if v4.is_loopback() => "127.0.0.1:0".parse().unwrap(),
                                IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
                                IpAddr::V6(v6) if v6.is_loopback() => "[::1]:0".parse().unwrap(),
                                IpAddr::V6(_) => "[::]:0".parse().unwrap(),
                            };
                            let mut ep = quinn::Endpoint::client(bind_addr)?;
                            ep.set_default_client_config(self.quic_client_config.clone());
                            ep
                        }
                    };
                    let c = endpoint
                        .connect(self.address, &self.server_name)
                        .map_err(|e| NebulaError::Dns(format!("DoQ connect setup failed: {e}")))?
                        .await
                        .map_err(|e| NebulaError::Dns(format!("DoQ connect failed: {e}")))?;
                    *guard = Some((endpoint, c.clone()));
                    c
                } else {
                    guard.as_ref().unwrap().1.clone()
                }
            };

            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| NebulaError::Dns(format!("DoQ open_bi failed: {e}")))?;

            let orig_id = [query_wire[0], query_wire[1]];
            let mut msg = query_wire.to_vec();
            // RFC 9250 Section 4.2.1: TXID MUST be set to 0.
            msg[0] = 0;
            msg[1] = 0;
            let len_prefix = u16::try_from(msg.len())
                .map_err(|_| NebulaError::Dns("DoQ query exceeds 65535 bytes".into()))?
                .to_be_bytes();
            send.write_all(&len_prefix)
                .await
                .map_err(|e| NebulaError::Dns(format!("DoQ write len failed: {e}")))?;
            send.write_all(&msg)
                .await
                .map_err(|e| NebulaError::Dns(format!("DoQ write query failed: {e}")))?;
            send.finish()
                .map_err(|e| NebulaError::Dns(format!("DoQ finish failed: {e}")))?;

            let mut resp_len_buf = [0u8; 2];
            recv.read_exact(&mut resp_len_buf)
                .await
                .map_err(|e| NebulaError::Dns(format!("DoQ read len failed: {e}")))?;
            let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
            let mut resp = vec![0u8; resp_len];
            recv.read_exact(&mut resp)
                .await
                .map_err(|e| NebulaError::Dns(format!("DoQ read body failed: {e}")))?;
            if resp.len() >= 2 {
                resp[0] = orig_id[0];
                resp[1] = orig_id[1];
            }
            Ok(resp)
        };
        timeout(self.timeout, work).await.map_err(|_| {
            NebulaError::Timeout(format!("DoQ DNS upstream '{}' timed out", self.tag))
        })?
    }
}

/// System resolver reading `/etc/resolv.conf` with fallback to public resolvers.
pub struct SystemUpstream {
    tag: String,
    servers: Vec<SocketAddr>,
    timeout: Duration,
}

impl SystemUpstream {
    /// Parses `/etc/resolv.conf` nameservers or falls back to `1.1.1.1:53` / `8.8.8.8:53`.
    pub fn from_resolv_conf(tag: String, timeout: Duration) -> Self {
        let mut servers = Vec::new();
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("nameserver")
                    && let Ok(ip) = rest.trim().parse::<IpAddr>()
                {
                    servers.push(SocketAddr::new(ip, 53));
                }
            }
        }
        if servers.is_empty() {
            servers.push("1.1.1.1:53".parse().unwrap());
            servers.push("8.8.8.8:53".parse().unwrap());
        }
        Self {
            tag,
            servers,
            timeout,
        }
    }
}

#[async_trait]
impl DnsUpstream for SystemUpstream {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>> {
        let mut last_err = NebulaError::Dns("no system nameservers available".into());
        for &server in &self.servers {
            let upstream = UdpUpstream {
                tag: self.tag.clone(),
                address: server,
                timeout: self.timeout,
                dialer_proxy: None,
                outbounds: Arc::new(RwLock::new(None)),
            };
            match upstream.exchange(query_wire).await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

fn parse_server_name(name: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(name.to_string())
        .map_err(|_| NebulaError::Tls(format!("invalid TLS server name: {name}")))
}

async fn exchange_len_prefixed<S>(stream: &mut S, query_wire: &[u8]) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let len = u16::try_from(query_wire.len())
        .map_err(|_| NebulaError::Dns("DNS TCP query exceeds 65535 bytes".into()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query_wire).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}
