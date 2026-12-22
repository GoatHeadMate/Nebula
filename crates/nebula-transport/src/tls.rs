//! Pure-Rust TLS client stream wrapping using `rustls` (`ring` provider).

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use nebula_config::TlsConfig;
use nebula_core::{NebulaError, ProxyStream, Result};
use nebula_dns::build_tls_client_config;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

/// Builds a shared `rustls::ClientConfig` from [`TlsConfig`].
pub fn build_client_config(cfg: &TlsConfig) -> Result<Arc<rustls::ClientConfig>> {
    let custom_roots = if let Some(ca_path) = &cfg.ca_cert_path {
        let file = File::open(ca_path)?;
        let mut reader = BufReader::new(file);
        let mut store = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut reader) {
            let der = cert.map_err(|e| NebulaError::Tls(format!("invalid CA cert PEM: {e}")))?;
            store
                .add(der)
                .map_err(|e| NebulaError::Tls(format!("failed to add CA cert: {e}")))?;
        }
        Some(store)
    } else {
        None
    };
    let alpn = cfg.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    let client_cfg = build_tls_client_config(cfg.insecure, custom_roots, alpn)?;
    Ok(Arc::new(client_cfg))
}

/// Performs a TLS or REALITY client handshake over `stream` when `cfg.enabled` is true.
pub async fn wrap_tls(
    stream: ProxyStream,
    cfg: &TlsConfig,
    fallback_sni: &str,
) -> Result<ProxyStream> {
    if !cfg.enabled {
        return Ok(stream);
    }
    let sni = cfg.server_name.as_deref().unwrap_or(fallback_sni);
    if let Some(reality_cfg) = &cfg.reality {
        let parsed =
            crate::reality::RealityClientConfig::from_config(reality_cfg, sni.to_string())?;
        return crate::reality::connect_reality(stream, &parsed).await;
    }
    let client_cfg = build_client_config(cfg)?;
    wrap_tls_with_config(stream, client_cfg, sni).await
}

/// Performs a TLS client handshake using a prebuilt `rustls::ClientConfig`.
pub async fn wrap_tls_with_config(
    stream: ProxyStream,
    client_cfg: Arc<rustls::ClientConfig>,
    server_name: &str,
) -> Result<ProxyStream> {
    let sni = ServerName::try_from(server_name.to_string())
        .map_err(|_| NebulaError::Tls(format!("invalid TLS SNI '{server_name}'")))?;
    let connector = TlsConnector::from(client_cfg);
    let tls_stream = connector
        .connect(sni, stream)
        .await
        .map_err(|e| NebulaError::Tls(format!("TLS handshake failed: {e}")))?;
    Ok(Box::new(tls_stream))
}
