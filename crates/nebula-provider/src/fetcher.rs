//! ETag-aware HTTP/HTTPS and local-file provider fetcher with atomic disk cache fallback.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use nebula_config::{
    OutboundConfig, ProxyProviderConfig, RuleProviderConfig, RuleSetBehavior, RuleSetFormat,
};
use nebula_core::{NebulaError, Result};
use nebula_dns::build_tls_client_config;
use nebula_router::{CompiledRuleSet, RuleSetKind, decode_nrs, parse_text_ruleset};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::parser::parse_proxy_subscription;

/// Fetch result indicating whether fresh data arrived, HTTP 304 kept cache, or offline fallback ran.
#[derive(Debug, Clone)]
pub struct FetchedContent {
    /// Raw bytes loaded.
    pub bytes: Vec<u8>,
    /// ETag returned by remote server, if any.
    pub etag: Option<String>,
    /// Parsed `subscription-userinfo` HTTP header, if present.
    pub subscription_info: Option<serde_json::Value>,
    /// Whether bytes came from cache due to `304 Not Modified`.
    pub not_modified: bool,
}

/// Fetches remote HTTP/HTTPS resources with `If-None-Match` ETag support and local disk cache.
pub async fn fetch_source(
    source: &str,
    cache_path: Option<&Path>,
    etag: Option<&str>,
    insecure_tls: bool,
    wait: Duration,
) -> Result<FetchedContent> {
    if !source.starts_with("http://") && !source.starts_with("https://") {
        let path = Path::new(source);
        let bytes = std::fs::read(path)?;
        return Ok(FetchedContent {
            bytes,
            etag: None,
            subscription_info: None,
            not_modified: false,
        });
    }

    let sidecar_etag = etag.map(String::from).or_else(|| {
        cache_path
            .map(etag_sidecar_path)
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    match timeout(wait, http_get_with_meta(source, sidecar_etag.as_deref(), insecure_tls)).await {
        Ok(Ok((StatusCode::NOT_MODIFIED, _, _, sub_info))) => {
            if let Some(cp) = cache_path
                && cp.exists()
            {
                let bytes = std::fs::read(cp)?;
                return Ok(FetchedContent {
                    bytes,
                    etag: sidecar_etag,
                    subscription_info: sub_info,
                    not_modified: true,
                });
            }
            Err(NebulaError::Config(format!(
                "304 Not Modified for '{source}' without cache"
            )))
        }
        Ok(Ok((status, new_etag, body, sub_info))) if status.is_success() => {
            if let Some(cp) = cache_path {
                atomic_write(cp, &body)?;
                if let Some(ref tag) = new_etag {
                    let _ = atomic_write(&etag_sidecar_path(cp), tag.as_bytes());
                }
            }
            Ok(FetchedContent {
                bytes: body,
                etag: new_etag,
                subscription_info: sub_info,
                not_modified: false,
            })
        }
        Ok(Ok((status, _, _, _))) => fallback_from_cache(
            cache_path,
            NebulaError::Config(format!("provider HTTP {status} for '{source}'")),
        ),
        Ok(Err(e)) => fallback_from_cache(cache_path, e),
        Err(_) => fallback_from_cache(
            cache_path,
            NebulaError::Timeout(format!("provider fetch timeout for '{source}'")),
        ),
    }
}

fn etag_sidecar_path(cache_path: &Path) -> std::path::PathBuf {
    let mut os = cache_path.as_os_str().to_os_string();
    os.push(".etag");
    std::path::PathBuf::from(os)
}

fn parse_subscription_userinfo(raw: &str) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.trim();
            if let Ok(num) = v.trim().parse::<u64>() {
                let camel = match key {
                    "upload" => "Upload",
                    "download" => "Download",
                    "total" => "Total",
                    "expire" => "Expire",
                    other => other,
                };
                map.insert(camel.to_string(), serde_json::json!(num));
            }
        }
    }
    serde_json::Value::Object(map)
}

fn fallback_from_cache(cache_path: Option<&Path>, err: NebulaError) -> Result<FetchedContent> {
    if let Some(cp) = cache_path
        && cp.exists()
    {
        let bytes = std::fs::read(cp)?;
        return Ok(FetchedContent {
            bytes,
            etag: None,
            subscription_info: None,
            not_modified: true,
        });
    }
    Err(err)
}

pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Outcome of an ETag-conditional remote byte fetch.
#[derive(Debug, Clone)]
pub enum FetchOutcome {
    /// Server responded `304 Not Modified`.
    NotModified,
    /// Server returned `2xx` fresh bytes and optional ETag.
    Updated {
        /// Fresh payload bytes.
        bytes: Vec<u8>,
        /// New ETag header value if supplied.
        etag: Option<String>,
    },
}

/// Fetches raw bytes over HTTP/HTTPS following up to 5 redirects with `If-None-Match` ETag support.
pub async fn fetch_bytes_with_etag(
    url: &str,
    etag: Option<&str>,
    insecure_tls: bool,
    wait: Duration,
) -> Result<FetchOutcome> {
    let (status, new_etag, body) = timeout(wait, http_get(url, etag, insecure_tls))
        .await
        .map_err(|_| NebulaError::Timeout(format!("fetch timeout for '{url}'")))??;
    if status == StatusCode::NOT_MODIFIED {
        Ok(FetchOutcome::NotModified)
    } else if status.is_success() {
        Ok(FetchOutcome::Updated {
            bytes: body,
            etag: new_etag,
        })
    } else {
        Err(NebulaError::Config(format!("HTTP {status} for '{url}'")))
    }
}

async fn http_get(
    url: &str,
    etag: Option<&str>,
    insecure_tls: bool,
) -> Result<(StatusCode, Option<String>, Vec<u8>)> {
    let (status, etag, body, _) = http_get_with_meta(url, etag, insecure_tls).await?;
    Ok((status, etag, body))
}

async fn http_get_with_meta(
    url: &str,
    etag: Option<&str>,
    insecure_tls: bool,
) -> Result<(StatusCode, Option<String>, Vec<u8>, Option<serde_json::Value>)> {
    let mut current_url = url.to_string();
    for _ in 0..6 {
        let uri: Uri = current_url.parse().map_err(|e| {
            NebulaError::Config(format!("invalid provider URL '{current_url}': {e}"))
        })?;
        let is_https = uri.scheme_str() == Some("https");
        let scheme = uri.scheme_str().unwrap_or("http");
        let host = uri
            .host()
            .ok_or_else(|| {
                NebulaError::Config(format!("provider URL missing host: {current_url}"))
            })?
            .to_string();
        let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
        let authority = uri
            .authority()
            .map(|a| a.to_string())
            .unwrap_or_else(|| host.clone());
        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let tcp = TcpStream::connect((host.trim_matches(['[', ']']), port)).await?;
        let mut builder = Request::builder()
            .method(http::Method::GET)
            .uri(path_and_query)
            .header(header::HOST, &authority)
            .header(header::USER_AGENT, "Nebula/0.1");
        if let Some(tag) = etag {
            builder = builder.header(header::IF_NONE_MATCH, tag);
        }
        let req = builder
            .body(Empty::<Bytes>::new())
            .map_err(|e| NebulaError::Config(format!("provider request build: {e}")))?;

        let resp = if is_https {
            let tls_cfg = Arc::new(build_tls_client_config(
                insecure_tls,
                None,
                vec![b"http/1.1".to_vec()],
            )?);
            let sni = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
                .map_err(|_| NebulaError::Tls(format!("invalid provider SNI '{host}'")))?;
            let tls = TlsConnector::from(tls_cfg)
                .connect(sni, tcp)
                .await
                .map_err(|e| NebulaError::Tls(format!("provider TLS handshake failed: {e}")))?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| NebulaError::Config(format!("provider HTTP handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| NebulaError::Config(format!("provider HTTP send: {e}")))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| NebulaError::Config(format!("provider HTTP handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| NebulaError::Config(format!("provider HTTP send: {e}")))?
        };

        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) && let Some(loc) = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
        {
            current_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc.to_string()
            } else if loc.starts_with('/') {
                format!("{scheme}://{authority}{loc}")
            } else {
                format!("{scheme}://{authority}/{loc}")
            };
            continue;
        }

        let new_etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let sub_info = resp
            .headers()
            .get("subscription-userinfo")
            .and_then(|v| v.to_str().ok())
            .map(parse_subscription_userinfo);
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| NebulaError::Config(format!("provider body read: {e}")))?
            .to_bytes()
            .to_vec();
        return Ok((status, new_etag, body, sub_info));
    }
    Err(NebulaError::Config(format!(
        "too many redirects fetching '{url}'"
    )))
}

/// Loads and parses a configured proxy provider, returning proxies and optional subscription info.
pub async fn load_proxy_provider_with_meta(
    cfg: &ProxyProviderConfig,
) -> Result<(Vec<OutboundConfig>, Option<serde_json::Value>)> {
    let fetched = fetch_source(
        &cfg.source,
        cfg.path.as_deref(),
        None,
        cfg.insecure_tls,
        Duration::from_secs(15),
    )
    .await?;
    let text = String::from_utf8_lossy(&fetched.bytes);
    let proxies = parse_proxy_subscription(&text)?;
    Ok((proxies, fetched.subscription_info))
}

/// Loads and parses a configured proxy provider.
pub async fn load_proxy_provider(cfg: &ProxyProviderConfig) -> Result<Vec<OutboundConfig>> {
    Ok(load_proxy_provider_with_meta(cfg).await?.0)
}

/// Loads and compiles a configured rule-set provider.
pub async fn load_rule_provider(cfg: &RuleProviderConfig) -> Result<CompiledRuleSet> {
    let fetched = fetch_source(
        &cfg.source,
        cfg.path.as_deref(),
        None,
        cfg.insecure_tls,
        Duration::from_secs(15),
    )
    .await?;
    match cfg.format {
        RuleSetFormat::Nrs => decode_nrs(&fetched.bytes),
        RuleSetFormat::Text | RuleSetFormat::Yaml => {
            let kind = match cfg.behavior {
                RuleSetBehavior::Domain => RuleSetKind::Domain,
                RuleSetBehavior::IpCidr => RuleSetKind::IpCidr,
                RuleSetBehavior::Mixed => RuleSetKind::Mixed,
            };
            let text = String::from_utf8_lossy(&fetched.bytes);
            parse_text_ruleset(&text, kind)?.compile()
        }
    }
}
