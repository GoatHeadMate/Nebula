//! External proxy and rule-set providers for Nebula.

#![forbid(unsafe_code)]

pub mod fetcher;
pub mod parser;

pub use fetcher::{FetchedContent, fetch_source, load_proxy_provider, load_rule_provider};
pub use parser::parse_proxy_subscription;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use base64::Engine;
    use bytes::Bytes;
    use http::{Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use nebula_config::OutboundKind;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn parse_all_6_uri_schemes_in_base64_subscription() {
        let ss_user = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:pw123");
        let vmess_json = r#"{"v":"2","ps":"hk-vmess","add":"hk.example.com","port":"443","id":"11111111-2222-4333-8444-555555555555","scy":"auto","net":"ws","path":"/vm","tls":"tls","sni":"hk.example.com"}"#;
        let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json);

        let lines = [
            format!("ss://{ss_user}@1.2.3.4:8388#hk-ss"),
            format!("vmess://{vmess_b64}"),
            "vless://11111111-2222-4333-8444-555555555555@jp.example.com:443?security=reality&sni=cdn.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0102&flow=xtls-rprx-vision#jp-vless".into(),
            "trojan://pass@sg.example.com:443?sni=sg.example.com&type=ws&path=/tr#sg-trojan".into(),
            "hysteria2://hy2pw@us.example.com:8443?sni=us.example.com&obfs=salamander&obfs-password=obfs#us-hy2".into(),
            "tuic://11111111-2222-4333-8444-555555555555:tuicpw@de.example.com:9443?sni=de.example.com&alpn=h3&congestion_control=bbr#de-tuic".into(),
            "anytls://atpw@uk.example.com:443?sni=uk.example.com&insecure=1#uk-anytls".into(),
        ]
        .join("\n");

        let sub_b64 = base64::engine::general_purpose::STANDARD.encode(lines.as_bytes());
        let parsed = parse_proxy_subscription(&sub_b64).unwrap();
        assert_eq!(parsed.len(), 7);
        assert!(matches!(parsed[0].kind, OutboundKind::Shadowsocks { .. }));
        assert!(matches!(parsed[1].kind, OutboundKind::Vmess { .. }));
        assert!(matches!(parsed[2].kind, OutboundKind::Vless { .. }));
        assert!(matches!(parsed[3].kind, OutboundKind::Trojan { .. }));
        assert!(matches!(parsed[4].kind, OutboundKind::Hysteria2 { .. }));
        assert!(matches!(parsed[5].kind, OutboundKind::Tuic { .. }));
        assert!(matches!(parsed[6].kind, OutboundKind::AnyTls { .. }));
    }

    #[test]
    fn parse_clash_yaml_proxies() {
        let yaml = r#"
proxies:
  - name: "Node-SS"
    type: ss
    server: 1.1.1.1
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: "Node-Hy2"
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: secret
    sni: hy2.example.com
  - name: "Node-AnyTLS"
    type: anytls
    server: at.example.com
    port: 443
    password: secret
    sni: at.example.com
    skip-cert-verify: true
"#;
        let out = parse_proxy_subscription(yaml).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].tag, "Node-SS");
        assert_eq!(out[1].tag, "Node-Hy2");
        assert_eq!(out[2].tag, "Node-AnyTLS");
        assert!(matches!(out[2].kind, OutboundKind::AnyTls { .. }));
    }

    #[tokio::test]
    async fn fetcher_etag_304_and_offline_cache_fallback() {
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls_srv = Arc::clone(&calls);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let c = Arc::clone(&calls_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let n = c.fetch_add(1, Ordering::Relaxed);
                        let inm = req
                            .headers()
                            .get(header::IF_NONE_MATCH)
                            .and_then(|v| v.to_str().ok())
                            .map(String::from);
                        async move {
                            if n == 0 || inm.as_deref() != Some("\"v1\"") {
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::ETAG, "\"v1\"")
                                        .body(Full::new(Bytes::from_static(
                                            b"DOMAIN-SUFFIX,example.com\n",
                                        )))
                                        .unwrap(),
                                )
                            } else {
                                Ok(Response::builder()
                                    .status(StatusCode::NOT_MODIFIED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        let cache_file = std::env::temp_dir().join("nebula-provider-test-cache.txt");
        let _ = std::fs::remove_file(&cache_file);
        let url = format!("http://127.0.0.1:{}/rules.txt", addr.port());

        // 1. Initial 200 OK caches file & returns ETag
        let f1 = fetch_source(&url, Some(&cache_file), None, false, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!f1.not_modified);
        assert_eq!(f1.etag.as_deref(), Some("\"v1\""));

        // 2. Subsequent request with matching ETag returns 304 and serves cache
        let f2 = fetch_source(
            &url,
            Some(&cache_file),
            Some("\"v1\""),
            false,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert!(f2.not_modified);
        assert_eq!(f2.bytes, f1.bytes);

        // 3. Server offline -> falls back to disk cache gracefully
        srv.abort();
        let f3 = fetch_source(
            "http://127.0.0.1:1/unreachable",
            Some(&cache_file),
            None,
            false,
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        assert!(f3.not_modified);
        assert_eq!(f3.bytes, f1.bytes);
        let _ = std::fs::remove_file(&cache_file);
    }
}
