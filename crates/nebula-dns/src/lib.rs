//! Built-in DNS server, async multi-transport resolver, caching, and Fake-IP pool for Nebula.

#![forbid(unsafe_code)]

pub mod cache;
pub mod engine;
pub mod fakeip;
pub mod server;
pub mod upstream;

pub use cache::{CacheLookup, CachedEntry, DnsCache};
pub use engine::{NebulaDnsResolver, resolve_with_swr};
pub use fakeip::FakeIpPool;
pub use server::{DnsServer, handle_dns_query};
pub use upstream::{
    DnsUpstream, DohUpstream, DoqUpstream, DotUpstream, SystemUpstream, TcpUpstream, UdpUpstream,
    build_tls_client_config, build_upstream, ensure_rustls_provider, ring_provider,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use hickory_proto::op::{Message, MessageType, Query};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use http::{Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use nebula_config::{DnsConfig, DnsUpstreamConfig, DnsUpstreamKind, FakeIpConfig};
    use nebula_core::{DnsResolver, ResolveStrategy};
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio_rustls::TlsAcceptor;
    use tokio_util::sync::CancellationToken;

    use super::*;

    fn make_query(domain: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(0x1234);
        msg.set_message_type(MessageType::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(
            Name::from_str(&format!("{domain}.")).unwrap(),
            rtype,
        ));
        msg.to_vec().unwrap()
    }

    fn make_static_reply(query_wire: &[u8], ip: IpAddr, ttl: u32) -> Vec<u8> {
        let req = Message::from_vec(query_wire).unwrap();
        let q = req.queries()[0].clone();
        let mut resp = Message::new();
        resp.set_id(req.id());
        resp.set_message_type(MessageType::Response);
        resp.add_query(q.clone());
        let rdata = match ip {
            IpAddr::V4(v4) => RData::A(A(v4)),
            IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
        };
        resp.add_answer(Record::from_rdata(q.name().clone(), ttl, rdata));
        resp.to_vec().unwrap()
    }

    fn make_self_signed_tls_pair(
        alpn: Vec<Vec<u8>>,
    ) -> (rustls::ServerConfig, rustls::RootCertStore) {
        ensure_rustls_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let mut server_cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_cfg.alpn_protocols = alpn;

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        (server_cfg, roots)
    }

    #[test]
    fn fakeip_allocation_eviction_recycling_skip_and_persistence() {
        let cfg = FakeIpConfig {
            enabled: true,
            ipv4_cidr: "198.18.0.0/28".parse().unwrap(),
            ipv6_cidr: Some("fc00::/120".parse().unwrap()),
            pool_size: 3,
            skip_domains: vec!["localhost".into(), "*.internal.lan".into()],
            persistence_path: None,
        };
        let pool = FakeIpPool::new(&cfg).unwrap();

        assert!(pool.should_skip("localhost"));
        assert!(pool.should_skip("db.internal.lan"));
        assert!(pool.allocate_v4("db.internal.lan").is_none());

        let ip1 = pool.allocate_v4("a.example.com").unwrap();
        let ip2 = pool.allocate_v4("b.example.com").unwrap();
        let ip3 = pool.allocate_v4("c.example.com").unwrap();
        // Touch a.example.com so b.example.com becomes LRU.
        assert_eq!(pool.allocate_v4("a.example.com"), Some(ip1));
        assert_eq!(pool.lookup(IpAddr::V4(ip2)), Some("b.example.com".into()));
        // Touch a and c so b is LRU again.
        assert_eq!(pool.allocate_v4("a.example.com"), Some(ip1));
        assert_eq!(pool.allocate_v4("c.example.com"), Some(ip3));

        let ip4 = pool.allocate_v4("d.example.com").unwrap();
        assert_eq!(ip4, ip2, "LRU IP should be recycled safely");
        assert_eq!(pool.lookup(IpAddr::V4(ip4)), Some("d.example.com".into()));
        assert_ne!(pool.lookup(IpAddr::V4(ip2)), Some("b.example.com".into()));

        let v6 = pool.allocate_v6("v6.example.com").unwrap();
        assert_eq!(pool.lookup(IpAddr::V6(v6)), Some("v6.example.com".into()));

        let persist_path = std::env::temp_dir().join("nebula-fakeip-test.json");
        pool.save_to_file(&persist_path).unwrap();
        let pool2 = FakeIpPool::new(&cfg).unwrap();
        assert!(pool2.load_from_file(&persist_path).unwrap() >= 3);
        assert_eq!(pool2.lookup(IpAddr::V4(ip1)), Some("a.example.com".into()));
        assert_eq!(pool2.lookup(IpAddr::V6(v6)), Some("v6.example.com".into()));
        let _ = std::fs::remove_file(&persist_path);
    }

    #[test]
    fn cache_ttl_clamping_and_swr() {
        let cache = DnsCache::new(16, 30, 300, 60);
        let t0 = Instant::now();
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        cache.insert_at("example.com", RecordType::A.into(), vec![ip], 5, t0);
        // Clamped up to 30s
        assert!(matches!(
            cache.get_at(
                "example.com",
                RecordType::A.into(),
                t0 + Duration::from_secs(20)
            ),
            CacheLookup::Hit(_)
        ));
        // Inside 60s SWR window after 30s expiry
        assert!(matches!(
            cache.get_at(
                "example.com",
                RecordType::A.into(),
                t0 + Duration::from_secs(50)
            ),
            CacheLookup::Stale(_)
        ));
        // Past stale window
        assert!(matches!(
            cache.get_at(
                "example.com",
                RecordType::A.into(),
                t0 + Duration::from_secs(95)
            ),
            CacheLookup::Miss
        ));
    }

    #[tokio::test]
    async fn loopback_udp_tcp_dot_doh_doq_upstreams_and_dns_server() {
        let target_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

        // 1. Mock UDP upstream
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
                let reply = make_static_reply(&buf[..n], target_ip, 120);
                let _ = udp_sock.send_to(&reply, peer).await;
            }
        });

        // 2. Mock TCP upstream
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = u16::from_be_bytes(len_buf) as usize;
                        let mut q = vec![0u8; qlen];
                        if stream.read_exact(&mut q).await.is_ok() {
                            let reply = make_static_reply(&q, target_ip, 120);
                            let _ = stream.write_all(&(reply.len() as u16).to_be_bytes()).await;
                            let _ = stream.write_all(&reply).await;
                        }
                    }
                });
            }
        });

        // 3. Mock DoT upstream
        let (dot_srv_tls, dot_roots) = make_self_signed_tls_pair(vec![b"dot".to_vec()]);
        let dot_acceptor = TlsAcceptor::from(Arc::new(dot_srv_tls));
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_addr = dot_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = dot_listener.accept().await {
                let acc = dot_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(stream).await {
                        let mut len_buf = [0u8; 2];
                        if tls.read_exact(&mut len_buf).await.is_ok() {
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            let mut q = vec![0u8; qlen];
                            if tls.read_exact(&mut q).await.is_ok() {
                                let reply = make_static_reply(&q, target_ip, 120);
                                let _ = tls.write_all(&(reply.len() as u16).to_be_bytes()).await;
                                let _ = tls.write_all(&reply).await;
                                let _ = tls.flush().await;
                            }
                        }
                    }
                });
            }
        });

        // 4. Mock DoH upstream
        let (doh_srv_tls, doh_roots) = make_self_signed_tls_pair(vec![b"http/1.1".to_vec()]);
        let doh_acceptor = TlsAcceptor::from(Arc::new(doh_srv_tls));
        let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_addr = doh_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = doh_listener.accept().await {
                let acc = doh_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(stream).await {
                        let io = TokioIo::new(tls);
                        let svc = service_fn(move |req: http::Request<Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let reply = make_static_reply(&body, target_ip, 120);
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                                    .body(Full::new(Bytes::from(reply)))
                                    .unwrap(),
                            )
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    }
                });
            }
        });

        // 5. Mock DoQ upstream
        let (doq_srv_tls, doq_roots) = make_self_signed_tls_pair(vec![b"doq".to_vec()]);
        let quic_srv_cfg = QuicServerConfig::try_from(doq_srv_tls).unwrap();
        let doq_endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic_srv_cfg)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let doq_addr = doq_endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = doq_endpoint.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await
                        && let Ok((mut send, mut recv)) = conn.accept_bi().await
                    {
                        let mut len_buf = [0u8; 2];
                        if recv.read_exact(&mut len_buf).await.is_ok() {
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            let mut q = vec![0u8; qlen];
                            if recv.read_exact(&mut q).await.is_ok() {
                                let reply = make_static_reply(&q, target_ip, 120);
                                let _ = send.write_all(&(reply.len() as u16).to_be_bytes()).await;
                                let _ = send.write_all(&reply).await;
                                let _ = send.finish();
                                let _ = conn.closed().await;
                            }
                        }
                    }
                });
            }
        });

        // Verify all 5 transports directly
        let q = make_query("test.nebula.dev", RecordType::A);
        let u_udp = build_upstream(
            &DnsUpstreamConfig {
                tag: "udp".into(),
                kind: DnsUpstreamKind::Udp { address: udp_addr },
                dialer_proxy: None,
                timeout_ms: 2000,
            },
            None,
        )
        .unwrap();
        let u_tcp = build_upstream(
            &DnsUpstreamConfig {
                tag: "tcp".into(),
                kind: DnsUpstreamKind::Tcp { address: tcp_addr },
                dialer_proxy: None,
                timeout_ms: 2000,
            },
            None,
        )
        .unwrap();
        let u_dot = build_upstream(
            &DnsUpstreamConfig {
                tag: "dot".into(),
                kind: DnsUpstreamKind::DoT {
                    address: dot_addr,
                    server_name: "localhost".into(),
                    insecure: false,
                },
                dialer_proxy: None,
                timeout_ms: 2000,
            },
            Some(dot_roots),
        )
        .unwrap();
        let u_doh = build_upstream(
            &DnsUpstreamConfig {
                tag: "doh".into(),
                kind: DnsUpstreamKind::DoH {
                    url: format!("https://127.0.0.1:{}/dns-query", doh_addr.port()),
                    server_name: Some("localhost".into()),
                    insecure: false,
                },
                dialer_proxy: None,
                timeout_ms: 2000,
            },
            Some(doh_roots),
        )
        .unwrap();
        let u_doq = build_upstream(
            &DnsUpstreamConfig {
                tag: "doq".into(),
                kind: DnsUpstreamKind::DoQ {
                    address: doq_addr,
                    server_name: "localhost".into(),
                    insecure: false,
                },
                dialer_proxy: None,
                timeout_ms: 2000,
            },
            Some(doq_roots),
        )
        .unwrap();

        for up in [u_udp, u_tcp, u_dot, u_doh, u_doq] {
            let reply = up
                .exchange(&q)
                .await
                .unwrap_or_else(|e| panic!("{} failed: {e}", up.tag()));
            let msg = Message::from_vec(&reply).unwrap();
            assert_eq!(msg.id(), 0x1234, "{} id mismatch", up.tag());
            assert_eq!(msg.answers().len(), 1);
        }

        // Verify DnsServer Fake-IP + forwarding over UDP and TCP
        let dns_cfg = DnsConfig {
            enabled: true,
            default_upstreams: vec!["udp".into()],
            upstreams: vec![DnsUpstreamConfig {
                tag: "udp".into(),
                kind: DnsUpstreamKind::Udp { address: udp_addr },
                dialer_proxy: None,
                timeout_ms: 2000,
            }],
            fake_ip: FakeIpConfig {
                enabled: true,
                ipv4_cidr: "198.18.0.0/16".parse().unwrap(),
                ipv6_cidr: Some("fc00::/112".parse().unwrap()),
                pool_size: 1024,
                skip_domains: vec!["real.example.com".into()],
                persistence_path: None,
            },
            ..DnsConfig::default()
        };
        let resolver = NebulaDnsResolver::from_config(&dns_cfg, None).unwrap();
        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr: SocketAddr = srv_udp.local_addr().unwrap();
        let srv_tcp = TcpListener::bind(srv_addr).await.unwrap();
        let cancel = CancellationToken::new();
        let server = DnsServer::new(Arc::clone(&resolver), srv_addr, true);
        let cancel_srv = cancel.clone();
        let srv_task = tokio::spawn(async move {
            server
                .serve_sockets(srv_udp, Some(srv_tcp), cancel_srv)
                .await
        });

        // Query fake-ip domain over UDP
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp
            .send_to(&make_query("fake.example.com", RecordType::A), srv_addr)
            .await
            .unwrap();
        let mut rbuf = [0u8; 512];
        let (rn, _) = client_udp.recv_from(&mut rbuf).await.unwrap();
        let msg = Message::from_vec(&rbuf[..rn]).unwrap();
        let Some(RData::A(a)) = msg.answers()[0].data() else {
            panic!("expected A record");
        };
        assert!(resolver.is_fake_ip(IpAddr::V4(a.0)));
        assert_eq!(
            resolver.lookup_fake_ip(IpAddr::V4(a.0)),
            Some("fake.example.com".into())
        );

        // Query skipped domain over TCP -> must return real upstream IP
        let mut client_tcp = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let real_q = make_query("real.example.com", RecordType::A);
        client_tcp
            .write_all(&(real_q.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client_tcp.write_all(&real_q).await.unwrap();
        let mut lbuf = [0u8; 2];
        client_tcp.read_exact(&mut lbuf).await.unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(lbuf) as usize];
        client_tcp.read_exact(&mut body).await.unwrap();
        let tcp_msg = Message::from_vec(&body).unwrap();
        let Some(RData::A(real_a)) = tcp_msg.answers()[0].data() else {
            panic!("expected A record");
        };
        assert_eq!(IpAddr::V4(real_a.0), target_ip);

        // Confirm direct resolve_ips honors strategy
        let ips = resolver
            .resolve_ips("real.example.com", ResolveStrategy::Ipv4Only)
            .await
            .unwrap();
        assert_eq!(ips, vec![target_ip]);

        // Cancel server cleanly
        cancel.cancel();
        let _ = srv_task.await;
    }
}
