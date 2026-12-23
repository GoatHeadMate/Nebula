//! Built-in DNS server, async multi-transport resolver, caching, and Fake-IP pool for Nebula.

#![forbid(unsafe_code)]

pub mod cache;
pub mod engine;
pub mod fakeip;
pub mod server;
pub mod upstream;

pub use cache::{CacheLookup, CachedEntry, DnsCache};
pub use engine::{GeoIpLookupFn, NebulaDnsResolver, resolve_with_swr};
pub use fakeip::FakeIpPool;
pub use hickory_proto::rr::RecordType;
pub use server::{DnsServer, handle_dns_query};
pub use upstream::{
    DnsUpstream, DohUpstream, DoqUpstream, DotUpstream, OutboundLookupFn, OutboundLookupSlot,
    SystemUpstream, TcpUpstream, UdpUpstream, build_tls_client_config, build_upstream,
    build_upstream_with_dialer, ensure_rustls_provider, ring_provider,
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

    #[tokio::test]
    async fn geoip_fallback_filter_ipv6_toggle_fakeip_flush_and_dialer_proxy() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use async_trait::async_trait;
        use nebula_config::DnsFallbackFilter;
        use nebula_core::{Outbound, Packet, PacketConn, ProxyStream, SessionMetadata, TargetAddr};

        struct StaticUpstream {
            tag: &'static str,
            ip: IpAddr,
            ttl: u32,
        }

        #[async_trait]
        impl DnsUpstream for StaticUpstream {
            fn tag(&self) -> &str {
                self.tag
            }
            async fn exchange(&self, query_wire: &[u8]) -> nebula_core::Result<Vec<u8>> {
                Ok(make_static_reply(query_wire, self.ip, self.ttl))
            }
        }

        let cn_ip = IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114));
        let non_cn_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let safe_fb_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        let mut upstreams: std::collections::HashMap<String, Arc<dyn DnsUpstream>> =
            std::collections::HashMap::new();
        upstreams.insert(
            "primary".into(),
            Arc::new(StaticUpstream {
                tag: "primary",
                ip: non_cn_ip,
                ttl: 240,
            }),
        );
        upstreams.insert(
            "fallback".into(),
            Arc::new(StaticUpstream {
                tag: "fallback",
                ip: safe_fb_ip,
                ttl: 180,
            }),
        );

        let cfg = DnsConfig {
            enabled: true,
            default_upstreams: vec!["primary".into()],
            fallback_upstreams: vec!["fallback".into()],
            fallback_filter: Some(DnsFallbackFilter {
                geoip_countries: vec!["CN".into()],
                ip_cidrs: vec![],
                domains: vec![],
            }),
            fake_ip: FakeIpConfig {
                enabled: true,
                ipv4_cidr: "198.18.0.0/16".parse().unwrap(),
                ipv6_cidr: Some("fc00::/112".parse().unwrap()),
                pool_size: 16,
                skip_domains: vec!["skip.test".into()],
                persistence_path: None,
            },
            ..DnsConfig::default()
        };

        let geo: GeoIpLookupFn = Arc::new(move |ip| {
            if ip == cn_ip {
                Some("CN".into())
            } else {
                Some("US".into())
            }
        });

        let resolver = NebulaDnsResolver::with_upstreams_full(
            &cfg,
            upstreams,
            Some(geo),
            Arc::new(parking_lot::RwLock::new(None)),
            false,
        )
        .unwrap();

        // Non-CN primary IP should trigger fallback upstream returning safe_fb_ip.
        let ips = resolver
            .resolve_ips("foreign.test", ResolveStrategy::Ipv4Only)
            .await
            .unwrap();
        assert_eq!(ips, vec![safe_fb_ip]);

        // ipv6_enabled = false returns empty NOERROR for AAAA queries.
        let aaaa_reply = handle_dns_query(&resolver, &make_query("any.test", RecordType::AAAA))
            .await
            .unwrap();
        let aaaa_msg = Message::from_vec(&aaaa_reply).unwrap();
        assert_eq!(
            aaaa_msg.response_code(),
            hickory_proto::op::ResponseCode::NoError
        );
        assert!(aaaa_msg.answers().is_empty());

        // Real TTL propagated on skipped A query.
        let real_reply = handle_dns_query(&resolver, &make_query("skip.test", RecordType::A))
            .await
            .unwrap();
        let real_msg = Message::from_vec(&real_reply).unwrap();
        assert_eq!(real_msg.answers()[0].ttl(), 180);

        // flush_fake_ip clears allocated entries.
        let fake = resolver
            .fake_ip_pool()
            .allocate_v4("ephemeral.test")
            .unwrap();
        assert!(resolver.lookup_fake_ip(IpAddr::V4(fake)).is_some());
        resolver.flush_fake_ip();
        assert!(resolver.lookup_fake_ip(IpAddr::V4(fake)).is_none());

        // DNS-over-dialer_proxy (TCP + UDP) invokes mock outbound.
        let tcp_calls = Arc::new(AtomicUsize::new(0));
        let udp_calls = Arc::new(AtomicUsize::new(0));

        struct MockDnsOutbound {
            tcp_calls: Arc<AtomicUsize>,
            udp_calls: Arc<AtomicUsize>,
            reply_ip: IpAddr,
        }

        #[async_trait]
        impl Outbound for MockDnsOutbound {
            fn tag(&self) -> &str {
                "proxy-dns"
            }
            fn kind(&self) -> &'static str {
                "mock"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(
                &self,
                _dst: &TargetAddr,
                _meta: &SessionMetadata,
            ) -> nebula_core::Result<ProxyStream> {
                self.tcp_calls.fetch_add(1, Ordering::SeqCst);
                let (client, mut server) = tokio::io::duplex(4096);
                let ip = self.reply_ip;
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if server.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = u16::from_be_bytes(len_buf) as usize;
                        let mut q = vec![0u8; qlen];
                        if server.read_exact(&mut q).await.is_ok() {
                            let r = make_static_reply(&q, ip, 99);
                            let _ = server.write_all(&(r.len() as u16).to_be_bytes()).await;
                            let _ = server.write_all(&r).await;
                        }
                    }
                });
                Ok(Box::new(client))
            }
            async fn dial_udp(
                &self,
                _dst: &TargetAddr,
                _meta: &SessionMetadata,
            ) -> nebula_core::Result<Box<dyn PacketConn>> {
                self.udp_calls.fetch_add(1, Ordering::SeqCst);
                struct MockPc {
                    reply_ip: IpAddr,
                    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Packet>>,
                    tx: tokio::sync::mpsc::Sender<Packet>,
                }
                #[async_trait]
                impl PacketConn for MockPc {
                    async fn recv_packet(&self) -> nebula_core::Result<Packet> {
                        self.rx.lock().await.recv().await.ok_or_else(|| {
                            nebula_core::NebulaError::Closed("mock pc closed".into())
                        })
                    }
                    async fn send_packet(&self, packet: Packet) -> nebula_core::Result<()> {
                        let r = make_static_reply(&packet.payload, self.reply_ip, 99);
                        let _ = self
                            .tx
                            .send(Packet {
                                src: Some(packet.dst.clone()),
                                dst: packet.dst,
                                payload: Bytes::from(r),
                            })
                            .await;
                        Ok(())
                    }
                    fn local_addr(&self) -> Option<SocketAddr> {
                        None
                    }
                    async fn close(&self) -> nebula_core::Result<()> {
                        Ok(())
                    }
                }
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                Ok(Box::new(MockPc {
                    reply_ip: self.reply_ip,
                    rx: tokio::sync::Mutex::new(rx),
                    tx,
                }))
            }
        }

        let mock_ob: Arc<dyn Outbound> = Arc::new(MockDnsOutbound {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::clone(&udp_calls),
            reply_ip: cn_ip,
        });
        let p_cfg = DnsConfig {
            enabled: true,
            default_upstreams: vec!["tcp-proxied".into()],
            upstreams: vec![
                DnsUpstreamConfig {
                    tag: "tcp-proxied".into(),
                    kind: DnsUpstreamKind::Tcp {
                        address: "192.0.2.53:53".parse().unwrap(),
                    },
                    dialer_proxy: Some("proxy-dns".into()),
                    timeout_ms: 2000,
                },
                DnsUpstreamConfig {
                    tag: "udp-proxied".into(),
                    kind: DnsUpstreamKind::Udp {
                        address: "192.0.2.53:53".parse().unwrap(),
                    },
                    dialer_proxy: Some("proxy-dns".into()),
                    timeout_ms: 2000,
                },
            ],
            ..DnsConfig::default()
        };
        let p_res = NebulaDnsResolver::from_config(&p_cfg, None).unwrap();
        let ob_for_lookup = Arc::clone(&mock_ob);
        p_res.attach_outbounds(Arc::new(move |tag| {
            (tag == "proxy-dns").then(|| Arc::clone(&ob_for_lookup))
        }));
        let _ = p_res
            .resolve_ips("via-proxy.test", ResolveStrategy::Ipv4Only)
            .await
            .unwrap();
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 1);

        let slot = Arc::new(parking_lot::RwLock::new(Some(Arc::new(move |tag: &str| {
            (tag == "proxy-dns").then(|| Arc::clone(&mock_ob))
        })
            as OutboundLookupFn)));
        let udp_up = build_upstream_with_dialer(&p_cfg.upstreams[1], None, slot).unwrap();
        let udp_resp = udp_up
            .exchange(&make_query("via-udp-proxy.test", RecordType::A))
            .await
            .unwrap();
        assert_eq!(Message::from_vec(&udp_resp).unwrap().id(), 0x1234);
        assert_eq!(udp_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn disabled_fake_ip_does_not_preallocate_pool() {
        let cfg = FakeIpConfig {
            enabled: false,
            pool_size: 65536,
            ..FakeIpConfig::default()
        };
        let pool = FakeIpPool::new(&cfg).unwrap();
        assert_eq!(pool.v4_allocated_capacity(), 0);
    }

    #[test]
    fn fake_ip_pool_reuse_preserves_mappings_and_updates_skip_domains() {
        let cfg = FakeIpConfig {
            enabled: true,
            pool_size: 1024,
            skip_domains: vec!["one.test".into()],
            ..FakeIpConfig::default()
        };
        let pool = Arc::new(FakeIpPool::new(&cfg).unwrap());
        let alpha = pool.allocate_v4("alpha.example").unwrap();
        assert!(pool.is_compatible(&cfg));

        let mut updated = cfg.clone();
        updated.skip_domains = vec!["two.test".into()];
        assert!(pool.is_compatible(&updated));
        let resolver = NebulaDnsResolver::from_config_full(
            &DnsConfig {
                fake_ip: updated,
                ..DnsConfig::default()
            },
            None,
            None,
            true,
            Some(Arc::clone(&pool)),
        )
        .unwrap();
        assert_eq!(
            resolver.lookup_fake_ip(IpAddr::V4(alpha)),
            Some("alpha.example".into())
        );
        assert!(resolver.should_skip_fake_ip("two.test"));
        assert!(!resolver.should_skip_fake_ip("one.test"));
        // Original pool skip list remains immutable so failed reloads cannot mutate live state.
        assert!(pool.should_skip("one.test"));
        assert!(!pool.should_skip("two.test"));
        let beta = resolver
            .fake_ip_pool()
            .allocate_v4_unchecked("beta.example")
            .unwrap();
        assert_ne!(beta, alpha);
    }

    #[tokio::test]
    async fn singleflight_coalesces_100_concurrent_misses_and_isolates_qtypes() {
        use async_trait::async_trait;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let a_calls = Arc::new(AtomicUsize::new(0));
        let aaaa_calls = Arc::new(AtomicUsize::new(0));

        struct CountingUpstream {
            a_calls: Arc<AtomicUsize>,
            aaaa_calls: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl DnsUpstream for CountingUpstream {
            fn tag(&self) -> &str {
                "counting"
            }
            async fn exchange(&self, query_wire: &[u8]) -> nebula_core::Result<Vec<u8>> {
                let req = Message::from_vec(query_wire).unwrap();
                let q = req.queries()[0].clone();
                tokio::time::sleep(Duration::from_millis(40)).await;
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.add_query(q.clone());
                match q.query_type() {
                    RecordType::A => {
                        self.a_calls.fetch_add(1, Ordering::SeqCst);
                        resp.add_answer(hickory_proto::rr::Record::from_rdata(
                            q.name().clone(),
                            60,
                            hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(
                                Ipv4Addr::new(1, 2, 3, 4),
                            )),
                        ));
                    }
                    RecordType::AAAA => {
                        self.aaaa_calls.fetch_add(1, Ordering::SeqCst);
                        resp.add_answer(hickory_proto::rr::Record::from_rdata(
                            q.name().clone(),
                            60,
                            hickory_proto::rr::RData::AAAA(hickory_proto::rr::rdata::AAAA(
                                "2001:db8::1".parse().unwrap(),
                            )),
                        ));
                    }
                    _ => {}
                }
                Ok(resp.to_vec().unwrap())
            }
        }

        let mut upstreams: HashMap<String, Arc<dyn DnsUpstream>> = HashMap::new();
        upstreams.insert(
            "counting".into(),
            Arc::new(CountingUpstream {
                a_calls: Arc::clone(&a_calls),
                aaaa_calls: Arc::clone(&aaaa_calls),
            }),
        );
        let cfg = DnsConfig {
            enabled: true,
            default_upstreams: vec!["counting".into()],
            ..DnsConfig::default()
        };
        let resolver = NebulaDnsResolver::with_upstreams(&cfg, upstreams).unwrap();

        let mut tasks = Vec::new();
        for i in 0..100 {
            let r = Arc::clone(&resolver);
            let rtype = if i % 2 == 0 {
                RecordType::A
            } else {
                RecordType::AAAA
            };
            tasks.push(tokio::spawn(async move {
                r.resolve_record_with_ttl("coalesce.test", rtype).await
            }));
        }
        for t in tasks {
            let (ips, _) = t.await.unwrap().unwrap();
            assert_eq!(ips.len(), 1);
        }
        assert_eq!(a_calls.load(Ordering::SeqCst), 1);
        assert_eq!(aaaa_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stale_cache_triggers_only_one_background_refresh() {
        use async_trait::async_trait;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        struct SlowUpstream {
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl DnsUpstream for SlowUpstream {
            fn tag(&self) -> &str {
                "slow"
            }
            async fn exchange(&self, query_wire: &[u8]) -> nebula_core::Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(60)).await;
                let req = Message::from_vec(query_wire).unwrap();
                let q = req.queries()[0].clone();
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.add_query(q.clone());
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    q.name().clone(),
                    60,
                    hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
                        9, 9, 9, 9,
                    ))),
                ));
                Ok(resp.to_vec().unwrap())
            }
        }

        let mut upstreams: HashMap<String, Arc<dyn DnsUpstream>> = HashMap::new();
        upstreams.insert(
            "slow".into(),
            Arc::new(SlowUpstream {
                calls: Arc::clone(&calls),
            }),
        );
        let cfg = DnsConfig {
            enabled: true,
            min_ttl: 1,
            max_ttl: 60,
            stale_while_revalidate_secs: 60,
            default_upstreams: vec!["slow".into()],
            ..DnsConfig::default()
        };
        let resolver = NebulaDnsResolver::with_upstreams(&cfg, upstreams).unwrap();
        let past = std::time::Instant::now() - Duration::from_secs(10);
        resolver.cache().insert_at(
            "swr.test",
            RecordType::A.into(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            1,
            past,
        );

        let mut tasks = Vec::new();
        for _ in 0..20 {
            let r = Arc::clone(&resolver);
            tasks.push(tokio::spawn(async move {
                r.resolve_v4("swr.test").await.unwrap()
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), vec![Ipv4Addr::new(1, 1, 1, 1)]);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            resolver.resolve_v4("swr.test").await.unwrap(),
            vec![Ipv4Addr::new(9, 9, 9, 9)]
        );
    }

    #[tokio::test]
    async fn singleflight_cleans_up_on_error_and_cancellation() {
        use async_trait::async_trait;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        struct FlakyUpstream {
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl DnsUpstream for FlakyUpstream {
            fn tag(&self) -> &str {
                "flaky"
            }
            async fn exchange(&self, query_wire: &[u8]) -> nebula_core::Result<Vec<u8>> {
                let attempt = self.calls.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    return Err(nebula_core::NebulaError::Dns("boom".into()));
                }
                let req = Message::from_vec(query_wire).unwrap();
                let q = req.queries()[0].clone();
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.add_query(q.clone());
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    q.name().clone(),
                    60,
                    hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
                        8, 8, 8, 8,
                    ))),
                ));
                Ok(resp.to_vec().unwrap())
            }
        }

        let mut upstreams: HashMap<String, Arc<dyn DnsUpstream>> = HashMap::new();
        upstreams.insert(
            "flaky".into(),
            Arc::new(FlakyUpstream {
                calls: Arc::clone(&calls),
            }),
        );
        let cfg = DnsConfig {
            enabled: true,
            default_upstreams: vec!["flaky".into()],
            ..DnsConfig::default()
        };
        let resolver = NebulaDnsResolver::with_upstreams(&cfg, upstreams).unwrap();
        let r1 = Arc::clone(&resolver);
        let handle = tokio::spawn(async move { r1.resolve_v4("flaky.test").await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        handle.abort();
        let _ = handle.await;
        // Wait for cleanup and ensure subsequent query succeeds cleanly.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let ips = resolver.resolve_v4("flaky.test").await.unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(8, 8, 8, 8)]);
    }

    #[tokio::test]
    async fn cached_dual_stack_preserves_family_order_and_filtering() {
        let resolver =
            NebulaDnsResolver::with_upstreams(&DnsConfig::default(), Default::default()).unwrap();
        let host = "example.test";
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v4b: IpAddr = "192.0.2.2".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        resolver
            .cache()
            .insert(host, RecordType::A.into(), vec![v4, v6, v4b], 120);
        resolver
            .cache()
            .insert(host, RecordType::AAAA.into(), vec![v4, v6], 120);
        for (strategy, expected) in [
            (ResolveStrategy::DualStack, vec![v4, v4b, v6]),
            (ResolveStrategy::PreferIpv6, vec![v6, v4, v4b]),
            (ResolveStrategy::Ipv4Only, vec![v4, v4b]),
            (ResolveStrategy::Ipv6Only, vec![v6]),
        ] {
            assert_eq!(
                resolver
                    .resolve_ips("EXAMPLE.Test.", strategy)
                    .await
                    .unwrap(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn dns_cache_hit_shares_arc_slice_and_cow_borrows_lowercase() {
        use std::borrow::Cow;

        assert!(matches!(
            nebula_core::normalize_domain_cow("api.example.com."),
            Cow::Borrowed("api.example.com")
        ));
        assert!(matches!(
            nebula_core::normalize_domain_cow("API.Example.COM."),
            Cow::Owned(ref s) if s == "api.example.com"
        ));

        let cfg = DnsConfig {
            enabled: true,
            ..DnsConfig::default()
        };
        let resolver = NebulaDnsResolver::with_upstreams(&cfg, Default::default()).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        resolver
            .cache()
            .insert("cached.example.com", RecordType::A.into(), vec![ip], 120);

        let (hit1, ttl1) = resolver
            .resolve_record_shared("cached.example.com", RecordType::A)
            .await
            .unwrap();
        let (hit2, ttl2) = resolver
            .resolve_record_shared("cached.example.com.", RecordType::A)
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&hit1, &hit2),
            "cache hit must share Arc<[IpAddr]>"
        );
        assert_eq!(&*hit1, &[ip]);
        assert!(ttl1 >= 1 && ttl2 >= 1);
    }

    #[tokio::test]
    async fn tcp_dns_long_connection_picks_up_reloaded_resolver() {
        use arc_swap::ArcSwap;

        let make_resolver = |ip: Ipv4Addr| {
            let mut cfg = DnsConfig {
                enabled: true,
                ..DnsConfig::default()
            };
            cfg.hosts
                .insert("reload-tcp.test".into(), vec![IpAddr::V4(ip)]);
            NebulaDnsResolver::with_upstreams(&cfg, Default::default()).unwrap()
        };

        let slot = Arc::new(ArcSwap::from(make_resolver(Ipv4Addr::new(198, 51, 100, 1))));
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let tcp = TcpListener::bind(udp.local_addr().unwrap()).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let srv = DnsServer::from_shared(Arc::clone(&slot), addr, true);
        let c2 = cancel.clone();
        tokio::spawn(async move {
            let _ = srv.serve_sockets(udp, Some(tcp), c2).await;
        });

        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        let query = make_query("reload-tcp.test", RecordType::A);

        let send_and_read = async |c: &mut tokio::net::TcpStream| -> Ipv4Addr {
            c.write_all(&(query.len() as u16).to_be_bytes())
                .await
                .unwrap();
            c.write_all(&query).await.unwrap();
            let mut len_b = [0u8; 2];
            c.read_exact(&mut len_b).await.unwrap();
            let mut resp_b = vec![0u8; u16::from_be_bytes(len_b) as usize];
            c.read_exact(&mut resp_b).await.unwrap();
            let msg = Message::from_vec(&resp_b).unwrap();
            match msg.answers()[0].data() {
                Some(RData::A(a)) => a.0,
                other => panic!("unexpected DNS answer: {other:?}"),
            }
        };

        let ip1 = send_and_read(&mut conn).await;
        assert_eq!(ip1, Ipv4Addr::new(198, 51, 100, 1));

        // Reload resolver behind the SAME persistent TCP connection.
        slot.store(make_resolver(Ipv4Addr::new(198, 51, 100, 2)));

        let ip2 = send_and_read(&mut conn).await;
        assert_eq!(ip2, Ipv4Addr::new(198, 51, 100, 2));

        cancel.cancel();
    }
}
