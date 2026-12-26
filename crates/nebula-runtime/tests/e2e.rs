//! Full end-to-end integration tests for NebulaKernel on WSL2 loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use futures::StreamExt;
use http::Method;
use nebula_config::{ConfigFormat, load_from_str};
use nebula_runtime::NebulaKernel;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::connect_async;

async fn http_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;

    // Read a framed HTTP response instead of waiting for the socket to close.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, connection) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(connection);
    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", addr.to_string());
    if let Some(token) = bearer {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    if body.is_some() {
        request = request.header("Content-Type", "application/json");
    }
    let request = request
        .body(Full::new(Bytes::copy_from_slice(
            body.unwrap_or_default().as_bytes(),
        )))
        .unwrap();
    let response = client.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
    pkt
}

#[tokio::test]
async fn full_kernel_e2e_mixed_fakeip_api_ws_and_reload() {
    // 1. Local TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 2. Local UDP echo server
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    // 3. Boot NebulaKernel with Mixed inbound, Fake-IP DNS, API with secret, groups & rules
    let cfg_toml = r#"
rules = [
    "domain_suffix:blocked.test -> reject",
    "domain_suffix:echo.test -> select",
    "match_all -> direct",
]

[kernel]
mode = "rule"
find_process_mode = "strict"
default_outbound = "direct"

[api]
enabled = true
listen = "127.0.0.1:0"
secret = "e2e-secret"
enable_ws = true

[dns]
enabled = true
listen = "127.0.0.1:0"
enable_tcp = true

[dns.hosts]
"echo.test" = ["127.0.0.1"]

[dns.fake_ip]
enabled = true
ipv4_cidr = "198.18.0.0/16"
pool_size = 1024
skip_domains = ["echo.test"]

[sniffer]
enabled = true
override_destination = true
parse_pure_ip = true
protocols = ["tls", "http", "quic"]

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:0"
udp = true

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "reject"
type = "reject"

[[groups]]
tag = "select"
type = "selector"
default = "direct"
members = ["direct", "reject"]
"#;

    let (cfg, _) = load_from_str(cfg_toml, ConfigFormat::Toml, |_| None).unwrap();
    let kernel = NebulaKernel::start(cfg).await.unwrap();
    let mixed_addr = kernel.bound_addresses().inbounds["mixed-in"];
    let dns_addr = kernel.bound_addresses().dns.unwrap();
    let api_addr = kernel.bound_addresses().api.unwrap();

    // 4. Mixed port -> HTTP CONNECT -> local TCP echo server
    let mut http_client = TcpStream::connect(mixed_addr).await.unwrap();
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    http_client.write_all(connect_req.as_bytes()).await.unwrap();
    let mut resp = [0u8; 64];
    let n = http_client.read(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp[..n]).contains("200 Connection Established"));
    http_client.write_all(b"nebula-e2e-http").await.unwrap();
    let mut echo_buf = [0u8; 15];
    http_client.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"nebula-e2e-http");
    drop(http_client);

    // 5. Mixed port -> SOCKS5 UDP ASSOCIATE -> local UDP echo server
    let mut ctrl = TcpStream::connect(mixed_addr).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut choice = [0u8; 2];
    ctrl.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [0x05, 0x00]);
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut udp_rep = [0u8; 10];
    ctrl.read_exact(&mut udp_rep).await.unwrap();
    assert_eq!(udp_rep[1], 0x00);
    let relay_ip = Ipv4Addr::new(udp_rep[4], udp_rep[5], udp_rep[6], udp_rep[7]);
    let relay_port = u16::from_be_bytes([udp_rep[8], udp_rep[9]]);
    let relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
    let SocketAddr::V4(echo_v4) = udp_echo_addr else {
        panic!("expected ipv4 echo");
    };
    pkt.extend_from_slice(&echo_v4.ip().octets());
    pkt.extend_from_slice(&echo_v4.port().to_be_bytes());
    pkt.extend_from_slice(b"nebula-e2e-udp");

    let mut rbuf = [0u8; 128];
    let mut got_len = None;
    for _ in 0..3 {
        client_udp.send_to(&pkt, relay_addr).await.unwrap();
        if let Ok(Ok((rn, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(800),
            client_udp.recv_from(&mut rbuf),
        )
        .await
        {
            got_len = Some(rn);
            break;
        }
    }
    let rn = got_len.expect("SOCKS5 UDP echo timed out after 3 attempts");
    assert!(rbuf[..rn].ends_with(b"nebula-e2e-udp"));
    drop(ctrl);

    // 6. Fake-IP DNS query for blocked.test returns 198.18.x.x -> connecting to it gets rejected
    let dns_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_query = build_dns_a_query(0x7777, "blocked.test");
    let mut dns_resp = [0u8; 512];
    let mut got_dn = None;
    for _ in 0..3 {
        dns_client.send_to(&dns_query, dns_addr).await.unwrap();
        if let Ok(Ok((dn, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            dns_client.recv_from(&mut dns_resp),
        )
        .await
        {
            got_dn = Some(dn);
            break;
        }
    }
    let dn = got_dn.expect("Fake-IP UDP DNS timed out after 3 attempts");
    let fake_ip_bytes = &dns_resp[dn - 4..dn];
    let fake_ip = Ipv4Addr::new(
        fake_ip_bytes[0],
        fake_ip_bytes[1],
        fake_ip_bytes[2],
        fake_ip_bytes[3],
    );
    assert_eq!(fake_ip.octets()[0], 198);
    assert_eq!(fake_ip.octets()[1], 18);
    // Actually connect to the Fake-IP via mixed port and verify blocked.test rule rejects it.
    let mut c_fake = TcpStream::connect(mixed_addr).await.unwrap();
    c_fake
        .write_all(format!("CONNECT {fake_ip}:443 HTTP/1.1\r\nHost: {fake_ip}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut fake_resp = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        c_fake.read_to_end(&mut fake_resp),
    )
    .await;
    // Either rejected before 200 or immediately closed after 200 with zero forwarded payload.
    let fake_txt = String::from_utf8_lossy(&fake_resp);
    if let Some((_, body)) = fake_txt.split_once("\r\n\r\n") {
        assert!(body.is_empty(), "Fake-IP blocked.test unexpectedly forwarded body: {body:?}");
    }

    // 7. Control API auth check (401 without token, 200 with Bearer token)
    let (unauth_status, _) = http_request(api_addr, Method::GET, "/v1/info", None, None).await;
    assert_eq!(unauth_status, 401);

    let (info_status, info_body) =
        http_request(api_addr, Method::GET, "/v1/info", Some("e2e-secret"), None).await;
    assert_eq!(info_status, 200);
    let info_json: Value = serde_json::from_str(&info_body).unwrap();
    assert_eq!(info_json["mode"], "rule");

    // 8. API group selection
    let (sel_status, _) = http_request(
        api_addr,
        Method::PUT,
        "/v1/groups/select/select",
        Some("e2e-secret"),
        Some(r#"{"member":"reject"}"#),
    )
    .await;
    assert_eq!(sel_status, 200);

    let (grp_status, grp_body) = http_request(
        api_addr,
        Method::GET,
        "/v1/groups",
        Some("e2e-secret"),
        None,
    )
    .await;
    assert_eq!(grp_status, 200);
    let groups: Value = serde_json::from_str(&grp_body).unwrap();
    assert_eq!(groups[0]["selected"], "reject");

    // 9. API explain endpoint
    let (exp_status, exp_body) = http_request(
        api_addr,
        Method::POST,
        "/v1/rules/explain",
        Some("e2e-secret"),
        Some(r#"{"target":"app.blocked.test:443","network":"tcp"}"#),
    )
    .await;
    assert_eq!(exp_status, 200);
    let exp_json: Value = serde_json::from_str(&exp_body).unwrap();
    assert_eq!(exp_json["action"]["action"], "reject");

    // 10. WebSocket connections snapshot stream
    let ws_url = format!(
        "ws://127.0.0.1:{}/v1/ws/connections?token=e2e-secret",
        api_addr.port()
    );
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    let msg = tokio::time::timeout(std::time::Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let ws_text = msg.into_text().unwrap();
    assert!(ws_text.contains("snapshot"));

    // 11. Hot reload via API (switches mode to global direct) — selector choice must persist!
    let reload_toml = cfg_toml.replace("mode = \"rule\"", "mode = \"direct\"");
    let reload_payload = serde_json::json!({ "raw": reload_toml, "format": "toml" }).to_string();
    let (rel_status, _) = http_request(
        api_addr,
        Method::POST,
        "/v1/config/reload",
        Some("e2e-secret"),
        Some(&reload_payload),
    )
    .await;
    assert_eq!(rel_status, 200);

    let (_, info2_body) =
        http_request(api_addr, Method::GET, "/v1/info", Some("e2e-secret"), None).await;
    let info2: Value = serde_json::from_str(&info2_body).unwrap();
    assert_eq!(info2["mode"], "direct");

    let (_, grp_after_body) = http_request(
        api_addr,
        Method::GET,
        "/v1/groups",
        Some("e2e-secret"),
        None,
    )
    .await;
    let grp_after: Value = serde_json::from_str(&grp_after_body).unwrap();
    assert_eq!(grp_after[0]["selected"], "reject");

    // 12. v1 /v1/mode + Mihomo/Clash-compatible API adapter endpoints
    let (m_status, m_body) = http_request(
        api_addr,
        Method::PUT,
        "/v1/mode",
        Some("e2e-secret"),
        Some(r#"{"mode":"global"}"#),
    )
    .await;
    assert_eq!(m_status, 200);
    assert!(m_body.contains("global"));

    let (v_status, v_body) =
        http_request(api_addr, Method::GET, "/version", Some("e2e-secret"), None).await;
    assert_eq!(v_status, 200);
    assert!(v_body.to_ascii_lowercase().contains("nebula"));
    assert!(v_body.contains("v1.19.33"));
    assert!(v_body.contains("\"meta\":true"));

    let (px_status, px_body) =
        http_request(api_addr, Method::GET, "/proxies", Some("e2e-secret"), None).await;
    assert_eq!(px_status, 200);
    let px_json: Value = serde_json::from_str(&px_body).unwrap();
    assert_eq!(px_json["proxies"]["select"]["now"], "reject");

    let (put_px_status, _) = http_request(
        api_addr,
        Method::PUT,
        "/proxies/select",
        Some("e2e-secret"),
        Some(r#"{"name":"direct"}"#),
    )
    .await;
    assert_eq!(put_px_status, 204);

    let (patch_status, _) = http_request(
        api_addr,
        Method::PATCH,
        "/configs",
        Some("e2e-secret"),
        Some(r#"{"mode":"rule"}"#),
    )
    .await;
    assert_eq!(patch_status, 204);

    let (cc_status, cc_body) = http_request(
        api_addr,
        Method::GET,
        "/connections",
        Some("e2e-secret"),
        None,
    )
    .await;
    assert_eq!(cc_status, 200);
    let cc_json: Value = serde_json::from_str(&cc_body).unwrap();
    assert!(cc_json["connections"].is_array());

    let (fk_status, _) = http_request(
        api_addr,
        Method::POST,
        "/cache/fakeip/flush",
        Some("e2e-secret"),
        None,
    )
    .await;
    assert_eq!(fk_status, 204);

    let (mem_status, mem_body) =
        http_request(api_addr, Method::GET, "/memory", Some("e2e-secret"), None).await;
    assert_eq!(mem_status, 200);
    let mem_json: Value = serde_json::from_str(&mem_body).unwrap();
    assert!(mem_json["inuse"].is_u64());

    kernel.shutdown();
}

#[tokio::test]
async fn max_connections_enforced() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });

    let cfg_toml = r#"
rules = ["match_all -> direct"]

[kernel]
mode = "rule"
max_connections = 1

[sniffer]
enabled = false

[dns]
enabled = false

[[inbounds]]
tag = "mixed"
type = "mixed"
listen = "127.0.0.1:0"

[[outbounds]]
tag = "direct"
type = "direct"
"#;
    let (cfg, _) = load_from_str(cfg_toml, ConfigFormat::Toml, |_| None).unwrap();
    let kernel = NebulaKernel::start(cfg).await.unwrap();
    let mixed = kernel.bound_addresses().inbounds["mixed"];

    // Hold 1 active TCP tunnel open.
    let mut c1 = TcpStream::connect(mixed).await.unwrap();
    c1.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut r1 = [0u8; 64];
    let n1 = c1.read(&mut r1).await.unwrap();
    assert!(String::from_utf8_lossy(&r1[..n1]).contains("200"));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 2nd concurrent tunnel should be closed by max_connections=1 after CONNECT 200.
    let mut c2 = TcpStream::connect(mixed).await.unwrap();
    c2.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf2 = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), c2.read_to_end(&mut buf2))
        .await
        .unwrap();
    // Connection should have been dropped without forwarding data.
    assert!(kernel.bound_addresses().inbounds.contains_key("mixed"));
    let txt2 = String::from_utf8_lossy(&buf2);
    if let Some((_, body)) = txt2.split_once("\r\n\r\n") {
        assert!(
            body.is_empty(),
            "2nd connection should not forward data when max_connections=1, got {body:?}"
        );
    }

    drop(c1);
    kernel.shutdown();
}

#[tokio::test]
async fn geodata_update_api_and_clash_endpoint() {
    use bytes::Bytes;
    use http::{Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    // Serve a minimal valid geosite.dat with TEST -> example.com
    let mut dom = vec![0x08, 0x02, 0x12, 11];
    dom.extend_from_slice(b"example.com");
    let mut gs = vec![0x0A, 4];
    gs.extend_from_slice(b"TEST");
    gs.push(0x12);
    gs.push(dom.len() as u8);
    gs.extend_from_slice(&dom);
    let mut dat = vec![0x0A, gs.len() as u8];
    dat.extend_from_slice(&gs);

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = srv_listener.accept().await else {
                break;
            };
            let payload = dat.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let inm = req
                        .headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    let d = payload.clone();
                    async move {
                        if inm.as_deref() == Some("\"e2e-g1\"") {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::NOT_MODIFIED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        } else {
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(header::ETAG, "\"e2e-g1\"")
                                .body(Full::new(Bytes::from(d)))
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

    let dir = std::env::temp_dir().join("nebula-e2e-geodata");
    let _ = std::fs::remove_dir_all(&dir);
    let cfg_toml = format!(
        r#"
rules = ["geosite:test -> direct", "match_all -> reject"]

[kernel]
mode = "rule"
geodata_dir = "{}"

[kernel.geodata]
auto_update = false
geoip_url = ""
geosite_url = "http://127.0.0.1:{}/geosite.dat"

[api]
enabled = true
listen = "127.0.0.1:0"
clash_compat = true

[dns]
enabled = false

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "reject"
type = "reject"
"#,
        dir.to_string_lossy().replace('\\', "/"),
        srv_addr.port()
    );
    let (cfg, _) = load_from_str(&cfg_toml, ConfigFormat::Toml, |_| None).unwrap();
    let kernel = NebulaKernel::start(cfg).await.unwrap();
    let api_addr = kernel.bound_addresses().api.unwrap();

    // 1. Trigger /v1/geodata/update -> downloads geosite.dat and hot-reloads router
    let (st, body) = http_request(api_addr, Method::POST, "/v1/geodata/update", None, None).await;
    assert_eq!(st, 200, "body={body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["geosite_updated"], true);

    // 2. Now explain api.example.com:443 must match geosite:test -> direct!
    let (es, ebody) = http_request(
        api_addr,
        Method::POST,
        "/v1/rules/explain",
        None,
        Some(r#"{"target":"api.example.com:443","network":"tcp"}"#),
    )
    .await;
    assert_eq!(es, 200);
    let ej: Value = serde_json::from_str(&ebody).unwrap();
    assert_eq!(ej["action"]["action"], "direct");

    // 3. Clash-compatible POST /configs/geo returns 204 (ETag 304 Not Modified)
    let (cst, _) = http_request(api_addr, Method::POST, "/configs/geo", None, None).await;
    assert_eq!(cst, 204);

    kernel.shutdown();
    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn continuous_hot_reload_and_connection_churn_stability() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let cfg_for_round = |round: usize| {
        let mode = if round % 2 == 0 { "rule" } else { "direct" };
        let toml = format!(
            r#"
rules = ["match_all -> direct"]

[kernel]
mode = "{mode}"
find_process_mode = "off"
default_outbound = "direct"

[api]
enabled = false

[dns]
enabled = false

[sniffer]
enabled = false

[[inbounds]]
tag = "mixed"
type = "mixed"
listen = "127.0.0.1:0"

[[outbounds]]
tag = "direct"
type = "direct"
"#
        );
        load_from_str(&toml, ConfigFormat::Toml, |_| None)
            .unwrap()
            .0
    };

    let kernel = NebulaKernel::start(cfg_for_round(0)).await.unwrap();
    let proxy = kernel.bound_addresses().inbounds["mixed"];
    let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut rss_at_10 = 0u64;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut rss_at_30 = 0u64;
    for round in 1..=30 {
        kernel.reload(cfg_for_round(round)).unwrap();
        for _ in 0..4 {
            let mut c = TcpStream::connect(proxy).await.unwrap();
            let _ = c.set_nodelay(true);
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = [0u8; 128];
            let mut pos = 0;
            loop {
                let n = c.read(&mut resp[pos..]).await.unwrap();
                assert!(n > 0);
                pos += n;
                if resp[..pos].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            c.write_all(b"churn-check").await.unwrap();
            let mut out = [0u8; 11];
            c.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"churn-check");
            c.shutdown().await.unwrap();
        }
        #[cfg(target_os = "linux")]
        {
            if round == 10 || round == 30 {
                let rss = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|txt| {
                        txt.lines().find_map(|l| {
                            l.strip_prefix("VmRSS:")
                                .and_then(|r| r.split_whitespace().next())
                                .and_then(|v| v.parse::<u64>().ok())
                                .map(|kb| kb * 1024)
                        })
                    })
                    .unwrap_or(0);
                if round == 10 {
                    rss_at_10 = rss;
                } else {
                    rss_at_30 = rss;
                }
            }
        }
    }

    // Wait briefly for relay tasks to drop SessionGuards.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        nebula_api::ControlPlane::info(kernel.as_ref()).active_connections,
        0
    );
    if rss_at_10 > 0 && rss_at_30 > 0 {
        let growth = rss_at_30.saturating_sub(rss_at_10);
        assert!(
            growth < 32 * 1024 * 1024,
            "unexpected RSS growth across 20 reload rounds: {growth} bytes"
        );
    }

    kernel.shutdown();
    echo_srv.abort();
}
