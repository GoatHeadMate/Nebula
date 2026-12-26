//! End-to-end integration tests verifying Clash Verge Rev / Mihomo v1.19.33 frontend compatibility:
//! - Full Mihomo YAML config parsing (incl. literal `$` in passwords, `GLOBAL`, CSV rules, `PASS`,
//!   `DOMAIN-WILDCARD`, `GEOIP,LAN`, `AND`, `SUB-RULE`, `MATCH`)
//! - TCP `external-controller` (secret auth enforced) & Unix domain socket IPC (`external-controller-unix`,
//!   secret bypassed per Mihomo spec)
//! - Exact Clash REST & WebSocket/streaming payloads (`/`, `/version`, `/configs`, `/proxies`, `/group`,
//!   `/rules`, `/connections`, `/traffic`, `/memory`, `/logs`, `/providers/*`, `/cache/*/flush`, `/dns/query`)
//! - Live `PATCH /configs` port rebinding & `PUT /configs?force=true` reload
//! - Multi-destination SOCKS5 `UDP ASSOCIATE` routing + Fake-IP reverse-mapped reply

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use http::Method;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use nebula_api::ControlPlane;
use nebula_config::{ConfigFormat, load_from_str_with_home};
use nebula_runtime::NebulaKernel;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::connect_async;

async fn http_req(
    addr: SocketAddr,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", addr.to_string());
    if let Some(tok) = bearer {
        builder = builder.header("Authorization", format!("Bearer {tok}"));
    }
    if body.is_some() {
        builder = builder.header("Content-Type", "application/json");
    }
    let req = builder
        .body(Full::new(Bytes::copy_from_slice(
            body.unwrap_or_default().as_bytes(),
        )))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[cfg(unix)]
async fn unix_http_req(sock: &Path, method: Method, path: &str, body: Option<&str>) -> (u16, String) {
    let stream = tokio::net::UnixStream::connect(sock).await.unwrap();
    let (mut client, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost");
    if body.is_some() {
        builder = builder.header("Content-Type", "application/json");
    }
    let req = builder
        .body(Full::new(Bytes::copy_from_slice(
            body.unwrap_or_default().as_bytes(),
        )))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn find_free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt
}

#[tokio::test]
async fn clash_verge_full_yaml_tcp_unix_ws_and_live_rebind() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "nebula-clash-verge-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let unix_sock = tmp_dir.join("verge-mihomo.sock");
    let rule_file = tmp_dir.join("local-rules.yaml");
    std::fs::write(
        &rule_file,
        "payload:\n  - DOMAIN-SUFFIX,localrule.test\n  - IP-CIDR,203.0.113.0/24,no-resolve\n",
    )
    .unwrap();
    let proxy_file = tmp_dir.join("local-proxies.yaml");
    std::fs::write(
        &proxy_file,
        "proxies:\n  - name: Prov-SS\n    type: ss\n    server: 127.0.0.1\n    port: 18388\n    cipher: aes-256-gcm\n    password: \"p$ss${NOT_AN_ENV}\"\n",
    )
    .unwrap();

    let mixed_port = find_free_tcp_port().await;
    let new_mixed_port = find_free_tcp_port().await;
    let api_port = find_free_tcp_port().await;
    let dns_port = find_free_tcp_port().await;

    let clash_yaml = format!(
        r#"
mixed-port: {mixed_port}
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: info
ipv6: false
external-controller: 127.0.0.1:{api_port}
external-controller-unix: {unix_sock}
secret: "verge-secret"
hosts:
  "verge.local": "127.0.0.1"
dns:
  enable: true
  listen: 127.0.0.1:{dns_port}
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "verge.local"
  nameserver:
    - system
sniffer:
  enable: false
proxies:
  - name: "Node-Literal-$PASS"
    type: ss
    server: 127.0.0.1
    port: 18389
    cipher: aes-256-gcm
    password: "literal${{UNSET_VAR}}"
  - name: "Node-WS"
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    tls: true
    network: ws
    ws-opts:
      path: /ws
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Auto
      - "Node-Literal-$PASS"
      - "Node-WS"
      - DIRECT
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies:
      - "Node-Literal-$PASS"
      - DIRECT
proxy-providers:
  MySub:
    type: file
    path: local-proxies.yaml
    interval: 3600
rule-providers:
  LocalRules:
    type: file
    behavior: classical
    format: yaml
    path: local-rules.yaml
    interval: 3600
sub-rules:
  SpecialChain:
    - DOMAIN-SUFFIX,special.test,DIRECT
rules:
  - DOMAIN-SUFFIX,passed.test,PASS
  - DOMAIN-WILDCARD,*.wild.test,DIRECT
  - GEOIP,LAN,DIRECT,no-resolve
  - RULE-SET,LocalRules,DIRECT
  - AND,((NETWORK,TCP),(DST-PORT,8443)),Proxy
  - SUB-RULE,(DOMAIN-SUFFIX,special.test),SpecialChain
  - MATCH,Proxy
"#,
        unix_sock = unix_sock.display()
    );

    let (cfg, report) =
        load_from_str_with_home(&clash_yaml, ConfigFormat::Yaml, Some(&tmp_dir), |_| None)
            .expect("Clash Verge YAML must parse cleanly even with literal ${UNSET_VAR}");
    assert!(
        report
            .warnings
            .iter()
            .all(|w| !w.contains("UNSET_VAR")),
        "unexpected warnings: {:?}",
        report.warnings
    );

    let cfg_path = tmp_dir.join("config.yaml");
    std::fs::write(&cfg_path, &clash_yaml).unwrap();

    let kernel = NebulaKernel::start_with_options(cfg, Some(cfg_path.clone()), Some(tmp_dir.clone()))
        .await
        .unwrap();
    let api_addr: SocketAddr = format!("127.0.0.1:{api_port}").parse().unwrap();

    // Wait briefly for Unix socket listener to bind.
    for _ in 0..40 {
        if unix_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(unix_sock.exists(), "expected Unix socket IPC file to exist");

    // 1. Unauthenticated root OK, auth enforced on TCP /version, bypassed on Unix socket IPC.
    let (st, root_body) = http_req(api_addr, Method::GET, "/", None, None).await;
    assert_eq!(st, 200);
    assert!(root_body.contains("mihomo"));

    let (st, _) = http_req(api_addr, Method::GET, "/version", None, None).await;
    assert_eq!(st, 401);

    let (st, ver_body) = http_req(api_addr, Method::GET, "/version", Some("verge-secret"), None).await;
    assert_eq!(st, 200);
    let ver: Value = serde_json::from_str(&ver_body).unwrap();
    assert_eq!(ver["meta"], true);
    assert!(ver["version"].as_str().unwrap().contains("v1.19.33"));

    #[cfg(unix)]
    {
        let (ust, ubody) = unix_http_req(&unix_sock, Method::GET, "/version", None).await;
        assert_eq!(ust, 200);
        assert!(ubody.contains("v1.19.33"));
    }

    // 2. GET /configs returns real mixed-port (not hardcoded 7890).
    let (st, cfg_body) =
        http_req(api_addr, Method::GET, "/configs", Some("verge-secret"), None).await;
    assert_eq!(st, 200);
    let cfg_json: Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg_json["mixed-port"], mixed_port);
    assert_eq!(cfg_json["mode"], "rule");

    // 3. GET /proxies includes DIRECT, REJECT, GLOBAL, Proxy, Auto, and literal $ node.
    let (st, proxies_body) =
        http_req(api_addr, Method::GET, "/proxies", Some("verge-secret"), None).await;
    assert_eq!(st, 200);
    let proxies_json: Value = serde_json::from_str(&proxies_body).unwrap();
    let pmap = proxies_json["proxies"].as_object().unwrap();
    for required in ["DIRECT", "REJECT", "GLOBAL", "Proxy", "Auto", "Node-Literal-$PASS"] {
        assert!(pmap.contains_key(required), "missing proxy {required}");
    }
    assert_eq!(pmap["GLOBAL"]["type"], "Selector");
    assert_eq!(pmap["Auto"]["type"], "URLTest");

    // 4. PUT /proxies/Auto pins `fixed`, DELETE /proxies/Auto clears it.
    let (st, _) = http_req(
        api_addr,
        Method::PUT,
        "/proxies/Auto",
        Some("verge-secret"),
        Some(r#"{"name":"DIRECT"}"#),
    )
    .await;
    assert_eq!(st, 204);
    let (_, auto_body) =
        http_req(api_addr, Method::GET, "/group/Auto", Some("verge-secret"), None).await;
    let auto_j: Value = serde_json::from_str(&auto_body).unwrap();
    assert_eq!(auto_j["fixed"], "direct");
    let (st, _) =
        http_req(api_addr, Method::DELETE, "/proxies/Auto", Some("verge-secret"), None).await;
    assert_eq!(st, 204);
    let (_, auto_body2) =
        http_req(api_addr, Method::GET, "/group/Auto", Some("verge-secret"), None).await;
    let auto_j2: Value = serde_json::from_str(&auto_body2).unwrap();
    assert!(auto_j2.get("fixed").is_none());

    // 5. GET /rules returns authentic Clash rule types & payloads.
    let (st, rules_body) =
        http_req(api_addr, Method::GET, "/rules", Some("verge-secret"), None).await;
    assert_eq!(st, 200);
    let rules_j: Value = serde_json::from_str(&rules_body).unwrap();
    let rules_arr = rules_j["rules"].as_array().unwrap();
    assert_eq!(rules_arr[0]["type"], "DOMAIN-SUFFIX");
    assert_eq!(rules_arr[0]["proxy"], "PASS");
    assert_eq!(rules_arr[1]["type"], "DOMAIN-WILDCARD");
    assert_eq!(rules_arr[2]["type"], "GEOIP");
    assert_eq!(rules_arr.last().unwrap()["type"], "MATCH");

    // 6. Providers GET & targeted PUT.
    let (st, _) = http_req(
        api_addr,
        Method::PUT,
        "/providers/proxies/MySub",
        Some("verge-secret"),
        None,
    )
    .await;
    assert_eq!(st, 204);
    let (st, pp_body) =
        http_req(api_addr, Method::GET, "/providers/proxies/MySub", Some("verge-secret"), None).await;
    assert_eq!(st, 200);
    let pp_j: Value = serde_json::from_str(&pp_body).unwrap();
    assert_eq!(pp_j["proxies"].as_array().unwrap().len(), 1);
    assert_eq!(pp_j["proxies"][0]["name"], "Prov-SS");

    let (st, _) = http_req(
        api_addr,
        Method::PUT,
        "/providers/rules/LocalRules",
        Some("verge-secret"),
        None,
    )
    .await;
    assert_eq!(st, 204);
    let (_, rp_body) =
        http_req(api_addr, Method::GET, "/providers/rules", Some("verge-secret"), None).await;
    let rp_j: Value = serde_json::from_str(&rp_body).unwrap();
    assert_eq!(rp_j["providers"]["LocalRules"]["ruleCount"], 2);

    // 7. PATCH /configs dynamically rebinds mixed-port live!
    let (st, _) = http_req(
        api_addr,
        Method::PATCH,
        "/configs",
        Some("verge-secret"),
        Some(&format!(r#"{{"mixed-port":{new_mixed_port},"mode":"direct"}}"#)),
    )
    .await;
    assert_eq!(st, 204);
    let tcp_check = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", new_mixed_port)),
    )
    .await;
    assert!(tcp_check.is_ok(), "new mixed-port {new_mixed_port} should be listening after PATCH /configs");

    // 8. Clash WS endpoints emit exact Mihomo schemas: /traffic, /memory, /connections, /logs.
    let (mut ws_traf, _) =
        connect_async(format!("ws://127.0.0.1:{api_port}/traffic?token=verge-secret"))
            .await
            .unwrap();
    let t_msg = tokio::time::timeout(Duration::from_secs(3), ws_traf.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let t_val: Value = serde_json::from_str(t_msg.to_text().unwrap()).unwrap();
    assert!(t_val.get("up").is_some() && t_val.get("down").is_some(), "got {t_val}");

    let (mut ws_mem, _) =
        connect_async(format!("ws://127.0.0.1:{api_port}/memory?token=verge-secret"))
            .await
            .unwrap();
    let m_msg = tokio::time::timeout(Duration::from_secs(3), ws_mem.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let m_val: Value = serde_json::from_str(m_msg.to_text().unwrap()).unwrap();
    assert!(m_val.get("inuse").is_some() && m_val.get("oslimit").is_some(), "got {m_val}");

    let (mut ws_conn, _) =
        connect_async(format!("ws://127.0.0.1:{api_port}/connections?token=verge-secret&interval=200"))
            .await
            .unwrap();
    let c_msg = tokio::time::timeout(Duration::from_secs(3), ws_conn.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let c_val: Value = serde_json::from_str(c_msg.to_text().unwrap()).unwrap();
    assert!(
        c_val.get("downloadTotal").is_some()
            && c_val.get("uploadTotal").is_some()
            && c_val.get("connections").is_some()
            && c_val.get("memory").is_some(),
        "got {c_val}"
    );

    let (mut ws_logs, _) =
        connect_async(format!("ws://127.0.0.1:{api_port}/logs?token=verge-secret&level=info"))
            .await
            .unwrap();
    // Trigger a log message via flush endpoints.
    let (st, _) = http_req(
        api_addr,
        Method::POST,
        "/cache/dns/flush",
        Some("verge-secret"),
        None,
    )
    .await;
    assert_eq!(st, 204);
    let l_msg = tokio::time::timeout(Duration::from_secs(3), ws_logs.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let l_val: Value = serde_json::from_str(l_msg.to_text().unwrap()).unwrap();
    assert!(
        l_val.get("type").is_some() && l_val.get("payload").is_some(),
        "expected Mihomo log schema, got {l_val}"
    );

    // 9. GET /dns/query returns Mihomo Answer JSON.
    let (st, dns_body) = http_req(
        api_addr,
        Method::GET,
        "/dns/query?name=verge.local&type=A",
        Some("verge-secret"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let dns_j: Value = serde_json::from_str(&dns_body).unwrap();
    assert_eq!(dns_j["Answer"][0]["data"], "127.0.0.1");

    // 10. PUT /configs?force=true reloads from disk path.
    let (st, put_body) = http_req(
        api_addr,
        Method::PUT,
        "/configs?force=true",
        Some("verge-secret"),
        Some(&format!(r#"{{"path":"{}"}}"#, cfg_path.display())),
    )
    .await;
    assert_eq!(st, 204, "PUT /configs?force=true failed: {put_body}");

    // 11. POST /restart succeeds.
    let (st, _) = http_req(
        api_addr,
        Method::POST,
        "/restart",
        Some("verge-secret"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // 12. POST /cache/fakeip/flush succeeds.
    let (st, _) = http_req(
        api_addr,
        Method::POST,
        "/cache/fakeip/flush",
        Some("verge-secret"),
        None,
    )
    .await;
    assert_eq!(st, 204);

    kernel.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn socks5_udp_associate_multi_destination_and_fakeip_reply_restore() {
    // Two independent UDP echo servers.
    let echo1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo1_addr = echo1.local_addr().unwrap();
    let echo2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo2_addr = echo2.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo1.recv_from(&mut buf).await {
            let mut out = b"E1:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = echo1.send_to(&out, peer).await;
        }
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo2.recv_from(&mut buf).await {
            let mut out = b"E2:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = echo2.send_to(&out, peer).await;
        }
    });

    // Minimal mock UDP DNS upstream returning 127.0.0.1 for A queries so Fake-IP
    // can allocate 198.18.x.x without static hosts short-circuiting it.
    let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_dns_port = mock_dns.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0x00;
            resp[7] = 0x01;
            resp[8] = 0;
            resp[9] = 0;
            resp[10] = 0;
            resp[11] = 0;
            resp.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 127, 0, 0,
                1,
            ]);
            let _ = mock_dns.send_to(&resp, peer).await;
        }
    });

    let mixed_port = find_free_tcp_port().await;
    let dns_port = find_free_tcp_port().await;
    let yaml = format!(
        r#"
mixed-port: {mixed_port}
mode: rule
dns:
  enable: true
  listen: 127.0.0.1:{dns_port}
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - udp://127.0.0.1:{mock_dns_port}
rules:
  - MATCH,DIRECT
"#
    );
    let (cfg, _) = load_from_str_with_home(&yaml, ConfigFormat::Yaml, None, |_| None).unwrap();
    let kernel = NebulaKernel::start(cfg).await.unwrap();
    let mixed_addr: SocketAddr = format!("127.0.0.1:{mixed_port}").parse().unwrap();
    let dns_addr: SocketAddr = format!("127.0.0.1:{dns_port}").parse().unwrap();

    // Open SOCKS5 UDP ASSOCIATE control channel.
    let mut ctrl = TcpStream::connect(mixed_addr).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    ctrl.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    let relay_ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr = SocketAddr::new(relay_ip.into(), relay_port);

    let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let send_udp = |ip: Ipv4Addr, port: u16, msg: &[u8]| {
        let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
        pkt.extend_from_slice(&ip.octets());
        pkt.extend_from_slice(&port.to_be_bytes());
        pkt.extend_from_slice(msg);
        pkt
    };

    // Send to echo1 and echo2 over the SAME UDP ASSOCIATE session!
    let SocketAddr::V4(e1) = echo1_addr else { panic!() };
    let SocketAddr::V4(e2) = echo2_addr else { panic!() };
    cli_udp
        .send_to(&send_udp(*e1.ip(), e1.port(), b"hello1"), relay_addr)
        .await
        .unwrap();
    cli_udp
        .send_to(&send_udp(*e2.ip(), e2.port(), b"hello2"), relay_addr)
        .await
        .unwrap();

    let mut seen = Vec::new();
    let mut rbuf = [0u8; 2048];
    for _ in 0..2 {
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        seen.push(String::from_utf8_lossy(&rbuf[10..n]).to_string());
    }
    seen.sort();
    assert_eq!(seen, vec!["E1:hello1", "E2:hello2"]);

    // Verify Fake-IP DNS -> UDP -> reply preserves original Fake-IP source!
    let q = build_dns_a_query(0x1111, "fake-udp.test");
    let dns_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    dns_cli.send_to(&q, dns_addr).await.unwrap();
    let (dn, _) = tokio::time::timeout(Duration::from_secs(2), dns_cli.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let fake_ip = Ipv4Addr::new(rbuf[dn - 4], rbuf[dn - 3], rbuf[dn - 2], rbuf[dn - 1]);
    assert_eq!(fake_ip.octets()[0], 198);
    assert_eq!(fake_ip.octets()[1], 18);

    cli_udp
        .send_to(&send_udp(fake_ip, e1.port(), b"via-fakeip"), relay_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let reply_src_ip = Ipv4Addr::new(rbuf[4], rbuf[5], rbuf[6], rbuf[7]);
    assert_eq!(reply_src_ip, fake_ip, "UDP reply must restore Fake-IP");
    assert_eq!(&rbuf[10..n], b"E1:via-fakeip");

    drop(ctrl);
    // Closing the SOCKS5 TCP control socket must promptly cancel and clean up active UDP sessions.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if kernel.tracker().active_count() == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected active UDP connections to drop to 0 after TCP control EOF, got {}",
            kernel.tracker().active_count()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    kernel.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn external_ui_symlink_escape_returns_forbidden() {
    let tmp = std::env::temp_dir().join(format!(
        "nebula-ui-symlink-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let ui_dir = tmp.join("ui");
    std::fs::create_dir_all(&ui_dir).unwrap();
    let secret_file = tmp.join("secret.txt");
    std::fs::write(&secret_file, "top-secret").unwrap();
    std::fs::write(ui_dir.join("index.html"), "<h1>ok</h1>").unwrap();
    std::os::unix::fs::symlink(&secret_file, ui_dir.join("escape.txt")).unwrap();

    let mut cfg = nebula_config::NebulaConfig::default();
    cfg.dns.enabled = false;
    cfg.api.enabled = true;
    cfg.api.listen = "127.0.0.1:0".parse().unwrap();
    cfg.api.external_ui = Some(ui_dir.clone());
    let kernel = NebulaKernel::start(cfg).await.unwrap();
    let api_addr = kernel.bound_addresses().api.unwrap();

    let (st_ok, body_ok) = http_req(api_addr, Method::GET, "/ui/", None, None).await;
    assert_eq!(st_ok, 200);
    assert!(body_ok.contains("ok"));

    let (st_esc, _) = http_req(api_addr, Method::GET, "/ui/escape.txt", None, None).await;
    assert_eq!(st_esc, 403, "symlink escaping external-ui must return 403");

    kernel.shutdown();
    let _ = std::fs::remove_dir_all(&tmp);
}
