//! Repeatable kernel latency, throughput, and multi-core contention benchmarks.
//! Run with: `cargo run --release -p nebula-runtime --example perf_suite`

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nebula_config::{ConfigFormat, load_from_str};
use nebula_core::{ConnTracker, Network, SessionMetadata, copy_bidirectional_counted};
use nebula_runtime::NebulaKernel;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Barrier;

fn percentile_us(samples: &mut [f64], p: f64) -> f64 {
    samples.sort_by(|a, b| a.total_cmp(b));
    let idx = ((samples.len().saturating_sub(1)) as f64 * p).round() as usize;
    samples[idx]
}

async fn start_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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
    addr
}

async fn start_sink_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut received = 0u64;
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    received += n as u64;
                }
                let _ = s.write_all(&received.to_be_bytes()).await;
                let _ = s.flush().await;
            });
        }
    });
    addr
}

/// Minimal valid TLS 1.2 ClientHello containing a single SNI extension.
fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_list = Vec::with_capacity(3 + name.len());
    sni_list.push(0x00); // host_name
    sni_list.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(name);

    let mut sni_ext_data = Vec::with_capacity(2 + sni_list.len());
    sni_ext_data.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_ext_data.extend_from_slice(&sni_list);

    let mut exts = Vec::with_capacity(4 + sni_ext_data.len());
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
    exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext_data);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // Random
    body.push(0x00); // Session ID len
    body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]); // Cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // Compression methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let blen = body.len();
    hs.extend_from_slice(&[
        ((blen >> 16) & 0xff) as u8,
        ((blen >> 8) & 0xff) as u8,
        (blen & 0xff) as u8,
    ]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Local mock UDP DNS server answering every A query with `127.0.0.1` and TTL=0.
async fn start_mock_udp_dns() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let mut pos = 12;
            while pos < n && buf[pos] != 0 {
                pos += 1 + buf[pos] as usize;
            }
            let qend = (pos + 5).min(n);
            let mut resp = Vec::with_capacity(qend + 16);
            resp.extend_from_slice(&buf[0..2]); // ID
            resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1
            resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
            resp.extend_from_slice(&buf[12..qend]);
            // Answer: pointer to name (0xc00c), TYPE A, CLASS IN, TTL 0, RDLEN 4, 127.0.0.1
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 127, 0, 0,
                1,
            ]);
            let _ = sock.send_to(&resp, peer).await;
        }
    });
    addr
}

async fn read_connect_200(stream: &mut TcpStream) {
    let mut resp = [0u8; 128];
    let mut pos = 0;
    loop {
        let n = stream.read(&mut resp[pos..]).await.unwrap();
        assert!(n > 0, "unexpected EOF waiting for HTTP 200");
        pos += n;
        if resp[..pos].windows(4).any(|w| w == b"\r\n\r\n") {
            assert!(resp[..pos].starts_with(b"HTTP/1.1 200"));
            return;
        }
    }
}

async fn bench_connect_stages(
    proxy: SocketAddr,
    target: &str,
    count: usize,
) -> (f64, f64, f64, f64, f64, f64, f64, f64) {
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let mut tcp_s = Vec::with_capacity(count);
    let mut c200_s = Vec::with_capacity(count);
    let mut echo_s = Vec::with_capacity(count);
    let mut total_s = Vec::with_capacity(count);

    // Warmup
    for _ in 0..10 {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        let _ = s.set_nodelay(true);
        s.write_all(req.as_bytes()).await.unwrap();
        read_connect_200(&mut s).await;
        s.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
    }

    for _ in 0..count {
        let t0 = Instant::now();
        let mut s = TcpStream::connect(proxy).await.unwrap();
        let _ = s.set_nodelay(true);
        let t1 = Instant::now();
        s.write_all(req.as_bytes()).await.unwrap();
        read_connect_200(&mut s).await;
        let t2 = Instant::now();
        s.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        let t3 = Instant::now();
        assert_eq!(&b, b"ping");

        tcp_s.push(t1.duration_since(t0).as_secs_f64() * 1e6);
        c200_s.push(t2.duration_since(t1).as_secs_f64() * 1e6);
        echo_s.push(t3.duration_since(t2).as_secs_f64() * 1e6);
        total_s.push(t3.duration_since(t0).as_secs_f64() * 1e6);
    }

    (
        percentile_us(&mut tcp_s, 0.5),
        percentile_us(&mut tcp_s, 0.95),
        percentile_us(&mut c200_s, 0.5),
        percentile_us(&mut c200_s, 0.95),
        percentile_us(&mut echo_s, 0.5),
        percentile_us(&mut echo_s, 0.95),
        percentile_us(&mut total_s, 0.5),
        percentile_us(&mut total_s, 0.95),
    )
}

fn process_cpu_seconds() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        if rc == 0 {
            return Some(ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9);
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

async fn bench_loopback_throughput(
    proxy: SocketAddr,
    sink: SocketAddr,
    conns: usize,
    bytes_per_conn: usize,
) -> (f64, Option<f64>) {
    let req = format!("CONNECT {sink} HTTP/1.1\r\nHost: {sink}\r\n\r\n");
    let chunk = Arc::new(vec![0x5Au8; 64 * 1024]);
    let barrier = Arc::new(Barrier::new(conns));
    let cpu0 = process_cpu_seconds();
    let mut handles = Vec::with_capacity(conns);
    for _ in 0..conns {
        let req = req.clone();
        let chunk = Arc::clone(&chunk);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(proxy).await.unwrap();
            let _ = s.set_nodelay(true);
            s.write_all(req.as_bytes()).await.unwrap();
            read_connect_200(&mut s).await;
            barrier.wait().await;
            let t0 = Instant::now();
            let mut remaining = bytes_per_conn;
            while remaining > 0 {
                let n = remaining.min(chunk.len());
                s.write_all(&chunk[..n]).await.unwrap();
                remaining -= n;
            }
            s.shutdown().await.unwrap();
            let mut ack = [0u8; 8];
            s.read_exact(&mut ack).await.unwrap();
            assert_eq!(u64::from_be_bytes(ack), bytes_per_conn as u64);
            t0
        }));
    }
    let mut earliest = None::<Instant>;
    for h in handles {
        let t0 = h.await.unwrap();
        earliest = Some(match earliest {
            Some(prev) => prev.min(t0),
            None => t0,
        });
    }
    let elapsed = earliest.unwrap().elapsed().as_secs_f64();
    let cpu1 = process_cpu_seconds();
    let total_mib = (conns * bytes_per_conn) as f64 / (1024.0 * 1024.0);
    let cpu_s_per_gib = match (cpu0, cpu1) {
        (Some(a), Some(b)) => Some((b - a).max(0.0) / (total_mib / 1024.0)),
        _ => None,
    };
    (total_mib / elapsed, cpu_s_per_gib)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let echo_addr = start_echo_server().await;
    let sink_addr = start_sink_server().await;

    // 1. Direct IP CONNECT (sniffer=false, dns=false, api=false)
    let raw_cfg = r#"
rules = ["match_all -> direct"]

[kernel]
mode = "rule"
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
"#;
    let (cfg, _) = load_from_str(raw_cfg, ConfigFormat::Toml, |_| None).unwrap();
    let kernel = NebulaKernel::start(cfg).await.unwrap();
    let proxy = kernel.bound_addresses().inbounds["mixed"];

    let (tp50, tp95, cp50, cp95, ep50, ep95, tot50, tot95) =
        bench_connect_stages(proxy, &echo_addr.to_string(), 200).await;
    println!("connect_raw.tcp_connect_us   p50={tp50:.1} p95={tp95:.1}");
    println!("connect_raw.connect_200_us   p50={cp50:.1} p95={cp95:.1}");
    println!("connect_raw.first_echo_us    p50={ep50:.1} p95={ep95:.1}");
    println!("connect_raw.total_ttfb_us    p50={tot50:.1} p95={tot95:.1}");

    let (mb1, cpu1) = bench_loopback_throughput(proxy, sink_addr, 1, 64 * 1024 * 1024).await;
    let (mb4, cpu4) = bench_loopback_throughput(proxy, sink_addr, 4, 32 * 1024 * 1024).await;
    match cpu1 {
        Some(c) => println!("loopback_1conn_mib_s         {mb1:.1} cpu_s_per_gib={c:.3}"),
        None => println!("loopback_1conn_mib_s         {mb1:.1}"),
    }
    match cpu4 {
        Some(c) => println!("loopback_4conn_mib_s         {mb4:.1} cpu_s_per_gib={c:.3}"),
        None => println!("loopback_4conn_mib_s         {mb4:.1}"),
    }
    kernel.shutdown();

    // 2. Domain + DNS + Sniffer active (override_destination = false)
    let real_cfg = r#"
rules = [
    "ip_cidr:10.0.0.0/8 -> reject",
    "match_all -> direct",
]

[kernel]
mode = "rule"
find_process_mode = "off"
default_outbound = "direct"

[api]
enabled = false

[dns]
enabled = true
listen = "127.0.0.1:0"
enable_tcp = false

[dns.hosts]
"bench.test" = ["127.0.0.1"]

[sniffer]
enabled = true
override_destination = false
timeout_ms = 50

[[inbounds]]
tag = "mixed"
type = "mixed"
listen = "127.0.0.1:0"

[[outbounds]]
tag = "direct"
type = "direct"
"#;
    let (cfg2, _) = load_from_str(real_cfg, ConfigFormat::Toml, |_| None).unwrap();
    let kernel2 = NebulaKernel::start(cfg2).await.unwrap();
    let proxy2 = kernel2.bound_addresses().inbounds["mixed"];
    let target_dom = format!("bench.test:{}", echo_addr.port());
    let (_, _, _, _, _, _, dtot50, dtot95) = bench_connect_stages(proxy2, &target_dom, 100).await;
    println!("connect_dns_hosts.ttfb_us    p50={dtot50:.1} p95={dtot95:.1}");
    kernel2.shutdown();

    // 2b. Real TLS ClientHello SNI sniffing with override_destination = true
    let sniff_cfg = r#"
rules = [
    "domain_suffix:sniff.test -> direct",
    "match_all -> reject",
]

[kernel]
mode = "rule"
find_process_mode = "off"
default_outbound = "direct"

[api]
enabled = false

[dns]
enabled = true
listen = "127.0.0.1:0"
enable_tcp = false

[dns.hosts]
"sniff.test" = ["127.0.0.1"]

[sniffer]
enabled = true
override_destination = true
parse_pure_ip = true
timeout_ms = 200

[[inbounds]]
tag = "mixed"
type = "mixed"
listen = "127.0.0.1:0"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "reject"
type = "reject"
"#;
    let (cfg_s, _) = load_from_str(sniff_cfg, ConfigFormat::Toml, |_| None).unwrap();
    let kernel_s = NebulaKernel::start(cfg_s).await.unwrap();
    let proxy_s = kernel_s.bound_addresses().inbounds["mixed"];
    let req_s = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    let client_hello = build_tls_client_hello("sniff.test");
    let mut sniff_samples = Vec::with_capacity(100);
    let mut echo_buf = vec![0u8; client_hello.len()];
    for i in 0..105 {
        let t0 = Instant::now();
        let mut s = TcpStream::connect(proxy_s).await.unwrap();
        let _ = s.set_nodelay(true);
        s.write_all(req_s.as_bytes()).await.unwrap();
        read_connect_200(&mut s).await;
        s.write_all(&client_hello).await.unwrap();
        s.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(echo_buf, client_hello);
        if i >= 5 {
            sniff_samples.push(t0.elapsed().as_secs_f64() * 1e6);
        }
    }
    println!(
        "connect_tls_sniff.ttfb_us    p50={:.1} p95={:.1}",
        percentile_us(&mut sniff_samples, 0.5),
        percentile_us(&mut sniff_samples, 0.95)
    );
    kernel_s.shutdown();

    // 2c. Real uncached UDP DNS lookup (TTL=0 unique subdomains) + IP rule
    let dns_mock = start_mock_udp_dns().await;
    let live_dns_cfg = format!(
        r#"
rules = [
    "ip_cidr:10.0.0.0/8 -> reject",
    "match_all -> direct",
]

[kernel]
mode = "rule"
find_process_mode = "off"
default_outbound = "direct"

[api]
enabled = false

[dns]
enabled = true
listen = "127.0.0.1:0"
enable_tcp = false
min_ttl = 0
default_upstreams = ["local"]

[[dns.upstreams]]
tag = "local"
type = "udp"
address = "{dns_mock}"

[sniffer]
enabled = false

[[inbounds]]
tag = "mixed"
type = "mixed"
listen = "127.0.0.1:0"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "reject"
type = "reject"
"#
    );
    let (cfg_d, _) = load_from_str(&live_dns_cfg, ConfigFormat::Toml, |_| None).unwrap();
    let kernel_d = NebulaKernel::start(cfg_d).await.unwrap();
    let proxy_d = kernel_d.bound_addresses().inbounds["mixed"];
    let mut dns_samples = Vec::with_capacity(100);
    for i in 0..105 {
        let dom = format!("q{i}.live.bench.test:{}", echo_addr.port());
        let req_d = format!("CONNECT {dom} HTTP/1.1\r\nHost: {dom}\r\n\r\n");
        let t0 = Instant::now();
        let mut s = TcpStream::connect(proxy_d).await.unwrap();
        let _ = s.set_nodelay(true);
        s.write_all(req_d.as_bytes()).await.unwrap();
        read_connect_200(&mut s).await;
        s.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        if i >= 5 {
            dns_samples.push(t0.elapsed().as_secs_f64() * 1e6);
        }
    }
    println!(
        "connect_live_dns.ttfb_us     p50={:.1} p95={:.1}",
        percentile_us(&mut dns_samples, 0.5),
        percentile_us(&mut dns_samples, 0.95)
    );
    kernel_d.shutdown();

    // 3. In-memory bidirectional relay (512 MiB)
    let tracker = ConnTracker::default();
    let data = vec![1u8; 64 * 1024];
    let (mut client, a) = duplex(256 * 1024);
    let (b, mut server) = duplex(256 * 1024);
    let t = Instant::now();
    let send = async {
        for _ in 0..8192 {
            client.write_all(&data).await.unwrap();
        }
        client.shutdown().await.unwrap();
    };
    let receive = async {
        server.shutdown().await.unwrap();
        tokio::io::copy(&mut server, &mut tokio::io::sink())
            .await
            .unwrap()
    };
    let relay = copy_bidirectional_counted(
        a,
        b,
        Duration::from_secs(30),
        Arc::default(),
        Arc::default(),
        Some(tracker.stats()),
        Default::default(),
    );
    let (_, bytes, counts) = tokio::join!(send, receive, relay);
    assert_eq!(bytes, 512 * 1024 * 1024);
    assert_eq!(counts.unwrap(), (bytes, 0));
    println!(
        "mem_relay_512m_mib_s         {:.1}",
        512.0 / t.elapsed().as_secs_f64()
    );

    // 4. 8-task TrafficStats + ConnTracker contention
    let stats_tracker = Arc::new(ConnTracker::default());
    let mut tasks = Vec::new();
    let t_stats = Instant::now();
    for _ in 0..8 {
        let s = stats_tracker.stats();
        tasks.push(tokio::spawn(async move {
            for _ in 0..100_000 {
                s.add_upload(1024);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let stats_ns = t_stats.elapsed().as_nanos() as f64 / 800_000.0;
    println!(
        "contention_4w8t_stats_mops   {:.2} ({stats_ns:.1} ns/op)",
        1000.0 / stats_ns
    );

    let mut ttasks = Vec::new();
    let t_trk = Instant::now();
    for _ in 0..8 {
        let tr = Arc::clone(&stats_tracker);
        ttasks.push(tokio::spawn(async move {
            let meta = SessionMetadata::new(
                "in",
                "mixed",
                Network::Tcp,
                "127.0.0.1:8000".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            );
            for _ in 0..10_000 {
                let _g = tr.track(meta.clone());
            }
        }));
    }
    for task in ttasks {
        task.await.unwrap();
    }
    let trk_ns = t_trk.elapsed().as_nanos() as f64 / 80_000.0;
    println!("contention_8t_track_ns_op    {trk_ns:.1}");

    let mut utasks = Vec::new();
    let t_utrk = Instant::now();
    for _ in 0..8 {
        let tr = Arc::clone(&stats_tracker);
        utasks.push(tokio::spawn(async move {
            let base = SessionMetadata::new(
                "in",
                "mixed",
                Network::Tcp,
                "127.0.0.1:8000".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            );
            for _ in 0..10_000 {
                let mut m = base.clone();
                m.id = nebula_core::ConnId::next();
                let _g = tr.track(m);
            }
        }));
    }
    for task in utasks {
        task.await.unwrap();
    }
    let utrk_ns = t_utrk.elapsed().as_nanos() as f64 / 80_000.0;
    println!("contention_8t_track_uniq_ns  {utrk_ns:.1}");
}
