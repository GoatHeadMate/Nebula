//! Local, network-independent benchmarks. Run with cargo run --release -p nebula-runtime --example hot_paths.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use nebula_config::{DnsConfig, NebulaConfig, parse_shorthand_rule};
use nebula_core::{ConnTracker, Network, SessionMetadata, copy_bidirectional_counted};
use nebula_dns::NebulaDnsResolver;
use nebula_router::CompiledRouter;
use std::{
    hint::black_box,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncWriteExt, duplex};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let tracker = ConnTracker::default();
    let session = SessionMetadata::new(
        "in",
        "mixed",
        Network::Tcp,
        "127.0.0.1:8000".parse().unwrap(),
        "api.svc9999.test:443".parse().unwrap(),
    );
    let t = Instant::now();
    for _ in 0..100_000 {
        let c = tracker.register(session.clone());
        black_box(tracker.unregister(c.id));
    }
    println!(
        "tracker ns/pair {:.1}",
        t.elapsed().as_nanos() as f64 / 100_000.
    );
    for (n, count) in [(5, 100_000), (10_000, 1_000)] {
        let mut config = NebulaConfig::default();
        for i in 0..n {
            config.rules.push(
                parse_shorthand_rule(&format!("domain_suffix:svc{i}.test -> reject")).unwrap(),
            );
        }
        let router = CompiledRouter::compile(&config, Default::default(), None, None).unwrap();
        for host in ["api.svc0.test:443", "api.svc9999.test:443", "miss.test:443"] {
            let mut meta = session.clone();
            meta.dst = host.parse().unwrap();
            let t = Instant::now();
            for _ in 0..count {
                black_box(router.match_session(black_box(&meta), None).await.unwrap());
            }
            println!(
                "rules={n} {host} ns/session {:.1}",
                t.elapsed().as_nanos() as f64 / count as f64
            );
        }
    }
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
    println!("relay MiB/s {:.1}", 512.0 / t.elapsed().as_secs_f64());

    // DNS cache-hit benchmark (shared Arc<[IpAddr]> + Cow lowercase lookup).
    let dns_cfg = DnsConfig {
        enabled: true,
        ..DnsConfig::default()
    };
    let resolver = NebulaDnsResolver::with_upstreams(&dns_cfg, Default::default()).unwrap();
    let sample_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    resolver
        .cache()
        .insert("api.cached.example.com", 1, vec![sample_ip], 300);
    let q_count = 200_000usize;
    let t_dns = Instant::now();
    for _ in 0..q_count {
        black_box(
            resolver
                .resolve_record_shared(
                    black_box("api.cached.example.com"),
                    nebula_dns::RecordType::A,
                )
                .await
                .unwrap(),
        );
    }
    let dt_dns = t_dns.elapsed().as_secs_f64();
    println!(
        "dns_cache_hit qps {:.0} ({:.1} ns/op)",
        q_count as f64 / dt_dns,
        dt_dns * 1e9 / q_count as f64
    );
}
