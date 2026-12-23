//! Nebula CLI binary: `run`, `check`, `explain`, `ruleset`, and `keygen`.

#![forbid(unsafe_code)]

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use base64::Engine;
use clap::{Parser, Subcommand, ValueEnum};
use nebula_config::load_from_file;
use nebula_core::{Network, TargetAddr};
use nebula_inbound::generate_tproxy_nftables;
use nebula_provider::update_geodata;
use nebula_router::{
    CompiledRouter, DomainMatcher, ExplainQuery, IpCidrTrie, RuleSetKind, compile_nrs, decode_nrs,
    parse_text_ruleset,
};
use nebula_runtime::NebulaKernel;
use nebula_sniffer::parse_tls_client_hello;
use nebula_transport::{RealityClientConfig, RealityServerConfig, accept_reality, connect_reality};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Parser)]
#[command(
    name = "nebula",
    version,
    about = "Pure-Rust Mihomo-class proxy kernel"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the Nebula proxy kernel.
    Run {
        #[arg(short, long, default_value = "configs/nebula.example.toml")]
        config: PathBuf,
    },
    /// Validate a Nebula configuration file.
    Check {
        #[arg(short, long, default_value = "configs/nebula.example.toml")]
        config: PathBuf,
    },
    /// Dry-run route evaluation and print step-by-step trace.
    Explain {
        #[arg(short, long, default_value = "configs/nebula.example.toml")]
        config: PathBuf,
        /// Destination `host:port`.
        target: String,
        #[arg(long, default_value = "tcp")]
        network: String,
        #[arg(long)]
        inbound: Option<String>,
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        src_ip: Option<IpAddr>,
    },
    /// Compile or inspect `.nrs` binary rule-sets.
    Ruleset {
        #[command(subcommand)]
        action: RulesetAction,
    },
    /// Generate cryptographic keys and identifiers.
    Keygen {
        kind: KeygenKind,
        /// Key size in bits (for `ss2022`).
        #[arg(long, default_value_t = 128)]
        bits: u16,
    },
    /// Linux transparent proxy helpers (`nftables` ruleset generator).
    Tproxy {
        #[command(subcommand)]
        action: TproxyAction,
    },
    /// Run built-in router, sniffer, and REALITY throughput benchmarks.
    Bench {
        /// Number of lookup/parse iterations.
        #[arg(long, default_value_t = 50_000)]
        iterations: usize,
        /// Payload size in KiB for encrypted loopback throughput test.
        #[arg(long, default_value_t = 512)]
        payload_kb: usize,
    },
    /// Manage remote GeoIP MMDB and GeoSite `.dat` databases.
    Geodata {
        #[command(subcommand)]
        action: GeodataAction,
    },
}

#[derive(Subcommand)]
enum GeodataAction {
    /// Download, validate, and atomically save `GeoIP.mmdb` and `geosite.dat`.
    Update {
        #[arg(short, long, default_value = "configs/nebula.example.toml")]
        config: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TproxyAction {
    /// Print an `nftables` ruleset + policy routing commands for Linux TProxy.
    PrintNft {
        #[arg(long, default_value_t = 7893)]
        port: u16,
        #[arg(long, default_value_t = 255)]
        mark: u32,
        #[arg(long, default_value_t = 100)]
        table: u32,
    },
}

#[derive(Subcommand)]
enum RulesetAction {
    /// Compile a plain-text rule-set into compact `.nrs` binary format.
    Compile {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value = "mixed")]
        kind: String,
        #[arg(long)]
        no_compress: bool,
    },
    /// Validate and inspect an `.nrs` binary rule-set file.
    Inspect { file: PathBuf },
}

#[derive(Clone, ValueEnum)]
enum KeygenKind {
    Reality,
    Wireguard,
    Ss2022,
    Uuid,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run { config } => {
            init_tracing();
            let (cfg, report) = load_from_file(&config)
                .with_context(|| format!("failed to load config {}", config.display()))?;
            for w in report.warnings {
                tracing::warn!(warning = %w, "config warning");
            }
            let kernel = NebulaKernel::start(cfg).await?;
            println!("Nebula started: {:?}", kernel.bound_addresses());

            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut hup = signal(SignalKind::hangup())?;
                let mut term = signal(SignalKind::terminate())?;
                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            println!("Shutting down Nebula...");
                            kernel.shutdown();
                            break;
                        }
                        _ = term.recv() => {
                            println!("Shutting down Nebula (SIGTERM)...");
                            kernel.shutdown();
                            break;
                        }
                        _ = hup.recv() => {
                            match load_from_file(&config) {
                                Ok((new_cfg, _)) => {
                                    if let Err(e) = kernel.reload(new_cfg) {
                                        tracing::error!(error = %e, "SIGHUP reload rejected");
                                    } else {
                                        tracing::info!("SIGHUP reload succeeded");
                                    }
                                }
                                Err(e) => tracing::error!(error = %e, "SIGHUP config parse failed"),
                            }
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await?;
                kernel.shutdown();
            }
        }
        Commands::Check { config } => {
            let (cfg, report) = load_from_file(&config)?;
            println!(
                "OK: {} inbounds, {} outbounds, {} groups, {} rules, {} sub_rules",
                cfg.inbounds.len(),
                cfg.outbounds.len(),
                cfg.groups.len(),
                cfg.rules.len(),
                cfg.sub_rules.len(),
            );
            for w in report.warnings {
                println!("WARN: {w}");
            }
        }
        Commands::Explain {
            config,
            target,
            network,
            inbound,
            process,
            src_ip,
        } => {
            let (cfg, _) = load_from_file(&config)?;
            let router = CompiledRouter::compile(&cfg, HashMap::new(), None, None)?;
            let host: TargetAddr = target.parse()?;
            let net: Network = network.parse()?;
            let query = ExplainQuery {
                host,
                network: net,
                src_ip,
                src_port: None,
                inbound,
                process_name: process,
                process_path: None,
                uid: None,
                sniffed_protocol: None,
            };
            let decision = router.explain(&query, None).await?;
            println!(
                "Decision: {} ({})",
                decision.action, decision.matched_rule_desc
            );
            if !decision.sub_rule_chain.is_empty() {
                println!("Sub-rules: {}", decision.sub_rule_chain.join(" -> "));
            }
            for step in decision.trace {
                let status = if step.matched { "MATCH" } else { "skip " };
                let note = step
                    .note
                    .as_deref()
                    .map(|n| format!(" [{n}]"))
                    .unwrap_or_default();
                println!(
                    "  [{status}] {}:{} {}{note}",
                    step.chain, step.index, step.rule
                );
            }
        }
        Commands::Ruleset { action } => match action {
            RulesetAction::Compile {
                input,
                output,
                kind,
                no_compress,
            } => {
                let text = std::fs::read_to_string(&input)?;
                let rk = match kind.to_ascii_lowercase().as_str() {
                    "domain" => RuleSetKind::Domain,
                    "ip_cidr" | "ip-cidr" | "ip" => RuleSetKind::IpCidr,
                    _ => RuleSetKind::Mixed,
                };
                let src = parse_text_ruleset(&text, rk)?;
                let encoded = compile_nrs(&src, !no_compress)?;
                std::fs::write(&output, &encoded)?;
                println!("Compiled {} bytes -> {}", encoded.len(), output.display());
            }
            RulesetAction::Inspect { file } => {
                let raw = std::fs::read(&file)?;
                let decoded = decode_nrs(&raw)?;
                println!(
                    "Valid .nrs ({} bytes): kind={:?}, has_ips={}",
                    raw.len(),
                    decoded.kind,
                    decoded.has_ips
                );
            }
        },
        Commands::Keygen { kind, bits } => match kind {
            KeygenKind::Reality => {
                let mut secret_bytes = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut secret_bytes);
                let secret = StaticSecret::from(secret_bytes);
                let public = PublicKey::from(&secret);
                let mut short_id = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut short_id);
                println!(
                    "private_key = {}",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.to_bytes())
                );
                println!(
                    "public_key  = {}",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.to_bytes())
                );
                println!(
                    "short_id    = {}",
                    data_encoding::HEXLOWER.encode(&short_id)
                );
            }
            KeygenKind::Wireguard => {
                let mut secret_bytes = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut secret_bytes);
                let secret = StaticSecret::from(secret_bytes);
                let public = PublicKey::from(&secret);
                println!(
                    "private_key = {}",
                    base64::engine::general_purpose::STANDARD.encode(secret.to_bytes())
                );
                println!(
                    "public_key  = {}",
                    base64::engine::general_purpose::STANDARD.encode(public.to_bytes())
                );
            }
            KeygenKind::Ss2022 => {
                let len = if bits == 256 { 32 } else { 16 };
                let mut key = vec![0u8; len];
                rand::thread_rng().fill_bytes(&mut key);
                println!("{}", base64::engine::general_purpose::STANDARD.encode(&key));
            }
            KeygenKind::Uuid => {
                println!("{}", uuid::Uuid::new_v4());
            }
        },
        Commands::Tproxy { action } => match action {
            TproxyAction::PrintNft { port, mark, table } => {
                print!("{}", generate_tproxy_nftables(port, mark, table));
            }
        },
        Commands::Bench {
            iterations,
            payload_kb,
        } => {
            run_benchmarks(iterations, payload_kb).await?;
        }
        Commands::Geodata { action } => match action {
            GeodataAction::Update { config, dir } => {
                let (cfg, _) = load_from_file(&config)?;
                let target_dir = dir
                    .or(cfg.kernel.geodata_dir)
                    .unwrap_or_else(|| PathBuf::from("geodata"));
                let summary = update_geodata(&target_dir, &cfg.kernel.geodata).await?;
                println!(
                    "GeoData update complete ({}): geoip_updated={} ({}B), geosite_updated={} ({}B)",
                    summary.dir,
                    summary.geoip_updated,
                    summary.geoip_bytes,
                    summary.geosite_updated,
                    summary.geosite_bytes
                );
            }
        },
    }

    Ok(())
}

async fn run_benchmarks(iterations: usize, payload_kb: usize) -> Result<()> {
    // 1. Router 10,000-domain SuffixTrie lookup
    let mut dm_builder = DomainMatcher::builder();
    for i in 0..10_000 {
        dm_builder.add_suffix(&format!("svc{i}.cluster.internal"));
    }
    let dm = dm_builder.build()?;
    let t0 = Instant::now();
    let mut hits = 0usize;
    for i in 0..iterations {
        let host = if i % 2 == 0 {
            "pod.svc9999.cluster.internal"
        } else {
            "miss.example.com"
        };
        if dm.matches(host) {
            hits += 1;
        }
    }
    let d_elapsed = t0.elapsed();
    let d_rate = iterations as f64 / d_elapsed.as_secs_f64();
    println!(
        "router.domain_10k:   {iterations} lookups in {:?} ({:.0} ops/s, hits={hits})",
        d_elapsed, d_rate
    );

    // 2. IPv4/IPv6 CIDR radix trie lookup
    let mut trie = IpCidrTrie::new();
    for i in 0..1000u32 {
        trie.insert(format!("10.{}.{}.0/24", i / 256, i % 256).parse()?);
    }
    trie.insert("2001:db8::/32".parse()?);
    let ip_v4: IpAddr = "10.2.100.42".parse()?;
    let ip_v6: IpAddr = "2001:db8::1234".parse()?;
    let t1 = Instant::now();
    let mut ip_hits = 0usize;
    for i in 0..iterations {
        if trie.contains(if i % 2 == 0 { ip_v4 } else { ip_v6 }) {
            ip_hits += 1;
        }
    }
    let ip_elapsed = t1.elapsed();
    let ip_rate = iterations as f64 / ip_elapsed.as_secs_f64();
    println!(
        "router.ip_cidr_trie: {iterations} lookups in {:?} ({:.0} ops/s, hits={ip_hits})",
        ip_elapsed, ip_rate
    );

    // 3. TLS ClientHello SNI sniffer throughput
    let tls_hello = sample_tls_client_hello("api.openai.com");
    let t2 = Instant::now();
    let mut sniff_ok = 0usize;
    for _ in 0..iterations {
        if matches!(
            parse_tls_client_hello(&tls_hello),
            nebula_sniffer::ParseStatus::Complete(_)
        ) {
            sniff_ok += 1;
        }
    }
    let s_elapsed = t2.elapsed();
    let s_rate = iterations as f64 / s_elapsed.as_secs_f64();
    println!(
        "sniffer.tls_sni:     {iterations} parses  in {:?} ({:.0} ops/s, ok={sniff_ok})",
        s_elapsed, s_rate
    );

    // 4. Pure-Rust REALITY encrypted duplex throughput
    let total_bytes = payload_kb * 1024;
    let payload = vec![0xA5u8; total_bytes];
    let srv_priv = [42u8; 32];
    let srv_pub = PublicKey::from(&StaticSecret::from(srv_priv));
    let srv_cfg = RealityServerConfig {
        private_key: srv_priv,
        short_ids: vec![vec![1, 2, 3, 4]],
        max_time_diff_secs: 120,
    };
    let cli_cfg = RealityClientConfig {
        public_key: srv_pub.to_bytes(),
        short_id: vec![1, 2, 3, 4],
        server_name: "cdn.example.com".into(),
    };
    let (c_io, s_io) = tokio::io::duplex(256 * 1024);
    let srv = tokio::spawn(async move {
        let mut s = accept_reality(Box::new(s_io), &srv_cfg).await.unwrap();
        let mut sink = vec![0u8; 64 * 1024];
        let mut recvd = 0usize;
        while recvd < total_bytes {
            let n = s.read(&mut sink).await.unwrap();
            if n == 0 {
                break;
            }
            recvd += n;
        }
        recvd
    });
    let t3 = Instant::now();
    let mut c = connect_reality(Box::new(c_io), &cli_cfg).await?;
    c.write_all(&payload).await?;
    c.flush().await?;
    let got = srv.await?;
    let r_elapsed = t3.elapsed();
    let mb_s = (got as f64 / (1024.0 * 1024.0)) / r_elapsed.as_secs_f64();
    println!(
        "transport.reality:   {} KiB in {:?} ({:.1} MiB/s)",
        got / 1024,
        r_elapsed,
        mb_s
    );

    Ok(())
}

fn sample_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_b = sni.as_bytes();
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni_b.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sni_b.len() + 3) as u16).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_b);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![
        0x01,
        0x00,
        ((body.len() >> 8) & 0xFF) as u8,
        (body.len() & 0xFF) as u8,
    ];
    hs.extend_from_slice(&body);
    let mut rec = vec![
        0x16,
        0x03,
        0x01,
        ((hs.len() >> 8) & 0xFF) as u8,
        (hs.len() & 0xFF) as u8,
    ];
    rec.extend_from_slice(&hs);
    rec
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
}
