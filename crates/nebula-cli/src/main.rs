//! Nebula CLI binary: `run`, `check`, `explain`, `ruleset`, and `keygen`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use base64::Engine;
use clap::{Parser, Subcommand, ValueEnum};
use nebula_config::load_from_file;
use nebula_core::{Network, TargetAddr};
use nebula_router::{
    CompiledRouter, ExplainQuery, RuleSetKind, compile_nrs, decode_nrs, parse_text_ruleset,
};
use nebula_runtime::NebulaKernel;
use rand::RngCore;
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
                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            println!("Shutting down Nebula...");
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
    }

    Ok(())
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
}
