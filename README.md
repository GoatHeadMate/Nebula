# Nebula

English | [简体中文](README_CN.md)

**Nebula** is a high-performance, pure-Rust, **Mihomo / Clash Verge Rev compatible proxy kernel** built for Linux, WSL2, Windows, and macOS. It ships native TOML/JSON/YAML configuration loading, full Mihomo YAML & Clash REST/WebSocket/IPC compatibility, and **zero OpenSSL / BoringSSL / CMake dependencies**.

The workspace spans **14 crates**: 12 enforce `#![forbid(unsafe_code)]`, while only `nebula-tun` and `nebula-inbound` isolate minimal, audited `unsafe` for virtual NIC and transparent-proxy syscalls (`#![deny(unsafe_code)]`). Current verification baseline (commit `a00a239`): **140 workspace tests passing** and **0 `clippy -D warnings` issues**.

---

## Clash Verge Rev / Mihomo Drop-In Compatibility

Nebula can act directly as the backend kernel for **Clash Verge Rev**, **MetaCubeXD**, **Yacd**, and **Zashboard** without a custom frontend:

- **Go/Mihomo-style CLI flags**: `-v`, `-t`, `-d <home>`, `-f <config>`, `-m`, `-ext-ctl <addr>`, `-ext-ctl-unix <path>`, `-ext-ctl-pipe <name>`, `-ext-ui <dir>`, `-secret <token>` (`-v` reports `Mihomo Meta v1.19.33-nebula ...`).
- **Full Mihomo YAML parsing**: Preserves literal `$` inside proxy passwords, auto-synthesizes the `GLOBAL` group, parses Clash CSV rules (`DOMAIN-WILDCARD`, `GEOIP,LAN`, `PASS`, `DST-PORT` lists/ranges, `AND`/`OR`/`NOT`, `SUB-RULE`, `MATCH`), and loads `proxy-providers` / `rule-providers`.
- **REST, WebSocket, NDJSON & IPC control plane**:
  - TCP `external-controller` (Bearer header or `?token=` query auth).
  - Unix domain socket (`external-controller-unix`) & Windows Named Pipe (`external-controller-pipe`), bypassing `secret` per Mihomo IPC convention.
  - Static web dashboard hosting under `/ui/` (hardened against symlink escape and oversized reads).
  - Live `PATCH /configs` port/mode/TUN rebinding (mode-only patches take a lock-free fast path), `PUT /configs?force=true`, `POST /restart`, `/proxies`, `/group`, `DELETE /proxies/{name}` (unfix pin), `/providers/*` + `/healthcheck`, `/cache/dns/flush`, `/cache/fakeip/flush`, `/dns/query`.
  - Exact Clash streaming schemas over both WebSocket and HTTP NDJSON: `/traffic`, `/memory`, `/logs`, `/connections`.

```bash
# Check Mihomo-compatible version string
nebula -v

# Validate a Mihomo YAML config
nebula -t -f config.yaml

# Run with Clash Verge Rev style flags and Unix socket IPC
nebula -d ~/.config/clash-verge -f config.yaml -ext-ctl-unix /tmp/verge-mihomo.sock
```

---

## Core Features

- **17 Full Outbound Protocols** (no placeholders):
  - **Built-in**: `direct`, `reject`, `reject_drop` (silent UDP/QUIC drop), `dns`
  - **Standard**: `socks5` (RFC 1928/1929 + UDP ASSOCIATE), `http` (CONNECT + Basic auth)
  - **Shadowsocks**: AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) & SIP022 SS-2022 (`2022-blake3-*`)
  - **Trojan**: SHA224 TCP + UDP (split reader/writer UDP locks)
  - **VMess**: AEAD (`AlterID=0`, AuthID AES-ECB, nested HMAC-SHA256 KDF, SHAKE128 length masking)
  - **VLESS**: v0 + `xtls-rprx-vision` (padding + Direct transition) + pure-Rust **REALITY** (in-place `AeadInPlace`)
  - **Hysteria2**: `quinn` QUIC + Brutal CC + Salamander UDP obfs + HTTP/3 RFC 9204 QPACK `233` auth + bounded fragmented UDP datagrams
  - **TUIC v5**: `quinn` QUIC + TLS Exporter auth + `native` / `quic` UDP modes + BBR/Cubic/NewReno
  - **WireGuard**: Pure-Rust `Noise_IKpsk2` + post-AEAD 64-bit replay window + userspace `smoltcp` TCP/UDP stack
  - **SSH**: Pooled pure-Rust `russh` handle (keepalive + inactivity timeout) with password/key auth & `direct-tcpip`
  - **AnyTLS**: Multiplexed padded TLS framing, session pooling, `CMD_WASTE` obfuscation, heartbeat, **UoT v2 UDP-over-TCP**
  - **Snell v4**: Pure-Rust RFC 9106 Argon2id KDF, ChaCha20-Poly1305 chunked AEAD, HTTP simple-obfs, TCP + UDP
  - **Mieru v3**: Time-slotted HKDF-SHA256 + ChaCha20-Poly1305 encrypted metadata/payload, random suffix padding, session mux, TCP + UDP, `port_range`
- **Composable Transports, Mux & Chaining**: TCP, TLS (`rustls` + `ring` with cached `ClientConfig`), REALITY (X25519 + AES-256-GCM + HMAC-SHA512), WebSocket, HTTPUpgrade, gRPC (HTTP/2), **`smux` v1/v2**, **`sing-mux`** (`[outbounds.mux]`), **UoT v2**, and arbitrary `dialer_proxy` chains targeting **both outbounds and proxy groups** (with 3-color cycle detection).
- **Inbounds & Cross-Platform TUN**: `mixed` (single-port SOCKS5 + HTTP), `socks5` (multi-destination UDP ASSOCIATE + Fake-IP reply `src` restore + immediate TCP-EOF cleanup), `http` (CONNECT + forward rewrite), `tunnel`, `dns` (hot-reloadable via `ArcSwap`), **cross-platform `tun`** (Linux `/dev/net/tun`, macOS `utun` `PF_SYSTEM`, Windows `Wintun` dynamic loader sharing the `smoltcp` `any_ip` stack with backpressure, TCP `timeout`/`keep_alive`, and UDP idle GC), Linux `tproxy` (`IP_TRANSPARENT` TCP + UDP `IP_RECVORIGDSTADDR`), and `redirect` (`SO_ORIGINAL_DST`).
- **Zero-Loss Sniffer**: `PeekStream`, single-record zero-copy TLS ClientHello (SNI/ALPN) + fragmented record support, HTTP/1.x `Host`, and RFC 9001/9369 QUIC v1/v2 Initial decryption with out-of-order `CRYPTO` frame reassembly.
- **DNS & Fake-IP**: Built-in hot-reloadable UDP/TCP server respecting `ipv6 = false` and real TTLs; UDP/TCP/DoT/DoH/DoQ/System upstreams with **`dialer_proxy`** support; policy routing, GeoIP + CIDR + domain fallback filtering; TTL-clamped LRU cache (incl. bounded negative caching) with stale-while-revalidate; bidirectional LRU Fake-IP pool (clamped to CIDR capacity) with atomic JSON persistence.
- **Compiled Router**: Contiguous domain-rule range index, exact `HashSet`, reversed-label Suffix Trie, `AhoCorasick` keywords, `RegexSet`, **8-byte power-of-2 packed dual-stack IPv4/IPv6 CIDR Trie** (with native `u32` / `(u64, u64)` bit-shift lookups), `.nrs` compact binary rule-sets (Deflate + CRC32), Clash YAML `payload:` rule-sets, GeoIP MMDB, pure-Rust `geosite.dat` protobuf decoder (with `@attr`), zero-alloc Linux `/proc` process lookup, `AND`/`OR`/`NOT`, `sub_rules`, `no_resolve`, lazy DNS, lock-free live mode switching, and `explain()` dry-run tracing.
- **Proxy Groups & Providers**: `selector` (`store_selected` persistence), `url_test` (with hysteresis), `fallback`, `load_balance` (round-robin / consistent hash), bounded concurrent health-check & provider refresh schedulers, HTTP unified delay probing, multi-format subscription parser (TOML / JSON / Clash YAML / Base64 URI incl. `anytls://`), ETag-cached fetcher, and GeoData auto-updater.

---

## Stability, Memory Safety & OOM Hardening

Nebula has been systematically audited and hardened for long-running desktop and gateway deployments:

- **Strict resource & anti-DoS bounds**:
  - `.nrs` deflate inflation capped at **64 MiB** with header count-vs-remaining validation and `checked_add`.
  - Config reload, provider YAML/HTTP payload, and `/ui/` static asset reads capped at **16 MiB**; default API JSON body limit **64 KiB**.
  - Rule nesting depth capped at **32** (`AND`/`OR`/`NOT`), cycle check depth capped at **128**.
  - Concurrent API WebSocket / NDJSON streams capped at **64** with `MissedTickBehavior::Skip`, Ping/Close handling, 10 s send timeout, and graceful shutdown.
  - Per-session UDP NAT table capped at **1,024** destinations (`NatTableGuard` aborts inner tasks on drop); TUN/TProxy/Tunnel UDP sessions capped at **4,096**; DNS UDP/TCP concurrency bounded via semaphores (`1024` / `256`).
  - Strict atomic CAS admission guard for `max_connections` (covering both TCP and UDP relays) and global `probe_semaphore(32)` for delay probes.
- **Security & panic elimination**:
  - WireGuard `ReplayWindow` split into immutable `check()` and post-AEAD `record()`, preventing unauthenticated spoofed `u64::MAX` packets from stalling tunnels.
  - Checked cursor bounds across REALITY, gRPC (`MAX_GRPC_MSG_LEN = 1 MiB`), QUIC Initial, Hysteria2, and TUIC fragment reassembly (`64 entries / 64 frags / 65535 B / 5 s TTL`).
  - `/ui/` static file serving enforces `canonicalize` + `starts_with` against symlink traversal and streams via `ReaderStream`.
- **Leak-free hot-reload & hot-path efficiency**:
  - `reload()` prunes deleted provider caches and `delay_history`; `refresh_providers()` commits fetched maps only after state construction succeeds and generation matches; `reconcile_listeners()` keeps surviving listeners untouched on partial bind errors and awaits old IPC socket cleanup before rebinding.
  - Bidirectional relay (`copy_bidirectional_refs`) flushes buffered writers on `poll_read -> Pending` and before `poll_shutdown`, preventing 300 s stalls on framed/encrypted streams.
  - Default `LogBus` disables unused ring-buffer retention (`record_ring = false`) and short-circuits formatting when no subscriber is attached.
  - Zero-DOM borrowed serde serializer for `/connections`, cached `/proc/self/status` RSS reader (250 ms TTL), sharded `TrafficStats` & `UdpBufPool`, and grow-only scratch buffers.

---

## Build & Run

### Linux / WSL2 (`Ubuntu-24.04`)

For faster compilation on WSL2, keep Cargo build artifacts on native ext4:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/.cache/nebula-target"

cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nebula

# Optional: build with mimalloc global allocator
cargo build --release --bin nebula --features mimalloc
```

Helper script: [scripts/wsl-cargo.sh](scripts/wsl-cargo.sh).

### Windows Native MSVC

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin nebula
.\target\release\nebula.exe -v
.\target\release\nebula.exe check -c configs\nebula.example.toml
```

### PGO Builds

Profile-guided optimization helper scripts are included under `scripts/`:
- Linux/WSL2: [scripts/build-pgo-linux.sh](scripts/build-pgo-linux.sh) and [scripts/train-pgo.sh](scripts/train-pgo.sh)
- Windows: [scripts/build-pgo-windows.ps1](scripts/build-pgo-windows.ps1)

---

## Quick Start & CLI Usage

A full annotated sample config is provided in [configs/nebula.example.toml](configs/nebula.example.toml). Minimal TOML example:

```toml
rules = [
    "domain_suffix:localhost -> direct",
    "match_all -> direct",
]

[kernel]
mode = "rule"
idle_timeout_secs = 300
find_process_mode = "off"
default_outbound = "direct"

[api]
enabled = true
listen = "127.0.0.1:9090"
secret = "${NEBULA_API_SECRET:-dev-secret}"
enable_ws = true
clash_compat = true

[dns]
enabled = false

[sniffer]
enabled = false

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:7890"
udp = true

[[outbounds]]
tag = "direct"
type = "direct"
```

Common CLI commands:

```bash
# Mihomo-compatible flags (drop-in for Clash Verge Rev)
nebula -v
nebula -t -f config.yaml
nebula -d ~/.config/nebula -f config.yaml -ext-ctl 127.0.0.1:9090 -secret my-secret

# Native Nebula subcommands
nebula run -c configs/nebula.example.toml
nebula check -c configs/nebula.example.toml
nebula explain -c configs/nebula.example.toml api.openai.com:443
nebula ruleset compile -i rules.txt -o rules.nrs --kind mixed
nebula ruleset inspect rules.nrs
nebula keygen reality
nebula keygen wireguard
nebula keygen ss2022 --bits 128
nebula keygen uuid
nebula geodata update -c configs/nebula.example.toml --dir ./geodata
nebula tproxy print-nft --port 7893 --mark 255 --table 100
nebula bench --iterations 50000 --payload-kb 512
```

---

## Workspace Layout (14 Crates)

| Crate | Purpose |
| --- | --- |
| `nebula-core` | Addresses, SOCKS5 codec, async traits, `SharedStr`, bidirectional relay with `poll_flush`, sharded `TrafficStats`, `ConnTracker`, pooled/scratch buffers |
| `nebula-config` | Native TOML/JSON/YAML + Mihomo YAML loader, `${VAR}` interpolation, depth-bounded 3-color cycle validator |
| `nebula-sniffer` | Zero-loss `PeekStream`, zero-copy single-record TLS ClientHello, HTTP/1.x, QUIC v1/v2 Initial decryption |
| `nebula-dns` | Hot-reloadable UDP/TCP server, UDP/TCP/DoT/DoH/DoQ/System upstreams, SWR + negative cache, bounded Fake-IP pool |
| `nebula-router` | Domain/suffix/AC/regex matchers, 8-byte packed CIDR Trie, `.nrs` codec, GeoIP/GeoSite, Linux `/proc`, `explain()` |
| `nebula-transport` | TCP/UDP dialers, cached TLS, in-place pure-Rust REALITY, WS, HTTPUpgrade, gRPC, `smux` v1/v2 |
| `nebula-outbound` | All **17 outbound protocols**, `sing-mux`, UoT v2, and topological `OutboundRegistry` |
| `nebula-group` | `selector`, `url_test`, `fallback`, `load_balance`, bounded concurrent delay prober |
| `nebula-inbound` | `mixed`, `socks5` (multi-dst UDP + Fake-IP restore), `http`, `tunnel`, `dns`, `tproxy`, `redirect` |
| `nebula-tun` | Cross-platform TUN (Linux `/dev/net/tun`, macOS `utun`, Windows `Wintun`) + userspace `smoltcp` `any_ip` stack |
| `nebula-provider` | Multi-format subscription parser, ETag-cached HTTP fetcher, GeoData auto-updater |
| `nebula-api` | Axum 0.8 REST/WS control API (`/v1/*`), Mihomo/Clash adapter, Unix socket & Named Pipe IPC, hardened `/ui/` server |
| `nebula-runtime` | Lock-free `ArcSwap` kernel runtime, lazy `LogBus`, listener reconciliation, hot-reload, schedulers, E2E tests |
| `nebula-cli` | `nebula` binary supporting both Mihomo CLI flags and native subcommands |

See [docs/architecture.md](docs/architecture.md) for architecture details.

---

## Control API

All routes except `/v1/health` and `/` require `Authorization: Bearer <secret>` or `?token=<secret>` when `secret` is configured (Unix socket and Named Pipe IPC bypass `secret` per Mihomo spec).

### Native `/v1` Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/health` | Unauthenticated liveness probe |
| `GET` | `/v1/info` | Version, mode, uptime, traffic totals |
| `PUT` | `/v1/mode` | Switch routing mode (`rule` / `global` / `direct`) live |
| `GET` | `/v1/memory` | Cached process RSS memory and active connections |
| `GET` | `/v1/config` | Current active configuration (JSON) |
| `POST` | `/v1/config/validate` | Dry-run validate config payload (up to 16 MiB) |
| `POST` | `/v1/config/reload` | Atomic hot-reload with rollback on error (up to 16 MiB) |
| `GET` | `/v1/outbounds` | List registered outbounds |
| `POST` | `/v1/outbounds/{tag}/test` | Probe delay of a single outbound/group |
| `GET` | `/v1/groups` | List groups, active selection, delays |
| `PUT` | `/v1/groups/{name}/select` | Switch selector member (persisted if `store_selected` set) |
| `POST` | `/v1/groups/{name}/test` | Bounded concurrent delay probe for group |
| `GET` / `DELETE` | `/v1/connections` | List or close all active connections |
| `DELETE` | `/v1/connections/{id}` | Close a single connection |
| `GET` | `/v1/rules` | List compiled routing rules |
| `POST` | `/v1/rules/explain` | Dry-run route trace |
| `GET` | `/v1/dns/query` | Resolve hostname (`?name=...&rtype=A`) |
| `POST` | `/v1/dns/flush` | Flush DNS cache |
| `POST` | `/v1/dns/fakeip/flush` | Flush Fake-IP mappings |
| `GET` | `/v1/providers` | List proxy and rule providers with load status |
| `POST` | `/v1/providers/refresh` | Refresh external proxy & rule providers |
| `POST` | `/v1/geodata/update` | Download, validate, and hot-reload remote `GeoIP.mmdb` / `geosite.dat` |
| `WS` | `/v1/ws/traffic` | 1 s traffic rate ticks |
| `WS` | `/v1/ws/connections` | Live connection open/close events |
| `WS` | `/v1/ws/logs` | Live kernel log stream |

### Mihomo / Clash Compatibility Layer (`api.clash_compat = true`)

- **REST**: `/`, `/version`, `/configs` (`GET` / `PUT` / `PATCH`), `/configs/geo` (`POST`), `/restart` (`POST`), `/proxies`, `/proxies/{name}` (`GET` / `PUT` / `DELETE`), `/proxies/{name}/delay`, `/group`, `/group/{name}`, `/group/{name}/delay`, `/connections` (`GET` / `DELETE`), `/connections/{id}` (`DELETE`), `/rules`, `/providers/proxies`, `/providers/proxies/{name}` (`GET` / `PUT`), `/providers/proxies/{name}/healthcheck`, `/providers/rules`, `/providers/rules/{name}` (`GET` / `PUT`), `/cache/dns/flush`, `/cache/fakeip/flush`, `/dns/query`, `/memory`
- **WebSocket & HTTP NDJSON**: `/traffic`, `/memory` (WS), `/logs`, `/connections` (HTTP snapshot or WS `?interval=ms`)
- **Static UI**: `/ui`, `/ui/`, `/ui/{*path}` (when `external-ui` / `-ext-ui` is configured)

---

## Performance Benchmarks

Reproduce locally in Release mode:

```bash
nebula bench
cargo run --offline --release -p nebula-runtime --example hot_paths
cargo run --offline --release -p nebula-runtime --example perf_suite
cargo run --offline --release -p nebula-tun --example tun_bench
cargo run --offline --release -p nebula-outbound --example crypto_bench
```

Measured on **WSL2 Ubuntu-24.04 (Release, commit `a00a239`)**:

| Benchmark | Result |
| --- | --- |
| `nebula bench` `router.domain_10k` | **18,965,270 ops/s** (2.64 ms / 50k lookups) |
| `nebula bench` `router.ip_cidr_trie` | **21,234,037 ops/s** (2.35 ms / 50k lookups, 8 B node) |
| `nebula bench` `sniffer.tls_sni` | **21,949,772 ops/s** (2.28 ms / 50k parses) |
| `nebula bench` `transport.reality` | **479.7 MiB/s** (1.04 ms / 512 KiB) |
| `hot_paths` `rules=10000` (first / last / miss) | **34.7 / 93.1 / 85.0 ns/session** |
| `hot_paths` `dns_cache_hit` | **18,265,100 qps** (54.7 ns/op) |
| `perf_suite` `connect_raw.tcp_connect_us` | **p50 = 68.7 µs**, p95 = 92.0 µs |
| `perf_suite` `loopback_1conn` / `loopback_4conn` | **2,083.1 MiB/s** (0.997 cpu_s/GiB) / **6,952.2 MiB/s** |
| `perf_suite` `mem_relay_512m` | **17,798.5 MiB/s** |
| `perf_suite` `contention_8t_track` | **21.4 ns/op** |
| `tun_bench` `1flow_4m` / `4flow_8m` / `sust_256k_0rtt` | **603.5 / 1,394.7 / 1,588.3 MiB/s** |
| `crypto_bench` `inmem_ss_aes256_gcm` / `inmem_vmess_aes128_gcm` | **3,864.1 / 3,974.2 MiB/s** |
| `crypto_bench` `loopback_ss_aes256_gcm` / `loopback_vmess_aes128_gcm` | **1,974.0 / 2,809.5 MiB/s** |
| Live 50-reload RSS (1,000-rule YAML, Fake-IP + API) | **12.5 MiB idle → 18.3 MiB after 50 reloads** |
| Release binary size (`target/release/nebula`, unstripped) | **~26 MiB** |

> For same-host side-by-side comparison against an installed Go Mihomo binary, run [benchmarks/compare_mihomo.py](benchmarks/compare_mihomo.py).

---

## Known Limitations

- **Platform-specific facilities**: `tproxy`, `redirect`, and `/proc` process lookup target Linux; macOS `utun` and Windows `Wintun` backends are implemented and require native privileged environments for live device benchmarking.
- **High-RTT userspace TUN**: `smoltcp` single-flow throughput under simulated 20–50 ms RTT is currently constrained by window/polling overhead (22.7 / 8.6 MiB/s at 1 MiB window).
- **Linux zero-copy & crypto**: Linux `splice(2)` is intentionally omitted to preserve `#![forbid(unsafe_code)]` across the 12 safe crates. `rustcrypto` AEAD paths remain slower than `ring` hardware-accelerated paths.

## License

Dual-licensed under `MIT OR Apache-2.0` (see [Cargo.toml](Cargo.toml)).
