# Nebula

English | [简体中文](README_CN.md)

**Nebula** is a high-performance, pure-Rust, mihomo-class proxy kernel built for Linux / WSL2 with a clean native TOML/JSON/YAML configuration format, modern Axum REST + WebSocket control API, and zero OpenSSL / BoringSSL / CMake dependencies.

## Features

- **17 Full Outbound Protocols** (zero placeholders):
  - `direct`, `reject`, `reject_drop` (silent UDP/QUIC drop), `dns`
  - `socks5` (RFC 1928/1929 + UDP ASSOCIATE), `http` (CONNECT + Basic auth)
  - `shadowsocks` (AEAD: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` + SIP022 SS-2022: `2022-blake3-*`)
  - `trojan` (SHA224 TCP + UDP)
  - `vmess` (AEAD, AlterID=0, AuthID AES-ECB, nested HMAC-SHA256 KDF, SHAKE128 masking)
  - `vless` (v0 + `xtls-rprx-vision` padding/Direct transition + pure-Rust **REALITY**)
  - `hysteria2` (`quinn` QUIC + Brutal CC + Salamander UDP obfs + HTTP/3 `233` auth + fragmented UDP datagrams + `SO_MARK`/`SO_BINDTODEVICE`/Nebula DNS)
  - `tuic` (v5 `quinn` QUIC + TLS Exporter auth + `native`/`quic` UDP + BBR/Cubic/NewReno + `SO_MARK`/`SO_BINDTODEVICE`/Nebula DNS)
  - `wireguard` (pure-Rust Noise_IKpsk2 + 64-bit replay window + userspace `smoltcp` TCP/UDP stack + `SO_MARK`/`SO_BINDTODEVICE`/Nebula DNS)
  - `ssh` (pure-Rust `russh` password/key auth + `direct-tcpip`)
  - `anytls` (pure-Rust multiplexed padded TLS framing, session pooling, `CMD_WASTE` obfuscation, heartbeat, **UoT v2 UDP-over-TCP**)
  - `snell` (v4 pure-Rust RFC 9106 Argon2id KDF, ChaCha20-Poly1305 chunked AEAD, HTTP simple-obfs, TCP + UDP)
  - `mieru` (v3 pure-Rust time-slotted HKDF-SHA256 + ChaCha20-Poly1305 encrypted metadata/payload + random suffix padding + session multiplexing, TCP + UDP, `port_range`)
- **Composable Transports, Multiplexing & Chaining**: TCP, TLS (`rustls` + `ring`), REALITY (X25519 + AES-256-GCM + HMAC-SHA512), WebSocket, HTTPUpgrade, gRPC (HTTP/2), **`smux` v1/v2** + **`sing-mux`** (`[outbounds.mux]`) + **UoT v2**, and arbitrary `dialer_proxy` chains targeting **both outbounds and proxy groups** (validated with combined cycle detection).
- **Inbounds & Cross-Platform TUN**: `mixed` (single-port SOCKS5 + HTTP), `socks5`, `http` (CONNECT + forward rewrite), `tunnel`, `dns` (hot-reloadable via `ArcSwap`), **cross-platform `tun`** (Linux `/dev/net/tun`, macOS `utun` `PF_SYSTEM`, Windows `Wintun` dynamic loader — all sharing the `smoltcp` `any_ip` stack with backpressure, UDP idle GC, `strict_route` split routes & teardown), Linux `tproxy` (`IP_TRANSPARENT` TCP + **UDP `IP_RECVORIGDSTADDR`**), and `redirect` (`SO_ORIGINAL_DST`).
- **Sniffer**: Zero-loss `PeekStream`, fragmented TLS ClientHello (SNI/ALPN), HTTP/1.x `Host`, and RFC 9001/9369 QUIC v1 & v2 Initial packet decryption with out-of-order CRYPTO frame reassembly.
- **DNS & Fake-IP**: Built-in hot-reloadable UDP/TCP server respecting `ipv6 = false` and real TTLs, UDP/TCP/DoT/DoH/DoQ/System upstreams with **`dialer_proxy` support**, policy routing, **GeoIP + CIDR + domain fallback filtering**, TTL-clamped LRU cache with stale-while-revalidate, bidirectional LRU Fake-IP pool with flush & atomic JSON persistence.
- **Compiled Router**: Exact `HashSet`, reversed-label Suffix Trie, `AhoCorasick` keywords, `RegexSet`, dual-stack IPv4/IPv6 binary radix CIDR trie, `.nrs` compact binary rule-sets (Deflate + CRC32), **Clash YAML `payload:` rule-sets**, GeoIP MMDB, **pure-Rust `geosite.dat` protobuf decoder (with `@attr`)**, Linux `/proc` TCP/UDP process attribution, `AND`/`OR`/`NOT`, `sub_rules`, `no_resolve`, lazy DNS, lock-free live mode switching, and `explain()` dry-run tracing.
- **Proxy Groups & Providers**: `selector` (with persistent `store_selected` across restarts/reloads), `url_test` (with hysteresis), `fallback`, `load_balance` (round-robin & consistent hash), background health-check & provider auto-refresh schedulers, HTTP unified delay probing, nested `outbound_chain` tracking, multi-format subscription parser (TOML/JSON/Clash YAML/Base64 URI including `anytls://`), and ETag-cached fetcher.
- **Control Plane & Observability**: Lock-free `ArcSwap` hot-reload with atomic rollback, `max_connections` enforcement, Axum 0.8 REST + WebSocket API (`/v1/*`), **Mihomo/Clash-compatible API adapter** (`clash_compat = true`, compatible with MetaCubeXD / Yacd / Zashboard), Bearer auth, and `SIGHUP` live reload.

## Build & Run in WSL (`Ubuntu-24.04`)

Keep the Cargo target directory on WSL native ext4 for fast compilation:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/.cache/nebula-target"
cd /mnt/e/Nebula

cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nebula
```

## CLI Usage

```bash
# Validate configuration
nebula check -c configs/nebula.example.toml

# Explain routing decision step-by-step
nebula explain -c configs/nebula.example.toml api.openai.com:443

# Compile and inspect compact binary rule-sets (.nrs)
nebula ruleset compile -i rules.txt -o rules.nrs --kind mixed
nebula ruleset inspect rules.nrs

# Generate keys (reality, wireguard, ss2022, uuid)
nebula keygen reality
nebula keygen wireguard
nebula keygen ss2022 --bits 128

# Update remote GeoIP.mmdb and geosite.dat databases
nebula geodata update -c configs/nebula.example.toml --dir ./geodata

# Generate Linux TProxy nftables ruleset
nebula tproxy print-nft --port 7893 --mark 255 --table 100

# Run built-in performance benchmarks
nebula bench

# Start the kernel (supports SIGHUP hot-reload)
nebula run -c configs/nebula.example.toml
```

## Workspace Layout (14 Crates)

| Crate | Purpose |
| --- | --- |
| `nebula-core` | Addresses, SOCKS5 codec, async traits, metered streams, `ConnTracker` |
| `nebula-config` | Native TOML/JSON/YAML schema, `${VAR}` interpolation, 3-color cycle validator, `ArcSwap` manager |
| `nebula-sniffer` | Zero-loss `PeekStream`, TLS, HTTP/1.x, QUIC v1/v2 Initial decryption |
| `nebula-dns` | Built-in DNS server, UDP/TCP/DoT/DoH/DoQ/System, SWR cache, Fake-IP pool |
| `nebula-router` | Domain/IP tries, `.nrs` codec, GeoIP/GeoSite, Linux `/proc`, `explain()` |
| `nebula-transport` | TCP/UDP dialers, TLS, pure-Rust REALITY, WS, HTTPUpgrade, gRPC |
| `nebula-outbound` | All 13 outbound protocols + topological `OutboundRegistry` |
| `nebula-group` | Selector, UrlTest, Fallback, LoadBalance, unified delay prober |
| `nebula-inbound` | Mixed, SOCKS5, HTTP, Tunnel, DNS, TProxy, Redirect |
| `nebula-tun` | Linux `/dev/net/tun` + userspace `smoltcp` `any_ip` L3-to-L4 stack |
| `nebula-provider` | Multi-format subscription parser + ETag/cache HTTP fetcher |
| `nebula-api` | Axum 0.8 REST + WebSocket control API (`/v1/*`) |
| `nebula-runtime` | Unified `ArcSwap` kernel runtime, `LogBus`, hot-reload, E2E tests |
| `nebula-cli` | `nebula` binary CLI |

## Control API (`/v1`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/health` | Unauthenticated liveness probe |
| `GET` | `/v1/info` | Version, mode, uptime, traffic totals |
| `PUT` | `/v1/mode` | Switch routing mode (`rule`/`global`/`direct`) live |
| `GET` | `/v1/memory` | Process RSS memory and active connections |
| `GET` | `/v1/config` | Current active configuration (JSON) |
| `POST` | `/v1/config/validate` | Dry-run validate config payload |
| `POST` | `/v1/config/reload` | Atomic hot-reload with rollback on error |
| `GET` | `/v1/outbounds` | List registered outbounds |
| `POST` | `/v1/outbounds/{tag}/test` | Probe delay of a single outbound/group |
| `GET` | `/v1/groups` | List groups, active selection, delays |
| `PUT` | `/v1/groups/{name}/select` | Switch selector group member (persisted if `store_selected` set) |
| `POST` | `/v1/groups/{name}/test` | Concurrent delay probe for group |
| `GET` | `/v1/connections` | Active connection snapshots |
| `DELETE` | `/v1/connections` | Close all active connections |
| `DELETE` | `/v1/connections/{id}` | Close a single connection |
| `GET` | `/v1/rules` | List compiled routing rules |
| `POST` | `/v1/rules/explain` | Dry-run route trace |
| `GET` | `/v1/dns/query` | Resolve hostname (`?name=...&rtype=A`) |
| `POST` | `/v1/dns/flush` | Flush DNS cache |
| `POST` | `/v1/dns/fakeip/flush` | Flush Fake-IP mappings |
| `GET` | `/v1/providers` | List proxy and rule providers with load status |
| `POST` | `/v1/providers/refresh` | Refresh external proxy & rule providers |
| `POST` | `/v1/geodata/update` | Download, validate, and hot-reload remote `GeoIP.mmdb` / `geosite.dat` |
| `WS` | `/v1/ws/traffic` | 1s traffic rate ticks |
| `WS` | `/v1/ws/connections` | Live connection open/close events |
| `WS` | `/v1/ws/logs` | Live kernel log stream |

### Mihomo / Clash-Compatible Adapter (`api.clash_compat = true`)

When enabled (default), Nebula also exposes Clash/mihomo-compatible routes under the same Bearer/query auth middleware so dashboards such as **MetaCubeXD**, **Yacd**, and **Zashboard** work out of the box: `/version`, `/configs` (`GET`/`PATCH`), `/configs/geo` (`POST`), `/proxies`, `/proxies/{name}` (`GET`/`PUT`), `/proxies/{name}/delay`, `/group/{name}/delay`, `/connections` (`GET`/`DELETE`), `/connections/{id}` (`DELETE`), `/rules`, `/providers/proxies`, `/providers/proxies/{name}`, `/providers/rules`, `/providers/rules/{name}`, `/cache/fakeip/flush`, `/memory`, `/traffic` (WS), and `/logs` (WS).
