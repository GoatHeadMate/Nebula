# Nebula

**Nebula** is a high-performance, pure-Rust, mihomo-class proxy kernel built for Linux / WSL2 with a clean native TOML/JSON/YAML configuration format, modern Axum REST + WebSocket control API, and zero OpenSSL / BoringSSL / CMake dependencies.

## Features

- **13 Full Outbound Protocols** (zero placeholders):
  - `direct`, `reject`, `dns`
  - `socks5` (RFC 1928/1929 + UDP ASSOCIATE), `http` (CONNECT + Basic auth)
  - `shadowsocks` (AEAD: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` + SIP022 SS-2022: `2022-blake3-*`)
  - `trojan` (SHA224 TCP + UDP)
  - `vmess` (AEAD, AlterID=0, AuthID AES-ECB, nested HMAC-SHA256 KDF, SHAKE128 masking)
  - `vless` (v0 + `xtls-rprx-vision` padding/Direct transition + pure-Rust **REALITY**)
  - `hysteria2` (`quinn` QUIC + Brutal CC + Salamander UDP obfs + HTTP/3 `233` auth + fragmented UDP datagrams)
  - `tuic` (v5 `quinn` QUIC + TLS Exporter auth + `native`/`quic` UDP + BBR/Cubic/NewReno)
  - `wireguard` (pure-Rust Noise_IKpsk2 + 64-bit replay window + userspace `smoltcp` TCP/UDP stack)
  - `ssh` (pure-Rust `russh` password/key auth + `direct-tcpip`)
- **Composable Transports & Chaining**: TCP, TLS (`rustls` + `ring`), REALITY (X25519 + AES-256-GCM + HMAC-SHA512), WebSocket, HTTPUpgrade, gRPC (HTTP/2), and arbitrary `dialer_proxy` chains.
- **Inbounds**: `mixed` (single-port SOCKS5 + HTTP), `socks5`, `http` (CONNECT + forward rewrite), `tunnel`, `dns`, Linux `tun` (`/dev/net/tun` + `smoltcp` `any_ip`), Linux `tproxy` (`IP_TRANSPARENT`), and `redirect` (`SO_ORIGINAL_DST`).
- **Sniffer**: Zero-loss `PeekStream`, fragmented TLS ClientHello (SNI/ALPN), HTTP/1.x `Host`, and RFC 9001/9369 QUIC v1 & v2 Initial packet decryption with out-of-order CRYPTO frame reassembly.
- **DNS & Fake-IP**: Built-in UDP/TCP server, UDP/TCP/DoT/DoH/DoQ/System upstreams, policy routing, fallback filtering, TTL-clamped LRU cache with stale-while-revalidate, bidirectional LRU Fake-IP pool with atomic JSON persistence.
- **Compiled Router**: Exact `HashSet`, reversed-label Suffix Trie, `AhoCorasick` keywords, `RegexSet`, dual-stack IPv4/IPv6 binary radix CIDR trie, `.nrs` compact binary rule-sets (Deflate + CRC32), GeoIP MMDB, GeoSite, Linux `/proc` process attribution, `AND`/`OR`/`NOT`, `sub_rules`, `no_resolve`, lazy DNS, and `explain()` dry-run tracing.
- **Proxy Groups & Providers**: `selector`, `url_test` (with hysteresis), `fallback`, `load_balance` (round-robin & consistent hash), HTTP unified delay probing, multi-format subscription parser (TOML/JSON/Clash YAML/Base64 URI), and ETag-cached fetcher.
- **Control Plane & Observability**: Lock-free `ArcSwap` hot-reload with atomic rollback, Axum 0.8 REST + WebSocket API (`/v1/*`), Bearer auth, and `SIGHUP` live reload.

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
| `GET` | `/v1/config` | Current active configuration (JSON) |
| `POST` | `/v1/config/validate` | Dry-run validate config payload |
| `POST` | `/v1/config/reload` | Atomic hot-reload with rollback on error |
| `GET` | `/v1/outbounds` | List registered outbounds |
| `GET` | `/v1/groups` | List groups, active selection, delays |
| `PUT` | `/v1/groups/{name}/select` | Switch selector group member |
| `POST` | `/v1/groups/{name}/test` | Concurrent delay probe for group |
| `GET` | `/v1/connections` | Active connection snapshots |
| `DELETE` | `/v1/connections` | Close all active connections |
| `DELETE` | `/v1/connections/{id}` | Close a single connection |
| `GET` | `/v1/rules` | List compiled routing rules |
| `POST` | `/v1/rules/explain` | Dry-run route trace |
| `GET` | `/v1/dns/query` | Resolve hostname (`?name=...&rtype=A`) |
| `POST` | `/v1/dns/flush` | Flush DNS cache |
| `POST` | `/v1/providers/refresh` | Refresh external proxy & rule providers |
| `WS` | `/v1/ws/traffic` | 1s traffic rate ticks |
| `WS` | `/v1/ws/connections` | Live connection open/close events |
| `WS` | `/v1/ws/logs` | Live kernel log stream |
