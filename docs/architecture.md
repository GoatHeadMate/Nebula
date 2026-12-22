# Nebula Architecture

## Data Flow

```text
Client (Mixed / SOCKS5 / HTTP / Tunnel / TUN / TProxy / Redirect)
  │
  ▼
Inbound Listener (nebula-inbound / nebula-tun)
  │  (SessionMetadata: src_addr, dst, network, inbound_tag)
  ▼
KernelSessionHandler (nebula-runtime)
  ├── 1. Fake-IP Reverse Lookup (nebula-dns::FakeIpPool)
  ├── 2. Process Attribution (nebula-router::lookup_process via /proc)
  ├── 3. Zero-Loss Sniffing (nebula-sniffer: TLS / HTTP / QUIC v1 & v2)
  ├── 4. Route Evaluation (nebula-router::CompiledRouter w/ lazy DNS)
  ├── 5. Outbound / Group Selection (nebula-group / nebula-outbound)
  └── 6. Metered Bidirectional Relay (nebula-core::copy_bidirectional_counted)
        │
        ▼
Outbound Protocol (Direct, Reject, DNS, SOCKS5, HTTP, SS/2022, Trojan, VMess,
                   VLESS+Vision, Hysteria2, TUIC v5, WireGuard+smoltcp, SSH)
        │
        ▼
Transport Stack (nebula-transport: dialer_proxy -> TLS / REALITY -> WS / HTTPUpgrade / gRPC)
```

## Hot-Reload & Zero-Downtime State Swapping

All mutable kernel configuration (`config`, `dns`, `sniffer`, `router`, `outbounds`, `groups`) is compiled into an immutable `RuntimeState` and stored inside an `Arc<ArcSwap<RuntimeState>>`.

When reloading via `POST /v1/config/reload` or `SIGHUP`:
1. The candidate config is parsed, env-interpolated, and strictly validated (including 3-color DFS cycle detection across groups, `dialer_proxy` chains, and `sub_rules`).
2. A brand-new `RuntimeState` is compiled completely out-of-band.
3. On success, `ArcSwap::store` atomically publishes the new state for all subsequent sessions while in-flight sessions continue safely on their existing `Arc<RuntimeState>`.
4. On any error, the previous active state remains completely untouched.

## Safety & Pure-Rust Design

- Zero C TLS/compression/crypto library dependencies (`rustls` with `ring`, `quinn`, `smoltcp`, `russh`, `blake2`/`blake3`, `flate2` rust backend).
- `#![forbid(unsafe_code)]` across 12 of the 14 crates.
- Strictly isolated minimal `unsafe` blocks only where Linux kernel syscalls require it:
  - `nebula-tun/src/device.rs`: `TUNSETIFF` ioctl & `O_NONBLOCK` fcntl on `/dev/net/tun`.
  - `nebula-inbound/src/tproxy.rs`: `IP_TRANSPARENT` setsockopt & `SO_ORIGINAL_DST` getsockopt.
