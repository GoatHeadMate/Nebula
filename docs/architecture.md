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
Outbound Protocol (Direct, Reject, RejectDrop, DNS, SOCKS5, HTTP, SS/2022, Trojan, VMess,
                   VLESS+Vision, Hysteria2, TUIC v5, WireGuard+smoltcp, SSH, AnyTLS+UoTv2,
                   Snell v4, Mieru v3)
        │
        ▼
Transport & Mux Stack (nebula-transport: dialer_proxy [outbound or group] -> TLS / REALITY
                       -> WS / HTTPUpgrade / gRPC -> optional sing-mux / smux v2)
```

## Hot-Reload & Zero-Downtime State Swapping

All mutable kernel configuration (`config`, `dns`, `sniffer`, `router`, `outbounds`, `groups`) is compiled into an immutable `RuntimeState` and stored inside an `Arc<ArcSwap<RuntimeState>>` (with a synchronized `Arc<ArcSwap<NebulaDnsResolver>>` shared by `DnsServer` and `DnsInbound`).

When reloading via `POST /v1/config/reload` or `SIGHUP`:
1. The candidate config is parsed, env-interpolated, and strictly validated (including combined 3-color DFS cycle detection across groups, `dialer_proxy` chains, and `sub_rules`).
2. A brand-new `RuntimeState` is compiled completely out-of-band (with GeoIP MMDB + `geosite.dat` protobuf loaded before DNS construction so GeoIP fallback filtering works immediately).
3. Manual `selector` group selections are preserved across reloads and optionally persisted to `kernel.store_selected`, while Fake-IP mappings are saved to disk.
4. On success, `ArcSwap::store` atomically publishes the new state for all subsequent sessions while in-flight sessions continue safely on their existing `Arc<RuntimeState>`.
5. On any error, the previous active state remains completely untouched.

## Safety & Pure-Rust Design

- Zero C TLS/compression/crypto library dependencies (`rustls` with `ring`, `quinn`, `smoltcp`, `russh`, `blake2`/`blake3`, `flate2` rust backend).
- `#![forbid(unsafe_code)]` across 12 of the 14 crates.
- Strictly isolated minimal `unsafe` blocks only where OS kernel syscalls/FFI require it:
  - `nebula-tun/src/device.rs`: Linux `TUNSETIFF` ioctl & `O_NONBLOCK` fcntl on `/dev/net/tun`.
  - `nebula-tun/src/macos.rs`: macOS `utun` `PF_SYSTEM`/`SYSPROTO_CONTROL` socket & `CTLIOCGINFO` ioctl.
  - `nebula-tun/src/windows.rs`: Windows dynamic `LoadLibraryW("wintun.dll")` & Wintun ring-buffer FFI.
  - `nebula-inbound/src/tproxy.rs`: Linux `IP_TRANSPARENT`/`IPV6_TRANSPARENT`, `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`, `recvmsg` ancillary decoding, & `SO_ORIGINAL_DST` getsockopt.
