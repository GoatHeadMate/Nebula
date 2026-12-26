# Nebula

[English](README.md) | 简体中文

**Nebula** 是一个纯 Rust 编写的高性能、**兼容 Mihomo / Clash Verge Rev 的代理内核**，面向 Linux / WSL2 / Windows / macOS 构建，提供原生 TOML / JSON / YAML 配置、完整的 Mihomo YAML 与 Clash REST / WebSocket / IPC 接入层，**零 OpenSSL / BoringSSL / CMake 依赖**。

工作区共 **14 个 crate**，其中 12 个强制启用 `#![forbid(unsafe_code)]`，仅 `nebula-tun` 与 `nebula-inbound` 在跨平台虚拟网卡与透明代理系统调用处隔离使用受限 `unsafe`（`#![deny(unsafe_code)]`）。当前验证基线（提交 `a00a239`）：**140 项工作区测试全部通过**，**`clippy -D warnings` 零警告**。

---

## Clash Verge Rev / Mihomo 无缝替换兼容

Nebula 可直接作为 **Clash Verge Rev**、**MetaCubeXD**、**Yacd**、**Zashboard** 等前端的后端内核使用：

- **Mihomo 风格 CLI 参数**：支持 `-v`、`-t`、`-d <home>`、`-f <config>`、`-m`、`-ext-ctl <addr>`、`-ext-ctl-unix <path>`、`-ext-ctl-pipe <name>`、`-ext-ui <dir>`、`-secret <token>`（`-v` 输出 `Mihomo Meta v1.19.33-nebula ...`）。
- **完整 Mihomo YAML 解析**：保留代理密码中的字面量 `$`、自动合成 `GLOBAL` 策略组、完整解析 Clash CSV 规则（`DOMAIN-WILDCARD`、`GEOIP,LAN`、`PASS`、`DST-PORT` 列表/范围、`AND`/`OR`/`NOT`、`SUB-RULE`、`MATCH`）及 `proxy-providers` / `rule-providers`。
- **REST、WebSocket、NDJSON 与 IPC 控制面**：
  - TCP `external-controller`（Bearer 请求头或 `?token=` 查询参数鉴权）。
  - Unix Domain Socket（`external-controller-unix`）与 Windows 命名管道（`external-controller-pipe`），按 Mihomo 规范跳过 `secret` 校验。
  - `/ui/` 静态面板托管（已加固防符号链接逃逸与大文件读取）。
  - `PATCH /configs` 动态热切换端口 / 模式 / TUN（仅改 `mode` 走无锁快路径）、`PUT /configs?force=true`、`POST /restart`、`/proxies`、`/group`、`DELETE /proxies/{name}`（解除固定节点）、`/providers/*` 与 `/healthcheck`、`/cache/dns/flush`、`/cache/fakeip/flush`、`/dns/query`。
  - 与 Clash Verge 对齐的 WebSocket 与 HTTP NDJSON 流式接口：`/traffic`、`/memory`、`/logs`、`/connections`。

```bash
# 查看 Mihomo 兼容版本号
nebula -v

# 校验 Mihomo YAML 配置
nebula -t -f config.yaml

# 使用 Clash Verge Rev 风格参数及 Unix Socket IPC 启动
nebula -d ~/.config/clash-verge -f config.yaml -ext-ctl-unix /tmp/verge-mihomo.sock
```

---

## 核心特性

- **17 种完整出站协议**（无占位实现）：
  - **基础出站**：`direct`、`reject`、`reject_drop`（静默丢弃 UDP/QUIC）、`dns`
  - **通用代理**：`socks5`（RFC 1928/1929 + UDP ASSOCIATE）、`http`（CONNECT + Basic 认证）
  - **Shadowsocks**：AEAD（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`）及 SIP022 SS-2022（`2022-blake3-*`）
  - **Trojan**：SHA224 TCP + UDP（读写分离锁）
  - **VMess**：AEAD（AlterID=0、AuthID AES-ECB、嵌套 HMAC-SHA256 KDF、SHAKE128 长度掩码）
  - **VLESS**：v0 + `xtls-rprx-vision`（填充 / Direct 直通）+ 纯 Rust **REALITY**（`AeadInPlace` 原地加解密）
  - **Hysteria2**：`quinn` QUIC + Brutal 拥塞控制 + Salamander UDP 混淆 + HTTP/3 RFC 9204 QPACK `233` 认证 + 有界 UDP 分片重组
  - **TUIC v5**：`quinn` QUIC + TLS Exporter 认证 + `native` / `quic` UDP 模式 + BBR/Cubic/NewReno
  - **WireGuard**：纯 Rust `Noise_IKpsk2` + 认证后 64 位重放窗口 + 用户态 `smoltcp` TCP/UDP 协议栈
  - **SSH**：池化纯 Rust `russh` 连接（保活与空闲超时），支持密码/密钥认证与 `direct-tcpip`
  - **AnyTLS**：多路复用填充 TLS 帧、会话池、`CMD_WASTE` 混淆、心跳保活、**UoT v2 UDP-over-TCP**
  - **Snell v4**：纯 Rust RFC 9106 Argon2id KDF、ChaCha20-Poly1305 分块 AEAD、HTTP simple-obfs、TCP + UDP
  - **Mieru v3**：分时段 HKDF-SHA256 + ChaCha20-Poly1305 加密元数据与载荷、随机后缀填充、会话多路复用、TCP + UDP、`port_range`
- **可组合传输层、多路复用与链式代理**：TCP、TLS（`rustls` + `ring`，带 `ClientConfig` 缓存）、REALITY（X25519 + AES-256-GCM + HMAC-SHA512）、WebSocket、HTTPUpgrade、gRPC（HTTP/2）、**`smux` v1/v2**、**`sing-mux`**（`[outbounds.mux]`）、**UoT v2**，以及可指向**出站或代理组**的任意 `dialer_proxy` 链式代理（内置三色环检测）。
- **多协议入站与跨平台 TUN**：`mixed`（单端口识别 SOCKS5 / HTTP）、`socks5`（多目标 UDP ASSOCIATE + Fake-IP 回包源地址还原 + TCP 控制连接 EOF 即时回收）、`http`（CONNECT + 正向请求重写）、`tunnel`、`dns`（`ArcSwap` 热重载）、**跨平台 `tun`**（Linux `/dev/net/tun`、macOS `utun` `PF_SYSTEM`、Windows `Wintun` 动态加载，共享 `smoltcp` `any_ip` 协议栈，带背压、TCP `timeout`/`keep_alive` 与 UDP 空闲回收）、Linux `tproxy`（`IP_TRANSPARENT` TCP + UDP `IP_RECVORIGDSTADDR`）与 `redirect`（`SO_ORIGINAL_DST`）。
- **零损耗协议嗅探**：`PeekStream` 字节零丢失回放、单记录零拷贝 TLS ClientHello（SNI/ALPN）及分片记录重组、HTTP/1.x `Host` 以及 RFC 9001/9369 QUIC v1/v2 Initial 解密与乱序 `CRYPTO` 帧重组。
- **内置 DNS 与 Fake-IP**：可热重载 UDP/TCP 服务，支持 `ipv6 = false` 与真实 TTL；支持 UDP/TCP/DoT/DoH/DoQ/System 上游及 **`dialer_proxy` 代理 DNS**；域名分流、GeoIP + CIDR + 域名回退过滤；TTL 钳制 LRU 缓存（含受限负缓存）与 Stale-While-Revalidate；双向 LRU Fake-IP 池（容量按 CIDR 钳制）与原子 JSON 持久化。
- **编译型路由引擎**：连续纯域名规则区间索引、精确 `HashSet`、反转标签后缀 Trie、`AhoCorasick` 关键词、`RegexSet`、**8 字节 2 的幂打包双栈 IPv4/IPv6 CIDR Trie**（原生 `u32` / `(u64, u64)` 常量位移查询）、`.nrs` 紧凑二进制规则集（Deflate + CRC32）、Clash YAML `payload:` 规则集、GeoIP MMDB、纯 Rust `geosite.dat` Protobuf 解码器（支持 `@attr`）、零分配 Linux `/proc` 进程识别、`AND`/`OR`/`NOT`、`sub_rules`、`no_resolve`、惰性 DNS、无锁实时模式切换与 `explain()` 干跑追踪。
- **代理组与订阅管理**：`selector`（`store_selected` 持久化）、`url_test`（带迟滞容差）、`fallback`、`load_balance`（轮询 / 一致性哈希）、有界并发健康检查与订阅自动刷新调度、HTTP 统一延迟探测、多格式订阅解析（TOML / JSON / Clash YAML / Base64 URI 含 `anytls://`）、ETag 缓存拉取与 GeoData 自动更新。

---

## 稳定性、内存安全与防 OOM 加固

针对长期驻留桌面与网关场景，已完成全工作区系统级审计与加固：

- **有界资源与防 DoS 保护**：
  - `.nrs` 解压上限 **64 MiB**，并校验 header count 与剩余长度及 `checked_add`，防止压缩炸弹与 `u32::MAX` OOM。
  - 配置重载、订阅 YAML/HTTP 载荷与 `/ui/` 静态资源上限 **16 MiB**；默认 API 请求体上限 **64 KiB**。
  - 规则嵌套深度限制 **32**（`AND`/`OR`/`NOT`），环检测深度限制 **128**。
  - API WebSocket / NDJSON 并发流上限 **64**，统一启用 `MissedTickBehavior::Skip`、Ping/Close 处理、10 s 发送超时与优雅停机。
  - 单会话 UDP NAT 上限 **1,024**（`NatTableGuard` Drop 自动 abort）；TUN/TProxy/Tunnel UDP 会话上限 **4,096**；DNS UDP/TCP 并发由信号量限制（`1024` / `256`）。
  - 原子 CAS `OwnedAdmissionGuard` 严格执行 `max_connections`（覆盖 TCP 与 UDP 中继）；全局 `probe_semaphore(32)` 限制并发测速。
- **安全与 Panic 消除**：
  - WireGuard `ReplayWindow` 拆分为只读 `check()` 与 AEAD 通过后才调用的 `record()`，防止未认证伪造 `u64::MAX` 报文锁死隧道。
  - REALITY、gRPC（`MAX_GRPC_MSG_LEN = 1 MiB`）、QUIC Initial、Hysteria2、TUIC 分片重组（`64 entries / 64 frags / 65535 B / 5 s TTL`）全部改为带边界校验的游标解析。
  - `/ui/` 静态文件服务启用 `canonicalize` + `starts_with` 防符号链接逃逸，并通过 `ReaderStream` 流式返回。
- **无泄漏热重载与热路径优化**：
  - `reload()` 主动裁剪已删除的 provider 缓存与 `delay_history`；`refresh_providers()` 在新状态构建成功且代次匹配后才提交缓存；`reconcile_listeners()` 在部分绑定失败时保留存活监听器，并在重绑 IPC 前等待旧句柄释放。
  - 双向转发 `copy_bidirectional_refs` 在 `poll_read -> Pending` 和 `poll_shutdown` 前补充 `poll_flush`，避免带缓冲加密/分帧流卡死 300 s。
  - 默认 `LogBus` 关闭无人消费的环形日志缓冲（`record_ring = false`），无订阅者时短路跳过格式化与锁开销。
  - `/connections` 采用零 DOM 借用结构体直出序列化；`/proc/self/status` RSS 读取增加 250 ms 缓存；`TrafficStats` 与 `UdpBufPool` 采用分片计数；scratch 缓冲改为只增不清零。

---

## 构建与运行

### Linux / WSL2（`Ubuntu-24.04`）

建议将 Cargo 构建目录放在原生 ext4 文件系统上以获得更快编译速度：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/.cache/nebula-target"

cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nebula

# 可选：启用 mimalloc 全局分配器
cargo build --release --bin nebula --features mimalloc
```

辅助脚本：[scripts/wsl-cargo.sh](scripts/wsl-cargo.sh)。

### Windows 原生 MSVC

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin nebula
.\target\release\nebula.exe -v
.\target\release\nebula.exe check -c configs\nebula.example.toml
```

### PGO 编译

`scripts/` 下已提供 PGO（Profile-Guided Optimization）构建脚本：
- Linux / WSL2：[scripts/build-pgo-linux.sh](scripts/build-pgo-linux.sh)、[scripts/train-pgo.sh](scripts/train-pgo.sh)
- Windows：[scripts/build-pgo-windows.ps1](scripts/build-pgo-windows.ps1)

---

## 快速开始与 CLI 用法

仓库提供完整示例配置 [configs/nebula.example.toml](configs/nebula.example.toml)。最小可运行 TOML 如下：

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

常用命令：

```bash
# Mihomo 兼容参数（直接替换 Clash Verge Rev 内核）
nebula -v
nebula -t -f config.yaml
nebula -d ~/.config/nebula -f config.yaml -ext-ctl 127.0.0.1:9090 -secret my-secret

# Nebula 原生子命令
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

## 工作区结构（14 个 Crate）

| Crate | 说明 |
| --- | --- |
| `nebula-core` | 地址与 SOCKS5 编解码、异步 trait、`SharedStr`、带 `poll_flush` 的双向转发、分片 `TrafficStats`、`ConnTracker` 与缓冲池 |
| `nebula-config` | 原生 TOML/JSON/YAML 与 Mihomo YAML 加载、`${VAR}` 插值、带深度限制的三色环校验 |
| `nebula-sniffer` | 零损耗 `PeekStream`、单记录零拷贝 TLS ClientHello、HTTP/1.x、QUIC v1/v2 Initial 解密 |
| `nebula-dns` | 热重载 UDP/TCP DNS 服务、UDP/TCP/DoT/DoH/DoQ/System 上游、SWR 与负缓存、有界 Fake-IP 池 |
| `nebula-router` | 域名/后缀/AC/正则匹配、8 字节打包 CIDR Trie、`.nrs` 编解码、GeoIP/GeoSite、Linux `/proc`、`explain()` |
| `nebula-transport` | TCP/UDP 拨号器、缓存 TLS、原地加解密纯 Rust REALITY、WS、HTTPUpgrade、gRPC、`smux` v1/v2 |
| `nebula-outbound` | 全部 **17 种出站协议**、`sing-mux`、UoT v2 与拓扑排序 `OutboundRegistry` |
| `nebula-group` | `selector`、`url_test`、`fallback`、`load_balance`、有界并发延迟探测 |
| `nebula-inbound` | `mixed`、`socks5`（多目标 UDP + Fake-IP 还原）、`http`、`tunnel`、`dns`、`tproxy`、`redirect` |
| `nebula-tun` | 跨平台 TUN（Linux `/dev/net/tun`、macOS `utun`、Windows `Wintun`）与用户态 `smoltcp` `any_ip` 协议栈 |
| `nebula-provider` | 多格式订阅解析、ETag 缓存 HTTP 拉取与 GeoData 自动更新 |
| `nebula-api` | Axum 0.8 REST/WS 控制 API（`/v1/*`）、Mihomo/Clash 兼容层、Unix Socket / 命名管道 IPC、加固 `/ui/` |
| `nebula-runtime` | 无锁 `ArcSwap` 内核运行时、惰性 `LogBus`、监听器调谐、热重载、调度器与端到端测试 |
| `nebula-cli` | 同时支持 Mihomo CLI 参数与 Nebula 原生子命令的 `nebula` 可执行文件 |

架构细节见 [docs/architecture.md](docs/architecture.md)。

---

## 控制 API

配置 `secret` 后，除 `/v1/health` 与 `/` 外均需携带 `Authorization: Bearer <secret>` 或 `?token=<secret>`（Unix Socket 与 Windows 命名管道按 Mihomo 规范免密）。

### 原生 `/v1` 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/v1/health` | 免鉴权健康检查探针 |
| `GET` | `/v1/info` | 内核版本、模式、运行时长与累计流量 |
| `PUT` | `/v1/mode` | 实时切换路由模式（`rule` / `global` / `direct`） |
| `GET` | `/v1/memory` | 缓存的进程 RSS 内存与活跃连接数 |
| `GET` | `/v1/config` | 获取当前生效配置（JSON） |
| `POST` | `/v1/config/validate` | 干跑校验配置内容（上限 16 MiB） |
| `POST` | `/v1/config/reload` | 原子热重载配置，失败自动回滚（上限 16 MiB） |
| `GET` | `/v1/outbounds` | 列出已注册出站 |
| `POST` | `/v1/outbounds/{tag}/test` | 探测单个出站/代理组延迟 |
| `GET` | `/v1/groups` | 列出代理组、当前选中项与延迟 |
| `PUT` | `/v1/groups/{name}/select` | 切换 `selector` 成员（配置 `store_selected` 时持久化） |
| `POST` | `/v1/groups/{name}/test` | 有界并发探测代理组内成员延迟 |
| `GET` / `DELETE` | `/v1/connections` | 列出或关闭全部活跃连接 |
| `DELETE` | `/v1/connections/{id}` | 关闭指定连接 |
| `GET` | `/v1/rules` | 列出已编译路由规则 |
| `POST` | `/v1/rules/explain` | 干跑路由追踪 |
| `GET` | `/v1/dns/query` | 查询域名解析（`?name=...&rtype=A`） |
| `POST` | `/v1/dns/flush` | 清空 DNS 缓存 |
| `POST` | `/v1/dns/fakeip/flush` | 清空 Fake-IP 映射 |
| `GET` | `/v1/providers` | 列出代理与规则订阅及加载状态 |
| `POST` | `/v1/providers/refresh` | 刷新外部订阅与规则集 |
| `POST` | `/v1/geodata/update` | 下载、校验并热重载远程 `GeoIP.mmdb` / `geosite.dat` |
| `WS` | `/v1/ws/traffic` | 每秒流量速率推送 |
| `WS` | `/v1/ws/connections` | 连接打开/关闭实时事件推送 |
| `WS` | `/v1/ws/logs` | 内核实时日志流 |

### Mihomo / Clash 兼容层（`api.clash_compat = true`）

- **REST**：`/`、`/version`、`/configs`（`GET` / `PUT` / `PATCH`）、`/configs/geo`（`POST`）、`/restart`（`POST`）、`/proxies`、`/proxies/{name}`（`GET` / `PUT` / `DELETE`）、`/proxies/{name}/delay`、`/group`、`/group/{name}`、`/group/{name}/delay`、`/connections`（`GET` / `DELETE`）、`/connections/{id}`（`DELETE`）、`/rules`、`/providers/proxies`、`/providers/proxies/{name}`（`GET` / `PUT`）、`/providers/proxies/{name}/healthcheck`、`/providers/rules`、`/providers/rules/{name}`（`GET` / `PUT`）、`/cache/dns/flush`、`/cache/fakeip/flush`、`/dns/query`、`/memory`
- **WebSocket & HTTP NDJSON**：`/traffic`、`/memory`（WS）、`/logs`、`/connections`（HTTP 快照或 WS `?interval=ms`）
- **静态面板**：`/ui`、`/ui/`、`/ui/{*path}`（配置 `external-ui` / `-ext-ui` 时启用）

---

## 性能基准

本地 Release 复测命令：

```bash
nebula bench
cargo run --offline --release -p nebula-runtime --example hot_paths
cargo run --offline --release -p nebula-runtime --example perf_suite
cargo run --offline --release -p nebula-tun --example tun_bench
cargo run --offline --release -p nebula-outbound --example crypto_bench
```

以下为 **WSL2 Ubuntu-24.04（Release，提交 `a00a239`）** 实测结果：

| 基准项 | 实测结果 |
| --- | --- |
| `nebula bench` `router.domain_10k` | **18,965,270 ops/s**（2.64 ms / 50k 次） |
| `nebula bench` `router.ip_cidr_trie` | **21,234,037 ops/s**（2.35 ms / 50k 次，8 B 节点） |
| `nebula bench` `sniffer.tls_sni` | **21,949,772 ops/s**（2.28 ms / 50k 次） |
| `nebula bench` `transport.reality` | **479.7 MiB/s**（1.04 ms / 512 KiB） |
| `hot_paths` `rules=10000`（首条 / 末条 / 未命中） | **34.7 / 93.1 / 85.0 ns/session** |
| `hot_paths` `dns_cache_hit` | **18,265,100 qps**（54.7 ns/op） |
| `perf_suite` `connect_raw.tcp_connect_us` | **p50 = 68.7 µs**，p95 = 92.0 µs |
| `perf_suite` `loopback_1conn` / `loopback_4conn` | **2,083.1 MiB/s**（0.997 cpu_s/GiB）/ **6,952.2 MiB/s** |
| `perf_suite` `mem_relay_512m` | **17,798.5 MiB/s** |
| `perf_suite` `contention_8t_track` | **21.4 ns/op** |
| `tun_bench` `1flow_4m` / `4flow_8m` / `sust_256k_0rtt` | **603.5 / 1,394.7 / 1,588.3 MiB/s** |
| `crypto_bench` `inmem_ss_aes256_gcm` / `inmem_vmess_aes128_gcm` | **3,864.1 / 3,974.2 MiB/s** |
| `crypto_bench` `loopback_ss_aes256_gcm` / `loopback_vmess_aes128_gcm` | **1,974.0 / 2,809.5 MiB/s** |
| 50 次热重载实测 RSS（1,000 条规则 YAML，Fake-IP + API） | **空闲 12.5 MiB → 50 次后 18.3 MiB** |
| Release 二进制体积（`target/release/nebula`，未 strip） | **约 26 MiB** |

> 如需在装有 Go 版 Mihomo 的环境中进行同机端到端对比，请运行 [benchmarks/compare_mihomo.py](benchmarks/compare_mihomo.py)。

---

## 已知限制

- **平台特性**：`tproxy`、`redirect` 与 `/proc` 进程识别面向 Linux；macOS `utun` 与 Windows `Wintun` 已完成后端对接，仍需在原生特权环境下实机压测。
- **高 RTT 用户态 TUN**：`smoltcp` 在 20–50 ms 模拟 RTT 下的单流吞吐受窗口与轮询开销影响（1 MiB 窗口下约 22.7 / 8.6 MiB/s）。
- **Linux 零拷贝与加密**：为保留 12 个 crate 的 `#![forbid(unsafe_code)]`，未引入 Linux `splice(2)`；`rustcrypto` AEAD 路径吞吐低于 `ring` 硬件加速路径。

## 许可证

双许可：`MIT OR Apache-2.0`（详见 [Cargo.toml](Cargo.toml)）。
