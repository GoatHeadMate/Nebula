# Nebula

[English](README.md) | 简体中文

**Nebula** 是一个纯 Rust 编写的高性能 mihomo 级别代理内核，面向 Linux / WSL2 / Windows / macOS 构建，提供原生 TOML / JSON / YAML 配置、现代化 Axum REST + WebSocket 控制 API 以及 mihomo/Clash 面板兼容层，**零 OpenSSL / BoringSSL / CMake 依赖**。

工作区共 14 个 crate，其中 12 个 crate 强制启用 `#![forbid(unsafe_code)]`，仅 `nebula-tun` 与 `nebula-inbound` 在跨平台虚拟网卡与透明代理系统调用处隔离使用受限 `unsafe`（`#![deny(unsafe_code)]`）。

## 核心特性

- **17 种完整出站协议**（无占位实现）：
  - 基础出站：`direct`、`reject`、`reject_drop`（静默丢弃 UDP/QUIC）、`dns`
  - 通用代理：`socks5`（RFC 1928/1929 + UDP ASSOCIATE）、`http`（CONNECT + Basic 认证）
  - `shadowsocks`：AEAD（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`）及 SIP022 SS-2022（`2022-blake3-*`）
  - `trojan`：SHA224 TCP + UDP
  - `vmess`：AEAD（AlterID=0、AuthID AES-ECB、嵌套 HMAC-SHA256 KDF、SHAKE128 长度掩码）
  - `vless`：v0 + `xtls-rprx-vision`（填充 / Direct 直通）+ 纯 Rust **REALITY**
  - `hysteria2`：`quinn` QUIC + Brutal 拥塞控制 + Salamander UDP 混淆 + HTTP/3 `233` 认证 + UDP 分片，支持 `SO_MARK` / `SO_BINDTODEVICE` / 内置 DNS
  - `tuic`：v5 `quinn` QUIC + TLS Exporter 认证 + `native`/`quic` UDP 模式 + BBR/Cubic/NewReno
  - `wireguard`：纯 Rust `Noise_IKpsk2` + 64 位重放窗口 + 用户态 `smoltcp` TCP/UDP 协议栈
  - `ssh`：纯 Rust `russh` 密码/密钥认证 + `direct-tcpip`
  - `anytls`：纯 Rust 多路复用填充 TLS 帧、会话池、`CMD_WASTE` 混淆、心跳保活、**UoT v2 UDP-over-TCP**
  - `snell`：v4 纯 Rust RFC 9106 Argon2id KDF、ChaCha20-Poly1305 分块 AEAD、HTTP simple-obfs、TCP + UDP
  - `mieru`：v3 纯 Rust 分时段 HKDF-SHA256 + ChaCha20-Poly1305 加密元数据与载荷、随机后缀填充、会话多路复用、TCP + UDP、`port_range`
- **可组合传输层、多路复用与链式代理**：
  - TCP、TLS（`rustls` + `ring`）、REALITY（X25519 + AES-256-GCM + HMAC-SHA512）、WebSocket、HTTPUpgrade、gRPC（HTTP/2）
  - **`smux` v1/v2** + **`sing-mux`**（`[outbounds.mux]`）+ **UoT v2**
  - 任意 `dialer_proxy` 链式代理，可指向**出站或代理组**（内置三色环检测）
- **多协议入站与跨平台 TUN**：
  - `mixed`（单端口自动识别 SOCKS5 / HTTP）、`socks5`、`http`（CONNECT + 正向请求重写）、`tunnel`、`dns`（基于 `ArcSwap` 热重载）
  - **跨平台 `tun`**：Linux `/dev/net/tun`、macOS `utun`（`PF_SYSTEM`）、Windows `Wintun`（动态加载 `wintun.dll`），共享用户态 `smoltcp` `any_ip` 协议栈，支持 64 包批量收发、`poll_egress()` 突发排空、包缓冲池、`256 KiB` socket 缓冲区、Slab 活跃连接队列、动态 `poll_delay` 唤醒、每连接积压上限与独立 RX 背压、完整 TCP FIN/半关闭传播、UDP 四元组 `(src, dst)` 路由与空闲回收、`strict_route` 分流路由安装/清理
  - Linux `tproxy`（`IP_TRANSPARENT` TCP + **UDP `IP_RECVORIGDSTADDR`**）与 `redirect`（`SO_ORIGINAL_DST`）
- **零损耗协议嗅探**：
  - `PeekStream` 字节零丢失回放，支持分片 TLS ClientHello（SNI/ALPN）、HTTP/1.x `Host` 以及 RFC 9001/9369 QUIC v1/v2 Initial 包解密与乱序 `CRYPTO` 帧重组；域名已知且规则无需嗅探时按需跳过。
- **内置 DNS 与 Fake-IP**：
  - 可热重载 UDP/TCP DNS 服务，支持 `ipv6 = false` 开关与真实 TTL 保留
  - 支持 UDP / TCP / DoT / DoH / DoQ / System 上游及 **`dialer_proxy` 代理 DNS**
  - 域名分流策略、**GeoIP + CIDR + 域名回退过滤**、TTL 钳制 LRU 缓存与 Stale-While-Revalidate
  - 双向 LRU Fake-IP 池，支持刷新接口与原子 JSON 持久化，路由解析的多 IP 结果直接复用于直连拨号（保留多 IP 回退与并发竞速）
- **编译型路由引擎**：
  - 连续纯域名规则区间索引（保留原始优先级与 `explain()` 线性跟踪）、精确 `HashSet`、反转标签后缀 Trie、`AhoCorasick` 关键词、`RegexSet`、双栈 IPv4/IPv6 二进制基数树 CIDR Trie
  - `.nrs` 紧凑二进制规则集（Deflate + CRC32）、**Clash YAML `payload:` 规则集**、GeoIP MMDB、**纯 Rust `geosite.dat` Protobuf 解码器（支持 `@attr` 属性过滤）**
  - Linux `/proc` TCP/UDP 进程归属识别（按需查询）、`AND`/`OR`/`NOT` 复合逻辑、`sub_rules` 子规则、`no_resolve`、惰性 DNS、无锁实时模式切换（`rule`/`global`/`direct`）与 `explain()` 分步跟踪
- **代理组、订阅与 GeoData 自动更新**：
  - `selector`（支持 `store_selected` 跨重启/重载持久化）、`url_test`（带迟滞容差）、`fallback`、`load_balance`（轮询 / 一致性哈希）
  - 后台健康检查与订阅自动刷新调度、HTTP 统一延迟探测、嵌套 `outbound_chain` 追踪
  - 多格式订阅解析（TOML / JSON / Clash YAML / Base64 URI，含 `anytls://`），支持 ETag `304` 缓存与离线回退
  - 内置远程 `GeoIP.mmdb` / `geosite.dat` 定时下载校验与原子热重载
- **控制面与运行时优化**：
  - `ArcSwap` 无锁热重载（校验失败自动保持旧状态）、`max_connections` 连接数限制、`SIGHUP` 热重载
  - 连接级共享空闲超时（任一方向有有效数据传输即刷新）+ 每方向独立写阻塞超时保护，确保长下载、单向视频流、SSE 等场景不被误断
  - 线程本地 `64 KiB` 零空闲内存转发缓冲（仅在部分写/`Pending` 时分配连接缓冲）、64 字节缓存行对齐 16 分片 `TrafficStats`、`ConnIdHasher`、`SharedStr`/`Cow<'static, str>`、内联零分配取消信号、借用零克隆路由匹配、纯 IP 拨号快路径以及 Release `thin` LTO

## 构建与运行

### Linux / WSL2（`Ubuntu-24.04`）

建议将 Cargo 构建目录放在原生 ext4 文件系统上以获得更快的编译速度：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/.cache/nebula-target"
cd /mnt/e/Nebula

cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin nebula
```

也可直接调用 [scripts/wsl-cargo.sh](scripts/wsl-cargo.sh)。

### Windows 原生 MSVC

使用 `stable-x86_64-pc-windows-msvc` 工具链（已安装依赖时可加 `--offline`）：

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin nebula
.\target\release\nebula.exe check -c configs\nebula.example.toml
```

## 快速开始

仓库提供了完整的示例配置 [configs/nebula.example.toml](configs/nebula.example.toml)。最小可运行 TOML 配置如下：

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

启动内核：

```bash
nebula run -c configs/nebula.example.toml
```

## CLI 命令行用法

```bash
# 启动内核（Unix 下支持 SIGHUP 热重载）
nebula run -c configs/nebula.example.toml

# 校验配置文件并输出警告
nebula check -c configs/nebula.example.toml

# 路由干跑诊断，逐步打印规则匹配过程
nebula explain -c configs/nebula.example.toml api.openai.com:443

# 编译与检查 .nrs 紧凑二进制规则集
nebula ruleset compile -i rules.txt -o rules.nrs --kind mixed
nebula ruleset inspect rules.nrs

# 生成密钥与标识符（reality / wireguard / ss2022 / uuid）
nebula keygen reality
nebula keygen wireguard
nebula keygen ss2022 --bits 128
nebula keygen uuid

# 手动下载、校验并更新 GeoIP.mmdb 与 geosite.dat
nebula geodata update -c configs/nebula.example.toml --dir ./geodata

# 生成 Linux TProxy nftables 与策略路由脚本
nebula tproxy print-nft --port 7893 --mark 255 --table 100

# 运行内置路由、嗅探与 REALITY 吞吐基准
nebula bench --iterations 50000 --payload-kb 512
```

## 工作区结构（14 个 Crate）

| Crate | 说明 |
| --- | --- |
| `nebula-core` | 地址与 SOCKS5 编解码、异步 trait、`SharedStr`、连接级共享空闲计时双向转发、`ConnTracker` 与分片流量统计 |
| `nebula-config` | 原生 TOML/JSON/YAML 配置模式、`${VAR}` 环境变量插值、三色环校验、`ArcSwap` 配置管理 |
| `nebula-sniffer` | 零损耗 `PeekStream`、TLS ClientHello、HTTP/1.x、QUIC v1/v2 Initial 解密与重组 |
| `nebula-dns` | 内置 UDP/TCP DNS 服务、UDP/TCP/DoT/DoH/DoQ/System 上游、SWR 缓存、Fake-IP 池 |
| `nebula-router` | 域名/IP Trie、连续域名区间索引、`.nrs` 编解码、GeoIP/GeoSite、Linux `/proc`、`explain()` |
| `nebula-transport` | TCP/UDP 拨号器、TLS、纯 Rust REALITY、WebSocket、HTTPUpgrade、gRPC、`smux` v1/v2 |
| `nebula-outbound` | 17 种出站协议、`sing-mux`、UoT v2 与拓扑排序 `OutboundRegistry` |
| `nebula-group` | `selector`、`url_test`、`fallback`、`load_balance`、统一延迟探测器 |
| `nebula-inbound` | `mixed`、`socks5`、`http`、`tunnel`、`dns`、`tproxy`、`redirect` |
| `nebula-tun` | 跨平台 TUN（Linux `/dev/net/tun`、macOS `utun`、Windows `Wintun`）与用户态 `smoltcp` `any_ip` 协议栈 |
| `nebula-provider` | 多格式订阅解析器、ETag 缓存 HTTP 拉取器与 GeoData 自动更新器 |
| `nebula-api` | Axum 0.8 REST + WebSocket 控制 API（`/v1/*`）与 Clash/mihomo 兼容层 |
| `nebula-runtime` | `ArcSwap` 内核运行时、`LogBus`、热重载、调度器与端到端测试 |
| `nebula-cli` | `nebula` 命令行可执行程序 |

架构细节另见 [docs/architecture.md](docs/architecture.md)。

## 控制 API（`/v1`）

除 `/v1/health` 外，其余接口默认受 Bearer Token（或 WebSocket `?token=`）鉴权保护。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/v1/health` | 免鉴权健康检查探针 |
| `GET` | `/v1/info` | 内核版本、模式、运行时长与累计流量 |
| `PUT` | `/v1/mode` | 实时切换路由模式（`rule`/`global`/`direct`） |
| `GET` | `/v1/memory` | 进程 RSS 内存与活跃连接数 |
| `GET` | `/v1/config` | 获取当前生效配置（JSON） |
| `POST` | `/v1/config/validate` | 干跑校验配置内容 |
| `POST` | `/v1/config/reload` | 原子热重载配置（失败自动回滚） |
| `GET` | `/v1/outbounds` | 列出已注册出站 |
| `POST` | `/v1/outbounds/{tag}/test` | 探测单个出站/代理组延迟 |
| `GET` | `/v1/groups` | 列出代理组、当前选中项与延迟 |
| `PUT` | `/v1/groups/{name}/select` | 切换 `selector` 成员（配置 `store_selected` 时自动持久化） |
| `POST` | `/v1/groups/{name}/test` | 并发探测代理组内所有成员延迟 |
| `GET` | `/v1/connections` | 获取活跃连接快照 |
| `DELETE` | `/v1/connections` | 关闭全部活跃连接 |
| `DELETE` | `/v1/connections/{id}` | 关闭指定连接 |
| `GET` | `/v1/rules` | 列出已编译路由规则 |
| `POST` | `/v1/rules/explain` | 干跑路由追踪 |
| `GET` | `/v1/dns/query` | 查询域名解析（`?name=...&rtype=A`） |
| `POST` | `/v1/dns/flush` | 清空 DNS 缓存 |
| `POST` | `/v1/dns/fakeip/flush` | 清空 Fake-IP 映射 |
| `GET` | `/v1/providers` | 列出代理与规则订阅及加载状态 |
| `POST` | `/v1/providers/refresh` | 立即刷新外部订阅与规则集 |
| `POST` | `/v1/geodata/update` | 下载、校验并热重载远程 `GeoIP.mmdb` / `geosite.dat` |
| `WS` | `/v1/ws/traffic` | 每秒流量速率推送 |
| `WS` | `/v1/ws/connections` | 连接打开/关闭实时事件推送 |
| `WS` | `/v1/ws/logs` | 内核实时日志流 |

### Mihomo / Clash 兼容层（`api.clash_compat = true`）

默认开启，复用同一鉴权中间件，可直接接入 **MetaCubeXD**、**Yacd**、**Zashboard** 等面板：

- REST：`/version`、`/configs`（`GET`/`PATCH`）、`/configs/geo`（`POST`）、`/proxies`、`/proxies/{name}`（`GET`/`PUT`）、`/proxies/{name}/delay`、`/group/{name}/delay`、`/connections`（`GET`/`DELETE`）、`/connections/{id}`（`DELETE`）、`/rules`、`/providers/proxies`、`/providers/proxies/{name}`、`/providers/rules`、`/providers/rules/{name}`、`/cache/fakeip/flush`、`/memory`
- WebSocket：`/traffic`、`/logs`

## 性能基准与复测方法

仓库内置了可重复运行的基准程序（基于 Release 构建）：

```bash
# 内置微基准（路由、IP Trie、TLS SNI 嗅探、REALITY 吞吐）
nebula bench

# 连接分阶段延迟、回环吞吐（带服务端接收确认）、内存转发与并发争用
cargo run --release -p nebula-runtime --example perf_suite

# 连接追踪、大规模规则匹配与单线程内存转发热路径
cargo run --release -p nebula-runtime --example hot_paths

# 用户态 TUN + smoltcp 模拟吞吐（单流 / 四流 / 双向回显）
cargo run --release -p nebula-tun --example tun_bench

# 加密出站成本拆解（纯 duplex / 纯 AES-GCM / SS / VMess / 回环 TCP）
cargo run --release -p nebula-outbound --example crypto_bench
```

以下数据为提交 `e27dd05` 在本机 **WSL2 Ubuntu-24.04** 与 **Windows 原生 MSVC** 下的回环/内存基准实测参考（受硬件、调度与虚拟化环境影响，不代表真实公网或物理网卡性能）：

| 基准项目（WSL2 Ubuntu-24.04 Release） | 实测结果 |
| --- | --- |
| `hot_paths` 连接注册与注销 | **118.4 ns/pair**（Windows: 153.5 ns/pair） |
| `hot_paths` 10,000 条后缀规则（首条 / 末条 / 未命中） | **37.8 / 101.4 / 73.2 ns/session** |
| `hot_paths` 单线程内存转发（512 MiB） | **15,703.8 MiB/s**（Windows: 15,466.3 MiB/s） |
| `perf_suite` HTTP CONNECT 首包延迟 P50 / P95（2 次） | **369.6 / 413.3 µs** & **372.4 / 472.2 µs** |
| `perf_suite` 回环 TCP 单连接 / 四连接吞吐（服务端确认） | **1,888–2,168 MiB/s** / **5,380–6,020 MiB/s** |
| `tun_bench` 模拟单流 4 MiB / 四流 8 MiB / 回显 4 MiB（3 次中位数） | **572.5 / 1,257.6 / 538.0 MiB/s** |
| `crypto_bench` SS AES-256-GCM / VMess AES-128-GCM（回环 TCP） | **660.1 / 636.1 MiB/s** |
| Release 二进制体积 | WSL2 **23M** / Windows **21,549,056 字节** |

## 已知限制与后续方向

- **跨平台虚拟网卡与透明代理**：`tproxy` / `redirect` 与 `/proc` 进程识别面向 Linux；macOS `utun` 与 Windows `Wintun` 已实现后端加载与协议栈对接，仍需在对应原生环境及特权权限下进行实机压测。
- **Linux 零拷贝与加密加速**：为保持 12 个纯 Rust crate 的 `#![forbid(unsafe_code)]` 且避免新增外部依赖，当前未启用 Linux `splice(2)`、`mimalloc` 及独立硬件加速 AEAD 后端替换。

## 许可证

双许可：`MIT OR Apache-2.0`（详见 [Cargo.toml](Cargo.toml)）。
