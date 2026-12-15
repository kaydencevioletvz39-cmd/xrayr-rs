# XrayR-rs

用 Rust 重写的 [XrayR](https://git.ftpd.top/subgate/XrayR)（上游 0.9.4，Go 版约 5000 行）。
保持相同的 `config.yml` 配置结构、相同的 7 种面板 API 协议和相同的目录布局，同时把原来内嵌在进程里的
xray-core 改为**外置 `xray` 二进制 + 本地 gRPC 控制**的架构。

- 命令行：`xrayr version`、`xrayr x25519 [-i <key>]`、`xrayr -c config/config.yml [--xray <path>]`
- 面板：`SSpanel`、`NewV2board`/`V2board`、`PMpanel`、`Proxypanel`、`V2RaySocks`、`GoV2Panel`、`BunPanel`
- 协议/传输：VMess、VLESS(+Vision)、Trojan、Shadowsocks、Shadowsocks-Plugin(双入站)、REALITY、
  TCP/WS/HTTP(2)/gRPC/QUIC/HTTPUpgrade/SplitHTTP、TLS、fallback、ProxyProtocol、sniffing
- 证书：`none` / `file` / `http`(HTTP-01) / `dns`(DNS-01：Cloudflare、阿里云 alidns、外部 exec hook)
- 其他：流量统计与上报、在线 IP 上报、审计规则、本地/全局设备限制、限速令牌桶与自动限速状态机、
  配置文件热重载

---

## 1. 快速开始

### 1.1 一键安装（Linux 服务器，不适用于 Docker）

```bash
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)
```

或使用 wget：

```bash
wget -N https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh && bash install.sh
```

运行后进入管理菜单；选择 `1. 安装 XrayR` 会自动完成：下载并安装 `xrayr`（优先使用 GitHub Release
预编译二进制，失败则从源码构建）、安装 `xray-core`、写入 `/etc/XrayR/` 默认配置、注册并启动 `xrayr`
服务。安装后的菜单：

```
XrayR 后端管理脚本，不适用于docker
--- https://github.com/kaydencevioletvz39-cmd/xrayr-rs ---
  0. 修改配置
————————————————
  1. 安装 XrayR
  2. 更新 XrayR
  3. 卸载 XrayR
————————————————
  4. 启动 XrayR
  5. 停止 XrayR
  6. 重启 XrayR
  7. 查看 XrayR 状态
  8. 查看 XrayR 日志
————————————————
  9. 设置 XrayR 开机自启
 10. 取消 XrayR 开机自启
————————————————
 12. 查看 XrayR 版本
 13. 升级维护脚本

XrayR状态: 已运行
是否开机自启: 是

请输入选择 [0-13]:
```

也可以带子命令非交互执行，例如 `bash <(curl -Ls <上面的地址>) install`（可选 `update` / `uninstall` /
`start` / `stop` / `restart` / `status` / `log` / `enable` / `disable` / `version` / `upgrade-script`）。
安装后脚本保存在 `/usr/local/XrayR/install.sh`，可直接运行进入菜单。详见 [1.5](#15-linux-管理脚本installsh)。

**预编译二进制**（[Releases](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases) 页面下载）：

| 平台 | 架构 | 资产 |
| --- | --- | --- |
| Linux | amd64 (x86_64) | `xrayr-linux-amd64` |
| Linux | arm64 (aarch64) | `xrayr-linux-arm64` |
| Linux | armv7 (armhf) | `xrayr-linux-armv7` |
| Windows | amd64 (x86_64) | `xrayr-windows-amd64.exe` |
| Windows | arm64 | `xrayr-windows-arm64.exe` |
| macOS | amd64 (Intel) | `xrayr-darwin-amd64` |
| macOS | arm64 (Apple Silicon) | `xrayr-darwin-arm64` |

Windows / macOS 二进制需自行准备对应平台的 `xray`（xray-core 官方发布），并用
`xrayr.exe -c config.yml --xray xray.exe`（macOS 为 `./xrayr -c config.yml --xray ./xray`）启动；
`install.sh` 管理脚本仅面向 Linux 宿主机。

### 1.2 构建

要求：Rust stable（edition 2021，建议 1.80+）。

```bash
cd xrayr-rs
cargo build --release
# 产物：target/release/xrayr（Windows 为 xrayr.exe）
```

说明：

- HTTP 客户端使用 `reqwest` + `native-tls`（Windows 走 schannel，不需要 C 编译器；Linux 构建需要
  `pkg-config` 与 `libssl-dev`）。
- `Cargo.toml` 里对 `tokio`、`reqwest`、`clap`、`native-tls` 等依赖做了**精确版本锁定**，原因是较新的
  `windows-sys >= 0.60` / `windows-link` 使用 `raw-dylib`，在缺少 `dlltool`/`as` 的 Windows GNU 工具链上
  无法链接。锁定后无需任何 C 编译器或 MinGW 组件即可 `cargo build`。
- ACME、x25519、P-256 签名、CSR 生成全部为纯 Rust 实现（`p256`、`x25519-dalek`、`sha2`、`hmac`、`x509-parser`）。

### 1.3 准备 xray-core

Rust 版不内嵌 xray-core，需要自备 **Xray-core v1.8.20 及以上** 的 `xray`（或 `xray.exe`）可执行文件：

- 放在 `PATH` 中；或
- 通过 `--xray /path/to/xray` 指定；或
- 设置环境变量 `XRAY_BIN=/path/to/xray`。

### 1.4 运行

```bash
cp config/config.yml.example config/config.yml
# 按需修改 ApiHost/ApiKey/NodeID/NodeType/ControllerConfig 等
./xrayr -c config/config.yml --xray /usr/local/bin/xray
```

启动后会在**配置文件所在目录**生成/使用：

| 文件 | 说明 |
| --- | --- |
| `config.json` | 由当前节点信息生成的完整 xray-core 配置（每次节点变化都会重写） |
| `access.log` | 未配置 `Log.AccessPath` 时的默认访问日志（在线 IP / 审计依赖它） |
| `cert/` | ACME 账户与证书（`cert/accounts/*.json`、`cert/certificates/<domain>.crt/.key`） |

常用环境变量：

| 变量 | 作用 |
| --- | --- |
| `XRAY_BIN` | xray 二进制路径（`--xray` 优先） |
| `RUST_LOG` | 日志过滤（未设置时跟随 `Log.Level`：debug/info/warning/error） |
| `ACME_DIRECTORY_URL` | 覆盖 ACME 目录地址（默认 Let's Encrypt 生产环境，可指向 staging 测试） |
| `ACME_HTTP_BIND` | HTTP-01 挑战监听地址，默认 `0.0.0.0:80` |
| `DNS_HOOK` | `Provider: exec` 时执行的命令：`<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>` |

### 1.5 Linux 管理脚本（`install.sh`）

`install.sh` 是面向宿主机（systemd，缺省时回退 SysV init）的安装与运维脚本，**不适用于 Docker**。

```bash
# 交互菜单（安装后也可用 /usr/local/XrayR/install.sh 运行）
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)

# 非交互
bash install.sh install          # 安装 xrayr + xray-core + 默认配置，写入并启用服务
bash install.sh update           # 仅替换 xrayr 二进制（配置保留）
bash install.sh restart          # start / stop / restart / status / log
bash install.sh enable           # 设置开机自启；disable 取消
bash install.sh uninstall        # 卸载（--purge 同时删除 /etc/XrayR）
```

- 安装位置：程序 `/usr/local/XrayR/xrayr`，配置 `/etc/XrayR/`，服务名 `xrayr`。
- 二进制来源优先级：`XRAYR_BIN`（`--local <path>`）→ 仓库内 `target/release/xrayr` →
  GitHub Release 资产 `xrayr-linux-{amd64,arm64,armv7}` → 自动从源码 `cargo build --release`。
  推送 `v*` 标签会触发 `.github/workflows/release.yml` 构建并发布 Linux（amd64/arm64/armv7）、
  Windows（amd64/arm64）、macOS（amd64/arm64）共 7 个 Release 资产（Release 页面，不是 GitHub Packages）。
- xray-core：不存在时自动下载 `Xray-linux-*.zip` 到 `/usr/local/bin/xray`（`XRAY_VERSION` 可覆盖，默认 1.8.20）。
- 菜单项：修改配置、安装/更新/卸载、启动/停止/重启、查看状态与日志、设置/取消开机自启、查看版本、升级维护脚本；
  菜单底部实时显示 `XrayR状态` 与 `是否开机自启`。

---

## 2. 架构与数据流

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
 面板 HTTP API ◄───►│ api/  7 个面板客户端（ETag/304、重试、规则/流量/在线/非法上报）        │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  每节点周期任务：                                  │
                    │   node_monitor（节点/用户同步）  user_monitor（状态/流量/在线/非法）     │
                    │   cert_monitor（ACME 续期）                                         │
                    │ runtime/App  编排、配置生成、热重载、重启 xray                           │
                    │ cert/  ACME(HTTP-01/DNS-01) + DER/CSR                                │
                    └───────┬───────────────────────────────▲────────────────────────────┘
                            │ 写 config.json，spawn          │ gRPC 127.0.0.1:<api_port>
                            │ `xray run -c config.json`      │ HandlerService.AlterInbound(Add/RemoveUser)
                            ▼                               │ StatsService.GetStats / LoggerService
                    ┌───────────────┐                       │
                    │  xray-core    │───────────────────────┘
                    │  (外部进程)    │
                    └───────┬───────┘
                            │ 写 access.log
                            ▼
              common/accesslog  tail + 解析（src_ip / dest / inbound / email）
                            │ 广播
              ┌─────────────┴──────────────┐
              ▼                            ▼
        limiter 在线IP/设备限制   rule 审计规则匹配
              │                            │
              └──── 结果由 controller.user_monitor 汇总上报面板 ────┘
```

### 与 Go 版的模块对照

| 上游 Go | Rust 模块 | 说明 |
| --- | --- | --- |
| `main.go`、`cmd/root.go`、`cmd/version.go`、`cmd/x25519.go` | `src/main.rs` | clap CLI、信号退出、配置 mtime 轮询热重载（3 秒去抖） |
| `panel/config.go`、`panel/defaultConfig.go` | `src/config.rs` | YAML 键大小写不敏感（等价 mapstructure）、默认值合并 |
| `api/apimodel.go`、`api/api.go` | `src/api/mod.rs` | 模型、`Api` trait、本地 rulelist、HTTP 重试/ETag 工具 |
| `api/sspanel`、`newV2board`、`pmpanel`、`proxypanel`、`v2raysocks`、`gov2panel`、`bunpanel` | `src/api/*.rs` | 端点、参数、请求头、响应解析、ETag、设备数修正算法逐项移植 |
| `panel/panel.go` | `src/runtime.rs` | 启动/关闭/重载编排、xray 进程生命周期 |
| `service/controller/*` | `src/service/controller.rs`、`src/xray/{inbound,outbound,user,config_gen}.rs` | 入站/出站/用户构建、周期任务、自动限速 |
| `common/limiter` | `src/common/limiter.rs`、`src/common/redis_mini.rs` | 在线 IP、本地/全局设备限制、令牌桶；最小 RESP2 Redis 客户端 |
| `common/rule` | `src/common/rule.rs` | 规则匹配与违规结果去重/取出 |
| `common/serverstatus` | `src/common/serverstatus.rs` | sysinfo 采样 CPU/内存/磁盘/uptime |
| `common/mylego` | `src/cert/*` | 自实现 ACME v2（JWS ES256 + CSR + HTTP-01/DNS-01），30 天续期 |
| `app/mydispatcher` | `src/common/accesslog.rs` + `limiter`/`rule` | 用 xray access log 代替进程内 dispatcher hook |

---

## 3. 关键实现说明与与 Go 版的差异

### 3.1 xray-core 外置与配置生成

- 启动时把 `Log`、`api`（`HandlerService`/`StatsService`/`LoggerService`）、`stats`、`policy`
  （`statsUserUplink/Downlink=true` 及 `ConnectionConfig`）、`dns`、`inbounds`、`outbounds`、`routing`
  合并生成一个 `config.json`，再 `xray run -c config.json` 启动。
- 每个节点生成一个与 Go 版 `buildNodeTag()` 完全一致的入站 tag：`{NodeType}_{ListenIP}_{Port}`；
  `Shadowsocks-Plugin` 生成两个入站（`127.0.0.1:port` 的 SS 入站 + `port+1` 的 `dokodemo-door`
  入站，tag 为 `dokodemo-door_{tag}+1`，出站 `redirect` 指回 `127.0.0.1:{port}`），与 Go 版一致。
- 自定义 `custom_inbound.json` / `custom_outbound.json` 原样追加；`route.json` 规则追加在
  `inboundTag:["api"] -> outboundTag:"api"` 规则之后。
- **差异**：Go 版节点信息变化时在进程内 `RemoveInbound`/`AddInbound` 热切换；Rust 版重建
  `config.json` 并**重启 xray 进程**，随后通过 gRPC 重新注册所有节点的用户、重建 limiter 与规则。
  这会让该次重启时所有节点上的现有连接断开一次。

### 3.2 动态用户管理（gRPC）

Xray-core v1.8.20 的 `HandlerService` 没有 `AddUser/RemoveUser` RPC，Go 版是在进程内直接调用
`proxy.UserManager`。Rust 版通过 v1.8.20 提供的：

- `AlterInbound(tag, TypedMessage{type:"xray.app.proxyman.command.AddUserOperation", value:AddUserOperation{user}})`
- `AlterInbound(tag, TypedMessage{type:"xray.app.proxyman.command.RemoveUserOperation", value:RemoveUserOperation{email}})`

完成增删用户。消息定义见 `src/xray/proto.rs`（按 Xray-core v1.8.20 proto 手写 prost 结构体，无需
protoc / build.rs）。支持账号类型：`vmess.Account`、`vless.Account`（含 flow）、`trojan.Account`、
`shadowsocks.Account`（CipherType 枚举值与 1.8.20 一致：AES-128-GCM=5 … NONE=9）、
`shadowsocks_2022.User`。V2board 面板的 SS2022 密钥截断/重编码逻辑（`checkShadowsocksPassword`）与
Go 版一致。

用户 email 统一为 `{inboundTag}|{email}|{uid}`，流量计数器名为
`user>>>{email}>>>traffic>>>uplink|downlink`。

### 3.3 流量统计与上报

- 读取：`StatsService.GetStats{name, reset:false}`；上报成功后对同一计数器调用 `reset:true` 清零
  （对应 Go 版 `getTraffic` + `resetTraffic`，上报失败时不清零，语义一致）。
- 节点状态上报、在线 IP 上报、非法行为上报按各面板客户端原有逻辑执行（例如 SSPanel 仅在版本
  `< 2023.2` 时 POST `/mod_mu/nodes/{id}/info` 上报负载）。

### 3.4 访问日志（替代 dispatcher hook）

Go 版在自定义 dispatcher 里拿到每个连接的 `(sourceIP, destination, email)`。Rust 版强制生成访问日志
（`Log.AccessPath`，未配置则用 `<配置目录>/access.log`），`common/accesslog.rs` 从文件末尾开始 tail
（200ms 轮询，处理截断/轮转），解析 `accepted` 行得到 `src_ip`、`tcp|udp:host:port`、入站/出站 tag
与 `email`，广播给 limiter 与规则管理。

### 3.5 设备限制、在线 IP、限速与自动限速

- **在线 IP**：以 `(email -> ip -> last_seen)` 维护，窗口为 `max(UpdatePeriodic)*2` 秒（最少 60 秒），
  `get_online_device` 取窗口内记录并清理离线用户的限速桶，供 `ReportNodeOnlineUsers` 上报。
- **本地设备限制**：`device_limit > 0` 时，新 IP 使在线数达到上限则拒绝计入并打印
  `Devices reach the limit` 告警（与 Go 版判定等价）。
- **全局设备限制**：`GlobalDeviceLimitConfig.Enable` 时使用链式缓存（本地带过期时间的 map + Redis
  `GET/SETEX`，支持 `tcp`/`unix`、`AUTH`、`SELECT`），key 与 Go 版一致（把 email 中的入站 tag 替换为
  deviceLimit）。Redis 不可用时自动退化为仅本地缓存并记录错误。
- **限速**：`determine_rate(node, user)` 与 Go 版逐分支一致；`TokenBucket` 容量=速率（字节/秒），
  `update_inbound_limiter` 时同步 `set_rate` 或删除桶。
- **自动限速**：完整移植 `userInfoMonitor` 中的状态机——`Limit`（Mbps）阈值判断、`WarnTimes`
  连续超速警告、`LimitSpeed`/`LimitDuration` 生效与到期恢复，并更新 limiter。
- **差异（重要）**：stock xray-core 没有“按用户/按连接限速”和“连接建立时按设备数/审计规则直接拒绝”
  的能力（这些是 Go 版内嵌定制 dispatcher 的 `RateWriter` 与 `RuleManager.Detect` 实现的）。
  Rust 版在控制面完整实现并记录了这些判定（设备超限告警、限速桶速率、自动限速状态），但**不会**
  在数据面丢包或断开连接。如需真正的数据面限速/拦截，请在服务器上用 `tc`/`nftables` 按来源 IP 处理，
  或依赖面板侧踢下线。这是外置核心架构的固有限制，已在 README 明确说明。

### 3.6 审计规则

- 规则来源：本地 `ApiConfig.RuleListPath`（每行一个正则，id=-1）+ 面板 API（SSPanel
  `/mod_mu/func/detect_rules`、PMpanel `/api/rules`、Proxypanel `/api/{kind}/v1/nodeRule/{id}`、
  V2Board/GoV2Panel `routes` 中 `action=block` 的 `match` 以 `|` 连接、V2RaySocks
  `routing.rules[1].domain` 去掉 `regexp:` 前缀）。
- 命中判定：用访问日志里的 `tcp|udp:host:port` 字符串匹配正则（与 Go 版 `destination.String()` 一致），
  从 email 末段解析 UID，按 `(uid, rule_id)` 去重，由 `user_monitor` 取出并调用 `ReportIllegal`。
- **差异**：同 3.5，命中后只上报不阻断连接。

### 3.7 TLS 证书（ACME）

- `CertMode: file`：直接使用 `CertFile`/`KeyFile`（相对路径按配置目录解析）。
- `CertMode: http`：HTTP-01，内置临时 HTTP 服务器（`ACME_HTTP_BIND`，默认 `0.0.0.0:80`）。
- `CertMode: dns`：DNS-01，`Provider` 支持：
  - `cloudflare`：`CLOUDFLARE_DNS_API_TOKEN`（或 `CF_API_TOKEN`），自动查找 zone、创建/删除 TXT 记录；
  - `alidns`/`aliyun`：`ALICLOUD_ACCESS_KEY` + `ALICLOUD_SECRET_KEY`（HMAC-SHA1 RPC 签名，
    `DescribeDomainRecords`/`AddDomainRecord`/`DeleteDomainRecord`）；
  - `exec`/`manual`/`hook`：调用 `DNS_HOOK` 命令。
  - 记录创建后用 DoH（`cloudflare-dns.com/dns-query`）轮询确认 TXT 生效（最多 90 秒；DoH 不可达时记录
    告警并继续）。
- 账户密钥为 P-256（ES256），PKCS#8 存储在 `cert/accounts/<email>.json`；证书私钥为 P-256，PKCS#8 PEM，
  存为 `cert/certificates/<domain>.key`，证书链存为 `<domain>.crt`（与 lego 的目录布局兼容）。
- 续期：`cert_monitor` 每 `UpdatePeriodic * 60` 秒检查一次，剩余有效期 ≤ 30 天则重新签发覆盖文件
  （xray 会热加载证书文件）。
- **差异**：`CertMode: tls`（TLS-ALPN-01）需要能提供自定义 ALPN 证书的 TLS 服务端，纯 Rust 依赖下未
  实现，会返回明确错误并提示改用 `http`/`dns`/`file`。lego 的数十种 DNS provider 未逐一移植，只保留了
  最常用的 Cloudflare、阿里云以及通用 exec hook。

### 3.8 配置解析与热重载

- 与 Go 版一致：YAML 键大小写不敏感（先递归小写化所有 key 再反序列化），`ConnectionConfig`、
  `ControllerConfig` 各字段缺省时回退到默认值（`ListenIP/SendIP=0.0.0.0`、`UpdatePeriodic=60`、
  `DNSType=AsIs`、`Handshake=4/ConnIdle=30/UplinkOnly=2/DownlinkOnly=4/BufferSize=64` 等）。
- 热重载：每 1 秒比较配置文件 mtime，变化后（距上次重载 ≥ 3 秒）关闭旧 `App`（停止任务、结束 xray），
  重新加载配置并启动新 `App`。

### 3.9 面板客户端细节

- 所有客户端都保留原实现的重试次数（3 次）、超时（`ApiConfig.Timeout`，默认 5 秒）、ETag/`If-None-Match`
  与 `304 -> NotModified` 语义，以及各面板特有的查询参数/请求头：
  - SSPanel：`key`+`muKey` 查询参数；按 `version < 2021.11` 或 `DisableCustomConfig` 走旧 `server`
    字符串解析（V2ray/Trojan/Shadowsocks/Shadowsocks-Plugin），否则解析 `custom_config`（含 REALITY）；
    用户列表按 `alive_ip` 与上次在线数修正设备限制；规则/用户/节点分别使用 `node/users/rules` ETag。
  - NewV2board/V2board：`node_id/node_type/token` 参数；`node_type` 在 `V2ray+EnableVless` 时为 `vless`；
    兼容 `networkSettings` 与 `network_settings`；`tls=2` 解析为 REALITY；`routes` 中 `block`/`dns`。
  - PMpanel：`key` 请求头；`ret==200` 成功；`PostData` 的 `users/onlines` 字段保持与 Go 一致（含 null）。
  - Proxypanel：`key`+`timestamp` 请求头；`status=="success"` 成功；`nodeRule` 仅 `mode=="reject"` 且
    `type=="reg"` 生效；`ReportIllegal` 逐条 POST `trigger`。
  - V2RaySocks：直接请求 `ApiHost` 根路径，`act` 区分 `config/user/submit/nodestatus/onlineusers`；
    用户字段按 `shadowsocks_user`/`trojan_user`/`v2ray_user` 解析；规则取自 config 响应
    `routing.rules[1].domain`。
  - GoV2Panel：`node_id/node_type/token` 参数；`port` 字符串转数字；流量上报按 Go 的
    `api.UserTraffic` 结构体字段名（`UID/Email/Upload/Download`）序列化。
  - BunPanel：`serverId/nodeType/token` 参数；响应 `statusCode==200`；`datas` 解析节点/用户；同样实现
    `onlineIp` 设备数修正。
- `ApiConfig.ApiHost` 末尾的 `/` 会被去掉，避免拼接出 `//mod_mu/...`。

---

## 4. 测试

```bash
# 单元测试（配置、7 个面板解析、入站/出站/用户构建、xray 配置生成、
# 访问日志解析、限速器、规则、CSR/DER、ACME 签名工具等）
cargo test

# gRPC 客户端往返测试（内置 h2 模拟 gRPC 服务端，校验 AlterInbound/GetStats/RestartLogger 帧与 protobuf）
cargo test --test grpc_roundtrip

# 全链路冒烟测试：模拟 SSpanel 面板 + fake-xray（实现 gRPC API 并写访问日志）+ 真实 App
cargo test --features test-utils --test runtime_smoke -- --nocapture
```

`fake-xray`（`src/bin/fake_xray.rs`）只在 `test-utils` feature 下编译，不会进入正式二进制。
全链路测试覆盖：节点/用户拉取 → 生成 `config.json` → 启动 xray → gRPC `AddUser` → 流量统计读取/上报/清零 →
访问日志解析 → 在线 IP 上报 → 审计规则命中上报。

---

## 5. 目录结构

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── README.md
├── config/                     # 示例配置（与上游 release/config 一致，含 geoip.dat/geosite.dat）
│   ├── config.yml.example
│   ├── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
└── src/
    ├── main.rs                 # CLI、日志、热重载循环
    ├── lib.rs
    ├── config.rs               # 配置模型、大小写不敏感解析、默认值
    ├── runtime.rs              # App：编排、xray 生命周期、访问事件分发、节点变化重载
    ├── api/                    # 面板 API 客户端（7 个实现 + mod.rs）
    ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / 进程管理
    ├── service/controller.rs   # 节点/用户/证书监控与上报
    ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
    └── cert/                   # acme / der / dns / mod（CertManager）
```

## 6. 已知差异一览

| 项 | Go 版 | Rust 版 |
| --- | --- | --- |
| xray-core | 内嵌（含定制 mydispatcher） | 外置 `xray` 进程 + gRPC |
| 节点配置变更 | 进程内热增删入站 | 重建 `config.json` 并重启 xray，重注册所有用户 |
| 数据面按用户限速 / 设备超限拒绝 / 规则阻断 | dispatcher 内直接生效 | 控制面完整判定与记账，数据面不阻断（需 tc/nftables 或面板侧） |
| 证书 TLS-ALPN-01 (`CertMode: tls`) | lego 支持 | 未实现，返回明确错误 |
| DNS-01 provider | lego 全部 provider | cloudflare / alidns / exec hook |
| 在线 IP 语义 | 每个上报周期重置一次 | 滑动窗口（`2×UpdatePeriodic`，最少 60 秒） |
| 依赖版本 | Go modules | 为兼容无 C 编译器环境锁定部分 crate 版本（见 `Cargo.toml`） |
