# XrayR-rs

[![Release](https://img.shields.io/github/v/release/kaydencevioletvz39-cmd/xrayr-rs?display_name=tag)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
[![License](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-informational)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)

[简体中文](README.md) | [English](docs/readme/README.en.md) | [Français](docs/readme/README.fr.md) | [Italiano](docs/readme/README.it.md) | [Deutsch](docs/readme/README.de.md) | [Español](docs/readme/README.es.md)

**多面板 Xray-core 后端管理框架 · Rust 重写版 · 版本 0.9.6**

XrayR-rs 是 [XrayR 0.9.4](https://git.ftpd.top/subgate/XrayR)（Go 版）的 Rust 重写实现。它在保持与上游相同的
`config.yml` 配置结构、7 种面板 API 协议（V2board 协议同时兼容 Xboard）、入站 tag 规则和证书目录布局的前提下，将原本内嵌在进程中的
xray-core 改为**外置 `xray` 进程 + 本地 gRPC 控制**的架构：Rust 进程负责控制面（面板对接、配置生成、
证书、用户同步、流量统计与上报、在线设备、审计规则等），xray-core 负责数据面代理转发。

---

## 目录

- [1. 特性总览](#1-特性总览)
- [2. 支持平台与下载](#2-支持平台与下载)
- [3. 一键安装（Linux）](#3-一键安装linux)
- [4. 管理脚本命令](#4-管理脚本命令)
- [5. 手动部署](#5-手动部署)
- [6. 配置参考](#6-配置参考)
- [7. 架构与数据流](#7-架构与数据流)
- [8. 与上游 Go 版的差异及已知限制](#8-与上游-go-版的差异及已知限制)
- [9. 从源码构建](#9-从源码构建)
- [10. 测试](#10-测试)
- [11. 项目结构](#11-项目结构)
- [12. 常见问题](#12-常见问题)
- [13. 许可证与致谢](#13-许可证与致谢)

---

## 1. 特性总览

| 分类 | 能力 |
| --- | --- |
| 面板类型 | SSpanel、NewV2board / V2board / Xboard、PMpanel、Proxypanel、V2RaySocks、GoV2Panel、BunPanel |
| 数据面内核 | Xray-core（默认）或 [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust)（可选，Rust 新内核 ≥ 0.1.1：同样提供 gRPC API / 流量统计 / access 日志） |
| 节点协议 | VMess、VLESS（含 `xtls-rprx-vision` flow）、Trojan、Shadowsocks（含 2022 多用户）、Shadowsocks-Plugin（双入站）、dokodemo-door |
| 传输层 | tcp、ws/websocket、http/h2、grpc、quic、httpupgrade、splithttp、mkcp / domainsocket（透传） |
| 安全层 | TLS（证书文件 / ACME）、REALITY（本地配置或面板下发）、`rejectUnknownSni`、fallback（VLESS/Trojan）、ProxyProtocol、sniffing |
| 证书 | `none` / `file` / `http`（HTTP-01）/ `dns`（DNS-01：Cloudflare、阿里云 alidns、外部 exec hook）；30 天自动续期 |
| 用户管理 | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`；期望名单（面板）与已生效名单（内核回执）分离，失败进入带退避的重试队列并上报健康状态（见 §8.1） |
| 流量统计 | gRPC `StatsService.GetStats` 读取，上报成功后 `reset=true` 清零 |
| 在线设备 | 访问日志驱动的滑动窗口统计 + 本地 / 全局（Redis）设备数限制 |
| 限速 | 节点 / 用户速率取小；令牌桶；自动限速状态机（WarnTimes / LimitSpeed / LimitDuration） |
| 审计规则 | 面板规则 + 本地 `rulelist`；访问日志目标匹配；`ReportIllegal` 上报 |
| 配置热重载 | 1 秒 mtime 轮询 + 3 秒去抖，关闭旧实例并重启 |
| 命令行 | `xrayr [-c config] [--xray bin]`、`xrayr version`、`xrayr x25519 [-i key]` |
| 运维脚本 | Linux 一键安装 / 更新 / 卸载 / 启停 / 状态 / 日志 / 开机自启 / 版本 / 脚本自升级（systemd，回退 SysV init） |

---

## 2. 支持平台与下载

预编译二进制发布在 [Releases](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases) 页面（不是 GitHub Packages）：

| 平台 | 架构 | 资产 |
| --- | --- | --- |
| Linux | amd64 (x86_64) | `xrayr-linux-amd64` |
| Linux | arm64 (aarch64) | `xrayr-linux-arm64` |
| Linux | armv7 (armhf) | `xrayr-linux-armv7` |
| Windows | amd64 (x86_64) | `xrayr-windows-amd64.exe` |
| Windows | arm64 | `xrayr-windows-arm64.exe` |
| macOS | amd64 (Intel) | `xrayr-darwin-amd64` |
| macOS | arm64 (Apple Silicon) | `xrayr-darwin-arm64` |

推送 `v*` 标签会触发 [`.github/workflows/release.yml`](.github/workflows/release.yml) 在对应平台的
原生 runner 上构建并发布以上 7 个资产。

> XrayR-rs 不内嵌 xray-core。Linux 安装脚本会自动下载并安装 xray-core；Windows / macOS 请自行下载
> [Xray-core](https://github.com/XTLS/Xray-core/releases) v1.8.20 及以上版本，并通过 `--xray` 指定路径。

---

## 3. 一键安装（Linux）

面向 Linux 宿主机（systemd，缺省时回退 SysV init），**不适用于 Docker**：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)
```

或使用 wget：

```bash
wget -N https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh && bash install.sh
```

运行后进入管理菜单，选择 `1. 安装 XrayR` 将自动完成：

1. 下载并安装 `xrayr`（优先使用 GitHub Release 预编译二进制，失败时自动从源码构建）；
2. 安装 xray-core 到 `/usr/local/bin/xray`；
3. 写入 `/etc/XrayR/` 默认配置（已存在的文件不会被覆盖）；
4. 注册并启动 `xrayr` 服务（systemd unit 或 `/etc/init.d/xrayr`），并设置开机自启；
5. 保存维护脚本到 `/usr/local/XrayR/install.sh` 并写入 `/usr/local/bin/xrayr` 命令入口（之后输入 `xrayr` 即可打开菜单）。

安装前脚本会先显示数据面内核可选项：`1) Xray-core`（默认）或 `2) X-Rust`。选择 X-Rust 时不安装 xray-core，改为获取
X-Rust（优先 Release 资产，否则源码构建，需要 Rust 与 C 编译器）并安装到 `/usr/local/bin/x-rust`；非交互场景可用
`--kernel xrust` 或环境变量 `KERNEL=xrust` 指定。之后可随时在菜单 `11. 切换内核` 或 `xrayr switch-kernel` 中切换。

菜单界面：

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
 11. 切换内核（当前: Xray-core）
————————————————
 12. 查看 XrayR 版本
 13. 升级维护脚本

XrayR状态: 已运行
是否开机自启: 是
内核: Xray-core

请输入选择 [0-13]:
```

安装位置：

| 项目 | 路径 |
| --- | --- |
| 程序 | `/usr/local/XrayR/xrayr` |
| 配置 | `/etc/XrayR/config.yml` |
| xray-core | `/usr/local/bin/xray` |
| 服务名 | `xrayr` |
| 维护脚本 | `/usr/local/XrayR/install.sh` |
| 命令入口 | `/usr/local/bin/xrayr`（输入 `xrayr` 打开管理菜单） |
| 内核选择 | `/usr/local/XrayR/kernel`（`xray` / `xrust`） |
| X-Rust 内核 | `/usr/local/bin/x-rust`（仅选择 X-Rust 时安装） |

安装完成后请编辑 `/etc/XrayR/config.yml`，至少填写 `Nodes[].ApiConfig` 的 `ApiHost` / `ApiKey` /
`NodeID` / `NodeType`。保存后 XrayR 会自动热重载（约 3 秒），也可执行重启。

安装完成后，直接在终端输入 `xrayr` 回车即可打开管理菜单（安装脚本会在 `/usr/local/bin/xrayr` 写入命令入口）：

```bash
xrayr                 # 打开管理菜单
xrayr status          # 等同 bash install.sh status
xrayr restart         # 等同 bash install.sh restart
xrayr version         # 查看版本
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray   # 前台运行真实二进制
xrayr x25519          # 生成 REALITY 密钥对（转交真实二进制）
```

命令入口的转发规则：无参数 → 管理菜单；`-c` / `--config` / `x25519` / `-V` / `--version` → 真实二进制
`/usr/local/XrayR/xrayr`；其余参数 → 管理脚本子命令。卸载时会一并删除该入口（仅当它是本脚本生成的）。

---

## 4. 管理脚本命令

安装后可用 `xrayr <命令>` 代替 `bash install.sh <命令>`（等价于 `bash /usr/local/XrayR/install.sh <命令>`）：

```bash
xrayr                             # 交互菜单（等同 bash install.sh）
xrayr config                      # 修改配置（/etc/XrayR/config.yml）
xrayr install                     # 安装
xrayr update                      # 更新 xrayr 二进制（配置保留）
xrayr uninstall                   # 卸载（默认保留 /etc/XrayR；--purge 一并删除）
xrayr start|stop|restart
xrayr status
xrayr log                         # 跟随日志（systemd 用 journalctl，否则 tail /var/log/xrayr.log）
xrayr enable|disable              # 设置 / 取消开机自启
xrayr version
xrayr upgrade-script              # 从仓库 main 分支更新维护脚本（并刷新 xrayr 命令入口）
xrayr switch-kernel               # 切换数据面内核（Xray-core / X-Rust）
```

可选环境变量：

| 变量 | 说明 |
| --- | --- |
| `XRAYR_BIN` | 指定本地 xrayr 二进制（等同 `--local <path>`） |
| `XRAY_BIN` | 指定 xray-core 路径（默认 `/usr/local/bin/xray`） |
| `XRAY_VERSION` | xray-core 版本（默认 `1.8.20`） |
| `XRAYR_ASSET` | 覆盖 Release 资产后缀（默认按架构：`amd64` / `arm64` / `armv7`） |
| `KERNEL` | 数据面内核：`xray`（默认）或 `xrust`；设置后安装/切换时不询问 |
| `XRUST_BIN` | X-Rust 安装路径（默认 `/usr/local/bin/x-rust`） |
| `XRAYR_XRUST_SRC` | 使用本地 X-Rust 二进制（不从 Release 下载 / 不从源码构建） |

二进制获取优先级：`XRAYR_BIN` → 仓库内 `target/release/xrayr` → Release 资产
`xrayr-linux-{amd64,arm64,armv7}` → 源码构建（自动安装 Rust 工具链）。

---

## 5. 手动部署

### 5.1 准备 xray-core

需要 **Xray-core v1.8.20 及以上** 的 `xray`（Windows 为 `xray.exe`）可执行文件：

- 放在 `PATH` 中；或
- 通过 `--xray /path/to/xray` 指定；或
- 设置环境变量 `XRAY_BIN=/path/to/xray`。

也可以使用 [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust)（读取 Xray 风格 JSON 的 Rust 内核）：
`--xray /usr/local/bin/x-rust` 或 `XRAY_BIN=/usr/local/bin/x-rust`。内核按二进制文件名识别（含 `x-rust` / `xrust` 即
判为 X-Rust），`XRAYR_KERNEL=xray|xrust` 可强制指定。**需要 X-Rust ≥ 0.1.1**（提供 gRPC `HandlerService` /
`StatsService` / `LoggerService`、逐用户流量统计与 Xray 格式的 access 日志）：配置里照常输出 `api` 入站、`stats`、
`policy`、`log.access` / `log.error`，启动后与 Xray-core 一样通过 gRPC 动态增删用户、读取流量并解析 access 日志
（在线设备 / 审计规则同样可用）。唯一区别是 X-Rust 要求每个入站在启动时至少有一个客户端，所以初始用户列表仍会写入
`config.json`（后续变更走 gRPC，不再重启内核）。生成配置时仍会明确拒绝 X-Rust 不支持的特性：PROXY protocol /
`acceptProxyProtocol`、TCP HTTP 伪装头、REALITY `xver`、Shadowsocks-Plugin 节点类型、Shadowsocks 非 AEAD/SS2022
多用户；路由只保留 X-Rust 支持的 `domain` / `ip` / `port` / `network` / `inboundTag` 规则（`geosite:` / `geoip:` 等
不生效的规则会被丢弃并记录警告），且不输出 `sniffing`。

### 5.2 配置

```bash
cp config/config.yml.example config/config.yml
# 按需修改 ApiHost / ApiKey / NodeID / NodeType / ControllerConfig 等
```

`config.yml` 与上游 XrayR 0.9.4 完全兼容（键名大小写不敏感，标量弱类型转换）。示例配置见
[`config/config.yml.example`](config/config.yml.example)。

### 5.3 运行

```bash
./xrayr -c config/config.yml --xray /usr/local/bin/xray
```

启动后会在**配置文件所在目录**生成 / 使用：

| 文件 | 说明 |
| --- | --- |
| `config.json` | 由当前节点信息生成的完整 xray-core 配置（每次节点变化都会重写） |
| `access.log` | 未配置 `Log.AccessPath` 时的默认访问日志（在线 IP / 审计依赖它） |
| `cert/` | ACME 账户与证书（`cert/accounts/*.json`、`cert/certificates/<domain>.crt/.key`） |

常用环境变量：

| 变量 | 作用 |
| --- | --- |
| `XRAY_BIN` | xray 二进制路径（`--xray` 优先） |
| `RUST_LOG` | 日志过滤（未设置时跟随 `Log.Level`：debug / info / warning / error） |
| `ACME_DIRECTORY_URL` | 覆盖 ACME 目录地址（默认 Let's Encrypt 生产环境，可指向 staging 测试） |
| `ACME_HTTP_BIND` | HTTP-01 挑战监听地址，默认 `0.0.0.0:80` |
| `DNS_HOOK` | `Provider: exec` 时执行的命令：`<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>` |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | 程序自动设置为配置目录，并传给 xray 子进程 |

### 5.4 命令行

```bash
xrayr version                    # 输出：XrayR 0.9.6 (A Xray backend that supports many panels) [rust]
xrayr x25519                     # 生成 REALITY 密钥对
xrayr x25519 -i <base64url私钥>
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray
```

### 5.5 Docker

仓库提供 [`Dockerfile`](Dockerfile)（两阶段：`rust:1.83-bookworm` 构建 → `debian:bookworm-slim` 运行，
自动下载 xray-core 1.8.20，入口 `xrayr -c /etc/XrayR/config.yml`）。管理脚本 `install.sh` 面向宿主机，
不适用于 Docker。

### 5.6 对接 Xboard

[Xboard](https://github.com/cedar2025/Xboard) 复用 V2board 的 `UniProxy` 接口（`/api/v1/server/UniProxy/config`、
`/user`、`/push`）。`PanelType` 填 `Xboard` 或 `V2board` 均可，二者走同一个客户端：

```yaml
Nodes:
  - PanelType: "Xboard"
    ApiConfig:
      ApiHost: "https://你的面板域名"
      ApiKey: "Xboard 后台「系统设置 → 服务器 Token」"   # admin_setting('server_token')
      NodeID: 12            # Xboard 节点 ID（也可填节点 code）
      NodeType: Vless       # Vmess / Vless / Trojan / Shadowsocks
      EnableVless: false    # NodeType: Vless 时无需开启；NodeType: V2ray + EnableVless: true 同样可用
      VlessFlow: "xtls-rprx-vision"
```

已兼容的 Xboard 字段行为：

- 节点配置里未设置的对象会以 `null` 或 `[]` 下发（如 `networkSettings`、`tls_settings`、`routes`），均按零值处理；
- `network` 为 `null` 时按 `tcp` 处理；`network` 为 `xhttp` 时映射到 xray-core 1.8.x 的 `splithttp`；
- 传输参数两种拼写都读：`networkSettings`（camelCase，Xboard 所有协议都用它）与 `network_settings`（snake_case，
  V2board ≥ 1.7 的 VLESS）；`serviceName` / `service_name` 互为别名；
- `networkSettings.host` 在 ws / httpupgrade / splithttp 上覆盖 `headers.Host`，h2 直接使用 `path` + `host`；
- `networkSettings.acceptProxyProtocol` 按节点开启 PROXY protocol（与 `ControllerConfig.EnableProxyProtocol` 取或）；
- `tls_settings` 直接是 REALITY 参数（`server_name` / `server_port` / `private_key` / `short_id`，没有 `dest`、`xver`），
  `server_port` 为空时回落到 `443`；
- `users[].device_limit`：`ApiConfig.DeviceLimit` 为 0 时使用面板的逐用户设备数，非 0 时以本地配置为准；
- `routes[].match`（数组）用于 `block` 审计规则与 `dns` 路由，`action_value` 可为空。

暂不支持（与 Go 版一致，均不影响 VMess/VLESS/Trojan/Shadowsocks 节点启动）：

- Xboard 的 Hysteria / TUIC / AnyTLS / SOCKS / HTTP / Mieru / Naive 节点类型；
- 节点级 `multiplex`、`utls`、`ech`、`custom_outbounds`、`custom_routes`、`cert_config`（证书请用本机 `CertConfig`）；
- Shadowsocks 的 SIP003 `plugin` / `plugin_opts`（Xboard 不再下发 `obfs` / `obfs_settings`）；
- `alivelist` / `alive` / `status` 上报（节点在线状态仍由 `/user` 拉取时的 `touchNode` 刷新，设备数由本机访问日志统计）。

---

## 6. 配置参考

完整字段说明见 [`config/config.yml.example`](config/config.yml.example) 与 `src/config.rs`。常用顶层字段：

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `Log.Level` | string | `none` | xray 日志级别：`none/error/warning/info/debug` |
| `Log.AccessPath` | string | 空 | 访问日志路径；为空时使用 `<配置目录>/access.log` |
| `Log.ErrorPath` | string | 空 | xray 错误日志路径（空则输出到 stdout） |
| `DnsConfigPath` | string | 空 | 自定义 DNS JSON（如 `dns.json`） |
| `RouteConfigPath` | string | 空 | 自定义路由 JSON（如 `route.json`） |
| `InboundConfigPath` | string | 空 | 自定义入站 JSON 数组（如 `custom_inbound.json`） |
| `OutboundConfigPath` | string | 空 | 自定义出站 JSON 数组（如 `custom_outbound.json`） |
| `ConnectionConfig.*` | number | 4/30/2/4/64 | 写入 xray `policy.levels."0"` |
| `Nodes[]` | list | — | 节点列表 |

`Nodes[]` 常用字段：

| 字段 | 说明 |
| --- | --- |
| `PanelType` | `SSpanel` / `NewV2board` / `V2board` / `Xboard` / `PMpanel` / `Proxypanel` / `V2RaySocks` / `GoV2Panel` / `BunPanel` |
| `ApiConfig.ApiHost` / `ApiKey` / `NodeID` / `NodeType` | 面板地址、密钥、节点 ID、节点类型（`V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin`） |
| `ApiConfig.Timeout` | 请求超时秒数（0 → 5 秒），重试 3 次 |
| `ApiConfig.EnableVless` / `VlessFlow` | 启用 VLESS 及 flow（如 `xtls-rprx-vision`） |
| `ApiConfig.SpeedLimit` / `DeviceLimit` | 本地限速（Mbps）/ 本地设备数限制，>0 时覆盖面板设置 |
| `ApiConfig.RuleListPath` | 本地审计规则文件（每行一个正则，id=-1） |
| `ApiConfig.ReportSyncHealth` | Xboard 可选，默认 `false`；开启后经 `POST /api/v2/server/report` 上报用户同步健康（见 §8.1） |
| `ControllerConfig.ListenIP` / `SendIP` | 入站监听 IP / 出站 `sendThrough`（默认 `0.0.0.0`） |
| `ControllerConfig.UpdatePeriodic` | 监控周期（秒），默认 60 |
| `ControllerConfig.CertConfig` | 证书模式与 DNS-01 provider（`CertMode` / `CertDomain` / `Provider` / `DNSEnv` 等） |

---

## 7. 架构与数据流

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

- **配置生成**：启动时把 `Log`、`api`（`HandlerService`/`StatsService`/`LoggerService`）、`stats`、`policy`、
  `dns`、`inbounds`、`outbounds`、`routing` 合并生成 `config.json`，再 `xray run -c config.json` 启动。
  入站 tag 与 Go 版 `buildNodeTag()` 一致：`{NodeType}_{ListenIP}_{Port}`。
- **动态用户管理**：通过 `AlterInbound` + `AddUserOperation` / `RemoveUserOperation` 完成增删用户；用户 email
  统一为 `{inboundTag}|{email}|{uid}`，流量计数器名为 `user>>>{email}>>>traffic>>>uplink|downlink`。
- **用户同步状态机与失败上报**：见 §8.1。
- **访问日志**：强制生成访问日志，`common/accesslog.rs` 从文件末尾开始 tail（200ms 轮询，处理截断/轮转），
  解析 `accepted` 行得到 `src_ip`、`tcp|udp:host:port`、入站/出站 tag 与 `email`，广播给 limiter 与规则管理。
- **模块对照**：`api/*` 对应 7 个面板客户端，`panel/panel.go` 对应 `src/runtime.rs`，`common/limiter` 对应
  `src/common/limiter.rs` + `redis_mini.rs`，`common/mylego` 对应 `src/cert/*`，`app/mydispatcher` 由
  `src/common/accesslog.rs` + limiter/rule 替代。

---

## 8. 与上游 Go 版的差异及已知限制

| 项 | Go 版 | Rust 版 |
| --- | --- | --- |
| xray-core | 内嵌（含定制 mydispatcher） | 外置 `xray` 进程 + 本地 gRPC |
| 节点配置变更 | 进程内热增删入站 | 重建 `config.json` 并重启 xray，重注册所有用户（该次重启会断开现有连接一次） |
| 数据面按用户限速 / 设备超限拒绝 / 规则阻断 | dispatcher 内直接生效 | 控制面完整判定与记账，**数据面不丢包不阻断**（需 `tc`/`nftables` 或面板侧配合） |
| 证书 TLS-ALPN-01 (`CertMode: tls`) | lego 支持 | 未实现，返回明确错误，请改用 `http`/`dns`/`file` |
| DNS-01 Provider | lego 全量 provider | `cloudflare`、`alidns`/`aliyun`、`exec`/`manual`（`DNS_HOOK`） |
| 在线 IP 语义 | 每次上报后重置 | 滑动窗口（`2×UpdatePeriodic`，最少 60 秒） |
| 全局设备限制判定 | 允许 deviceLimit+1 个 IP | `len(ipMap) >= deviceLimit` 即拒绝新 IP（修正边界） |
| 依赖版本 | Go modules | 为兼容无 C 编译器环境精确锁定部分 crate 版本（见 `Cargo.toml`） |
| 面板下发对象为 `null` / `[]`（Xboard、PHP 面板） | `encoding/json` 静默忽略 | 反序列化为零值，不再因 `invalid type: null` 启动失败 |
| VLESS 传输参数拼写 | `EnableVless` 时只读 `network_settings` | 两种拼写按是否有数据自动选择，Xboard 的 `networkSettings` 可用 |
| 面板逐用户 `device_limit`（Xboard） | 未使用（TODO） | `ApiConfig.DeviceLimit` 为 0 时生效 |
| 可选内核 X-Rust | 不支持 | 安装菜单 / `--kernel xrust` / `--xray .../x-rust` 选用（需 X-Rust ≥ 0.1.1）：VMess、VLESS（含 Vision / REALITY）、Trojan、Shadowsocks（经典 AEAD 多用户、legacy stream / `none` 单用户动态增删、SS2022 AES 多用户与 ChaCha20 单用户）、tcp/ws/httpupgrade/grpc/h2/xhttp/mkcp/quic + TLS/REALITY；同样走 gRPC 动态用户 / 流量统计 / access 日志；初始用户写入 `config.json`；仍不支持嗅探、geosite/geoip 路由、PROXY protocol、TCP 伪装头、SS-Plugin、SS 非 AEAD 多用户（legacy stream / `none` 仅支持单用户） |

### 8.1 用户同步：期望 / 已生效 / 待重试与失败可见性

内核没有“列出用户”的 RPC，因此 XrayR-rs 维护三层状态：`desired` 是最近一次成功拉取的面板名单，`applied` 是内核已明确确认生效的名单，两者之间的差异记录为带退避的 `pending` 操作。只有确定的内核回执才改变 `applied`：

- `AddUser` 成功才进入 `applied`；超时、断连、`AlreadyExists` 等结果不确定的失败会在下次重试前先发 `RemoveUser` 清理，避免重复凭据（Xray-core 的 Shadowsocks 校验器追加时不去重）。
- `RemoveUser` 成功，或内核明确回答“该用户不存在”才移出 `applied`；`inbound not found`、`failed to get handler`、`UNIMPLEMENTED` 等一律不算成功。
- 凭据或限速变化按“先构建新凭据，再删旧、再加新”处理；新凭据构造失败（例如 SS2022 密钥长度非法）时旧凭据保持不动，并记为永久失败。
- 失败不再只是 WARN：每次失败记 ERROR（操作、uid、错误分类、重试次数、下次重试时间；错误文本已脱敏），本轮汇总再记一条 ERROR；恢复成功记 INFO。退避为 `UpdatePeriodic × 2^(n-1)` 秒，上限 300 秒。传输层故障会中止本轮剩余 RPC，避免死内核放大超时。
- 流量统计、限速器、在线设备只覆盖 `applied`：添加失败的用户不会被计费；删除失败的用户仍可能连接，所以继续被统计和限速，直到内核确认移除。
- 每轮 `user_monitor` 都会重试 `pending`，即使面板返回 304 或暂时不可达；节点重载时，新的节点信息/tag/用户名单只在配置文件被内核接受后才提交。

**面板可见性。** 七个面板协议中只有 Xboard 具备可用的状态上报通道：

| 面板 | 行为 |
| --- | --- |
| Xboard（`ApiConfig.ReportSyncHealth: true`） | `POST /api/v2/server/report?node_id=…&token=…`；`status` 携带 CPU、内存、交换区、磁盘；`metrics.kernel_status` 表示用户表是否健康（存在任何未收敛用户即为 `false`），`metrics.node_sync` 携带类型化明细（desired/applied/pending 计数，pending 用户的 uid、动作、重试次数、错误分类）。只发计数、uid 与枚举，不含邮箱、UUID、密码/PSK 或原始内核错误。旧版 Xboard 返回 404/405 时自动停用该可选端点，仅首次记 WARN。 |
| V2board / NewV2board | 没有节点状态上报端点，保持 no-op，不发送任何新请求 |
| SSpanel / PMpanel / Proxypanel / V2RaySocks / GoV2Panel / BunPanel | 协议没有同步/错误字段，保持原有状态上报不变 |

所有面板（无论是否支持上报）都会在 `config_dir/user-sync-status.json` 持续写入最新健康快照（`node_id`、`inbound`、`user_sync`），供 systemd/journal 或外部监控采集。上报请求本身失败只记 WARN，不影响本地重试与状态文件。Xboard 要展示类型化明细需在面板侧读取 `metrics.node_sync`（仓库外改动，未包含在本仓库）。

**X-Rust 内核的 Shadowsocks 边界。** `2022-blake3-chacha20-poly1305` 在 X-Rust 上只有单用户实现；XrayR-rs 对 X-Rust + 该加密方式在配置生成阶段直接返回可读错误（提示改用 AES SS2022 或 Xray-core 内核），不再生成随后被 `x-rust check` 拒绝的 `clients`；Xray-core 内核不受影响。经典 legacy stream / `none` 节点只支持单用户；X-Rust 0.1.2 之后的构建支持在运行时 `RemoveUser` 撤销并按 email 重新 `AddUser`（先删后加），XrayR-rs 会为该单用户写入 `email` 以便归属与撤销。

---

## 9. 从源码构建

要求：Rust stable（edition 2021，建议 1.80+）。

```bash
cd xrayr-rs
cargo build --release
# 产物：target/release/xrayr（Windows 为 xrayr.exe）
```

说明：

- HTTP 客户端使用 `reqwest` + `native-tls`（Windows 走 schannel，不需要 C 编译器；Linux 构建需要
  `pkg-config` 与 `libssl-dev`；macOS 使用 Security 框架）。
- `Cargo.toml` 对 `tokio`、`reqwest`、`clap`、`native-tls` 等依赖做了精确版本锁定，避开
  `windows-sys >= 0.60` / `windows-link` 的 `raw-dylib` 对 MinGW 组件的依赖；锁定后 Windows GNU 工具链
  无需 C 编译器即可 `cargo build`。
- ACME、x25519、P-256 签名、CSR 生成全部为纯 Rust 实现（`p256`、`x25519-dalek`、`sha2`、`hmac`、
  `x509-parser`）。
- 发布多平台资产时使用 `--locked` 构建，锁文件见 [`Cargo.lock`](Cargo.lock)。

---

## 10. 测试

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
当前结果：**67 个单元测试 + 2 个 gRPC 集成测试 + 1 个全链路冒烟测试全部通过**。
全链路测试覆盖：节点/用户拉取 → 生成 `config.json` → 启动 xray → gRPC `AddUser` → 流量统计读取/上报/清零 →
访问日志解析 → 在线 IP 上报 → 审计规则命中上报。

---

## 11. 项目结构

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── LICENSE                     # MPL-2.0
├── README.md                   # 简体中文
├── docs/readme/                # README.en.md / README.fr.md / README.it.md / README.de.md / README.es.md
├── install.sh                  # Linux 管理脚本
├── .github/workflows/release.yml
├── config/                     # 示例配置（与上游 release/config 一致，含 geoip.dat/geosite.dat）
│   ├── config.yml.example
│   └── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
├── src/
│   ├── main.rs                 # CLI、日志、热重载循环
│   ├── lib.rs
│   ├── config.rs               # 配置模型、大小写不敏感解析、默认值
│   ├── runtime.rs              # App：编排、xray 生命周期、访问事件分发、节点变化重载
│   ├── api/                    # 面板 API 客户端（7 个实现 + mod.rs）
│   ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / 进程管理
│   ├── service/controller.rs   # 节点/用户/证书监控与上报
│   ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
│   └── cert/                   # acme / der / dns / mod（CertManager）
└── tests/
    ├── grpc_roundtrip.rs
    └── runtime_smoke.rs
```

---

## 12. 常见问题

**Q：为什么还需要单独准备 xray-core？**
A：Rust 版采用外置核心架构，不内嵌 xray-core。Linux 一键安装脚本会自动下载；其他平台请手动提供
v1.8.20 及以上的 `xray` 并通过 `--xray` 或 `XRAY_BIN` 指定。

**Q：配置了限速 / 设备限制 / 审计规则，为什么没有在数据面生效？**
A：stock xray-core 不支持 Go 版定制 dispatcher 的按用户限速和连接级拒绝。Rust 版在控制面完整判定、
记账并上报，但不会丢包或断连；如需真正生效，请在服务器上用 `tc`/`nftables` 按来源 IP 处理，或依赖面板侧
踢下线。

**Q：节点信息变化时会断线吗？**
A：会短暂断开一次。节点变化时 Rust 版会重建 `config.json` 并重启 xray，随后重新注册所有节点用户；
这是外置核心架构与 Go 版进程内热切换的主要差异。

**Q：`install.sh` 可以在 Docker 里用吗？**
A：不可以。脚本面向宿主机（systemd / SysV init）。容器部署请参考 `Dockerfile` 或自行编写编排。

**Q：Release 页面没有 Packages？**
A：本项目发布的是 Releases 页面下的二进制资产，不使用 GitHub Packages（容器镜像 / 包注册表）。

**Q：`CertMode: tls`（TLS-ALPN-01）为什么报错？**
A：纯 Rust 依赖下未实现 TLS-ALPN-01，请改用 `http`、`dns` 或 `file` 模式。

---

## 13. 许可证与致谢

- 本项目基于 [Mozilla Public License 2.0](LICENSE) 发布。
- 设计、配置结构与行为参考 [XrayR](https://git.ftpd.top/subgate/XrayR)（Go 版，0.9.4）。
- 数据面依赖 [Xray-core](https://github.com/XTLS/Xray-core)（v1.8.20 及以上）。
