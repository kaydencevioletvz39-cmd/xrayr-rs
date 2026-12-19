# XrayR-rs

[![Release](https://img.shields.io/github/v/release/kaydencevioletvz39-cmd/xrayr-rs?display_name=tag)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
[![License](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-informational)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)

[简体中文](README.md) | [English](docs/readme/README.en.md) | [Français](docs/readme/README.fr.md) | [Italiano](docs/readme/README.it.md) | [Deutsch](docs/readme/README.de.md) | [Español](docs/readme/README.es.md)

**多面板 Xray-core 后端管理框架 · Rust 重写版 · 版本 0.9.7**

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
| 节点协议 | VMess、VLESS（含 `xtls-rprx-vision` flow）、Trojan、Shadowsocks（含 2022 多用户）、Shadowsocks-Plugin（双入站）、dokodemo-door |
| 传输层 | tcp、ws/websocket、http/h2、grpc、quic、httpupgrade、splithttp、mkcp / domainsocket（透传） |
| 安全层 | TLS（证书文件 / ACME）、REALITY（本地配置或面板下发）、`rejectUnknownSni`、fallback（VLESS/Trojan）、ProxyProtocol、sniffing |
| 证书 | `none` / `file` / `http`（HTTP-01）/ `dns`（DNS-01：Cloudflare、阿里云 alidns、外部 exec hook）；30 天自动续期 |
| 用户管理 | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`，增量对比增删用户 |
| 流量统计 | gRPC `StatsService.GetStats` 读取，上报成功后 `reset=true` 清零 |
| 在线设备 | 访问日志驱动的滑动窗口统计 + 本地 / 全局（Redis）设备数限制 |
| 限速 | 节点 / 用户速率取小；令牌桶；自动限速状态机（WarnTimes / LimitSpeed / LimitDuration） |
| 审计规则 | 面板规则 + 本地 `rulelist`；访问日志目标匹配；`ReportIllegal` 上报 |
| 配置热重载 | **安全中间态 S2（仅 S1、S2 已批准）：自动应用仍不可用**。每轮读完整内容算 SHA-256，300 ms 稳定后合法新版仅 `Pending`、确定性非法 `Rejected`、读错 `ObserveError`；touch/同内容零报告，节点变化仍 `Deferred`。不停止/应用/回退 xray，修改需重启进程。见 §8 |
| 命令行 | `xrayr [-c config] [--xray bin]`、`xrayr version`、`xrayr x25519 [-i key]`、`xrayr traffic-status -c config.yml [--offline]`（只读状态导出）、`xrayr traffic-disposition -c config.yml ...`（离线单批人工处置） |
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
————————————————
 12. 查看 XrayR 版本
 13. 升级维护脚本

XrayR状态: 已运行
是否开机自启: 是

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

安装完成后请编辑 `/etc/XrayR/config.yml`，至少填写 `Nodes[].ApiConfig` 的 `ApiHost` / `ApiKey` /
`NodeID` / `NodeType`。**当前仅批准并实现 S1+S2 安全中间态，自动应用/热重载仍不可用**：保存后 S2 只按内容
摘要观察并在日志报告 `Pending`/`Rejected`/`ObserveError`，不会重建、应用或重启 xray；请在确认配置修改完成后
手动重启服务/进程使其生效。S3–S6 尚未批准，不应把本版本当作 P0-3/P0-4 已完成。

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
```

可选环境变量：

| 变量 | 说明 |
| --- | --- |
| `XRAYR_BIN` | 指定本地 xrayr 二进制（等同 `--local <path>`） |
| `XRAY_BIN` | 指定 xray-core 路径（默认 `/usr/local/bin/xray`） |
| `XRAY_VERSION` | xray-core 版本（默认 `1.8.20`） |
| `XRAYR_ASSET` | 覆盖 Release 资产后缀（默认按架构：`amd64` / `arm64` / `armv7`） |

二进制获取优先级：`XRAYR_BIN` → 仓库内 `target/release/xrayr` → Release 资产
`xrayr-linux-{amd64,arm64,armv7}` → 源码构建（自动安装 Rust 工具链）。

---

## 5. 手动部署

### 5.1 准备 xray-core

需要 **Xray-core v1.8.20 及以上** 的 `xray`（Windows 为 `xray.exe`）可执行文件：

- 放在 `PATH` 中；或
- 通过 `--xray /path/to/xray` 指定；或
- 设置环境变量 `XRAY_BIN=/path/to/xray`。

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
| `RUST_LOG` | 启动时的初始过滤，解析配置后由 `Log.Level` 决定最终过滤：debug / info / warning或warn / error；缺省/空/空白 Level 默认 `warning`（应用 `warn`），显式 `none` 与未知值应用侧保持旧的 `info` 回退。**P1-16**：`reqwest` / `hyper` / `h2` / `rustls` / `native_tls` 等网络库内部 DEBUG/TRACE 始终被静默（见下文），应用自身 `xrayr::*` 日志不受影响 |
| `ACME_DIRECTORY_URL` | 覆盖 ACME 目录地址（默认 Let's Encrypt 生产环境，可指向 staging 测试）。**P1-16**：只接受干净的 `https://` URL；拒绝 `http`/其他 scheme、任何空白/控制字符/反斜杠、userinfo（含空 `@`）、fragment、无 host；自定义 HTTPS 端口可用，scheme 大小写（如 `HtTpS://`）由解析器规范化为小写 |
| `ACME_HTTP_BIND` | HTTP-01 挑战监听地址，默认 `0.0.0.0:80` |
| `DNS_HOOK` | **旧式（仅兼容）** `Provider: exec` 的单一可执行文件名或绝对路径；不再是把多个词拼成命令的入口。只接受 `[A-Za-z0-9_./\\:-]` 的单个 PATH 名或绝对路径，拒绝任何空白/引号/shell 元字符/控制字符/NUL、相对带分隔符路径、ADS/冒号旁路及解释器/脚本宿主；不安全时给出指向 `DNSHookArgv` 的迁移错误且不启动任何进程 |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | 程序自动设置为配置目录，并传给 xray 子进程 |

**P1-12：`Log.Level` 默认 `warning`，显式 `none` 不再静默降级访问日志链路。** 未写 `Log`、`Log: {}`、写了 `Log` 但未写 `Level`、`Level: null` / 空串 / 纯空白，全部解析为公开默认值 `DEFAULT_LOG_LEVEL = "warning"`，生成的 xray 配置写 `log.loglevel = "warning"`，应用日志过滤为 `warn`。显式 `debug` / `info` / `warning` / `warn` / `error` 在去除首尾 ASCII 空白并忽略大小写后仍按原语义生效并写入生成配置（`warn` 仍保留为 `warn`）；未知非空拼写写入 xray 时采用现有的安全回退 `warning`（与官方 v1.8.20 对未知值的实际输出级别一致），应用侧仍按旧回退 `info`。显式 `none`（忽略大小写与首尾空白）**不会被改写**为 warning，但每次构建生效/候选/S6 xray 配置以及回退到显式 none 的 last-good 快照时都会输出固定 `WARN`：`event="xray_access_log_disabled_explicit_none" reason="log_level_explicit_none"`，正文以 `official Xray access log disabled by explicit Log.Level=none` 开头，明确列出降级能力：本地/全局设备限制、在线用户统计/上报、访问日志驱动的审计规则检测与违规上报、访问事件限速/记账。该 WARN 只在配置构建/回退边界发出，不按连接刷屏，不含凭据或配置内容。应用侧对显式 none 仍映射 `info`，所以默认应用日志设置下 WARN 可见。完整行为、官方实测与验证命令见 [docs/P1-12-access-log-default.md](docs/P1-12-access-log-default.md)。

```yaml
# 推荐/默认：不写 Level 或显式 warning，官方 access.log 驱动设备限制/在线统计/审计规则
Log:
  Level: warning          # 也可写 debug / info / warn / error（大小写与首尾空白安全规范化）
  AccessPath: access.log  # 省略时使用 <配置目录>/access.log
# 兼容但显式降级：保留 none，启动/候选/回退均打印 WARN，官方访问日志不输出
# Log:
#   Level: none
```

**P1-16：DNS-01 exec hook 推荐配置（直接 argv，无 shell）**。完整契约、拒绝矩阵与验证证据见 [docs/P1-16-cert-dns-hook-security.md](docs/P1-16-cert-dns-hook-security.md)。

```yaml
ControllerConfig:
  CertConfig:
    CertMode: dns
    # 仅规范小写 ASCII LDH；例如 example.com 或仅最左标签的通配符 *.example.com
    CertDomain: "example.com"
    Provider: exec
    # 每个元素都是一个独立 argv：第 0 项是专用 hook 可执行程序（PATH 名或绝对路径，可含空格），
    # 其余是逐字传入的固定参数（空格、引号、; $() ` %VAR% 换行等都按字面量，不解释）。
    DNSHookArgv:
      - "C:\\Program Files\\P116 Hook\\hook.exe"
      - "--record-dir"
      - "D:\\XrayR\\dns-records"
      - "固定参数; $(echo never) `never` %PATH%"
```

运行时 XrayR 以 `Command::new(program).args(fixed_args).arg(action).arg(fqdn).arg(value)` 直接启动 hook，从不同 `cmd`/`sh`/PowerShell/bash 或任何解释器读取命令字符串；`action` 为 `present`/`cleanup`，`fqdn` 为已校验的规范 `_acme-challenge.<domain>`，`value` 为 DNS-01 TXT 摘要。`stdin/stdout/stderr` 均置空，错误只含固定类别或退出码，不含命令行、程序路径、hook 参数、FQDN/TXT token、原始输出或环境值。`DNSHookArgv` 非空时若还设置旧 `DNS_HOOK`（`CertConfig.DNSEnv` 或进程环境，非空）则视为歧义配置并在启动任何 hook 前拒绝；`DNSHookArgv: []` 等同未配置。`DNSHookArgv` 必须是字符串序列，不能写成单条命令字符串。旧式 `DNS_HOOK` 只能指定专用 hook 可执行程序本身，不能指定 `cmd`/`sh`/`bash`/`powershell`/`pwsh`/`python*`/`py`/`node*`/`bun`/`deno`/`perl`/`ruby`/`php`/`lua`/`tclsh`/`osascript`/`java`/`jshell` 等解释器或 `.bat/.cmd/.ps1/.vbs/.js/.wsf` 等脚本宿主；该拒绝列表是纵深防御，不是对所有可执行文件类型的穷尽，程序本身仍是受管配置中的受信任专用 hook。

### 5.4 命令行

```bash
xrayr version                    # 输出：XrayR 0.9.7 (A Xray backend that supports many panels) [rust]
xrayr x25519                     # 生成 REALITY 密钥对
xrayr x25519 -i <base64url私钥>
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray

# 只读流量计量状态导出：stdout 仅输出确定性 pretty JSON（schema: xrayr-traffic-status-v1）
xrayr traffic-status -c /etc/XrayR/config.yml            # 运行中读 live 派生快照；停止时离线只读真实账本
xrayr traffic-status -c /etc/XrayR/config.yml --offline  # 强制离线排他只读；运行中有活写者则非零失败
```

`traffic-status` 是**纯只读观测**命令：不核销、不重发、不删除、不清零、不修改账本或派生状态文件，也不作为恢复来源。

- **默认（不带 `--offline`）**：若账本没有活写者，则用与写者相同的排他 OS 锁离线只读真实 `traffic-ledger.jsonl`；若运行中的管理器持有账本写锁，则只读取由该持锁管理器同步刷新的派生视图 `traffic-status.json`（`source: live_manager_snapshot`，包含最近一次 cycle 配置/内存停发与安全错误码）。若账本被占用且 live 快照缺失或不可读，命令非零失败并明确报告被活写者占用，不会绕过锁，也不会伪造/补写快照。
- **`--offline`**：始终尝试以排他锁打开真实账本做只读验证；运行中被活写者占用时非零失败（stderr 提示 occupied），不读取 live 内存旁路、不写/不截断/不修复账本。停止时可离线读取；未提交的无换行尾片只在内存忽略并报告 `uncommitted_tail_bytes`（不截断）；崩溃遗留的 `in_flight` 仅在视图中映射为 `ambiguous`（不改盘）；坏完整帧 fail-closed 报错且不修改文件。无账本文件时返回空状态且绝不创建文件。
- **输出与隐私**：成功时 stdout 只有确定性 pretty JSON 加一个换行，错误只走 stderr 并返回非零。导出仅含不透明 target/counter 哈希、代次、可读节点标签（面板类型/节点 ID/节点类型/运行中 inbound tag）、各状态记录计数与明细（uid、字节、attempts）、水位、冻结原因安全枚举及安全错误码；不导出原始 counter 名、邮箱、UUID、密码、token、API host/userinfo/query 或原始错误串。派生快照仅内存标签与账本状态的可读投影，不落任何新秘密；账本格式与 F-01 排他写者锁语义不变。
- **验证边界**：本只读导出已在 Windows 用真实 CLI 子进程完成验收；Linux 运行验收因本轮环境仅有 Windows + Git Bash（无 WSL/Docker）未执行，Unix 上仅依据标准库 `File::try_lock` 语义与交叉编译片段，不宣称已通过 Linux 运行验收。

**G0 只读容量观测（仅观测/软告警，不回收、不阻断）**：`traffic-status` 的 live 派生快照与离线只读导出追加 `ledger_capacity`（`available`、`committed_bytes`=完整已提交帧实际编码总长、`physical_file_bytes`=该视图加锁时点物理文件长、`uncommitted_tail_bytes` 独立不计两次、`committed_frames`/`highest_committed_seq`、按状态的 `estimated_state_bytes` **仅 advisory JSON 投影估算**不与物理字节相加、最老未结 record id/seq/以帧计距离、全场每代 records/seals/reserved/activated/terminated/dispositions/watermarks/frozen 计数、离线可读 derived 状态文件大小）、`capacity_pressure`（`none|soft`）、`capacity_alert_reasons` 与固定阈值。live 不嵌入自引用派生文件大小，额外只读查询 `TrafficManager::capacity_derived_status_bytes()`；offline 纯读不修复 torn tail、活写者占用仍拒绝；live 与 offline 各在自身持锁时点读数，视图可能不同。固定保守常量（无配置/CLI/env/后台任务）：`TRAFFIC_CAPACITY_SOFT_WARN_BYTES=16 MiB`（实际 committed bytes）、`TRAFFIC_CAPACITY_SOFT_WARN_AMBIGUOUS=1`、`TRAFFIC_CAPACITY_SOFT_WARN_UNSETTLED=100000`。达到任一阈值仅置 `capacity_pressure=soft` 并列明原因；每个共享 `AuthorityCore` 在 `none→soft` 边沿最多发一次限频结构化 `traffic_capacity` / `ledger_capacity_soft` warn（重复 status/刷新不刷屏，仅内存去重），告警纯旁路不参与采样、上报、ACK、隔离、封存、reserve/activate/cleanup、reload 或任何返回值/错误；绝不删除、压缩、tombstone、配额阻断或暂停计量。G1 硬限/G2 物理回收未批准、未实现。

**P0-2 最小人工处置（`traffic-disposition`，仅离线）**：不提供压缩删除、容量回收、自动推断、自动重试、协议适配、reload 或封存；不提供“全部解决/all”动作。只服务停止时运行，直接在同一排他 OS 锁下验证并追加真实账本；运行中账本被活写者占用时立即非零 `ledger_occupied`，不等待、不抢锁、不旁路；缺失/坏账/未知版本 fail-closed 且不改字节；无交互、常驻、网络、后台。`traffic-status` / `records[]` 导出每个已发送批次的稳定 `batch_id`（由原始 `target|generation|按序 record_ids` 的 SHA-256 派生，重发保持同 id）、`attempts`、以及新增状态计数 `resend_approved`/`credited_verified`/`loss_written_off` 和审计历史 `dispositions`（v1 schema 名称及既有字段保持不变，仅加字段）。

```bash
# 仅对明确持久 ambiguous 的完整原始发送批次操作；record_ids 由账本派生，不接受任意 record 列表/序号/范围/拆批。
xrayr traffic-disposition -c /etc/XrayR/config.yml --action verify-credited --basis <不填> \
  --target <records[].target> --generation <records[].generation> --batch-id <records[].batch_id> \
  --operation-id <唯一操作号> --operator <操作者> --reason <原因> --evidence '<非空核销证据>'
# approve-resend 必须且只能二选一：--basis confirmed-not-credited（必须非空 --evidence）或 --basis accept-duplicate-risk（明确接受重复风险；evidence 可选）
xrayr traffic-disposition -c /etc/XrayR/config.yml --action approve-resend --basis accept-duplicate-risk \
  --target <...> --generation <...> --batch-id <...> --operation-id <...> --operator <...> --reason '...'
xrayr traffic-disposition -c /etc/XrayR/config.yml --action write-off-loss \
  --target <...> --generation <...> --batch-id <...> --operation-id <...> --operator <...> --reason '...' [--evidence '...']
```

- **动作/终态**：`verify-credited` 要求非空 `--evidence` → `credited_verified`；`approve-resend` → `resend_approved`（不是 pending，不伪造 acked/入账）；`write-off-loss` → `loss_written_off`（不伪造 acked/入账）。`--operator`/`--reason` 必填；文本不得含控制字符，限长 operator 128 / reason 512 / evidence 1024 字符；审计仅保存 evidence 的 SHA-256 与前 256 字符安全摘要（不保存全文）；操作者文本不是秘密通道。成功 stdout 仅确定性 pretty JSON `xrayr-traffic-disposition-v1` 回执（含 `already_applied`、含完整 record_ids、新状态、attempts、`target_still_paused`），错误仅 stderr 且非零。
- **只接受当前持久明确 Ambiguous**：Pending（无发送批次）、Acked、credited_verified/loss_written_off、resend_approved/in_flight（已批准等待/发送）以及封存/已处置均拒绝；原始账本仅有 `attempt_started` 而尚无显式 `ambiguous` 终态的记录为 raw in-flight，离线处置报 `recovery_required`，必须先正常恢复。正常健康 `TrafficManager` 获锁启动时会把这类记录**持锁追加一次显式 `ambiguous`（reason `recovered_in_flight_after_restart`）、暂停目标、绝不自动重发**，之后可按明确批次合法处置；离线只读状态仍只做内存 `ambiguous` 视图且不写盘。同一目标仍有其他未解决 Ambiguous 或 raw in-flight 时 `target_still_paused=true` 且不放行；其他目标隔离不受影响；仅最后一批解决才解除该目标暂停。`resend_approved` 自身不保持暂停，只受同目标其他未解决不明记录约束。
- **幂等/冲突/原子提交**：每动作是一帧 v2 `disposition` 审计+记录新状态原子追加（一次 write+sync 成功才返回；失败回滚原长，原 Ambiguous/paused/字节保持）。同 `operation_id` 且全部 payload（action/basis/target/generation/batch/operator/reason/evidence 摘要等）相同 → 成功回执 `already_applied:true`，不追加；同 id 不同 payload → `operation_id_conflict`；不同 id 对已处置/已批准但未再次 Ambiguous 状态 → `batch_not_ambiguous`。再次真实发送不明后可用新显式 op-id 再批准或核销/损失。审计保存 action/basis、operator、reason、evidence 摘要、target/generation、batch_id、完整 record_ids、operation_id、原/新状态、attempts 与放行结果。不保存原始 counter/host/token/email。
- **批准重发**：下一次正常 `TrafficManager::dispatch_pending`/`collect_and_report` 仅筛选同目标 `resend_approved` 原始批次优先发送，一次 API 单次请求（无隐式重试），金额/uid/原 record ids/batch_id 原身份不变，`attempt_no=原 attempts+1`（2、3…）。ACK → `acked`；错误/超时/断连 → 同批次 `ambiguous` 并暂停，不自动再次批准/重试。普通 Pending backlog 与批准重发分批：先清空批准重发（每原批次单独一帧，不混合不同批准批次），之后普通 Pending 才形成新的 attempt 1 批次。运行时终态写失败触发的内存 `auto_send_halted` 无 `--force`，不被离线命令清除；新 manager 正常健康重开无内存 halt。
- **账本版本 v1/v2**：既有 commit/attempt_started/acked/ambiguous 帧仍写 v1（checksum 按实际 v），只有新 `disposition` 审计帧写 v2。新 reader 同时接受 v1/v2（并校验 disposition 必须 v2）；旧 v1-only reader 遇 v2 帧 fail-closed 不改字节。旧纯 v1 账本原字节保留为追加前缀，不做整体重写/迁移/压缩；新事件追加升级后混合可读，失败回滚原长。校验checksum/seq/版本/事件语义均失败关闭。
- **仅测试构建的确定性故障/强杀注入**：仅 `cfg(any(test, feature = "test-utils"))` 编译，普通 release/生产 binary 不包含、不能触发。`XRAYR_TRAFFIC_TEST_FAIL_DISPOSITION=partial_write|sync_failure` 注入提交失败并验证回滚原字节；`XRAYR_TRAFFIC_TEST_KILL_POINT=before_commit|after_partial_write_before_sync|after_write_before_sync|after_commit` + `XRAYR_TRAFFIC_TEST_KILL_MARKER=<file>` 在真实 CLI 子进程精确位置写 marker 后阻塞，由父进程硬杀验证提交前/半帧/提交后恢复原子性。离线处置遇未提交 torn tail 报 `ledger_torn_tail` 不改字节，须先正常 manager 恢复丢弃 torn tail。

### 5.5 Docker

仓库提供 [`Dockerfile`](Dockerfile)（两阶段：`rust:1.89-bookworm` 构建 → `debian:bookworm-slim` 运行，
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
- **Shadowsocks-2022（P1-9）**：Xboard/V2board 的原始 `uuid` 字段按上游 `base64(substr(uuid,0,N))` 派生用户 PSK（AES-128 N=16，AES-256 N=32），并原样使用面板下发的规范 `server_key`；只接受可打印 ASCII 原始凭据，multibyte UTF-8、短值、控制字符、占位 key、错长/非规范 base64 均在生成或用户构建时安全拒绝，不做字节切片、不静默跳过用户。固定官方 Xray v1.8.20 的多用户仅支持 AES-128-GCM/AES-256-GCM；`2022-blake3-chacha20-poly1305` 仅官方单用户可用，XrayR 动态多用户节点会明确拒绝并建议改用 AES。完整实测矩阵、密钥契约、固定错误码与证据见 [docs/P1-9-shadowsocks2022-contract.md](docs/P1-9-shadowsocks2022-contract.md)。

暂不支持（与 Go 版一致，均不影响 VMess/VLESS/Trojan/Shadowsocks 节点启动）：

- Xboard 的 Hysteria / TUIC / AnyTLS / SOCKS / HTTP / Mieru / Naive 节点类型；
- 节点级 `multiplex`、`utls`、`ech`、`custom_outbounds`、`custom_routes`、`cert_config`（证书请用本机 `CertConfig`）；
- Shadowsocks 的 SIP003 `plugin` / `plugin_opts`（Xboard 不再下发 `obfs` / `obfs_settings`）；
- `alivelist` / `alive` / `status` 上报（节点在线状态仍由 `/user` 拉取时的 `touchNode` 刷新，设备数由本机访问日志统计）。

---

## 6. 配置参考

完整字段说明见 [`PROJECT.md`](PROJECT.md) 第 6 节。常用顶层字段：

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `Log.Level` | string | `warning` | xray 日志级别：`debug/info/warning/warn/error/none`（忽略大小写、去首尾空白）。缺省、未写 Level、null、空串、空白均为 `warning`；未知值 xray 侧安全回退 `warning`、应用侧旧回退 `info`。显式 `none` 保持关闭官方访问日志并固定 WARN 降级提示，见上文 P1-12 |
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
| `ApiConfig.ApiHost` / `ApiKey` / `NodeID` / `NodeType` | 面板地址、密钥、节点 ID、节点类型（`V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin`）。**P1-15**：`ApiKey` 同时是节点内核稳定伪名的 HMAC-SHA256 key，必须使用面板颁发的高熵随机秘密（至少 32 原始字节）；空、示例/默认占位、明显低熵或重复口令会在启动/候选初始化时 fail-closed，不支持弱 key 放行开关。详见 [docs/P1-15-kernel-identity.md](docs/P1-15-kernel-identity.md)。 |
| `ApiConfig.Timeout` | 请求超时秒数（0 → 5 秒），重试 3 次 |
| `ApiConfig.EnableVless` / `VlessFlow` | 启用 VLESS 及 flow（如 `xtls-rprx-vision`） |
| `ApiConfig.SpeedLimit` / `DeviceLimit` | 本地限速（Mbps）/ 本地设备数限制，>0 时覆盖面板设置 |
| `ApiConfig.RuleListPath` | 本地审计规则文件（每行一个正则，id=-1） |
| `ControllerConfig.ListenIP` / `SendIP` | 入站监听 IP / 出站 `sendThrough`（默认 `0.0.0.0`） |
| `ControllerConfig.UpdatePeriodic` | 监控周期（秒），默认 60 |
| `ControllerConfig.CertConfig` | 证书模式与 DNS-01 provider（`CertMode` / `CertDomain` / `Provider` / `DNSEnv` / `DNSHookArgv` 等）。**P1-16**：`DNSHookArgv: [program, fixed args...]` 为 exec hook 的类型化 argv；`CertDomain` 严格规范小写 ASCII，详见 [docs/P1-16-cert-dns-hook-security.md](docs/P1-16-cert-dns-hook-security.md) |

---

## 7. 架构与数据流

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
 面板 HTTP API ◄───►│ api/  7 个面板客户端（ETag/304、重试、规则/流量/在线/非法上报）        │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  每节点周期任务：                                  │
                    │   node_monitor（节点/用户同步）  user_monitor（状态/流量/在线/非法）     │
                    │   cert_monitor（ACME 续期）                                         │
                    │ runtime/App  编排、配置生成、初始启动；reload 唯一持有 xray 生命周期      │
                    │              S1唯一所有权/单次关停；S2只读内容观察，不自动应用/重启       │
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
- **S1 所有权/关停（已归档）**：初次 `App::start` 只启动一次 xray，随后 `src/reload.rs` 的唯一执行者持有真实
  句柄；其他模块只能提交意图。面板节点期望变化仍只记 `Deferred`（`reload_deferred`，同期望去重），不覆写
  生效 node/tag/users/desired，不启动/停止/回退 xray，不轮换 TrafficManager generation/账本。Ctrl-C（及 Windows
  Ctrl-Break）也只向同一执行者交正常关停意图，仅一次停止尝试并报告真实退出；重复不二次发信号，未确认明确
  `StopUnconfirmed`。初始启动缺失二进制/坏配置等仍按原错误失败。
- **S2 只读内容跟踪（当前已启用；仍不自动应用）**：启动前把实际解析的同一份字节的 SHA-256 固为
  `applied_digest`；`App::start` 返回后无条件立即取样与它比较，不把启动后当前文件偷换成基线。主循环每 tick
  都读真实完整文件（双遍完整读+同句柄前后元数据校验）并重新计算 SHA-256；mtime/size/file id 不用于跳过哈希。
  仅 touch/相同内容零新候选、零文件报告；同长修改并恢复旧 mtime 仍按新摘要识别。新摘要进入尾部静默窗
  `RELOAD_DEBOUNCE_MS=300`，期间再变只重置保留最终内容，被取代版本不评估/不入缓存/不计数。稳定后使用这份
  同一字节做本地分类：合法可评估的变更仅进入 `Pending`（未来接线用，**绝不应用/生效**）；UTF-8/YAML/schema
  或既有 `PanelConfig`/`build_api`/`build_inbound` 纯构建明确拒绝的版本只记 `Rejected`，稳定同摘要只报一次、
  不热循环、不耗 S1 关停次数/不启冷却。分类只证明这些本地确定性边界，不运行证书链/有效期/密钥配对解析，
  也不宣称覆盖 `xray run -test` 的全部盲区或面板下发的动态节点；坏证书内容可能仍是 `Pending`。读取缺失/
  权限/IO/不稳定为 `ObserveError`（安全 kind，定期重试，不崩溃、不伪装 Rejected/Applied）；读错清空未完成
  静默进度，恢复后的最终合法/非法内容重新按摘要评估。文件观察与节点 `Deferred` 明确分开，不再用旧
  `automatic_reload_unavailable_in_S1` 假文件 Deferred。结构化日志：`reload_tracker_baseline`、
  `reload_candidate_pending`（info，`state="Pending"`）、`reload_candidate_rejected`（warn，
  `state="Rejected"`）、`reload_observe_error`（warn，`state="ObserveError"`）、`reload_observer_recovered`、
  `reload_candidate_cleared`；稳定不变时每 tick 无重复日志、无新增任务、无配置原文/凭据输出。`reload.rs` 的
  `ConfigReloadTracker::status()` 暴露 `applied_digest/state/observed_digest/candidate_digest/candidate_reason/
  quiet_elapsed_ms/pending_reports/rejected_reports/observe_error_reports/cleared_reports` 等供单测/日志观测；
  生产无绕过开关，时钟在纯逻辑中显式注入、生产 ticker 传 monotonic 毫秒。S2 未实现成功冷却、候选就绪、
  P0-2 停旧封存闸门、回退或任何自动应用，旧 PID/监听/真实流量/P0-2 generation/账本前缀保持不动，P0-1/P0-2
  与上报周期照常运行；不是零停机热重载。
- **动态用户管理**：通过 `AlterInbound` + `AddUserOperation` / `RemoveUserOperation` 完成增删用户。**P1-15 起**内核 email/SS2022 内层 account.email 一律是 `{inboundTag}|{alias}|{uid}`：`alias = HMAC-SHA256(现有 ApiConfig.key, 版本域||panel_type||node_id||uid)` 的完整 64 位小写 hex；原始面板 email/UUID/password 只保留在内存供认证/原面板上报，不再进内核标签或日志。流量计数器名为 `user>>>{inboundTag}|{alias}|{uid}>>>traffic>>>uplink|downlink`（P0-2 仅持久化其 SHA-256 等不透明事实）。完整 key 门禁、热重载/旧日志/Redis 兼容边界见 [docs/P1-15-kernel-identity.md](docs/P1-15-kernel-identity.md)。
- **Shadowsocks-2022 预检与失败语义（P1-9）**：`src/xray/inbound.rs` 在启动/候选官方进程前校验节点方法与 `server_key`，只生成官方接受的小写规范方法；AES-128 随机占位客户端精确解码 16 字节、AES-256 精确 32 字节。`src/xray/user.rs` 的 `build_users` 对任一非法 SS2022 用户返回带固定安全码的 `Err`，不再 `Ok(None)` 静默丢弃；Controller 现有 P0-1 将其记为 `invalid_user`、保持 pending/未收敛且不调用 `AddUser`，合法同批用户仍真实可用。错误与日志不包含原始 key、密码或不可信方法文本。固定官方 v1.8.20 单/多用户矩阵、真实 Xboard key 公式、旧测试适配及真实 RED→GREEN 证据见 [docs/P1-9-shadowsocks2022-contract.md](docs/P1-9-shadowsocks2022-contract.md)。
- **访问日志**：**P1-12 起默认 `Log.Level: warning` 启用官方访问日志；只有显式 `Log.Level: none` 会关闭它，且会在每次配置构建/回退时发出固定 WARN，绝不静默降级。** `common/accesslog.rs` 从文件末尾开始 tail（200ms 轮询，处理截断/轮转），
  解析 `accepted` 行得到 `src_ip`、`tcp|udp:host:port`、入站/出站 tag 与 `email`。**P1-15 起访问日志身份是不可信输入**：只有与当前进程已绑定内核标签精确相等的伪名才用于限流/规则归属；旧版 raw/未知/畸形标签一律忽略且不写应用日志，不因截断从 0 重读而复活。Debug、面板错误/JSON 类型错误不回显原始用户记录。旧日志文件不会被追擦。
- **模块对照**：`api/*` 对应 7 个面板客户端，`panel/panel.go` 对应 `src/runtime.rs`，`common/limiter` 对应
  `src/common/limiter.rs` + `redis_mini.rs`，`common/mylego` 对应 `src/cert/*`，`app/mydispatcher` 由
  `src/common/accesslog.rs` + limiter/rule 替代。

---

## 8. 与上游 Go 版的差异及已知限制

| 项 | Go 版 | Rust 版 |
| --- | --- | --- |
| xray-core | 内嵌（含定制 mydispatcher） | 外置 `xray` 进程 + 本地 gRPC |
| 节点配置变更 | 进程内热增删入站 | S1/S2 安全中间态：自动应用不可用。节点期望变化仅 `Deferred`；文件内容只读观察为 `Pending/Rejected/ObserveError`，均不重启/不生效；修改后需手动重启进程 |
| 数据面按用户限速 / 设备超限拒绝 / 规则阻断 | dispatcher 内直接生效 | 控制面完整判定与记账，**数据面不丢包不阻断**（需 `tc`/`nftables` 或面板侧配合） |
| 证书 TLS-ALPN-01 (`CertMode: tls`) | lego 支持 | 未实现，返回明确错误，请改用 `http`/`dns`/`file` |
| DNS-01 Provider | lego 全量 provider | `cloudflare`、`alidns`/`aliyun`、`exec`/`manual`（推荐 `DNSHookArgv: [program, fixed args...]` 直接 argv；旧 `DNS_HOOK` 仅单一可执行名/绝对路径，见 P1-16 文档） |
| 在线 IP 语义 | 每次上报后重置 | 滑动窗口（`2×UpdatePeriodic`，最少 60 秒） |
| 全局设备限制判定 | 允许 deviceLimit+1 个 IP | `len(ipMap) >= deviceLimit` 即拒绝新 IP（修正边界） |
| 依赖版本 | Go modules | 为兼容无 C 编译器环境精确锁定部分 crate 版本（见 `Cargo.toml`） |
| 面板下发对象为 `null` / `[]`（Xboard、PHP 面板） | `encoding/json` 静默忽略 | 反序列化为零值，不再因 `invalid type: null` 启动失败 |
| VLESS 传输参数拼写 | `EnableVless` 时只读 `network_settings` | 两种拼写按是否有数据自动选择，Xboard 的 `networkSettings` 可用 |
| 面板逐用户 `device_limit`（Xboard） | 未使用（TODO） | `ApiConfig.DeviceLimit` 为 0 时生效 |

---

## 9. 从源码构建

要求：Rust 1.89 或更新（edition 2021；持久计量账本的 OS 排他锁使用自 Rust 1.89 稳定的 `std::fs::File::try_lock`）。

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

# S2 公开 tracker 的真实文件/假时钟/读取错误与初始启动错误回归（不忽略）
cargo test --test reload_s2 -- --test-threads=1

# S2 真实官方 Xray v1.8.20 黑盒（旧实例/真流量/P0-2账本不动、Pending/Rejected/ObserveError 日志计数）与 S1 归档回归
XRAYR_TEST_XRAY=<official-v1.8.20>\xray.exe cargo test --test reload_s1 -- --nocapture --test-threads=1
```

S1 真实测试需可写的临时目录；若测试运行器不能写系统临时目录，可设置 `XRAYR_S1_TEST_ROOT` 指向可写空目录。
`ss_plugin_e2e` 的测试专用原始进程门面仅在 `--features test-utils` 构建，不进入正式二进制。

`fake-xray`（`src/bin/fake_xray.rs`）只在 `test-utils` feature 下编译，不会进入正式二进制。
S2 实测：默认与 `--all-features --no-fail-fast` 全部非忽略测试通过（lib 100 passed、2 个既有忽略；含 S2 tracker
单测与公开文件/假时钟测试、真实官方 Xray 的 `reload_s1` 2 项、静态守卫 2 项、runtime smoke 3 项、P0-1 user
sync 11 项及既有 P0-2 套件）；`ss_plugin_e2e` 3 项真实官方端到端在显式加 `--features test-utils --ignored`
时另行实测通过。未运行的既有忽略项仍为忽略。`--all-features` 可能替换 `target/debug/xrayr.exe` 为测试变体，
交付或手测前用默认 `cargo build` 重建正式产物。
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
├── PROJECT.md                  # 详细设计与实现文档
├── install.sh                  # Linux 管理脚本
├── .github/workflows/release.yml
├── config/                     # 示例配置（与上游 release/config 一致，含 geoip.dat/geosite.dat）
│   ├── config.yml.example
│   └── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
├── src/
│   ├── main.rs                 # CLI、日志、稳定初始读、S2内容观察tick（不应用不重启）
│   ├── lib.rs
│   ├── config.rs               # 配置模型、大小写不敏感解析、默认值
│   ├── runtime.rs              # App：编排、初始启动、访问事件分发；不直接持有/停止 xray
│   ├── reload.rs               # S1唯一重载所有权/单次关停；S2纯ConfigReloadTracker（Pending/Rejected/ObserveError）
│   ├── api/                    # 面板 API 客户端（7 个实现 + mod.rs）
│   ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / 进程管理
│   ├── service/controller.rs   # 节点/用户/证书监控与上报
│   ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
│   └── cert/                   # acme / der / dns / mod（CertManager）
└── tests/
    ├── grpc_roundtrip.rs
    ├── reload_s1.rs / reload_s1_static.rs          # S1归档所有权/关停 + S2真实黑盒/静态守卫
    ├── reload_s2.rs                                # S2公开tracker真实文件/假时钟/读取恢复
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

**Q：节点信息变化时会断线吗？当前会自动热重载吗？**
A：**当前 S1+S2 安全中间态不会自动应用配置，也不会因节点期望变化或文件修改而断开/重启。** S2 读取真实
完整字节计算 SHA-256，经 300 ms 尾部静默后只把合法可评估新版记为 `Pending`、本地确定非法记为 `Rejected`、
读取问题记为 `ObserveError`；不改生效配置、不启动候选。节点变化仍仅 `Deferred`。旧 xray/PID/监听/生效节点
与用户/流量 generation/账本前缀保持不变；配置或面板修改仍需手动重启进程才生效。候选切换、回退、自动应用
尚未批准/启用，本版本不宣称支持自动热重载或零停机。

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
