# XrayR-rs 项目整体文档

> 用 Rust 对 [XrayR 0.9.4](https://git.ftpd.top/subgate/XrayR)（Go 版）的完整重写。
> 代码规模：**35 个 Rust 源文件 / 10,505 行**；54 个单元测试 + 2 个 gRPC 集成测试 + 1 个全链路冒烟测试全部通过。
> 文档版本：2026-12-15　对应代码：`E:\xrayr\xrayr-rs`（v0.9.4）

---

## 目录

1. [项目概述](#1-项目概述)
2. [核心特性](#2-核心特性)
3. [总体架构与数据流](#3-总体架构与数据流)
4. [目录结构与代码规模](#4-目录结构与代码规模)
5. [模块详解](#5-模块详解)
   - 5.1 [配置层 `config.rs`](#51-配置层-configrs)
   - 5.2 [面板 API 层 `api/`](#52-面板-api-层-api)
   - 5.3 [Xray 配置生成 `xray/{inbound,outbound,user,config_gen}`](#53-xray-配置生成)
   - 5.4 [gRPC 协议与客户端 `xray/{proto,grpc}`](#54-grpc-协议与客户端)
   - 5.5 [xray 进程管理 `xray/mod.rs`](#55-xray-进程管理)
   - 5.6 [访问日志 `common/accesslog.rs`](#56-访问日志-commonaccesslogrs)
   - 5.7 [限速与设备限制 `common/limiter.rs` + `redis_mini.rs`](#57-限速与设备限制)
   - 5.8 [审计规则 `common/rule.rs`](#58-审计规则)
   - 5.9 [系统状态 `common/serverstatus.rs`](#59-系统状态)
   - 5.10 [证书与 ACME `cert/`](#510-证书与-acme-cert)
   - 5.11 [SubGate `subgate.rs`](#511-subgate-subgaters)
   - 5.12 [控制器 `service/controller.rs`](#512-控制器-servicecontrollerrs)
   - 5.13 [运行时编排 `runtime.rs`](#513-运行时编排-runtimers)
   - 5.14 [CLI 与热重载 `main.rs`](#514-cli-与热重载-mainrs)
6. [配置参考（config.yml）](#6-配置参考configyml)
7. [面板 API 端点对照表](#7-面板-api-端点对照表)
8. [Xray 配置生成规则](#8-xray-配置生成规则)
9. [构建、运行与部署](#9-构建运行与部署)
10. [测试体系与验证结果](#10-测试体系与验证结果)
11. [与 Go 版的对照及已知差异](#11-与-go-版的对照及已知差异)
12. [附录](#12-附录)

---

## 1. 项目概述

XrayR 是一个"多面板 Xray 后端框架"：对接 SSPanel/V2board 等前端面板，拉取节点与用户信息，生成代理入站配置，统计流量并上报，管理证书、在线设备、审计规则等。

Go 版把 xray-core 作为库**内嵌**进进程，并替换了默认 dispatcher（`app/mydispatcher`）来实现在线 IP、限速、规则拦截、SubGate 钩子等连接级逻辑。Rust 无法直接内嵌 Go 的 xray-core，因此本重写采用**外置核心**架构：

- Rust 进程负责全部控制面：面板对接、配置生成、证书、用户同步、流量统计、上报、在线/设备/限速记账、规则匹配、SubGate。
- 生成标准 `config.json` 并拉起外部 `xray run -c config.json` 进程。
- 通过本地 gRPC（`HandlerService` / `StatsService` / `LoggerService`）管理用户与读取统计。
- 通过 tail 解析 xray 的 `access.log` 获取每条被接受连接的 `(src_ip, dest, inbound_tag, email)`，替代 Go 版进程内 dispatcher 钩子。

对外保持兼容：相同的 `config.yml` 结构、相同的 7 种面板协议、相同的入站 tag 规则（`{NodeType}_{ListenIP}_{Port}`）、相同的证书目录布局（`cert/certificates/<domain>.crt|.key`）、相同的 CLI 子命令（`version`、`x25519`、`-c`）。

---

## 2. 核心特性

| 能力 | 实现情况 |
| --- | --- |
| 面板类型 | SSpanel、NewV2board / V2board、PMpanel、Proxypanel、V2RaySocks、GoV2Panel、BunPanel |
| 节点协议 | VMess、VLESS（含 `xtls-rprx-vision` flow）、Trojan、Shadowsocks（含 2022 多用户）、Shadowsocks-Plugin（双入站）、dokodemo-door（SS-Plugin 回环） |
| 传输层 | tcp、ws/websocket、http/h2、grpc、quic、httpupgrade、splithttp、mkcp/domainsocket（透传） |
| 安全层 | TLS（证书文件 / ACME）、REALITY（本地配置或面板下发）、`rejectUnknownSni`、fallback（VLESS/Trojan）、ProxyProtocol、sniffing |
| 证书 | `none` / `file` / `http`（HTTP-01）/ `dns`（DNS-01：Cloudflare、阿里云 alidns、exec hook）；30 天自动续期 |
| 用户管理 | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`；增量对比（增/删） |
| 流量统计 | gRPC `StatsService.GetStats` 读取，上报成功后 `reset=true` 清零 |
| 在线设备 | 访问日志驱动的滑动窗口统计 + 本地/全局（Redis）设备数限制 |
| 限速 | `determineRate` 节点/用户取小；令牌桶 `TokenBucket`；自动限速状态机（WarnTimes / LimitSpeed / LimitDuration） |
| 审计规则 | 面板规则 + 本地 `rulelist`；访问日志目标匹配；`ReportIllegal` 上报 |
| 配置热重载 | 1 秒 mtime 轮询 + 3 秒去抖，关闭旧实例并重启 |
| SubGate | 机器/Token 授权绑定、按用户 JSONL 访问日志、黑名单正则命中统计持久化 |
| CLI | `xrayr [-c config] [--xray bin]`、`xrayr version`、`xrayr x25519 [-i key]` |
| 纯 Rust 依赖 | ACME、x25519、P-256 ECDSA、CSR/DER、RESP2 Redis 客户端均自实现，Windows GNU 工具链无需 C 编译器即可构建 |

---

## 3. 总体架构与数据流

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
 面板 HTTP API ◄───►│ api/  7 个面板客户端（ETag/304、重试 3 次、规则/流量/在线/非法上报）   │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  每节点周期任务：                                  │
                    │   node_monitor（节点/用户同步）  user_monitor（状态/流量/在线/非法）     │
                    │   cert_monitor（ACME 续期）                                         │
                    │ runtime/App  编排、配置生成、热重载、重启 xray                           │
                    │ cert/  ACME(HTTP-01/DNS-01) + DER/CSR                                │
                    │ subgate/ 授权、按用户日志、黑名单命中统计                                │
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
                            │ broadcast 广播
              ┌─────────────┼──────────────────┐
              ▼             ▼                  ▼
        limiter 在线IP/设备限制   rule 审计规则匹配      SubGate 用户日志+黑名单
              │             │
              └──── 结果由 controller.user_monitor 汇总上报面板 ────┘
```

### 启动时序（`App::start`）

1. 初始化日志（`tracing`，可重载过滤器）。
2. 若 `SubGate.Enable=true`：`SubGate::start` 校验 Token 与状态文件绑定，失败则整体启动失败。
3. 逐节点创建面板客户端（`build_api`）与 `Controller`，调用 `initialize()`：拉取 `GetNodeInfo`（端口为 0 报错）与 `GetUserList`（失败致命）。
4. 选取空闲本地端口作为 xray API 端口；确定访问日志路径（`Log.AccessPath` 或 `<配置目录>/access.log`）。
5. 为需要 TLS 的节点解析证书（`CertManager::ensure_cert`：file 模式取路径；http/dns 模式已有证书直接复用，否则走 ACME 签发）。
6. `build_config` 生成完整 `config.json`，`XrayInstance::start` 写文件、拉起 xray、轮询 gRPC 就绪（最多 15 秒，提前退出报错）。
7. 为每个节点：gRPC 注册全部用户 → `limiter.add_inbound_limiter` → 拉取并注册审计规则。
8. 启动后台任务：
   - 访问日志 tailer（`run_tailer`）；
   - 访问事件分发器（limiter → rule → SubGate）；
   - 每节点周期监控任务（间隔 `UpdatePeriodic` 秒）。

### 一次监控周期（`Controller::monitor`）

1. 启动延迟：`started_at.elapsed() < UpdatePeriodic` 直接返回。
2. `node_monitor`（持有 `op_lock`）：
   - `GetNodeInfo`（`NotModified` 则沿用旧值）；
   - `GetUserList`（同上）；
   - 节点信息变化 → `App::reload_with_node_change`：更新该节点信息与 tag、重新解析证书、重建 `config.json`、重启 xray、为**所有**节点重注册用户/limiter/规则；
   - 节点未变 → `sync_rules`；若用户列表变化，计算 `(deleted, added)`，gRPC 删/增用户并更新 limiter。
3. `user_monitor`：
   - 采样系统状态并 `ReportNodeStatus`；
   - 自动限速：释放到期用户、按流量阈值判断超速、`WarnTimes` 累计、限制/恢复并更新 limiter；
   - 遍历用户读取 `user>>>{email}>>>traffic>>>uplink|downlink`，汇总 `ReportUserTraffic`，成功后 `reset=true` 清零；
   - `limiter.get_online_device(tag)` → `ReportNodeOnlineUsers`；
   - `rules.get_detect_result(tag)` → `ReportIllegal`。
4. `cert_monitor`：满足条件时每 `UpdatePeriodic × 60` 秒调用 `renew_cert`（剩余 ≤ 30 天重新签发）。

---

## 4. 目录结构与代码规模

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── README.md
├── PROJECT.md                  ← 本文档
├── config/                     # 示例配置（复制自上游 release/config）
│   ├── config.yml.example
│   ├── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
│   └── geoip.dat / geosite.dat
├── src/
│   ├── main.rs                 # CLI、日志、热重载循环
│   ├── lib.rs                  # 模块导出
│   ├── config.rs               # 配置模型、大小写不敏感 + 弱类型解析、默认值
│   ├── runtime.rs              # App：启动/关闭/节点变化重载/访问事件分发
│   ├── subgate.rs              # SubGate 授权/日志/黑名单
│   ├── api/                    # 面板 API 客户端
│   │   ├── mod.rs              # 模型、Api trait、错误、HTTP 工具、serde 辅助
│   │   ├── sspanel.rs / v2board.rs / pmpanel.rs / proxypanel.rs
│   │   └── v2raysocks.rs / gov2panel.rs / bunpanel.rs
│   ├── xray/
│   │   ├── proto.rs            # prost 消息定义（Xray-core v1.8.20）
│   │   ├── grpc.rs             # tonic 客户端（AlterInbound/GetStats/RestartLogger）
│   │   ├── user.rs             # 用户/账号构建、cipher 映射、SS2022 密钥处理
│   │   ├── inbound.rs          # 入站 JSON 构建（协议/传输/TLS/REALITY/fallback）
│   │   ├── outbound.rs         # freedom 出站构建
│   │   ├── config_gen.rs       # 完整 config.json 生成
│   │   └── mod.rs              # XrayInstance 进程管理
│   ├── service/
│   │   ├── mod.rs
│   │   └── controller.rs       # 节点/用户/证书监控与上报
│   ├── common/
│   │   ├── mod.rs
│   │   ├── accesslog.rs        # 访问日志解析 + tail
│   │   ├── limiter.rs          # 在线 IP/设备限制/令牌桶
│   │   ├── redis_mini.rs       # 最小 RESP2 Redis 客户端
│   │   ├── rule.rs             # 审计规则管理
│   │   └── serverstatus.rs     # 系统状态采样
│   └── cert/
│       ├── mod.rs              # CertManager（ensure_cert / renew_cert / needs_renewal）
│       ├── acme.rs             # ACME v2（ES256 JWS、订单、HTTP-01、轮询）
│       ├── dns.rs              # DNS-01：cloudflare / alidns / exec hook
│       └── der.rs              # 最小 DER 编码器 + PKCS#10 CSR 构建
└── tests/
    ├── grpc_roundtrip.rs       # h2 模拟 gRPC 服务端 + XrayClient 往返
    └── runtime_smoke.rs        # 模拟 SSpanel 面板 + fake-xray 全链路冒烟（test-utils）
```

### 源文件行数明细

| 文件 | 行数 | 文件 | 行数 |
| --- | ---: | --- | ---: |
| `src/config.rs` | 1008 | `src/api/sspanel.rs` | 852 |
| `src/common/limiter.rs` | 557 | `src/api/v2board.rs` | 551 |
| `src/cert/acme.rs` | 543 | `src/service/controller.rs` | 537 |
| `src/api/proxypanel.rs` | 452 | `src/xray/inbound.rs` | 425 |
| `src/api/mod.rs` | 391 | `src/api/bunpanel.rs` | 385 |
| `src/subgate.rs` | 375 | `src/api/v2raysocks.rs` | 371 |
| `src/api/gov2panel.rs` | 356 | `src/cert/dns.rs` | 341 |
| `src/runtime.rs` | 328 | `src/api/pmpanel.rs` | 324 |
| `src/xray/user.rs` | 266 | `src/xray/config_gen.rs` | 241 |
| `src/common/accesslog.rs` | 239 | `src/cert/mod.rs` | 223 |
| `src/main.rs` | 189 | `src/common/redis_mini.rs` | 181 |
| `src/cert/der.rs` | 164 | `src/bin/fake_xray.rs` | 163 |
| `src/xray/proto.rs` | 154 | `src/xray/mod.rs` | 132 |
| `src/xray/grpc.rs` | 130 | `src/common/rule.rs` | 108 |
| `src/common/serverstatus.rs` | 65 | `src/xray/outbound.rs` | 60 |
| `src/lib.rs` | 8 | `src/common/mod.rs` | 5 |
| `src/service/mod.rs` | 1 | `tests/runtime_smoke.rs` | 231 |
| `tests/grpc_roundtrip.rs` | 149 | **合计** | **10,505** |

---

## 5. 模块详解

### 5.1 配置层 `config.rs`

- **大小写不敏感**：Go 版用 viper + mapstructure，YAML 键不区分大小写。Rust 版先 `normalize_keys()` 递归把所有 mapping 的 key 转小写，再反序列化到字段名全小写（`#[serde(rename = "...")]`）的 Raw 结构体。
- **弱类型标量**：viper 默认 `WeaklyTypedInput: true`，数字/布尔可转字符串、字符串可转数字/布尔。实现了 `de_opt_string / de_opt_bool / de_opt_u64 / de_opt_i64 / de_opt_f64 / de_string_map / de_bool_default` 并标注在所有 Raw 字段上。例如示例配置里的 `Dest: 80`（整数）会正确变为 `"80"`，`Enable: False`、`NodeID: "41"`、`ApiKey: 123` 均可解析。
- **默认值合并**：
  - `LogConfig` 默认 `Level = "none"`；
  - `ConnectionConfig` 默认 `handshake=4, connIdle=30, uplinkOnly=2, downlinkOnly=4, bufferSize=64`，按字段覆盖；
  - `ControllerConfig` 默认 `ListenIP=0.0.0.0, SendIP=0.0.0.0, UpdatePeriodic=60, DNSType=AsIs`，以及证书/REALITY/fallback/自动限速/全局设备限制的解析与默认值；
  - `GlobalDeviceLimitConfig` 默认 `redisNetwork=tcp, timeout=5, expiry=60`；
  - `ApiConfig`：`ApiHost` 去除尾部 `/`，`Timeout=0` 表示使用 5 秒。
- 主要类型：`RawPanelConfig`、`PanelConfig`（解析后）、`ResolvedNodeConfig { panel_type, api_config, controller_config }`、`ConfigError`。`PanelConfig::resolve_path` 把相对路径解析到配置目录。

### 5.2 面板 API 层 `api/`

#### 公共部分（`api/mod.rs`）

- 数据模型：`NodeInfo`（40+ 字段，完整对应 Go `api.NodeInfo`，支持 `PartialEq` 用于节点变化比较）、`UserInfo`（`Eq + Hash`，用于用户集合 diff 与自动限速 map key）、`OnlineUser`、`UserTraffic`、`NodeStatus`、`ClientInfo`、`RealityConfig`、`NameServerConfig`、`DetectRule`（含已编译 `Regex`，`PartialEq` 比较 id+pattern）、`DetectResult { uid, rule_id }`。
- `Api` trait（`async_trait`）：`get_node_info / get_user_list / report_node_status / report_node_online_users / report_user_traffic / get_node_rule / report_illegal / describe / debug`。
- 错误：`ApiError::NotModified(&'static str)`（对应 `users not modified` / `node not modified` / `rules not modified`）与 `ApiError::Other(String)`。
- HTTP 工具 `Http`：超时（默认 5 秒）、传输错误最多重试 3 次（150ms 递增退避）、`header_etag` / `store_etag`。
- `read_local_rule_list(path)`：逐行编译正则，id=-1，非法正则记录错误并跳过。
- `build_api(panel_type, cfg)`：按 `PanelType` 构造对应客户端（大小写敏感，与 Go switch 一致）。
- serde 辅助：`json_u64/json_i64/json_f64/json_str/json_bool` 及对应 `de_*` 反序列化函数，容忍面板把数字写成字符串等松散格式。

#### 各面板客户端

| 面板 | 关键实现点 |
| --- | --- |
| **SSpanel** (`sspanel.rs`) | 查询参数 `key` + `muKey`。`GetNodeInfo`：`GET /mod_mu/nodes/{id}/info`，ETag `node`；记录 `version`；`DisableCustomConfig` 或 `compare_version(version,"2021.11") == -1` 走旧 `server` 字符串解析（V2ray/Trojan/Shadowsocks/Shadowsocks-Plugin），否则解析 `custom_config`（`offset_port_node`、`host`、`method`、`network`、`security`、`path`、`enable_vless`、`flow`、`servicename`、`header`、`enable_reality`、`reality-opts`）。Trojan 用 3 条正则提取端口/偏移端口/host。`GetUserList`：ETag `users`；按 `alive_ip` 与 `LastReportOnline` 修正设备数（`local = deviceLimit - aliveIp + lastOnline`）。`ReportNodeStatus` 仅在 `version < 2023.2` 时 POST 负载（`load` 为 `cpu/100 mem/100 disk/100` 两位小数）。`ReportNodeOnlineUsers` 统计每用户 IP 数并更新 `LastReportOnline`。`GetNodeRule`：`/mod_mu/func/detect_rules`，ETag `rules`。`ReportIllegal`：`/mod_mu/users/detectlog`。 |
| **NewV2board / V2board** (`v2board.rs`) | 参数 `node_id/node_type/token`；`node_type` 在 `V2ray+EnableVless` 时为 `vless`，否则小写。`GET /api/v1/server/UniProxy/config`（ETag `node`），解析 `serverConfig`：`server_port`（字符串或数字）、`network`、`networkSettings`（camelCase）与 `network_settings`（snake_case，VLESS 使用）、`tls_settings`（`dest/server_name/private_key/short_id/xver/server_port`）、`tls`（0 无 / 1 TLS / 2 REALITY）、`obfs/obfs_settings/server_key`、`routes`。`GetUserList`：`GET /api/v1/server/UniProxy/user`，email 为 `{uuid}@v2board.user`，Shadowsocks 时 `passwd=uuid`。`ReportUserTraffic`：POST `/api/v1/server/UniProxy/push`，body 为 `{uid: [up, down]}` 映射。`GetNodeRule` 取 `routes` 中 `action=block` 的 `match` 以 `|` 连接，另 `action=dns` 生成 `NameServerConfig`。状态/在线/非法上报为空操作。 |
| **PMPanel** (`pmpanel.rs`) | 请求头 `key`。`nodeType` 映射 `ss/v2ray/trojan`。`GET /api/node`、`GET /api/users?all=true`、`POST /api/online`、`POST /api/traffic`、`GET /api/rules`。响应 `{ret, data}`，`ret==200` 成功。`PostData` 保留 `users/onlines` 双字段（含 `null`）与 Go 一致。V2ray 节点按 `network`（ws/grpc/tcp）与 `security` 解析；Trojan `grpc` 布尔；`ParseUserListResponse` 中 `uuid=passwd`。 |
| **Proxypanel** (`proxypanel.rs`) | 请求头 `key` + `timestamp`。路径按协议类型 `v2ray/trojan/ss` 分派：`/api/{kind}/v1/node/{id}`、`userList`、`nodeStatus`、`nodeOnline`、`userTraffic`、`nodeRule`、`trigger`。响应 `status=="success"` 成功。`device_limit` 用 `AtomicI64` 在节点解析时吸收面板 `client_limit`。`nodeRule` 仅 `mode=="reject"` 且 `type=="reg"` 生效。`ReportIllegal` 逐条 POST `trigger`（`reason` 固定字符串）。 |
| **V2RaySocks** (`v2raysocks.rs`) | 直接请求 `ApiHost` 根路径，查询参数 `node_id/token/act/nodetype`。`act=config` 解析 `inbounds[0]`：Trojan 取 `tlsSettings.serverName`；SS 取 `settings.method`，2022 方法额外取 `server_key=settings.password`；V2ray 取 `streamSettings.network/wsSettings/grpcSettings/tcpSettings.header/security`（`reality` → VLESS+REALITY+`realitySettings`）。`act=user` 按 `shadowsocks_user/trojan_user/v2ray_user` 解析。`act=submit` 上报 `[{user_id,u,d}]`。规则取 config 响应 `routing.rules[1].domain` 并去掉 `regexp:` 前缀。 |
| **GoV2Panel** (`gov2panel.rs`) | 参数 `node_id/node_type/token`。`/api/server/config`（ETag）、`/api/server/user`、`/api/server/push`。节点字段 `port/scy/net/type/host/path/tls/sni/alpn/encryption/obfs/obfs_settings/server_key/routes/header`；`tls=="tls"` 启用 TLS；`obfs=="http"` 构造 `{"type":"http","request":{"path":...}}`。用户 email `{uuid}@gov2panel.user`。流量上报 body 按 Go 结构体字段名 `UID/Email/Upload/Download` 序列化。规则取 `routes` 中 `action=block`。 |
| **BunPanel** (`bunpanel.rs`) | 参数 `serverId/nodeType/token`。`GET /v2/server/{id}/get`（ETag）、`GET /v2/user/get`、`POST /v2/user/online/create`、`POST /v2/user/data-usage/create`。响应 `{statusCode, datas}`，`statusCode==200` 成功。节点解析 `serverPort/network/method/security/flow/wsSettings/realitySettings/grpcSettings/tcpSettings`（`security=reality` → VLESS+REALITY；Trojan 强制 TLS+tcp）。用户 email `{uuid}@bunpanel.user`，实现 `onlineIp` 设备数修正。规则仅本地 rulelist。 |

### 5.3 Xray 配置生成

#### `xray/inbound.rs` — `build_inbound(config, node, tag, cert_files)`

- 监听地址：`Shadowsocks-Plugin` 强制 `127.0.0.1`；否则 `ListenIP`（非空时）。
- sniffing：`enabled = !DisableSniffing`，`destOverride = ["http","tls","quic","fakedns"]`。
- 协议与 settings：
  - `V2ray/Vmess/Vless`：`EnableVless || (NodeType=="Vless" && NodeType!="Vmess")` → `vless`，`{"decryption":"none"}` + 可选 `fallbacks`；否则 `vmess` `{}`。
  - `Trojan`：`{"clients":[], "fallbacks"?: [...]}`。
  - `Shadowsocks/Shadowsocks-Plugin`：`method` 小写；`network="tcp,udp"`；`ivCheck=!DisableIVCheck`。SS2022 方法（`2022-blake3-aes-128-gcm/256-gcm/chacha20-poly1305`）：`password=server_key`，`clients=[{method:"",password:base64(random32),level:0,email:""}]`（多用户模式）；经典 SS：`password=random hex(32字节)`（避免默认单用户可用），`level=0,email=""`。
  - `dokodemo-door`：`{"address":"v1.mux.cool","network":["tcp","udp"]}`。
- `streamSettings`：
  - `transport_protocol_build`：`tcp→tcp, kcp/mkcp→mkcp, ws/websocket→websocket, h2/http→http, ds/domainsocket→domainsocket, quic→quic, grpc/gun→grpc, httpupgrade, splithttp`，未知报错。
  - tcp → `tcpSettings{acceptProxyProtocol, header?}`；websocket → `wsSettings{acceptProxyProtocol, host, path, headers:{"Host":host}}`；http → `httpSettings{host:[host], path, method, headers?}`；grpc → `grpcSettings{serviceName, authority}`；quic → `quicSettings{header?, security, key}`；httpupgrade → `httpupgradeSettings{headers, path, host, acceptProxyProtocol}`；splithttp → `splithttpSettings{path, host}`。
  - REALITY 判定：`DisableLocalREALITYConfig && node.reality_config && node.enable_reality` 用面板配置；否则 `EnableREALITY && REALITYConfigs` 用本地配置；写 `security:"reality"` 与 `realitySettings{show,dest,xver,serverNames,privateKey,minClientVer,maxClientVer,maxTimeDiff,shortIds}`。
  - 否则 `node.enable_tls && cert_mode != "none"` → `security:"tls"`，`tlsSettings{rejectUnknownSni, certificates:[{certificateFile,keyFile,ocspStapling:3600}]}`。
  - `network ∉ {tcp, websocket} && EnableProxyProtocol` → `sockopt{acceptProxyProtocol:true}`。
- fallback：`dest` 必填；输出 `{name:SNI, alpn, path, dest: <字符串>, xver}`（与 Go 的 `json.RawMessage` 序列化为 JSON 字符串一致）；`FallBackConfigs` 为空时报错。

#### `xray/outbound.rs` — `build_outbound`

`freedom` 出站，`tag` 同入站，`sendThrough = SendIP`，`settings.domainStrategy`：`EnableDNS` 时取 `DNSType`（空则 `UseIP`），否则 `Asis`；`dokodemo-door` 额外 `redirect = "127.0.0.1:{port-1}"`。

#### `xray/user.rs`

- `SS2022_METHODS`、`is_ss2022`、`cipher_from_string`（枚举值与 Xray-core 1.8.20 一致：`AES_128_GCM=5, AES_256_GCM=6, CHACHA20_POLY1305=7, XCHACHA20_POLY1305=8, NONE=9`）。
- `build_user_tag(tag,user) = "{tag}|{email}|{uid}"`。
- `check_shadowsocks_password`：面板类型含 `V2board` 时按方法截断 16/32 字符后做标准 Base64（对应 Go 逻辑）；其他面板原样返回。
- `build_users(panel_type, node, users, tag)`：按节点类型生成 `proto::User`，账号 TypedMessage：
  - `vmess.Account{id}`、`vless.Account{id, flow, encryption:""}`、`trojan.Account{password}`、
  - `shadowsocks.Account{password, cipher_type, iv_check:false}`、`shadowsocks_2022.User{key, email, level:0}`。
  - SS-Plugin：SS2022 → 2022 User；否则仅 AEAD 密码（5..=8）生成 `shadowsocks.Account`，其余跳过并告警。

#### `xray/config_gen.rs` — `build_config(panel, specs, api_port, access_log)`

生成完整 JSON：

- `log`: `{loglevel: Log.Level, access: access_log, error: ErrorPath 或 ""}`
- `api`: `{tag:"api", services:["HandlerService","StatsService","LoggerService"]}`
- `stats`: `{}`
- `policy.levels."0"`: `handshake, connIdle, uplinkOnly, downlinkOnly, bufferSize, statsUserUplink:true, statsUserDownlink:true`
- `dns`: 若配置 `DnsConfigPath` 则原样读入
- `inbounds`: `api` dokodemo-door 入站（`127.0.0.1:api_port`）+ 各节点入站（SS-Plugin 生成两个：`tag` 的 SS 入站 + `dokodemo-door_{tag}+1` 的 dokodemo 入站）+ `custom_inbound.json` 数组
- `outbounds`: 各节点 freedom 出站（顺序在前，作为默认出站）+ `custom_outbound.json` 数组
- `routing`: `{domainStrategy?...}` + 首条 `{"type":"field","inboundTag":["api"],"outboundTag":"api"}` + `route.json` 原有 rules

### 5.4 gRPC 协议与客户端

#### `xray/proto.rs`

按 Xray-core **v1.8.20** proto 手写 `prost::Message` 结构体（无需 protoc / build.rs）：

| 消息 | 字段 |
| --- | --- |
| `TypedMessage` | `type=1(string)`, `value=2(bytes)` |
| `User` | `level=1(u32)`, `email=2(string)`, `account=3(TypedMessage)` |
| `AddUserOperation` | `user=1(User)` |
| `RemoveUserOperation` | `email=1(string)` |
| `AlterInboundRequest` | `tag=1(string)`, `operation=2(TypedMessage)` |
| `AlterInboundResponse` | 空 |
| `GetStatsRequest` | `name=1(string)`, `reset=2(bool)` |
| `Stat` / `GetStatsResponse` | `name=1, value=2(int64)` / `stat=1(Stat)` |
| `RestartLoggerRequest/Response` | 空 |
| `VmessAccount` | `id=1` |
| `VlessAccount` | `id=1, flow=2, encryption=3` |
| `TrojanAccount` | `password=1` |
| `ShadowsocksAccount` | `password=1, cipher_type=2(int32), iv_check=3(bool)` |
| `Shadowsocks2022User` | `key=1, email=2, level=3(int32)` |

TypedMessage 类型 URL 常量：`xray.app.proxyman.command.AddUserOperation`、`xray.app.proxyman.command.RemoveUserOperation`、`xray.proxy.vmess.Account`、`xray.proxy.vless.Account`、`xray.proxy.trojan.Account`、`xray.proxy.shadowsocks.Account`、`xray.proxy.shadowsocks_2022.User`。

> 说明：v1.8.20 的 `HandlerService` 没有独立 `AddUser/RemoveUser` RPC，因此统一走 `AlterInbound(tag, TypedMessage{AddUserOperation|RemoveUserOperation})`，与 Go 版进程内调用 `UserManager.AddUser/RemoveUser` 等价。

#### `xray/grpc.rs` — `XrayClient`

- 基于 `tonic` + `ProstCodec` 的手写 unary 调用（`Grpc::new(channel)` → `ready()` → `unary(Request, PathAndQuery, codec)`），`connect_lazy()` 支持 xray 重启后自动重连。
- 方法：
  - `add_user(inbound_tag, User)` → `AlterInbound` + `AddUserOperation`；
  - `remove_user(inbound_tag, email)` → `AlterInbound` + `RemoveUserOperation`；
  - `get_stat(name, reset)` → `GetStats`，`NotFound`（计数器尚未创建）返回 `Ok(0)`；
  - `restart_logger()`；
  - `is_ready()`：探测 `GetStats("__xrayr_probe__")`，`Unavailable/DeadlineExceeded` 以外均视为就绪。

### 5.5 xray 进程管理

`XrayInstance { bin, config_path, work_dir, api_port, access_log, client, child }`

- `start(config)`：先 `stop()` 旧进程 → 写 `<配置目录>/config.json`（pretty JSON）→ `Command::new(bin).arg("run").arg("-c").arg(config_path)`，设置 `XRAY_LOCATION_ASSET`/`XRAY_LOCATION_CONFIG` 为配置目录，`kill_on_drop(true)`，stdout/stderr 继承 → 200ms 轮询 `is_ready()`，同时 `try_wait()` 检测提前退出；15 秒超时报错。
- `stop()`：`start_kill` + 最多等 5 秒。
- `is_running()`：`try_wait`。
- 二进制解析（`main.rs`）：`--xray` > `XRAY_BIN` > `xray`/`xray.exe`（PATH）。

### 5.6 访问日志 `common/accesslog.rs`

- `AccessEvent { ts, src_ip, src_port, dest, dest_host, dest_port, inbound_tag, outbound_tag, email, raw }`。
- `parse_access_line(line)`：
  - 仅处理含 `accepted` 的行（`rejected` 等忽略）；
  - 源地址为 `accepted` 前一个 token（可带 `tcp:`/`udp:` 前缀，支持 `[IPv6]:port`）；
  - 目标为 `accepted` 后一个 token，规整为 `tcp|udp:host:port`（与 Go `net.Destination.String()` 一致）；
  - `[...]` 内为 detour：支持 `" >> "`（默认）、`" -> "`（路由）、`" ==> "`（强制）三种分隔，拆出入站/出站 tag；
  - `email:` 后的 token 为完整用户标识 `tag|email|uid`；
  - 入站 tag 为空则丢弃。
- `run_tailer(path, tx, shutdown)`：200ms 轮询；首次看到文件时定位到文件末尾（xray 启动即创建日志文件，因此新会话从 0 开始读）；检测到文件长度变小视为截断/轮转并从头读；按行切分（保留半行缓冲）后广播 `AccessEvent`。

### 5.7 限速与设备限制

`common/limiter.rs`：

- `UserLimit { uid, speed_limit, device_limit }`，按 `"{tag}|{email}|{uid}"` 建立索引（与 xray email 相同）。
- `TokenBucket`：容量=速率（字节/秒），`try_consume(bytes)` 惰性补充令牌；`set_rate` 保留剩余令牌并截断到新速率上限。
- `InboundInfo`：`node_speed_limit`、`users`、`buckets`、`online_ips`（`email → ip → {uid,last_seen}`）、可选 `GlobalLimit`。
- `determine_rate(node_limit, user_limit)`（与 Go 逐分支一致）：
  - 任一为 0 → 取非零的较大者，都 0 则 0；
  - 都非 0 → 取较小者。
- `Limiter`：
  - `add_inbound_limiter(tag, node_speed_limit, users, global_cfg)`、`update_inbound_limiter`、`delete_inbound_limiter`；
  - `on_access(&AccessEvent)`：记录/刷新在线 IP，窗口内 IP 数达到 `device_limit` 的新 IP 被判定超限（日志 `Devices reach the limit`）；随后检查全局设备限制；返回 `AccessDecision { rejected, speed_limited }`；
  - `get_online_device(tag)`：返回窗口内在线 `{uid, ip}`，清理过期条目与离线用户的限速桶；
  - `get_user_bucket(tag, email, ip)`：本地判定 + 桶查找。
- 在线窗口：`max(所有节点 UpdatePeriodic) × 2` 秒（最少 60 秒），由 `App::start` 传入。
- `GlobalLimit`：本地带过期时间 map + Redis（`GET`/`SETEX`）链式缓存；key 为 `email.replacen(tag, device_limit, 1)`；value 为 `{"ip": uid}` JSON；新设备超过 `device_limit` 拒绝；Redis 不可用退化为本地缓存并记录错误。

`common/redis_mini.rs`：RESP2 编码、`Simple/Error/Int/Bulk/Array` 解析、`AUTH [user] pass`、`SELECT db`、超时包装，支持 TCP 与 Unix socket（Unix 仅在 `cfg(unix)` 下编译）。

### 5.8 审计规则

`common/rule.rs` — `RuleManager { rules: HashMap<tag, Vec<DetectRule>>, results: HashMap<tag, HashSet<DetectResult>> }`：

- `update_rule(tag, rules)`：内容变化才替换；
- `detect(tag, destination, email)`：取第一条命中的规则 id，从 email 末段解析 uid，写入 `(uid, rule_id)` 集合，返回 `true`；
- `get_detect_result(tag)`：`remove` 取出并清空（对应 Go `LoadAndDelete`）。

### 5.9 系统状态

`common/serverstatus.rs`：全局单例 `sysinfo::System`，`refresh_cpu` + `refresh_memory`，`global_cpu_info().cpu_usage()`；内存使用率 `used/total`；磁盘聚合所有挂载点 `(total-available)/total`；`System::uptime()`。返回 `SystemInfo { cpu, mem, disk, uptime }`（百分比 0..=100）。

### 5.10 证书与 ACME `cert/`

#### `cert/mod.rs` — `CertManager`

- 目录：`<配置目录>/cert/accounts/<email>.json`、`cert/certificates/<domain>.crt|.key|.json`。
- `ensure_cert(cfg)`：
  - `file`：要求 `CertFile/KeyFile` 非空，相对路径按配置目录解析；
  - `http` / `dns` / `tls`：已有证书直接返回绝对路径；否则 `obtain()`；
  - `tls` → 明确报错 `CertMode 'tls' (TLS-ALPN-01) is not supported by this build...`；
  - `none` / 其他 → 报错。
- `obtain(cfg)`：先确定 challenge 类型（避免 tls 模式发起网络请求），再 `AcmeAccount::load_or_create` → `acme::obtain_certificate` → 写 `.crt`/`.key`（Unix 下 key 0600）与元数据 `.json`。
- `renew_cert(cfg)`：证书不存在则直接签发；否则解析 `notAfter`，`needs_renewal(pem, 30)`（剩余 ≤ 30 天或无法解析）时重新签发覆盖，返回 `(cert, key, renewed)`。
- `cert_not_after(pem)` 用 `x509-parser` 解析；`renew_check_interval = UpdatePeriodic × 60`。

#### `cert/acme.rs`

- 目录地址：`ACME_DIRECTORY_URL` 或 Let's Encrypt 生产 `https://acme-v02.api.letsencrypt.org/directory`。
- 账户：P-256 密钥（PKCS#8 Base64 存 `accounts/<email>.json`，含 `kid`、`directory_url`、`email`）；`newAccount`（`termsOfServiceAgreed:true`，可选 `mailto:` 联系方式），`Location` 作为 `kid`。
- JWS ES256：protected `{alg, nonce, url, jwk|kid}`；JWK 为 `{crv:"P-256",kty:"EC",x,y}`；thumbprint = `b64url(SHA256(规范 JWK JSON))`；签名 `r||s` 固定 64 字节 Base64URL 无填充；`Replay-Nonce` 缓存复用。
- 订单流程 `obtain_certificate(account, domain, solver)`：
  1. `newOrder`（`identifiers:[{type:"dns",value:domain}]`），取 `Location` 为订单 URL；
  2. 遍历 `authorizations`：已 `valid` 跳过；选 `http-01` 或 `dns-01` 挑战；
     - **HTTP-01**：启动临时 TCP HTTP 服务（`ACME_HTTP_BIND`，默认 `0.0.0.0:80`），响应 `/.well-known/acme-challenge/<token>` 为 `keyAuthorization = token + "." + thumbprint`；通知挑战 `{}`；2 秒间隔轮询授权直到 `valid`（90 秒超时）；结束关闭服务；
     - **DNS-01**：`digest = b64url(SHA256(keyAuthorization))`，`fqdn = _acme-challenge.<domain>`，调用 `dns::present`，DoH（`cloudflare-dns.com/dns-query`，`Accept: application/dns-json`）每 3 秒确认 TXT 生效（最多 90 秒，DoH 不可达告警后继续），通知挑战并轮询授权（120 秒），结束后 `dns::cleanup`；
  3. 生成新的 P-256 证书密钥与 CSR（`der::build_csr_der`），`finalize` 提交 `{"csr": b64url(DER)}`；
  4. 轮询订单直到 `valid` 并取 `certificate` URL（`invalid` 报错）；
  5. POST-as-GET 下载 PEM 证书链；私钥编码为 PKCS#8 PEM（`-----BEGIN PRIVATE KEY-----`）。

#### `cert/der.rs`

- `tlv / sequence / set / oid / utf8_string / octet_string / bit_string` 最小 DER 编码。
- `build_csr_der(secret, domain)` 生成 PKCS#10 CertificationRequest：
  - `CertificationRequestInfo = SEQ { version(0), subject(CN=domain), SubjectPublicKeyInfo(id-ecPublicKey + prime256v1 + 未压缩点), [0] attributes(extensionRequest → SET { SEQ { Extension(subjectAltName, dNSName=domain) } }) }`
  - 签名算法 `ecdsa-with-SHA256`，签名为 DER `SEQUENCE{r,s}`，外层 `BIT STRING`。

#### `cert/dns.rs`

| Provider | 凭证（DNSEnv 大小写不敏感，其次进程环境变量） | 行为 |
| --- | --- | --- |
| `exec` / `manual` / `hook` | `DNS_HOOK` | Windows `cmd /C`，其他 `sh -c`，执行 `<hook> present <fqdn> <value>` 与 `cleanup` |
| `cloudflare` | `CLOUDFLARE_DNS_API_TOKEN` / `CF_API_TOKEN` / `CLOUDFLARE_API_TOKEN` | 逐级后缀查 zone `GET /client/v4/zones?name=`；创建 TXT `POST /zones/{id}/dns_records`；cleanup 删除记录；token 格式 `zone_id|record_id` |
| `alidns` / `aliyun` | `ALICLOUD_ACCESS_KEY`（或 `_ID`）+ `ALICLOUD_SECRET_KEY` | RPC 风格 `https://alidns.aliyuncs.com/`，HMAC-SHA1 签名（RFC3986 编码、UTC 时间戳 `YYYY-MM-DDTHH:MM:SSZ`）；`DescribeDomainRecords` 找 zone、`AddDomainRecord` 建 TXT、`DeleteDomainRecord` 清理；token 为 `RecordId` |

### 5.11 SubGate `subgate.rs`

> 上游 zip 中 `subgate/` 目录缺失（`cmd/root.go` 与 `panel/config.go` 有引用但无源码），本模块按配置注释与调用语义兼容重写。

- `SubGate::start(cfg, config_dir)`：
  - `Token` 去空格后必填且长度 ≥ 8，否则返回 `SubGate startup failed: ...`（`App::start` 直接失败）；
  - `token_hash = SHA256(token)`；`machine_id = SHA256(hostname-os-arch)` 前 16 位；
  - 状态文件 `DataPath`（默认 `<配置目录>/subgate.json`）：若已存在且 `token_hash` 或 `machine_id` 不符 → 启动失败；
  - 黑名单：状态文件 `blacklist` 为空时读取 `SUBSCRIBE_BLACKLIST`（逗号分隔正则）；
  - 创建 `UserLogPath`（默认 `<配置目录>/subgate/`）与状态目录，写入授权状态并 flush。
- 后台 worker（`tokio::spawn`）：
  - 收到事件 → 追加 JSON 行到 `UserLogPath/<sanitized_email>.log`：`{ts, src_ip, dest, email, blacklisted}`；
  - `total_events += 1`；命中黑名单时累加 `hits[email] = {count, last_ts, last_dest}` 并置脏、告警日志；
  - 每 5 秒 flush 一次（仅脏时），停止/`Drop` 时再 flush。
- `hook()` / `emit(src_ip, dest, email)`：由 `runtime::App::handle_access_event` 对每个带 email 的 `accepted` 事件调用。
- `snapshot()` 返回当前状态；`stop()` 发送停止信号、中止任务并 flush。

### 5.12 控制器 `service/controller.rs`

- `Controller { panel_type, api: Arc<dyn Api>, config, client_info, node_info: RwLock<NodeInfo>, tag: RwLock<String>, users: RwLock<Vec<UserInfo>>, started_at, auto_limit: Mutex<AutoLimitState>, last_cert_check }`。
- `node_tag(node, cfg) = "{NodeType}_{ListenIP}_{Port}"`。
- `node_needs_cert(cfg, node)`：`enable_tls` 且未被 REALITY 覆盖且 `cert_mode != none`。
- `initialize()`：拉节点与用户，记录日志（`host/type/id/tag/users`）。
- `add_all_users(client)`：`build_users` 后逐个 gRPC `add_user`，失败仅告警并计数。
- `monitor()`：延迟检查后依次 `node_monitor` / `user_monitor` / `cert_monitor`。
- `node_monitor()`：见"一次监控周期"；`sync_rules()` 在 `DisableGetRule=false` 时每次拉取规则并 `update_rule`（`NotModified` 忽略）。
- `user_monitor()`：
  - `ReportNodeStatus`；
  - 自动限速释放：`limited_users` 中 `now > end` 的用户恢复原 `speed_limit` 并 `update_inbound_limiter`；
  - 流量采集：对每个用户读取 up/down（失败按 0）；`up>0 || down>0` 时：
    - 阈值 `auto_limit × 1_000_000 × UpdatePeriodic / 8`（Mbps→字节/周期）；
    - 超速且未在限制表中：`WarnTimes==0` 立即 `limit_user`，否则累计警告，超过 `WarnTimes` 才 `limit_user` 并清除警告；未超速清除警告；
    - 加入 `traffic` 与待清零 tag 列表；无流量用户清除警告；
  - `limit_user`：记录 `LimitInfo { end = now + LimitDuration×60, current_speed_limit = LimitSpeed, origin_speed_limit }`，日志 `Limit User: ...`，生成 `speed_limit = LimitSpeed×1_000_000/8` 的用户副本加入更新列表；
  - `update_inbound_limiter(limit_updates)`；
  - 上报流量（`DisableUploadTraffic=false` 时）；**上报成功后**才对有流量的用户执行 `get_stat(name, true)` 清零；失败不清零；
  - 在线设备上报（`get_online_device` 非空时）；日志 `Report N online users`；
  - 非法行为上报（`get_detect_result` 非空时）；日志 `Report N illegal behaviors`。
- `cert_monitor()`：`enable_tls && !EnableREALITY` 且 `cert_mode ∈ {dns,http,tls}`，每 `UpdatePeriodic×60` 秒（最少 60 秒）调用 `renew_cert`。
- `compare_user_list(old, new)`：按完整 `UserInfo` 做集合差，保持原顺序（速度等字段变化视为删+增，与 Go 一致）。
- 辅助：`unix_now()`、`format_ts()`（`MM-DD HH:MM:SS` UTC）。

### 5.13 运行时编排 `runtime.rs`

- `App { config, config_dir, xray_bin, cert_manager, controllers, xray: tokio::Mutex<Option<XrayInstance>>, xray_client, api_port, access_log, op_lock, limiter, rules, subgate, access_tx: broadcast::Sender<AccessEvent>, shutdown_tx: watch::Sender<bool>, tasks }`。
- `App::start(config, xray_bin)`：见"启动时序"；广播通道容量 8192。
- `handle_access_event(ev)`：`limiter.on_access` → 若有 email：`rules.detect`（命中打印 `User ... access ... reject by rule`）→ `subgate.emit(src_ip, dest_host, email)`。
- `reload_with_node_change(changed, new_node, new_users)`（调用方已持 `op_lock`）：更新节点/tag/用户 → 重新 `build_node_specs`（解析证书）→ `build_config` → `instance.start` 重启 → 为所有控制器重注册用户、重建 limiter、重新拉规则。
- `shutdown()`：发停止信号 → 等 100ms → abort 所有任务 → 停 xray → 停 SubGate。
- `pick_free_port()`：绑定 `127.0.0.1:0` 取端口后释放。

### 5.14 CLI 与热重载 `main.rs`

- clap 定义：全局参数 `-c/--config`、`--xray`；子命令 `version`、`x25519 [-i/--input]`；无子命令进入运行模式。
- `x25519`：随机 32 字节或 Base64URL(no pad) 解码输入 → clamp（`[0]&=248; [31]&=127; [31]|=64`）→ `x25519-dalek` 计算公钥 → 输出 `Private key: ...` / `Public key: ...`（与 Go 版一致，已用 RFC 7748 向量校验）。
- 日志：`tracing-subscriber` + `EnvFilter` 可重载层；`Log.Level` 映射 debug/info/warning→warn/error，其他（含 `none`）保持 info（`none` 仅作用于 xray 自身日志）。
- 运行：设置 `XRAY_LOCATION_ASSET`/`XRAY_LOCATION_CONFIG` 为配置目录；`PanelConfig::load`；`App::start`；循环等待 `ctrl_c` 或每 1 秒检查配置文件 mtime 变化；距上次重载 ≥ 3 秒时执行 `app.shutdown()` → 重新加载 → `App::start`；退出时 `shutdown`。
- 缺省配置文件：`config.yml`。

---

## 6. 配置参考（config.yml）

与上游 `release/config/config.yml.example` 完全兼容（示例已随项目提供）。字段说明：

### 顶层

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `Log.Level` | string | `none` | xray 日志级别：`none/error/warning/info/debug` |
| `Log.AccessPath` | string | 空 | 访问日志路径；为空时使用 `<配置目录>/access.log` |
| `Log.ErrorPath` | string | 空 | xray 错误日志路径（空则输出到 stdout） |
| `SubGate.Enable` | bool | false | 启用 SubGate |
| `SubGate.DataPath` | string | `<配置目录>/subgate.json` | 状态文件 |
| `SubGate.UserLogPath` | string | `<配置目录>/subgate` | 每用户日志目录 |
| `SubGate.Token` | string | 空 | 授权 Token（≥8 字符，与状态文件绑定） |
| `DnsConfigPath` | string | 空 | 自定义 DNS JSON（如 `dns.json`） |
| `RouteConfigPath` | string | 空 | 自定义路由 JSON（如 `route.json`） |
| `InboundConfigPath` | string | 空 | 自定义入站 JSON 数组（如 `custom_inbound.json`） |
| `OutboundConfigPath` | string | 空 | 自定义出站 JSON 数组（如 `custom_outbound.json`） |
| `ConnectionConfig.handshake/connIdle/uplinkOnly/downlinkOnly/bufferSize` | number | 4/30/2/4/64 | 写入 xray `policy.levels."0"` |
| `Nodes[]` | list | — | 节点列表 |

### `Nodes[]`

| 字段 | 说明 |
| --- | --- |
| `PanelType` | `SSpanel` / `NewV2board` / `V2board` / `PMpanel` / `Proxypanel` / `V2RaySocks` / `GoV2Panel` / `BunPanel` |
| `ApiConfig.ApiHost` | 面板地址（末尾 `/` 自动去除） |
| `ApiConfig.ApiKey` | 密钥（各面板用法见 §7） |
| `ApiConfig.NodeID` | 节点 ID |
| `ApiConfig.NodeType` | `V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin` |
| `ApiConfig.Timeout` | 请求超时秒数（0 → 5 秒），重试 3 次 |
| `ApiConfig.EnableVless` / `VlessFlow` | 启用 VLESS 及 flow（如 `xtls-rprx-vision`） |
| `ApiConfig.SpeedLimit` | 本地限速（Mbps），>0 覆盖面板设置；换算 `×1_000_000/8` 字节/秒 |
| `ApiConfig.DeviceLimit` | 本地设备数限制，>0 覆盖面板设置 |
| `ApiConfig.RuleListPath` | 本地审计规则文件（每行一个正则，id=-1） |
| `ApiConfig.DisableCustomConfig` | SSPanel 强制走旧 `server` 字符串解析 |
| `ControllerConfig.ListenIP` / `SendIP` | 入站监听 IP / 出站 `sendThrough`（默认 `0.0.0.0`） |
| `ControllerConfig.UpdatePeriodic` | 周期任务间隔秒数（默认 60） |
| `ControllerConfig.CertConfig` | `CertMode`(`none/file/http/dns/tls`)、`CertDomain`、`CertFile`、`KeyFile`、`Provider`、`Email`、`DNSEnv`、`RejectUnknownSni` |
| `ControllerConfig.EnableDNS` / `DNSType` | freedom 出站 `domainStrategy`（`AsIs/UseIP/UseIPv4/UseIPv6`） |
| `ControllerConfig.DisableUploadTraffic` | 不上报流量（仍会清零计数器） |
| `ControllerConfig.DisableGetRule` | 不拉取面板规则 |
| `ControllerConfig.EnableProxyProtocol` | TCP/WS 写入 transport 的 `acceptProxyProtocol`，其他传输写 `sockopt` |
| `ControllerConfig.EnableFallback` / `FallBackConfigs[]` | VLESS/Trojan fallback：`SNI/Alpn/Path/Dest/ProxyProtocolVer`（`Dest` 必填） |
| `ControllerConfig.DisableIVCheck` / `DisableSniffing` | Shadowsocks `ivCheck` 取反 / 关闭 sniffing |
| `ControllerConfig.AutoSpeedLimitConfig` | `Limit`(Mbps)、`WarnTimes`、`LimitSpeed`(Mbps)、`LimitDuration`(分钟) |
| `ControllerConfig.GlobalDeviceLimitConfig` | `Enable`、`RedisNetwork`(tcp/unix)、`RedisAddr`、`RedisUsername`、`RedisPassword`、`RedisDB`、`Timeout`、`Expiry`(秒) |
| `ControllerConfig.DisableLocalREALITYConfig` | true 时优先使用面板下发的 REALITY 配置 |
| `ControllerConfig.EnableREALITY` / `REALITYConfigs` | 本地 REALITY：`Show/Dest/ProxyProtocolVer/ServerNames/PrivateKey/MinClientVer/MaxClientVer/MaxTimeDiff/ShortIds` |

---

## 7. 面板 API 端点对照表

| 面板 | 节点信息 | 用户列表 | 上报状态 | 上报在线 | 上报流量 | 规则 | 上报非法 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SSpanel | `GET /mod_mu/nodes/{id}/info` (ETag) | `GET /mod_mu/users?node_id=` (ETag) | `POST /mod_mu/nodes/{id}/info`（version<2023.2） | `POST /mod_mu/users/aliveip?node_id=` | `POST /mod_mu/users/traffic?node_id=` | `GET /mod_mu/func/detect_rules` (ETag) | `POST /mod_mu/users/detectlog?node_id=` |
| NewV2board / V2board | `GET /api/v1/server/UniProxy/config` (ETag) | `GET /api/v1/server/UniProxy/user` (ETag) | — | — | `POST /api/v1/server/UniProxy/push` | 由 config 的 `routes` 生成 | — |
| PMpanel | `GET /api/node?type=&nodeId=` | `GET /api/users?type=&nodeId=&all=true` | — | `POST /api/online` | `POST /api/traffic` | `GET /api/rules?type=&nodeId=` | — |
| Proxypanel | `GET /api/{kind}/v1/node/{id}` | `GET /api/{kind}/v1/userList/{id}` | `POST /api/{kind}/v1/nodeStatus/{id}` | `POST /api/{kind}/v1/nodeOnline/{id}` | `POST /api/{kind}/v1/userTraffic/{id}` | `GET /api/{kind}/v1/nodeRule/{id}` | `POST /api/{kind}/v1/trigger/{id}`（逐条） |
| V2RaySocks | `GET {ApiHost}?act=config&nodetype=` (ETag) | `GET {ApiHost}?act=user&nodetype=` (ETag) | `POST {ApiHost}?act=nodestatus` | `POST {ApiHost}?act=onlineusers` | `POST {ApiHost}?act=submit` | 由 config 的 `routing.rules[1].domain` 生成 | — |
| GoV2Panel | `GET /api/server/config` (ETag) | `GET /api/server/user` (ETag) | — | — | `POST /api/server/push` | 由 config 的 `routes` 生成 | — |
| BunPanel | `GET /v2/server/{id}/get` (ETag) | `GET /v2/user/get` (ETag) | — | `POST /v2/user/online/create` | `POST /v2/user/data-usage/create` | 仅本地 rulelist | — |

认证方式：SSpanel `key`+`muKey` 查询参数；V2board/GoV2Panel `node_id/node_type/token` 查询参数；V2RaySocks `node_id/token` 查询参数 + `act`；BunPanel `serverId/nodeType/token` 查询参数；PMpanel `key` 请求头；Proxypanel `key` + `timestamp` 请求头；V2RaySocks/BunPanel 根路径无前缀。

---

## 8. Xray 配置生成规则

| 项 | 规则 |
| --- | --- |
| 节点 tag | `{NodeType}_{ListenIP}_{Port}`；SS-Plugin 附加 `dokodemo-door_{tag}+1` |
| API 入站 | `tag=api, listen=127.0.0.1, port=<空闲端口>, protocol=dokodemo-door, settings.address=127.0.0.1` |
| 默认出站 | 各节点 freedom 出站按节点顺序排在 `outbounds` 最前，首条即默认出站；`custom_outbound.json` 追加在后 |
| 路由 | 首条固定 `inboundTag:["api"] → outboundTag:"api"`，其后为 `route.json` 的 `rules`，保留其 `domainStrategy` 等字段 |
| 用户 | 启动/重启后通过 gRPC 逐个注册，email 为 `{tag}|{email}|{uid}` |
| 统计计数器 | `user>>>{email}>>>traffic>>>uplink` / `downlink`（由 `policy.levels."0".statsUserUplink/Downlink=true` 产生） |
| 访问日志 | 始终写入文件（`Log.AccessPath` 或 `<配置目录>/access.log`），供 tail 使用 |

---

## 9. 构建、运行与部署

### 9.1 构建

```bash
cd xrayr-rs
cargo build --release          # 产物 target/release/xrayr(.exe)
```

- 依赖说明：`Cargo.toml` 精确锁定了 `tokio=1.40.0`、`mio=1.0.3`、`reqwest=0.12.12`、`hyper-util=0.1.10`、`native-tls=0.2.12`、`schannel=0.1.23`、`clap=4.5.23`、`tracing-subscriber=0.3.18`、`anstyle-query=1.1.0`、`anstyle-wincon=3.0.6` 等版本。原因：较新的 `windows-sys >= 0.60` / `windows-link` 使用 `raw-dylib`，在缺少 `dlltool`/`as` 的 Windows GNU 工具链上无法链接；锁定后**无需任何 C 编译器/MinGW** 即可构建（本机 Rust 1.100.1 `stable-x86_64-pc-windows-gnu` 实测通过）。
- HTTP 客户端用 `reqwest` + `native-tls`：Windows 走 schannel；Linux 构建需要 `pkg-config` 与 `libssl-dev`（Dockerfile 已处理）。
- 其他依赖：`tonic 0.12.3` + `prost 0.13.4`（gRPC）、`sysinfo 0.30`、`p256 0.13`、`x25519-dalek 2`、`x509-parser 0.16`、`hmac/sha1/sha2`、`regex`、`serde_yaml 0.9`、`base64 0.22`、`rand 0.8`、`async-trait`。

### 9.2 准备 xray-core

需要 **Xray-core v1.8.20 及以上** 的 `xray`（Windows 为 `xray.exe`）：

- 放在 `PATH`；或 `--xray /path/to/xray`；或环境变量 `XRAY_BIN`。

### 9.3 运行

```bash
cp config/config.yml.example config/config.yml
./xrayr -c config/config.yml --xray /usr/local/bin/xray
./xrayr version
./xrayr x25519            # 生成 REALITY 密钥对
./xrayr x25519 -i <base64url私钥>
```

### 9.4 环境变量

| 变量 | 作用 |
| --- | --- |
| `XRAY_BIN` | xray 二进制路径（`--xray` 优先） |
| `RUST_LOG` | 日志过滤（优先于 `Log.Level`） |
| `ACME_DIRECTORY_URL` | 覆盖 ACME 目录地址（可指向 staging 测试） |
| `ACME_HTTP_BIND` | HTTP-01 监听地址，默认 `0.0.0.0:80` |
| `DNS_HOOK` | `Provider: exec` 时执行的外部命令 |
| `SUBSCRIBE_BLACKLIST` | SubGate 黑名单正则（逗号分隔） |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | 程序自动设置为配置目录，并传给 xray 子进程 |

### 9.5 Docker

`Dockerfile` 两阶段：`rust:1.83-bookworm` 构建 → `debian:bookworm-slim` 运行，自动下载 `Xray-linux-64.zip`（`ARG XRAY_VERSION=1.8.20`），入口 `xrayr -c /etc/XrayR/config.yml`。

### 9.6 运行时生成文件

| 文件 | 位置 |
| --- | --- |
| `config.json` | `<配置目录>/config.json` |
| `access.log` | `Log.AccessPath` 或 `<配置目录>/access.log` |
| 证书/账户 | `<配置目录>/cert/accounts/<email>.json`、`cert/certificates/<domain>.crt/.key/.json` |
| SubGate | `<配置目录>/subgate.json`、`<配置目录>/subgate/<user>.log` |

---

## 10. 测试体系与验证结果

### 10.1 测试清单

| 套件 | 命令 | 结果 |
| --- | --- | --- |
| 单元测试（lib） | `cargo test` | **54 passed** |
| gRPC 往返 | `cargo test --test grpc_roundtrip` | **2 passed** |
| 全链路冒烟 | `cargo test --features test-utils --test runtime_smoke -- --nocapture` | **1 passed**（约 5 秒） |
| Release 构建 | `cargo build --release --bin xrayr` | 成功，`xrayr.exe` 约 6.3 MB |

### 10.2 单元测试覆盖

- `config`：大小写不敏感解析、默认值合并、`ConnectionConfig` 部分覆盖、弱类型标量（`Dest: 80`、`Enable: "true"`、`NodeID: "41"`、`ApiKey: 123` 等）、示例 `config.yml.example` 完整解析。
- `api::sspanel`：版本比较、旧版 V2ray `server` 字符串、Trojan 正则解析、现代 `custom_config`（含 REALITY）、用户设备数修正。
- `api::v2board`：WS+TLS 节点、VLESS+REALITY 节点、`routes` 规则生成、DNS 路由解析。
- `xray::inbound`：VMess+WS+TLS、VLESS+REALITY、Trojan fallback+gRPC、Shadowsocks 随机密码与 SS2022 clients、SS-Plugin 本地监听、dokodemo-door。
- `xray::outbound`：默认 `Asis`、`UseIPv4`、dokodemo `redirect`。
- `xray::user`：cipher 映射、V2board SS2022 密钥截断、各协议账号 TypedMessage 编解码。
- `xray::config_gen`：完整配置结构（log/api/stats/policy/inbounds/outbounds/routing）、SS-Plugin 双入站。
- `common::accesslog`：标准行、UDP+IPv6+`->` detour、`==>` detour 无 email、拒绝/垃圾行忽略。
- `common::limiter`：`determine_rate` 全分支、令牌桶消费/调速率、设备限制与在线快照、限速桶创建/更新/删除。
- `common::rule`：命中与去重、结果取出清空、规则替换。
- `common::redis_mini`：RESP 编码、bulk/nil/error 解析。
- `common::serverstatus`：采样值范围。
- `cert`：目录布局、无效证书触发续期、file 模式校验、`tls` 模式明确报错、RFC3986 编码、UTC 时间戳、alidns 签名确定性、base_domain、CSR DER 解析 + ES256 验签。
- `subgate`：Token 校验、hook 写用户日志与黑名单命中、状态持久化、换 Token 重启被拒。
- `service::controller`：用户列表 diff、节点 tag、证书需求判定、时间戳格式。

### 10.3 集成测试

- `tests/grpc_roundtrip.rs`：用 `h2` 启动最小 HTTP/2 gRPC 服务端，校验客户端发出的 `AlterInbound`（Add/RemoveUser）、`GetStats`（reset true/false）、`RestartLogger` 的路径、protobuf 解码结果与 gRPC 帧；以及无服务时 `is_ready()==false`。
- `tests/runtime_smoke.rs`（需 `--features test-utils`）：内置模拟 SSpanel HTTP 服务（实现节点/用户/流量/在线/规则/非法 6 个端点）+ `fake-xray`（实现 gRPC API、模拟流量计数器、按周期写合成访问日志）+ 真实 `App::start`。验证：
  1. 节点与用户拉取；
  2. 生成 `config.json`（入站 tag、TLS、WS path 正确）；
  3. 启动 fake-xray 并 `AddUser`；
  4. 流量上报内容 `user_id=1, u=600, d=1400` 且上报后计数清零；
  5. 访问日志解析 → 在线 IP 上报；
  6. 审计规则（本地 rulelist + 面板规则）命中 → `detectlog` 上报；
  7. SubGate 状态文件写入黑名单命中记录；
  8. 关闭时持久化状态。

### 10.4 其他已验证项

- `xrayr x25519 -i <RFC 7748 Alice 私钥 Base64URL>` 输出公钥与 RFC 7748 测试向量一致。
- `xrayr version` 输出 `XrayR 0.9.4 (A Xray backend that supports many panels) [rust]`。
- 缺失配置文件、非法私钥等错误路径返回明确错误信息。
- 全目标 `cargo check --all-targets`（含 `--features test-utils`）零警告。

---

## 11. 与 Go 版的对照及已知差异

### 11.1 模块对照

| 上游 Go | Rust | 备注 |
| --- | --- | --- |
| `main.go`、`cmd/root.go`、`cmd/version.go`、`cmd/x25519.go` | `src/main.rs` | CLI、信号退出、热重载 |
| `panel/config.go`、`panel/defaultConfig.go` | `src/config.rs` | 键大小写不敏感、弱类型标量、默认值 |
| `api/*` | `src/api/*` | 7 个面板客户端逐项移植 |
| `panel/panel.go` | `src/runtime.rs` | 编排与 xray 生命周期 |
| `service/controller/*` | `src/service/controller.rs`、`src/xray/{inbound,outbound,user,config_gen}.rs` | 控制器与配置生成 |
| `common/limiter` | `src/common/limiter.rs`、`redis_mini.rs` | 限速/设备限制 |
| `common/rule` | `src/common/rule.rs` | 审计规则 |
| `common/serverstatus` | `src/common/serverstatus.rs` | 系统状态 |
| `common/mylego` | `src/cert/*` | 自实现 ACME |
| `subgate`（缺失） | `src/subgate.rs` | 兼容重写 |
| `app/mydispatcher` | `src/common/accesslog.rs` + limiter/rule/subgate | 访问日志替代 dispatcher hook |

### 11.2 差异与限制（务必了解）

| 项 | Go 版 | Rust 版 |
| --- | --- | --- |
| xray-core | 内嵌（含定制 mydispatcher） | 外置 `xray` 进程 + 本地 gRPC |
| 节点配置变更 | 进程内 `RemoveInbound`/`AddInbound` 热切换 | 重建 `config.json` 并**重启 xray**，随后重注册所有节点用户；该次重启会断开所有节点现有连接一次 |
| 数据面按用户限速 | dispatcher `RateWriter` 直接生效 | 控制面完整实现判定、令牌桶与自动限速状态机并记账，但**不丢包不限速**；需 `tc`/`nftables` 或面板侧配合 |
| 设备超限拒绝 | dispatcher 直接中断连接 | 记录在线 IP、判定超限并告警/不计入，不主动断连 |
| 审计规则阻断 | dispatcher 直接拒绝目标并上报 | 通过访问日志匹配并 `ReportIllegal` 上报，不阻断连接（如需阻断可在 `route.json` 用 `block` 出站 + 域名规则） |
| 证书 TLS-ALPN-01（`CertMode: tls`） | lego 支持 | 未实现，返回明确错误，请改用 `http`/`dns`/`file` |
| DNS-01 Provider | lego 全量 provider | `cloudflare`、`alidns`/`aliyun`、`exec`/`manual`（`DNS_HOOK`） |
| 在线 IP 语义 | 每次上报后重置 `UserOnlineIP` | 滑动窗口（`2×UpdatePeriodic`，最少 60 秒） |
| 全局设备限制判定 | 先判 `len(ipMap) > deviceLimit` 再添加（允许 deviceLimit+1 个） | `len(ipMap) >= deviceLimit` 即拒绝新 IP（修正了 Go 的边界） |
| SubGate | 上游 zip 缺失源码 | 按配置/调用语义兼容重写（见 §5.11） |
| 节点变化检测 | `reflect.DeepEqual(NodeInfo)` | `NodeInfo: PartialEq` 字段比较，等价 |
| 依赖 | Go modules | 为兼容无 C 编译器环境精确锁定部分 crate 版本 |

---

## 12. 附录

### 12.1 关键常量速查

| 名称 | 值 |
| --- | --- |
| 版本 | `0.9.4`（`XrayR 0.9.4 (A Xray backend that supports many panels) [rust]`） |
| SS2022 方法 | `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` |
| CipherType 枚举 | UNKNOWN=0, AES_128_GCM=5, AES_256_GCM=6, CHACHA20_POLY1305=7, XCHACHA20_POLY1305=8, NONE=9 |
| gRPC 路径 | `/xray.app.proxyman.command.HandlerService/AlterInbound`、`/xray.app.stats.command.StatsService/GetStats`、`/xray.app.log.command.LoggerService/RestartLogger` |
| 流量计数器 | `user>>>{email}>>>traffic>>>uplink` / `downlink` |
| 用户 email 格式 | `{inboundTag}|{email}|{uid}` |
| 节点 tag 格式 | `{NodeType}_{ListenIP}_{Port}`；SS-Plugin 附加 `dokodemo-door_{tag}+1` |
| 证书续期阈值 | 30 天；检查周期 `UpdatePeriodic × 60` 秒 |
| 设备在线窗口 | `max(UpdatePeriodic) × 2` 秒，最少 60 秒 |
| 配置热重载 | 1 秒轮询，3 秒去抖 |
| 面板 HTTP 重试 | 3 次（150ms 递增退避），默认超时 5 秒 |

### 12.2 关键文件入口

| 目的 | 入口 |
| --- | --- |
| 启动流程 | `src/main.rs::run_app` → `src/runtime.rs::App::start` |
| 周期监控 | `src/service/controller.rs::Controller::monitor` |
| 生成 xray 配置 | `src/xray/config_gen.rs::build_config` |
| 入站构建 | `src/xray/inbound.rs::build_inbound` |
| 用户构建 | `src/xray/user.rs::build_users` |
| gRPC 调用 | `src/xray/grpc.rs::XrayClient` |
| 访问日志解析 | `src/common/accesslog.rs::parse_access_line` / `run_tailer` |
| 限速/设备限制 | `src/common/limiter.rs::Limiter::on_access` / `get_user_bucket` / `determine_rate` |
| 审计规则 | `src/common/rule.rs::RuleManager::detect` / `get_detect_result` |
| 证书签发 | `src/cert/mod.rs::CertManager::ensure_cert` / `renew_cert` |
| ACME | `src/cert/acme.rs::obtain_certificate` |
| SubGate | `src/subgate.rs::SubGate::start` / `emit` / `stop` |
| 面板客户端工厂 | `src/api/mod.rs::build_api` |

### 12.3 常用命令

```bash
cd E:\xrayr\xrayr-rs

# 构建
cargo build --release

# 全部默认测试
cargo test

# gRPC 往返测试
cargo test --test grpc_roundtrip

# 全链路冒烟（模拟面板 + fake-xray）
cargo test --features test-utils --test runtime_smoke -- --nocapture

# 运行
target\release\xrayr.exe version
target\release\xrayr.exe x25519
target\release\xrayr.exe -c config\config.yml --xray C:\path\to\xray.exe
```

---

*本文档由项目代码与测试结果直接整理生成，如后续修改代码请同步更新对应章节。*
