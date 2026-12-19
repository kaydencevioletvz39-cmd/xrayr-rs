# P1-12：默认日志级别与官方访问日志链路

状态：实现并验证；不新增依赖、CLI、服务、遥测框架，不改 P1-7 轮转、P1-17/18、G1/G2。

## 1. 问题与数据流

旧行为：`LogConfig::default().level = Some("none")`；缺少 `Log`、`Log` 无 `Level`、`Level: null` 都落到 `none`；`apply_log_level` 把 `none` 在应用侧回退为 `info`。生成的官方 xray 配置因此是：

```json
{"log":{"loglevel":"none","access":"<配置目录>/access.log","error":""}}
```

固定官方 Xray-core v1.8.20 在 `log.loglevel="none"` 时不写任何 access 行（即使配置了 access 路径）。于是下面的既有链路没有输入：

```
Log.Level ──► PanelConfig::log_level() ──► build_config() 的 log.loglevel / log.access
   │
   └──────► main::apply_log_level()（仅 XrayR 自身 tracing 过滤，不改变官方 xray 行为）

官方 xray 接受代理连接 ──► 官方 access.log ──► common/accesslog.rs run_tailer（200ms，从 EOF）
   ──► AccessEvent broadcast ──► App::handle_access_event
        ├─► plane.limiter.on_access：在线 IP/用户表、本地设备限制、全局 Redis 设备限制、
        │   访问事件驱动的令牌桶/限速状态；超限时 WARN `Devices reach the limit: ...`
        └─► resolve_bound_uid（仅当前代 limiter 已绑定伪名）─► plane.rules.detect
             ──► ERROR `User <bound alias> access <dest> reject by rule`
             ──► get_detect_result / report_illegal（controller user_monitor 周期）
        limiter.get_online_device ──► report_node_online_users（controller user_monitor 周期）
```

因此旧默认不是“只是少打日志”，而是静默停掉设备限制、在线统计/上报、访问日志驱动的审计规则检测/违规上报、访问事件限速/记账等能力。

## 2. 级别解析（公开契约）

`src/config.rs` 公开：

- `DEFAULT_LOG_LEVEL = "warning"`
- `ACCESS_LOG_DISABLED_EVENT = "xray_access_log_disabled_explicit_none"`
- `ACCESS_LOG_DISABLED_REASON = "log_level_explicit_none"`
- `access_log_disabled_by_explicit_none(&str) -> bool`
- `effective_xray_log_level(Option<&str>) -> &'static str`
- `app_log_filter_level(Option<&str>) -> &'static str`
- `warn_if_access_log_disabled(level, context)`
- `PanelConfig::log_level()`（生效的官方 xray 值）、`PanelConfig::app_log_level()`（应用过滤）、`PanelConfig::access_log_disabled_by_explicit_none()`（确定性能力门）

解析在 `PanelConfig::from_raw` 统一发生：先去除首尾空白；空/缺失/null 落 `warning`；识别到的显式值转小写规范化。`LogConfig::default().level` 现在也是 `Some("warning")`。

| 配置输入（`Log.Level` 或缺少 `Log`） | 存储/生成的 `log.loglevel` | 官方 v1.8.20 access 输出 | XrayR 应用过滤 | 显式-none 门 / WARN |
| --- | --- | --- | --- | --- |
| 未写 `Log`、`Log:`、`Log: {}` | `warning` | 有 | `warn` | false / 无 |
| 未写 `Level`、`Level: null`、`~`、`""`、空白 | `warning` | 有 | `warn` | false / 无 |
| `debug` / `info` / `warning` / `warn` / `error`（任意 ASCII 大小写、首尾空白） | `debug` / `info` / `warning` / `warn` / `error`（`warn` 保留为 `warn`） | 有（各自原级别语义不变） | `debug` / `info` / `warn` / `warn` / `error` | false / 无 |
| `none` / `NONE` / `  NoNe  ` 等 | `none`（不改写） | **无** | `info`（旧回退，保证 WARN 可见） | **true / 每次构建或回退到该快照时 WARN** |
| 未知非空值（如 `verbose`、`off`） | `warning`（安全回退） | 有 | `info`（保留旧应用回退） | false / 无 |

说明：

- 官方 v1.8.20 先前对未知非空/空串的行为就是“类 warning 回退且 access 仍输出”，新代码把该安全回退显式写为 `warning`，不再依赖未文档化行为；应用侧未知值仍按旧逻辑映射 `info`。
- 旧代码把带空白的 `" None "` 原样传给官方，官方旧实测反而输出 access；新代码按契约去空白、忽略大小写识别为显式 `none`，保留 `none` 并给出降级 WARN。
- 应用过滤仍由配置解析后的 `apply_log_level` 覆盖 `RUST_LOG` 初始值，保持旧语义；每次仍调用 `harden_transport_log_filter`，P1-16 对依赖 DEBUG/TRACE 的静默不受影响。默认 `warning -> warn` 会隐藏原先默认 `info` 下的启动 INFO，这是本契约的预期默认；显式 `info/debug` 仍可见，显式 `none` 的应用侧仍为 `info`。

### 官方 v1.8.20 直接探针（作者调查）

固定 `xray.exe` SHA-256 `c790b659ce270c8fc008e23889da8bf7776699d564cd041079faee751532ba71`；以原始 JSON 字面值直接启动官方 SOCKS inbound，各发一次真实 SOCKS 请求并读 access/error 文件。脚本：`artifacts/contract-stage/p1/p12/author/probe_official_levels.py`，原始结果同目录 `official-loglevel-probe/official-loglevel-probe-result.json`。

| 原始 `loglevel` | SOCKS 请求 | access 字节 | error 字节 | 结论 |
| --- | --- | ---: | ---: | --- |
| `"warning"` / `"warn"` / `"WARNING"` / `" warning "` | OK | 92 | 57 | 都启用 access，warning 类输出 |
| `"info"` | OK | 92 | 778 | 启用 access，info 输出增多 |
| `"debug"` | OK | 92 | 1021 | 启用 access，debug 输出最多 |
| `"error"` | OK | 92 | 0 | 启用 access，仅错误级 |
| `"none"` / `"NONE"` | OK | **0** | 0 | 只显式 none 关闭 access |
| `" None "`（旧原样透传） | OK | 92 | 57 | 旧未规范化所以没关；新代码识别为显式 none，见上表 |
| `"verbose"` / `"off"` / `""` | OK | 92 | 57 | 官方实际回退为 warning 类且 access 仍开 |
| 省略 `loglevel` | OK | 94 | 57 | 官方缺省类 warning，access 仍开 |

## 3. 显式 `none` 的可见降级

选择保留兼容而非 fail-closed：显式 `none` 仍是 `none`，官方访问日志确实关闭，但绝不静默。

- WARN 在 `xray::config_gen::build_config` 的唯一构建边界发出，覆盖：真实 main 初始生效配置、S5 文件重载候选、S6 节点候选；每构建一次一条，不按连接/访问事件重复。
- 回滚复用不可变 last-good 的 xray 配置字节，不重新构建；`reload.rs` 的 `run_rollback` 在每次尝试启动回滚实例前读取该快照记录的 `log.loglevel`，若为显式 `none` 再次发出同 event/reason 的 WARN，`context="s5_rollback_last_good"`。
- 固定正文（不含配置内容、路径、密钥或原始用户凭据）：

```
WARN official Xray access log disabled by explicit Log.Level=none; degraded capabilities: device limits (local and global), online-user statistics/reports, access-driven audit/rule detection and illegal-behavior reporting, and access-event speed limiting/accounting. Set Log.Level to warning (or another enabled level) to restore the official access log pipeline. event="xray_access_log_disabled_explicit_none" reason="log_level_explicit_none" context="xray_config_build"
```

- 默认应用过滤为 `warn`，显式 none 时应用过滤保持旧回退 `info`；两种设置下该 WARN 均可见（`warn` 与 `info` 都允许 WARN）。
- 未新增状态 API/CLI/服务；能力门为公开确定性 helper 与方法。

## 4. 重载/回退边界

- S5 成功文件重载：`prepare_candidate_from_bytes` 用同一 `PanelConfig::from_yaml_str` 解析原始字节 → 缺省/空白仍 `warning`；`build_config` 生成候选 `log.loglevel="warning"` 与原 access 路径；提交后新 ActivePlane 的 limiter/rules 是新代实例，原 tailer 继续从同一文件偏移消费新官方进程追加的行。
- S6 节点变化：同一候选准备路径从原始配置字节重新解析 `PanelConfig`，因此不会丢失默认 `warning`；节点覆盖只改节点/用户，不改日志。新节点 tag/绑定伪名由新代 limiter 解析；旧代 limiter 不会归属新 tag 的日志，只有提交后的新代才消费。
- 回滚 last-good：默认/显式 none 的 last-good 配置字节原本包含各自正确 `log.loglevel` 与 access 路径；回滚不会重置为旧默认 `none`，也不会把显式 none 改成 warning。默认 last-good 回滚后恢复并继续消费 access；显式 none last-good 回滚再次 WARN 且保持无 access/无消费。
- 本实现不改 `common/accesslog.rs` tailer 的轮转/截断逻辑（P1-7 不在范围），也不改 gRPC/规则/限流实现。

## 5. 验证摘要

作者正式证据在 `artifacts/contract-stage/p1/p12/{red,green,impl-logs}`；独立复核在 `p1/p12/review`。

- 红基线（未修改 HEAD `8e9b381152bba00086fe63d5e8cd1308b3c176c4`，二进制 SHA-256 `60c1d88c…2940a`）：真实官方默认省略 Log / 只写路径但无 Level，两次真实代理请求均 388 字节、回显 8 标记，但生成 `loglevel="none"`、access 0 字节；无设备限制 WARN、无规则 ERROR、无在线/违规上报、无显式 none WARN。显式 info 对照同时具备 access 两行伪名、规则、设备 WARN、真实 `/mod_mu/users/aliveip` 与 `/mod_mu/users/detectlog` 上报，原始凭据扫描零命中。
- 绿：`p12_access_probe.py --mode green` 覆盖缺省省略、null/空串/空白 Level、显式 debug/info/warning/warn/error/none 及大小写/空白变体、未知 `verbose/off`；断言生成配置级别、官方 access 伪名行、真实代理回显、tailer→limiter WARN→规则 ERROR→面板真实在线/违规上报、显式 none 无 access/无消费但 WARN 可见、原始 UUID/raw email/API key 在应用日志/access/生成配置/账本中零命中。
- 绿 reload：`p12_reload_probe.py` 四个真实官方场景各 8/8 或 7/7 检查通过：S5 成功重载、S6 节点端口切换、默认 last-good 回滚后继续消费、显式 none last-good 回滚再次 WARN（`s5_rollback_last_good`）且保持 access 为空。
- Rust 单测：`p12_*` 覆盖解析/规范化/未知回退/能力门、原始生成配置、显式 none WARN 字段与能力文案且不泄露配置；main 测试用真实 reloadable EnvFilter 验证全部应用级别映射、默认 `warn`、显式 none 的 WARN 在默认或 `RUST_LOG=trace` 初始过滤下均可见、同时 P1-16 依赖 DEBUG/TRACE 仍被静默。
