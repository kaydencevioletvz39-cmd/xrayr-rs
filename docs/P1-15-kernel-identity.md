# P1-15：内核稳定伪名、日志/错误脱敏与全局限流 key 去凭据化

本文是已实施行为的事实说明。范围只包含 P1-15；不改认证协议或 account 材料，不扩大 P0-2 自动上报白名单，不改变 P1-16/P1-17/P1-4/G1/G2 的边界，也不新增主密钥、sidecar 或配置字段。

## 1. 为什么需要

多个面板把代理凭据放进 `UserInfo.email`：v2board 系为 `uuid@v2board.user`，BunPanel/GoV2Panel 类似；V2RaySocks 的 Shadowsocks 直接用 `secret` 当 email，Trojan 直接用 `password` 当 email。旧 `build_user_tag` 把它变成 Xray email，官方 Xray 会原样写入 `access.log`；XrayR 的规则拒绝、自动限速日志也打印该 email。控制器失败 structured `identity=`、公开 Debug、以及面板错误体/serde_json 原始类型错误文本是另外的泄漏路径，均已一起封堵。

## 2. 稳定伪名（方案 A）

- Key：现有每节点 `ApiConfig.ApiKey` 的**原始 UTF-8 字节**；不新增密钥存储，不做 base64 解码或自写 KDF。
- 输入：`"xrayr/kernel-alias/hmac-sha256/v1\0" || u32_be(panel_type.len()) || panel_type || i64_be(node_id) || i64_be(uid)`。
- 输出：标准库 `hmac::Hmac<sha2::Sha256>` 的完整 256-bit MAC，经 `hex` 编码为 **64 位小写 hex**，不截断、不自写密码学。
- 内核标签：外层 Xray `User.email` 与 SS2022 内层 `Shadowsocks2022User.email` 都用 `{inboundTag}|{alias}|{uid}`。`tag` 仍按原节点规则生成。
- 输入不含 panel email、UUID、password/passwd，所以代理凭据轮换/重连不改变 alias；同 key/panel/node/uid 的普通重启与 S5 回滚重建也稳定。不同 uid/node/panel/key 输出无关；节点差异还由 inbound tag 保证唯一。alias 是有意的稳定假名（同节点同用户可关联以计量/限流），不是访问者匿名。
- 真实代理认证材料不变：VMess/VLESS account id 仍是 `user.uuid`，Trojan password 仍是 `user.uuid`，Shadowsocks password/SS2022 key 仍由 `user.passwd` 得到。`UserInfo.email/uuid/passwd` 保留供这些用途及既有面板上报语义（例如 GoV2Panel 的 `Email` 字段），绝不因加伪名而覆盖原始字段。

### 2.1 绑定与信任边界

- `UserInfo.kernel_alias` 类型为 `Option<KernelAlias>`；`KernelAlias` 内值是私有且无任意构造器，只可能来自通过门禁的 HMAC 派生。
- 绑定只在控制面对面板 `get_user_list()` 成功结果做：初始 `initialize`、周期 `node_monitor`、维护期纯观察 `observe_node_only`。每次权威列表都重新计算并覆盖；绑定失败则拒绝该观察，不采用部分/旧的 raw 回退。
- `build_user_tag` 返回 `Result`；缺失 alias 是内部错误，不产生 raw email 标签，不静默采用。P0-1 desired/applied/uncertain/RPC identity、limiter 更新、规则归属、P0-2 counter 读取全部只接受已绑定标签。
- P0-2 `collect_and_report` 遇到未绑定用户会以 `kernel_identity_unavailable` fail-closed，不读取/哈希 raw counter、不建水位/义务、不上报；S5 旧代最终采样同样拒绝未绑定用户。没有改变 P0-2 账本算法/schema。

## 3. Key 硬门禁（阈值与限制）

`validate_kernel_alias_key` 对原始 key 字节执行，返回只含固定类别的安全错误（不含 key、前缀、原始长度或调用值）；`controller.initialize` 在任何面板请求/`AddUser` 前验证，失败 App 启动失败。候选初始化失败则 S5 保留旧服务，不提交危险代次。**没有 `--allow-weak` 或其它放行开关。**

拒绝规则：

1. 空 key、已知示例/默认占位（`123`、`token`、`test-only`、`your-api-key`、`changeme`、`s3-public-test` 等及包含 `changeme`/`placeholder`/`your_api_key`/`replace_me` 的占位）；纯数字串一律拒绝。
2. 首尾空白（避免歧义秘密输入）。
3. 原始长度不足 **32 字节**。
4. 不同字节值少于 **8** 种。
5. 单字节频率估计的总 Shannon 熵不足 **96 bits**。
6. 全串是较短块的精确重复。
7. 短块（≤16 字节）近似重复：周期块至少约重复三次，容忍短前后缀；上一个周期位置字节匹配率 ≥75%。例如 `passwordpasswordpasswordpassword12`、`Admin2026Admin2026Admin2026Admin2026!`、`Zebra2026!...!x`。
8. 常见人类口令/管理词子串（大小写不敏感，如 `password`/`passwd`/`admin`/`secret`/`qwerty`/`letmein`/`master`/`changeme`/`xrayr` 等）及明显字母/数字/键盘序列。

生产常见 64 hex 随机 token、32+ 字符随机 base64/base64url、UUIDv4 形随机 key 通过（有正例单测，包括文档中的独立 HMAC 向量）。这些阈值是**启发式必要门禁，不是熵的数学证明**：长度/字节频率不能保证随机性；运维必须从面板随机秘密生成器取得每节点独立 key，不能复用人类可记口令。也不要记录 key 本身。

## 4. 日志、Debug、错误与规则

- `UserInfo` Debug：email/uuid/passwd 一律 `<redacted>`，只显示 uid/非敏感设置与安全 alias；`UserTraffic` Debug 隐藏 email；`AccessEvent` Debug 隐藏 email 与整行 raw。原始值的内部字段仍在，认证/上报不受影响。
- 面板原始用户 DTO 移除 Debug（避免未来打印 uuid/passwd/secret）。
- `node_full_fingerprint` 不再用 Debug 文本；显式对 uid/raw email/raw uuid/raw passwd/port/alter_id/method/speed/device_limit/alias 做域分隔、长度前缀 SHA-256。凭据、人类 email、限额或 alias 任一变化仍改变指纹，S6 不会因脱敏漏更新；只输出摘要。
- 面板 HTTP 非成功/坏 JSON：错误只含 HTTP 状态/固定安全原因/`<response body omitted: N bytes>`；不再带 300 字符 body，也不对敏感 body 作可离线猜测的摘要。`serde_json::Error` Display/Debug 会包含错误类型的原始字符串值，因此所有进入 ApiResult/日志的 `from_str`/`from_value` 错误只映射为 `serde_data`/`serde_syntax`/`serde_eof`/`serde_io`。代理面板自由文本 `message`、原始 node server 串、含原值的解析错误均不回显。reqwest 传输/读体错误固定为 timeout/connect/body 等类别，不带可能含 token 的 URL 原文。
- 控制器 structured sync failure/恢复 identity 来自伪名标签；自动限速/解除/仍受限日志经安全标签函数，只显示绑定伪名或 `<unbound uid=N>`。
- access tailer 仍从 EOF 开始并在截断/轮转时归零，但 `event.email` 是不可信输入：`Limiter::on_access`、`resolve_bound_uid`、`get_user_bucket` 只接受当前 inbound 注册表中精确存在的已绑定标签。旧版 raw 标签、未知/畸形值忽略，不进在线/桶/Redis、不归属规则、不写日志；已知伪名仍正常限流/解析数字 uid 后缀。尾巴重读旧行不会复活原始凭据。旧 access.log/app log 历史字节不被追擦；已暴露代理凭据应由运维轮换，旧文件按保留策略归档。

## 5. 全局设备限制 v2 key 与兼容取舍

旧 `check_global_limit` 把 raw kernel email 中的 inbound tag 换成 device limit 作为 Redis key，会持久写入原始 UUID/密码。现改为：

- `panel_scope = hex(SHA-256("xrayr-global-panel-scope-v1\0" || len(panel_type)||panel_type || len(normalized_api_host)||normalized_api_host))`。`normalized_api_host` 去掉 fragment/query/userinfo、尾斜杠并 ASCII 小写；**不含 API key、节点 ID、raw email/UUID/passwd 或未规范化 query**。同面板类型+同规范化端点的多个节点共享 scope；不同面板类型/端点不同。多域名等价入口如要共享，应配置相同规范化 ApiHost。
- Redis key：`xrayr:global-device:v2:{device_limit}:{panel_scope}:{uid}`。值仍是原有 IP→uid JSON map，仍仅用于内存缓存/Redis 全局桶；uid 来自受信注册表，不来自不可信日志文本。
- 新 namespace 与旧 raw-email key 完全不相交：不读取/迁移/改写旧 key，旧 key 按既有 TTL 自然过期；新桶从零开始。升级期间混合新旧二进制不能指望共享同一全局桶，全部相关节点应一起切换。跨节点同面板账号/端点同 uid 共享桶是批准的新分组语义，不伪称保留旧 key 字节或旧桶在线状态。
- Redis 的连接/失败/原子性语义不变；本项只改 key 内容/命名空间，不给全局限流增加 fail-open 或事务重试。

## 6. API key 轮换、代理凭据轮换与重启

- **代理凭据轮换（推荐热路径）**：同 uid 的 alias 不变，但新 `UserInfo`（uuid/passwd/email/限额等）与旧值不等。P0-1 Phase1 仍先对旧账户执行 Remove 并确认（含 already-absent），Phase2 才用相同伪名标签 Add 新凭据；不确定 presence 先补偿移除，不因标签相同而跳过 remove/add，也不会留下旧 kernel account。`user_sync_round1` 已按稳定 alias 更新并通过。
- **S5 完整文件重载换 API key（受控新代，不是同代换名）**：K1→K2 时旧 plane/controllers/ApiClient 仍持有 K1 与其 alias，旧代最终采样与 `seal_generation` 使用 K1 计算旧 alias counter hash；旧进程确认退出并封存后，S3 为新候选铸造新随机 generation，新 controllers 用 K2 绑定新 alias，新内核进程零计数基线重新累计。旧代 sealed 记录/pending 只按原 uid/字节/hash 保留，不由新 key 重算或改写。不存在修改运行中 controller key 的接口；运行中的 ApiClient.key/ClientInfo.key 不可变，所有周期观察始终用创建时的 key，所以旧代不会悄悄换名。
- **弱/无效新 key**：候选 `Controller::initialize` 门禁失败，仅候选准备失败/重试隔离；旧 PID、旧 alias、旧桶与真实服务继续，不产生新代、不删旧用户、不回退 raw。合法新代失败回滚同样从旧 baseline/旧 key/旧 alias 作为独立新随机 generation 启动，零基线，不混账。
- **普通重启**：同一强 key/node/uid 的 alias 确定不变；P0-2 每次启动仍新随机 generation、零基线。legacy 未封存旧 ledger 的旧 raw counter hash 留作历史，不重写/不复用为新水位。
- **旧 S3 Activated/Reserved 未封存账本**：新进程按既有 S3 语义恢复为 `RecoveryReview`，不采样、不上报、不 reserve/activate/自动封存；旧 ledger 只有旧 raw counter 名的不可逆 SHA-256，不会为了封存重新把 raw UUID/密码写回内核，也不伪造零/已封存或静默 terminate。需按既有运维恢复流程处理；旧代最后未采样字节不能自动映射到新 alias。若要求无缝自动接管旧 active generation，属于未提供能力。
- **已写入旧日志**：升级前官方 `access.log`、XrayR stdout/stderr/归档中已有 raw 凭据不能被文件脱敏追擦；新二进制只保证新代/新日志。建议切代时归档并按保留策略处理旧日志并轮换已暴露代理凭据。回退到旧二进制会重新引入 raw 标签。

## 7. 回归与证据

- 单元：HMAC 独立向量/域分离/稳定性；空/占位/短/低多样/低熵/重复块/人类口令拒绝与生产形状正例；VMess/VLESS/Trojan/SS/SS2022/Plugin 外层/内层标签与真实认证材料；Debug/红action；limiter 未绑定/旧 raw 隔离与 v2 key scope；serde 分类。
- 真实固定官方 Xray v1.8.20：V2board 类 mock → 实际 XrayR 启动/AddUser → 官方 VLESS UUID 客户端与 Shadowsocks 密码客户端各自真实 SOCKS 转发到本地回显 HTTP（HTTP200、1600 标记），官方 access.log 仅 `tag|64hex|uid`，官方 error log/XrayR stdout/stderr/实际 P0-2 commit ledger/status 对 raw UUID/password/email/编码变形零命中；规则拒绝、AutoSpeedLimit Limit/仍受限日志仅 alias。
- 真实启动坏响应：截断 HTTP200、HTTP500、v2board routes 错类型、SSpanel ret 错类型、NodeInfoResponse 嵌套字段错类型均只出现 `serde_data`/body 长度，不含合成原值。fake-xray 测试内核改为学习实际 AddUser 的绑定标签，不再用硬编码 raw email。
- 既有 lib/runtime_smoke/user_sync_round1（稳定 alias 轮换）、P0-2 commit/ACK/ambiguous/disposition/seal、traffic_status/disposition CLI、S3 authority、S4/S5/S6 官方回归按发布日志归档；安全复核另有独立红绿结果。
