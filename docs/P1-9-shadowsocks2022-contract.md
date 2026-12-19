# P1-9：Shadowsocks-2022 方法、密钥与多用户契约

适用对象：本仓库固定验收的官方 **Xray-core v1.8.20**（`8deb953 (go1.22.5 windows/amd64)`，SHA-256 `c790b659ce270c8fc008e23889da8bf7776699d564cd041079faee751532ba71`）。本文只描述本机真实官方二进制实验、上游 Xboard PHP 源码与本仓库实际实现/验证，不把其他内核版本的承诺套到 v1.8.20。

## 1. 官方能力矩阵（真实配置 + 真实 SOCKS→Shadowsocks→HTTP 转发）

实验脚本与原始日志：`artifacts/contract-stage/p1/p19/author/probes/probe_official.py`、`probe_official_truncation.py`、`official-matrix-results.json`、`official-truncation-xboard-results.json` 及 `author/probes/official-run/`。官方同时作为服务端和客户端，本机回显 HTTP 200 + 完整探针载荷才算认证/转发成功；错误密钥返回 0 字节不算成功。

| 方法（官方只接受此小写拼写） | 协议 key 长度 | 官方单用户（无 `clients`） | 官方多用户（`clients` ≥2） | XrayR P1-9 决策 |
| --- | --- | --- | --- | --- |
| `2022-blake3-aes-128-gcm` | 服务端/用户各解码 16 字节 | 支持；真实转发成功 | **支持**；两个不同官方客户端用各自 user PSK 均成功，错误 user key/仅 server PSK 失败 | **支持动态多用户**；生成配置与用户 key 一律精确 16 字节 |
| `2022-blake3-aes-256-gcm` | 各解码 32 字节 | 支持；真实转发成功 | **支持**；同上两真实用户成功、错误 key 失败 | **支持动态多用户**；精确 32 字节 |
| `2022-blake3-chacha20-poly1305` | 各解码 32 字节 | **支持**；单用户真实转发成功 | **不支持**：官方静态配置直接 exit 23，错误为 `shadowsocks 2022 (multi-user): only blake3-aes-*-gcm methods are supported`，进程根本不启动 | **明确拒绝** Shadowsocks / Shadowsocks-Plugin 节点；生成前报固定安全错误并建议改用 AES-128-GCM 或 AES-256-GCM |

XrayR 的 SS2022 入站始终是动态多用户架构（一个多用户官方入站 + gRPC `AddUser`/`RemoveUser`）。因此不能把官方“ChaCha20 单用户可用”包装成 XrayR 节点可用：继续生成会启动失败或产生静默无法认证的用户。这里不修改/替换官方二进制，也不降低其校验。

### 方法与密钥的官方原始行为

- 官方入站/出站只接受三个**小写**规范名；raw `2022-BLAKE3-AES-256-GCM`、`2022-blake3-aes-128-GCM` 等直接配置被官方拒绝（`unsupported cipher method` / `unknown cipher method`）。XrayR 面板文本可含混合 ASCII 大小写，因此在生成配置、分类和选择 key 长度前统一规范为官方小写名；没有其他别名，不做 Unicode 大小写折叠（Unicode 相似码点不构成别名）。
- 官方要求标准 base64；规范随机 key 的未填充、URL-safe、前导空格形式被拒，空 key 报 `missing key` / `missing password`。官方较宽松的边界：尾部换行可被 Go 解码器忽略；全零/重复字节 key 官方解析器也接受；AES-128 的 32 字节过长期 key 也可能被接受。XrayR 不利用这些宽松：见 §2。
- **关于 AES-128“隐式截断”**：真实官方实验显示并非简单截到前 16 字节。AES-128 单用户 server 32 字节 + client 同 32 字节成功，但 server 32 + client 16 失败、server 16 + client 32 也失败；AES-128 多用户 server/user 都 32 字节并用 32:32 客户端成功，而改为规范 16 字节前缀客户端失败。即官方对超长 AES-128 material 有不同于规范 16 字节 key 的语义，不能依赖“它会帮我截断”。XrayR 只生成/发送方法规定的精确长度。

## 2. 协议 PSK：严格、规范、绝不改写

`src/xray/user.rs::validate_ss2022_protocol_key` 的规则（同时用于节点 `server_key` 与非 V2board/Xboard 面板已经给出的用户协议 PSK）：

1. 非空、纯 ASCII、**带标准填充的标准 base64**；解码后重新编码必须逐字符等于输入（拒绝未填充/多填充、非零尾位、URL-safe 字母、空白/换行）。
2. 解码长度必须精确：AES-128-GCM = **16**，AES-256-GCM = **32**，ChaCha20-Poly1305 = **32**（纯格式校验函数支持三者；XrayR 动态多用户构建随后对 ChaCha20 给出专门拒绝）。
3. 拒绝明显占位/零值：全零或单值字节、不同字节数 <4、精确周期重复短块、明显字母/键盘顺序、解码为可打印 ASCII 且包含 `serverkey`/`your_key`/`user_key`/`placeholder`/`example`/`password`/`testkey` 等常见占位词，例如 `SERVERKEY`、`YOUR_KEY_HERE_16`、重复的 `0123456789abcdef...`。
4. 合法输入**原样返回**，不解码后重编码成另一个串、不填充、不截短协议 key。缺失/非法/错长/占位分别映射固定错误码。

占位门禁是结构性的，不是熵证明。真实 Xboard 服务端 key 是 `base64(substr(md5(created_at),0,N))`，解码后是 16/32 个 ASCII hex 字符，真实熵远低于 96-bit 随机 PSK，但它是上游真实格式，必须继续接受；同理真实 UUID 前缀是小写 hex/连字符。因此没有把 P1-15 `ApiKey` 的高熵阈值生搬到 SS2022 panel key。运维仍须用协议随机密钥生成器，门禁不能证明任意人工口令随机。

## 3. V2board / Xboard 用户 key：显式面板协议，不是静默截断协议 key

上游源码事实（本机只读实验归档 `artifacts/contract-stage/p02/author/experiments/upstream/xboard-extracted/Xboard-master/app/`）：

- `Utils/Helper.php`：`uuidToBase64($uuid,$length) = base64_encode(substr($uuid,0,$length))`；`getServerKey($timestamp,$length) = base64_encode(substr(md5($timestamp),0,$length))`。
- `Models/Server.php::generateServerPassword(User)`：对 SS2022 `userKey = uuidToBase64($user->uuid, userKeySize)`，返回 `"{$serverKey}:{$userKey}"`；`ServerService::getAvailableUsers` 给 XrayR `/user` 的是原始 `uuid` 字段，`/config` 给 `server_key` 与 `cipher`。
- 配置表：AES-128 server/user key size 都是 16；AES-256（及 ChaCha）为 32。

因此 `check_shadowsocks_password` 对 `PanelType` 含 `v2board` 或 `xboard`（ASCII 小写后判断，覆盖 `V2board`/`NewV2board`/`Xboard`）执行：把面板 `uuid`/passwd 字段视为**原始明文 UUID 凭据**，取前 N 个 **ASCII 字节**并标准 base64；它从不把原始 UUID 当协议 PSK，也从不截取面板已经给出的 base64 协议 key。真实官方实测：以 `md5("1700000000")=24920decf83f6960b80f737a28eeafc1` 生成的 16/32 字节服务端 key，以及 UUID `7f0e6a11-8c2d-4e7b-9a31-7d4c2b8e6f15` 按上游公式生成的用户 key，官方多用户服务端与客户端均真实认证并转发成功；错误用户 key 失败。旧合成值 `0123456789abcdef...` 不是真实 UUID 格式且是明显示例，现被拒绝，旧单测已改用真实格式 fixture。

为避免把一个多义字符串“悄悄切成另一把 key”，只有以下输入才做上述**官方定义的派生**：

- 凭据全部是可打印 ASCII（`0x21..=0x7e`，所以字节下标与字符边界一致，multibyte UTF-8 永远不进入切片）；不得含空格/控制字符/冒号（冒号是 Xboard 客户端 `server:user` 组合分隔符）。
- 字节数至少 N（N=16/32）；短于 N 不补零、不填充，直接拒绝。标准 UUIDv4 为 36 字节，AES-128 取前 16、AES-256 取前 32，这是 Xboard 客户端实际 PSK，而不是把某把 32 字节协议 key 截成 16 字节用另一套语义。
- 选中的前缀本身必须通过 §2 的占位检查；例如全 `0` 的假 UUID 前缀会被拒。派生结果再做一次规范 base64/精确解码长度/占位自检。

非 V2board/Xboard 面板：面板字段本来就是协议 PSK，只做 §2 严格校验后原样使用。旧行为“任何非空字符串直接透传”不再成立。对于提供面板原始 UUID 的其他非 Xboard 协议，运维必须在面板侧配置符合协议规范的 PSK；错误会带固定原因在生成/构建时暴露，不会产出不可用配置假装成功。

## 4. XrayR 生成、用户同步与错误语义

### 4.1 节点配置预检（`src/xray/inbound.rs`，在启动/候选官方进程之前）

- Shadowsocks / Shadowsocks-Plugin 的方法先规范到官方名称。未知经典 cipher、`2022-` 开头但非三个规范名的方法（如 `2022-blake3-aes-192-gcm`、尾随空格、带 canary 文本）一律返回固定错误，不落到经典 `CIPHER_UNKNOWN` 分支；旧代码会把未知文本送入官方，官方错误回显该不可信文本，现在不会。
- SS2022 节点：拒绝 ChaCha20 多用户架构（错误码 `ss2022_chacha20_not_supported_for_multi_user_use_aes_128_or_256_gcm`，并给出 AES 建议）；严格校验 `server_key`，通过后才生成配置，配置中方法为官方小写规范名、`password` 为原样合法 `server_key`。
- 多用户占位客户端仍保留（动态服务需要至少一个客户端条目），但随机 bytes 取精确方法长度再标准 base64：AES-128 解码 16 字节（24 字符），AES-256 解码 32 字节（44 字符），每次随机且非零/非固定。不再让 AES-128 使用 32 字节随机占位依赖官方宽松。
- 任何预检失败使整个配置构建返回 `Err`，启动/重载候选在官方进程启动前失败（真实 GREEN 日志中这些场景没有 `Starting xray:`/官方 banner）；不存在“官方启动成功但用户全被跳过仍报成功”。
- 合法经典 Shadowsocks/SS-Plugin AEAD 路径保持不变：同旧随机 32 字节 hex 占位密码、同 cipher 映射；真实官方经典 `aes-256-gcm` 仍 HTTP 200。

### 4.2 用户 key/账户构建（`src/xray/user.rs`）

- `build_users` 对 Shadowsocks/SS-Plugin 遇到任何非法用户返回 `Err("invalid shadowsocks[ plugin] user uid N: <固定code>")`，不再 `warn` 后 `Ok(None)` 静默跳过。对一批用户只要有一个非法，整个 `build_users` 调用不返回部分列表。错误串不含原始凭据、key、派生 PSK、原始方法文本；普通 tracing 也不在 builder 中打印这些值。
- Shadowsocks-Plugin：用户方法只用 ASCII 规范名分类；未知 SS2022-like 方法/未知经典 cipher 报固定错误（旧代码 `warn!("... {}", user.method)` 直接记录原始不可信方法文本，已移除）。SS2022 用户方法必须与节点入站规范方法一致且是多用户支持的 AES；节点是 SS2022 而用户声明经典或另一档 AES 报 `ss2022_method_mismatch`，避免 key 长度/算法与生成的入站不一致。有效经典 AEAD 用户仍产生原 `ShadowsocksAccount`。
- Controller 现有 P0-1 路径对每个 desired user 单独调用 `build_users(..., &[user])`（`src/service/controller.rs:717`）：新的 `Err` 被明确记为本地确定性失败 `invalid_user`，该用户不调用 `AddUser`、保持 pending，报告 `desired` 包含它而 `applied` 不包含它，`converged=false`。其他合法用户仍各自被内核确认和应用（不是“一个坏用户把全部好用户静默丢掉”，也不是“坏用户被丢掉仍报全部成功”）。真实 GREEN `multibyte-utf8-user-with-valid-peer`：日志 `desired=2 applied=1 pending=1 ... failure=invalid_user`，无 panic，合法第二用户真实 HTTP 200。Controller 未为本项修改；`src/service/controller.rs` 哈希保持基线。
- 没有把确定性 `invalid_user` 改成无限静默重试/成功：它按既有 P0-1 每轮标错重试直到面板修正或移除；运维应修正面板数据。

### 4.3 固定错误码与日志

| 码 | 含义 |
| --- | --- |
| `ss2022_key_missing` | server/user key 为空 |
| `ss2022_key_not_canonical_base64` | 非规范可填充标准 base64（含 URL-safe、空白/换行、非 ASCII base64 文本） |
| `ss2022_key_wrong_length` | 解码长度不等于方法要求（也涵盖 `SERVERKEY`/`password` 这类碰巧可解成很短字节的占位文本） |
| `ss2022_key_placeholder` | 全零/单值/重复/明显顺序/常见示例词等占位 key |
| `ss2022_panel_uuid_non_ascii` | V2board/Xboard 用户字段含 multibyte UTF-8；不切片 |
| `ss2022_panel_uuid_invalid` | 含空白/控制/冒号或不可打印字符 |
| `ss2022_panel_uuid_too_short` | 原始 ASCII 凭据短于方法所需 N 字节 |
| `ss2022_unknown_method` | `2022-` 家族未知/畸形规范外名称 |
| `ss2022_method_mismatch` | SS-Plugin 用户与节点 SS2022 方法/协议不一致 |
| `ss2022_chacha20_not_supported_for_multi_user_use_aes_128_or_256_gcm` | v1.8.20 官方多用户不支持 ChaCha20；改用 AES-128-GCM/AES-256-GCM |
| `unsupported_shadowsocks_method` | 经典/插件路径未知或非允许 cipher |

所有这些错误只含固定类别/固定建议与节点类型/UID；不插入原始 key、密码、方法文本或其切片。合法认证需要 key，因此生成的官方 `config.json` 与 gRPC/客户端配置本就必须含合成 key；本项“无泄漏”指应用 stdout/stderr、官方 access/error 日志、账本/状态等可观测输出，不把配置文件本身算日志。

## 5. P1-16 S2 纯观察边界的必要适配（单独列明，供独立验收审阅）

`src/reload.rs::classify_candidate`（生产 S2 ticker 共用）为本地纯观察构造合成 `NodeInfo { node_type, port:1, transport:"tcp", ..Default::default() }`，**不联网、不读取面板下发的 method/key**。P1-9 前空 `cypher_method` 被当作经典 SS 生成，所以旧测试把它当有效。P1-9 收紧后，如果仍留空，S2 会把所有真实的 Shadowsocks 节点文件观察误判 Rejected。经 Lead 明确批准，只在该纯观察合成视图对 `Shadowsocks`/`Shadowsocks-Plugin` 填代表性合法经典 `cypher_method: "aes-256-gcm"`；它是观察占位，不是生效配置、不启动任何进程、不使空方法有效。真实候选准备、启动、S5/S6 的 `build_config` 仍用面板/节点实际 method 并严格拒绝空/未知/非法 SS2022。没有修改任何 `reload::s2_tests` 断言或 fixture；修复生产观察适配后原 7 个测试全部恢复通过。这是 P1-9 唯一涉及 Shadowsocks 之外共享观察代码的改动，也是在允许文件清单外唯一生产源码改动，特此公开。

## 6. 旧测试适配与验证证据

旧断言只在真实契约已由官方/上游证据改变处调整，未弱化 P1-15 HMAC/alias/日志脱敏：

1. `src/xray/user.rs::tests::v2board_ss2022_password_truncation` → `v2board_ss2022_real_uuid_prefix_derivation_is_strict_and_canonical`：旧输入 `0123456789abcdef...` 是重复示例且非真实 UUID；改为真实 UUIDv4 fixture 与由上游公式独立计算的 AES128/256 期望串；新增多字节拒绝、大写规范、非 V2board 合法 key 原样/非法拒绝断言。原名称“truncation”改为精确描述上游显式派生。
2. `src/xray/user.rs::tests::shadowsocks2022_and_plugin_use_alias_for_outer_and_inner_email_but_real_key_material`：同样去掉重复示例输入，改为真实 UUID fixture；仍断言外层/内层 email 等于绑定 alias 标签、真实协议 key 等于独立期望、email 无 raw UUID。P1-15 其他别名、HMAC 向量、key 门禁、Debug/日志测试全部未改且通过。
3. `src/xray/inbound.rs::tests::shadowsocks_random_password_and_ss2022_clients`：旧 fixture `SERVERKEY` 是不合法占位，P1-9 前只会在官方进程启动时失败；改为真实合法 32 字节/16 字节 key 的生成断言，并保留/新增 `SERVERKEY` 拒绝、AES-128 占位精确 16 字节、ChaCha20 拒绝建议断言。经典随机密码断言未改。
4. `tests/p19_ss2022.rs` 为新增契约测试：先用冻结基线源码运行，独立 fixture 自检 1 passed、其余 **12 failed**（含真实 panic 捕获、占位/错长接收、未知方法生成、整批静默跳过等）；实现后 **13/13 passed**。RED 原始日志 `red/red-contract-tests.log`，GREEN `impl-logs/12-p19-contract-green.log` 与 `green/all-default.log`。
5. `src/reload.rs` 无测试文件/fixture 改动；仅 §5 生产观察适配，使原 7 个 S2 测试由受预检误伤恢复为通过，断言零改动。

### 真实官方/真实进程证据（均合成 loopback 凭据）

- 冻结基线 RED 二进制：`red/bin/xrayr-red-baseline.exe` SHA-256 `969bf91ba731ef128f742e61e599d975daecd5780ab4c78ff8890e16d225af7e`（HEAD `c1d6fb2fe3cf74696e7fe62d20a1e03de3ca72ce` 干净树重建）。`red/runtime-summary-red.json` + `red/runtime-red-stdout.log`：AES-128 大写面板方法旧代码认成 256 档派生错误 PSK，两个真实官方客户端均 0 字节；multibyte 用户使 main panic（exit 101，`src/xray/user.rs:333`，并遗留官方孤儿进程，已确认归属并清理）；全零 32 字节 server key 被接受且以已知零 key 的真实官方客户端成功 HTTP 200；AES-128 错长 32 字节 server key/全零 key 被接受启动；未知方法 canary 被官方错误回显进应用日志；ChaCha20/经典未知/SERVERKEY/空/unpadded 只在官方启动阶段失败且无固定安全分类。RED 退出 4。
- 最终默认 feature 候选二进制：`green/bin/xrayr-green.exe`（与 `target/debug/xrayr.exe` 同一构建）SHA-256 `c62be3d0cfe2e2b985c0810af81ea26a1f009adc568d60d09350599b7efa89ff`。`green/runtime-summary-green.json`、`green/runtime-green-final-stdout.log` 与 `green/runtime/`：**15/15 PASS**，exit 0。包括 AES256/AES128 各两真实不同用户均 HTTP 200、错误 key/仅 server key 失败；uppercase AES128 修复后两真实用户 HTTP 200；multibyte 不 panic、应用健康、valid peer HTTP 200、invalid `desired=2 applied=1 pending=1 converged=false`；short invalid + valid peer 同样正确；zero/SERVERKEY/空/unpadded/AES128给32字节/全零16/ChaCha/未知SS2022like/未知经典均在官方启动前安全退出、含预期固定码、无原始凭据/canary/method 回显；经典 SS `aes-256-gcm` 真实 HTTP 200。生成配置审计：AES256 method 小写、server key 解码32、占位解码32；AES128（含大写输入）method 小写、server key 解码16、占位解码16、client `method:""`。
- P1-15 真实 VLESS 回归（同一最终候选 hash）：`green/vless_p115_regression/run/result.json`、`green/vless-p115-regression-stdout.log`：真实官方客户端 1600 records/1,672,176 bytes HTTP 200，`traffic_ok=true`，用户 desired2 applied2，官方 access 仅 alias 标签，raw UUID/email/panel key 扫描零命中。
- 测试：`green/lib-default.log` 默认 lib **151 passed / 0 failed / 2 ignored**；`green/all-default.log` 全默认 feature（串行）exit 0（含 p19 13/13）；`green/all-features.log` `--features test-utils` 全量串行 exit 0，包含 S5/S6/P0-2/traffic/user sync 等；`green/official-ss-plugin-ignored.log` 固定官方 SS/SS-Plugin/SIP003 **3/3**；`green/official-p02-traffic-ignored.log` 固定官方真实 P0-2 生命周期 **5/5**。所有命令 `--offline --locked`，未新增依赖/未改 Cargo。
- 测试环境注意：本机 Rust 测试二进制写系统 `TEMP` 被 OS 拒绝（PowerShell 自身可写，属既存环境 ACL/沙箱现象，与本改动无关）。运行上述 lib/full/official ignored 时把 `TEMP`/`TMP` 指向工件下可写的 `author/tmp-rust` 后全部通过；未改生产代码规避。

## 7. 复现入口（工件绝对路径根 `D:\xingneihe\artifacts\contract-stage\p1\p19`）

```powershell
python author\probes\probe_official.py
python author\probes\probe_official_truncation.py
python author\probes\runtime_p19.py --binary red\bin\xrayr-red-baseline.exe --label red
python author\probes\runtime_p19.py --binary green\bin\xrayr-green.exe --label green
python author\probes\run_p19_vless_regression.py
# 在仓库内（$env:PATH 加 %USERPROFILE%\.cargo\bin；官方 ignored 另设 XRAY_TEST_BIN 与可写 TEMP/TMP）
cargo test --offline --locked --test p19_ss2022 -- --test-threads=1
cargo test --offline --locked -- --test-threads=1
cargo test --offline --locked --features test-utils -- --test-threads=1
cargo test --offline --locked --features test-utils --test ss_plugin_e2e -- --ignored --nocapture --test-threads=1
cargo test --offline --locked --features test-utils --test p02_traffic_e2e -- --ignored --nocapture --test-threads=1
```

残余边界：实测只覆盖 Windows 回环与固定官方 v1.8.20；没有实测其他官方版本对 ChaCha20 多用户或更长 AES-128 key 的支持，也不据其他版本放宽本契约。协议随机密钥的强度最终依赖面板/运维生成器，结构门禁只保证不产出明显占位/错长/非规范/不可解析的 key。既有生产访问日志/历史归档不回溯擦除；P1-9 保护新生成/新运行输出。
