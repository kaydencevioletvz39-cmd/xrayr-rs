# P1-16：DNS-01 exec hook 无 shell 化与 ACME 证书输入/传输/错误卫生

状态：生产源码已实现（未 commit/push）。范围仅限证书子系统：`src/cert/dns.rs`、`src/cert/acme.rs`、`src/cert/mod.rs`、`src/config.rs` 的类型化 `DNSHookArgv`、`src/main.rs` 的网络库日志过滤，以及相关测试/文档；不包含 P1-17/P1-18、配置秘密全面清理、认证协议或 G1/G2。

## 1. DNS-01 exec hook：`DNSHookArgv`（直接 argv，无 shell）

### 1.1 配置形态

```yaml
ControllerConfig:
  CertConfig:
    CertMode: dns
    CertDomain: "example.com"
    Provider: exec            # manual / hook / exec-hook 同样走此路径
    DNSHookArgv:
      - "C:\\Program Files\\P116 Hook\\hook.exe"   # [0] program：PATH 名或绝对路径，可含空格
      - "--record-dir"                            # 其余为逐字固定参数
      - "D:\\XrayR\\dns-records"
      - "固定参数; $(echo never) `never` %PATH% 'single' \"double\""
      - "line1\nline2"
```

- `RawCertConfig.DNSHookArgv` 反序列化为 `Option<Vec<String>>`（拒绝标量/映射/数字元素，必须是字符串序列）；`CertConfig.dns_hook_argv: Vec<String>`。
- 元素 0 是专用 hook 可执行程序；其余是固定参数。所有元素按字面量传入，不拆分、不展开、不引用 shell。
- 运行时追加且仅追加三个独立 argv 元素：`present|cleanup`、已校验的规范 FQDN `_acme-challenge.<base-domain>`、DNS-01 TXT 摘要（base64url(SHA-256(keyAuthorization))）。
- `DNSHookArgv: []`、`null` 或缺失等同于未配置；未配置且没有旧 `DNS_HOOK` 时 exec provider 返回固定错误，不启动任何进程。
- 非空 `DNSHookArgv` 与非空旧 `DNS_HOOK`（`CertConfig.DNSEnv` 大小写不敏感或进程环境）**同时存在即歧义配置**，`present`/`cleanup` 在解析阶段拒绝；错误不回显任何值。显式空字符串的旧 `DNS_HOOK` 不算存在。
- `DNSHookArgv` 固定参数可为任意 UTF-8 字符串（包括空串、空格、单双引号、`; & | < > ^ ! $() \`...\` %VAR%`、CR/LF、Unicode）；唯一不能传给 OS argv 的是 NUL 字节，配置阶段拒绝且不回显。程序路径不得含控制字符/NUL 或为空白。

### 1.2 旧 `DNS_HOOK` 仅作为单一可执行程序

旧 `DNS_HOOK` **不再**是命令行。若存在，只能是一个不带任何空白/元字符的可执行名或绝对路径：

- 允许字符仅 ASCII 字母数字及 `_ - . / \ :`；任何空白（含首尾/制表/换行）、引号、`; & | < > ^ ! * ? $ % \` ( ) { } [ ] ~ , = @ # +`、控制字符、NUL、非 ASCII 均拒绝，错误提示迁移到 `DNSHookArgv: [program, fixed args...]`。
- 只允许裸 PATH 名（无 `/`、`\`、`:`）或平台绝对路径；`.\hook.exe`、`./hook`、`tools/hook.exe`、`C:hook.exe` 等相对/驱动器相对写法拒绝。
- `:` 仅允许作为 Windows 绝对驱动器前缀（`C:\...`/`C:/...`）；任何其他冒号（NTFS 备用数据流 `python.exe:stream`、`C:\path\cmd.exe:foo` 等）拒绝。
- 解释器/脚本宿主拒绝（大小写不敏感；basename 去掉 Windows 尾随空格/点后再比较）：`cmd`/`cmd.exe`、`command.com`、`sh`/`bash`/`dash`/`ash`/`zsh`/`ksh`/`csh`/`tcsh`/`fish`、`powershell`/`pwsh`/`powershell_ise`、`wsl`、`env`、`busybox`、Windows 脚本宿主 `wscript`/`cscript`/`mshta`，以及脚本语言/宿主 `python*`、`pypy*`、`py`/`pyw`、`node*`/`nodejs`、`bun`、`deno`、`perl`、`ruby`、`php`、`lua`/`luajit`、`tclsh`/`wish`、`osascript`、`java`/`javaw`/`jshell`、`qjs`/`quickjs`、`groovy`、`scala`、`kotlin`、`julia`、`guile`、`racket`、`ocaml`、`Rscript` 等（版本后缀按 basename 前缀保守拒绝）。`.bat/.cmd/.ps1/.psm1/.psd1/.vbs/.vbe/.js/.jse/.wsf/.wsh/.hta/.msi` 作为程序一律拒绝，避免 Windows 隐式脚本宿主包装。该列表是纵深防御，不是对主机上所有可执行文件类型的穷尽声明；程序本身仍是受管配置中受信任的专用 hook 可执行文件。推荐的可执行 hook（原生 exe/ELF、或由内核 shebang 直接加载的脚本文件）可以自行处理收到的独立 argv，但其内部行为不在本项边界内。

### 1.3 执行与输出清理

```rust
tokio::process::Command::new(&hook.program)
    .args(&hook.fixed_args)
    .arg(action).arg(fqdn).arg(value)
    .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
    .status().await
```

- 不调用 `cmd /C`、`sh -c`、PowerShell、bash 或任何解释器包装；不保留任何拼接命令行字符串的回退路径。
- hook 的标准输入/输出/错误全部为空设备；原始输出、环境值和 token 不转发、不记录。
- 启动失败仅返回固定 IO 类别：`not_found` / `permission_denied` / `invalid_input` / `timeout` / `interrupted` / `would_block` / `io_error`。
- 非零退出仅返回固定动作名（`present`/`cleanup`）和数值退出码；无退出码（被信号终止）仅返回固定异常终止类别。错误不含程序路径、固定参数、FQDN、TXT 值、stdout/stderr、原始 `io::Error`/状态 Debug。
- `present` 成功返回 `Ok(None)`，`cleanup` 成功返回 `Ok(())`；ACME 流程中 `present` 失败即停止且不通知挑战，`notify` 失败、授权轮询失败/无效、finalize 失败、订单失败均仍调用 `cleanup`；`cleanup` 失败仅产生经过清理的告警（安全 FQDN + 安全退出码），不丢弃已成功签发的证书。

## 2. ACME 标识符/域名严格校验

`acme::validate_identifier(input)` 只做校验与返回规范形式，**不做任何大小写折叠、trim 或 Unicode 转换**。

- 仅 ASCII；空值、任何大写 ASCII（`Example.com`、`EXAMPLE.COM`、`*.Example.com`、`XN--...`）直接拒绝；唯一规范形式是小写。
- 拒绝任何前导/尾随/内嵌空白（空格、Tab、CR、LF 等）、控制字符（含 NUL、DEL）、非 ASCII（raw Unicode/IDN 如 `bücher.example`、`例子.测试`、全角点、零宽字符）；IDN 必须以已编码的小写 ASCII punycode A-label（如 `xn--bcher-kva.example`）提供并按普通 LDH 标签校验。
- 拒绝尾部根点 `example.com.`、前导点、空标签 `..`、单标签（如 `localhost`）；至少 2 个标签。
- 标签长度 1..=63，整个标识符（含通配符 `*.` 前缀）文本长度 ≤253；标签仅 `[a-z0-9-]`，不得以 `-` 开头/结尾；不接受 `_`、`/`、`\`、`%`、`:`、`;`、`&`、`+`、`=`、`*`（通配符前缀位置除外）等。
- 通配符只接受完整最左 `*.` 标签且其后是独立合法的至少两标签 DNS 名：`*.example.com` 合法；`*`、`*.`、`*.com`、`*.*.example.com`、`www.*.example.com`、`foo*.example.com`、`*example.com`、`**.example.com` 均拒绝。其它位置 `*` 一律拒绝。
- 错误仅为固定分类（`invalid ACME identifier: ...`），从不回显被拒标识符/原始 server value；日志仅使用校验后的规范值。

### 2.1 校验顺序与服务器返回值

- `CertManager::ensure_cert` 的 ACME 模式（`dns`/`http`/`tls`）在检查/复用 `cert/certificates/<domain>.crt/.key` 缓存之前校验 `CertDomain`；非法值（即使存在大小写不敏感同名缓存）直接失败，不读缓存、不建账号、不联网、不启动 hook。`renew_cert` 同样在读取缓存前校验。合法规范域的缓存复用保持原行为。
- `dns::present` / `dns::cleanup` 是公共入口，自身先校验最终 FQDN 与已配置的 `DNSHookArgv`，再进入 provider；直接调用者无法绕过 ACME 层。
- `obtain_certificate` 在任何 `newOrder`/hook 前校验请求标识符；DNS-01 还会在联网前校验 `_acme-challenge.<expected-authz-base>` 最终 FQDN 长度/形态，超出则拒绝。
- `newOrder` 载荷与 CSR 只使用原始已验证规范标识符（通配符保留 `*.` 用于订单/CSR）。
- RFC 8555 §7.1.3：通配符订单的授权对象 `identifier.value` 是去掉 `*.` 的基础域名。因此期望的 authz 标识符 = 已校验请求标识符去掉最左 `*.`（非通配符则完全相同）；服务器返回的 authz `identifier` 必须存在、`type == "dns"`、`value` 为字符串，重新按同一严格规则校验成规范小写，并与该期望值**完全相等**。例如请求 `*.example.com` 时 authz 必须是 `example.com`；返回 `*.example.com`、`EXAMPLE.COM`、`example.com.`、` example.com`、子域或其它值均拒绝。该检查在授权 `status == "valid"` 短路之前、在任何 FQDN/hook/challenge 构造之前完成；错误不回显服务器值。
- `_acme-challenge.` 仅允许作为最终 FQDN 的精确小写前缀（下划线只允许在此前缀中）；其余标签为规范小写 LDH。完整 FQDN ≤253 字节，因此 DNS-01 的授权基础域名最多 237 字符（238 字符仍是合法 ACME 标识符但 DNS-01 FQDN 会到 254，需在联网前拒绝）。

### 2.2 Challenge token

`acme::validate_challenge_token(token)`：非空；仅 `[A-Za-z0-9_-]` 的未补位 base64url（拒绝 `+`、`/`、`=`、`.`、空白、控制、路径分隔符/注入字符）；可被 `URL_SAFE_NO_PAD` 解码且解码后至少 16 字节（128 bit）。校验在构造 keyAuthorization（`token.thumbprint`）、HTTP-01 路径、DNS-01 摘要、任何 hook 或通知请求之前完成；错误不回显 token。

## 3. ACME HTTPS 传输约束

`acme::validate_acme_url(raw)` 返回解析器规范化后的字符串；所有错误仅固定分类，绝不回显原 URL（可能含 userinfo/query canary/token）。

- 原始串预检拒绝：空、任何 ASCII/Unicode 空白、控制字符、非 ASCII、反斜杠 `\`、任意 `#`（含空 fragment）。
- 必须以 `https://` 开头；scheme 按 ASCII 大小写不敏感解析（`https`/`HTTPS`/`HtTpS` 合法并由 `reqwest::Url` 规范化为小写 `https`）；所有 `http`/`HTTP`/`HtTp` 拼写以及 `ftp`/`file`/`ws`/`wss` 等一律拒绝。`https:/host`、`https:host`、`https:///path`、`https://`、无 host、仅 query、协议相对 `//host` 均拒绝。
- 原始 authority 非空；拒绝任何 `@`（含空 userinfo `https://@host`、`https://:@host`、`%40` 伪 userinfo），解析后再次要求 username 为空且无 password。
- 拒绝 fragment；host 必须存在；允许自定义 HTTPS 端口（规范化默认 `:443` 省略）；允许路径/query。
- 生产 ACME HTTP client builder 固定 `.redirect(reqwest::redirect::Policy::none())`（超时、UA 同前）；无生产环境变量/配置/feature 可绕过。DNS provider HTTP client 与 DoH 探测 client 同样禁用重定向。任何 3xx 不被跟随，不读取/保留非 2xx 响应体；调用方只返回 `HTTP <status>` 固定状态错误（例如目录 302 → `ACME directory request failed (HTTP 302)`）。HTTPS→HTTP 降级或同址/异址重定向均不会触达目标。
- 校验点：`CertManager` 在调用 `AcmeAccount::load_or_create` 前校验 `ACME_DIRECTORY_URL`；`load_or_create` 在构建 HTTP client/联网前再次校验并在 `fetch_directory` 内校验；目录 JSON 的 `newNonce`/`newAccount`/`newOrder` 全部校验并存储规范值后才继续；账号 POST 前校验 `newAccount`；`post` 在取 nonce/签名前校验请求 URL，并对任何响应的 `Location` 做校验/规范化后才暴露；新账号 kid 及从账号文件加载的 kid 必须为合法 HTTPS URL。订单的 `authorizations[]` 全部先校验再请求；授权中的 challenge URL 校验后才可能进入 hook/通知；`finalize` URL 校验后才签名请求；订单轮询返回的 `certificate` URL 校验后才下载；`newOrder` 返回的订单 `Location` 校验后才用于后续轮询。`AcmeResponse::json` 仅解析已存储 body，失败固定 `invalid ACME JSON response`。

## 4. 错误与日志卫生

- ACME 响应解析失败不包含原始 body 或 serde 细节；非 2xx（含 3xx）不读取 body；所有服务器错误仅 `HTTP <status>` 或固定状态/字段类别，不包含原始 `Value`、error detail、Location、URL query、账号 kid/nonce。
- reqwest 传输错误经 `transport_error_category` 归并为 `timeout/connect/redirect/body/transport`，绝不显示 `reqwest::Error` 的 Display/Debug/source（可能嵌入 URL）。`post` 的 URL 校验错误先于 nonce 获取/签名/网络；传输失败错误不含请求/目录 URL、host、路径或 query。
- `AccountFile` 自定义 `Debug`：`key_pkcs8_b64`、`kid`、`directory_url`、`email` 全部 `<redacted>`；`Directory`/`AcmeAccount`/`AcmeResponse`/`ObtainedCertificate` 不实现 `Debug`。`AcmeAccount::thumbprint()` 是公钥 JWK thumbprint，可公开；账号私钥/PKCS#8/证书私钥 PEM 从不写入错误或日志。账号文件读写/解析/编码错误均为固定类别，不显示路径/密钥/serde 细节；注册成功日志不再包含 kid/路径/email。`ObtainedCertificate` 成功路径原样保留证书链 body 与生成的私钥 PEM。
- DNS providers：`cloudflare` 传输/非 2xx/非 JSON/`success!=true`/缺 id/非法 id 均为固定类别或 HTTP 数字，不输出原始 `Value`/body；provider 资源 id 限制为 `[A-Za-z0-9_-]{1,256}` 才拼入后续 API 路径/清理 token。`alidns` 带签名的查询 URL 含 AccessKeyId/签名，传输/HTTP/非 JSON/`Code` 错误仅固定类别或状态，不输出原始 body、Code/Message、签名 URL；缺 RecordId 不输出响应对象；RecordId 清理 token 同受安全 id 限制。既有签名算法/编码/时间戳单元测试保持。
- 日志：ACME 流程仅记录已验证规范标识符/FQDN（如挑战 valid、cleanup 告警），不记录 token、摘要以外的秘密、hook 参数/输出。DoH 探测失败仅固定传输类别，不再显示 reqwest 错误；不确认 TXT 时仅记录验证过的 FQDN 与超时。`wait_txt_propagation` 默认生产行为不变（仍查询 `https://cloudflare-dns.com/dns-query` 最多调用方给定超时）。
- **依赖级 DEBUG/TRACE（P1-16 补充）**：`reqwest` 自身在 302 且 `Policy::none` 时仍以 `log::debug!` 输出 `redirect policy disallowed redirection to '<Location>'`，会带出 Location 的 query token；hyper/h2/rustls/native_tls 等也可能在 DEBUG/TRACE 输出 URL/header/TLS 细节。`src/main.rs` 因此在 `init_logging`（含 `RUST_LOG` 解析结果）和 `apply_log_level`（`Log.Level` 每次变更）都对 `log` 桥接及 `reqwest/hyper/hyper_util/hyper_tls/hyper_rustls/h2/h3/quinn/rustls/rustls_pki_types/rustls_native_certs/tokio_rustls/native_tls/tokio_native_tls/schannel/openssl/openssl_sys/security_framework/webpki` 追加 `=off`，并在唯一的输出 fmt layer 上增加按 crate 边界匹配的过滤守卫：即使 `RUST_LOG` 指定更具体的子模块 `reqwest::async_impl::client=trace`（EnvFilter 中可能比 crate 级 off 更具体），该事件也不会输出。`xrayr::*` 应用自身 DEBUG/TRACE 保留；过滤按精确 crate 名或 `::`/`.` 模块边界匹配，不误伤 `hyperion::...`、`logger` 等应用/无关目标。此过滤是全局日志输出层的证书传输卫生措施，不改变其他业务日志级别、认证协议或配置秘密脱敏范围。

## 5. 测试专用本地验证接口（生产默认不存在）

为允许完全本地的 TLS ACME mock（不访问公网或外部 DoH），仅当 `cfg(test)`（库单测）或显式非默认 feature `test-utils`（`cargo test --features test-utils` 的集成测试/独立验证）时提供：

```rust
impl AcmeAccount {
    pub async fn load_or_create_with_trusted_root_for_test(
        storage_dir: &Path, email: &str, directory_url: &str, trusted_root_pem: &[u8],
    ) -> Result<Self, String>;

    pub fn disable_dns_propagation_wait_for_test(&self);
}
```

- `load_or_create_with_trusted_root_for_test` 仍先执行相同的 HTTPS 目录校验，然后在**同一个** `production_client_builder(timeout)`（含 `Policy::none`）上仅追加调用者提供的信任根证书；不关闭证书校验，不改变生产 `load_or_create`。可用任意本地 CA/自签根 + `https://127.0.0.1:<port>/...` 或 `localhost` mock。
- `disable_dns_propagation_wait_for_test` 仅在该账户实例上把“present 成功后等待 Cloudflare DoH”改为立即继续 notify/poll/cleanup；它不读 env/config，不存在于默认生产构建；未调用时即使在测试构建中也保持原外部 DoH 行为。生产默认 `cargo build` 的 `AcmeAccount` 无该字段/方法，无环境变量或配置旁路。
- 默认生产依赖不加新 crate、不改 `Cargo.toml/Cargo.lock`。Rust 单测的本地 TLS mock 因 `native-tls 0.2.12` 在当前受限账户下无法导入临时 PKCS#12 server identity，使用测试专用 Python 标准库 localhost TLS 终止代理（`tests/fixtures/p116_tls/tls_proxy.py`）+ 自签测试 CA/`server.crt`/`server.key` 明文夹具；被测客户端仍是真实的生产 reqwest/native-tls 构建器加可信测试根。夹具密钥仅用于 localhost 测试，不得用于其他用途。hook helper 由测试用 `rustc` 编译一个只写 scratch 记录/打印合成噪声/按配置退出码退出的无害 Rust 程序。

## 6. 复现（最终哈希与日志见 P1-16 实现报告）

工作区 `D:\xingneihe\xrayr-rs`，分支 `fix/round1-stability`；构建/测试时将 `C:\Users\15793\.cargo\bin` 置于 PATH。工件位于 `D:\xingneihe\artifacts\contract-stage\p1\p116`（`red` 为基线实际 RED，`green` 为最终候选绿，`impl-logs` 为命令日志/哈希）。

```powershell
$env:Path = "C:\Users\15793\.cargo\bin;$env:Path"
cd D:\xingneihe\xrayr-rs
cargo test --offline --locked --lib cert:: -- --test-threads=1
cargo test --offline --locked --test p116_cert_config
cargo test --offline --locked --bin xrayr p116_log_filter_tests
cargo test --offline --locked --lib --features test-utils
```

独立验收示例（`--features test-utils`，外部 review 目录自建测试/自建 CA）：构造本地 HTTPS mock，调用 `AcmeAccount::load_or_create_with_trusted_root_for_test(...)` 后调用 `disable_dns_propagation_wait_for_test()`，再 `obtain_certificate(&account, "example.com", ChallengeSolver::Dns01 { cfg })`；或直接 `dns::present/cleanup` 验证真实 OS 子进程 argv/退出码。生产默认 profile 不含上述任何 test hook。
