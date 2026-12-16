# XrayR-rs

[![Release](https://img.shields.io/github/v/release/kaydencevioletvz39-cmd/xrayr-rs?display_name=tag)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)
[![License](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](../../LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-informational)](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases)

[简体中文](../../README.md) | [English](README.en.md) | [Français](README.fr.md) | [Italiano](README.it.md) | [Deutsch](README.de.md) | [Español](README.es.md)

**Multi-panel Xray-core backend management framework · Rust rewrite · Version 0.9.5**

XrayR-rs is a Rust rewrite of [XrayR 0.9.4](https://git.ftpd.top/subgate/XrayR) (Go). It keeps the same
`config.yml` layout, the same 7 panel API protocols (the V2board protocol is also compatible with Xboard), the same
inbound tag rules and the same certificate directory layout as upstream, but moves the formerly embedded xray-core
out into a **separate `xray` process driven over local gRPC**: the Rust process owns the control plane (panel API,
config generation, certificates, user sync, traffic accounting and reporting, online devices, audit rules), while
xray-core does the data plane.

---

## Contents

- [1. Feature overview](#1-feature-overview)
- [2. Supported platforms and downloads](#2-supported-platforms-and-downloads)
- [3. One-click installation (Linux)](#3-one-click-installation-linux)
- [4. Management script commands](#4-management-script-commands)
- [5. Manual deployment](#5-manual-deployment)
- [6. Configuration reference](#6-configuration-reference)
- [7. Architecture and data flow](#7-architecture-and-data-flow)
- [8. Differences from the upstream Go version and known limitations](#8-differences-from-the-upstream-go-version-and-known-limitations)
- [9. Building from source](#9-building-from-source)
- [10. Testing](#10-testing)
- [11. Project structure](#11-project-structure)
- [12. FAQ](#12-faq)
- [13. License and acknowledgements](#13-license-and-acknowledgements)

---

## 1. Feature overview

| Category | Capability |
| --- | --- |
| Panel types | SSpanel, NewV2board / V2board / Xboard, PMpanel, Proxypanel, V2RaySocks, GoV2Panel, BunPanel |
| Node protocols | VMess, VLESS (including `xtls-rprx-vision` flow), Trojan, Shadowsocks (including 2022 multi-user), Shadowsocks-Plugin (dual inbound), dokodemo-door |
| Transports | tcp, ws/websocket, http/h2, grpc, quic, httpupgrade, splithttp, mkcp / domainsocket (pass-through) |
| Security | TLS (certificate files / ACME), REALITY (local config or panel-provided), `rejectUnknownSni`, fallback (VLESS/Trojan), ProxyProtocol, sniffing |
| Certificates | `none` / `file` / `http` (HTTP-01) / `dns` (DNS-01: Cloudflare, Alibaba Cloud alidns, external exec hook); 30-day auto renewal |
| User management | gRPC `AlterInbound` + `AddUserOperation` / `RemoveUserOperation`, incremental add/remove |
| Traffic accounting | Read through gRPC `StatsService.GetStats`; reset with `reset=true` after a successful report |
| Online devices | Sliding-window accounting driven by the access log + local / global (Redis) device limits |
| Rate limiting | min(node rate, user rate); token bucket; automatic speed-limit state machine (WarnTimes / LimitSpeed / LimitDuration) |
| Audit rules | Panel rules + local `rulelist`; access-log destination matching; `ReportIllegal` reporting |
| Config hot reload | 1 s mtime polling + 3 s debounce, stop the old instance and restart |
| CLI | `xrayr [-c config] [--xray bin]`, `xrayr version`, `xrayr x25519 [-i key]` |
| Ops script | Linux one-click install / update / uninstall / start-stop / status / logs / autostart / version / script self-upgrade (systemd, falls back to SysV init) |

---

## 2. Supported platforms and downloads

Prebuilt binaries are published on the [Releases](https://github.com/kaydencevioletvz39-cmd/xrayr-rs/releases) page
(not GitHub Packages):

| Platform | Architecture | Asset |
| --- | --- | --- |
| Linux | amd64 (x86_64) | `xrayr-linux-amd64` |
| Linux | arm64 (aarch64) | `xrayr-linux-arm64` |
| Linux | armv7 (armhf) | `xrayr-linux-armv7` |
| Windows | amd64 (x86_64) | `xrayr-windows-amd64.exe` |
| Windows | arm64 | `xrayr-windows-arm64.exe` |
| macOS | amd64 (Intel) | `xrayr-darwin-amd64` |
| macOS | arm64 (Apple Silicon) | `xrayr-darwin-arm64` |

Pushing a `v*` tag triggers [`.github/workflows/release.yml`](../../.github/workflows/release.yml), which builds and
publishes the assets above on the native runners of each platform.

> XrayR-rs does not embed xray-core. The Linux install script downloads and installs xray-core automatically; on
> Windows / macOS download [Xray-core](https://github.com/XTLS/Xray-core/releases) v1.8.20 or newer yourself and
> point to it with `--xray`.

---

## 3. One-click installation (Linux)

For Linux hosts (systemd, falling back to SysV init). **Not for Docker**:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh)
```

Or with wget:

```bash
wget -N https://raw.githubusercontent.com/kaydencevioletvz39-cmd/xrayr-rs/main/install.sh && bash install.sh
```

You land in the management menu; choosing `1. 安装 XrayR` (install) performs all of the following:

1. Downloads and installs `xrayr` (prefers the prebuilt GitHub Release binary, falls back to building from source);
2. Installs xray-core to `/usr/local/bin/xray`;
3. Writes the default configuration to `/etc/XrayR/` (existing files are never overwritten);
4. Registers and starts the `xrayr` service (systemd unit or `/etc/init.d/xrayr`) and enables it at boot;
5. Saves the maintenance script to `/usr/local/XrayR/install.sh` and writes the `/usr/local/bin/xrayr` command entry
   (afterwards typing `xrayr` opens the menu).

Before installing, the script shows the data-plane kernel options: `1) Xray-core` (default, full-featured) or `2) X-Rust` (optional Rust kernel, [X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust), v0.1.1+; same gRPC API, traffic statistics and access log as Xray-core). Use `--kernel xrust` or `KERNEL=xrust` for non-interactive installs; switch later with menu `11. Switch kernel` or `xrayr switch-kernel`.

Menu (the script's own output is in Chinese):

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

Installed locations:

| Item | Path |
| --- | --- |
| Program | `/usr/local/XrayR/xrayr` |
| Configuration | `/etc/XrayR/config.yml` |
| xray-core | `/usr/local/bin/xray` |
| Service name | `xrayr` |
| Maintenance script | `/usr/local/XrayR/install.sh` |
| Command entry | `/usr/local/bin/xrayr` (type `xrayr` to open the management menu) |

After installing, edit `/etc/XrayR/config.yml` and fill in at least `Nodes[].ApiConfig`'s `ApiHost` / `ApiKey` /
`NodeID` / `NodeType`. Once saved, XrayR hot-reloads automatically (about 3 seconds); a restart works too.

When the installation is done, type `xrayr` and press Enter to open the management menu again (the installer writes
the `/usr/local/bin/xrayr` command entry):

```bash
xrayr                 # open the management menu
xrayr status          # same as bash install.sh status
xrayr restart         # same as bash install.sh restart
xrayr version         # show the version
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray   # run the real binary in the foreground
xrayr x25519          # generate a REALITY key pair (passed to the real binary)
```

Dispatch rules of the command entry: no arguments → management menu; `-c` / `--config` / `x25519` / `-V` /
`--version` → the real binary `/usr/local/XrayR/xrayr`; any other argument → management script subcommand. Uninstall
removes the entry too (only when it was generated by this script).

---

## 4. Management script commands

After installation, `xrayr <command>` replaces `bash install.sh <command>` (equivalent to
`bash /usr/local/XrayR/install.sh <command>`):

```bash
xrayr                             # interactive menu (same as bash install.sh)
xrayr config                      # edit the configuration (/etc/XrayR/config.yml)
xrayr install                     # install
xrayr update                      # update the xrayr binary (configuration kept)
xrayr uninstall                   # uninstall (keeps /etc/XrayR by default; --purge removes it too)
xrayr start|stop|restart
xrayr status
xrayr log                         # follow logs (journalctl on systemd, otherwise tail /var/log/xrayr.log)
xrayr enable|disable              # enable / disable autostart
xrayr version
xrayr upgrade-script              # update the maintenance script from the main branch (and refresh the xrayr entry)
xrayr switch-kernel               # switch the data-plane kernel (Xray-core / X-Rust)
```

Optional environment variables:

| Variable | Description |
| --- | --- |
| `XRAYR_BIN` | Path to a local xrayr binary (same as `--local <path>`) |
| `XRAY_BIN` | Path to xray-core (default `/usr/local/bin/xray`) |
| `XRAY_VERSION` | xray-core version (default `1.8.20`) |
| `XRAYR_ASSET` | Override the Release asset suffix (default by architecture: `amd64` / `arm64` / `armv7`) |

Binary resolution order: `XRAYR_BIN` → `target/release/xrayr` inside the repository → Release asset
`xrayr-linux-{amd64,arm64,armv7}` → build from source (installs the Rust toolchain automatically).

---

## 5. Manual deployment

### 5.1 Prepare xray-core

You need an `xray` executable (Windows: `xray.exe`) of **Xray-core v1.8.20 or newer**:

- on `PATH`; or
- passed via `--xray /path/to/xray`; or
- pointed to by the `XRAY_BIN=/path/to/xray` environment variable.

[X-Rust](https://github.com/kaydencevioletvz39-cmd/X-Rust) works too: `--xray /usr/local/bin/x-rust` or `XRAY_BIN=/usr/local/bin/x-rust` (detected by the binary name; `XRAYR_KERNEL=xray|xrust` overrides). X-Rust v0.1.1+ also serves the gRPC API, stats and an Xray-compatible access log: the config keeps `api`/`stats`/`policy`/`log.access`/`log.error`, users are added/removed over gRPC and traffic is read per user. The initial user list is still written into `config.json` because X-Rust requires at least one client per inbound at startup. PROXY protocol, TCP HTTP header obfuscation, REALITY `xver`, Shadowsocks-Plugin and non-AEAD/SS2022 multi-user Shadowsocks are rejected while generating the config; routing keeps only domain/ip/port/network/inboundTag rules and `sniffing` is omitted.

### 5.2 Configuration

```bash
cp config/config.yml.example config/config.yml
# edit ApiHost / ApiKey / NodeID / NodeType / ControllerConfig as needed
```

`config.yml` is fully compatible with upstream XrayR 0.9.4 (case-insensitive keys, weak scalar typing). See
[`config/config.yml.example`](../../config/config.yml.example) for an example.

### 5.3 Running

```bash
./xrayr -c config/config.yml --xray /usr/local/bin/xray
```

After startup the following are generated / used **in the directory of the configuration file**:

| File | Description |
| --- | --- |
| `config.json` | Full xray-core configuration generated from the current node info (rewritten on every node change) |
| `access.log` | Default access log when `Log.AccessPath` is empty (online IPs / auditing depend on it) |
| `cert/` | ACME account and certificates (`cert/accounts/*.json`, `cert/certificates/<domain>.crt/.key`) |

Common environment variables:

| Variable | Purpose |
| --- | --- |
| `XRAY_BIN` | Path to the xray binary (`--xray` wins) |
| `RUST_LOG` | Log filter (follows `Log.Level` when unset: debug / info / warning / error) |
| `ACME_DIRECTORY_URL` | Override the ACME directory URL (Let's Encrypt production by default; can point at staging) |
| `ACME_HTTP_BIND` | HTTP-01 challenge listen address, default `0.0.0.0:80` |
| `DNS_HOOK` | Command run for `Provider: exec`: `<hook> present <fqdn> <value>` / `<hook> cleanup <fqdn> <value>` |
| `XRAY_LOCATION_ASSET` / `XRAY_LOCATION_CONFIG` | Set automatically to the config directory and passed to the xray child process |

### 5.4 Command line

```bash
xrayr version                    # prints: XrayR 0.9.5 (A Xray backend that supports many panels) [rust]
xrayr x25519                     # generate a REALITY key pair
xrayr x25519 -i <base64url private key>
xrayr -c /etc/XrayR/config.yml --xray /usr/local/bin/xray
```

### 5.5 Docker

The repository ships a [`Dockerfile`](../../Dockerfile) (two stages: `rust:1.83-bookworm` build → `debian:bookworm-slim`
runtime, downloads xray-core 1.8.20 automatically, entry point `xrayr -c /etc/XrayR/config.yml`). The management
script `install.sh` targets hosts and is not meant for Docker.

### 5.6 Xboard

[Xboard](https://github.com/cedar2025/Xboard) reuses the V2board `UniProxy` endpoints
(`/api/v1/server/UniProxy/config`, `/user`, `/push`). Set `PanelType` to `Xboard` or `V2board` — both use the same
client:

```yaml
Nodes:
  - PanelType: "Xboard"
    ApiConfig:
      ApiHost: "https://your-panel-domain"
      ApiKey: "Xboard admin → System settings → Server token"   # admin_setting('server_token')
      NodeID: 12            # Xboard node ID (the node code works too)
      NodeType: Vless       # Vmess / Vless / Trojan / Shadowsocks
      EnableVless: false    # not needed for NodeType: Vless; NodeType: V2ray + EnableVless: true works as well
      VlessFlow: "xtls-rprx-vision"
```

Xboard field behaviour that is already handled:

- Objects left unset in the node config arrive as `null` or `[]` (e.g. `networkSettings`, `tls_settings`, `routes`)
  and are treated as zero values;
- A `null` `network` is treated as `tcp`; `network: xhttp` is mapped to xray-core 1.8.x's `splithttp`;
- Both spellings of the transport settings are read: `networkSettings` (camelCase, used by Xboard for every
  protocol) and `network_settings` (snake_case, V2board ≥ 1.7 for VLESS); `serviceName` / `service_name` are aliases;
- `networkSettings.host` overrides `headers.Host` for ws / httpupgrade / splithttp, and h2 uses `path` + `host`
  directly;
- `networkSettings.acceptProxyProtocol` enables PROXY protocol per node (OR-ed with
  `ControllerConfig.EnableProxyProtocol`);
- `tls_settings` is the REALITY payload itself (`server_name` / `server_port` / `private_key` / `short_id`, without
  `dest` or `xver`); an empty `server_port` falls back to `443`;
- `users[].device_limit`: the panel's per-user limit is used when `ApiConfig.DeviceLimit` is 0; a non-zero local
  value wins;
- `routes[].match` (array) feeds the `block` audit rules and `dns` routes; `action_value` may be empty.

Not supported yet (same as the Go version; none of these prevents VMess/VLESS/Trojan/Shadowsocks nodes from
starting):

- Xboard node types Hysteria / TUIC / AnyTLS / SOCKS / HTTP / Mieru / Naive;
- node-level `multiplex`, `utls`, `ech`, `custom_outbounds`, `custom_routes`, `cert_config` (use the local
  `CertConfig` for certificates);
- Shadowsocks SIP003 `plugin` / `plugin_opts` (Xboard no longer sends `obfs` / `obfs_settings`);
- `alivelist` / `alive` / `status` reporting (node online state is still refreshed by `touchNode` on each `/user`
  fetch; device counts come from the local access log).

---

## 6. Configuration reference

The complete field reference lives in [`config/config.yml.example`](../../config/config.yml.example) and `src/config.rs`. Common top-level fields:

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `Log.Level` | string | `none` | xray log level: `none/error/warning/info/debug` |
| `Log.AccessPath` | string | empty | Access log path; `<config dir>/access.log` when empty |
| `Log.ErrorPath` | string | empty | xray error log path (stdout when empty) |
| `DnsConfigPath` | string | empty | Custom DNS JSON (e.g. `dns.json`) |
| `RouteConfigPath` | string | empty | Custom routing JSON (e.g. `route.json`) |
| `InboundConfigPath` | string | empty | Custom inbound JSON array (e.g. `custom_inbound.json`) |
| `OutboundConfigPath` | string | empty | Custom outbound JSON array (e.g. `custom_outbound.json`) |
| `ConnectionConfig.*` | number | 4/30/2/4/64 | Written into xray `policy.levels."0"` |
| `Nodes[]` | list | — | Node list |

Common `Nodes[]` fields:

| Field | Description |
| --- | --- |
| `PanelType` | `SSpanel` / `NewV2board` / `V2board` / `Xboard` / `PMpanel` / `Proxypanel` / `V2RaySocks` / `GoV2Panel` / `BunPanel` |
| `ApiConfig.ApiHost` / `ApiKey` / `NodeID` / `NodeType` | Panel URL, key, node ID, node type (`V2ray` / `Vmess` / `Vless` / `Trojan` / `Shadowsocks` / `Shadowsocks-Plugin`) |
| `ApiConfig.Timeout` | Request timeout in seconds (0 → 5 s), 3 retries |
| `ApiConfig.EnableVless` / `VlessFlow` | Enable VLESS and its flow (e.g. `xtls-rprx-vision`) |
| `ApiConfig.SpeedLimit` / `DeviceLimit` | Local rate limit (Mbps) / local device limit; > 0 overrides the panel |
| `ApiConfig.RuleListPath` | Local audit rule file (one regex per line, id=-1) |
| `ControllerConfig.ListenIP` / `SendIP` | Inbound listen IP / outbound `sendThrough` (default `0.0.0.0`) |
| `ControllerConfig.UpdatePeriodic` | Monitor interval in seconds, default 60 |
| `ControllerConfig.CertConfig` | Certificate mode and DNS-01 provider (`CertMode` / `CertDomain` / `Provider` / `DNSEnv`, …) |

---

## 7. Architecture and data flow

```
                    ┌────────────────────────── xrayr (Rust) ──────────────────────────┐
  panel HTTP API ◄──►│ api/  7 panel clients (ETag/304, retries, rule/traffic/online/illegal reporting) │
 (SSpanel/V2board…) │                                                                    │
                    │ service/controller  per-node periodic tasks:                          │
                    │   node_monitor (node/user sync)  user_monitor (status/traffic/online/illegal) │
                    │   cert_monitor (ACME renewal)                                        │
                    │ runtime/App  orchestration, config generation, hot reload, xray restart │
                    │ cert/  ACME(HTTP-01/DNS-01) + DER/CSR                                │
                    └───────┬───────────────────────────────▲────────────────────────────┘
                            │ write config.json, spawn      │ gRPC 127.0.0.1:<api_port>
                            │ `xray run -c config.json`     │ HandlerService.AlterInbound(Add/RemoveUser)
                            ▼                               │ StatsService.GetStats / LoggerService
                    ┌───────────────┐                       │
                    │  xray-core    │───────────────────────┘
                    │ (external proc)│
                    └───────┬───────┘
                            │ write access.log
                            ▼
              common/accesslog  tail + parse (src_ip / dest / inbound / email)
                            │ broadcast
              ┌─────────────┴──────────────┐
              ▼                            ▼
        limiter online IPs/device limit   rule audit rule matching
              │                            │
              └──── results aggregated and reported by controller.user_monitor ────┘
```

- **Config generation**: at startup `Log`, `api` (`HandlerService`/`StatsService`/`LoggerService`), `stats`,
  `policy`, `dns`, `inbounds`, `outbounds`, `routing` are merged into `config.json`, then
  `xray run -c config.json` starts xray. The inbound tag matches the Go `buildNodeTag()`: `{NodeType}_{ListenIP}_{Port}`.
- **Dynamic user management**: users are added/removed through `AlterInbound` + `AddUserOperation` /
  `RemoveUserOperation`; user emails are always `{inboundTag}|{email}|{uid}`, and the traffic counters are named
  `user>>>{email}>>>traffic>>>uplink|downlink`.
- **Access log**: always generated; `common/accesslog.rs` tails it from the end (200 ms polling, handles truncation
  and rotation), parses `accepted` lines into `src_ip`, `tcp|udp:host:port`, inbound/outbound tag and `email`, and
  broadcasts them to the limiter and the rule manager.
- **Module mapping**: `api/*` ↔ 7 panel clients, `panel/panel.go` ↔ `src/runtime.rs`, `common/limiter` ↔
  `src/common/limiter.rs` + `redis_mini.rs`, `common/mylego` ↔ `src/cert/*`, `app/mydispatcher` is replaced by
  `src/common/accesslog.rs` + limiter/rule.

---

## 8. Differences from the upstream Go version and known limitations

| Item | Go version | Rust version |
| --- | --- | --- |
| xray-core | embedded (with custom mydispatcher) | external `xray` process + local gRPC |
| Node config changes | hot add/remove of inbounds in-process | rebuild `config.json` and restart xray, re-register all users (existing connections drop once) |
| Per-user rate limit / device rejection / rule blocking on the data plane | enforced directly in the dispatcher | full control-plane decision and accounting, **the data plane does not drop or block** (use `tc`/`nftables` or panel-side support) |
| Certificate TLS-ALPN-01 (`CertMode: tls`) | supported by lego | not implemented; returns a clear error — use `http`/`dns`/`file` |
| DNS-01 providers | all lego providers | `cloudflare`, `alidns`/`aliyun`, `exec`/`manual` (`DNS_HOOK`) |
| Online IP semantics | reset after every report | sliding window (`2×UpdatePeriodic`, at least 60 s) |
| Global device-limit boundary | allows deviceLimit+1 IPs | rejects a new IP when `len(ipMap) >= deviceLimit` (boundary fixed) |
| Dependencies | Go modules | some crates pinned to exact versions for C-compiler-free builds (see `Cargo.toml`) |
| Panel objects sent as `null` / `[]` (Xboard, PHP panels) | `encoding/json` silently ignores them | deserialized as zero values; no more startup failures on `invalid type: null` |
| VLESS transport key spelling | only `network_settings` when `EnableVless` | the spelling that carries data wins, so Xboard's `networkSettings` works |
| Panel per-user `device_limit` (Xboard) | unused (TODO) | effective when `ApiConfig.DeviceLimit` is 0 |
| Optional kernel X-Rust | not supported | select it with `--xray .../x-rust` or `--kernel xrust` (needs X-Rust ≥ 0.1.1): VMess, VLESS (incl. Vision/REALITY), Trojan, Shadowsocks (incl. SS2022) over tcp/ws/httpupgrade/grpc/h2/xhttp/mkcp/quic + TLS/REALITY; gRPC dynamic users / traffic stats / access log like Xray-core; initial users are baked into `config.json`; still no sniffing, geosite/geoip routing, PROXY protocol, TCP header obfuscation, SS-Plugin or non-AEAD multi-user SS |

---

## 9. Building from source

Requirements: Rust stable (edition 2021, 1.80+ recommended).

```bash
cd xrayr-rs
cargo build --release
# output: target/release/xrayr (xrayr.exe on Windows)
```

Notes:

- The HTTP client uses `reqwest` + `native-tls` (schannel on Windows, no C compiler needed; Linux builds need
  `pkg-config` and `libssl-dev`; macOS uses the Security framework).
- `Cargo.toml` pins exact versions of `tokio`, `reqwest`, `clap`, `native-tls` and friends to avoid the
  `raw-dylib` dependency of `windows-sys >= 0.60` / `windows-link` on MinGW tools; with the pins, `cargo build`
  works on the Windows GNU toolchain without a C compiler.
- ACME, x25519, P-256 signing and CSR generation are pure Rust (`p256`, `x25519-dalek`, `sha2`, `hmac`,
  `x509-parser`).
- Multi-platform release assets are built with `--locked`; the lock file is [`Cargo.lock`](../../Cargo.lock).

---

## 10. Testing

```bash
# Unit tests (config, 7 panel parsers, inbound/outbound/user builders, xray config generation,
# access log parsing, limiter, rules, CSR/DER, ACME signing helpers, ...)
cargo test

# gRPC client round-trip tests (built-in h2 mock gRPC server validating AlterInbound/GetStats/RestartLogger frames)
cargo test --test grpc_roundtrip

# End-to-end smoke test: mock SSpanel + fake-xray (implements the gRPC API and writes the access log) + real App
cargo test --features test-utils --test runtime_smoke -- --nocapture
```

`fake-xray` (`src/bin/fake_xray.rs`) is only compiled under the `test-utils` feature and never ships in the release
binary. Current result: **62 unit tests + 2 gRPC integration tests + 1 end-to-end smoke test, all passing**.
The end-to-end test covers: node/user fetch → `config.json` generation → xray startup → gRPC `AddUser` → traffic
read/report/reset → access log parsing → online IP reporting → audit rule hit reporting.

---

## 11. Project structure

```
xrayr-rs/
├── Cargo.toml / Cargo.lock
├── Dockerfile
├── LICENSE                     # MPL-2.0
├── README.md                   # 简体中文
├── docs/readme/                # README.en.md / README.fr.md / README.it.md / README.de.md / README.es.md
├── install.sh                  # Linux management script
├── .github/workflows/release.yml
├── config/                     # example configuration (same as upstream release/config, incl. geoip.dat/geosite.dat)
│   ├── config.yml.example
│   └── custom_inbound.json / custom_outbound.json / dns.json / route.json / rulelist
├── src/
│   ├── main.rs                 # CLI, logging, hot-reload loop
│   ├── lib.rs
│   ├── config.rs               # config model, case-insensitive parsing, defaults
│   ├── runtime.rs              # App: orchestration, xray lifecycle, access event dispatch, node-change reload
│   ├── api/                    # panel API clients (7 implementations + mod.rs)
│   ├── xray/                   # config_gen / inbound / outbound / user / proto / grpc / process management
│   ├── service/controller.rs   # node/user/cert monitoring and reporting
│   ├── common/                 # accesslog / limiter / rule / redis_mini / serverstatus
│   └── cert/                   # acme / der / dns / mod (CertManager)
└── tests/
    ├── grpc_roundtrip.rs
    └── runtime_smoke.rs
```

---

## 12. FAQ

**Q: Why do I need to provide xray-core separately?**
A: The Rust version uses an external core architecture and does not embed xray-core. The Linux one-click installer
downloads it automatically; on other platforms provide `xray` v1.8.20 or newer and point to it with `--xray` or
`XRAY_BIN`.

**Q: I configured rate limits / device limits / audit rules, why don't they take effect on the data plane?**
A: Stock xray-core does not support the Go version's custom dispatcher (per-user rate limiting and connection-level
rejection). The Rust version makes the full decision, keeps the books and reports it in the control plane, but never
drops packets or disconnects. To enforce it for real, handle source IPs with `tc`/`nftables` on the server, or rely
on the panel kicking the user offline.

**Q: Will connections drop when node info changes?**
A: Yes, briefly. On a node change the Rust version rebuilds `config.json` and restarts xray, then re-registers all
node users. That is the main difference between the external-core architecture and the Go version's in-process hot
swap.

**Q: Can `install.sh` be used inside Docker?**
A: No. The script targets the host (systemd / SysV init). For containers use the `Dockerfile` or write your own
orchestration.

**Q: Why is there no Packages page for the release?**
A: This project publishes binary assets under Releases, not GitHub Packages (container images / package registries).

**Q: Why does `CertMode: tls` (TLS-ALPN-01) fail?**
A: TLS-ALPN-01 is not implemented with pure Rust dependencies; use `http`, `dns` or `file` mode instead.

---

## 13. License and acknowledgements

- Released under the [Mozilla Public License 2.0](../../LICENSE).
- Design, configuration layout and behaviour are based on [XrayR](https://git.ftpd.top/subgate/XrayR) (Go, 0.9.4).
- The data plane relies on [Xray-core](https://github.com/XTLS/Xray-core) (v1.8.20 or newer).
