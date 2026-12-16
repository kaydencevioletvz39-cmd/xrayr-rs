#!/usr/bin/env bash
# XrayR-rs 后端管理脚本（Linux，systemd / SysV，不适用于 Docker）
# 用法：
#   xrayr                              # 安装后：打开交互菜单（等同 bash install.sh）
#   xrayr <命令>                       # 等同 bash install.sh <命令>
#   bash install.sh                     # 交互菜单
#   bash install.sh install             # 安装（交互时可选择数据面内核：Xray-core / X-Rust）
#   bash install.sh install --kernel xrust   # 指定内核（xray | xrust）
#   bash install.sh update|uninstall|start|stop|restart|status|log|enable|disable|version|config|upgrade-script
# 环境变量：
#   XRAYR_BIN     指定本地 xrayr 二进制（不从 GitHub Release 下载 / 不从源码构建）
#   KERNEL        数据面内核：xray（Xray-core，默认）或 xrust（X-Rust）；设置后安装时不询问
#   XRAY_BIN      指定 xray-core 二进制路径（默认 /usr/local/bin/xray）
#   XRUST_BIN     指定 X-Rust 二进制安装路径（默认 /usr/local/bin/x-rust）
#   XRAYR_XRUST_SRC  本地 X-Rust 二进制（不从 Release 下载 / 不从源码构建）
#   XRAY_VERSION  xray-core 版本（默认 1.8.20）
#   XRAYR_ASSET   Release 资产后缀（默认按架构：amd64 / arm64 / armv7）
# 注：本脚本仅支持 Linux（systemd / SysV）。Windows / macOS 请直接下载 Release 中的对应二进制：
#   xrayr-windows-amd64.exe / xrayr-windows-arm64.exe / xrayr-darwin-amd64 / xrayr-darwin-arm64

set -o pipefail
# 非登录 shell（如 cron / 部分 SSH 场景）可能缺少标准 PATH
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

APP_NAME="XrayR"
SERVICE_NAME="xrayr"
REPO="kaydencevioletvz39-cmd/xrayr-rs"
BRANCH="main"
INSTALL_DIR="/usr/local/XrayR"
BIN_PATH="$INSTALL_DIR/xrayr"
CONFIG_DIR="/etc/XrayR"
CONFIG_FILE="$CONFIG_DIR/config.yml"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"
XRUST_BIN="${XRUST_BIN:-/usr/local/bin/x-rust}"
XRUST_REPO="kaydencevioletvz39-cmd/X-Rust"
XRUST_BRANCH="main"
XRAY_VERSION="${XRAY_VERSION:-1.8.20}"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
INIT_FILE="/etc/init.d/${SERVICE_NAME}"
SCRIPT_FILE="$INSTALL_DIR/install.sh"
KERNEL_STATE="$INSTALL_DIR/kernel"
CMD_PATH="/usr/local/bin/xrayr"
WRAPPER_MARK="# xrayr-rs management wrapper"
RAW_URL="https://raw.githubusercontent.com/${REPO}/${BRANCH}/install.sh"
RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"
TARBALL_URL="https://github.com/${REPO}/archive/refs/heads/${BRANCH}.tar.gz"
LOG_FILE="/var/log/${SERVICE_NAME}.log"
KERNEL="${KERNEL:-}"
KERNEL_MODE=""
KERNEL_BIN=""
SELECTED_KERNEL=""

if [ -t 1 ]; then
  RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; CYAN='\033[0;36m'; PLAIN='\033[0m'
else
  RED=''; GREEN=''; YELLOW=''; CYAN=''; PLAIN=''
fi

info() { printf '%b\n' "${CYAN}$*${PLAIN}"; }
ok()   { printf '%b\n' "${GREEN}$*${PLAIN}"; }
warn() { printf '%b\n' "${YELLOW}$*${PLAIN}" >&2; }
die()  { printf '%b\n' "${RED}$*${PLAIN}" >&2; exit 1; }

need_root() {
  [ "$(id -u)" -eq 0 ] || die "请使用 root 运行：sudo bash $0"
}

detect_arch() {
  if [ -n "${XRAYR_ASSET:-}" ]; then
    printf '%s' "$XRAYR_ASSET"
    return
  fi
  case "$(uname -m)" in
    x86_64|amd64)   printf 'amd64' ;;
    aarch64|arm64)  printf 'arm64' ;;
    armv7l|armv7)   printf 'armv7' ;;
    *) die "不支持的架构：$(uname -m)" ;;
  esac
}

xray_asset() {
  case "$(uname -m)" in
    x86_64|amd64)   printf 'Xray-linux-64.zip' ;;
    aarch64|arm64)  printf 'Xray-linux-arm64-v8a.zip' ;;
    armv7l|armv7)   printf 'Xray-linux-arm32-v7a.zip' ;;
    *) die "不支持的架构：$(uname -m)" ;;
  esac
}

has_systemd() {
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

pkg_install() {
  # pkg_install <apt包名> <dnf包名> <apk包名>
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$1" >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q "$2" >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q "$2" >/dev/null
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache "$3" >/dev/null
  else
    die "未找到受支持的包管理器，请手动安装：$1"
  fi
}

ensure_cmd() {
  # ensure_cmd <命令> <apt包> <dnf包> <apk包>
  command -v "$1" >/dev/null 2>&1 || pkg_install "$2" "$3" "$4"
}

service_active() {
  if has_systemd; then
    systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null
  elif [ -x "$INIT_FILE" ]; then
    "$INIT_FILE" status >/dev/null 2>&1
  else
    return 1
  fi
}

service_enabled() {
  if has_systemd; then
    systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null
  elif command -v systemctl >/dev/null 2>&1; then
    systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null
  else
    ls /etc/rc?.d/S*"$SERVICE_NAME" >/dev/null 2>&1
  fi
}

svc_start()   { if has_systemd; then systemctl start "$SERVICE_NAME"; else "$INIT_FILE" start; fi; }
svc_stop()    { if has_systemd; then systemctl stop "$SERVICE_NAME"; else "$INIT_FILE" stop; fi; }
svc_restart() { if has_systemd; then systemctl restart "$SERVICE_NAME"; else "$INIT_FILE" restart; fi; }

svc_enable() {
  if has_systemd; then
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || systemctl enable "$SERVICE_NAME"
  elif command -v update-rc.d >/dev/null 2>&1; then
    update-rc.d "$SERVICE_NAME" defaults >/dev/null 2>&1
  elif command -v chkconfig >/dev/null 2>&1; then
    chkconfig "$SERVICE_NAME" on
  else
    warn "无法自动设置开机自启（缺少 systemd / update-rc.d / chkconfig）"
    return 1
  fi
}

svc_disable() {
  if has_systemd; then
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
  elif command -v update-rc.d >/dev/null 2>&1; then
    update-rc.d -f "$SERVICE_NAME" remove >/dev/null 2>&1 || true
  elif command -v chkconfig >/dev/null 2>&1; then
    chkconfig "$SERVICE_NAME" off || true
  fi
}

status_text() {
  if service_active; then printf '已运行'; else printf '已停止'; fi
}

enabled_text() {
  if service_enabled; then printf '是'; else printf '否'; fi
}

# ---------------------------------------------------------------------------
# 数据面内核选择（Xray-core / X-Rust）
# ---------------------------------------------------------------------------

kernel_label() {
  case "$1" in
    xrust) printf 'X-Rust' ;;
    *)     printf 'Xray-core' ;;
  esac
}

# 读取安装时保存的内核选择；没有状态文件时回落到服务文件里的 --xray 路径
current_kernel() {
  local k="" path
  if [ -f "$KERNEL_STATE" ]; then
    k="$(tr -d ' \r\n' < "$KERNEL_STATE" 2>/dev/null)"
  fi
  case "$k" in
    xray|xrust) printf '%s' "$k"; return 0 ;;
  esac
  if [ -f "$SERVICE_FILE" ]; then
    path="$(sed -n 's/^ExecStart=.*--xray[[:space:]]\{1,\}\([^[:space:]]*\).*/\1/p' "$SERVICE_FILE" 2>/dev/null | head -n1)"
    case "$path" in
      *x-rust*|*x_rust*|*xrust*) printf 'xrust'; return 0 ;;
    esac
  fi
  printf 'xray'
}

save_kernel() {
  mkdir -p "$INSTALL_DIR" 2>/dev/null || true
  printf '%s' "$1" > "$KERNEL_STATE" 2>/dev/null || warn "保存内核选择失败：${KERNEL_STATE}"
}

kernel_bin_path() {
  case "$1" in
    xrust) printf '%s' "$XRUST_BIN" ;;
    *)     printf '%s' "$XRAY_BIN" ;;
  esac
}

# 展示内核可选项，结果写入全局变量 SELECTED_KERNEL。
# $1 为默认内核；设置了 KERNEL 环境变量时直接采用，非交互终端不询问。
prompt_kernel() {
  local default="${1:-xray}" choice
  SELECTED_KERNEL="$default"
  case "${KERNEL:-}" in
    xray|xray-core) SELECTED_KERNEL="xray"; return 0 ;;
    xrust|x-rust|X-Rust) SELECTED_KERNEL="xrust"; return 0 ;;
  esac
  if [ ! -t 0 ]; then
    return 0
  fi
  echo
  echo "请选择数据面内核（可选项）："
  echo "  1) Xray-core —— 官方 Xray 内核，功能完整（REALITY / XTLS Vision / XHTTP / mKCP / QUIC 等）【默认】"
  echo "  2) X-Rust    —— Rust 新内核（需 ≥ 0.1.1，优先下载 Release 资产）：VMess / VLESS(含 Vision/REALITY) / Trojan / Shadowsocks(含 SS2022)"
  echo "                  支持 tcp / ws / httpupgrade / grpc / h2 / xhttp / mkcp / quic + TLS/REALITY，"
  echo "                  与 Xray-core 一样提供 gRPC 动态用户 / 流量统计 / access 日志；不支持嗅探、geosite/geoip 路由"
  echo
  read -r -p "请输入选择 [1-2]（默认 1）: " choice || choice=""
  case "$choice" in
    2|xrust|x-rust|X-Rust) SELECTED_KERNEL="xrust" ;;
    *)                     SELECTED_KERNEL="xray" ;;
  esac
}

# ---------------------------------------------------------------------------
# 下载 / 构建 xrayr 二进制
# ---------------------------------------------------------------------------

script_dir() {
  local src="${BASH_SOURCE[0]:-}"
  [ -n "$src" ] && [ -f "$src" ] && dirname "$(readlink -f "$src" 2>/dev/null || printf '%s' "$src")" || printf '.'
}

local_binary() {
  if [ -n "${XRAYR_BIN:-}" ] && [ -x "${XRAYR_BIN}" ]; then
    printf '%s' "$XRAYR_BIN"
    return 0
  fi
  local dir
  dir="$(script_dir)"
  if [ -x "$dir/target/release/xrayr" ]; then
    printf '%s' "$dir/target/release/xrayr"
    return 0
  fi
  return 1
}

ensure_cargo() {
  ensure_cmd git git git git
  ensure_cmd curl curl curl curl
  ensure_cmd tar tar tar tar
  if ! command -v cargo >/dev/null 2>&1; then
    info "安装 Rust 工具链（rustup）..."
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null || die "Rust 工具链安装失败"
  fi
  # shellcheck disable=SC1090
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  command -v cargo >/dev/null 2>&1 || die "未找到 cargo，请手动安装 Rust 后重试"
}

ensure_build_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential pkg-config libssl-dev >/dev/null || \
      warn "依赖安装失败，若构建报错请手动安装 build-essential pkg-config libssl-dev"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q gcc pkgconf-pkg-config openssl-devel >/dev/null || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q gcc pkgconfig openssl-devel >/dev/null || true
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache build-base pkgconf openssl-dev >/dev/null || true
  fi
}

build_from_source() {
  local dest="$1" tmp
  info "未找到可用的 Release 资产，改为从源码构建（需要 Rust 工具链，耗时数分钟）..."
  ensure_cargo
  ensure_build_deps
  tmp="$(mktemp -d)"
  if ! git clone --depth 1 --branch "$BRANCH" "https://github.com/${REPO}.git" "$tmp/src" >/dev/null 2>&1; then
    curl -fsSL "$TARBALL_URL" -o "$tmp/src.tar.gz" || die "下载源码失败"
    mkdir -p "$tmp/src"
    tar -xzf "$tmp/src.tar.gz" -C "$tmp/src" --strip-components=1 || die "解压源码失败"
  fi
  ( cd "$tmp/src" && cargo build --release --locked --bin xrayr ) || die "源码构建失败"
  cp "$tmp/src/target/release/xrayr" "$dest" || die "复制构建产物失败"
  rm -rf "$tmp"
  ok "源码构建完成"
}

local_xrust_binary() {
  if [ -n "${XRAYR_XRUST_SRC:-}" ] && [ -x "${XRAYR_XRUST_SRC}" ]; then
    printf '%s' "${XRAYR_XRUST_SRC}"
    return 0
  fi
  local dir
  dir="$(script_dir)"
  if [ -x "$dir/target/release/x-rust" ]; then
    printf '%s' "$dir/target/release/x-rust"
    return 0
  fi
  return 1
}

build_xrust_from_source() {
  local dest="$1" tmp
  info "未找到可用的 X-Rust Release 资产，改为从源码构建（需要 Rust 与 C 编译器，耗时数分钟）..."
  ensure_cargo
  ensure_build_deps
  tmp="$(mktemp -d)"
  if ! git clone --depth 1 --branch "$XRUST_BRANCH" "https://github.com/${XRUST_REPO}.git" "$tmp/src" >/dev/null 2>&1; then
    curl -fsSL "https://github.com/${XRUST_REPO}/archive/refs/heads/${XRUST_BRANCH}.tar.gz" -o "$tmp/src.tar.gz" || die "下载 X-Rust 源码失败"
    mkdir -p "$tmp/src"
    tar -xzf "$tmp/src.tar.gz" -C "$tmp/src" --strip-components=1 || die "解压 X-Rust 源码失败"
  fi
  ( cd "$tmp/src" && cargo build --release --locked --bin x-rust ) || die "X-Rust 源码构建失败"
  cp "$tmp/src/target/release/x-rust" "$dest" || die "复制 X-Rust 构建产物失败"
  rm -rf "$tmp"
  ok "X-Rust 源码构建完成"
}

fetch_xrust_binary() {
  local dest="$1" tmp asset url
  ensure_cmd curl curl curl curl
  if tmp="$(local_xrust_binary)"; then
    info "使用本地 X-Rust 二进制：$tmp"
    cp "$tmp" "$dest" || die "复制本地 X-Rust 二进制失败"
    chmod +x "$dest"
    return 0
  fi
  asset="x-rust-linux-$(detect_arch)"
  url="https://github.com/${XRUST_REPO}/releases/latest/download/${asset}"
  info "下载最新 X-Rust Release：$url"
  if curl -fsSL --connect-timeout 15 --retry 2 -o "$dest" "$url" 2>/dev/null; then
    chmod +x "$dest"
    ok "下载完成"
    return 0
  fi
  build_xrust_from_source "$dest"
}

install_xrust() {
  if [ -x "$XRUST_BIN" ]; then
    info "已存在 X-Rust：$XRUST_BIN（$("$XRUST_BIN" --version 2>/dev/null | head -n1)）"
    return 0
  fi
  local tmp
  mkdir -p "$(dirname "$XRUST_BIN")" || die "创建目录失败"
  tmp="$(mktemp)"
  fetch_xrust_binary "$tmp"
  install -m 755 "$tmp" "$XRUST_BIN" || die "安装 X-Rust 失败"
  rm -f "$tmp"
  ok "X-Rust 已安装到 $XRUST_BIN"
}

fetch_xrayr_binary() {
  local dest="$1" tmp asset url
  ensure_cmd curl curl curl curl
  if tmp="$(local_binary)"; then
    info "使用本地二进制：$tmp"
    cp "$tmp" "$dest" || die "复制本地二进制失败"
    chmod +x "$dest"
    return 0
  fi

  asset="xrayr-linux-$(detect_arch)"
  url="${RELEASE_BASE}/${asset}"
  info "下载最新 Release：$url"
  if curl -fsSL --connect-timeout 15 --retry 2 -o "$dest" "$url"; then
    chmod +x "$dest"
    ok "下载完成"
    return 0
  fi
  warn "Release 资产不可用（可能尚未发布），尝试源码构建"
  build_from_source "$dest"
}

# ---------------------------------------------------------------------------
# xray-core / 配置文件 / 服务
# ---------------------------------------------------------------------------

install_xray_core() {
  if [ -x "$XRAY_BIN" ]; then
    info "已存在 xray-core：$XRAY_BIN（$("$XRAY_BIN" version 2>/dev/null | head -n1)）"
    return 0
  fi
  ensure_cmd curl curl curl curl
  ensure_cmd unzip unzip unzip unzip
  local asset tmp
  asset="$(xray_asset)"
  tmp="$(mktemp -d)"
  info "下载 xray-core v${XRAY_VERSION}（${asset}）..."
  curl -fsSL --retry 2 -o "$tmp/xray.zip" \
    "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${asset}" \
    || die "xray-core 下载失败，请手动放置到 $XRAY_BIN"
  unzip -q -o "$tmp/xray.zip" xray -d "$tmp" || die "解压 xray-core 失败"
  install -m 755 "$tmp/xray" "$XRAY_BIN" || die "安装 xray-core 失败"
  rm -rf "$tmp"
  ok "xray-core 已安装到 $XRAY_BIN"
}

install_configs() {
  local tmp need=0 f
  for f in config.yml custom_inbound.json custom_outbound.json dns.json route.json rulelist geoip.dat geosite.dat; do
    [ -e "$CONFIG_DIR/$f" ] || need=1
  done
  mkdir -p "$CONFIG_DIR"
  [ "$need" -eq 0 ] && return 0

  tmp="$(mktemp -d)"
  info "下载默认配置文件..."
  ensure_cmd curl curl curl curl
  ensure_cmd tar tar tar tar
  curl -fsSL --retry 2 -o "$tmp/repo.tar.gz" "$TARBALL_URL" || die "下载配置失败"
  tar -xzf "$tmp/repo.tar.gz" -C "$tmp" || die "解压配置失败"
  local src
  src="$(find "$tmp" -maxdepth 2 -type d -name config | head -n1)"
  [ -n "$src" ] || die "源码包中未找到 config 目录"

  [ -e "$CONFIG_DIR/config.yml" ] || cp "$src/config.yml.example" "$CONFIG_DIR/config.yml"
  for f in custom_inbound.json custom_outbound.json dns.json route.json rulelist geoip.dat geosite.dat; do
    [ -e "$CONFIG_DIR/$f" ] || { [ -e "$src/$f" ] && cp "$src/$f" "$CONFIG_DIR/$f"; }
  done
  rm -rf "$tmp"
  ok "配置文件已写入 $CONFIG_DIR（已存在的文件不会被覆盖）"
}

# 把维护脚本自身安装到 $SCRIPT_FILE，供 `xrayr` 命令与菜单调用
install_script_copy() {
  local self="${BASH_SOURCE[0]:-}"
  [ -n "$self" ] && [ -f "$self" ] || return 0
  mkdir -p "$INSTALL_DIR" || return 0
  if [ "$(readlink -f "$self" 2>/dev/null)" = "$(readlink -f "$SCRIPT_FILE" 2>/dev/null)" ]; then
    return 0
  fi
  install -m 755 "$self" "$SCRIPT_FILE" 2>/dev/null || warn "安装维护脚本到 ${SCRIPT_FILE} 失败"
}

# 生成 /usr/local/bin/xrayr 命令入口：
#   无参数 → 管理菜单；-c/--config/x25519/-V/--version → 真实二进制；其余 → 管理脚本子命令
install_cli_wrapper() {
  mkdir -p "$(dirname "$CMD_PATH")" 2>/dev/null || return 0
  if [ -e "$CMD_PATH" ] && ! grep -qF "$WRAPPER_MARK" "$CMD_PATH" 2>/dev/null; then
    warn "检测到已存在的 ${CMD_PATH}（不是本脚本生成的），已跳过；仍可用 bash ${SCRIPT_FILE} 打开管理菜单"
    return 0
  fi
  cat > "$CMD_PATH" <<EOF
#!/usr/bin/env bash
${WRAPPER_MARK}
# 由 XrayR-rs 维护脚本生成，请勿手工修改（重新安装/更新会覆盖）
BIN="${BIN_PATH}"
SCRIPT="${SCRIPT_FILE}"
case "\${1:-}" in
  "")
    [ -f "\$SCRIPT" ] || { echo "未找到管理脚本：\$SCRIPT（请重新运行一键安装脚本）" >&2; exit 1; }
    exec bash "\$SCRIPT" ;;
  -c|--config|x25519|-V|--version)
    [ -x "\$BIN" ] || { echo "未找到 xrayr 二进制：\$BIN" >&2; exit 1; }
    exec "\$BIN" "\$@" ;;
  *)
    [ -f "\$SCRIPT" ] || { echo "未找到管理脚本：\$SCRIPT（请重新运行一键安装脚本）" >&2; exit 1; }
    exec bash "\$SCRIPT" "\$@" ;;
esac
EOF
  chmod 755 "$CMD_PATH" 2>/dev/null || true
}

write_service() {
  if has_systemd; then
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=XrayR (Rust) backend
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${CONFIG_DIR}
Environment=XRAY_LOCATION_ASSET=${CONFIG_DIR}
Environment=XRAY_LOCATION_CONFIG=${CONFIG_DIR}
ExecStart=${BIN_PATH} -c ${CONFIG_FILE} --xray ${KERNEL_BIN}
Restart=on-failure
RestartSec=5
LimitNOFILE=65535
NoNewPrivileges=true
ProtectSystem=true
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload || die "systemctl daemon-reload 失败"
  else
    cat > "$INIT_FILE" <<EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides:          ${SERVICE_NAME}
# Required-Start:    \$network \$remote_fs \$syslog
# Required-Stop:     \$network \$remote_fs \$syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: XrayR (Rust) backend
### END INIT INFO

DAEMON="${BIN_PATH}"
CONFIG="${CONFIG_FILE}"
XRAY="${KERNEL_BIN}"
PIDFILE="/var/run/${SERVICE_NAME}.pid"
LOGFILE="${LOG_FILE}"
NAME="${SERVICE_NAME}"

is_running() { [ -f "\$PIDFILE" ] && kill -0 "\$(cat "\$PIDFILE" 2>/dev/null)" 2>/dev/null; }

start() {
  if is_running; then echo "\$NAME is already running"; return 0; fi
  cd "${CONFIG_DIR}" || return 1
  if command -v start-stop-daemon >/dev/null 2>&1; then
    XRAY_LOCATION_ASSET="${CONFIG_DIR}" XRAY_LOCATION_CONFIG="${CONFIG_DIR}" \\
      start-stop-daemon --start --background --make-pidfile --pidfile "\$PIDFILE" \\
      --chdir "${CONFIG_DIR}" --exec "\$DAEMON" -- -c "\$CONFIG" --xray "\$XRAY"
  else
    XRAY_LOCATION_ASSET="${CONFIG_DIR}" XRAY_LOCATION_CONFIG="${CONFIG_DIR}" \\
      nohup "\$DAEMON" -c "\$CONFIG" --xray "\$XRAY" >>"\$LOGFILE" 2>&1 &
    echo \$! > "\$PIDFILE"
  fi
  sleep 1
  is_running && echo "\$NAME started" || { echo "\$NAME failed to start"; return 1; }
}

stop() {
  if is_running; then
    kill "\$(cat "\$PIDFILE")" 2>/dev/null
    sleep 1
    is_running && kill -9 "\$(cat "\$PIDFILE")" 2>/dev/null
  fi
  rm -f "\$PIDFILE"
  echo "\$NAME stopped"
}

status() {
  if is_running; then echo "\$NAME is running (pid \$(cat "\$PIDFILE"))"; return 0; fi
  echo "\$NAME is not running"; return 3
}

case "\$1" in
  start) start ;;
  stop) stop ;;
  restart|reload) stop; start ;;
  status) status ;;
  *) echo "Usage: \$0 {start|stop|restart|status}"; exit 2 ;;
esac
EOF
    chmod 755 "$INIT_FILE"
  fi
}

# ---------------------------------------------------------------------------
# 操作
# ---------------------------------------------------------------------------

print_install_summary() {
  echo
  ok "${APP_NAME} 安装完成"
  echo "  程序：${BIN_PATH}"
  echo "  内核：$(kernel_label "${KERNEL_MODE:-xray}")（${KERNEL_BIN:-$(kernel_bin_path "${KERNEL_MODE:-xray}")}）"
  echo "  配置：${CONFIG_FILE}"
  echo "  服务：${SERVICE_NAME}"
  echo "  命令：终端输入 xrayr 回车即可打开管理菜单"
  echo
  info "下一步：修改配置后重启服务"
  echo "  ${CONFIG_FILE}（至少填写 Nodes[].ApiConfig 的 ApiHost/ApiKey/NodeID/NodeType）"
  echo "  修改后执行：xrayr restart   或   systemctl restart ${SERVICE_NAME}"
  echo "  切换内核：xrayr switch-kernel（Xray-core / X-Rust）"
  echo
}

do_install() {
  need_root
  if [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then
    warn "检测到 Docker 容器环境：本脚本面向宿主机（systemd/SysV），在容器内可能无法使用。"
  fi
  [ -f "$BIN_PATH" ] && warn "检测到已安装的 ${BIN_PATH}，将执行覆盖安装（配置保留）"

  # 安装前展示数据面内核可选项（KERNEL 环境变量或 --kernel 可跳过询问）
  prompt_kernel "$(current_kernel)"
  KERNEL_MODE="$SELECTED_KERNEL"
  KERNEL_BIN="$(kernel_bin_path "$KERNEL_MODE")"
  info "数据面内核：$(kernel_label "$KERNEL_MODE")（${KERNEL_BIN}）"

  mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" || die "创建目录失败"
  install_configs
  case "$KERNEL_MODE" in
    xrust) install_xrust ;;
    *)     install_xray_core ;;
  esac

  local tmp
  tmp="$(mktemp)"
  fetch_xrayr_binary "$tmp"
  if service_active; then svc_stop >/dev/null 2>&1 || true; fi
  install -m 755 "$tmp" "$BIN_PATH" || die "安装 xrayr 失败"
  rm -f "$tmp"

  write_service
  save_kernel "$KERNEL_MODE"
  install_script_copy
  install_cli_wrapper
  svc_enable || true
  svc_start || die "启动服务失败，请查看日志：$(log_hint)"
  sleep 1
  if ! service_active; then
    die "服务启动后未处于运行状态，请查看日志：$(log_hint)"
  fi
  print_install_summary
}

do_update() {
  need_root
  [ -x "$BIN_PATH" ] || die "尚未安装 ${APP_NAME}，请先执行：bash $0 install"
  KERNEL_MODE="$(current_kernel)"
  KERNEL_BIN="$(kernel_bin_path "$KERNEL_MODE")"
  local was_active=0 tmp
  service_active && was_active=1
  info "更新 ${APP_NAME}（配置保留）..."
  tmp="$(mktemp)"
  fetch_xrayr_binary "$tmp"
  [ "$was_active" -eq 1 ] && { svc_stop >/dev/null 2>&1 || true; }
  install -m 755 "$tmp" "$BIN_PATH" || die "替换二进制失败"
  rm -f "$tmp"
  write_service
  install_script_copy
  install_cli_wrapper
  svc_start || die "启动服务失败，请查看日志：$(log_hint)"
  ok "更新完成：$("$BIN_PATH" version 2>/dev/null | head -n1)"
}

do_uninstall() {
  need_root
  local purge=0
  [ "${PURGE:-0}" = "1" ] && purge=1
  if [ -t 0 ] && [ "$purge" -eq 0 ]; then
    local ans
    read -r -p "是否同时删除配置文件目录 ${CONFIG_DIR} ？[y/N]: " ans
    case "$ans" in y|Y|yes|YES) purge=1 ;; esac
  fi
  svc_stop >/dev/null 2>&1 || true
  svc_disable || true
  rm -f "$SERVICE_FILE" "$INIT_FILE"
  if has_systemd; then systemctl daemon-reload || true; fi
  rm -rf "$INSTALL_DIR"
  if [ -f "$CMD_PATH" ] && grep -qF "$WRAPPER_MARK" "$CMD_PATH" 2>/dev/null; then
    rm -f "$CMD_PATH"
    echo "已删除命令入口：${CMD_PATH}"
  fi
  if [ "$purge" -eq 1 ]; then
    rm -rf "$CONFIG_DIR"
    ok "已卸载 ${APP_NAME}，并删除配置目录 ${CONFIG_DIR}"
  else
    ok "已卸载 ${APP_NAME}（配置保留在 ${CONFIG_DIR}）"
  fi
  echo "内核二进制（${XRAY_BIN} / ${XRUST_BIN}）未删除，如需删除请手动处理。"
}

do_start() {
  need_root
  [ -x "$BIN_PATH" ] || die "尚未安装 ${APP_NAME}，请先执行：bash $0 install"
  svc_start || die "启动失败，请查看日志：$(log_hint)"
  sleep 1
  if service_active; then ok "${APP_NAME} 已启动"; else die "启动失败，请查看日志：$(log_hint)"; fi
}

do_stop() {
  need_root
  svc_stop || true
  ok "${APP_NAME} 已停止"
}

do_restart() {
  need_root
  [ -x "$BIN_PATH" ] || die "尚未安装 ${APP_NAME}，请先执行：bash $0 install"
  svc_restart || die "重启失败，请查看日志：$(log_hint)"
  sleep 1
  if service_active; then ok "${APP_NAME} 已重启"; else die "重启失败，请查看日志：$(log_hint)"; fi
}

do_switch_kernel() {
  need_root
  [ -x "$BIN_PATH" ] || die "尚未安装 ${APP_NAME}，请先执行：bash $0 install"
  local cur
  cur="$(current_kernel)"
  prompt_kernel "$cur"
  KERNEL_MODE="$SELECTED_KERNEL"
  KERNEL_BIN="$(kernel_bin_path "$KERNEL_MODE")"
  if [ "$KERNEL_MODE" = "$cur" ] && [ -x "$KERNEL_BIN" ]; then
    ok "当前内核已是 $(kernel_label "$KERNEL_MODE")（${KERNEL_BIN}）"
    return 0
  fi
  info "切换内核：$(kernel_label "$cur") → $(kernel_label "$KERNEL_MODE")"
  if [ ! -x "$KERNEL_BIN" ]; then
    case "$KERNEL_MODE" in
      xrust) install_xrust ;;
      *)     install_xray_core ;;
    esac
  fi
  save_kernel "$KERNEL_MODE"
  write_service
  if service_active; then
    svc_restart || die "重启服务失败，请查看日志：$(log_hint)"
  else
    svc_start || die "启动服务失败，请查看日志：$(log_hint)"
  fi
  sleep 1
  if service_active; then
    ok "已切换到 $(kernel_label "$KERNEL_MODE")（${KERNEL_BIN}），服务已重启"
  else
    die "切换后服务未运行，请查看日志：$(log_hint)"
  fi
}

log_hint() {
  if has_systemd; then printf 'journalctl -u %s -n 100 --no-pager' "$SERVICE_NAME"; else printf '%s' "$LOG_FILE"; fi
}

do_status() {
  echo "XrayR状态: $(status_text)"
  echo "是否开机自启: $(enabled_text)"
  echo "内核: $(kernel_label "$(current_kernel)")（$(kernel_bin_path "$(current_kernel)")）"
  echo
  if has_systemd && command -v systemctl >/dev/null 2>&1; then
    systemctl status "$SERVICE_NAME" --no-pager -l 2>/dev/null || true
  elif [ -x "$INIT_FILE" ]; then
    "$INIT_FILE" status || true
  fi
  [ -x "$BIN_PATH" ] && echo && "$BIN_PATH" version 2>/dev/null | head -n1
}

do_log() {
  if has_systemd; then
    journalctl -u "$SERVICE_NAME" -n 100 --no-pager -f
  elif [ -f "$LOG_FILE" ]; then
    tail -n 100 -f "$LOG_FILE"
  else
    die "未找到日志"
  fi
}

do_enable() {
  need_root
  svc_enable || die "设置开机自启失败"
  ok "已设置 ${APP_NAME} 开机自启"
}

do_disable() {
  need_root
  svc_disable || die "取消开机自启失败"
  ok "已取消 ${APP_NAME} 开机自启"
}

do_version() {
  local tmp
  if [ -x "$BIN_PATH" ]; then
    "$BIN_PATH" version 2>/dev/null || "$BIN_PATH" --version
  elif tmp="$(local_binary)"; then
    "$tmp" version 2>/dev/null || "$tmp" --version
  else
    echo "XrayR 未安装"
  fi
}

do_config() {
  [ -f "$CONFIG_FILE" ] || die "配置文件不存在：$CONFIG_FILE（请先安装）"
  local editor="${EDITOR:-}"
  if [ -z "$editor" ]; then
    for editor in nano vim vi; do command -v "$editor" >/dev/null 2>&1 && break; editor=""; done
  fi
  if [ -n "$editor" ]; then
    "$editor" "$CONFIG_FILE"
    echo "配置已保存。修改会由 ${APP_NAME} 自动热重载（约 3 秒），也可执行重启。"
  else
    echo "未找到可用的编辑器，请手动编辑：${CONFIG_FILE}"
  fi
}

do_upgrade_script() {
  need_root
  ensure_cmd curl curl curl curl
  local tmp
  tmp="$(mktemp)"
  info "下载最新维护脚本：${RAW_URL}"
  curl -fsSL --retry 2 -o "$tmp" "$RAW_URL" || die "下载脚本失败"
  [ -s "$tmp" ] || die "下载的脚本为空"
  bash -n "$tmp" 2>/dev/null || die "下载的脚本语法校验失败"
  mkdir -p "$INSTALL_DIR"
  install -m 755 "$tmp" "$SCRIPT_FILE" || die "安装脚本失败"
  local self="${BASH_SOURCE[0]:-}"
  if [ -n "$self" ] && [ -f "$self" ] && [ "$(readlink -f "$self" 2>/dev/null)" != "$(readlink -f "$SCRIPT_FILE" 2>/dev/null)" ]; then
    cp "$SCRIPT_FILE" "$self" 2>/dev/null && chmod 755 "$self" 2>/dev/null || true
  fi
  rm -f "$tmp"
  install_cli_wrapper
  ok "维护脚本已更新：${SCRIPT_FILE}"
}

show_help() {
  cat <<EOF
XrayR-rs 后端管理脚本（不适用于 Docker）

用法：
  xrayr                  打开交互菜单（安装后可用，等同 bash install.sh）
  xrayr <命令>           等同 bash install.sh <命令>；-c/x25519 等参数转交真实二进制
  bash $0                交互菜单
  bash $0 <命令> [选项]

命令：
  config            修改配置（${CONFIG_FILE}）
  install           安装 ${APP_NAME}（交互时先选择内核：Xray-core / X-Rust）
  update            更新 ${APP_NAME}（保留配置）
  uninstall         卸载 ${APP_NAME}
  switch-kernel     切换数据面内核（Xray-core / X-Rust）
  start|stop|restart  启动 / 停止 / 重启
  status            查看状态
  log               查看日志（跟随）
  enable|disable    设置 / 取消开机自启
  version           查看版本
  upgrade-script    升级本维护脚本

选项：
  --yes             卸载时不询问，仅删除程序与服务（保留配置）
  --purge           卸载时同时删除配置目录
  --local <path>    使用本地 xrayr 二进制（等同 XRAYR_BIN）
  --xray <path>     指定 xray-core 路径（等同 XRAY_BIN）
  --kernel <name>   数据面内核：xray（Xray-core，默认）或 xrust（X-Rust）
  -h, --help        显示帮助

环境变量：
  KERNEL=xray|xrust      内核选择（设置后安装/切换时不询问）
  XRUST_BIN=<path>       X-Rust 安装路径（默认 /usr/local/bin/x-rust）
  XRAYR_XRUST_SRC=<path> 使用本地 X-Rust 二进制
EOF
}

menu() {
  local choice
  while true; do
    [ -t 1 ] && clear 2>/dev/null || true
    echo "XrayR 后端管理脚本，不适用于docker"
    echo "--- https://github.com/${REPO} ---"
    echo "  0. 修改配置"
    echo "————————————————"
    echo "  1. 安装 XrayR"
    echo "  2. 更新 XrayR"
    echo "  3. 卸载 XrayR"
    echo "————————————————"
    echo "  4. 启动 XrayR"
    echo "  5. 停止 XrayR"
    echo "  6. 重启 XrayR"
    echo "  7. 查看 XrayR 状态"
    echo "  8. 查看 XrayR 日志"
    echo "————————————————"
    echo "  9. 设置 XrayR 开机自启"
    echo " 10. 取消 XrayR 开机自启"
    echo " 11. 切换内核（当前: $(kernel_label "$(current_kernel)")）"
    echo "————————————————"
    echo " 12. 查看 XrayR 版本"
    echo " 13. 升级维护脚本"
    echo
    echo "XrayR状态: $(status_text)"
    echo "是否开机自启: $(enabled_text)"
    echo "内核: $(kernel_label "$(current_kernel)")"
    echo
    read -r -p "请输入选择 [0-13]: " choice || exit 0
    case "$choice" in
      0)  do_config ;;
      1)  do_install ;;
      2)  do_update ;;
      3)  do_uninstall ;;
      4)  do_start ;;
      5)  do_stop ;;
      6)  do_restart ;;
      7)  do_status ;;
      8)  do_log ;;
      9)  do_enable ;;
      10) do_disable ;;
      11) do_switch_kernel ;;
      12) do_version ;;
      13) do_upgrade_script ;;
      *)  warn "输入有误，请输入 0-13" ;;
    esac
    echo
    read -r -p "按回车键继续..." _ || exit 0
  done
}

main() {
  local cmd="${1:-}"
  [ -n "$cmd" ] && shift

  case "$cmd" in
    --local)
      [ -n "${1:-}" ] || die "--local 需要一个二进制路径"
      XRAYR_BIN="$1"; shift; cmd="${1:-}"; [ -n "$cmd" ] && shift ;;
    --xray)
      [ -n "${1:-}" ] || die "--xray 需要一个二进制路径"
      XRAY_BIN="$1"; shift; cmd="${1:-}"; [ -n "$cmd" ] && shift ;;
    --kernel)
      [ -n "${1:-}" ] || die "--kernel 需要 xray 或 xrust"
      KERNEL="$1"; shift; cmd="${1:-}"; [ -n "$cmd" ] && shift ;;
  esac

  while [ $# -gt 0 ]; do
    case "$1" in
      --yes|-y) PURGE=0 ;;
      --purge)  PURGE=1 ;;
      --local)  [ -n "${2:-}" ] || die "--local 需要一个二进制路径"; XRAYR_BIN="$2"; shift ;;
      --xray)   [ -n "${2:-}" ] || die "--xray 需要一个二进制路径"; XRAY_BIN="$2"; shift ;;
      --kernel) [ -n "${2:-}" ] || die "--kernel 需要 xray 或 xrust"; KERNEL="$2"; shift ;;
      -h|--help) show_help; exit 0 ;;
      *) die "未知参数：$1（使用 --help 查看用法）" ;;
    esac
    shift
  done

  case "$cmd" in
    "")             menu ;;
    config)         do_config ;;
    install)        do_install ;;
    update)         do_update ;;
    uninstall)      do_uninstall ;;
    switch-kernel)  do_switch_kernel ;;
    start)          do_start ;;
    stop)           do_stop ;;
    restart)        do_restart ;;
    status)         do_status ;;
    log|logs)       do_log ;;
    enable)         do_enable ;;
    disable)        do_disable ;;
    version)        do_version ;;
    upgrade-script) do_upgrade_script ;;
    -h|--help|help) show_help ;;
    *)              die "未知命令：$cmd（使用 --help 查看用法）" ;;
  esac
}

main "$@"
