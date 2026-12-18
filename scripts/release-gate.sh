#!/usr/bin/env bash
# release-gate.sh - fail-closed release validation for XrayR-rs.
#
# Subcommands:
#   verify --dist DIR --tag TAG [--sums FILE]
#          [--cargo-toml FILE] [--cargo-lock FILE] [--main-rs FILE]
#       Validate the tag against Cargo.toml, Cargo.lock and src/main.rs, then
#       validate that DIR contains exactly the seven expected release binaries:
#       regular non-empty files with the right executable format (and CPU type)
#       for their asset name. Only after every check passes, write a GNU
#       `sha256sum -c` compatible manifest atomically to FILE (default:
#       release/SHA256SUMS). On any failure this command exits non-zero and
#       creates no checksum file.
#
#   check-workflow [--workflow FILE]
#       Static, executable assertions for .github/workflows/release.yml:
#       the release job must need `build`, must run only when build succeeded
#       and the ref is a tag, must not use always()/failure()/cancelled() or
#       continue-on-error, must invoke this gate, must publish exactly the
#       seven binaries plus release/SHA256SUMS, and the build matrix must
#       declare exactly the seven expected assets (including both macOS ones).
#
# Runtime dependencies: bash (4+ for associative arrays), GNU coreutils
# (od, sha256sum, sort, mktemp, mv, mkdir, wc, tr), awk, sed and grep.
# Works on ubuntu-latest and in Git Bash on Windows.

set -euo pipefail
export LC_ALL=C

PROG="release-gate"
TMP_SUMS=""
readonly EXPECTED_ASSETS=(
  "xrayr-linux-amd64"
  "xrayr-linux-arm64"
  "xrayr-linux-armv7"
  "xrayr-windows-amd64.exe"
  "xrayr-windows-arm64.exe"
  "xrayr-darwin-amd64"
  "xrayr-darwin-arm64"
)
readonly CHECKSUM_NAME="release/SHA256SUMS"

log() { printf '[%s] %s\n' "$PROG" "$*"; }
die() { printf '[%s] ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }

cleanup() {
  if [ -n "${TMP_SUMS:-}" ] && [ -f "$TMP_SUMS" ]; then
    rm -f -- "$TMP_SUMS" || true
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage:
  release-gate.sh verify --dist DIR --tag vX.Y.Z [--sums FILE]
                         [--cargo-toml FILE] [--cargo-lock FILE] [--main-rs FILE]
  release-gate.sh check-workflow [--workflow FILE]
  release-gate.sh --help

verify defaults:
  --sums        release/SHA256SUMS
  --cargo-toml  Cargo.toml
  --cargo-lock  Cargo.lock
  --main-rs     src/main.rs
EOF
}

# ---------------------------------------------------------------------------
# Version metadata
# ---------------------------------------------------------------------------

extract_cargo_toml_version() {
  local file=$1
  [ -f "$file" ] || die "required version source not found: $file"
  awk '
    { sub(/\r$/, "", $0) }
    /^[[:space:]]*\[/ {
      in_package = ($0 ~ /^[[:space:]]*\[package\][[:space:]]*$/)
      next
    }
    in_package && /^[[:space:]]*version[[:space:]]*=/ {
      line = $0
      sub(/^[^=]*=[[:space:]]*/, "", line)
      sub(/[[:space:]]*(#.*)?$/, "", line)
      gsub(/^"|"$/, "", line)
      print line
      exit
    }
  ' "$file" | tr -d '\r'
}

extract_cargo_lock_version() {
  local file=$1
  [ -f "$file" ] || die "required version source not found: $file"
  awk '
    { sub(/\r$/, "", $0) }
    /^\[\[package\]\][[:space:]]*$/ { seek = 0; next }
    /^name = "xrayr"[[:space:]]*$/ { seek = 1; next }
    seek && /^version = "/ {
      line = $0
      sub(/^version = "/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ' "$file" | tr -d '\r'
}

extract_main_version() {
  local file=$1
  [ -f "$file" ] || die "required version source not found: $file"
  awk '
    { sub(/\r$/, "", $0) }
    /^[[:space:]]*pub[[:space:]]+const[[:space:]]+VERSION[[:space:]]*:[[:space:]]*&str[[:space:]]*=[[:space:]]*"/ {
      line = $0
      sub(/^[^"]*"/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ' "$file" | tr -d '\r'
}

verify_versions() {
  local tag=$1 cargo_toml=$2 cargo_lock=$3 main_rs=$4
  local tag_version toml_version lock_version main_version

  [[ "$tag" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]] \
    || die "release tag '$tag' is not in the required vX.Y.Z form"
  tag_version=${BASH_REMATCH[1]}

  toml_version=$(extract_cargo_toml_version "$cargo_toml")
  lock_version=$(extract_cargo_lock_version "$cargo_lock")
  main_version=$(extract_main_version "$main_rs")

  [ -n "$toml_version" ] || die "could not read [package].version from $cargo_toml"
  [ -n "$lock_version" ] || die "could not read version of [[package]] name = \"xrayr\" from $cargo_lock"
  [ -n "$main_version" ] || die "could not read pub const VERSION from $main_rs"

  [[ "$toml_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "unexpected version '$toml_version' in $cargo_toml"
  [[ "$lock_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "unexpected xrayr version '$lock_version' in $cargo_lock"
  [[ "$main_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "unexpected VERSION '$main_version' in $main_rs"

  if [ "$toml_version" != "$tag_version" ]; then
    die "version mismatch: tag $tag implies $tag_version, but $cargo_toml has $toml_version"
  fi
  if [ "$lock_version" != "$tag_version" ]; then
    die "version mismatch: tag $tag implies $tag_version, but $cargo_lock (package xrayr) has $lock_version"
  fi
  if [ "$main_version" != "$tag_version" ]; then
    die "version mismatch: tag $tag implies $tag_version, but $main_rs VERSION is $main_version"
  fi
}

# ---------------------------------------------------------------------------
# Binary format validation
# ---------------------------------------------------------------------------

# Print the bytes of $1 starting at decimal offset $2, length $3, as lowercase hex.
od_hex() {
  local file=$1 offset=$2 count=$3
  od -An -tx1 -v -j "$offset" -N "$count" -- "$file" 2>/dev/null | tr -d '[:space:]'
}

file_size() {
  wc -c < "$1" | tr -d '[:space:]'
}

validate_linux() {
  local label=$1 arch=$2 path=$3 hex
  hex=$(od_hex "$path" 0 20)
  [ "${#hex}" -eq 40 ] || die "$label: truncated ELF header (need at least 20 bytes)"
  [ "${hex:0:8}" = "7f454c46" ] || die "$label: not an ELF binary (magic ${hex:0:8})"
  [ "${hex:8:2}" != "00" ] || die "$label: invalid ELF class"
  [ "${hex:10:2}" = "01" ] || die "$label: ELF byte order is not little-endian"
  [ "${hex:12:2}" = "01" ] || die "$label: unsupported ELF identification version"
  case "$arch" in
    amd64)
      [ "${hex:8:2}" = "02" ] || die "$label: expected 64-bit ELF for amd64"
      [ "${hex:36:4}" = "3e00" ] || die "$label: ELF e_machine ${hex:36:4} is not x86-64 (3e00)"
      ;;
    arm64)
      [ "${hex:8:2}" = "02" ] || die "$label: expected 64-bit ELF for arm64"
      [ "${hex:36:4}" = "b700" ] || die "$label: ELF e_machine ${hex:36:4} is not AArch64 (b700)"
      ;;
    armv7)
      [ "${hex:8:2}" = "01" ] || die "$label: expected 32-bit ELF for armv7"
      [ "${hex:36:4}" = "2800" ] || die "$label: ELF e_machine ${hex:36:4} is not ARM (2800)"
      ;;
    *) die "$label: internal error: unknown Linux architecture $arch" ;;
  esac
}

validate_windows() {
  local label=$1 arch=$2 path=$3 size magic lf_hex lfanew pe_hex expected_machine
  magic=$(od_hex "$path" 0 2)
  [ "$magic" = "4d5a" ] || die "$label: not a Windows PE/MZ binary (magic ${magic:-<short>})"
  size=$(file_size "$path")
  [ "$size" -ge 64 ] || die "$label: truncated DOS header (need at least 64 bytes)"
  lf_hex=$(od_hex "$path" 60 4)
  [ "${#lf_hex}" -eq 8 ] || die "$label: truncated DOS e_lfanew field"
  lfanew=$(( 16#${lf_hex:0:2} + 16#${lf_hex:2:2} * 256 + 16#${lf_hex:4:2} * 65536 + 16#${lf_hex:6:2} * 16777216 ))
  if [ "$lfanew" -lt 64 ] || [ $(( lfanew + 6 )) -gt "$size" ]; then
    die "$label: invalid PE header offset e_lfanew=$lfanew (file size $size)"
  fi
  pe_hex=$(od_hex "$path" "$lfanew" 6)
  [ "${#pe_hex}" -eq 12 ] || die "$label: truncated PE header at offset $lfanew"
  [ "${pe_hex:0:8}" = "50450000" ] || die "$label: missing PE\\0\\0 signature at offset $lfanew"
  case "$arch" in
    amd64) expected_machine="6486" ;;
    arm64) expected_machine="64aa" ;;
    *) die "$label: internal error: unknown Windows architecture $arch" ;;
  esac
  [ "${pe_hex:8:4}" = "$expected_machine" ] \
    || die "$label: PE machine ${pe_hex:8:4} does not match $arch (expected $expected_machine)"
}

validate_macos() {
  local label=$1 arch=$2 path=$3 hex magic expected_le expected_be entry_size count i offset cpu size found
  hex=$(od_hex "$path" 0 8)
  [ "${#hex}" -ge 8 ] || die "$label: truncated Mach-O header"
  magic=${hex:0:8}
  case "$arch" in
    amd64) expected_le="07000001"; expected_be="01000007" ;;
    arm64) expected_le="0c000001"; expected_be="0100000c" ;;
    *) die "$label: internal error: unknown macOS architecture $arch" ;;
  esac
  case "$magic" in
    cffaedfe)
      # Thin 64-bit Mach-O, little-endian (MH_MAGIC_64 on disk).
      [ "${#hex}" -eq 16 ] || die "$label: truncated Mach-O 64-bit header"
      cpu=${hex:8:8}
      [ "$cpu" = "$expected_le" ] \
        || die "$label: Mach-O thin CPU type bytes $cpu do not match $arch"
      ;;
    cefaedfe)
      die "$label: 32-bit Mach-O is not valid for $arch"
      ;;
    cafebabe|cafebabf)
      # Universal/fat Mach-O: big-endian header followed by big-endian arch entries.
      if [ "$magic" = "cafebabe" ]; then entry_size=20; else entry_size=32; fi
      [ "${#hex}" -eq 16 ] || die "$label: truncated fat Mach-O header"
      count=$(( 16#${hex:8:8} ))
      [ "$count" -ge 1 ] && [ "$count" -le 64 ] \
        || die "$label: implausible fat Mach-O architecture count: $count"
      size=$(file_size "$path")
      [ "$size" -ge $(( 8 + count * entry_size )) ] \
        || die "$label: fat Mach-O architecture table is truncated"
      found=0
      for (( i = 0; i < count; i++ )); do
        offset=$(( 8 + i * entry_size ))
        cpu=$(od_hex "$path" "$offset" 4)
        if [ "$cpu" = "$expected_be" ]; then found=1; break; fi
      done
      [ "$found" -eq 1 ] || die "$label: fat Mach-O contains no $arch slice"
      ;;
    *)
      die "$label: not a supported Mach-O thin/fat binary (magic $magic)"
      ;;
  esac
}

validate_asset_format() {
  local asset=$1 path=$2
  case "$asset" in
    xrayr-linux-amd64)      validate_linux "$asset" amd64 "$path" ;;
    xrayr-linux-arm64)      validate_linux "$asset" arm64 "$path" ;;
    xrayr-linux-armv7)      validate_linux "$asset" armv7 "$path" ;;
    xrayr-windows-amd64.exe) validate_windows "$asset" amd64 "$path" ;;
    xrayr-windows-arm64.exe) validate_windows "$asset" arm64 "$path" ;;
    xrayr-darwin-amd64)     validate_macos "$asset" amd64 "$path" ;;
    xrayr-darwin-arm64)     validate_macos "$asset" arm64 "$path" ;;
    *) die "internal error: no format mapping for $asset" ;;
  esac
}

validate_dist() {
  local dist=$1
  local -A expected=()
  local asset entry name path kind
  [ -d "$dist" ] || die "dist directory does not exist or is not a directory: $dist"

  for asset in "${EXPECTED_ASSETS[@]}"; do expected["$asset"]=1; done

  # Enumerate every top-level entry, including dotfiles and directories.
  local entries=()
  shopt -s nullglob dotglob
  entries=( "$dist"/* )
  shopt -u dotglob nullglob
  for entry in "${entries[@]}"; do
    name=${entry##*/}
    if [ -z "${expected[$name]+x}" ]; then
      kind="regular file or symlink"
      if [ -L "$entry" ]; then kind="symlink"; elif [ -d "$entry" ]; then kind="directory"; fi
      die "unexpected entry in dist: '$name' ($kind); dist must contain exactly the 7 expected binaries"
    fi
  done

  for asset in "${EXPECTED_ASSETS[@]}"; do
    path="$dist/$asset"
    [ -L "$path" ] && die "asset is a symlink, not a regular file: $asset"
    [ -e "$path" ] || die "missing expected asset: $asset"
    [ -f "$path" ] || die "expected asset is not a regular file: $asset"
    [ -r "$path" ] || die "expected asset is not readable: $asset"
    [ -s "$path" ] || die "asset is empty (0 bytes): $asset"
    validate_asset_format "$asset" "$path"
  done
}

write_checksums() {
  local dist=$1 sums=$2
  local outdir outdir_abs tmp digest_line digest asset line
  [ -n "$sums" ] || die "--sums must not be empty"
  [ ! -d "$sums" ] || die "--sums points to a directory: $sums"
  for asset in "${EXPECTED_ASSETS[@]}"; do
    if [ -e "$sums" ] && [ "$sums" -ef "$dist/$asset" ]; then
      die "--sums must not overwrite an input asset: $sums"
    fi
  done

  outdir=$(dirname -- "$sums")
  [ -n "$outdir" ] || outdir="."
  [ -d "$outdir" ] || mkdir -p -- "$outdir" || die "cannot create checksum output directory: $outdir"
  outdir_abs=$(cd -- "$outdir" && pwd) || die "cannot resolve checksum output directory: $outdir"
  tmp=$(mktemp "$outdir_abs/.SHA256SUMS.XXXXXX") || die "cannot create temporary checksum file in $outdir"
  TMP_SUMS=$tmp

  for asset in "${EXPECTED_ASSETS[@]}"; do
    if ! digest_line=$(sha256sum -- "$dist/$asset"); then
      die "sha256sum failed for $asset"
    fi
    digest=${digest_line:0:64}
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "unexpected sha256sum output for $asset"
    printf '%s  %s\n' "$digest" "$asset" >> "$tmp" || die "cannot write checksum for $asset"
  done

  # Self-check before publishing the manifest; the temp file is removed by the
  # EXIT trap on failure, so a failed run never leaves a ready checksum file.
  if ! ( cd -- "$dist" && sha256sum -c -- "$tmp" >/dev/null 2>&1 ); then
    die "generated checksum manifest failed self-verification"
  fi
  chmod 0644 -- "$tmp" || die "cannot set permissions on checksum file"
  mv -f -- "$tmp" "$sums" || die "cannot move checksum manifest into place: $sums"
  TMP_SUMS=""
}

cmd_verify() {
  local dist="" tag="" sums="release/SHA256SUMS"
  local cargo_toml="Cargo.toml" cargo_lock="Cargo.lock" main_rs="src/main.rs"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dist) [ "$#" -ge 2 ] || die "--dist needs a value"; dist=$2; shift 2 ;;
      --dist=*) dist=${1#*=}; shift ;;
      --tag) [ "$#" -ge 2 ] || die "--tag needs a value"; tag=$2; shift 2 ;;
      --tag=*) tag=${1#*=}; shift ;;
      --sums) [ "$#" -ge 2 ] || die "--sums needs a value"; sums=$2; shift 2 ;;
      --sums=*) sums=${1#*=}; shift ;;
      --cargo-toml) [ "$#" -ge 2 ] || die "--cargo-toml needs a value"; cargo_toml=$2; shift 2 ;;
      --cargo-toml=*) cargo_toml=${1#*=}; shift ;;
      --cargo-lock) [ "$#" -ge 2 ] || die "--cargo-lock needs a value"; cargo_lock=$2; shift 2 ;;
      --cargo-lock=*) cargo_lock=${1#*=}; shift ;;
      --main-rs) [ "$#" -ge 2 ] || die "--main-rs needs a value"; main_rs=$2; shift 2 ;;
      --main-rs=*) main_rs=${1#*=}; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "verify: unknown argument: $1" ;;
    esac
  done
  [ -n "$dist" ] || die "verify: --dist DIR is required"
  [ -n "$tag" ] || die "verify: --tag vX.Y.Z is required"

  verify_versions "$tag" "$cargo_toml" "$cargo_lock" "$main_rs"
  validate_dist "$dist"
  write_checksums "$dist" "$sums"
  log "OK: $tag, ${#EXPECTED_ASSETS[@]} assets verified; wrote $sums"
}

# ---------------------------------------------------------------------------
# Static workflow assertions
# ---------------------------------------------------------------------------

extract_release_job() {
  local workflow=$1
  awk '
    { sub(/\r$/, "", $0) }
    $0 ~ /^  release:[[:space:]]*$/ { inblock = 1; print; next }
    inblock && $0 ~ /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { exit }
    inblock { print }
  ' "$workflow"
}

extract_publish_files() {
  local release_block=$1
  printf '%s\n' "$release_block" | awk '
    /^[[:space:]]*files:[[:space:]]*\|[[:space:]]*$/ {
      match($0, /^[[:space:]]*/); base = RLENGTH; infiles = 1; next
    }
    infiles {
      if ($0 ~ /^[[:space:]]*$/) next
      match($0, /^[[:space:]]*/); indent = RLENGTH
      if (indent <= base) { infiles = 0; next }
      line = $0
      sub(/^[[:space:]]+/, "", line)
      sub(/[[:space:]]+$/, "", line)
      print line
    }
  '
}

cmd_check_workflow() {
  local workflow=".github/workflows/release.yml"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --workflow) [ "$#" -ge 2 ] || die "--workflow needs a value"; workflow=$2; shift 2 ;;
      --workflow=*) workflow=${1#*=}; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "check-workflow: unknown argument: $1" ;;
    esac
  done
  [ -f "$workflow" ] || die "workflow file not found: $workflow"

  local release_block raw_if expr expected_expr
  local actual_assets expected_assets actual_files expected_files

  release_block=$(extract_release_job "$workflow")
  [ -n "$release_block" ] || die "workflow check: no 'release' job found in $workflow"

  printf '%s\n' "$release_block" | grep -Eq '^    needs:[[:space:]]*build[[:space:]]*$' \
    || die "workflow check: release job must declare 'needs: build'"
  printf '%s\n' "$release_block" | grep -Eq '^    runs-on:[[:space:]]*ubuntu-latest[[:space:]]*$' \
    || die "workflow check: release job must run on ubuntu-latest"

  raw_if=$(printf '%s\n' "$release_block" | awk '/^    if:/ { sub(/^    if:[[:space:]]*/, ""); print; exit }')
  [ -n "$raw_if" ] || die "workflow check: release job must have an explicit job-level 'if:' condition"

  # Fail-open constructs are forbidden anywhere in the release job (job or steps).
  if printf '%s\n' "$release_block" | grep -Eq '(^|[^[:alnum:]_])(always|failure|cancelled)[[:space:]]*\('; then
    die "workflow check: release job uses a fail-open condition (always/failure/cancelled)"
  fi
  if printf '%s\n' "$release_block" | grep -Eq '^[[:space:]]*continue-on-error:[[:space:]]*true'; then
    die "workflow check: release job must not set continue-on-error: true"
  fi
  if printf '%s\n' "$release_block" | grep -Eq '^[[:space:]]{8,}if:'; then
    die "workflow check: release job steps must not add step-level 'if:' overrides (default success() continuation required)"
  fi

  expr=$(printf '%s' "$raw_if" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/^\$\{\{[[:space:]]*//; s/[[:space:]]*\}\}$//')
  expected_expr="needs.build.result == 'success' && startsWith(github.ref, 'refs/tags/')"
  if [ "$expr" != "$expected_expr" ]; then
    die "workflow check: release job 'if' must be exactly \"$expected_expr\" (found: $raw_if)"
  fi

  printf '%s\n' "$release_block" | grep -Fq 'scripts/release-gate.sh verify' \
    || die "workflow check: release job must run 'scripts/release-gate.sh verify'"
  printf '%s\n' "$release_block" | grep -Fq -- '--sums release/SHA256SUMS' \
    || die "workflow check: release job must generate release/SHA256SUMS"
  printf '%s\n' "$release_block" | grep -Fq 'uses: softprops/action-gh-release@v2' \
    || die "workflow check: release job must use the release publishing action"
  local gate_line publish_line
  gate_line=$(printf '%s\n' "$release_block" | grep -nF 'scripts/release-gate.sh verify' | head -n 1 | cut -d: -f1)
  publish_line=$(printf '%s\n' "$release_block" | grep -nF 'uses: softprops/action-gh-release@v2' | head -n 1 | cut -d: -f1)
  if [ -z "$gate_line" ] || [ -z "$publish_line" ] || [ "$gate_line" -ge "$publish_line" ]; then
    die "workflow check: release-gate.sh verify must run before the publishing action"
  fi

  expected_assets=$(printf '%s\n' "${EXPECTED_ASSETS[@]}" | sort)
  actual_assets=$(awk '
    { sub(/\r$/, "", $0) }
    /^[[:space:]]+asset:[[:space:]]*[^[:space:]]+/ {
      line = $0
      sub(/^[[:space:]]+asset:[[:space:]]*/, "", line)
      sub(/[[:space:]]+$/, "", line)
      print line
    }
  ' "$workflow" | sort)
  if [ "$actual_assets" != "$expected_assets" ]; then
    die "workflow check: build matrix assets do not match the expected 7 assets (expected: $(printf '%s' "$expected_assets" | tr '\n' ' '); found: $(printf '%s' "$actual_assets" | tr '\n' ' '))"
  fi

  expected_files=$( { for asset in "${EXPECTED_ASSETS[@]}"; do printf 'dist/%s\n' "$asset"; done; printf '%s\n' "$CHECKSUM_NAME"; } | sort )
  actual_files=$(extract_publish_files "$release_block" | sort)
  if [ "$actual_files" != "$expected_files" ]; then
    die "workflow check: publish 'files:' must list exactly the 7 dist binaries plus $CHECKSUM_NAME (expected: $(printf '%s' "$expected_files" | tr '\n' ' '); found: $(printf '%s' "$actual_files" | tr '\n' ' '))"
  fi

  log "workflow OK: fail-closed release job, 7 matrix assets, publish list includes $CHECKSUM_NAME"
}

main() {
  local cmd="${1:-}"
  if [ "$#" -gt 0 ]; then shift; fi
  case "$cmd" in
    verify) cmd_verify "$@" ;;
    check-workflow) cmd_check_workflow "$@" ;;
    -h|--help|help) usage ;;
    "") usage >&2; exit 2 ;;
    *) usage >&2; die "unknown subcommand: $cmd" ;;
  esac
}

main "$@"
