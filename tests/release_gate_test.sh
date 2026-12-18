#!/usr/bin/env bash
# release_gate_test.sh - executable red/green tests for the P0-6 release gate.
#
# Runs on Linux and Git Bash on Windows with bash, GNU coreutils and
# awk/sed/grep only; no real binaries, network, tag, GitHub API or release are touched. All
# fixtures live in a private mktemp directory outside the repository.
#
# Usage: bash tests/release_gate_test.sh
# Exit status: 0 only if every test passes.

set -uo pipefail
export LC_ALL=C

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
GATE="$REPO_ROOT/scripts/release-gate.sh"
WORKFLOW="$REPO_ROOT/.github/workflows/release.yml"

WORK=$(mktemp -d) || { echo "mktemp failed" >&2; exit 1; }
cleanup() { rm -rf -- "$WORK"; }
trap cleanup EXIT

PASS=0
FAIL=0
TOTAL=0
LAST_OUT="$WORK/last.out"

pass() {
  TOTAL=$((TOTAL + 1)); PASS=$((PASS + 1))
  printf 'ok %d - %s\n' "$TOTAL" "$1"
}

fail() {
  TOTAL=$((TOTAL + 1)); FAIL=$((FAIL + 1))
  printf 'not ok %d - %s\n' "$TOTAL" "$1"
  if [ -f "$LAST_OUT" ]; then
    sed -e 's/^/    # /' "$LAST_OUT" | tail -n 20
  fi
}

# ---------------------------------------------------------------------------
# Executable assertions
# ---------------------------------------------------------------------------

expect_success() {
  local desc=$1
  shift
  if "$@" >"$LAST_OUT" 2>&1; then
    pass "$desc"
  else
    fail "$desc"
  fi
}

# expect_reject <description> <needle> <command...>
# The command must exit non-zero and its output must contain <needle>.
expect_reject() {
  local desc=$1 needle=$2
  shift 2
  if "$@" >"$LAST_OUT" 2>&1; then
    fail "$desc (unexpectedly exited 0)"
    return 0
  fi
  if [ -n "$needle" ] && ! grep -Fq -- "$needle" "$LAST_OUT"; then
    fail "$desc (missing expected diagnostic: $needle)"
    return 0
  fi
  pass "$desc"
}

# expect_gate_reject <description> <sums-path> <needle> <command...>
# Stronger negative assertion for `verify`: non-zero exit, expected diagnostic,
# the final checksum path does not exist and no temp manifest was left behind.
expect_gate_reject() {
  local desc=$1 sums=$2 needle=$3
  shift 3
  if "$@" >"$LAST_OUT" 2>&1; then
    fail "$desc (gate unexpectedly exited 0)"
    return 0
  fi
  if [ -n "$needle" ] && ! grep -Fq -- "$needle" "$LAST_OUT"; then
    fail "$desc (missing expected diagnostic: $needle)"
    return 0
  fi
  if [ -e "$sums" ]; then
    fail "$desc (gate failed but a checksum file exists at $sums)"
    return 0
  fi
  local outdir
  outdir=$(dirname -- "$sums")
  if [ -d "$outdir" ] && ls -A -- "$outdir" 2>/dev/null | grep -q '^\.SHA256SUMS\.'; then
    fail "$desc (gate failed but left a temporary checksum file in $outdir)"
    return 0
  fi
  pass "$desc"
}

# ---------------------------------------------------------------------------
# Fixture writers (synthetic executables contain only valid headers + bytes)
# ---------------------------------------------------------------------------

make_elf_amd64() {
  { printf '\x7f\x45\x4c\x46\x02\x01\x01\x00'; head -c 8 /dev/zero; printf '\x02\x00\x3e\x00'; head -c 44 /dev/zero; printf 'ELF-amd64-fixture\n'; } >"$1"
}

make_elf_arm64() {
  { printf '\x7f\x45\x4c\x46\x02\x01\x01\x00'; head -c 8 /dev/zero; printf '\x02\x00\xb7\x00'; head -c 44 /dev/zero; printf 'ELF-arm64-fixture\n'; } >"$1"
}

make_elf_armv7() {
  { printf '\x7f\x45\x4c\x46\x01\x01\x01\x00'; head -c 8 /dev/zero; printf '\x02\x00\x28\x00'; head -c 44 /dev/zero; printf 'ELF-armv7-fixture\n'; } >"$1"
}

# make_pe <file> <machine-bytes>; e_lfanew = 0x80, PE signature + machine at 0x80.
make_pe() {
  local file=$1 machine=$2
  {
    printf '\x4d\x5a'
    head -c 58 /dev/zero
    printf '\x80\x00\x00\x00'
    head -c 64 /dev/zero
    printf '\x50\x45\x00\x00'
    printf '%b' "$machine"
    head -c 64 /dev/zero
    printf 'PE-fixture\n'
  } >"$file"
}

make_pe_amd64() { make_pe "$1" '\x64\x86'; }
make_pe_arm64() { make_pe "$1" '\x64\xaa'; }

# make_macho_thin <file> <cputype-bytes-little-endian>
make_macho_thin() {
  local file=$1 cpu=$2
  {
    printf '\xcf\xfa\xed\xfe'
    printf '%b' "$cpu"
    head -c 24 /dev/zero
    printf 'MachO-thin-fixture\n'
  } >"$file"
}

make_macho_amd64() { make_macho_thin "$1" '\x07\x00\x00\x01'; }
make_macho_arm64() { make_macho_thin "$1" '\x0c\x00\x00\x01'; }

# Universal/fat Mach-O with arm64 + x86_64 slices (nfat_arch = 2, 20-byte entries).
make_macho_fat() {
  {
    printf '\xca\xfe\xba\xbe\x00\x00\x00\x02'
    printf '\x01\x00\x00\x0c'
    head -c 16 /dev/zero
    printf '\x01\x00\x00\x07'
    head -c 16 /dev/zero
    printf 'MachO-fat-fixture\n'
  } >"$1"
}

make_valid_dist() {
  local dir=$1
  mkdir -p -- "$dir"
  make_elf_amd64 "$dir/xrayr-linux-amd64"
  make_elf_arm64 "$dir/xrayr-linux-arm64"
  make_elf_armv7 "$dir/xrayr-linux-armv7"
  make_pe_amd64 "$dir/xrayr-windows-amd64.exe"
  make_pe_arm64 "$dir/xrayr-windows-arm64.exe"
  make_macho_amd64 "$dir/xrayr-darwin-amd64"
  make_macho_arm64 "$dir/xrayr-darwin-arm64"
}

make_metadata() {
  local dir=$1 version=$2
  mkdir -p -- "$dir/src"
  cat >"$dir/Cargo.toml" <<EOF
[package]
name = "xrayr"
version = "$version"
edition = "2021"

[dependencies]
serde = "1"
EOF
  cat >"$dir/Cargo.lock" <<EOF
# decoy package first: parser must pick [[package]] name = "xrayr" only
version = 4

[[package]]
name = "serde"
version = "9.9.9"

[[package]]
name = "xrayr"
version = "$version"
dependencies = [
 "serde",
]
EOF
  cat >"$dir/src/main.rs" <<EOF
pub const OTHER_VERSION: &str = "8.8.8";
pub const VERSION: &str = "$version";
fn main() {}
EOF
}

# gate_verify <dist> <metadata-dir> <sums> [tag]
gate_verify() {
  local dist=$1 meta=$2 sums=$3 tag=${4:-v1.2.3}
  bash "$GATE" verify \
    --dist "$dist" \
    --tag "$tag" \
    --sums "$sums" \
    --cargo-toml "$meta/Cargo.toml" \
    --cargo-lock "$meta/Cargo.lock" \
    --main-rs "$meta/src/main.rs"
}

# ---------------------------------------------------------------------------
# Static workflow assertions (fail-closed proof)
# ---------------------------------------------------------------------------

expect_success "GREEN workflow: current release.yml satisfies all static fail-closed assertions" \
  bash "$GATE" check-workflow --workflow "$WORKFLOW"

WF="$WORK/workflows"
mkdir -p -- "$WF"

# M1: historical fail-open condition `always() && ...`.
sed "s|needs.build.result == 'success'|always()|" "$WORKFLOW" >"$WF/always.yml"
if cmp -s "$WORKFLOW" "$WF/always.yml"; then
  fail "RED workflow: always() mutation was actually applied"
else
  expect_reject "RED workflow: historical always() release condition is rejected" "fail-open" \
    bash "$GATE" check-workflow --workflow "$WF/always.yml"
fi

# M2: weaker `!= failure` condition would also enter on cancellation/skip.
sed "s|needs.build.result == 'success'|needs.build.result != 'failure'|" "$WORKFLOW" >"$WF/not-failure.yml"
expect_reject "RED workflow: needs.build.result != 'failure' is rejected" "must be exactly" \
  bash "$GATE" check-workflow --workflow "$WF/not-failure.yml"

# M3: missing `needs: build`.
grep -v '^    needs: build$' "$WORKFLOW" >"$WF/no-needs.yml"
expect_reject "RED workflow: release job without 'needs: build' is rejected" "needs: build" \
  bash "$GATE" check-workflow --workflow "$WF/no-needs.yml"

# M4: job-level continue-on-error weakens gating.
awk '
  $0 == "  release:" { inrel = 1 }
  inrel && !done && $0 == "    runs-on: ubuntu-latest" { print; print "    continue-on-error: true"; done = 1; next }
  { print }
' "$WORKFLOW" >"$WF/continue-on-error.yml"
expect_reject "RED workflow: continue-on-error: true in release job is rejected" "continue-on-error" \
  bash "$GATE" check-workflow --workflow "$WF/continue-on-error.yml"

# M5: a step-level always() would bypass previous step failure.
awk '
  { print }
  $0 == "      - name: Verify release workflow invariants" { print "        if: always()" }
' "$WORKFLOW" >"$WF/step-always.yml"
expect_reject "RED workflow: step-level always() in release job is rejected" "fail-open" \
  bash "$GATE" check-workflow --workflow "$WF/step-always.yml"

# M5b: an arbitrary step-level `if: true` also overrides the default success() continuation.
awk '
  { print }
  $0 == "      - name: Publish release assets and checksums" { print "        if: true" }
' "$WORKFLOW" >"$WF/step-if-true.yml"
expect_reject "RED workflow: arbitrary step-level if override in release job is rejected" "step-level 'if:'" \
  bash "$GATE" check-workflow --workflow "$WF/step-if-true.yml"

# M6: removing the macOS matrix assets (approved TODO must not leak into P0-6).
awk '$1 == "asset:" && $2 ~ /^xrayr-darwin-/ { next } { print }' "$WORKFLOW" >"$WF/no-macos.yml"
expect_reject "RED workflow: dropping/renaming macOS matrix assets is rejected" "build matrix assets" \
  bash "$GATE" check-workflow --workflow "$WF/no-macos.yml"

# M7: publish list omits SHA256SUMS.
awk '$0 ~ /^[[:space:]]+release\/SHA256SUMS[[:space:]]*$/ { next } { print }' "$WORKFLOW" >"$WF/no-sums.yml"
expect_reject "RED workflow: publish list without release/SHA256SUMS is rejected" "publish 'files:'" \
  bash "$GATE" check-workflow --workflow "$WF/no-sums.yml"

# M8: publish list omits one binary.
awk '$1 == "dist/xrayr-darwin-arm64" { next } { print }' "$WORKFLOW" >"$WF/no-binary.yml"
expect_reject "RED workflow: publish list missing one binary is rejected" "publish 'files:'" \
  bash "$GATE" check-workflow --workflow "$WF/no-binary.yml"

# M9: publish list uses a wildcard instead of the explicit 8 files.
awk '
  $0 ~ /^[[:space:]]+dist\/xrayr-/ { next }
  $0 ~ /^[[:space:]]+release\/SHA256SUMS[[:space:]]*$/ { print "            dist/*"; next }
  { print }
' "$WORKFLOW" >"$WF/wildcard.yml"
expect_reject "RED workflow: publish wildcard instead of explicit binaries+SHA256SUMS is rejected" "publish 'files:'" \
  bash "$GATE" check-workflow --workflow "$WF/wildcard.yml"

# M10: release job no longer runs the runtime gate.
awk '$0 ~ /scripts\/release-gate\.sh verify/ { next } { print }' "$WORKFLOW" >"$WF/no-gate.yml"
expect_reject "RED workflow: release job that does not run release-gate.sh verify is rejected" "release-gate.sh verify" \
  bash "$GATE" check-workflow --workflow "$WF/no-gate.yml"

# ---------------------------------------------------------------------------
# Runtime gate: green paths
# ---------------------------------------------------------------------------

FIX="$WORK/fixtures"
make_metadata "$FIX/meta" "1.2.3"
make_valid_dist "$FIX/dist-valid"

expected_names=$(
  printf '%s\n' \
    xrayr-linux-amd64 xrayr-linux-arm64 xrayr-linux-armv7 \
    xrayr-windows-amd64.exe xrayr-windows-arm64.exe \
    xrayr-darwin-amd64 xrayr-darwin-arm64 | sort
)

POS="$WORK/green-basic"
make_valid_dist "$POS/dist"
sums="$POS/release/SHA256SUMS"
if gate_verify "$POS/dist" "$FIX/meta" "$sums" >"$LAST_OUT" 2>&1; then
  pass "GREEN runtime: seven valid binaries + matching v1.2.3 metadata pass the gate"
else
  fail "GREEN runtime: seven valid binaries + matching v1.2.3 metadata pass the gate"
fi

if [ -f "$sums" ]; then
  pass "GREEN checksum: SHA256SUMS exists at the requested output path"
else
  fail "GREEN checksum: SHA256SUMS exists at the requested output path"
fi

line_count=$(wc -l <"$sums" 2>/dev/null | tr -d '[:space:]')
if [ "$line_count" = "7" ]; then
  pass "GREEN checksum: manifest has exactly 7 lines"
else
  fail "GREEN checksum: manifest has exactly 7 lines (got ${line_count:-none})"
fi

actual_names=$(awk '{ sub(/\r$/, "", $0); print $2 }' "$sums" 2>/dev/null | sort)
if [ "$actual_names" = "$expected_names" ]; then
  pass "GREEN checksum: manifest covers exactly the 7 expected asset names"
else
  fail "GREEN checksum: manifest covers exactly the 7 expected asset names"
fi

if awk '{ sub(/\r$/, "", $0); if ($0 !~ /^[0-9a-f]{64}  xrayr-(linux|windows|darwin)-[a-z0-9.-]+$/) bad = 1 } END { exit bad }' "$sums" 2>/dev/null; then
  pass "GREEN checksum: every line is '<64 lowercase hex><two spaces><asset>' LF format"
else
  fail "GREEN checksum: every line is '<64 lowercase hex><two spaces><asset>' LF format"
fi

if ( cd -- "$POS/dist" && sha256sum -c -- "$sums" >"$WORK/sha-check.out" 2>&1 ); then
  ok_count=$(grep -c ': OK$' "$WORK/sha-check.out" 2>/dev/null | tr -d '[:space:]')
  if [ "$ok_count" = "7" ]; then
    pass "GREEN checksum: sha256sum -c reports OK for all 7 binaries"
  else
    fail "GREEN checksum: sha256sum -c reports OK for all 7 binaries (got ${ok_count:-0})"
  fi
else
  cp "$WORK/sha-check.out" "$LAST_OUT" 2>/dev/null || true
  fail "GREEN checksum: sha256sum -c accepts the generated manifest"
fi

# Independent recomputation of one digest, not trusting only sha256sum -c itself.
if command -v sha256sum >/dev/null 2>&1; then
  want=$(sha256sum -- "$POS/dist/xrayr-darwin-arm64" | cut -c1-64)
  got=$(awk '$2 == "xrayr-darwin-arm64" { print $1 }' "$sums")
  if [ -n "$want" ] && [ "$want" = "$got" ]; then
    pass "GREEN checksum: manifest digest matches independent sha256sum of a fixture"
  else
    fail "GREEN checksum: manifest digest matches independent sha256sum of a fixture"
  fi
fi

# Output directory must contain only the final manifest (no temp leftovers).
if [ "$(ls -A -- "$POS/release" 2>/dev/null)" = "SHA256SUMS" ]; then
  pass "GREEN checksum: output directory contains only SHA256SUMS (atomic temp removed)"
else
  fail "GREEN checksum: output directory contains only SHA256SUMS (atomic temp removed)"
fi

# Regenerating over an existing manifest is deterministic/idempotent.
first_sum=$(cat -- "$sums")
if gate_verify "$POS/dist" "$FIX/meta" "$sums" >"$LAST_OUT" 2>&1 && [ "$(cat -- "$sums")" = "$first_sum" ]; then
  pass "GREEN checksum: rerun over existing manifest succeeds with identical content"
else
  fail "GREEN checksum: rerun over existing manifest succeeds with identical content"
fi

# Thin or universal/fat Mach-O are both accepted for macOS assets.
FAT="$WORK/green-fat-macho"
make_valid_dist "$FAT/dist"
make_macho_fat "$FAT/dist/xrayr-darwin-amd64"
make_macho_fat "$FAT/dist/xrayr-darwin-arm64"
fat_sums="$FAT/release/SHA256SUMS"
if gate_verify "$FAT/dist" "$FIX/meta" "$fat_sums" >"$LAST_OUT" 2>&1; then
  pass "GREEN macos: universal/fat Mach-O with the expected slice is accepted"
else
  fail "GREEN macos: universal/fat Mach-O with the expected slice is accepted"
fi

# Integration: the real Cargo.toml/Cargo.lock/src/main.rs on this branch agree.
REAL="$WORK/green-real-metadata"
make_valid_dist "$REAL/dist"
real_version=$(sed -n 's/^pub const VERSION: &str = "\([0-9][0-9.]*\)";.*/\1/p' "$REPO_ROOT/src/main.rs" | tr -d '\r' | head -n 1)
if [ -n "$real_version" ] && bash "$GATE" verify \
    --dist "$REAL/dist" --tag "v$real_version" --sums "$REAL/release/SHA256SUMS" \
    --cargo-toml "$REPO_ROOT/Cargo.toml" --cargo-lock "$REPO_ROOT/Cargo.lock" --main-rs "$REPO_ROOT/src/main.rs" \
    >"$LAST_OUT" 2>&1; then
  pass "GREEN repo metadata: tag v$real_version matches Cargo.toml, Cargo.lock xrayr, src/main.rs VERSION"
else
  fail "GREEN repo metadata: tag v$real_version matches Cargo.toml, Cargo.lock xrayr, src/main.rs VERSION"
fi

# ---------------------------------------------------------------------------
# Runtime gate: red paths. Each asserts non-zero exit, specific diagnostic,
# and no checksum file (or temp) produced.
# ---------------------------------------------------------------------------

# Helper: fresh dist + fresh output location under a unique case directory.
new_case() {
  local name=$1
  local dir="$WORK/neg-$name"
  make_valid_dist "$dir/dist"
  CASE_DIR="$dir"
  CASE_DIST="$dir/dist"
  CASE_SUMS="$dir/out/release/SHA256SUMS"
}

# 1. Missing asset.
new_case missing-asset
rm -f -- "$CASE_DIST/xrayr-linux-armv7"
expect_gate_reject "RED missing asset: xrayr-linux-armv7 absent -> non-zero, no checksum" \
  "$CASE_SUMS" "missing expected asset: xrayr-linux-armv7" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

# 2. Zero-byte asset.
new_case zero-byte
: >"$CASE_DIST/xrayr-windows-arm64.exe"
expect_gate_reject "RED zero-byte asset: 0-byte Windows binary -> non-zero, no checksum" \
  "$CASE_SUMS" "asset is empty (0 bytes): xrayr-windows-arm64.exe" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

# 3. Wrong format per platform.
new_case wrong-format-linux
printf '#!/bin/sh\necho not an ELF binary\n' >"$CASE_DIST/xrayr-linux-amd64"
expect_gate_reject "RED format: shell script disguised as Linux asset is rejected" \
  "$CASE_SUMS" "xrayr-linux-amd64: not an ELF binary" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

new_case wrong-format-windows
cp -- "$CASE_DIST/xrayr-linux-amd64" "$CASE_DIST/xrayr-windows-amd64.exe"
expect_gate_reject "RED format: ELF renamed to .exe is rejected (not PE/MZ)" \
  "$CASE_SUMS" "xrayr-windows-amd64.exe: not a Windows PE/MZ binary" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

new_case wrong-format-macos
cp -- "$CASE_DIST/xrayr-linux-amd64" "$CASE_DIST/xrayr-darwin-amd64"
expect_gate_reject "RED format: ELF renamed to darwin asset is rejected (not Mach-O)" \
  "$CASE_SUMS" "xrayr-darwin-amd64: not a supported Mach-O thin/fat binary" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

# 3b. Right platform magic but wrong CPU architecture.
new_case wrong-arch-linux
cp -- "$CASE_DIST/xrayr-linux-amd64" "$CASE_DIST/xrayr-linux-arm64"
expect_gate_reject "RED arch: amd64 ELF under xrayr-linux-arm64 is rejected" \
  "$CASE_SUMS" "xrayr-linux-arm64: ELF e_machine 3e00 is not AArch64" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

new_case wrong-arch-windows
make_pe_amd64 "$CASE_DIST/xrayr-windows-arm64.exe"
expect_gate_reject "RED arch: amd64 PE under xrayr-windows-arm64.exe is rejected" \
  "$CASE_SUMS" "xrayr-windows-arm64.exe: PE machine 6486 does not match arm64" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

new_case wrong-arch-macos
make_macho_amd64 "$CASE_DIST/xrayr-darwin-arm64"
expect_gate_reject "RED arch: x86_64 Mach-O under xrayr-darwin-arm64 is rejected" \
  "$CASE_SUMS" "xrayr-darwin-arm64: Mach-O thin CPU type bytes 07000001 do not match arm64" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

# 4. Extra/unknown files in dist, including hidden ones.
new_case extra-asset
printf 'unexpected\n' >"$CASE_DIST/xrayr-freebsd-amd64"
expect_gate_reject "RED extra asset: unknown eighth binary in dist -> non-zero, no checksum" \
  "$CASE_SUMS" "unexpected entry in dist: 'xrayr-freebsd-amd64'" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

new_case extra-hidden
printf 'junk\n' >"$CASE_DIST/.DS_Store"
expect_gate_reject "RED extra hidden file: .DS_Store in dist is rejected" \
  "$CASE_SUMS" "unexpected entry in dist: '.DS_Store'" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

new_case extra-subdir
mkdir -p -- "$CASE_DIST/extra"
expect_gate_reject "RED extra directory: subdirectory in dist is rejected" \
  "$CASE_SUMS" "unexpected entry in dist: 'extra' (directory)" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

# 4b. Expected name that is not a regular file.
new_case asset-is-dir
rm -f -- "$CASE_DIST/xrayr-linux-amd64"
mkdir -p -- "$CASE_DIST/xrayr-linux-amd64"
expect_gate_reject "RED non-regular: directory named like an expected asset is rejected" \
  "$CASE_SUMS" "expected asset is not a regular file: xrayr-linux-amd64" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

# 5. Tag/version drift: tag vs each source, and each source vs a matching tag.
new_case tag-mismatch
expect_gate_reject "RED version: tag v1.2.4 with 1.2.3 sources -> non-zero, no checksum" \
  "$CASE_SUMS" "version mismatch: tag v1.2.4 implies 1.2.4, but" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS" "v1.2.4"

new_case toml-mismatch
make_metadata "$CASE_DIR/meta" "1.2.3"
sed -i 's/^version = "1.2.3"$/version = "9.9.9"/' "$CASE_DIR/meta/Cargo.toml"
expect_gate_reject "RED version: Cargo.toml version drift is rejected" \
  "$CASE_SUMS" "Cargo.toml has 9.9.9" \
  gate_verify "$CASE_DIST" "$CASE_DIR/meta" "$CASE_SUMS"

new_case lock-mismatch
make_metadata "$CASE_DIR/meta" "1.2.3"
awk '
  /^name = "xrayr"$/ { seen = 1; print; next }
  seen && /^version = "1\.2\.3"$/ { print "version = \"9.9.9\""; seen = 0; next }
  { print }
' "$CASE_DIR/meta/Cargo.lock" >"$CASE_DIR/meta/Cargo.lock.tmp"
mv -- "$CASE_DIR/meta/Cargo.lock.tmp" "$CASE_DIR/meta/Cargo.lock"
expect_gate_reject "RED version: Cargo.lock xrayr package version drift is rejected" \
  "$CASE_SUMS" "Cargo.lock (package xrayr) has 9.9.9" \
  gate_verify "$CASE_DIST" "$CASE_DIR/meta" "$CASE_SUMS"

new_case main-mismatch
make_metadata "$CASE_DIR/meta" "1.2.3"
sed -i 's/^pub const VERSION: &str = "1.2.3";$/pub const VERSION: \&str = "9.9.9";/' "$CASE_DIR/meta/src/main.rs"
expect_gate_reject "RED version: src/main.rs VERSION drift is rejected" \
  "$CASE_SUMS" "src/main.rs VERSION is 9.9.9" \
  gate_verify "$CASE_DIST" "$CASE_DIR/meta" "$CASE_SUMS"

# 6. Malformed tags must fail before any checksum is created.
new_case tag-no-v
expect_gate_reject "RED tag: '1.2.3' without leading v is rejected" \
  "$CASE_SUMS" "not in the required vX.Y.Z form" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS" "1.2.3"

new_case tag-prerelease
expect_gate_reject "RED tag: prerelease suffix 'v1.2.3-rc1' is not accepted as vX.Y.Z" \
  "$CASE_SUMS" "not in the required vX.Y.Z form" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS" "v1.2.3-rc1"

# 7. Missing inputs fail closed rather than treating dist as empty/valid.
new_case missing-dist
rm -rf -- "$CASE_DIR/dist"
expect_gate_reject "RED missing dist directory: rejected without checksum" \
  "$CASE_SUMS" "dist directory does not exist" \
  gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_SUMS"

# 8. A stale manifest must not be created or rewritten when validation fails.
new_case stale-output
printf 'STALE SENTINEL\n' >"$CASE_DIR/stale-sums"
rm -f -- "$CASE_DIST/xrayr-darwin-amd64"
if gate_verify "$CASE_DIST" "$FIX/meta" "$CASE_DIR/stale-sums" >"$LAST_OUT" 2>&1; then
  fail "RED stale checksum: failed verification must not exit 0"
elif [ "$(cat -- "$CASE_DIR/stale-sums")" = "STALE SENTINEL" ]; then
  pass "RED stale checksum: failed verification does not overwrite an existing manifest"
else
  fail "RED stale checksum: failed verification does not overwrite an existing manifest"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

printf '\n# %d passed, %d failed, %d total\n' "$PASS" "$FAIL" "$TOTAL"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
exit 0
