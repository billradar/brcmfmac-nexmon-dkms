#!/usr/bin/env bash
# Build only the exact BCM43455C0 7.45.265 Nexmon firmware patch.
# Never installs firmware, changes alternatives, unloads modules, or reboots.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
NEXMON_SOURCE="$ROOT/vendor/nexmon"
PINNED_NEXMON_COMMIT="1654e1857766df92086dbfbed5ffd288efc9bd8c"
FW_REL="firmwares/bcm43455c0/7_45_265"
PATCH_REL="patches/bcm43455c0/7_45_265/nexmon"
EXPECTED_BASE_SHA256="d608f866582519c0a28d86db43040f4f1b98dd1d153e72e9752586546b4a36c3"
EXPECTED_BASE_SIZE=609309
JOBS="${JOBS:-2}"
OUT_DIR="${OUT_DIR:-$ROOT/build-target/firmware-7.45.265}"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '\n==> %s\n' "$*"; }

[ "$(id -u)" -ne 0 ] || die "Run as the normal user; this build does not need root."
[ "$(uname -m)" = "aarch64" ] || die "Expected aarch64 Raspberry Pi; found $(uname -m)."
[ -d "$NEXMON_SOURCE/.git" ] || [ -f "$NEXMON_SOURCE/.git" ] ||
    die "Nexmon submodule is missing. Run: git submodule update --init --recursive"
[ -f "$NEXMON_SOURCE/setup_env.sh" ] || die "Missing pinned Nexmon setup_env.sh"

ACTUAL_COMMIT="$(git -C "$NEXMON_SOURCE" rev-parse HEAD)"
[ "$ACTUAL_COMMIT" = "$PINNED_NEXMON_COMMIT" ] ||
    die "Nexmon pin mismatch: expected $PINNED_NEXMON_COMMIT, got $ACTUAL_COMMIT"

for cmd in git make gawk zlib-flate arm-none-eabi-gcc xxd strings sha256sum stat; do
    command -v "$cmd" >/dev/null 2>&1 || die "Missing build dependency: $cmd"
done

[ ! -e "$OUT_DIR/cyfmac43455-sdio-standard-nexmon.bin" ] ||
    die "Output already exists. Preserve it and choose another OUT_DIR."

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/bcm43455-fw-7.45.265.XXXXXXXX")"
WORKTREE="$BUILD_ROOT/nexmon"
cleanup() {
    cd "$ROOT" || true
    if [ -d "$WORKTREE" ]; then
        git -C "$NEXMON_SOURCE" worktree remove --force "$WORKTREE" >/dev/null 2>&1 ||
            rm -rf "$WORKTREE"
    fi
    rm -rf "$BUILD_ROOT"
}
trap cleanup EXIT

note "Create isolated pinned Nexmon worktree"
git -C "$NEXMON_SOURCE" worktree add --detach "$WORKTREE" "$PINNED_NEXMON_COMMIT" >/dev/null
[ "$(git -C "$WORKTREE" rev-parse HEAD)" = "$PINNED_NEXMON_COMMIT" ] ||
    die "Isolated worktree commit mismatch"

BASE_FW="$WORKTREE/$FW_REL/cyfmac43455-sdio-standard.bin"
PATCH_DIR="$WORKTREE/$PATCH_REL"
[ -s "$BASE_FW" ] || die "Missing base firmware: $BASE_FW"
[ -f "$PATCH_DIR/Makefile" ] || die "Missing 7.45.265 Nexmon patch Makefile"

BASE_SIZE="$(stat -c '%s' "$BASE_FW")"
BASE_SHA256="$(sha256sum "$BASE_FW" | awk '{print $1}')"
[ "$BASE_SIZE" = "$EXPECTED_BASE_SIZE" ] ||
    die "Base firmware size mismatch: expected $EXPECTED_BASE_SIZE, got $BASE_SIZE"
[ "$BASE_SHA256" = "$EXPECTED_BASE_SHA256" ] ||
    die "Base firmware SHA-256 mismatch: expected $EXPECTED_BASE_SHA256, got $BASE_SHA256"

note "Pinned source and exact base firmware verified"
printf 'Nexmon commit : %s\n' "$ACTUAL_COMMIT"
printf 'Base firmware : %s\n' "$BASE_FW"
printf 'Base size     : %s bytes\n' "$BASE_SIZE"
printf 'Base SHA-256  : %s\n' "$BASE_SHA256"
printf 'Build jobs    : %s\n' "$JOBS"

# setup_env.sh selects the ARM firmware toolchain and exports NEXMON_ROOT.
cd "$WORKTREE"
# shellcheck disable=SC1091
source "$WORKTREE/setup_env.sh"
[ "${NEXMON_ROOT:-}" = "$WORKTREE" ] || die "NEXMON_ROOT was not set to isolated worktree"

note "Build Nexmon build tools"
make -C "$WORKTREE/buildtools" -j"$JOBS"

note "Extract 7.45.265 firmware regions"
make -C "$WORKTREE/$FW_REL" -j"$JOBS"

note "Build patched firmware only (no driver build)"
make -C "$PATCH_DIR" firmware-only -j"$JOBS"

PATCHED_FW="$PATCH_DIR/cyfmac43455-sdio-standard.bin"
[ -s "$PATCHED_FW" ] || die "Firmware-only target did not produce the expected image"

PATCHED_SIZE="$(stat -c '%s' "$PATCHED_FW")"
PATCHED_SHA256="$(sha256sum "$PATCHED_FW" | awk '{print $1}')"
[ "$PATCHED_SIZE" = "$EXPECTED_BASE_SIZE" ] ||
    die "Patched image size mismatch: expected $EXPECTED_BASE_SIZE, got $PATCHED_SIZE"
[ "$PATCHED_SHA256" != "$BASE_SHA256" ] ||
    die "Patched image is byte-identical to the stock base image"

VERSION_MARKER="$(strings -a "$PATCHED_FW" | grep -m1 -E '7\.45\.265 \(28bca26 CY nexmon\.org:' || true)"
[ -n "$VERSION_MARKER" ] || die "Nexmon 7.45.265 version marker not found in output firmware"

mkdir -p "$OUT_DIR"
OUTPUT_FW="$OUT_DIR/cyfmac43455-sdio-standard-nexmon.bin"
install -m 0644 "$PATCHED_FW" "$OUTPUT_FW"

{
    printf 'build_mode=firmware-only; no install, alternatives change, module unload/load, or reboot\n'
    printf 'nexmon_commit=%s\n' "$ACTUAL_COMMIT"
    printf 'firmware_version=7.45.265\n'
    printf 'firmware_fwid_expected=01-b677b91b\n'
    printf 'base_size=%s\n' "$BASE_SIZE"
    printf 'base_sha256=%s\n' "$BASE_SHA256"
    printf 'patched_size=%s\n' "$PATCHED_SIZE"
    printf 'patched_sha256=%s\n' "$PATCHED_SHA256"
    printf 'version_marker=%s\n' "$VERSION_MARKER"
    printf 'output=%s\n' "$OUTPUT_FW"
} | tee "$OUT_DIR/build-report.txt"

note "SUCCESS"
printf 'Patched firmware: %s\n' "$OUTPUT_FW"
printf 'Build report    : %s\n' "$OUT_DIR/build-report.txt"
printf 'The stock firmware remains selected and untouched. Do not install this artifact yet.\n'
