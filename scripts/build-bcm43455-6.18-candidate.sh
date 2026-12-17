#!/usr/bin/env bash
# Build the pinned Nexmon 6.18 brcmfmac candidate against the running kernel.
# BUILD ONLY: never installs, unloads, depmods, signs, or loads a module.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
KVER="${KVER:-$(uname -r)}"
KDIR="${KDIR:-/lib/modules/$KVER/build}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"
OUT_DIR="${OUT_DIR:-$ROOT/build-target/nexmon-6.18/$KVER}"
PINNED_NEXMON_COMMIT="1654e1857766df92086dbfbed5ffd288efc9bd8c"
SOURCE="$ROOT/vendor/nexmon/patches/driver/brcmfmac_6.18.y-nexmon"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '\n==> %s\n' "$*"; }

[ "$(uname -m)" = aarch64 ] || die "Expected aarch64 target; found $(uname -m)."
[ -d "$KDIR" ] || die "Kernel headers not found: $KDIR"
[ -f "$KDIR/Makefile" ] || die "Missing kernel build Makefile: $KDIR/Makefile"
[ -f "$KDIR/Module.symvers" ] || die "Missing kernel Module.symvers: $KDIR/Module.symvers"
[ -f "$KDIR/.config" ] || die "Missing kernel config: $KDIR/.config"
[ -f "$SOURCE/Makefile" ] || die "Nexmon submodule missing. Run: git submodule update --init --recursive"

ACTUAL_COMMIT="$(git -C "$ROOT/vendor/nexmon" rev-parse HEAD)"
[ "$ACTUAL_COMMIT" = "$PINNED_NEXMON_COMMIT" ] ||
    die "Nexmon source pin mismatch: expected $PINNED_NEXMON_COMMIT, got $ACTUAL_COMMIT"

HEADER_RELEASE="$(make -s -C "$KDIR" kernelrelease)"
[ "$HEADER_RELEASE" = "$KVER" ] ||
    die "Kernel mismatch: running=$KVER headers=$HEADER_RELEASE"

for expected in \
    'CONFIG_BRCMFMAC=m' \
    'CONFIG_BRCMFMAC_SDIO=y' \
    'CONFIG_BRCMFMAC_PROTO_BCDC=y'; do
    grep -qx "$expected" "$KDIR/.config" ||
        die "Target kernel config does not contain: $expected"
done

note "Pinned source and target"
printf 'Nexmon commit : %s\n' "$ACTUAL_COMMIT"
printf 'source tree   : %s\n' "$SOURCE"
printf 'running kernel: %s\n' "$KVER"
printf 'headers       : %s\n' "$KDIR"
printf 'header release: %s\n' "$HEADER_RELEASE"
printf 'architecture  : %s\n' "$(uname -m)"
printf 'jobs          : %s\n' "$JOBS"
printf 'Module.symvers: %s\n' "$(stat -c '%s bytes' "$KDIR/Module.symvers")"

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/brcmfmac-nexmon-6.18.XXXXXXXX")"
cleanup() { rm -rf "$BUILD_ROOT"; }
trap cleanup EXIT
mkdir -p "$BUILD_ROOT/src"
tar -C "$SOURCE" --exclude='./.git' -cf - . | tar -C "$BUILD_ROOT/src" -xf -

note "Compile-only build"
make -C "$KDIR" M="$BUILD_ROOT/src" \
    CONFIG_BRCMFMAC=m \
    CONFIG_BRCMFMAC_SDIO=y \
    CONFIG_BRCMFMAC_PROTO_BCDC=y \
    CONFIG_BRCMFMAC_PROTO_MSGBUF=n \
    modules -j"$JOBS"

MODULE="$BUILD_ROOT/src/brcmfmac.ko"
[ -s "$MODULE" ] || die "Build completed without producing brcmfmac.ko"
MODULE_RELEASE="$(modinfo -F vermagic "$MODULE" | awk '{print $1}')"
[ "$MODULE_RELEASE" = "$KVER" ] ||
    die "Built module vermagic mismatch: expected $KVER, got $MODULE_RELEASE"

mkdir -p "$OUT_DIR"
install -m 0644 "$MODULE" "$OUT_DIR/brcmfmac.ko"
modinfo "$OUT_DIR/brcmfmac.ko" > "$OUT_DIR/modinfo.txt"
{
    printf 'running_kernel=%s\n' "$KVER"
    printf 'headers=%s\n' "$KDIR"
    printf 'nexmon_commit=%s\n' "$ACTUAL_COMMIT"
    printf 'module_vermagic=%s\n' "$(modinfo -F vermagic "$OUT_DIR/brcmfmac.ko")"
    printf 'module_depends=%s\n' "$(modinfo -F depends "$OUT_DIR/brcmfmac.ko")"
    printf 'module_srcversion=%s\n' "$(modinfo -F srcversion "$OUT_DIR/brcmfmac.ko")"
    printf 'module_sha256=%s\n' "$(sha256sum "$OUT_DIR/brcmfmac.ko" | awk '{print $1}')"
    printf 'build_mode=compile-only; not installed, unloaded, or loaded\n'
} | tee "$OUT_DIR/build-report.txt"

note "SUCCESS"
printf 'Module: %s\nReport: %s\n' "$OUT_DIR/brcmfmac.ko" "$OUT_DIR/build-report.txt"
printf 'No system module or firmware was modified. Do not load this candidate yet.\n'
