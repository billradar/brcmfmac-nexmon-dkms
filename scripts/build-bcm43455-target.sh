#!/usr/bin/env bash
# Build brcmfmac against the currently running Raspberry Pi kernel headers.
# This script is deliberately build-only: it never installs, unloads, signs,
# depmods, or replaces the system wireless driver.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
KVER="${KVER:-$(uname -r)}"
KDIR="${KDIR:-/lib/modules/$KVER/build}"
OUT_DIR="${OUT_DIR:-$ROOT/build-target/$KVER}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '\n==> %s\n' "$*"; }

[ "$(uname -m)" = aarch64 ] || die "Expected aarch64 target; found $(uname -m)."
[ -d "$KDIR" ] || die "Kernel headers not found: $KDIR"
[ -f "$KDIR/Makefile" ] || die "Missing kernel build Makefile: $KDIR/Makefile"
[ -f "$KDIR/Module.symvers" ] || die "Missing Module.symvers: $KDIR/Module.symvers"
[ -f "$ROOT/Makefile" ] || die "Run this from the repository checkout."

HEADER_RELEASE="$(make -s -C "$KDIR" kernelrelease)"
[ "$HEADER_RELEASE" = "$KVER" ] || die "Kernel mismatch: running=$KVER headers=$HEADER_RELEASE"

CONFIG_FILE="$KDIR/.config"
if [ -r "$CONFIG_FILE" ]; then
    for option in CONFIG_BRCMFMAC CONFIG_BRCMFMAC_SDIO CONFIG_BRCMFMAC_PROTO_BCDC; do
        grep -qE "^(${option}=|# ${option} is not set)" "$CONFIG_FILE" ||
            die "Kernel config does not expose $option"
    done
    grep -q '^CONFIG_BRCMFMAC=m$' "$CONFIG_FILE" ||
        die "Expected CONFIG_BRCMFMAC=m in target kernel config."
    grep -q '^CONFIG_BRCMFMAC_SDIO=y$' "$CONFIG_FILE" ||
        die "Expected CONFIG_BRCMFMAC_SDIO=y in target kernel config."
    grep -q '^CONFIG_BRCMFMAC_PROTO_BCDC=y$' "$CONFIG_FILE" ||
        die "Expected CONFIG_BRCMFMAC_PROTO_BCDC=y in target kernel config."
fi

note "Target"
printf 'running kernel : %s\nheaders        : %s\nheader release : %s\narch           : %s\njobs           : %s\n' \
    "$KVER" "$KDIR" "$HEADER_RELEASE" "$(uname -m)" "$JOBS"
printf 'Module.symvers : %s\n' "$(stat -c '%s bytes' "$KDIR/Module.symvers")"

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/brcmfmac-build.XXXXXXXX")"
cleanup() { rm -rf "$BUILD_ROOT"; }
trap cleanup EXIT

mkdir -p "$BUILD_ROOT/src"
# Copy a clean source snapshot; never generate .o/.ko files in the checkout.
tar -C "$ROOT" --exclude='./.git' --exclude='./build-target' -cf - . | tar -C "$BUILD_ROOT/src" -xf -

note "Compile only (no install / depmod / module unload)"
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
    printf 'header_release=%s\n' "$HEADER_RELEASE"
    printf 'module_vermagic=%s\n' "$(modinfo -F vermagic "$OUT_DIR/brcmfmac.ko")"
    printf 'module_depends=%s\n' "$(modinfo -F depends "$OUT_DIR/brcmfmac.ko")"
    printf 'module_srcversion=%s\n' "$(modinfo -F srcversion "$OUT_DIR/brcmfmac.ko")"
    printf 'module_sha256=%s\n' "$(sha256sum "$OUT_DIR/brcmfmac.ko" | awk '{print $1}')"
    printf 'build_mode=compile-only; not installed or loaded\n'
} | tee "$OUT_DIR/build-report.txt"

note "SUCCESS"
printf 'Module: %s\nReport: %s\n' "$OUT_DIR/brcmfmac.ko" "$OUT_DIR/build-report.txt"
printf 'The system driver was not modified or unloaded. Do not load this module yet.\n'
