#!/usr/bin/env bash
# Apply the incremental P0/P1 v2 follow-up, compile only, and write an audit report.
# Never installs, unloads, signs, depmods, or loads a module; never changes firmware.
set -Eeuo pipefail

ROOT="${ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
NEX="$ROOT/vendor/nexmon"
SRC="$NEX/patches/driver/brcmfmac_6.18.y-nexmon"
PINNED_NEXMON_COMMIT="1654e1857766df92086dbfbed5ffd288efc9bd8c"
PATCH_URL="https://raw.githubusercontent.com/billradar/brcmfmac-nexmon-dkms/work/bcm43455-nexmon-6.18-candidate/patches"
PATCH_DIR="${TMPDIR:-/tmp}/brcmfmac-p0-p1-v2"
PATCH="$PATCH_DIR/brcmfmac-p0-p1-v2-followup.patch"
SUMS="$PATCH_DIR/SHA256SUMS"
OUT_DIR="$ROOT/build-target/nexmon-6.18-p0-p1-v2"
KVER="${KVER:-$(uname -r)}"
JOBS="${JOBS:-2}"
REPORT="$OUT_DIR/brcmfmac-p0-p1-v2-audit.txt"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '\n==> %s\n' "$*"; }

[[ -d "$NEX" ]] || die "Nexmon submodule not found: $NEX"
[[ -f "$SRC/Makefile" ]] || die "Nexmon driver source not found: $SRC"
[[ -f "$ROOT/scripts/build-bcm43455-6.18-candidate.sh" ]] ||
    die "Build script not found in repository: $ROOT"

ACTUAL_COMMIT="$(git -C "$NEX" rev-parse HEAD)"
[[ "$ACTUAL_COMMIT" == "$PINNED_NEXMON_COMMIT" ]] ||
    die "Nexmon pin mismatch: expected $PINNED_NEXMON_COMMIT, got $ACTUAL_COMMIT"

mkdir -p "$PATCH_DIR" "$OUT_DIR"
note "Download and verify patch"
curl -fL --retry 3 "$PATCH_URL/brcmfmac-p0-p1-v2-followup.patch" -o "$PATCH"
curl -fL --retry 3 "$PATCH_URL/SHA256SUMS" -o "$SUMS"
(
    cd "$PATCH_DIR"
    sha256sum -c SHA256SUMS
)

note "Apply incremental follow-up"
if git -C "$NEX" apply --reverse --check "$PATCH" >/dev/null 2>&1; then
    note "Follow-up is already applied; skipping"
else
    git -C "$NEX" apply --check "$PATCH"
    git -C "$NEX" apply "$PATCH"
fi

git -C "$NEX" diff --check

grep -Fq 'if (ifp->vif && ifp->vif->wdev.iftype == NL80211_IFTYPE_MONITOR)' "$SRC/core.c" ||
    die "P0 monitor teardown guard not found"
grep -Fq 'BRCMF_C_SET_MONITOR rollback failed' "$SRC/core.c" ||
    die "P1 monitor rollback code not found"

note "Compile-only build"
# Remove only this v2 candidate's previous generated outputs so a failed
# rebuild cannot be mistaken for a fresh successful module.
rm -f "$OUT_DIR/brcmfmac.ko" "$OUT_DIR/build-report.txt" "$OUT_DIR/modinfo.txt"
BUILD_RC=0
OUT_DIR="$OUT_DIR" JOBS="$JOBS" bash "$ROOT/scripts/build-bcm43455-6.18-candidate.sh" || BUILD_RC=$?

note "Write audit report"
{
    echo "===== SYSTEM ====="
    date -u
    uname -a
    echo "nexmon_commit=$ACTUAL_COMMIT"
    echo "kernel_release=$KVER"
    echo "jobs=$JOBS"
    echo "patch_sha256=$(sha256sum "$PATCH" | awk '{print $1}')"
    echo "build_exit_code=$BUILD_RC"
    echo
    echo "===== SOURCE STATUS ====="
    git -C "$NEX" status --short
    echo
    echo "===== DIFF CHECK ====="
    git -C "$NEX" diff --check
    echo
    echo "===== DIFF SUMMARY ====="
    git -C "$NEX" diff --stat
    echo
    echo "===== P0: GET_IFP ====="
    grep -n -A 24 -B 3 'struct brcmf_if \*brcmf_get_ifp' "$SRC/core.c" || true
    echo
    echo "===== P0: NET DETACH ====="
    grep -n -A 40 -B 3 'void brcmf_net_detach' "$SRC/core.c" || true
    echo
    echo "===== P1: MONITOR OPEN ====="
    grep -n -A 65 -B 3 'static int brcmf_net_mon_open' "$SRC/core.c" || true
    echo
    echo "===== BUILD REPORT ====="
    if [[ -s "$OUT_DIR/build-report.txt" ]]; then
        cat "$OUT_DIR/build-report.txt"
    else
        echo "No build-report.txt was produced."
    fi
    echo
    echo "===== MODULE INFO ====="
    if [[ -s "$OUT_DIR/modinfo.txt" ]]; then
        cat "$OUT_DIR/modinfo.txt"
    else
        echo "No modinfo.txt was produced."
    fi
    if [[ -s "$OUT_DIR/brcmfmac.ko" ]]; then
        echo
        echo "===== MODULE SHA256 ====="
        sha256sum "$OUT_DIR/brcmfmac.ko"
        echo
        echo "===== MODULE VERIFICATION ====="
        modinfo -F vermagic "$OUT_DIR/brcmfmac.ko"
        modinfo -F depends "$OUT_DIR/brcmfmac.ko"
    fi
    echo
    echo "build_mode=compile-only; no install/unload/depmod/sign/load performed"
    echo "firmware_modified=no"
} > "$REPORT"

printf 'Audit report: %s\n' "$REPORT"
printf 'Build exit code: %s\n' "$BUILD_RC"
printf 'Candidate module: %s/brcmfmac.ko\n' "$OUT_DIR"
printf 'No system module or firmware was modified.\n'
exit "$BUILD_RC"
