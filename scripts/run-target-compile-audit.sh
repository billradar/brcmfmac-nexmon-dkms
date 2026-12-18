#!/usr/bin/env bash
# Exact-target compile and read-only ABI audit; never install candidate files.
set -Eeuo pipefail

usage() {
    echo 'Usage: bash scripts/run-target-compile-audit.sh REVIEWED_SOURCE DISK_WORK_PARENT'
    echo 'REVIEWED_SOURCE must match patches/source-p0-p1-v2.sha256.'
    echo 'Set JOBS=1 (default) or JOBS=2. Run as the ordinary Pi user.'
}
if [[ $# -ne 2 ]]; then usage >&2; exit 2; fi
if [[ $(id -u) == 0 ]]; then echo 'BLOCK: run without sudo' >&2; exit 2; fi
if [[ $(uname -m) != aarch64 || $(uname -r) != 6.18.67+rpt-rpi-v8 ]]; then
    echo 'BLOCK: exact reviewed ARM64 kernel required' >&2; exit 2
fi
jobs=${JOBS:-1}
if [[ $jobs != 1 && $jobs != 2 ]]; then echo 'BLOCK: JOBS must be 1 or 2' >&2; exit 2; fi
for cmd in python3 git make cc modinfo modprobe sha256sum findmnt df tee mktemp realpath; do
    command -v "$cmd" >/dev/null || { echo "BLOCK: missing $cmd" >&2; exit 2; }
done
source_dir=$(realpath -e -- "$1")
parent=$(realpath -e -- "$2")
[[ -d $source_dir && -d $parent && -w $parent ]] || { echo 'BLOCK: invalid source/work directory' >&2; exit 2; }
fstype=$(findmnt -n -o FSTYPE -T "$parent")
case "$fstype" in
    tmpfs|ramfs) echo 'BLOCK: choose disk-backed workspace, not tmpfs' >&2; exit 2 ;;
esac
free_kib=$(df -Pk -- "$parent" | awk 'END {print $4}')
[[ $free_kib =~ ^[0-9]+$ ]] && (( free_kib >= 2097152 )) || {
    echo 'BLOCK: need at least 2 GiB available on the workspace filesystem' >&2; exit 2;
}
scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
kdir="/lib/modules/$(uname -r)/build"
stock_core=$(modinfo -n brcmfmac)
stock_plugin=$(modinfo -n brcmfmac_cyw)
for path in "$stock_core" "$stock_plugin"; do
    [[ -f $path && $(modinfo -F intree "$path") == Y ]] || {
        echo "BLOCK: expected stock in-tree module: $path" >&2; exit 2;
    }
done
[[ -f $kdir/Module.symvers ]] || { echo 'BLOCK: missing stock Module.symvers' >&2; exit 2; }

run_dir=$(mktemp -d "$parent/brcmfmac-target-XXXXXXXX")
echo "EVIDENCE_DIR=$run_dir"
stage=stock_before
finish() {
    rc=$?
    if (( rc != 0 )); then
        printf 'TARGET_AUDIT=BLOCKED\nstage=%s\nexit=%s\nINSTALL_GATE=BLOCKED\n' "$stage" "$rc" > "$run_dir/status.txt"
    fi
    echo "EVIDENCE_DIR=$run_dir"
    echo 'INSTALL_GATE=BLOCKED'
}
trap finish EXIT
sha256sum -- "$stock_core" "$stock_plugin" "$kdir/Module.symvers" > "$run_dir/stock-before.sha256"

stage=compile
python3 "$scripts/verify-v3-stack.py" "$source_dir" \
    --work-parent "$run_dir" --compile --output "$run_dir/candidate" --jobs "$jobs" \
    2>&1 | tee "$run_dir/compile.log"

stage=abi
abi_rc=0
python3 "$scripts/audit-cyw-abi.py" \
    --stock-symvers "$kdir/Module.symvers" --plugin "$stock_plugin" \
    --candidate-symvers "$run_dir/candidate/Module.symvers" \
    --candidate-module "$run_dir/candidate/brcmfmac.ko" \
    --build-report "$run_dir/candidate/build-report.json" \
    2>&1 | tee "$run_dir/abi.log" || abi_rc=$?

stage=stock_after
sha256sum --check -- "$run_dir/stock-before.sha256" | tee "$run_dir/stock-after.log"
[[ $(modinfo -n brcmfmac) == "$stock_core" && $(modinfo -n brcmfmac_cyw) == "$stock_plugin" ]] || {
    echo 'BLOCK: stock module resolution changed during audit'; exit 1;
}
stage=abi
(( abi_rc == 0 )) || exit "$abi_rc"
printf 'TARGET_AUDIT=PASS\nINSTALL_GATE=BLOCKED\n' > "$run_dir/status.txt"
cat "$run_dir/status.txt"
