#!/usr/bin/env bash
# Exact BCM43455 stock-firmware transient load/reprobe/restore trial.
# Run only after explicit approval and with a physical recovery option.
set -Eeuo pipefail

if [[ $EUID != 0 || $# != 3 || $3 != --confirm-transient-stock-trial ]]; then
    echo "Usage (root): $0 EVIDENCE BASELINE --confirm-transient-stock-trial" >&2
    exit 2
fi
user=${SUDO_USER:-}
[[ "$user" == bill ]] || { echo "Run via sudo from bill" >&2; exit 2; }
OUT=$(realpath -e "$1")
BASE=$(realpath -e "$2")
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OBS="$ROOT/scripts/verify-stock-runtime-trial.py"
AUTO=/sys/bus/sdio/drivers_autoprobe
DRIVER=/sys/bus/sdio/drivers/brcmfmac
F1=mmc1:0001:1
F2=mmc1:0001:2
[[ $(uname -m) == aarch64 && $(uname -r) == 6.18.67+rpt-rpi-v8 ]]
[[ $(cat "$AUTO") == 1 && $(cat /sys/class/net/end0/carrier) == 1 ]]
# Restrict this script to observed SDIO functions and loaded module family.
[[ -L "$DRIVER/$F1" && -L "$DRIVER/$F2" ]]
shopt -s nullglob
bindings=("$DRIVER"/mmc*:*)
[[ ${#bindings[@]} == 2 ]]
for bus in usb pci; do
    for dev in /sys/bus/"$bus"/drivers/brcmfmac/*; do
        if [[ -L "$dev" && $(basename "$dev") != module ]]; then
            echo "Another brcmfmac bus binding present: $dev" >&2
            exit 2
        fi
    done
done
for mod in brcmutil brcmfmac brcmfmac_cyw cfg80211; do
    [[ -d /sys/module/$mod ]]
done
[[ ! -d /sys/module/brcmfmac_wcc && ! -d /sys/module/brcmfmac_bca ]]
# Recheck stock runtime evidence as the original user, including SSH tuple.
observe() {
    runuser -u "$user" -- env SSH_CONNECTION="${SSH_CONNECTION:-}" \
        python3 "$OBS" "$OUT" --baseline "$BASE" --phase "$1"
}
observe rollback
# Use a root-owned temporary copy; insmod reads verified bytes, not a mutable
# candidate path in the user's home directory. No installed file is replaced.
TMP=$(mktemp -d /run/brcmfmac-trial.XXXXXX)
armed=0
start=$(date '+%Y-%m-%d %H:%M:%S')
unbind_wifi() {
    local f
    for f in "$F2" "$F1"; do
        if [[ -L "$DRIVER/$f" ]]; then
            printf '%s\n' "$f" > "$DRIVER/unbind" || return 1
        fi
    done
}
remove_family() {
    local m
    for m in brcmfmac_cyw brcmfmac brcmutil; do
        if [[ -d /sys/module/$m ]]; then
            rmmod "$m" || return 1
        fi
    done
}
bind_wifi() {
    local f
    for f in "$F1" "$F2"; do
        if [[ ! -L "$DRIVER/$f" ]]; then
            printf '%s\n' "$f" > "$DRIVER/bind" || return 1
        fi
    done
}
wait_wifi() {
    local i
    for ((i=0; i<30; i++)); do
        [[ -d /sys/class/net/wlan0 ]] && return 0
        sleep 1
    done
    echo "wlan0 did not return within 30 seconds" >&2
    return 1
}
restore() {
    # Never force a module unload. On any failure restore the bus flag and
    # request physical recovery rather than continuing with mixed modules.
    printf '0\n' > "$AUTO" &&
        unbind_wifi && remove_family &&
        modprobe --ignore-install brcmutil &&
        modprobe --ignore-install brcmfmac &&
        modprobe --ignore-install brcmfmac_cyw &&
        bind_wifi && wait_wifi
}
cleanup() {
    local status=$?
    trap - EXIT HUP INT TERM
    set +e
    if ((armed)); then
        echo "===== Restoring installed stock driver ====="
        restore
        local restore_rc=$?
        printf '1\n' > "$AUTO"
        local auto_rc=$?
        if ((restore_rc || auto_rc)); then
            echo "ROLLBACK=BLOCKED: do not force unload; use physical recovery/reboot" >&2
            status=2
        elif observe rollback; then
            echo "STOCK_ROLLBACK_OBSERVATION=PASS"
        else
            echo "ROLLBACK_OBSERVATION=BLOCKED; review device before continuing" >&2
            status=2
        fi
        echo "===== Current trial kernel log excerpt ====="
        journalctl -k --since "$start" --no-pager |
            grep -Ei 'brcmf|mmc1|oops|BUG:|WARNING:|call trace|RCU stall|hung task' || true
    fi
    rm -f -- "$TMP/brcmutil.ko" "$TMP/brcmfmac.ko" "$TMP/brcmfmac-cyw.ko"
    rmdir -- "$TMP" || true
    echo "INSTALL_GATE=BLOCKED"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
for name in brcmutil.ko brcmfmac.ko brcmfmac-cyw.ko; do
    install -m 0600 "$OUT/$name" "$TMP/$name"
done
(cd "$TMP" && sha256sum -c <<'SHA'
0dd306150e34191bc2f29c8570251e2963bdd19d507cf8db5e931126597bbd04  brcmutil.ko
34e21f728a08c1fbffaec27d7536f0e75717b0559db975fbb132f023014e8234  brcmfmac.ko
291dd57bc703f631b2c4f66f07b2d8563ded24fdaee1a0336d28d9bdbdf4344c  brcmfmac-cyw.ko
SHA
)
echo "===== Transient candidate load; keep stock firmware ====="
armed=1
printf '0\n' > "$AUTO"
unbind_wifi
remove_family
insmod "$TMP/brcmutil.ko"
insmod "$TMP/brcmfmac.ko"
insmod "$TMP/brcmfmac-cyw.ko"
bind_wifi
printf '1\n' > "$AUTO"
wait_wifi
observe candidate
# First trial only checks initialization/identity, not association or monitor.
ip -br link show dev wlan0
ethtool -i wlan0
sleep 15
observe candidate
echo "CANDIDATE_INITIALIZATION_OBSERVATION=PASS (kernel log review required)"
# EXIT trap always restores stock.
