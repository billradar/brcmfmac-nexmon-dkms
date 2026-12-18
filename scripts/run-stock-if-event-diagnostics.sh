#!/usr/bin/env bash
# Exact BCM43455 stock vs candidate IF-event diagnostics, stock firmware only.
# Run only after explicit approval and with a physical recovery option.
set -Eeuo pipefail

if [[ $EUID != 0 || $# != 4 || ( $4 != --confirm-event-diagnostics && $4 != --confirm-scan-diagnostics ) || ( $3 != control && $3 != candidate ) ]]; then
    echo "Usage (root): $0 EVIDENCE BASELINE {control|candidate} {--confirm-event-diagnostics|--confirm-scan-diagnostics}" >&2
    exit 2
fi
user=${SUDO_USER:-}
[[ "$user" == bill ]] || { echo "Run via sudo from bill" >&2; exit 2; }
OUT=$(realpath -e "$1")
BASE=$(realpath -e "$2")
MODE=$3
SCAN=0
if [[ $4 == --confirm-scan-diagnostics ]]; then
    SCAN=1
    command -v iw >/dev/null
    command -v timeout >/dev/null
fi
# INFO and EVENT bits; EVENT may produce payload dumps in the local kernel
# journal. Only the filtered action/index/error lines are exported below.
DEBUG_LEVEL=1028
# Exact named modprobe options observed on this target in #46. No eval or
# generic option forwarding; fail closed if configuration differs.
MATCHED_OPTIONS=(roamoff=1 feature_disable=0x282000)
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
[[ $(cat /sys/module/brcmfmac/parameters/debug) == 0 ]]
grep -qx "CONFIG_BRCMDBG=y" "/lib/modules/$(uname -r)/build/.config"
configured=$(modprobe -c | awk '$1 == "options" { name=$2; gsub(/-/, "_", name); if (name == "brcmfmac" || name == "brcmutil" || name == "brcmfmac_cyw") { $1=$1; print } }')
[[ "$configured" == "options brcmfmac roamoff=1 feature_disable=0x282000" ]] || {
    echo "MATCHED_OPTIONS=BLOCKED: unexpected modprobe options" >&2; exit 2;
}
if grep -Eq '(^|[[:space:]])(brcmfmac|brcmutil|brcmfmac[_-]cyw)\.[^[:space:]]+' /proc/cmdline; then
    echo "MATCHED_OPTIONS=BLOCKED: module command-line options present" >&2; exit 2
fi
[[ $(cat /sys/module/brcmfmac/parameters/roamoff) == 1 ]] || {
    echo "MATCHED_OPTIONS=BLOCKED: live stock roamoff not 1" >&2; exit 2;
}
echo "MATCHED_OPTIONS=PASS (roamoff=1 feature_disable=0x282000; feature_disable not exposed in sysfs)"
# Recheck stock runtime evidence as the original user, including SSH tuple.
observe() {
    runuser -u "$user" -- env SSH_CONNECTION="${SSH_CONNECTION:-}" \
        python3 "$OBS" "$OUT" --baseline "$BASE" --phase "$1" >/dev/null
}
observe rollback
require_disconnected() {
    [[ $(iw dev wlan0 link) == "Not connected." ]] || {
        echo "WIFI_SCAN=BLOCKED: wlan0 is not confirmed disconnected" >&2; return 2;
    }
}
if ((SCAN)); then
    require_disconnected
    [[ $(sha256sum "$OUT/build-report.json" | cut -d' ' -f1) == "141cc64dc751cae87b7ca8f264cd992fcea40e2db64d11003b3549a638435faf" ]] || {
        echo "WIFI_SCAN=BLOCKED: requires reviewed full-stack evidence" >&2; exit 2;
    }
fi
# Use a root-owned temporary copy; insmod reads verified bytes, not a mutable
# candidate path in the user's home directory. No installed file is replaced.
TMP=$(mktemp -d /run/brcmfmac-trial.XXXXXX)
armed=0
start=$(date '+%Y-%m-%d %H:%M:%S')
mark() { printf 'PHASE=%s TIME=%s MODE=%s\n' "$1" "$(date --iso-8601=ns)" "$MODE"; }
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
        modprobe --ignore-install brcmfmac debug=0 &&
        modprobe --ignore-install brcmfmac_cyw &&
        bind_wifi && wait_wifi
}
cleanup() {
    local status=$?
    trap - EXIT HUP INT TERM
    set +e
    if ((armed)); then
        mark rollback_start
        echo "===== Restoring installed stock driver ====="
        restore
        local restore_rc=$?
        printf '1\n' > "$AUTO"
        local auto_rc=$?
        if ((restore_rc || auto_rc)); then
            echo "ROLLBACK=BLOCKED: do not force unload; use physical recovery/reboot" >&2
            status=2
        elif [[ $(cat /sys/module/brcmfmac/parameters/debug) == 0 &&
                $(cat /sys/module/brcmfmac/parameters/roamoff) == 1 ]] && observe rollback; then
            echo "STOCK_ROLLBACK_OBSERVATION=PASS"
        else
            echo "ROLLBACK_OBSERVATION=BLOCKED; review device before continuing" >&2
            status=2
        fi
        mark rollback_end
        echo "===== Filtered IF event/control error evidence ====="
        if ! journalctl -k --since "$start" --no-pager -o short-iso-precise |
            awk '/brcmf_fweh_handle_if_event[ :]+action: [0-9]+ ifidx: [0-9]+ bsscfgidx: [0-9]+ flags: [0-9]+ role: [0-9]+/ { events++; print; next }
                 /brcmf_add_if: duplicate primary\/non-netdev interface ignored/ ||
                 /brcmf_add_if[ :]+netdev:.* ignore IF event/ ||
                 /brcmf_sdio_bus_rxctl: resumed on timeout/ ||
                 /brcmf_dump_obss: dump_obss error/ ||
                 /brcmf_fil_cmd_data: bus is down/ ||
                 /brcmf_cfg80211_get_tx_power: error/ ||
                 /brcmf_set_mpc: fail to set mpc/ ||
                 /brcmf_c_preinit_dcmds: Firmware:/ ||
                 /Oops:|BUG:|WARNING:|Call trace:|RCU stall|hung task/ { print }
                 END { printf "IF_EVENT_LINES_CAPTURED=%d (zero is inconclusive)\n", events }'; then
            echo "EVENT_LOG_CAPTURE=BLOCKED" >&2
            status=2
        fi
    fi
    rm -f -- "$TMP/brcmutil.ko" "$TMP/brcmfmac.ko" "$TMP/brcmfmac-cyw.ko" "$TMP/SHA256SUMS"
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
python3 - "$OUT/build-report.json" > "$TMP/SHA256SUMS" <<'PY'
import hashlib, json, re, sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest not in {
    "141cc64dc751cae87b7ca8f264cd992fcea40e2db64d11003b3549a638435faf",
    "c869fae08ec45cbb07f22b2194fff52ff4b319d51edf9582666a37d337768156",
    "968405a19278f8b00afef23074908e51b1ef14846833530874dc0028cdfff6ab"
}:
    raise SystemExit("unreviewed build report")
report = json.loads(data)
for name, filename in (("brcmutil", "brcmutil.ko"), ("brcmfmac", "brcmfmac.ko"),
                       ("brcmfmac_cyw", "brcmfmac-cyw.ko")):
    sha = report["modules"][name]["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise SystemExit("invalid module digest")
    print(sha + "  " + filename)
PY
(cd "$TMP" && sha256sum -c SHA256SUMS)
if [[ $(sha256sum "$OUT/build-report.json" | cut -d' ' -f1) == "968405a19278f8b00afef23074908e51b1ef14846833530874dc0028cdfff6ab" ]]; then
    echo "REBUILT_STOCK_CONTROL=YES (srcversion may equal installed stock; explicit pinned insmod only)"
fi
mark load_start
echo "===== Transient $MODE event diagnostic load; keep stock firmware ====="
armed=1
printf '0\n' > "$AUTO"
unbind_wifi
remove_family
if [[ "$MODE" == candidate ]]; then
    insmod "$TMP/brcmutil.ko"
    insmod "$TMP/brcmfmac.ko" "${MATCHED_OPTIONS[@]}" "debug=$DEBUG_LEVEL"
    insmod "$TMP/brcmfmac-cyw.ko"
    phase=candidate
else
    modprobe --ignore-install brcmutil
    modprobe --ignore-install brcmfmac "${MATCHED_OPTIONS[@]}" "debug=$DEBUG_LEVEL"
    modprobe --ignore-install brcmfmac_cyw
    phase=rollback
fi
[[ $(cat /sys/module/brcmfmac/parameters/debug) == "$DEBUG_LEVEL" &&
   $(cat /sys/module/brcmfmac/parameters/roamoff) == 1 ]]
echo "TRIAL_LOAD_OPTIONS=PASS (explicit matched options; live roamoff and debug checked)"
bind_wifi
printf '1\n' > "$AUTO"
wait_wifi
observe "$phase"
mark observation_start
# Identical short, non-association observation for both variants.
if ((SCAN)); then
    require_disconnected
    mark scan_start
    # Ordinary managed-mode scan; do not export SSIDs, BSSIDs or frame data.
    if ! count=$(timeout -k 5s 30s iw dev wlan0 scan | awk '/^BSS / {n++} END {print n+0}'); then
        echo "WIFI_SCAN=BLOCKED: scan failed or timed out" >&2
        exit 2
    fi
    mark scan_end
    echo "WIFI_SCAN_BSS_COUNT=$count"
    require_disconnected
    observe "$phase"
    if ((count == 0)); then
        echo "WIFI_SCAN=INCONCLUSIVE: no BSS observed" >&2
        exit 2
    fi
    echo "WIFI_SCAN=PASS ($MODE; ordinary scan returned BSS entries)"
fi
sleep 15
observe "$phase"
mark observation_end
echo "EVENT_DIAGNOSTIC_OBSERVATION=PASS ($MODE; review filtered log before accepting)"
# EXIT trap always restores stock.
