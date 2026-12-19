#!/usr/bin/env bash
# Exact BCM43455 stock vs candidate IF-event diagnostics, stock firmware only.
# Run only after explicit approval and with a physical recovery option.
set -Eeuo pipefail

# Previous associated rollback crashed the kernel (#50). No live trials
# until a new reviewed build and recovery protocol are available.
echo 'RUNTIME_TRIAL=BLOCKED: associated rollback kernel Oops; offline review only' >&2
echo 'INSTALL_GATE=BLOCKED' >&2
exit 2

if [[ $EUID != 0 || $# != 4 || (  $4 != --confirm-event-diagnostics && $4 != --confirm-scan-diagnostics && $4 != --confirm-association-diagnostics && $4 != --confirm-stability-diagnostics && $4 != --confirm-link-stability-diagnostics ) || ( $3 != control && $3 != candidate ) ]]; then
    echo "Usage (root): $0 EVIDENCE BASELINE {control|candidate} {--confirm-event-diagnostics|--confirm-scan-diagnostics|--confirm-association-diagnostics|--confirm-stability-diagnostics|--confirm-link-stability-diagnostics}" >&2
    exit 2
fi
user=${SUDO_USER:-}
[[ "$user" == bill ]] || { echo "Run via sudo from bill" >&2; exit 2; }
OUT=$(realpath -e "$1")
BASE=$(realpath -e "$2")
MODE=$3
SCAN=0
ASSOC=0
STABILITY=0
LINK_ONLY=0
if [[ $4 == --confirm-stability-diagnostics || $4 == --confirm-link-stability-diagnostics ]]; then STABILITY=1; fi
if [[ $4 == --confirm-link-stability-diagnostics ]]; then LINK_ONLY=1; fi
if [[ $4 == --confirm-association-diagnostics || $4 == --confirm-stability-diagnostics || $4 == --confirm-link-stability-diagnostics ]]; then
    ASSOC=1
    [[ -t 0 && -t 1 ]] || { echo "ASSOCIATION=BLOCKED: interactive terminal required" >&2; exit 2; }
    command -v nmcli >/dev/null
    command -v iw >/dev/null
    command -v timeout >/dev/null
    if ((!LINK_ONLY)); then command -v ping >/dev/null; fi
fi
if [[ $4 == --confirm-scan-diagnostics ]]; then
    SCAN=1
    command -v iw >/dev/null
    command -v timeout >/dev/null
fi
# INFO and EVENT bits; EVENT may produce payload dumps in the local kernel
# journal. Only the filtered action/index/error lines are exported below.
DEBUG_LEVEL=1028
# Do not enable event payload dumps while authenticating to a private AP.
if ((ASSOC)); then DEBUG_LEVEL=0; fi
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
if ((SCAN || ASSOC)); then
    require_disconnected
    [[ $(sha256sum "$OUT/build-report.json" | cut -d' ' -f1) == "141cc64dc751cae87b7ca8f264cd992fcea40e2db64d11003b3549a638435faf" ]] || {
        echo "WIFI_SCAN=BLOCKED: requires reviewed full-stack evidence" >&2; exit 2;
    }
fi
CON_UUID=""
if ((ASSOC)); then
    export LC_ALL=C
    # Explicit owner-selected private test LAN, still rejecting overlapping interfaces.
    printf 'Enter authorized private test subnet (CIDR): '
    IFS= read -r TEST_NET
    printf 'Enter router IPv4 address in test subnet: '
    IFS= read -r TEST_PEER
    python3 - "$TEST_NET" "$TEST_PEER" <<'PYIP'
import ipaddress, json, subprocess, sys
try:
    net = ipaddress.IPv4Network(sys.argv[1])
    peer = ipaddress.IPv4Address(sys.argv[2])
except ValueError:
    raise SystemExit("ASSOCIATION=BLOCKED: invalid IPv4 network or router")
private = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
if not (16 <= net.prefixlen <= 30 and any(net.subnet_of(n) for n in private)
        and peer in net and peer not in (net.network_address, net.broadcast_address)):
    raise SystemExit("ASSOCIATION=BLOCKED: require private subnet and usable router address")
for dev in json.loads(subprocess.check_output(["ip", "-4", "-j", "addr", "show"])):
    if dev["ifname"] == "wlan0":
        continue
    for a in dev.get("addr_info", []):
        if ipaddress.ip_interface(f'{a["local"]}/{a["prefixlen"]}').network.overlaps(net):
            raise SystemExit("ASSOCIATION=BLOCKED: test subnet overlaps " + dev["ifname"] + "; use separate LAN")
PYIP
    profile_types=$(nmcli -t -f TYPE connection show)
    if grep -Exq 'wifi|802-11-wireless' <<< "$profile_types"; then
        echo "ASSOCIATION=BLOCKED: existing Wi-Fi profile; review before testing" >&2
        exit 2
    fi
    printf 'Enter your authorized test Wi-Fi SSID: '
    IFS= read -r SSID
    [[ -n "$SSID" ]] || exit 2
    printf 'Wi-Fi security (open or wpa-psk): '
    IFS= read -r WIFI_SECURITY
    case "$WIFI_SECURITY" in
        open) SECURITY_ARGS=() ;;
        wpa-psk) SECURITY_ARGS=(wifi-sec.key-mgmt wpa-psk wifi-sec.psk-flags 2) ;;
        *) echo "ASSOCIATION=BLOCKED: unsupported security selection" >&2; exit 2 ;;
    esac
    CON_UUID=$(cat /proc/sys/kernel/random/uuid)
fi
# Use a root-owned temporary copy; insmod reads verified bytes, not a mutable
# candidate path in the user's home directory. No installed file is replaced.
TMP=$(mktemp -d /run/brcmfmac-trial.XXXXXX)
armed=0
profile_attempted=0
start=$(date '+%Y-%m-%d %H:%M:%S')
mark() { printf 'PHASE=%s TIME=%s MODE=%s\n' "$1" "$(date --iso-8601=ns)" "$MODE"; }
# Future trial breadcrumbs only: the top-level crash gate remains closed.
# Mark each blocking operation before calling it; a missing end means it
# did not return, not proof of a specific kernel deadlock.
step() {
    local name=$1
    shift
    mark "${name}_start"
    if "$@"; then
        mark "${name}_end"
    else
        mark "${name}_failed"
        return 1
    fi
}
set_autoprobe() { printf '%s\n' "$1" > "$AUTO"; }
unbind_device() { printf '%s\n' "$1" > "$DRIVER/unbind"; }
bind_device() { printf '%s\n' "$1" > "$DRIVER/bind"; }

unbind_wifi() {
    local f
    for f in "$F2" "$F1"; do
        if [[ -L "$DRIVER/$f" ]]; then
            step "sdio_unbind_${f}" unbind_device "$f" || return 1
        fi
    done
}
remove_family() {
    local m
    for m in brcmfmac_cyw brcmfmac brcmutil; do
        if [[ -d /sys/module/$m ]]; then
            step "module_remove_${m}" rmmod "$m" || return 1
        fi
    done
}
bind_wifi() {
    local f
    for f in "$F1" "$F2"; do
        if [[ ! -L "$DRIVER/$f" ]]; then
            step "sdio_bind_${f}" bind_device "$f" || return 1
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
    step rollback_autoprobe_off set_autoprobe 0 &&
        step rollback_unbind unbind_wifi &&
        step rollback_remove remove_family &&
        step rollback_load_brcmutil modprobe --ignore-install brcmutil &&
        step rollback_load_brcmfmac modprobe --ignore-install brcmfmac debug=0 &&
        step rollback_load_cyw modprobe --ignore-install brcmfmac_cyw &&
        step rollback_bind bind_wifi &&
        step rollback_wait_wifi wait_wifi
}
cleanup() {
    local status=$?
    trap - EXIT HUP INT TERM
    set +e
    if ((armed)); then
        mark rollback_start
        if ((profile_attempted)); then
            if timeout -k 5s 20s nmcli --wait 15 connection delete uuid "$CON_UUID" >/dev/null 2>&1; then
                echo "TEMP_WIFI_PROFILE_CLEANUP=PASS"
            else
                echo "TEMP_WIFI_PROFILE_CLEANUP=BLOCKED: check temporary profile" >&2
                status=2
            fi
        fi
        echo "===== Restoring installed stock driver ====="
        restore
        local restore_rc=$?
        step rollback_autoprobe_on set_autoprobe 1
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
if ((ASSOC)); then
    require_disconnected
    profile_attempted=1
    mark association_start
    nmcli connection add save no type wifi ifname wlan0 \
        con-name "brcmfmac-test-$CON_UUID" connection.uuid "$CON_UUID" \
        ssid "$SSID" connection.autoconnect no "${SECURITY_ARGS[@]}" \
        ipv4.method auto ipv4.never-default yes \
        ipv4.ignore-auto-routes yes ipv4.ignore-auto-dns yes \
        ipv4.route-metric 60000 ipv6.method disabled >/dev/null
    timeout --foreground -k 5s 65s nmcli --ask --wait 45 connection up uuid "$CON_UUID"
    check_association_path() {
    nmcli -t -f UUID,DEVICE connection show --active | grep -Fxq "$CON_UUID:wlan0"
    iw dev wlan0 link | grep -q '^Connected to '
    python3 - "$TEST_NET" "$TEST_PEER" <<'PYROUTE'
import ipaddress, json, subprocess, sys
net = ipaddress.IPv4Network(sys.argv[1])
peer = ipaddress.IPv4Address(sys.argv[2])
def ip(*args):
    return json.loads(subprocess.check_output(["ip", *args]))
a = ip("-4", "-j", "addr", "show", "dev", "wlan0")[0]["addr_info"]
if len(a) != 1 or ipaddress.ip_interface(f'{a[0]["local"]}/{a[0]["prefixlen"]}').network != net:
    raise SystemExit('WIFI_ROUTE_ISOLATION=BLOCKED: unexpected Wi-Fi address')
for family in ("-4", "-6"):
    if any(r.get("dst") == "default" for r in ip(family, "-j", "route", "show", "table", "all", "dev", "wlan0")):
        raise SystemExit("WIFI_ROUTE_ISOLATION=BLOCKED: Wi-Fi default route present")
r = ip("-4", "-j", "route", "get", str(peer), "oif", "wlan0")
if len(r) != 1 or r[0].get("dev") != "wlan0":
    raise SystemExit("WIFI_ROUTE_ISOLATION=BLOCKED: gateway path not Wi-Fi")
print("WIFI_ROUTE_ISOLATION=PASS")
PYROUTE
    observe "$phase"
    }
    check_association_path
    echo "WIFI_ASSOCIATION=PASS"
    if ((LINK_ONLY)); then
        echo "WIFI_PING=NOT_RUN (owner gateway ICMP disabled; link-only test)"
        echo "WIFI_DATA_TRANSFER=NOT_TESTED"
    else
        mark ping_start
        ping -I wlan0 -c 5 -W 2 -w 20 "$TEST_PEER"
        mark ping_end
        echo "WIFI_PING=PASS (at least one response; review loss statistics)"
    fi
    if ((STABILITY)); then
        mark stability_start
        stability_start=$SECONDS
        for ((round=1; round<=10; round++)); do
            check_association_path
            if ((LINK_ONLY)); then
                printf "WIFI_LINK_STABILITY_ROUND=PASS (%s/10; counters RX=%s TX=%s)\n" "$round" \
                    "$(cat /sys/class/net/wlan0/statistics/rx_packets)" \
                    "$(cat /sys/class/net/wlan0/statistics/tx_packets)"
            else
            if ! result=$(ping -I wlan0 -c 5 -W 2 -w 20 "$TEST_PEER"); then
                printf '%s\n' "$result"
                echo "WIFI_STABILITY=BLOCKED (ping failed; round=$round)" >&2
                exit 2
            fi
            printf '%s\n' "$result"
            if ! grep -Fq '5 packets transmitted, 5 received, 0% packet loss' <<< "$result"; then
                echo "WIFI_STABILITY=BLOCKED (packet loss; round=$round)" >&2
                exit 2
            fi
            echo "WIFI_STABILITY_ROUND=PASS ($round/10; 5/5)"
            fi
            remaining=$((stability_start + round * 30 - SECONDS))
            if ((remaining > 0)); then sleep "$remaining"; fi
        done
        check_association_path
        mark stability_end
        if ((LINK_ONLY)); then
            echo "WIFI_LINK_STABILITY=PASS (10 rounds; elapsed=$((SECONDS-stability_start))s; sampled association only)"
            echo "WIFI_DATA_TRANSFER=NOT_TESTED"
        else
            echo "WIFI_STABILITY=PASS (10 rounds; 50/50 sampled pings; elapsed=$((SECONDS-stability_start))s)"
        fi
    else
        sleep 15
        check_association_path
    fi
    echo "WIFI_ASSOCIATION_OBSERVATION=PASS"
fi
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
if ((!ASSOC)); then sleep 15; fi
observe "$phase"
mark observation_end
echo "EVENT_DIAGNOSTIC_OBSERVATION=PASS ($MODE; review filtered log before accepting)"
# EXIT trap always restores stock.
