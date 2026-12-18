#!/usr/bin/env bash
# Read-only stock baseline; no interface state changes or traffic generation.
set -u
printf 'kernel=%s\narch=%s\n' "$(uname -r)" "$(uname -m)"
if [[ "$(uname -r)" != 6.18.67+rpt-rpi-v8 || "$(uname -m)" != aarch64 ]]; then
    echo 'RUNTIME_BASELINE=INCOMPLETE: target does not match reviewed system'
    exit 2
fi
printf '\n===== Loaded modules =====\n'
lsmod | awk 'NR==1 || $1 ~ /^(brcmfmac|brcmfmac_cyw|brcmutil|cfg80211)$/'
printf '\n===== Resolved module metadata =====\n'
for mod in brcmfmac brcmfmac_cyw; do
    printf '%s: ' "$mod"
    modinfo -n "$mod" || true
    modinfo -F srcversion "$mod" || true
done
printf '\n===== Link state =====\n'
ip -br link
if command -v iw >/dev/null; then
    if iw dev wlan0 link 2>/dev/null | grep -q '^Connected to '; then echo 'wlan0 association=connected'
    else echo 'wlan0 association=not connected or unavailable'; fi
fi
printf '\n===== Driver log summary =====\n'
if logs="$(journalctl -k -b --no-pager -q 2>/dev/null)"; then
    printf '%s\n' "$logs" | grep -Ei 'brcmfmac|cfg80211|unknown symbol|disagrees about version|version magic|kernel BUG|Oops:|KASAN:|WARNING:.*brcm' || true
else
    echo 'Kernel journal unavailable to current user'
fi
printf '\n===== Free space =====\n'
df -h / /tmp
echo 'RUNTIME_ACCEPTANCE=NOT_RUN (stock baseline only; no driver transition)'
