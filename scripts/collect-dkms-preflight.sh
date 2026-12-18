#!/usr/bin/env bash
# Read-only evidence collector; absolutely no DKMS, firmware or module changes.
set -Eeuo pipefail
KVER="$(uname -r)"
printf 'kernel=%s\narch=%s\n' "$KVER" "$(uname -m)"
if [[ "$KVER" != 6.18.67+rpt-rpi-v8 || "$(uname -m)" != aarch64 ]]; then
    echo 'PREFLIGHT=INCOMPLETE: target does not match reviewed system'
    exit 2
fi
for mod in brcmfmac brcmfmac_cyw brcmutil cfg80211; do
    path="$(modinfo -n "$mod")"
    resolved="$(readlink -f "$path")"
    [[ -f "$resolved" ]] || { echo "PREFLIGHT=INCOMPLETE: missing $mod"; exit 2; }
    printf '\nmodule=%s\npath=%s\n' "$mod" "$resolved"
    printf 'intree=%s\nvermagic=%s\n' "$(modinfo -F intree "$path")" "$(modinfo -F vermagic "$path")"
    sha256sum "$resolved"
done
printf '\n===== RESOLUTION (not module loading) =====\n'
modprobe --show-depends brcmfmac_cyw
printf '\n===== DKMS registration status =====\n'
if command -v dkms >/dev/null; then dkms status; else echo 'dkms unavailable'; fi
printf '\n===== Firmware file baseline (no selection change) =====\n'
found=0
for path in /lib/firmware/brcm/brcmfmac43455-sdio.bin{,.xz,.zst}; do
    if [[ -f "$path" ]]; then
        printf 'firmware_path=%s\n' "$(readlink -f "$path")"
        sha256sum "$path"
        found=1
    fi
done
if [[ "$found" == 0 ]]; then echo 'Firmware path baseline incomplete'; fi
printf '\n===== Network link state =====\n'
ip -br link
printf '\nINSTALL_GATE=BLOCKED\n'
printf 'This is evidence only. Require ordinary RX lifetime, exact ABI/compile, firmware selection, rollback and explicit maintenance-window approval.\n'
