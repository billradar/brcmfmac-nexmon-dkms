#!/usr/bin/env bash
# Read-only diagnostic collector for BCM43455/BCM43455C0 brcmfmac monitor work.
# It does not unload modules, change interfaces, issue firmware commands, or
# capture packet payloads.
set -u

OUT=${1:-"brcmfmac-monitor-diagnostics-$(date -u +%Y%m%dT%H%M%SZ).txt"}
umask 077

section() {
    printf '\n===== %s =====\n' "$1"
}

run() {
    printf '\n$'
    printf ' %q' "$@"
    printf '\n'
    "$@" 2>&1 || true
}

{
    section "HOST"
    run uname -a
    run cat /etc/os-release
    run cat /proc/device-tree/model
    run cat /proc/cmdline

    section "KERNEL BUILD"
    run gcc --version
    run make --version
    run dkms --version
    run readlink -f "/lib/modules/$(uname -r)/build"
    run test -e "/lib/modules/$(uname -r)/build/Module.symvers"
    if [ -r /proc/config.gz ]; then
        printf '\n--- kernel config (/proc/config.gz) ---\n'
        zcat /proc/config.gz | grep -E '^(CONFIG_(BRCMFMAC|BRCMFMAC_SDIO|BRCMFMAC_PROTO_BCDC|BRCMFMAC_PROTO_MSGBUF|BRCMDBG|DEBUG_FS|CFG80211)=|# CONFIG_(BRCMDBG|DEBUG_FS) is not set)' || true
    elif [ -r "/boot/config-$(uname -r)" ]; then
        printf '\n--- kernel config (/boot/config-$(uname -r)) ---\n'
        grep -E '^(CONFIG_(BRCMFMAC|BRCMFMAC_SDIO|BRCMFMAC_PROTO_BCDC|BRCMFMAC_PROTO_MSGBUF|BRCMDBG|DEBUG_FS|CFG80211)=|# CONFIG_(BRCMDBG|DEBUG_FS) is not set)' "/boot/config-$(uname -r)" || true
    fi

    section "WIRELESS INTERFACES"
    run iw dev
    run iw phy
    run ip -details link show
    if command -v ethtool >/dev/null 2>&1; then
        for iface in /sys/class/net/wlan*; do
            [ -e "$iface" ] || continue
            run ethtool -i "${iface##*/}"
        done
    fi

    section "SDIO DEVICE"
    for dev in /sys/bus/sdio/devices/*; do
        [ -e "$dev" ] || continue
        printf '%s\n' "$dev"
        for attr in vendor device class modalias; do
            [ -r "$dev/$attr" ] && printf '%s=' "$attr" && cat "$dev/$attr"
        done
        [ -L "$dev/driver" ] && readlink -f "$dev/driver"
    done

    section "LOADED MODULES"
    run lsmod
    run modinfo brcmfmac
    run modinfo brcmfmac_cyw
    run modinfo brcmutil

    section "FIRMWARE FILES"
    for root in /lib/firmware /usr/lib/firmware; do
        resolved_root=$(readlink -f "$root" 2>/dev/null || true)
        [ -d "$resolved_root" ] || continue
        find "$resolved_root" -maxdepth 4 \( -type f -o -type l \) \
            \( -iname '*43455*' -o -iname '*43456*' \) -print0 2>/dev/null
    done | sort -zu |
    while IFS= read -r -d '' file; do
        printf '\n--- %s ---\n' "$file"
        ls -ld "$file" 2>/dev/null || true
        if [ -L "$file" ]; then
            printf 'symlink_target='
            readlink "$file" || true
        fi
        resolved=$(readlink -f "$file" 2>/dev/null || true)
        if [ -n "$resolved" ] && [ -f "$resolved" ]; then
            printf 'resolved_path=%s\n' "$resolved"
            stat -Lc 'size=%s bytes mtime=%y' "$resolved" 2>/dev/null || true
            sha256sum "$resolved" 2>/dev/null || true
            dpkg-query -S "$file" "$resolved" 2>/dev/null || true
            case "$resolved" in
                *.bin)
                    if command -v strings >/dev/null 2>&1; then
                        strings "$resolved" | grep -iE '(^|[^[:alnum:]_])(monitor|wlc_monitor_attach|radiotap)([^[:alnum:]_]|$)|FWID|Version:' | head -80 || true
                    fi
                    ;;
            esac
        else
            printf '[target missing or unresolved]\n'
        fi
    done
    printf '\n--- firmware_class.path ---\n'
    run cat /sys/module/firmware_class/parameters/path

    section "BRCMFMAC DEBUGFS"
    run grep -w debugfs /proc/mounts
    run findmnt -T /sys/kernel/debug
    if [ -d /sys/kernel/debug/brcmfmac ]; then
        find /sys/kernel/debug/brcmfmac -maxdepth 3 -type f \
            \( -name features -o -name fwcap -o -name console \
               -o -name 'revinfo' -o -name 'stats' \) -print 2>/dev/null |
        while IFS= read -r file; do
            printf '\n--- %s ---\n' "$file"
            if [ -r "$file" ]; then
                # fwcap/features are small capability summaries. Do not dump
                # firmware console or arbitrary debugfs files.
                case "${file##*/}" in
                    features|fwcap|revinfo|stats) head -c 8192 "$file"; printf '\n' ;;
                esac
            else
                printf '[not readable; try running this collector as root]\n'
            fi
        done
    else
        printf '[debugfs brcmfmac directory not present]\n'
    fi

    section "RELEVANT KERNEL LOG"
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -k -b --no-pager 2>/dev/null |
            grep -iE 'brcmfmac|brcmutil|43455|firmware|sdio|monitor|radiotap' |
            tail -250 || true
    else
        dmesg 2>/dev/null |
            grep -iE 'brcmfmac|brcmutil|43455|firmware|sdio|monitor|radiotap' |
            tail -250 || true
    fi

    section "END"
    printf 'Collection is read-only. No packet payloads were captured.\n'
} >"$OUT"

chmod 600 "$OUT"
printf 'Wrote %s\n' "$OUT"
