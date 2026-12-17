#!/usr/bin/env bash
# Read-only final audit for the local Nexmon P0/P1 candidate.
# Does not modify source, firmware, kernel modules, or network configuration.
set -u

ROOT="${HOME}/brcmfmac-nexmon-dkms"
NEX="${ROOT}/vendor/nexmon"
SRC="${NEX}/patches/driver/brcmfmac_6.18.y-nexmon"
OUT="${HOME}/brcmfmac-p0-p1-final-audit.txt"
KO="${ROOT}/build-target/nexmon-6.18-p0-p1/brcmfmac.ko"

context() {
    local file="$1" needle="$2" before="${3:-10}" after="${4:-90}"
    local line start end
    line="$(grep -n -F -m1 "$needle" "$file" 2>/dev/null | cut -d: -f1)"
    if [[ -z "$line" ]]; then
        printf '\n--- NOT FOUND: %s : %s ---\n' "$file" "$needle"
        return
    fi
    start=$((line - before))
    (( start < 1 )) && start=1
    end=$((line + after))
    printf '\n--- %s : %s (line %s) ---\n' "$file" "$needle" "$line"
    sed -n "${start},${end}p" "$file"
}

{
    echo "===== SYSTEM / REPOSITORY ====="
    date -u
    uname -a
    git -C "$NEX" rev-parse HEAD
    git -C "$NEX" status --short

    echo
    echo "===== PATCH DIFF SUMMARY ====="
    git -C "$NEX" diff --check
    git -C "$NEX" diff --stat
    git -C "$NEX" diff -- \
      patches/driver/brcmfmac_6.18.y-nexmon/core.h \
      patches/driver/brcmfmac_6.18.y-nexmon/core.c \
      patches/driver/brcmfmac_6.18.y-nexmon/cfg80211.c \
      patches/driver/brcmfmac_6.18.y-nexmon/msgbuf.c

    echo
    echo "===== A. MONITOR CREATE / FAILURE CLEANUP ====="
    context "$SRC/cfg80211.c" "brcmf_mon_add_vif(" 12 110
    context "$SRC/core.c" "brcmf_net_mon_attach(" 8 55
    context "$SRC/cfg80211.c" "brcmf_cfg80211_free_netdev(" 8 45

    echo
    echo "===== B. MONITOR OPEN / STOP / DETACH ====="
    context "$SRC/core.c" "brcmf_net_mon_open(" 8 80
    context "$SRC/core.c" "brcmf_net_mon_stop(" 8 50
    context "$SRC/core.c" "brcmf_net_detach(" 8 55
    context "$SRC/core.c" "brcmf_del_if(" 8 95

    echo
    echo "===== C. RCU / BCDC RX ====="
    context "$SRC/core.c" "brcmf_get_ifp(" 8 45
    context "$SRC/core.c" "brcmf_rx_frame(" 8 70
    context "$SRC/core.c" "brcmf_rx_event(" 8 55
    context "$SRC/bcdc.c" "brcmf_proto_bcdc_hdrpull(" 8 70

    echo
    echo "===== D. MSGBUF RX RCU CONTEXT ====="
    grep -n -E "FRAME_802_11|mon_if|rcu_(read_lock|read_unlock|dereference)" \
      "$SRC/msgbuf.c" 2>/dev/null || true
    grep -n -B25 -A35 -E "FRAME_802_11" "$SRC/msgbuf.c" 2>/dev/null || true

    echo
    echo "===== E. FIRMWARE ALTERNATIVES / HASHES ====="
    for f in \
      /etc/alternatives/cyfmac43455-sdio.bin \
      /lib/firmware/cypress/cyfmac43455-sdio.bin \
      /lib/firmware/brcm/brcmfmac43455-sdio.bin \
      /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,4-model-b.bin \
      /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,4-model-b.clm_blob \
      /lib/firmware/brcm/brcmfmac43455-sdio.raspberrypi,4-model-b.txt
    do
      echo "--- $f"
      ls -l "$f" 2>&1
      readlink -e "$f" 2>&1 || true
      if [[ -e "$f" ]]; then sha256sum "$f"; fi
    done
    echo "--- update-alternatives"
    update-alternatives --display cyfmac43455-sdio.bin 2>&1 || true

    echo
    echo "===== F. MODULE FIRMWARE METADATA ====="
    echo "--- candidate module"
    if [[ -s "$KO" ]]; then
      modinfo "$KO" 2>&1 | grep -E '^(filename|firmware|vermagic|depends):' || true
    else
      echo "Candidate module not found: $KO"
    fi
    echo "--- currently installed cyw module"
    modinfo brcmfmac_cyw 2>&1 | grep -E '^(filename|firmware|vermagic|depends):' || true
    echo "--- current module firmware fields"
    modinfo -F firmware brcmfmac_cyw 2>&1 || true

    echo
    echo "===== G. BUILD CONFIG / BUILD REPORT ====="
    KDIR="/lib/modules/$(uname -r)/build"
    grep -E '^CONFIG_BRCMFMAC_PROTO_(BCDC|MSGBUF)=' "$KDIR/.config" 2>&1 || true
    cat "$ROOT/build-target/nexmon-6.18-p0-p1/build-report.txt" 2>&1 || true

    echo
    echo "===== H. KERNEL LOG ====="
    journalctl -k -b --no-pager 2>&1 |
      grep -iE 'brcmfmac|cyfmac|firmware|43455' |
      tail -100 || true

    echo
    echo "===== END ====="
} > "$OUT" 2>&1

echo "只读审计完成：$OUT"
ls -lh "$OUT"
echo "本脚本没有安装、卸载或加载模块，也没有修改固件或源码。"
