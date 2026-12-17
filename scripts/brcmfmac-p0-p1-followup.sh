#!/usr/bin/env bash
# Read-only follow-up audit for Nexmon P0/P1 monitor lifecycle and firmware lookup.
set -u

ROOT="${HOME}/brcmfmac-nexmon-dkms"
NEX="${ROOT}/vendor/nexmon"
SRC="${NEX}/patches/driver/brcmfmac_6.18.y-nexmon"
OUT="${HOME}/brcmfmac-p0-p1-followup.txt"

if [[ ! -d "$SRC" ]]; then
  echo "找不到源码目录：$SRC" >&2
  exit 1
fi

extract_context() {
  local file="$1" symbol="$2" before="${3:-8}" after="${4:-75}"
  local line
  line="$(grep -n -m1 -F "${symbol}(" "$file" 2>/dev/null | cut -d: -f1)"
  if [[ -z "$line" ]]; then
    line="$(grep -n -m1 -E "${symbol}[[:space:]]*\\(" "$file" 2>/dev/null | cut -d: -f1)"
  fi
  if [[ -n "$line" ]]; then
    local start=$((line-before))
    (( start < 1 )) && start=1
    local end=$((line+after))
    echo "--- $file : $symbol (around line $line) ---"
    sed -n "${start},${end}p" "$file"
  else
    echo "--- NOT FOUND: $file : $symbol ---"
  fi
}

{
  echo "===== SYSTEM / SOURCE ====="
  date -u
  uname -a
  git -C "$NEX" rev-parse HEAD
  git -C "$NEX" status --short

  echo
  echo "===== A. IF LOOKUP AND RCU ====="
  extract_context "$SRC/core.c" "brcmf_get_ifp" 12 65
  extract_context "$SRC/core.c" "brcmf_del_if" 18 115
  extract_context "$SRC/core.c" "brcmf_remove_interface" 12 75
  extract_context "$SRC/core.c" "brcmf_net_detach" 10 55

  echo
  echo "===== B. MONITOR OPEN / CLOSE / RX ====="
  extract_context "$SRC/core.c" "brcmf_net_mon_open" 12 75
  extract_context "$SRC/core.c" "brcmf_net_mon_stop" 8 45
  extract_context "$SRC/core.c" "brcmf_netif_mon_rx" 8 75
  extract_context "$SRC/core.c" "brcmf_rx_frame" 8 75
  extract_context "$SRC/core.c" "brcmf_rx_event" 8 45

  echo
  echo "===== C. CFG80211 VIF OWNERSHIP ====="
  extract_context "$SRC/cfg80211.c" "brcmf_cfg80211_free_netdev" 12 65
  extract_context "$SRC/cfg80211.c" "brcmf_cfg80211_request_ap_if" 12 85
  extract_context "$SRC/cfg80211.c" "brcmf_cfg80211_add_iface" 10 70
  grep -n -E "brcmf_cfg80211_(arm_vif_event|wait_vif_event|vif_event)" \
    "$SRC/cfg80211.c" 2>/dev/null | head -40

  echo
  echo "===== D. IF LIST / MONITOR POINTER WRITES ====="
  grep -R -n -E "iflist\\[|if2bss\\[|mon_if" \
    "$SRC/core.c" "$SRC/core.h" "$SRC/cfg80211.c" "$SRC/bcdc.c" \
    "$SRC/msgbuf.c" 2>/dev/null | head -180

  echo
  echo "===== E. FIRMWARE LOOKUP ====="
  echo "--- Candidate module firmware requirements ---"
  modinfo "$ROOT/build-target/nexmon-6.18-p0-p1/brcmfmac.ko" 2>&1 |
    grep -E '^(filename|firmware|parm):' || true
  echo "--- Firmware files and symlinks ---"
  find /lib/firmware /usr/lib/firmware \
    \\( -iname '*43455*' -o -iname '*cyfmac*' \\) \
    -exec ls -l {} \\; 2>/dev/null
  echo "--- Current Broadcom module metadata ---"
  modinfo brcmfmac_cyw 2>&1 |
    grep -E '^(filename|firmware|parm):' || true
  echo "--- Recent firmware / probe messages ---"
  dmesg 2>/dev/null |
    grep -iE 'brcmfmac|cyfmac|firmware|43455' |
    tail -100

  echo
  echo "===== END ====="
} > "$OUT" 2>&1

echo "只读采集完成：$OUT"
ls -lh "$OUT"
echo "请上传该文件；本脚本没有修改源码、固件、模块或网络配置。"
