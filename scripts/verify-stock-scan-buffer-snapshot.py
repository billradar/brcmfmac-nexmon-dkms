#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-dump-published-lease.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-scan-buffer-snapshot.patch"
SHA = "2d617ef2507e03159551c60aacae6e78b98d14ee29ef737431c53b7d717457b6"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="scan-buffer-snapshot-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/cfg80211.c', 'brcmfmac/cfg80211.h'])
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        start = section(cfg, "brcmf_do_escan(", "brcmf_cfg80211_scan(")
        ordered(start, "mutex_lock(&cfg->escan_buf_lock)", "results->buflen", "mutex_unlock", "escan->run")
        report = section(cfg, "static s32 brcmf_inform_bss(", "static s32 brcmf_inform_ibss(")
        ordered(report, "mutex_lock", "kmemdup", "mutex_unlock", "brcmf_inform_single_bss", "kfree(bss_list)")
        event = section(cfg, "brcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(")
        ordered(event, "brcmf_p2p_scan_finding_common_channel", "mutex_lock(&cfg->escan_buf_lock)", "scan_closing", "atomic_read(&cfg->scan_sync_id)", "memcpy(&cfg->escan_info.escan_buf", "unlock_result:", "mutex_unlock", "brcmf_inform_bss")
        free = section(cfg, "static void brcmf_deinit_priv_mem(", "static s32 brcmf_init_priv_mem(")
        ordered(free, "mutex_lock(&cfg->escan_buf_lock)", "kfree(cfg->escan_info.escan_buf)", "mutex_unlock")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("SCAN_BUFFER_SNAPSHOT_SOURCE=PASS (buffer mutation and report snapshot only; scan generation/completion and cfg lifetime unresolved)")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")
