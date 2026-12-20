#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-reset-dump-drain.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-scan-timeout-generation.patch"
SHA = "8c8dcb6bc4c49d1c72d73b3d94fb29836ab348abaf1cf1a6664b95d154a677db"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="scan-timeout-generation-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/cfg80211.c', 'brcmfmac/cfg80211.h'])
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        ordered(cfg, "WRITE_ONCE(cfg->scan_timeout_id", "mod_timer(&cfg->escan_timeout")
        worker = section(cfg, "static void brcmf_cfg80211_escan_timeout_worker(", "static void brcmf_escan_timeout(")
        ordered(worker, "READ_ONCE(cfg->scan_timeout_work_id)", "wiphy_lock", "scan_closing", "id == (u32)atomic_read", "READ_ONCE(cfg->scan_request)", "cfg->escan_info.ifp", "brcmf_inform_bss", "brcmf_notify_escan_complete", "wiphy_unlock")
        timer = section(cfg, "static void brcmf_escan_timeout(", "brcmf_compare_update_same_bss(")
        ordered(timer, "READ_ONCE(cfg->scan_timeout_id)", "scan_closing", "READ_ONCE(cfg->scan_request)", "id == (u32)atomic_read", "WRITE_ONCE(cfg->scan_timeout_work_id", "schedule_work")
        ordered(cfg[cfg.index("void brcmf_scan_quiesce("):], "wiphy_unlock", "timer_shutdown_sync", "cancel_work_sync", "wiphy_lock")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("SCAN_TIMEOUT_GENERATION_SOURCE=PASS (external timeout generation filter only; event ownership, wrap and lock interaction unresolved)")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    try:
        verify(parser.parse_args().source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")
