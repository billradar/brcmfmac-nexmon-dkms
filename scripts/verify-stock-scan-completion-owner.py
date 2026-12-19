#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-bus-reset-owner.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-scan-completion-owner.patch'
SHA = 'a070fc1cd51ac4c51251fcdd867b7f55278cf055e9bf99de863202301c75f3c6'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="scan-completion-owner-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/cfg80211.c'])
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        complete = section(cfg, "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(")
        ordered(complete, "READ_ONCE(cfg->scan_closing)", "xchg(&cfg->scan_request, NULL)", "timer_delete_sync")
        terminal = section(cfg, "void brcmf_scan_quiesce(", "static void wl_deinit_priv(")
        ordered(terminal, "wiphy_lock", "WRITE_ONCE(cfg->scan_closing, true)", "wiphy_unlock", "timer_shutdown_sync", "cancel_work_sync", "wiphy_lock", "xchg(&cfg->scan_request, NULL)", "cfg80211_scan_done", "wiphy_unlock")
        require("brcmf_fil_" not in terminal and "brcmf_notify_escan_complete" not in terminal, "terminal firmware access")
        require("brcmf_abort_scanning" not in section(cfg, "static void wl_deinit_priv(", "static void init_vif_event("), "late abort")
        require(cfg.count("brcmf_scan_quiesce(cfg);\n\twiphy_unregister") == 2, "pre-unregister completion")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('SCAN_COMPLETION_OWNER_SOURCE=PASS (atomic request claim and software terminal abort; in-flight event and lock interactions unresolved)')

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
