#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-empty-slot-epoch.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-btcoex-terminal-state.patch"
SHA = "a0b8dd035cd28556f59c45cf90e84c3b5164e940f163937227326d5d8a26c7a6"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="btcoex-terminal-state-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/btcoex.c'])
        bt = (tree / "brcmfmac/btcoex.c").read_text()
        worker = section(bt, "static void brcmf_btcoex_handler(", "static void brcmf_btcoex_retire_worker(")
        ordered(worker, "idle:", "brcmf_btcoex_boost_wifi(btci, false)", "brcmf_btcoex_restore_part1", "cfg80211_crit_proto_stopped", "btci->vif = NULL", "mutex_unlock")
        close = section(bt, "static void brcmf_btcoex_quiesce_info(", "void brcmf_btcoex_quiesce(")
        ordered(close, "mutex_lock(&btci->quiesce_lock)", "mutex_lock(&btci->admission_lock)", "closing, true", "mutex_unlock(&btci->admission_lock)", "timer_shutdown_sync", "cancel_work_sync(&btci->retire_work)", "cancel_work_sync(&btci->work)", "mutex_lock(&btci->admission_lock)", "retiring = false", "btci->vif = NULL", "mutex_unlock(&btci->admission_lock)", "mutex_unlock(&btci->quiesce_lock)")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("BTCOEX_TERMINAL_STATE_SOURCE=PASS (restore-before-notify and locked terminal state only; cfg lifetime and callback lock ordering unresolved)")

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
