#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-object-borrow.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-reset-explicit-owner.patch"
SHA = "589767955d25aed808e92d16b762bef7d53b2de76bddd038a5e0385c63e6f6e6"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="reset-explicit-owner-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/core.c', 'brcmfmac/bus.h'])
        core = (tree / "brcmfmac/core.c").read_text()
        schedule = section(core, "static void brcmf_bus_schedule_reset_locked(", "static void brcmf_bus_schedule_reset(")
        ordered(schedule, "reset_dumping", "reset_inflight", "reset_inflight = true", "schedule_work")
        worker = section(core, "static void brcmf_core_bus_reset(", "void brcmf_bus_reset_init(")
        ordered(worker, "mutex_lock", "goto done", "reset_ready = false", "mutex_unlock", "brcmf_bus_reset(bus_if)", "mutex_lock", "done:", "reset_inflight = false", "mutex_unlock")
        pause = section(core, "int brcmf_bus_pause_reset_work(", "void brcmf_bus_resume_reset_work(")
        require("work_busy" not in pause, "advisory work status retained")
        ordered(pause, "mutex_lock", "!bus_if->reset_inflight", "reset_pm_paused, true", "mutex_unlock")
        cancel = section(core, "void brcmf_bus_cancel_reset_work(", "void brcmf_bus_allow_reset_work(")
        ordered(cancel, "brcmf_bus_close_reset_admission", "cancel_work_sync", "mutex_lock", "reset_inflight = false", "mutex_unlock")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("RESET_EXPLICIT_OWNER_SOURCE=PASS (queued/running ownership only; MMC callback and sibling remove serialization unresolved)")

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
