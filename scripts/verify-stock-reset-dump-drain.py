#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-reset-outcome.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-reset-dump-drain.patch"
SHA = "c60d44f43821495c768ba0f209eb716741b6b4737b3aedc9182fbe213570b848"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="reset-dump-drain-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/core.c', 'brcmfmac/bus.h'])
        core = (tree / "brcmfmac/core.c").read_text()
        init = section(core, "void brcmf_bus_reset_init(", "static ssize_t bus_reset_write(")
        ordered(init, "init_completion", "complete_all", "INIT_WORK")
        dump = section(core, "static void brcmf_bus_coredump(", "void brcmf_dev_coredump(")
        ordered(dump, "brcmf_bus_reset_admitted", "reinit_completion", "reset_dumping = true", "mutex_unlock", "brcmf_debug_create_memdump", "mutex_lock", "reset_dumping = false", "complete_all", "mutex_unlock")
        cancel = section(core, "void brcmf_bus_cancel_reset_work(", "void brcmf_bus_allow_reset_work(")
        ordered(cancel, "brcmf_bus_close_reset_admission", "cancel_work_sync", "wait_for_completion", "mutex_lock", "mutex_unlock")
        detach = section(core, "void brcmf_detach(", "void brcmf_free(")
        ordered(detach, "reset_ready = false", "mutex_unlock", "wait_for_completion", "mutex_lock", "mutex_unlock", "debugfs_remove", "brcmf_reg_close")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("RESET_DUMP_DRAIN_SOURCE=PASS (admitted dump drain only; transport pointer entry and device/host lock order unresolved)")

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
