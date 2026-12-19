#!/usr/bin/env python3
"""Pinned incremental source checks; no target kernel execution."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-session-order.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-sdio-reset-admission.patch'
SHA = '17ee6dbef56805ebb454a88b7267f0baacad3eb4e30c701203aa46bf1838175a'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="sdio-reset-admission-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/core.c', 'brcmfmac/bus.h', 'brcmfmac/bcmsdh.c'])
        sdh = (tree / "brcmfmac/bcmsdh.c").read_text()
        core = (tree / "brcmfmac/core.c").read_text()
        for a, b in (("static void brcmf_ops_sdio_remove(", "static int brcmf_ops_sdio_suspend("), ("static int brcmf_ops_sdio_suspend(", "static int brcmf_ops_sdio_resume(")):
            ordered(section(sdh, a, b), "brcmf_bus_close_reset_admission", "brcmf_sdio_disable_datawork", "brcmf_bus_cancel_reset_work", "brcmf_sdiod_remove")
        ordered(section(core, "void brcmf_bus_close_reset_admission(", "void brcmf_bus_cancel_reset_work("), "mutex_lock", "bus_if->removing = true", "mutex_unlock")
        require("if (!bus_if->removing && bus_if->drvr" in core, "admission check order")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('SDIO_RESET_ADMISSION_SOURCE=PASS (early admission only; reset worker storage and concurrent remove unresolved)')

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
