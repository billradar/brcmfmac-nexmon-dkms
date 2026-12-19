#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-reset-admission.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-bus-reset-owner.patch'
SHA = '98ba6a26f6a5ff920505f4903108aae4f541e64110aeb6f65352af71c5e5385c'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="bus-reset-owner-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/bcmsdh.c', 'brcmfmac/bus.h', 'brcmfmac/core.c', 'brcmfmac/core.h', 'brcmfmac/pcie.c', 'brcmfmac/usb.c'])
        core = (tree / "brcmfmac/core.c").read_text()
        bus = (tree / "brcmfmac/bus.h").read_text()
        sdh = (tree / "brcmfmac/bcmsdh.c").read_text()
        require("struct work_struct bus_reset;" in bus, "transport owner")
        require("struct work_struct bus_reset;" not in (tree / "brcmfmac/core.h").read_text(), "old owner")
        ordered(section(core, "void brcmf_bus_cancel_reset_work(", "void brcmf_bus_allow_reset_work("), "brcmf_bus_close_reset_admission", "cancel_work_sync(&bus_if->bus_reset)")
        ordered(section(core, "static void brcmf_core_bus_reset(", "static ssize_t bus_reset_write("), "container_of(work, struct brcmf_bus", "reset_ready = false", "mutex_unlock", "brcmf_bus_reset(bus_if)")
        for a, b in (("static void brcmf_ops_sdio_remove(", "void brcmf_sdio_wowl_config("), ("static int brcmf_ops_sdio_suspend(", "static int brcmf_ops_sdio_resume(")):
            ordered(section(sdh, a, b), "brcmf_bus_cancel_reset_work", "brcmf_sdiod_intr_unregister", "brcmf_sdio_disable_datawork", "brcmf_sdiod_remove")
        for f in ("bcmsdh.c", "usb.c", "pcie.c"):
            require("brcmf_bus_reset_init(" in (tree / "brcmfmac" / f).read_text(), "missing bus initialization")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('BUS_RESET_OWNER_SOURCE=PASS (storage and drain order only; MMC reset/remove recursion, suspend and debugfs lifetime unresolved)')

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
