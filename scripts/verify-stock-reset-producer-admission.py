#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-pm-reset-exclusion.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-reset-producer-admission.patch'
SHA = '60861f6ae171cd03d41c9a9f16bb061e22615d006054a94bcb3553ccc103f58e'


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="reset-producer-admission-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/bus.h', 'brcmfmac/core.c'])

        core = (tree / "brcmfmac/core.c").read_text()
        sched = section(core, "static bool brcmf_bus_reset_admitted(", "/* Close reset admission")
        ordered(sched, "reset_ready", "brcmf_bus_schedule_reset_locked", "reset_dumping", "reset_deferred = true", "schedule_work")
        worker = section(core, "static void brcmf_core_bus_reset(", "void brcmf_bus_reset_init(")
        ordered(worker, "brcmf_bus_reset_admitted", "reset_dumping", "reset_deferred = true", "reset_ready = false", "brcmf_bus_reset(bus_if)")
        dump = section(core, "static void brcmf_bus_coredump(", "void brcmf_detach(")
        ordered(dump, "mutex_lock", "brcmf_bus_reset_admitted", "reset_dumping = true", "mutex_unlock", "brcmf_debug_create_memdump", "mutex_lock", "reset_dumping = false", "brcmf_bus_schedule_reset_locked")
        require("bus_if->drvr" not in dump, "raw wiphy private object in crash path")
        write = section(core, "static ssize_t bus_reset_write(", "static int brcmf_bus_started(")
        ordered(write, "struct brcmf_bus *bus_if = file->private_data", "brcmf_bus_schedule_reset(bus_if)", "THIS_MODULE")
        detach = section(core, "void brcmf_detach(", "void brcmf_free(")
        ordered(detach, "reset_ready = false", "mutex_unlock", "debugfs_remove(bus_if->reset_debugfs)", "brcmf_reg_close")
        require("!bus_if->reset_dumping" in section(core, "int brcmf_bus_pause_reset_work(", "void brcmf_bus_resume_reset_work("), "PM/dump exclusion")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('RESET_PRODUCER_ADMISSION_SOURCE=PASS (debugfs proxy and dump admission only; transport caller lifetime and MMC recursion unresolved)')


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
