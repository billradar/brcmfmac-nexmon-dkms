#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-reset-explicit-owner.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-dump-published-lease.patch"
SHA = "311edcfd9be24e9ec523e065fe6a74bfac468b1e938dcc3b6115730640a60692"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="dump-published-lease-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/core.c', 'brcmfmac/bus.h'])
        core = (tree / "brcmfmac/core.c").read_text()
        start = section(core, "static int brcmf_bus_started(", "int brcmf_alloc(")
        ordered(start, "mutex_lock(&brcmf_dump_registry_lock)", "mutex_lock(&bus_if->bus_reset_lock)", "reset_ready = true", "list_add_tail", "mutex_unlock(&bus_if->bus_reset_lock)", "mutex_unlock(&brcmf_dump_registry_lock)")
        dump = section(core, "static void brcmf_bus_coredump(", "void brcmf_dev_coredump(")
        ordered(dump, "mutex_lock(&brcmf_dump_registry_lock)", "list_for_each_entry", "bus_if->dev == dev", "found:", "mutex_lock(&bus_if->bus_reset_lock)", "reinit_completion", "reset_dumping = true", "mutex_unlock(&bus_if->bus_reset_lock)", "mutex_unlock(&brcmf_dump_registry_lock)", "brcmf_debug_create_memdump", "complete_all")
        for a, b in (("void brcmf_detach(", "void brcmf_free("), ("void brcmf_free(", "s32 brcmf_iovar_data_set(")):
            body = section(core, a, b)
            ordered(body, "mutex_lock(&brcmf_dump_registry_lock)", "mutex_lock(&bus_if->bus_reset_lock)", "reset_ready = false", "list_del_init", "mutex_unlock(&brcmf_dump_registry_lock)", "wait_for_completion")
        require("brcmf_bus_coredump(dev_get_drvdata" not in core, "raw dump lookup retained")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("DUMP_PUBLISHED_LEASE_SOURCE=PASS (registered bus acquisition and admitted dump drain only; transport callback/device lifetime and lock dependencies unresolved)")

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
