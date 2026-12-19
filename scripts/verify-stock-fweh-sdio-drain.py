#!/usr/bin/env python3
"""Pinned incremental source checks; no target kernel execution."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-terminal-owner.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-fweh-sdio-drain.patch'
SHA = 'd85044af7c0d5c8d27ea04334875ac8907389c3c2bb6d7c6a07ee5913c7b5c0d'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-sdio-drain-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/fweh.h', 'brcmfmac/fweh.c', 'brcmfmac/sdio.c'])
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        sdio = (tree / "brcmfmac/sdio.c").read_text()
        ordered(section(fweh, "void brcmf_fweh_quiesce(", "void brcmf_fweh_detach("), "spin_lock_irqsave", "fweh->closing = true", "spin_unlock_irqrestore", "flush_work")
        ordered(section(sdio, "void brcmf_sdio_remove(", "void brcmf_sdio_wd_timer("), "brcmf_sdio_disable_datawork", "brcmf_fweh_quiesce", "brcmf_detach", "brcmf_free")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('FWEH_SDIO_DRAIN_SOURCE=PASS (terminal SDIO only; probe failure and ordinary vif lifetime unresolved)')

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
