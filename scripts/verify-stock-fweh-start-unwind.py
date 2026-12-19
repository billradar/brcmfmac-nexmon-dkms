#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-completion-owner.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-fweh-start-unwind.patch'
SHA = 'ba3511756d1c80dc9bead041e4e354210f487e2e3c298989b7e03f990dd2f0f3'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-start-unwind-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/cfg80211.c', 'brcmfmac/core.c', 'brcmfmac/fweh.c'])
        core = (tree / "brcmfmac/core.c").read_text()
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        ordered(section(core, 'fail:\n\tbphy_err(drvr, "failed: %d', "int brcmf_alloc("), "brcmf_fweh_quiesce", "brcmf_scan_quiesce", "brcmf_remove_interface")
        ordered(section(cfg, "wiphy_unreg_out:", "void brcmf_cfg80211_detach("), "brcmf_fweh_quiesce", "wiphy_unregister", "priv_out:", "brcmf_fweh_quiesce", "brcmf_free_vif", "wiphy_out:", "brcmf_fweh_quiesce", "kfree(cfg)")
        ordered(section(fweh, "void brcmf_fweh_quiesce(", "void brcmf_fweh_detach("), "spin_lock_irqsave", "fweh->closing = true", "spin_unlock_irqrestore", "flush_work")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('FWEH_START_UNWIND_SOURCE=PASS (failed-start queue closure only; IF_DEL/ordinary VIF ownership and producer lifetime remain blocked)')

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
