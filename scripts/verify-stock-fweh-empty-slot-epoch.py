#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-buffer-snapshot.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-fweh-empty-slot-epoch.patch"
SHA = "fc45e8e8b24ff7bf344b70426c79288f67b825bcc67e38bbadda60d5fcabf7e0"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-empty-slot-epoch-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/fweh.c'])
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        worker = section(fweh, "static void brcmf_fweh_event_worker(", "event_free:\n")
        ordered(worker, "spin_lock_irqsave(&drvr->if_event_lock", "event->if_epoch + !event->if_epoch_bound", "atomic_read(&drvr->if_event_epoch[bss])", "goto event_free", "smp_load_acquire", "spin_unlock_irqrestore", "brcmf_fweh_call_event_handler")
        producer = fweh[fweh.index("void brcmf_fweh_process_event("):]
        ordered(producer, "spin_lock_irqsave(&drvr->if_event_lock", "event->if_epoch =", "event->if_epoch_bound =", "spin_unlock_irqrestore")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("FWEH_EMPTY_SLOT_EPOCH_SOURCE=PASS (bounded next-publication rebinding only; sleeping handler lifetime and counter wrap unresolved)")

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
