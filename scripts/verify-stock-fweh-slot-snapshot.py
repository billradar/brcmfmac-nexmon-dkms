#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-timeout-generation.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-fweh-slot-snapshot.patch"
SHA = "2d9b0bd869147ed246ce3eb46e9502f03cd4f99780b4b16f1b3404b17ed0ebbe"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-slot-snapshot-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/core.c', 'brcmfmac/core.h', 'brcmfmac/fweh.c'])
        core = (tree / "brcmfmac/core.c").read_text()
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        unpub = section(core, "static bool brcmf_rx_unpublish_if(", "void brcmf_configure_arp_nd_offload(")
        ordered(unpub, "brcmf_reg_close", "spin_lock_irqsave", "atomic_inc", "WRITE_ONCE(drvr->iflist[bss], NULL)", "spin_unlock_irqrestore", "synchronize_rcu")
        pub = section(core, "struct brcmf_if *brcmf_add_if(", "static void brcmf_del_if(")
        ordered(pub, "spin_lock_irqsave", "atomic_inc", "smp_store_release", "spin_unlock_irqrestore")
        ordered(core, "spin_lock_init(&drvr->if_event_lock)", "atomic_set(&drvr->if_event_epoch")
        worker = section(fweh, "static void brcmf_fweh_event_worker(", "event_free:\n")
        ordered(worker, "spin_lock_irqsave(&drvr->if_event_lock", "event->if_epoch !=", "smp_load_acquire", "spin_unlock_irqrestore", "brcmf_fweh_call_event_handler")
        producer = fweh[fweh.index("void brcmf_fweh_process_event("):]
        ordered(producer, "spin_lock_irqsave(&drvr->if_event_lock", "event->if_epoch =", "event->if_epoch_bound =", "spin_unlock_irqrestore", "brcmf_fweh_queue_event")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("FWEH_SLOT_SNAPSHOT_SOURCE=PASS (paired slot/epoch only; sleeping handler and producer lifetime unresolved)")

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
