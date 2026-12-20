#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-tagged-completion.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-fweh-slot-epoch-unwind.patch'
SHA = '27beab10d5430c765446216e2b7eec153765ae5a21655a06ecb2e3f22c4e810f'


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-slot-epoch-unwind-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/core.h', 'brcmfmac/core.c', 'brcmfmac/fweh.c', 'brcmfmac/cfg80211.c', 'brcmfmac/p2p.c'])

        core = (tree / "brcmfmac/core.c").read_text()
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        p2p = (tree / "brcmfmac/p2p.c").read_text()
        ordered(section(core, "static bool brcmf_rx_unpublish_if(", "void brcmf_configure_arp_nd_offload("), "atomic_inc(&drvr->if_event_epoch[bss])", "WRITE_ONCE(drvr->iflist[bss], NULL)")
        ordered(section(core, "struct brcmf_if *brcmf_add_if(", "static void brcmf_del_if("), "atomic_inc(&drvr->if_event_epoch[bsscfgidx])", "smp_store_release")
        worker = section(fweh, "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(")
        ordered(worker, "BRCMF_E_IF", "brcmf_fweh_handle_if_event", "if_epoch_bound", "if_event_epoch[bss]", "goto event_free", "smp_load_acquire", "brcmf_fweh_call_event_handler")
        producer = fweh[fweh.index("void brcmf_fweh_process_event("):]
        ordered(producer, "fwevt_idx != BRCMF_E_IF && bss < BRCMF_MAX_IFS", "if_event_epoch[bss]", "if_epoch_bound", "brcmf_fweh_queue_event")
        unwind = section(cfg, "err = brcmf_btcoex_attach(cfg);", "wiphy_unreg_out:")
        for block in unwind.split("brcmf_p2p_detach(&cfg->p2p);")[:-1]:
            require("brcmf_fweh_quiesce(drvr)" in block, "P2P teardown before drain")
        ordered(section(p2p, "void brcmf_p2p_ifp_removed(", "int brcmf_p2p_start_device("), "vif = ifp->vif", "if (!vif)", "return", "wdev_to_cfg")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('FWEH_SLOT_EPOCH_UNWIND_SOURCE=PASS (queued stale slot filtering and early unwind only; in-flight sleeping handlers and arbitrary producer lifetime unresolved)')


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
