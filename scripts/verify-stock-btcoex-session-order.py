#!/usr/bin/env python3
"""Pinned incremental source checks; no target kernel execution."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-sdio-drain.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-btcoex-session-order.patch'
SHA = '972b9525a71c367432d17884a17cf052d29137fc3b002facbda5c6926fb170d7'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="btcoex-session-order-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/btcoex.c'])
        bt = (tree / "brcmfmac/btcoex.c").read_text()
        ordered(section(bt, "static void brcmf_btcoex_handler(", "int brcmf_btcoex_attach("), "mutex_lock(&btci->admission_lock)", "if (btci->closing", "idle:", "brcmf_btcoex_restore_part1", "btci->vif = NULL", "btci->bt_state = BRCMF_BT_DHCP_IDLE", "mutex_unlock")
        ordered(section(bt, "void brcmf_btcoex_quiesce(", "void brcmf_btcoex_detach("), "mutex_unlock", "timer_shutdown_sync", "cancel_work_sync")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('BTCOEX_SESSION_ORDER_SOURCE=PASS (worker/mode serialization only; partial vif lifetime and lock ordering remain blocked)')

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
