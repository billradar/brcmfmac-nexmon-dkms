#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-start-unwind.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-btcoex-vif-retirement.patch'
SHA = '84c4b9471677c088bd4827532302703b39ba0216d25295568c35036b6bcf4a83'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="btcoex-vif-retirement-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/btcoex.c', 'brcmfmac/btcoex.h', 'brcmfmac/cfg80211.c', 'brcmfmac/cfg80211.h', 'brcmfmac/core.c'])
        bt = (tree / "brcmfmac/btcoex.c").read_text()
        core = (tree / "brcmfmac/core.c").read_text()
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        retire = section(bt, "void brcmf_btcoex_retire_vif(", "void brcmf_btcoex_detach(")
        ordered(retire, "mutex_lock", "vif->btcoex_retired = true", "btci->vif == vif", "WRITE_ONCE(btci->closing, true)", "timer_shutdown_sync", "brcmf_btcoex_restore_part1", "btci->vif = NULL", "mutex_unlock")
        require("cancel_work_sync" not in retire and "flush_work" not in retire, "work wait in VIF removal")
        require("btci->closing || vif->btcoex_retired" in bt, "retired admission")
        ordered(section(core, "void brcmf_remove_interface(", "static int brcmf_psm_watchdog_notify("), "brcmf_btcoex_retire_vif", "brcmf_proto_del_if", "brcmf_del_if")
        ordered(section(core, "void brcmf_net_detach(", "static int brcmf_net_mon_open("), "brcmf_btcoex_retire_vif", "brcmf_rx_unpublish_if")
        ordered(section(cfg, "void brcmf_free_vif(", "void brcmf_cfg80211_free_netdev("), "brcmf_btcoex_retire_vif", "kfree(vif)")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('BTCOEX_VIF_RETIREMENT_SOURCE=PASS (fail-closed session retirement; cfg lifetime, firmware restoration, critical-protocol notification and lock order unresolved)')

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
