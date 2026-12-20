#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-slot-epoch-unwind.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-btcoex-session-drain.patch'
SHA = '88a565925a167e0a4abf2b103599d81ef84d09a0de145d8753668b6b47ed9e2f'


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="btcoex-session-drain-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/btcoex.c', 'brcmfmac/cfg80211.c'])

        bt = (tree / "brcmfmac/btcoex.c").read_text()
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        worker = section(bt, "static void brcmf_btcoex_retire_worker(", "int brcmf_btcoex_attach(")
        ordered(worker, "cancel_work_sync(&btci->work)", "mutex_lock", "retiring = false", "mutex_unlock")
        retire = section(bt, "void brcmf_btcoex_retire_vif(", "void brcmf_btcoex_detach(")
        ordered(retire, "vif->btcoex_retired = true", "retiring = true", "timer_delete_sync", "restored = brcmf_btcoex_boost_wifi", "restored &= brcmf_btcoex_restore_part1", "if (!restored)", "closing, true", "cfg80211_crit_proto_stopped", "btci->vif = NULL", "schedule_work(&btci->retire_work)", "mutex_unlock")
        require("cancel_work_sync" not in retire and "timer_shutdown_sync" not in retire, "retirement waits or shuts down reusable timer")
        ordered(section(bt, "void brcmf_btcoex_quiesce(", "void brcmf_btcoex_retire_vif("), "closing, true", "mutex_unlock", "timer_shutdown_sync", "cancel_work_sync(&btci->retire_work)", "cancel_work_sync(&btci->work)")
        mode = bt[bt.index("int brcmf_btcoex_set_mode("):]
        ordered(mode, "btci->closing || vif->btcoex_retired", "btci->retiring", "-EBUSY", "brcmf_btcoex_dhcp_start")
        ordered(section(cfg, "static int brcmf_cfg80211_crit_proto_start(", "static void brcmf_cfg80211_crit_proto_stop("), "test_and_set_bit", "brcmf_btcoex_set_mode", "if (err && !was_suppressed)", "clear_bit")
        for start, end, field in (("static bool brcmf_btcoex_boost_wifi(", "static bool brcmf_btcoex_is_sco_active(", "saved_regs_part2"), ("static bool brcmf_btcoex_restore_part1(", "static void brcmf_btcoex_timerfunc(", "saved_regs_part1")):
            restore = section(bt, start, end)
            ordered(restore, "ok &= !brcmf_btcoex_params_write", "if (ok)", field + " = false", "return ok")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('BTCOEX_SESSION_DRAIN_SOURCE=PASS (retirement drain, restore status, notification; cfg lifetime, callback lock order and real firmware behavior unresolved)')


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
