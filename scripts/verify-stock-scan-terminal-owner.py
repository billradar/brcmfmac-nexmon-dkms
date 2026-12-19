#!/usr/bin/env python3
"""Pinned incremental source checks; no target kernel execution."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile
ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-terminal.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-scan-terminal-owner.patch'
SHA = 'b2b09abb552b9694fbac8cc9fe314bb769671dff938d833445cee2b88f61e3ad'

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="scan-terminal-owner-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/cfg80211.h', 'brcmfmac/cfg80211.c', 'brcmfmac/core.c'])
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        core = (tree / "brcmfmac/core.c").read_text()
        ordered(section(cfg, "void brcmf_scan_quiesce(", "static void wl_deinit_priv("),
                "WRITE_ONCE(cfg->scan_closing, true)", "timer_shutdown_sync", "cancel_work_sync")
        for start, end, action in (
                ("brcmf_cfg80211_scan(", "static s32 brcmf_set_rts(", "brcmf_do_escan"),
                ("static int brcmf_start_internal_escan(", "brcmf_get_netinfo_array(", "brcmf_do_escan"),
                ("brcmf_cfg80211_sched_scan_start(", "static int brcmf_cfg80211_sched_scan_stop(", "brcmf_pno_start_sched_scan")):
            ordered(section(cfg, start, end), "READ_ONCE(cfg->scan_closing)", "return -ESHUTDOWN", action)
        ordered(section(cfg, "static void brcmf_escan_timeout(", "brcmf_compare_update_same_bss("), "READ_ONCE(cfg->scan_closing)", "schedule_work")
        require(core.count("brcmf_scan_quiesce(drvr->config);") == 2, "missing core terminal call")
        ordered(section(core, "void brcmf_detach(", "void brcmf_free("), "brcmf_scan_quiesce", "brcmf_remove_interface")
        ordered(section(cfg, "static void brcmf_cfg80211_escan_timeout_worker(", "static void brcmf_escan_timeout("),
                "READ_ONCE(cfg->scan_closing)", "brcmf_inform_bss")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('SCAN_TERMINAL_OWNER_SOURCE=PASS (timer/work only; in-flight scan and event owners unresolved)')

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
