#!/usr/bin/env python3
"""Pinned incremental reconstruction and source checks only."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-reset-producer-admission.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = 'stock-scan-tagged-completion.patch'
SHA = '2a1d79652e2ac35f0869956b14c6025711c7f4dce3a7d87819c42cabb2f26d04'


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="scan-tagged-completion-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/cfg80211.c', 'brcmfmac/cfg80211.h', 'brcmfmac/p2p.c'])

        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        p2p = (tree / "brcmfmac/p2p.c").read_text()
        complete = section(cfg, "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(")
        ordered(complete, "xchg(&cfg->scan_request, NULL)", "xchg(&cfg->int_escan_map, 0)", "while (internal_map)", "if (scan_request)", "cfg80211_scan_done")
        require("else if (scan_request)" not in complete, "external request lost on scheduled completion")
        handler = section(cfg, "brcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(")
        ordered(handler, "e->datalen >= WL_ESCAN_RESULTS_FIXED_SIZE", "escan_buflen <= e->datalen", "sync_id", "atomic_read(&cfg->scan_sync_id)", "return 0", "BRCMF_E_STATUS_PARTIAL")
        require("atomic_inc_return(&cfg->scan_sync_id)" in cfg and "atomic_inc_return(&p2p->cfg->scan_sync_id)" in p2p, "scan tags missing")
        internal = section(cfg, "static int brcmf_start_internal_escan(", "static struct brcmf_pno_net_info_le *")
        ordered(internal, "WRITE_ONCE(cfg->int_escan_map, fwmap)", "brcmf_do_escan", "cmpxchg(&cfg->int_escan_map, fwmap, 0)")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print('SCAN_TAGGED_COMPLETION_SOURCE=PASS (tagged result filtering and independent completion; untagged events, wrap, overlapping callbacks and timeout generation unresolved)')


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
