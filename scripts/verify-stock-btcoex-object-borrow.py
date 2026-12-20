#!/usr/bin/env python3
"""Pinned incremental source checks; no kernel execution or lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-slot-snapshot.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-btcoex-object-borrow.patch"
SHA = "b43ed160e79e5f9805450cae3104667bf8ad49bb90a2591516b74422a92f6e87"

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="btcoex-object-borrow-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ['brcmfmac/btcoex.c', 'brcmfmac/cfg80211.c', 'brcmfmac/cfg80211.h'])
        bt = (tree / "brcmfmac/btcoex.c").read_text()
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        ordered(cfg[cfg.index("cfg = kzalloc(sizeof(*cfg)"):], "mutex_init(&cfg->btcoex_owner_lock)", "brcmf_alloc_vif")
        ordered(bt, "refcount_set(&btci->refs, 1)", "init_completion", "mutex_lock(&cfg->btcoex_owner_lock)", "cfg->btcoex = btci", "mutex_unlock")
        get = section(bt, "static struct brcmf_btcoex_info *brcmf_btcoex_get(", "static void brcmf_btcoex_put(")
        ordered(get, "mutex_lock", "btci = cfg->btcoex", "refcount_inc", "mutex_unlock")
        put = section(bt, "static void brcmf_btcoex_put(", "static void brcmf_btcoex_quiesce_info(")
        ordered(put, "refcount_dec_and_test", "complete")
        close = section(bt, "static void brcmf_btcoex_quiesce_info(", "void brcmf_btcoex_quiesce(")
        ordered(close, "quiesce_lock", "admission_lock", "closing", "mutex_unlock(&btci->admission_lock)", "timer_shutdown_sync", "cancel_work_sync", "mutex_unlock(&btci->quiesce_lock)")
        detach = section(bt, "void brcmf_btcoex_detach(", "static int brcmf_btcoex_dhcp_start(")
        ordered(detach, "mutex_lock", "cfg->btcoex = NULL", "mutex_unlock", "brcmf_btcoex_put", "wait_for_completion", "brcmf_btcoex_quiesce_info", "kfree")
        for entry, end in (("void brcmf_btcoex_quiesce(", "void brcmf_btcoex_retire_vif("), ("void brcmf_btcoex_retire_vif(", "void brcmf_btcoex_detach(")):
            body = section(bt, entry, end)
            ordered(body, "brcmf_btcoex_get", "brcmf_btcoex_put")
        ordered(bt[bt.index("int brcmf_btcoex_set_mode("):], "brcmf_btcoex_get", "mutex_lock", "mutex_unlock", "brcmf_btcoex_put")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("BTCOEX_OBJECT_BORROW_SOURCE=PASS (published btci reference drain only; cfg caller lifetime and callback lock order unresolved)")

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
