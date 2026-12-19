#!/usr/bin/env python3
"""Pinned tenth-patch source and extracted terminal BT admission tests."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import sys

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-associated-teardown.py"))
scan = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-pno-unwind.py"))
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
require, section, ordered = (prior[k] for k in ("require", "section", "ordered"))
PATCH = "stock-btcoex-terminal-quiesce.patch"
SHA = "0b3bf4c5cea2278fdcb55ffdf362cd913486031cb18c3e79791b74d710d4f04b"


def apply_checked(tree, name, digest, allowed):
    before = {p.relative_to(tree): base["sha"](p) for p in tree.rglob("*") if p.is_file()}
    patch = ROOT / "patches" / name
    require(base["sha"](patch) == digest, "patch hash mismatch: " + name)
    for flags in (["--check"], []):
        subprocess.run(["git", "apply", *flags, "--whitespace=error", str(patch)], cwd=tree, check=True)
    after = {p.relative_to(tree): base["sha"](p) for p in tree.rglob("*") if p.is_file()}
    require(before.keys() == after.keys() and
            {str(p) for p in before if before[p] != after[p]} == set(allowed), "unexpected changed files")


STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
typedef uint16_t u16;
#define WRITE_ONCE(x,v) ((x)=(v))
#define brcmf_dbg(...) ((void)0)
#define msecs_to_jiffies(x) (x)
enum brcmf_btcoex_mode { BRCMF_BTCOEX_DISABLED, BRCMF_BTCOEX_ENABLED };
enum { BRCMF_BT_DHCP_IDLE, BRCMF_BT_DHCP_START };
struct brcmf_if { int unused; };
struct brcmf_cfg80211_info;
struct brcmf_cfg80211_vif { struct { struct brcmf_cfg80211_info *wiphy; } wdev; };
struct brcmf_btcoex_info {
    int admission_lock, timer, work, bt_state, timeout;
    bool closing, timer_on;
    struct brcmf_cfg80211_vif *vif;
};
struct brcmf_cfg80211_info { struct brcmf_btcoex_info *btcoex; struct brcmf_if *pub; };
static struct brcmf_btcoex_info *active;
static int step, start_calls, end_calls, lookups;
static void mutex_lock(int *m) { assert(!*m); *m=1; }
static void mutex_unlock(int *m) { assert(*m); *m=0; }
static void timer_shutdown_sync(int *t) {
    assert(t==&active->timer && active->closing && !active->admission_lock); step=1;
}
static void cancel_work_sync(int *w) {
    assert(w==&active->work && step==1 && !active->admission_lock); step=2;
}
static struct brcmf_cfg80211_info *wiphy_to_cfg(struct brcmf_cfg80211_info *cfg) {return cfg;}
static struct brcmf_if *brcmf_get_ifp(struct brcmf_if *ifp, int idx) {assert(!idx); lookups++; return ifp;}
static bool brcmf_btcoex_is_sco_active(struct brcmf_if *p) {return p != NULL;}
static void brcmf_btcoex_dhcp_start(struct brcmf_btcoex_info *b) {
    assert(b->admission_lock && !b->closing && b->vif); start_calls++; b->bt_state=BRCMF_BT_DHCP_START;
}
static void brcmf_btcoex_dhcp_end(struct brcmf_btcoex_info *b) {
    assert(b->admission_lock && !b->closing); end_calls++;
}
"""
MAIN = r"""
int main(void) {
    struct brcmf_if ifp;
    struct brcmf_btcoex_info b={0};
    struct brcmf_cfg80211_info cfg={.btcoex=&b,.pub=&ifp};
    struct brcmf_cfg80211_vif vif={.wdev={.wiphy=&cfg}};
    active=&b;
    assert(brcmf_btcoex_set_mode(&vif,BRCMF_BTCOEX_DISABLED,5)==0);
    assert(start_calls==1 && b.vif==&vif && !b.admission_lock);
    assert(brcmf_btcoex_set_mode(&vif,BRCMF_BTCOEX_DISABLED,5)==-EBUSY);
    assert(brcmf_btcoex_set_mode(&vif,BRCMF_BTCOEX_ENABLED,0)==0 && end_calls==1);
    brcmf_btcoex_quiesce(&cfg);
    assert(step==2 && b.closing && !b.vif && b.bt_state==BRCMF_BT_DHCP_IDLE);
    int n=lookups;
    cfg.pub=NULL;
    assert(brcmf_btcoex_set_mode(&vif,BRCMF_BTCOEX_DISABLED,5)==-ESHUTDOWN);
    assert(brcmf_btcoex_set_mode(&vif,BRCMF_BTCOEX_ENABLED,0)==0);
    assert(lookups==n && start_calls==1 && end_calls==1);
    brcmf_btcoex_quiesce(&cfg);
    cfg.btcoex=NULL;
    brcmf_btcoex_quiesce(&cfg);
    assert(brcmf_btcoex_set_mode(&vif,BRCMF_BTCOEX_DISABLED,5)==-ESHUTDOWN);
    return 0;
}
"""


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="btcoex-terminal-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, scan["PATCH"], scan["DIGEST"], ["brcmfmac/cfg80211.c"])
        apply_checked(tree, PATCH, SHA, ["brcmfmac/" + f for f in ("btcoex.c", "btcoex.h", "core.c", "cfg80211.c")])
        bt = (tree / "brcmfmac/btcoex.c").read_text()
        core = (tree / "brcmfmac/core.c").read_text()
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        close = section(bt, "void brcmf_btcoex_quiesce(", "/* Called after terminal")
        ordered(close, "mutex_lock", "WRITE_ONCE(btci->closing, true)", "mutex_unlock", "timer_shutdown_sync",
                "cancel_work_sync", "btci->vif = NULL")
        mode = bt[bt.index("int brcmf_btcoex_set_mode("):]
        ordered(mode, "if (!btci)", "mutex_lock", "if (btci->closing)", "brcmf_get_ifp", "brcmf_btcoex_dhcp_start", "out:", "mutex_unlock")
        worker = section(bt, "static void brcmf_btcoex_handler(", "int brcmf_btcoex_attach(")
        ordered(worker, "READ_ONCE(btci->closing)", "switch (btci->bt_state)")
        detach = section(bt, "void brcmf_btcoex_detach(", "static void brcmf_btcoex_dhcp_start(")
        ordered(detach, "brcmf_btcoex_quiesce", "kfree", "cfg->btcoex = NULL")
        require("restore" not in detach + close and "boost_wifi" not in detach + close, "late firmware restore")
        ordered(section(core, "void brcmf_detach(", "void brcmf_free("), "brcmf_btcoex_quiesce", "brcmf_remove_interface")
        ordered(section(core, "static int brcmf_bus_started(", "int brcmf_alloc("),
                'fail:\n\tbphy_err(drvr, "failed:', "brcmf_btcoex_quiesce", "brcmf_remove_interface")
        ordered(section(cfg, "wiphy_unreg_out:", "void brcmf_cfg80211_detach("),
                "brcmf_btcoex_quiesce", "wiphy_unregister", "brcmf_btcoex_detach", "wl_deinit_priv")
        ordered(cfg[cfg.index("void brcmf_cfg80211_detach("):], "brcmf_btcoex_quiesce", "wiphy_unregister", "brcmf_btcoex_detach")
        c = Path(tmp) / "test.c"
        c.write_text(STUB + close + mode + MAIN)
        exe = Path(tmp) / "test"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(c), "-o", str(exe)], check=True, timeout=30)
        subprocess.run([str(exe)], check=True, timeout=10)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("BTCOEX_TERMINAL_SOURCE_HOST=PASS (terminal admission/order only; partial vif and concurrent cfg lifetime unresolved)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    a = p.parse_args()
    try:
        verify(a.source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    main()
