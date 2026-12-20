#!/usr/bin/env python3
"""Verify narrow IF_CHANGE waiter matching and preservation of add/delete results."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-p2p-delete-arm-admission.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-if-change-waiter-match.patch"
SHA = "841061f8901043ee591a90fdcb53002ed1f357cc78eacdf23773a6442192374c"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
typedef int32_t s32;
typedef uint8_t u8;
#define BRCMF_E_IF_ADD 1
#define BRCMF_E_IF_DEL 2
#define BRCMF_E_IF_CHANGE 3
#define brcmf_dbg(...) ((void)0)
#define SET_NETDEV_DEV(n,d) ((void)(n))
struct brcmf_if;
struct net_device { void *ieee80211_ptr; };
struct brcmf_cfg80211_vif { struct brcmf_if *ifp; struct {struct net_device *netdev;} wdev; };
struct brcmf_cfg80211_vif_event { int vif_event_lock, vif_wq; u8 action; struct brcmf_cfg80211_vif *vif; };
struct brcmf_cfg80211_info { struct brcmf_cfg80211_vif_event vif_event; };
struct brcmf_pub { struct brcmf_cfg80211_info *config; };
struct brcmf_if { struct brcmf_pub *drvr; struct brcmf_cfg80211_vif *vif; struct net_device *ndev; };
struct brcmf_event_msg { int unused; };
struct brcmf_if_event { int action; };
static struct brcmf_cfg80211_vif_event *current;
static int wakes;
static bool clear_on_wake;
static void spin_lock(int *l) { assert(!*l); *l=1; }
static void spin_unlock(int *l) { assert(*l); *l=0; }
static void wake_up(int *w) {
    (void)w; assert(!current->vif_event_lock); wakes++;
    if (clear_on_wake) { current->vif=NULL; current->action=0; }
}
"""

TEST = r"""
static struct brcmf_cfg80211_info cfg;
static struct brcmf_pub pub={&cfg};
static struct brcmf_cfg80211_vif a,b;
static struct net_device dev;
static struct brcmf_if i={&pub,&a,&dev}, j={&pub,&b,NULL};
static struct brcmf_event_msg emsg;
static int event(struct brcmf_if *ifp,int action) {
    struct brcmf_if_event p={action};
    int ret=brcmf_notify_vif_event(ifp,&emsg,&p);
    assert(!current->vif_event_lock);
    return ret;
}
static void arm(struct brcmf_cfg80211_vif *v) {
    brcmf_cfg80211_arm_vif_event(&cfg,v);
    assert(!current->vif_event_lock && current->vif==v && !current->action);
}
int main(void) {
    current=&cfg.vif_event;
    arm(NULL); assert(event(&i,BRCMF_E_IF_CHANGE)==0);
    assert(!wakes && !current->action && !current->vif);
    arm(&b); assert(event(&i,BRCMF_E_IF_CHANGE)==0);
    assert(!wakes && !current->action && current->vif==&b);
    assert(event(&j,BRCMF_E_IF_CHANGE)==0);
    assert(wakes==1 && current->action==BRCMF_E_IF_CHANGE);
    arm(&a); assert(event(&i,BRCMF_E_IF_DEL)==BRCMF_FWEH_IF_DEL_HANDOFF);
    assert(wakes==2 && current->action==BRCMF_E_IF_DEL);
    assert(event(&i,BRCMF_E_IF_CHANGE)==0 && event(&j,BRCMF_E_IF_CHANGE)==0);
    assert(wakes==2 && current->action==BRCMF_E_IF_DEL);
    arm(&a); assert(event(&i,BRCMF_E_IF_ADD)==0);
    assert(wakes==3 && current->action==BRCMF_E_IF_ADD && a.ifp==&i &&
           a.wdev.netdev==&dev && dev.ieee80211_ptr==&a.wdev);
    assert(event(&i,BRCMF_E_IF_CHANGE)==0 && wakes==3 && current->action==BRCMF_E_IF_ADD);
    arm(&a); assert(event(&i,BRCMF_E_IF_CHANGE)==0 && wakes==4 && current->action==BRCMF_E_IF_CHANGE);
    /* Keep the earlier IF_DEL handoff behavior, even if waiter disarms immediately. */
    clear_on_wake=true; arm(&a);
    assert(event(&j,BRCMF_E_IF_DEL)==0 && wakes==4 && current->vif==&a);
    assert(event(&i,BRCMF_E_IF_DEL)==BRCMF_FWEH_IF_DEL_HANDOFF);
    assert(wakes==5 && !current->vif && !current->action);
    assert(event(&i,BRCMF_E_IF_CHANGE)==0 && wakes==5);
    return 0;
}
"""

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="if-change-waiter-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/cfg80211.c"])
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        header = (tree / "brcmfmac/fweh.h").read_text()
        callback = section(cfg, "static s32 brcmf_notify_vif_event(", "static void brcmf_init_conf(")
        arm = section(cfg, "void brcmf_cfg80211_arm_vif_event(", "bool brcmf_cfg80211_vif_event_armed(")
        change = section(callback, "case BRCMF_E_IF_CHANGE:", "default:")
        ordered(change, "!vif || vif != ifp->vif", "event->action && event->action != BRCMF_E_IF_CHANGE",
                "spin_unlock", "return 0;", "event->action = ifevent->action", "spin_unlock", "wake_up")
        worker = section(fweh, "static void brcmf_fweh_handle_if_event(", "static void brcmf_fweh_map_event_code")
        ordered(worker, "brcmf_proto_reset_if", "brcmf_fweh_call_event_handler", "result != BRCMF_FWEH_IF_DEL_HANDOFF")
        macro = next(line for line in header.splitlines() if line.startswith("#define BRCMF_FWEH_IF_DEL_HANDOFF "))
        cfile, binary = Path(tmp)/"test.c", Path(tmp)/"test"
        cfile.write_text(STUB+"\n"+macro+"\n"+callback+arm+TEST)
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-Wno-unused-parameter",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
        if verified_tree is not None:
            shutil.copytree(tree,verified_tree)
        print("IF_CHANGE_WAITER_MATCH_SOURCE_HOST=PASS (unarmed/foreign change ignored, accepted ADD/DEL preserved, matched CHANGE and DEL handoff retained)")
        print("OPEN=FWEH_INTERFACE_LEASE (no expected-action or wire-generation proof; protocol reset, IF_ADD binding, same-vif stale events, late IF_DEL and non-netdev lifetime unresolved)")
        print("FORTY_TWO_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        for gate in ("ASYNC_TEARDOWN","TARGET_COMPILE","RUNTIME_PREPARATION","RUNTIME_TRIAL","INSTALL_GATE"):
            print(gate+("=NOT_RUN" if gate=="TARGET_COMPILE" else "=BLOCKED"))
