#!/usr/bin/env python3
"""Verify connection slot retirement before netdev destruction (host only)."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-netdev-create-owned-rollback.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-p2p-connection-slot-retirement.patch"
SHA = "b2709db3b43956dfaa78bb796c16a2d80d554945d68cb55560f8847de6bb9774"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#define WRITE_ONCE(x,v) ((x)=(v))
#define BRCMF_E_IF_ADD 1
#define NETREG_REGISTERED 1
enum {P2PAPI_BSSCFG_PRIMARY, P2PAPI_BSSCFG_DEVICE, P2PAPI_BSSCFG_CONNECTION, P2PAPI_BSSCFG_CONNECTION2, P2PAPI_BSSCFG_MAX};
struct brcmf_cfg80211_vif {struct brcmf_if *ifp;};
struct brcmf_cfg80211_vif_event {int vif_event_lock, action, expected_action;struct brcmf_cfg80211_vif *vif;};
struct brcmf_cfg80211_info {struct brcmf_cfg80211_vif_event vif_event;struct {struct {struct brcmf_cfg80211_vif *vif;} bss_idx[P2PAPI_BSSCFG_MAX];} p2p;};
struct brcmf_pub {struct brcmf_cfg80211_info *config;};
struct brcmf_if {struct brcmf_pub *drvr;struct brcmf_cfg80211_vif *vif;};
struct net_device {int reg_state;};
static struct brcmf_cfg80211_info cfg;
static struct brcmf_pub pub={&cfg};
static struct brcmf_cfg80211_vif owner, other;
static struct brcmf_if iface={&pub,&owner};
static struct net_device net;
static bool ready;
static int phase, unregisters, direct_frees;
static void spin_lock(int *p){assert(!*p);*p=1;}
static void spin_unlock(int *p){assert(*p);*p=0;}
static struct brcmf_if *netdev_priv(struct net_device *n){assert(n==&net);return &iface;}
static bool brcmf_fweh_close_if(struct brcmf_if *p){assert(p==&iface&&phase==0);phase=1;return ready;}
static void brcmf_btcoex_retire_vif(struct brcmf_cfg80211_info *c,struct brcmf_cfg80211_vif *v){assert(c==&cfg&&v==&owner&&phase==1);phase=2;}
static void brcmf_rx_unpublish_if(struct brcmf_if *p){assert(p==&iface&&phase==2);phase=3;}
static void brcmf_proto_bcdc_reorder_if(struct brcmf_if *p,bool on){assert(p==&iface&&!on&&phase==3);phase=4;}
static void retired(void){
    assert(phase==4&&!cfg.vif_event.vif_event_lock);
    assert(cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif==NULL);
    assert(cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION2].vif==&other);
    assert(cfg.p2p.bss_idx[P2PAPI_BSSCFG_PRIMARY].vif==&owner);
    assert(cfg.p2p.bss_idx[P2PAPI_BSSCFG_DEVICE].vif==&owner);
}
static void cfg80211_unregister_netdevice(struct net_device *n){assert(n==&net);retired();unregisters++;}
static void unregister_netdev(struct net_device *n){cfg80211_unregister_netdevice(n);}
static void brcmf_cfg80211_free_netdev(struct net_device *n){assert(n==&net);retired();direct_frees++;}
static void free_netdev(struct net_device *n){assert(n==&net&&direct_frees==1);}
"""
TEST = r"""
static void reset(void){
    memset(&cfg,0,sizeof(cfg));owner.ifp=&iface;
    cfg.p2p.bss_idx[P2PAPI_BSSCFG_PRIMARY].vif=&owner;
    cfg.p2p.bss_idx[P2PAPI_BSSCFG_DEVICE].vif=&owner;
    cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION2].vif=&other;
    cfg.vif_event.vif=&owner;cfg.vif_event.action=BRCMF_E_IF_ADD;cfg.vif_event.expected_action=BRCMF_E_IF_ADD;
    assert(brcmf_cfg80211_commit_create(&cfg,&owner,&cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif));
    phase=unregisters=direct_frees=0;
}
int main(void){
    for(int locked=0;locked<2;locked++){
        reset();net.reg_state=NETREG_REGISTERED;ready=true;
        brcmf_net_detach(&net,locked);assert(unregisters==1&&!direct_frees);
    }
    reset();net.reg_state=0;ready=false;
    brcmf_net_detach(&net,true);assert(!unregisters&&direct_frees==1);
    reset();net.reg_state=0;ready=true;
    brcmf_net_detach(&net,false);retired();assert(!unregisters&&!direct_frees);
    reset();brcmf_p2p_forget_conn_vif(NULL,&owner);brcmf_p2p_forget_conn_vif(&cfg,NULL);
    assert(cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif==&owner);
    brcmf_p2p_forget_conn_vif(&cfg,&owner);brcmf_p2p_forget_conn_vif(&cfg,&owner);
    cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif=&other;
    brcmf_p2p_forget_conn_vif(&cfg,&owner);
    assert(cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif==&other);
    cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION2].vif=&owner;
    brcmf_p2p_forget_conn_vif(&cfg,&owner);
    assert(!cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION2].vif);
    assert(cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif==&other);
    return 0;
}
"""

def verify_tree(tree):
    root = tree / "brcmfmac"
    core, cfg, p2p, header = ((root / f).read_text() for f in ("core.c", "cfg80211.c", "p2p.c", "p2p.h"))
    detach = section(core, "void brcmf_net_detach(", "static int brcmf_net_mon_open(")
    forget = section(p2p, "void brcmf_p2p_forget_conn_vif(", "void brcmf_p2p_ifp_removed(")
    commit = section(cfg, "bool brcmf_cfg80211_commit_create(", "bool brcmf_cfg80211_vif_event_armed(")
    delete = section(p2p, "int brcmf_p2p_del_vif(", "void brcmf_p2p_forget_conn_vif(")
    after = delete.split("brcmf_remove_interface(vif->ifp, true);", 1)[1]
    require("vif->" not in after and "bss_idx" not in after, "post-remove vif access")
    require("brcmf_p2p_forget_conn_vif" in header, "missing retirement declaration")
    ordered(detach, "brcmf_fweh_close_if", "brcmf_rx_unpublish_if", "brcmf_proto_bcdc_reorder_if", "brcmf_p2p_forget_conn_vif", "cfg80211_unregister_netdevice", "brcmf_cfg80211_free_netdev")
    ordered(forget, "spin_lock", "P2PAPI_BSSCFG_CONNECTION", "== vif", "WRITE_ONCE", "spin_unlock")
    ordered(commit, "spin_lock", "WRITE_ONCE(*slot, vif)", "spin_unlock")
    require("READ_ONCE(cfg->p2p.bss_idx[i].vif)" in p2p, "connection selection observation missing")
    with tempfile.TemporaryDirectory(prefix="p2p-slot-host-") as tmp:
        src, exe = Path(tmp)/"test.c", Path(tmp)/"test"
        src.write_text(STUB + forget + commit + detach + TEST)
        subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
    print("P2P_CONNECTION_SLOT_RETIREMENT_SOURCE_HOST=PASS (both connection slots, identity match, foreign preservation, locked/unlocked and failed registration detach)")
    print("OPEN=FWEH_INTERFACE_LEASE (connection alias retirement only; concurrent readers, special netdev storage, firmware replacement and lock/resource lifetime unresolved)")
    print("FORTY_NINE_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="p2p-slot-") as tmp:
        tree = Path(tmp)/"tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/cfg80211.c", "brcmfmac/core.c", "brcmfmac/p2p.c", "brcmfmac/p2p.h"])
        verify_tree(tree)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        print("TARGET_COMPILE=NOT_RUN")
        for gate in ("RUNTIME_PREPARATION", "ASYNC_TEARDOWN", "RUNTIME_TRIAL", "INSTALL_GATE"):
            print(gate + "=BLOCKED")
