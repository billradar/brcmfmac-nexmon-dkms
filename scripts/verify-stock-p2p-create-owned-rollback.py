#!/usr/bin/env python3
"""Extract the P2P create/rollback and event binding control flow on patch 44.

No concurrent kernel execution, firmware restoration, or lifetime proof.
"""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
audit = runpy.run_path(str(ROOT / "scripts/audit-stock-p2p-create-ownership.py"))
prior = audit["prior"]
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-p2p-create-owned-rollback.patch"
SHA = "5e71dcd2e02b68d8e20b4566aeda2089a3becb2766b3708c92db5a14ffc68908"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
typedef uint32_t u32;
typedef uint8_t u8;
typedef int s32;
#define ETH_ALEN 6
#define NL80211_IFTYPE_P2P_DEVICE 1
#define BRCMF_E_IF_ADD 1
#define BRCMF_E_IF_DEL 2
#define BRCMF_E_IF_CHANGE 3
#define BRCMF_VIF_EVENT_TIMEOUT 100
#define P2PAPI_BSSCFG_PRIMARY 0
#define P2PAPI_BSSCFG_DEVICE 1
#define ERR_PTR(e) ((void *)(intptr_t)(e))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define WARN_ON(e) ((void)(e))
#define bphy_err(...) ((void)(drvr))
#define brcmf_dbg(...) ((void)0)
#define SET_NETDEV_DEV(n,d) ((void)(n))
#define INIT_WORK(w,fn) ((void)(w))
#define init_completion(p) ((void)(p))
struct brcmf_cfg80211_info;
struct brcmf_cfg80211_vif;
struct brcmf_pub { struct brcmf_if *published; struct brcmf_cfg80211_info *config; };
struct net_device {void *ieee80211_ptr;};
struct brcmf_if {struct brcmf_pub *drvr; struct brcmf_cfg80211_vif *vif; struct net_device *ndev; u8 mac_addr[6]; u32 bsscfgidx;};
struct wiphy {int unused;};
struct wireless_dev {u8 address[6]; bool registered; struct net_device *netdev;};
struct brcmf_cfg80211_vif {struct wireless_dev wdev; struct brcmf_if *ifp;};
struct brcmf_p2p_info {
    struct brcmf_cfg80211_info *cfg;
    struct {struct brcmf_cfg80211_vif *vif;} bss_idx[2];
    u8 dev_addr[6];
    struct {int afx_work,act_frm_scan;} afx_hdl;
    int wait_next_af;
};
struct brcmf_cfg80211_vif_event {int vif_event_lock,vif_wq; u8 action,expected_action; struct brcmf_cfg80211_vif *vif;};
struct brcmf_cfg80211_info {struct brcmf_pub *pub; struct brcmf_p2p_info p2p; struct brcmf_cfg80211_vif_event vif_event; struct wiphy *wiphy;};
struct brcmf_event_msg {int unused;};
struct brcmf_if_event {int action;};
static struct brcmf_cfg80211_vif v, primary, other;
static struct brcmf_if i, pri, duplicate;
static struct net_device nd;
static struct wiphy w;
static struct brcmf_pub pub;
static struct brcmf_cfg80211_info cfg;
static int command_error, read_error, wait_result, freed, setup, binds, removes, disables, drains, unregisters, rtnl, wlock, wakes;
static bool bind_on_command, bind_on_wait, del_on_query, forced;
static void spin_lock(int *l) {assert(!*l); *l=1;}
static void spin_unlock(int *l) {assert(*l); *l=0;}
static void wake_up(int *q) {(void)q; assert(!cfg.vif_event.vif_event_lock); wakes++;}
static int event(struct brcmf_if *ifp,int action);
static struct brcmf_cfg80211_vif *brcmf_alloc_vif(struct brcmf_cfg80211_info *c,int t) {(void)c;(void)t;return &v;}
static bool ether_addr_equal(const u8 *a,const u8 *b) {return !memcmp(a,b,6);}
static void brcmf_p2p_generate_bss_mac(struct brcmf_p2p_info *p,u8 *a) {(void)p;(void)a;}
static void brcmf_p2p_set_firmware(struct brcmf_if *i,u8 *a) {(void)i;(void)a;}
static void brcmf_fweh_p2pdev_setup(struct brcmf_if *i,bool on) {(void)i;setup=on;}
static void bind(void) {
    assert(!pub.published && cfg.vif_event.vif==&v);
    pub.published=&i;
    assert(event(&i,BRCMF_E_IF_ADD)==0);
    assert(i.vif==&v && v.ifp==&i);
    assert(event(&duplicate,BRCMF_E_IF_ADD)==-EBADF && !duplicate.vif);
    binds++;
}
static int brcmf_fil_iovar_int_set(struct brcmf_if *ifp,const char *s,int x) {
    assert(ifp==&pri && !strcmp(s,"p2p_disc"));
    if (x) {
        assert(setup && cfg.vif_event.vif==&v);
        if (bind_on_command) bind();
        return command_error;
    }
    assert(!setup && pub.published==&i && cfg.vif_event.vif==&v);
    disables++;
    assert(event(&i,BRCMF_E_IF_DEL)==BRCMF_FWEH_IF_DEL_HANDOFF);
    return -EINVAL; /* cleanup failure must not replace original error */
}
static int brcmf_cfg80211_wait_vif_event(struct brcmf_cfg80211_info *c,int action,int timeout) {
    assert(c==&cfg && action==BRCMF_E_IF_ADD && timeout==100 && c->vif_event.vif==&v);
    if (bind_on_wait) bind();
    return wait_result;
}
static int brcmf_fil_iovar_int_get(struct brcmf_if *ifp,const char *s,u32 *idx) {
    assert(ifp==&pri && !strcmp(s,"p2p_dev") && cfg.vif_event.vif==&v && !setup);
    assert(!cfg.p2p.bss_idx[1].vif);
    if (del_on_query) assert(event(&i,BRCMF_E_IF_DEL)==BRCMF_FWEH_IF_DEL_HANDOFF);
    *idx=1;return read_error;
}
static struct brcmf_cfg80211_info *wdev_to_cfg(struct wireless_dev *wdev) {(void)wdev;return &cfg;}
static void rtnl_lock(void) {assert(!rtnl);rtnl++;}
static void rtnl_unlock(void) {assert(rtnl && !wlock);rtnl--;}
static void wiphy_lock(struct wiphy *p) {assert(p==&w && rtnl && !wlock);wlock++;}
static void wiphy_unlock(struct wiphy *p) {assert(p==&w && wlock);wlock--;}
static void cfg80211_unregister_wdev(struct wireless_dev *p) {
    assert(p==&v.wdev && p->registered && rtnl && wlock && cfg.p2p.bss_idx[1].vif!=&v);
    p->registered=false; unregisters++;
}
static void brcmf_free_vif(struct brcmf_cfg80211_vif *p) {
    assert(p==&v && !pub.published && cfg.p2p.bss_idx[1].vif!=&v);
    freed++;
}
static void brcmf_p2p_ifp_removed(struct brcmf_if *,bool);
static void brcmf_fweh_quiesce(struct brcmf_pub *p) {assert(p==&pub && forced && !rtnl && !wlock);drains++;}
static void brcmf_remove_interface(struct brcmf_if *ifp,bool locked) {
    assert(ifp==&i && pub.published==&i && locked==!forced && drains==forced);
    assert(cfg.vif_event.vif==&v && disables==1);
    pub.published=NULL;
    if (forced) brcmf_free_vif(ifp->vif);
    else brcmf_p2p_ifp_removed(ifp,locked);
    /* The actual worker may still race: this is sequential control flow only. */
    removes++;
    assert(event(&duplicate,BRCMF_E_IF_ADD)==-EBADF);
}
"""

TEST = r"""
static int event(struct brcmf_if *ifp,int action) {
    struct brcmf_event_msg m={};
    struct brcmf_if_event e={action};
    return brcmf_notify_vif_event(ifp,&m,&e);
}
static void reset(bool boot) {
    memset(&v,0,sizeof(v)); memset(&i,0,sizeof(i)); memset(&cfg,0,sizeof(cfg)); memset(&duplicate,0,sizeof(duplicate));
    pub.published=NULL;pub.config=&cfg;cfg.pub=&pub;cfg.wiphy=&w;cfg.p2p.cfg=&cfg;
    primary.ifp=&pri;i.bsscfgidx=1;i.drvr=duplicate.drvr=&pub;
    cfg.p2p.bss_idx[0].vif=&primary;
    forced=boot;i.ndev=boot?&nd:NULL;rtnl=wlock=!boot;
    freed=setup=binds=removes=disables=drains=unregisters=wakes=0;
    command_error=read_error=0;wait_result=1;bind_on_command=del_on_query=false;bind_on_wait=true;
}
static struct wireless_dev *create(void) {return brcmf_p2p_create_p2pdev(&cfg.p2p,forced?NULL:&w,NULL);}
static void failed(int error,bool bound) {
    assert(create()==ERR_PTR(error));
    assert(!pub.published && !cfg.p2p.bss_idx[1].vif && !cfg.vif_event.vif && !cfg.vif_event.action &&
           !cfg.vif_event.expected_action && !setup && freed==1 && removes==bound && disables==bound &&
           drains==(bound && forced) && !unregisters);
    assert(event(&duplicate,BRCMF_E_IF_ADD)==-EBADF);
}
int main(void) {
    for (int boot=0;boot<=1;boot++) {
        reset(boot);command_error=-EIO;failed(-EIO,false);
        reset(boot);command_error=-EIO;bind_on_command=true;failed(-EIO,true);
        reset(boot);wait_result=0;bind_on_wait=false;failed(-EIO,false);
        reset(boot);wait_result=0;failed(-EIO,true);
        reset(boot);bind_on_wait=false;failed(-EIO,false);
        reset(boot);read_error=-ENOMEM;failed(-ENOMEM,true);
        reset(boot);del_on_query=true;failed(-EIO,true);
        reset(boot);assert(create()==&v.wdev && !freed && !removes && !disables && !drains &&
            !cfg.vif_event.vif && pub.published==&i && i.vif==&v && cfg.p2p.bss_idx[1].vif==&v);
    }
    reset(false);
    brcmf_cfg80211_arm_vif_event(&cfg,&v,BRCMF_E_IF_ADD);
    assert(event(&i,BRCMF_E_IF_CHANGE)==0 && !wakes);
    assert(event(&i,BRCMF_E_IF_ADD)==0 && wakes==1);
    assert(event(&duplicate,BRCMF_E_IF_ADD)==-EBADF && wakes==1);
    brcmf_cfg80211_arm_vif_event(&cfg,&v,BRCMF_E_IF_CHANGE);
    assert(event(&duplicate,BRCMF_E_IF_ADD)==-EBADF && wakes==1);
    assert(event(&i,BRCMF_E_IF_CHANGE)==0 && wakes==2);
    brcmf_cfg80211_arm_vif_event(&cfg,&v,BRCMF_E_IF_DEL);
    assert(event(&duplicate,BRCMF_E_IF_ADD)==-EBADF && wakes==2);
    assert(event(&i,BRCMF_E_IF_DEL)==BRCMF_FWEH_IF_DEL_HANDOFF && wakes==3);
    reset(false);i.vif=&v;v.wdev.registered=true;cfg.p2p.bss_idx[1].vif=&v;
    brcmf_p2p_ifp_removed(&i,true);
    assert(freed==1 && unregisters==1 && !cfg.p2p.bss_idx[1].vif && rtnl && wlock);
    reset(false);i.vif=&v;cfg.p2p.bss_idx[1].vif=&other;rtnl=wlock=0;
    brcmf_p2p_ifp_removed(&i,false);
    assert(freed==1 && !unregisters && cfg.p2p.bss_idx[1].vif==&other && !rtnl && !wlock);
    return 0;
}
"""

def verify_tree(tree):
    root = tree / "brcmfmac"
    p2p, cfg, hdr, core = ((root / n).read_text() for n in ("p2p.c","cfg80211.c","cfg80211.h","core.c"))
    callback = section(cfg, "static s32 brcmf_notify_vif_event(", "static void brcmf_init_conf(")
    arm = section(cfg, "void brcmf_cfg80211_arm_vif_event(", "bool brcmf_cfg80211_vif_event_armed(")
    claim = section(p2p, "static struct brcmf_if *\nbrcmf_p2p_finish_create(", "/**\n * brcmf_p2p_create_p2pdev()")
    create = section(p2p, "static struct wireless_dev *brcmf_p2p_create_p2pdev(", "static int brcmf_p2p_get_conn_idx(")
    removed = section(p2p, "void brcmf_p2p_ifp_removed(", "int brcmf_p2p_start_device(").replace("void brcmf_p2p_ifp_removed(", "static void brcmf_p2p_ifp_removed(",1)
    ordered(claim, "spin_lock", "ifp = vif->ifp", "*added =", "if (!ifp)", "event->vif = NULL", "spin_unlock")
    ordered(create, "brcmf_p2p_finish_create", "if (!p2p_ifp)", "goto fail", "goto rollback", '"p2p_dev"', "goto rollback",
            "INIT_WORK", "spin_lock", "event->action != BRCMF_E_IF_ADD", "goto rollback",
            "bss_idx[P2PAPI_BSSCFG_DEVICE].vif = p2p_vif", "event->vif = NULL", "spin_unlock", "return &p2p_vif->wdev",
            "rollback:", '"p2p_disc", 0', "if (!wiphy)", "brcmf_fweh_quiesce", "brcmf_remove_interface(p2p_ifp, !!wiphy)",
            "brcmf_cfg80211_arm_vif_event(p2p->cfg, NULL, 0)", "return ERR_PTR(err)", "fail:", "brcmf_free_vif")
    ordered(removed, "rtnl_lock", "wiphy_lock", "vif == vif", "if (vif->wdev.registered)", "cfg80211_unregister_wdev", "wiphy_unlock", "brcmf_free_vif")
    require("u8 expected_action;" in hdr, "missing waiter action field")
    delete = section(core, "void brcmf_remove_interface(", "static int brcmf_bus_coredump(")
    ordered(delete, "brcmf_fweh_close_if", "brcmf_proto_del_if", "brcmf_del_if")
    macro = next(line for line in (root/"fweh.h").read_text().splitlines() if line.startswith("#define BRCMF_FWEH_IF_DEL_HANDOFF "))
    with tempfile.TemporaryDirectory(prefix="p2p-rollback-host-") as tmp:
        cfile, binary = Path(tmp)/"test.c", Path(tmp)/"test"
        # The stub references the constant before the extracted callback.
        cfile.write_text(macro+"\n"+STUB+callback+arm+claim+create+removed+TEST)
        subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-Wno-unused-parameter",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
    print("P2P_CREATE_OWNED_ROLLBACK_SOURCE_HOST=PASS (bound/unbound failures, preserved errno, forced drain, dynamic no-drain, registered-only unregister, ADD admission and DEL handoff)")
    print("OPEN=FWEH_NON_NETDEV_P2P (in-flight handler lease, late wire events, occupied-slot replacement, firmware restoration and cfg80211/RTNL lock proof unresolved)")
    print("FORTY_FOUR_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="p2p-rollback-") as tmp:
        tree = Path(tmp)/"tree"
        prior["verify"](source, verified_tree=tree)
        audit["audit"](tree)
        apply_checked(tree,PATCH,SHA,["brcmfmac/cfg80211.c","brcmfmac/cfg80211.h","brcmfmac/p2p.c"])
        verify_tree(tree)
        if verified_tree is not None:
            shutil.copytree(tree,verified_tree)

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        print("TARGET_COMPILE=NOT_RUN")
        for gate in ("RUNTIME_PREPARATION","ASYNC_TEARDOWN","RUNTIME_TRIAL","INSTALL_GATE"):
            print(gate+"=BLOCKED")
