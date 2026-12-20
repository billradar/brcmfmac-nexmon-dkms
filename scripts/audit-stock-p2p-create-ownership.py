#!/usr/bin/env python3
"""Read-only extraction of P2P create failure ownership on the 43-patch stack.

A PASS is an inventory of an open defect, not a fix or an install gate.
"""
import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-if-event-epoch.py"))
require, section, ordered = (prior[k] for k in ("require", "section", "ordered"))

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
typedef uint32_t u32;
typedef uint8_t u8;
#define ETH_ALEN 6
#define NL80211_IFTYPE_P2P_DEVICE 1
#define BRCMF_E_IF_ADD 1
#define BRCMF_VIF_EVENT_TIMEOUT 100
#define P2PAPI_BSSCFG_PRIMARY 0
#define P2PAPI_BSSCFG_DEVICE 1
#define ERR_PTR(e) ((void *)(intptr_t)(e))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define WARN_ON(e) ((void)(e))
#define bphy_err(...) ((void)(drvr))
#define INIT_WORK(w,fn) ((void)(w))
#define init_completion(p) ((void)(p))
struct brcmf_cfg80211_info;
struct brcmf_cfg80211_vif;
struct brcmf_pub { struct brcmf_if *published; };
struct brcmf_if { struct brcmf_cfg80211_vif *vif; u8 mac_addr[6]; u32 bsscfgidx; };
struct wiphy {int unused;};
struct wireless_dev {u8 address[6];};
struct brcmf_cfg80211_vif {struct wireless_dev wdev; struct brcmf_if *ifp;};
struct brcmf_p2p_info {
    struct brcmf_cfg80211_info *cfg;
    struct {struct brcmf_cfg80211_vif *vif;} bss_idx[2];
    u8 dev_addr[6];
    struct {int afx_work,act_frm_scan;} afx_hdl;
    int wait_next_af;
};
struct brcmf_cfg80211_info {struct brcmf_pub *pub;};
static struct brcmf_cfg80211_vif v, primary;
static struct brcmf_if i, pri;
static struct brcmf_cfg80211_vif *armed;
static int command_error, read_error, wait_result, freed, setup, binds;
static struct brcmf_cfg80211_vif *brcmf_alloc_vif(struct brcmf_cfg80211_info *c,int t) {
    (void)c; (void)t; return &v;
}
static bool ether_addr_equal(const u8 *a,const u8 *b) { return !memcmp(a,b,6); }
static void brcmf_p2p_generate_bss_mac(struct brcmf_p2p_info *p,u8 *a) {(void)p;(void)a;}
static void brcmf_p2p_set_firmware(struct brcmf_if *i,u8 *a) {(void)i;(void)a;}
static void brcmf_cfg80211_arm_vif_event(struct brcmf_cfg80211_info *c,struct brcmf_cfg80211_vif *v) {
    (void)c; armed=v;
}
static void brcmf_fweh_p2pdev_setup(struct brcmf_if *i,bool on) {(void)i; setup=on;}
static int brcmf_fil_iovar_int_set(struct brcmf_if *i,const char *s,int x) {
    (void)i; assert(!strcmp(s,"p2p_disc") && x==1 && setup && armed); return command_error;
}
static int brcmf_cfg80211_wait_vif_event(struct brcmf_cfg80211_info *c,int action,int timeout) {
    assert(action==BRCMF_E_IF_ADD && timeout==100 && armed==&v);
    if (wait_result) { i.vif=armed; armed->ifp=&i; c->pub->published=&i; binds++; }
    return wait_result;
}
static int brcmf_fil_iovar_int_get(struct brcmf_if *i,const char *s,u32 *idx) {
    (void)i; assert(!strcmp(s,"p2p_dev") && !armed && !setup); *idx=1; return read_error;
}
/* Record free without releasing storage, so assertions never dereference
 * an actually freed allocation. The real source calls kfree(vif). */
static void brcmf_free_vif(struct brcmf_cfg80211_vif *p) { assert(p==&v && !armed && !setup); freed++; }
"""
TEST = r"""
static struct brcmf_pub pub;
static struct brcmf_cfg80211_info cfg={&pub};
static struct brcmf_p2p_info p;
static struct wiphy w;
static void reset(void) {
    memset(&v,0,sizeof(v)); memset(&i,0,sizeof(i)); memset(&p,0,sizeof(p));
    pub.published=NULL; primary.ifp=&pri; i.bsscfgidx=1;
    p.cfg=&cfg; p.bss_idx[0].vif=&primary;
    armed=NULL; freed=setup=binds=command_error=read_error=0; wait_result=1;
}
int main(void) {
    reset(); command_error=-EIO;
    assert(brcmf_p2p_create_p2pdev(&p,&w,NULL)==ERR_PTR(-EIO));
    assert(freed==1 && !pub.published && !p.bss_idx[1].vif && !binds);
    reset(); wait_result=0;
    assert(brcmf_p2p_create_p2pdev(&p,&w,NULL)==ERR_PTR(-EIO));
    assert(freed==1 && !pub.published && !p.bss_idx[1].vif && !binds);
    reset();
    assert(brcmf_p2p_create_p2pdev(&p,&w,NULL)==&v.wdev);
    assert(!freed && pub.published==&i && i.vif==&v && p.bss_idx[1].vif==&v);
    reset(); read_error=-EIO;
    assert(brcmf_p2p_create_p2pdev(&p,&w,NULL)==ERR_PTR(-EIO));
    assert(freed==1 && binds==1 && pub.published==&i && i.vif==&v && p.bss_idx[1].vif==&v);
    puts("P2P_POST_ADD_QUERY_FAILURE_WITNESS=OPEN (free recorded while published ifp and device slot still reference vif)");
    return 0;
}
"""

def audit(tree):
    root = tree / "brcmfmac"
    p2p, cfg, core, fweh = ((root / (name + ".c")).read_text()
                            for name in ("p2p", "cfg80211", "core", "fweh"))
    create = section(p2p, "static struct wireless_dev *brcmf_p2p_create_p2pdev(", "static int brcmf_p2p_get_conn_idx(")
    callback = section(cfg, "static s32 brcmf_notify_vif_event(", "static void brcmf_init_conf(")
    add = section(callback, "case BRCMF_E_IF_ADD:", "case BRCMF_E_IF_DEL:")
    ordered(add, "ifp->vif = vif;", "vif->ifp = ifp;", "spin_unlock", "wake_up")
    free = section(cfg, "void brcmf_free_vif(", "void brcmf_cfg80211_free_netdev(")
    ordered(free, "list_del(&vif->list)", "kfree(vif)")
    ordered(create, "brcmf_cfg80211_wait_vif_event", "brcmf_cfg80211_arm_vif_event(p2p->cfg, NULL)",
            "p2p_ifp = p2p_vif->ifp", "p2p->bss_idx[P2PAPI_BSSCFG_DEVICE].vif = p2p_vif",
            'brcmf_fil_iovar_int_get(pri_ifp, "p2p_dev"', "goto fail;", "INIT_WORK", "fail:", "brcmf_free_vif(p2p_vif)")
    require("brcmf_remove_interface" not in create, "creation cleanup changed; re-audit")
    removed = section(p2p, "void brcmf_p2p_ifp_removed(", "int brcmf_p2p_start_device(")
    ordered(removed, "vif = ifp->vif", "bss_idx[P2PAPI_BSSCFG_DEVICE].vif = NULL",
            "rtnl_lock()", "wiphy_lock", "cfg80211_unregister_wdev", "brcmf_free_vif")
    require("wdev.registered" not in removed, "registration handling changed; re-audit")
    delete = section(core, "static void brcmf_del_if(", "void brcmf_remove_interface(")
    ordered(delete, "brcmf_rx_unpublish_if(ifp)", "brcmf_p2p_ifp_removed(ifp, locked)", "kfree(ifp)")
    borrow = section(fweh, "brcmf_fweh_borrow_if(", "static void brcmf_fweh_event_worker(")
    ordered(borrow, "ifp = smp_load_acquire", "if (ifp->ndev)", "dev_hold", "return ifp")
    print("OPEN=P2P_CREATE_FAILURE_OWNERSHIP (accepted ADD can outlive failed create; direct vif free is not a valid rollback)")
    print("OPEN=P2P_UNREGISTER_ADMISSION (forced netdev and dynamic wdev differ; verify registered state and RTNL/wiphy path before cleanup)")
    print("OPEN=FWEH_NON_NETDEV_P2P (ordinary non-netdev handler has no storage reference; no safe synchronous drain under waiter locks established)")
    with tempfile.TemporaryDirectory(prefix="p2p-ownership-witness-") as tmp:
        source, binary = Path(tmp)/"test.c", Path(tmp)/"test"
        source.write_text(STUB+create+TEST)
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-Wno-unused-parameter",
                        str(source),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
    print("P2P_CREATE_OWNERSHIP_INVENTORY=PASS (extracted control-flow witness; defect remains OPEN)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="p2p-ownership-source-") as tmp:
            tree = Path(tmp)/"tree"
            prior["verify"](args.source.resolve(), verified_tree=tree)
            audit(tree)
    finally:
        print("TARGET_COMPILE=NOT_RUN")
        for gate in ("RUNTIME_PREPARATION","ASYNC_TEARDOWN","RUNTIME_TRIAL","INSTALL_GATE"):
            print(gate+"=BLOCKED")


if __name__ == "__main__":
    main()
