#!/usr/bin/env python3
"""Check IF_ADD ownership admission and explicit unclaimed disposal on patch 45.

Host control-flow extraction only; not a concurrency or firmware proof.
"""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-p2p-create-owned-rollback.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-fweh-add-unclaimed.patch"
SHA = "c1b211258eb39cf8bf40a571c23349d09eb2939222bdd6d63b8bf2cd190653d5"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>
typedef uint32_t u32;
typedef uint8_t u8;
typedef int s32;
#define BRCMF_MAX_IFS 4
#define BRCMF_BSSIDX_INVALID -1
#define BRCMF_E_IF 1
#define BRCMF_E_IF_ADD 1
#define BRCMF_E_IF_DEL 2
#define BRCMF_E_IF_CHANGE 3
#define BRCMF_E_IF_FLAG_NOIF 1
#define BRCMF_E_IF_ROLE_P2P_CLIENT 4
#define BRCMF_E_IF_ROLE_STA 0
#define ETH_ALEN 6
#define GFP_KERNEL 0
#define NET_NAME_UNKNOWN 0
#define brcmf_dbg(...) ((void)0)
#define bphy_err(...) ((void)0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p,v) (*(p)=(v))
#define spin_lock_irqsave(m,f) do { assert(!*(m)); *(m)=1; (f)=0; } while(0)
#define spin_unlock_irqrestore(m,f) do { assert(*(m)); *(m)=0; (void)(f); } while(0)
#define init_waitqueue_head(p) (*(p)=0)
#define spin_lock_init(p) (*(p)=0)
#define ERR_PTR(e) ((void *)(intptr_t)(e))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define SET_NETDEV_DEV(n,d) ((void)(n))
static void spin_lock(int *l) { assert(!*l); *l=1; }
static void spin_unlock(int *l) { assert(*l); *l=0; }
static u32 atomic_read(u32 *p) {return *p;}
static void atomic_inc(u32 *p) {++*p;}
struct brcmf_if;
struct brcmf_pub;
struct brcmf_cfg80211_info;
struct brcmf_if_event {u8 ifidx,action,flags,bsscfgidx,role;};
struct brcmf_event_msg {u32 datalen,event_code; char ifname[16]; u8 addr[6];};
struct brcmf_fweh_queue_item {u32 if_epoch; bool if_epoch_bound; u8 data[];};
typedef int (*brcmf_fweh_handler_t)(struct brcmf_if *,const struct brcmf_event_msg *,void *);
struct brcmf_fweh_info {unsigned int num_event_codes; bool p2pdev_setup_ongoing; brcmf_fweh_handler_t evt_handler[4];};
struct net_device {bool needs_free_netdev; void *ieee80211_ptr; struct brcmf_if *p;};
struct brcmf_cfg80211_vif {struct brcmf_if *ifp; struct {struct net_device *netdev;} wdev;};
struct brcmf_cfg80211_vif_event {int vif_event_lock,vif_wq; u8 action,expected_action; struct brcmf_cfg80211_vif *vif;};
struct brcmf_cfg80211_info {struct brcmf_cfg80211_vif_event vif_event;};
struct settings {bool p2p_enable;};
struct brcmf_pub {struct brcmf_cfg80211_info *config; struct brcmf_fweh_info *fweh;
    struct settings *settings; int if_event_lock; u32 if_event_epoch[4]; struct brcmf_if *iflist[4]; int if2bss[4];};
struct brcmf_if {struct brcmf_pub *drvr; struct net_device *ndev; struct brcmf_cfg80211_vif *vif;
    int ifidx,bsscfgidx,pend_8021x_wait,netif_stop_lock; u8 mac_addr[6];};
static struct brcmf_cfg80211_info cfg;
static struct brcmf_fweh_info f;
static struct settings settings;
static struct brcmf_pub d;
static struct brcmf_if old;
static struct net_device olddev;
static struct brcmf_cfg80211_vif v, bound;
static int allocs,frees,removes,old_removes,proto_adds,attaches,wakes,resets,attach_error;
static bool inject_slot, inject_alias, drop_on_wake, change_handler;
static void brcmf_remove_interface(struct brcmf_if *ifp,bool locked);
static void wake_up(int *w) {
    (void)w;assert(!cfg.vif_event.vif_event_lock);wakes++;
    if (drop_on_wake) brcmf_remove_interface(v.ifp,false);
}
static void alloc_hook(void) {
    allocs++;
    if (inject_slot) d.iflist[1]=&old;
    if (inject_alias) d.if2bss[1]=2;
}
static void *kzalloc(size_t n,int g) {(void)g;alloc_hook();return calloc(1,n);}
static struct net_device *alloc_netdev_real(size_t n) {
    alloc_hook(); struct net_device *nd=calloc(1,sizeof(*nd));nd->p=calloc(1,n);return nd;
}
#define alloc_netdev(n,name,type,setup) alloc_netdev_real(n)
#define netdev_priv(n) ((n)->p)
static void kfree(void *p) {assert(!d.if_event_lock);frees++;free(p);}
static void free_netdev(struct net_device *nd) {assert(!d.if_event_lock);frees++;free(nd->p);free(nd);}
static void brcmf_remove_interface(struct brcmf_if *ifp,bool locked) {
    assert(ifp && !locked && !d.if_event_lock && d.iflist[ifp->bsscfgidx]==ifp);
    d.iflist[ifp->bsscfgidx]=NULL;
    if (d.if2bss[ifp->ifidx]==ifp->bsscfgidx) d.if2bss[ifp->ifidx]=-1;
    d.if_event_epoch[ifp->bsscfgidx]++;
    removes++;
    if (ifp==&old) {old_removes++;return;}
    if (ifp->ndev) free_netdev(ifp->ndev);else kfree(ifp);
}
static void brcmf_proto_add_if(struct brcmf_pub *drvr,struct brcmf_if *ifp) {
    assert(drvr==&d && d.iflist[ifp->bsscfgidx]==ifp && !d.if_event_lock);
    proto_adds++;
    if (change_handler) f.evt_handler[BRCMF_E_IF]=NULL;
}
static int brcmf_net_attach(struct brcmf_if *ifp,bool locked) {assert(ifp && !locked);attaches++;return attach_error;}
static void brcmf_proto_reset_if(struct brcmf_pub *drvr,struct brcmf_if *ifp) {(void)drvr;(void)ifp;resets++;}
"""

TEST = r"""
static void reset(bool handler) {
    memset(&cfg,0,sizeof(cfg));memset(&d,0,sizeof(d));memset(&f,0,sizeof(f));memset(&v,0,sizeof(v));
    memset(&old,0,sizeof(old));memset(&bound,0,sizeof(bound));memset(&settings,0,sizeof(settings));
    d.config=&cfg;d.fweh=&f;d.settings=&settings;f.num_event_codes=4;
    if (handler) f.evt_handler[BRCMF_E_IF]=brcmf_notify_vif_event;
    for (int n=0;n<4;n++) d.if2bss[n]=-1;
    old.drvr=&d;old.ndev=&olddev;old.bsscfgidx=old.ifidx=1;
    allocs=frees=removes=old_removes=proto_adds=attaches=wakes=resets=attach_error=0;
    inject_slot=inject_alias=drop_on_wake=change_handler=false;
}
static void dispatch(bool p2p,int bss,int idx) {
    struct brcmf_if_event e={.ifidx=idx,.action=BRCMF_E_IF_ADD,.bsscfgidx=bss,
        .flags=p2p?BRCMF_E_IF_FLAG_NOIF:0,.role=p2p?BRCMF_E_IF_ROLE_P2P_CLIENT:0};
    struct brcmf_fweh_queue_item *q=calloc(1,sizeof(*q)+sizeof(e));
    struct brcmf_event_msg msg={.datalen=sizeof(e),.event_code=BRCMF_E_IF};
    memcpy(q->data,&e,sizeof(e));
    brcmf_fweh_handle_if_event(&d,&msg,q);free(q);
}
static void arm(u8 action) {brcmf_cfg80211_arm_vif_event(&cfg,&v,action);}
static void dispose(int bss) {if (d.iflist[bss]) brcmf_remove_interface(d.iflist[bss],false);}
int main(void) {
    reset(true);d.iflist[1]=&old;d.if2bss[1]=1;arm(BRCMF_E_IF_ADD);dispatch(false,1,1);
    assert(d.iflist[1]==&old && !removes && !allocs && !proto_adds && !wakes);
    reset(true);d.if2bss[1]=2;arm(BRCMF_E_IF_ADD);dispatch(false,1,1);
    assert(!d.iflist[1] && d.if2bss[1]==2 && allocs==1 && frees==1 && !proto_adds && !wakes && !removes);
    reset(true);inject_slot=true;arm(BRCMF_E_IF_ADD);dispatch(true,1,1);
    assert(d.iflist[1]==&old && allocs==1 && frees==1 && !removes && !wakes);
    reset(true);inject_alias=true;arm(BRCMF_E_IF_ADD);dispatch(false,1,1);
    assert(!d.iflist[1] && d.if2bss[1]==2 && frees==1 && !proto_adds);
    reset(true);dispatch(false,1,1);
    assert(!d.iflist[1] && d.if2bss[1]==-1 && removes==1 && frees==1 && proto_adds==1 && !wakes);
    reset(true);arm(BRCMF_E_IF_DEL);dispatch(true,1,1);
    assert(!d.iflist[1] && removes==1 && frees==1 && !proto_adds && !wakes);
    reset(true);arm(BRCMF_E_IF_ADD);dispatch(false,1,1);
    assert(v.ifp==d.iflist[1] && d.if2bss[1]==1 && wakes==1 && !removes);
    dispatch(false,2,2);
    assert(v.ifp==d.iflist[1] && !d.iflist[2] && removes==1 && wakes==1);
    dispose(1);
    reset(true);d.if2bss[1]=2;arm(BRCMF_E_IF_ADD);dispatch(true,1,1);
    assert(v.ifp==d.iflist[1] && d.if2bss[1]==2 && !proto_adds && wakes==1 && !removes);
    dispose(1);
    reset(true);arm(BRCMF_E_IF_ADD);drop_on_wake=true;dispatch(false,1,1);
    assert(!d.iflist[1] && removes==1 && frees==1 && wakes==1);
    reset(true);arm(BRCMF_E_IF_ADD);change_handler=true;dispatch(false,1,1);
    assert(!f.evt_handler[1] && d.iflist[1]==v.ifp && wakes==1 && !attaches && !removes);
    dispose(1);
    reset(false);d.iflist[1]=&old;d.if2bss[1]=1;dispatch(false,1,1);
    assert(d.iflist[1] && d.iflist[1]!=&old && old_removes==1 && attaches==1 && !wakes);
    dispose(1);
    reset(false);attach_error=-EIO;dispatch(false,1,1);
    assert(!d.iflist[1] && removes==1 && frees==1 && attaches==1);
    /* Existing bound object is never reported as newly unclaimed. */
    reset(true);old.vif=&bound;struct brcmf_if_event e={.action=BRCMF_E_IF_ADD};struct brcmf_event_msg m={};
    assert(brcmf_notify_vif_event(&old,&m,&e)==-EBADF && !wakes);
    puts("PASS: occupied BSS, publication race, ordinary alias, P2P alias, unclaimed ADD, accepted handoff, legacy attach");
    return 0;
}
"""

def verify_tree(tree):
    root=tree/"brcmfmac"
    core, cfg, fweh, hdr, ch = ((root/n).read_text() for n in ("core.c","cfg80211.c","fweh.c","fweh.h","core.h"))
    add=section(core,"struct brcmf_if *brcmf_add_if(","static void brcmf_del_if(")
    callback=section(cfg,"static s32 brcmf_notify_vif_event(","static void brcmf_init_conf(")
    arm=section(cfg,"void brcmf_cfg80211_arm_vif_event(","bool brcmf_cfg80211_vif_event_armed(")
    handler=section(fweh,"static void brcmf_fweh_handle_if_event(","static void brcmf_fweh_map_event_code(")
    lookup=section(fweh,"static struct brcmf_if *\nbrcmf_fweh_lookup_if_event(","/**\n * brcmf_fweh_handle_if_event")
    call=section(fweh,"static int brcmf_fweh_call_event_handler(","/* Pair the special DEL/CHANGE slot")
    ordered(add,"if (ifp)","if (!replace)","return ERR_PTR(-EBUSY)","brcmf_remove_interface","alloc_netdev","spin_lock_irqsave",
            "READ_ONCE(drvr->iflist[bsscfgidx])","!replace && !is_p2pdev","spin_unlock_irqrestore","free_netdev","kfree",
            "return ERR_PTR(-EBUSY)","atomic_inc","smp_store_release")
    ordered(handler,"handler = READ_ONCE","is_p2pdev, !handler","brcmf_proto_add_if","result = handler",
            "result == BRCMF_FWEH_IF_ADD_UNCLAIMED","brcmf_remove_interface","else if (brcmf_net_attach","return;")
    ordered(callback,"case BRCMF_E_IF_ADD:","if (ifp->vif)","return -EBADF","event->expected_action","return BRCMF_FWEH_IF_ADD_UNCLAIMED",
            "ifp->vif = vif","spin_unlock","wake_up")
    require("bool is_p2pdev, bool replace" in ch and "brcmf_add_if(drvr, 0, 0, false, false" in core,"core declaration or startup call mismatch")
    defines="\n".join(line for line in hdr.splitlines() if line.startswith(("#define BRCMF_FWEH_IF_DEL_HANDOFF ","#define BRCMF_FWEH_IF_ADD_UNCLAIMED ")))
    require(len(defines.splitlines())==2,"missing explicit result definitions")
    with tempfile.TemporaryDirectory(prefix="fweh-add-host-") as tmp:
        cfile,binary=Path(tmp)/"test.c",Path(tmp)/"test"
        cfile.write_text(defines+"\n"+STUB+add+callback+arm+call+lookup+handler+TEST)
        subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-Wno-unused-parameter",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
    print("FWEH_ADD_UNCLAIMED_SOURCE_HOST=PASS (no replacement for managed ADD, publication collision refusal, explicit unclaimed disposal and accepted handoff)")
    print("OPEN=FWEH_INTERFACE_LEASE (wire generation, same-slot firmware replacement compatibility, legacy replacement, producer/handler lifetime and real protocol teardown unresolved)")
    print("FORTY_FIVE_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

def verify(source,verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-add-unclaimed-") as tmp:
        tree=Path(tmp)/"tree"
        prior["verify"](source,verified_tree=tree)
        apply_checked(tree,PATCH,SHA,["brcmfmac/core.c","brcmfmac/core.h","brcmfmac/cfg80211.c","brcmfmac/fweh.c","brcmfmac/fweh.h"])
        verify_tree(tree)
        if verified_tree is not None:
            shutil.copytree(tree,verified_tree)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        print("TARGET_COMPILE=NOT_RUN")
        for gate in ("RUNTIME_PREPARATION","ASYNC_TEARDOWN","RUNTIME_TRIAL","INSTALL_GATE"):
            print(gate+"=BLOCKED")
