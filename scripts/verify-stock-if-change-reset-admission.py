#!/usr/bin/env python3
"""Verify managed IF_CHANGE reset admission and legacy fallback (host only)."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-p2p-connection-slot-retirement.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-if-change-reset-admission.patch"
SHA = "a4d744c46cff4bd25a49a3fb5b9a67609701a701b0dc413b517f3e90a26b6a57"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
typedef uint32_t u32;
typedef uint8_t u8;
typedef int32_t s32;
#define BRCMF_MAX_IFS 4
#define BRCMF_E_IF 1
#define BRCMF_E_IF_ADD 1
#define BRCMF_E_IF_DEL 2
#define BRCMF_E_IF_CHANGE 3
#define BRCMF_E_IF_FLAG_NOIF 1
#define BRCMF_E_IF_ROLE_P2P_CLIENT 4
#define BRCMF_E_IF_ROLE_STA 0
#define BRCMF_FWEH_IF_DEL_HANDOFF 17
#define BRCMF_FWEH_IF_ADD_UNCLAIMED 18
#define NL80211_IFTYPE_P2P_DEVICE 1
#define brcmf_dbg(...) ((void)0)
#define bphy_err(...) ((void)0)
#define SET_NETDEV_DEV(n,d) ((void)(n))
#define READ_ONCE(x) (x)
#define smp_load_acquire(p) (*(p))
#define IS_ERR(p) (!(p))
#define spin_lock_irqsave(m,f) do {assert(!*(m));*(m)=1;(f)=0;} while(0)
#define spin_unlock_irqrestore(m,f) do {assert(*(m));*(m)=0;(void)(f);} while(0)
struct brcmf_if_event {u8 ifidx,action,flags,bsscfgidx,role;};
struct brcmf_event_msg {u32 datalen,event_code; char ifname[16]; u8 addr[6];};
struct brcmf_fweh_queue_item {u32 if_epoch;bool if_epoch_bound;u8 data[];};
struct net_device {void *ieee80211_ptr;};
struct brcmf_cfg80211_vif {struct brcmf_if *ifp;struct {struct net_device *netdev;int iftype;} wdev;};
struct brcmf_cfg80211_vif_event {int vif_event_lock,vif_wq;u8 action,expected_action;struct brcmf_cfg80211_vif *vif;};
struct brcmf_cfg80211_info {struct brcmf_cfg80211_vif_event vif_event;void *wiphy;};
struct brcmf_if {struct brcmf_pub *drvr;int ifidx,bsscfgidx;struct net_device *ndev;struct brcmf_cfg80211_vif *vif;bool fweh_retiring;int fweh_p2pdev_refs;};
typedef int (*brcmf_fweh_handler_t)(struct brcmf_if*,const struct brcmf_event_msg*,void*);
struct brcmf_fweh_info {bool p2pdev_setup_ongoing;brcmf_fweh_handler_t evt_handler[4];};
struct brcmf_pub {struct brcmf_cfg80211_info *config;struct brcmf_fweh_info *fweh;int if_event_lock;u32 if_event_epoch[4];struct brcmf_if *iflist[4];void *wiphy;};
static struct brcmf_fweh_info f;
static struct brcmf_pub d;
static struct brcmf_cfg80211_info cfg;
static struct brcmf_cfg80211_vif v,foreign;
static struct brcmf_if i;
static struct net_device nd;
static int resets,wakes,removes,puts,rtnl,wiphy;
static u32 atomic_read(u32 *p){return *p;}
static void refcount_inc(int *p){assert(*p>0);++*p;}
static void spin_lock(int *l){assert(!*l);*l=1;}
static void spin_unlock(int *l){assert(*l);*l=0;}
static void wake_up(int *w){(void)w;assert(!cfg.vif_event.vif_event_lock);if(cfg.vif_event.action==BRCMF_E_IF_CHANGE)assert(resets==1);wakes++;}
static void brcmf_fweh_p2pdev_put(struct brcmf_if *p){assert(p==&i&&p->fweh_p2pdev_refs==2);p->fweh_p2pdev_refs--;puts++;}
static void rtnl_lock(void){assert(!rtnl);rtnl=1;}
static void rtnl_unlock(void){assert(rtnl&&!wiphy);rtnl=0;}
static void wiphy_lock(void *p){(void)p;assert(rtnl&&!wiphy);wiphy=1;}
static void wiphy_unlock(void *p){(void)p;assert(rtnl&&wiphy);wiphy=0;}
static void brcmf_remove_interface(struct brcmf_if *p,bool locked){(void)locked;assert(p==&i);removes++;}
static int brcmf_fweh_call_event_handler(struct brcmf_pub *drvr,struct brcmf_if *p,u32 c,struct brcmf_event_msg *m,void *data){assert(drvr==&d&&c==BRCMF_E_IF);return f.evt_handler[c]?f.evt_handler[c](p,m,data):0;}
static void brcmf_proto_reset_if(struct brcmf_pub *drvr,struct brcmf_if *p){
    assert(drvr==&d&&p==&i&&!d.if_event_lock);
    if(f.evt_handler[BRCMF_E_IF])assert(cfg.vif_event.vif_event_lock&&!cfg.vif_event.action);
    else assert(!cfg.vif_event.vif_event_lock);
    resets++;
}
static struct brcmf_if *brcmf_add_if(struct brcmf_pub *drvr,int b,int idx,bool p,bool replace,const char *n,u8 *a){
    (void)drvr;(void)b;(void)idx;(void)p;(void)replace;(void)n;(void)a;return NULL;
}
static void brcmf_proto_add_if(struct brcmf_pub *drvr,struct brcmf_if *p){(void)drvr;(void)p;}
static int brcmf_net_attach(struct brcmf_if *p,bool locked){(void)p;(void)locked;return 0;}
"""
TEST = r"""
static void reset(void){
    memset(&d,0,sizeof(d));memset(&cfg,0,sizeof(cfg));memset(&f,0,sizeof(f));memset(&i,0,sizeof(i));
    d.fweh=&f;d.config=&cfg;d.iflist[1]=&i;d.if_event_epoch[1]=3;
    i.drvr=&d;i.ifidx=i.bsscfgidx=1;i.fweh_p2pdev_refs=1;i.vif=&v;i.ndev=&nd;v.ifp=&i;
    f.evt_handler[BRCMF_E_IF]=brcmf_notify_vif_event;
    resets=wakes=removes=puts=rtnl=wiphy=0;
}
static void dispatch(u8 action,u8 idx,u32 epoch){
    struct brcmf_if_event e={.action=action,.ifidx=idx,.bsscfgidx=1};
    struct brcmf_event_msg m={.datalen=sizeof(e),.event_code=BRCMF_E_IF};
    struct brcmf_fweh_queue_item *q=calloc(1,sizeof(*q)+sizeof(e));assert(q);
    q->if_epoch=epoch;q->if_epoch_bound=true;memcpy(q->data,&e,sizeof(e));
    brcmf_fweh_handle_if_event(&d,&m,q);free(q);
    assert(!rtnl&&!wiphy&&!d.if_event_lock&&!cfg.vif_event.vif_event_lock);
}
static void arm(struct brcmf_cfg80211_vif *p,u8 expect,u8 action){
    cfg.vif_event.vif=p;cfg.vif_event.expected_action=expect;cfg.vif_event.action=action;
}
int main(void){
    reset();dispatch(BRCMF_E_IF_CHANGE,1,3);assert(!resets&&!wakes);
    arm(&foreign,BRCMF_E_IF_CHANGE,0);dispatch(BRCMF_E_IF_CHANGE,1,3);assert(!resets&&!wakes);
    arm(&v,BRCMF_E_IF_ADD,0);dispatch(BRCMF_E_IF_CHANGE,1,3);assert(!resets&&!wakes);
    arm(&v,BRCMF_E_IF_DEL,0);dispatch(BRCMF_E_IF_CHANGE,1,3);assert(!resets&&!wakes);
    arm(&v,BRCMF_E_IF_CHANGE,BRCMF_E_IF_DEL);dispatch(BRCMF_E_IF_CHANGE,1,3);assert(!resets&&!wakes);
    arm(&v,BRCMF_E_IF_CHANGE,0);
    dispatch(BRCMF_E_IF_CHANGE,2,3);dispatch(BRCMF_E_IF_CHANGE,1,2);assert(!resets&&!wakes);
    dispatch(BRCMF_E_IF_CHANGE,1,3);assert(resets==1&&wakes==1);
    dispatch(BRCMF_E_IF_CHANGE,1,3);assert(resets==1&&wakes==1);
    dispatch(BRCMF_E_IF_DEL,1,3);assert(resets==1&&wakes==2&&!removes&&cfg.vif_event.action==BRCMF_E_IF_DEL);
    reset();i.ndev=NULL;arm(&v,BRCMF_E_IF_CHANGE,0);
    dispatch(BRCMF_E_IF_CHANGE,1,3);assert(resets==1&&wakes==1&&puts==1&&i.fweh_p2pdev_refs==1);
    reset();f.evt_handler[BRCMF_E_IF]=NULL;
    dispatch(BRCMF_E_IF_CHANGE,1,3);assert(resets==1&&!wakes&&!removes);
    return 0;
}
"""

def verify_tree(tree):
    root=tree/"brcmfmac"
    cfg,fweh,proto,bcdc,fws=((root/f).read_text() for f in ("cfg80211.c","fweh.c","proto.h","bcdc.c","fwsignal.c"))
    notify=section(cfg,"static s32 brcmf_notify_vif_event(","static void brcmf_init_conf(")
    helpers=section(fweh,"static struct brcmf_if *\nbrcmf_fweh_lookup_if_event(","/**\n * brcmf_fweh_handle_if_event")
    worker=section(fweh,"static void brcmf_fweh_handle_if_event(","static void brcmf_fweh_map_event_code(")
    change=notify.split("case BRCMF_E_IF_CHANGE:",1)[1]
    ordered(change,"event->expected_action != BRCMF_E_IF_CHANGE","vif != ifp->vif || event->action","return 0;","brcmf_proto_reset_if","event->action = ifevent->action","spin_unlock","wake_up")
    ordered(worker,"if (ifp && ifevent->action == BRCMF_E_IF_CHANGE)","handler = READ_ONCE","if (handler)","handler(ifp, emsg, data)","else","brcmf_proto_reset_if","goto put_lease","result = brcmf_fweh_call_event_handler","put_lease:","brcmf_fweh_p2pdev_put(ifp)")
    require("drvr->proto->reset_if(ifp)" in proto and "brcmf_fws_reset_interface(ifp)" in bcdc,"reset path changed")
    reset=section(fws,"void brcmf_fws_reset_interface(","void brcmf_fws_add_interface(")
    mac=section(fws,"static void brcmf_fws_macdesc_init(","static\nvoid brcmf_fws_macdesc_deinit(")
    require("brcmf_fws_macdesc_init" in reset and "memcpy" in mac,"reset source changed")
    require(not any(x in reset+mac for x in ("mutex_lock","wait_for","schedule(","GFP_KERNEL")),"sleeping reset path")
    with tempfile.TemporaryDirectory(prefix="if-change-reset-host-") as tmp:
        src,exe=Path(tmp)/"test.c",Path(tmp)/"test"
        src.write_text(STUB+notify+helpers+worker+TEST)
        subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-Wno-unused-parameter",str(src),"-o",str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    print("IF_CHANGE_RESET_ADMISSION_SOURCE_HOST=PASS (unarmed, foreign, wrong action, duplicate, stale, accepted before wake, retained DEL and legacy reset)")
    print("OPEN=FWEH_INTERFACE_LEASE (reset admission only; descriptor synchronization, special netdev storage, firmware-late events and real lock/resource lifetime unresolved)")
    print("FIFTY_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

def verify(source,verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="if-change-reset-") as tmp:
        tree=Path(tmp)/"tree"
        prior["verify"](source,verified_tree=tree)
        apply_checked(tree,PATCH,SHA,["brcmfmac/cfg80211.c","brcmfmac/fweh.c"])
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
