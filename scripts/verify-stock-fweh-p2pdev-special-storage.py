#!/usr/bin/env python3
"""Host control-flow checks for non-netdev DEL/CHANGE storage and fallback removal."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent.parent
prior=runpy.run_path(str(ROOT/"scripts/verify-stock-fweh-p2pdev-storage-borrow.py"))
require, section, ordered, apply_checked=(prior[k] for k in ("require","section","ordered","apply_checked"))
PATCH="stock-fweh-p2pdev-special-storage.patch"
SHA="557bc201f275559b76de7962db5d129ccbc3c55e4d6e021a8f891dc31627c6c6"
STUB=r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
typedef uint32_t u32;
typedef uint8_t u8;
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
#define brcmf_dbg(...) ((void)0)
#define bphy_err(...) ((void)0)
#define READ_ONCE(x) (x)
#define smp_load_acquire(p) (*(p))
#define IS_ERR(p) (!(p))
#define spin_lock_irqsave(m,f) do {assert(!*(m));*(m)=1;(f)=0;} while(0)
#define spin_unlock_irqrestore(m,f) do {assert(*(m));*(m)=0;(void)(f);} while(0)
struct brcmf_if_event {u8 ifidx,action,flags,bsscfgidx,role;};
struct brcmf_event_msg {u32 datalen,event_code; char ifname[16]; u8 addr[6];};
struct brcmf_fweh_queue_item {u32 if_epoch;bool if_epoch_bound;u8 data[];};
struct brcmf_if {int ifidx,bsscfgidx; void *ndev,*vif;bool fweh_retiring;int fweh_p2pdev_refs;};
typedef int (*brcmf_fweh_handler_t)(struct brcmf_if*,struct brcmf_event_msg*,void*);
struct brcmf_fweh_info {bool p2pdev_setup_ongoing;brcmf_fweh_handler_t evt_handler[4];};
struct brcmf_pub {struct brcmf_fweh_info *fweh;int if_event_lock;u32 if_event_epoch[4];struct brcmf_if *iflist[4];void *wiphy;};
static struct brcmf_fweh_info f;
static struct brcmf_pub d;
static struct brcmf_if i,replacement;
static int rtnl,wiphy,removes,legacy,callbacks,resets,result,puts,frees,allocs;
static bool retire_on_wake,replace_on_lock;
static u32 atomic_read(u32 *p){return *p;}
static void refcount_inc(int *p){assert(*p>0);++*p;}
static bool refcount_dec_and_test(int *p){assert(*p>0);return --*p==0;}
static void kfree(void *p){if(p)frees++;}
static void brcmf_fweh_p2pdev_put(struct brcmf_if *ifp);
static void rtnl_lock(void){
    assert(!rtnl&&!wiphy&&!d.if_event_lock);rtnl=1;
    if(replace_on_lock){
        assert(d.iflist[1]==&i);
        i.fweh_retiring=true;d.iflist[1]=&replacement;d.if_event_epoch[1]+=2;
        brcmf_fweh_p2pdev_put(&i);
        assert(!frees);
    }
}
static void rtnl_unlock(void){assert(rtnl&&!wiphy);rtnl=0;}
static void wiphy_lock(void *p){assert(p==d.wiphy&&rtnl&&!wiphy);wiphy=1;}
static void wiphy_unlock(void *p){assert(p==d.wiphy&&rtnl&&wiphy);wiphy=0;}
static void brcmf_remove_interface(struct brcmf_if *p,bool locked){
    assert(!d.if_event_lock);
    if(locked){assert(rtnl&&wiphy&&!p->ndev&&d.iflist[p->bsscfgidx]==p);removes++;}
    else {assert(!rtnl&&!wiphy&&p->ndev);legacy++;}
    p->fweh_retiring=true;d.iflist[p->bsscfgidx]=NULL;
    if(!p->ndev){brcmf_fweh_p2pdev_put(p);assert(!frees);}
}
static int brcmf_fweh_call_event_handler(struct brcmf_pub *drvr,struct brcmf_if *p,u32 c,struct brcmf_event_msg *m,void *data){
    (void)c;(void)m;(void)data;assert(drvr==&d&&!rtnl&&!wiphy&&!d.if_event_lock);callbacks++;assert(p==&i);
    if(!p->ndev)assert(p->fweh_p2pdev_refs==2);
    if(retire_on_wake){p->fweh_retiring=true;d.iflist[1]=NULL;brcmf_fweh_p2pdev_put(p);assert(!frees);}
    return result;
}
static void brcmf_proto_reset_if(struct brcmf_pub *drvr,struct brcmf_if *p){assert(drvr==&d&&p==&i);resets++;}
static struct brcmf_if *brcmf_add_if(struct brcmf_pub *drvr,int b,int idx,bool p,bool replace,const char *n,u8 *a){
    (void)drvr;(void)b;(void)idx;(void)p;(void)replace;(void)n;(void)a;allocs++;return NULL;
}
static void brcmf_proto_add_if(struct brcmf_pub *drvr,struct brcmf_if *p){(void)drvr;(void)p;}
static int brcmf_net_attach(struct brcmf_if *p,bool locked){(void)p;(void)locked;return 0;}
"""
TEST=r"""
static void reset(void){
    memset(&d,0,sizeof(d));memset(&i,0,sizeof(i));memset(&replacement,0,sizeof(replacement));
    d.fweh=&f;d.wiphy=&d;d.iflist[1]=&i;d.if_event_epoch[1]=3;
    i.ifidx=i.bsscfgidx=1;i.fweh_p2pdev_refs=1;i.vif=&f;
    rtnl=wiphy=removes=legacy=callbacks=resets=result=puts=frees=allocs=0;
    retire_on_wake=replace_on_lock=false;
}
static void dispatch(u8 action,u8 idx,u32 epoch,bool bound){
    struct brcmf_if_event e={.action=action,.ifidx=idx,.bsscfgidx=1};
    struct brcmf_event_msg m={.datalen=sizeof(e),.event_code=BRCMF_E_IF};
    struct brcmf_fweh_queue_item *q=calloc(1,sizeof(*q)+sizeof(e));
    q->if_epoch=epoch;q->if_epoch_bound=bound;memcpy(q->data,&e,sizeof(e));
    brcmf_fweh_handle_if_event(&d,&m,q);free(q);
    assert(!rtnl&&!wiphy&&!d.if_event_lock);
}
int main(void){
    reset(); dispatch(BRCMF_E_IF_DEL,1,2,true);assert(!callbacks&&!removes&&i.fweh_p2pdev_refs==1);
    dispatch(BRCMF_E_IF_DEL,2,3,true);assert(!callbacks&&i.fweh_p2pdev_refs==1);
    i.fweh_retiring=true;dispatch(BRCMF_E_IF_DEL,1,3,true);assert(!callbacks&&i.fweh_p2pdev_refs==1);
    reset();result=BRCMF_FWEH_IF_DEL_HANDOFF;retire_on_wake=true;
    dispatch(BRCMF_E_IF_DEL,1,3,true);assert(callbacks==1&&!removes&&frees==2);
    reset();dispatch(BRCMF_E_IF_DEL,1,3,true);assert(callbacks==1&&removes==1&&frees==2);
    reset();replace_on_lock=true;dispatch(BRCMF_E_IF_DEL,1,3,true);
    assert(callbacks==1&&!removes&&frees==2&&d.iflist[1]==&replacement);
    reset();dispatch(BRCMF_E_IF_CHANGE,1,2,false);
    assert(callbacks==1&&resets==1&&!removes&&!frees&&i.fweh_p2pdev_refs==1);
    reset();i.ndev=&d;dispatch(BRCMF_E_IF_DEL,1,3,true);
    assert(callbacks==1&&legacy==1&&!removes&&i.fweh_p2pdev_refs==1&&!frees);
    reset();i.ndev=&d;result=BRCMF_FWEH_IF_DEL_HANDOFF;dispatch(BRCMF_E_IF_DEL,1,3,true);
    assert(callbacks==1&&!legacy&&!removes&&i.fweh_p2pdev_refs==1);
    return 0;
}
"""

def verify_tree(tree):
    fweh=(tree/"brcmfmac/fweh.c").read_text()
    core=(tree/"brcmfmac/core.c").read_text()
    helpers=section(fweh,"static struct brcmf_if *\nbrcmf_fweh_lookup_if_event(","/**\n * brcmf_fweh_handle_if_event")
    handler=section(fweh,"static void brcmf_fweh_handle_if_event(","static void brcmf_fweh_map_event_code(")
    put=section(core,"void brcmf_fweh_p2pdev_put(","static void brcmf_del_if(")
    ordered(helpers,"*p2pdev_lease = false","spin_lock_irqsave","if_epoch + !event->if_epoch_bound",
            "ifp->ifidx != ifevent->ifidx","fweh_retiring","!ifp->ndev","refcount_inc","*p2pdev_lease = true",
            "spin_unlock_irqrestore","rtnl_lock()","wiphy_lock","spin_lock_irqsave",
            "drvr->iflist[ifp->bsscfgidx] == ifp","!ifp->fweh_retiring","spin_unlock_irqrestore",
            "brcmf_remove_interface(ifp, true)","wiphy_unlock","rtnl_unlock()")
    ordered(handler,"brcmf_fweh_lookup_if_event","brcmf_proto_reset_if","brcmf_fweh_call_event_handler",
            "result != BRCMF_FWEH_IF_DEL_HANDOFF","if (p2pdev_lease)","brcmf_fweh_remove_p2pdev",
            "brcmf_remove_interface(ifp, false)","if (p2pdev_lease)","brcmf_fweh_p2pdev_put(ifp)")
    with tempfile.TemporaryDirectory(prefix="p2pdev-special-host-") as tmp:
        cfile,binary=Path(tmp)/"test.c",Path(tmp)/"test"
        cfile.write_text(STUB+put+helpers+handler+TEST)
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
    print("FWEH_P2PDEV_SPECIAL_STORAGE_SOURCE_HOST=PASS (stale/retiring refusal, handoff release, unmatched DEL revalidation, replacement during lock wait, retained netdev path)")
    print("OPEN=FWEH_INTERFACE_LEASE (non-netdev storage only; netdev special lease, protocol reset/resource lifetime, firmware-late events, lock-wait compatibility and producer lifetime unresolved)")
    print("FORTY_SEVEN_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

def verify(source,verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="p2pdev-special-") as tmp:
        tree=Path(tmp)/"tree"
        prior["verify"](source,verified_tree=tree)
        apply_checked(tree,PATCH,SHA,["brcmfmac/fweh.c"])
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
