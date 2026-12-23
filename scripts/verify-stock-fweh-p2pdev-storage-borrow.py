#!/usr/bin/env python3
"""Check non-netdev P2P ordinary FWEH storage borrowing, not resource lifetime."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-add-unclaimed.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-fweh-p2pdev-storage-borrow.patch"
SHA = "8105152e405da7d54ecea7ba2f544369ddb4acf37ecd7ba4a49e9f7b031c4ac0"
PATHS = ["brcmfmac/" + name for name in ("cfg80211.c", "cfg80211.h", "core.c", "core.h", "fweh.c", "p2p.c")]

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint32_t u32;
typedef uint8_t u8;
#define NETREG_REGISTERED 1
struct net_device { int reg_state, refs; };
struct brcmf_pub;
struct vif { struct { bool registered; } wdev; };
struct brcmf_if {
    bool fweh_netdev_ready, fweh_retiring, fweh_p2pdev_ready;
    int fweh_p2pdev_refs;
    struct brcmf_pub *drvr;
    struct vif *vif;
    struct net_device *ndev;
};
struct brcmf_pub {
    int if_event_lock;
    u32 if_event_epoch[2];
    struct brcmf_if *iflist[2];
};
struct brcmf_fweh_queue_item { u32 if_epoch; bool if_epoch_bound; };
#define spin_lock_irqsave(m,f) do { assert(!*(m)); *(m)=1; (f)=0; } while(0)
#define spin_unlock_irqrestore(m,f) do { assert(*(m)); *(m)=0; (void)(f); } while(0)
#define smp_load_acquire(p) (*(p))
#define READ_ONCE(x) (x)
static u32 atomic_read(u32 *v) { return *v; }
static void dev_hold(struct net_device *d) { assert(d->refs>0); d->refs++; }
static void dev_put(struct net_device *d) { assert(d->refs>0); d->refs--; }
static void refcount_inc(int *v) { assert(*v>0); ++*v; }
static bool refcount_dec_and_test(int *v) { assert(*v>0); return --*v==0; }
static void *freed[2];
static int frees;
static void kfree(void *p) {
    if (!p) return;
    assert(frees<2);
    for (int i=0;i<frees;i++) assert(freed[i]!=p);
    freed[frees++]=p;
}
"""
TEST = r"""
int main(void) {
    struct brcmf_pub d={.if_event_epoch={4,8}};
    struct vif v={0};
    struct brcmf_if p={.drvr=&d,.fweh_p2pdev_refs=1};
    struct brcmf_fweh_queue_item e={.if_epoch=4,.if_epoch_bound=true};
    struct net_device *lease;
    d.iflist[0]=&p;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease) && !lease && p.fweh_p2pdev_refs==1);
    p.vif=&v;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease));
    p.fweh_p2pdev_ready=true;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease));
    v.wdev.registered=true;
    assert(brcmf_fweh_borrow_if(&d,&e,0,&lease)==&p && !lease);
    assert(p.fweh_p2pdev_refs==2);
    assert(brcmf_fweh_borrow_if(&d,&e,0,&lease)==&p && p.fweh_p2pdev_refs==3);
    assert(!brcmf_fweh_close_if(&p));
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease));
    d.iflist[0]=NULL; d.if_event_epoch[0]++;
    v.wdev.registered=false; /* owner completed unregister */
    brcmf_fweh_p2pdev_put(&p); /* owner drops first */
    assert(!frees && p.fweh_p2pdev_refs==2);
    brcmf_fweh_p2pdev_put(&p);
    assert(!frees && p.fweh_p2pdev_refs==1);
    brcmf_fweh_p2pdev_put(&p);
    assert(frees==2 && freed[0]==&v && freed[1]==&p);
    /* Worker drops first, then the owner. */
    frees=0; p.fweh_p2pdev_refs=2;
    brcmf_fweh_p2pdev_put(&p);
    assert(!frees);
    brcmf_fweh_p2pdev_put(&p);
    assert(frees==2);
    /* Unbound ADD rollback has no vif to free. */
    frees=0; p.fweh_p2pdev_refs=1; p.vif=NULL;
    brcmf_fweh_p2pdev_put(&p);
    assert(frees==1 && freed[0]==&p);
    /* Existing registered-netdev path is unchanged. */
    struct net_device n={.reg_state=NETREG_REGISTERED,.refs=1};
    struct brcmf_if i={.drvr=&d,.ndev=&n,.fweh_netdev_ready=true};
    d.iflist[0]=&i; d.if_event_epoch[0]++;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease));
    e.if_epoch=6;
    assert(brcmf_fweh_borrow_if(&d,&e,0,&lease)==&i && lease==&n && n.refs==2);
    assert(brcmf_fweh_close_if(&i));
    dev_put(lease);
    assert(n.refs==1 && !d.if_event_lock);
    return 0;
}
"""

def verify_tree(tree):
    root=tree/"brcmfmac"
    core,fweh,p2p,cfg,header = ((root/n).read_text() for n in ("core.c","fweh.c","p2p.c","cfg80211.c","core.h"))
    close=section(core,"static bool brcmf_fweh_close_if(","void brcmf_net_detach(")
    borrow=section(fweh,"static struct brcmf_if *\nbrcmf_fweh_borrow_if(","/**\n * brcmf_fweh_event_worker()")
    put=section(core,"void brcmf_fweh_p2pdev_put(","static void brcmf_del_if(")
    add=section(core,"struct brcmf_if *brcmf_add_if(","void brcmf_fweh_p2pdev_put(")
    remove=section(core,"void brcmf_remove_interface(","static int brcmf_bus_coredump(")
    delete=section(core,"static void brcmf_del_if(","void brcmf_remove_interface(")
    worker=section(fweh,"static void brcmf_fweh_event_worker(","void brcmf_fweh_p2pdev_setup(")
    create=section(p2p,"static struct wireless_dev *brcmf_p2p_create_p2pdev(","static int brcmf_p2p_get_conn_idx(")
    removed=section(p2p,"void brcmf_p2p_ifp_removed(","int brcmf_p2p_start_device(")
    retire=section(cfg,"void brcmf_retire_vif(","void brcmf_free_vif(")
    free=section(cfg,"void brcmf_free_vif(","void brcmf_cfg80211_free_netdev(")
    ordered(add,"allocate non-netdev interface","refcount_set(&ifp->fweh_p2pdev_refs, 1)","spin_lock_irqsave","smp_store_release")
    ordered(create,"INIT_WORK","spin_lock(&event->vif_event_lock)","event->action != BRCMF_E_IF_ADD",
            "p2p->bss_idx[P2PAPI_BSSCFG_DEVICE].vif = p2p_vif","if (!p2p_ifp->ndev)",
            "spin_lock_irqsave","fweh_p2pdev_ready = true","spin_unlock_irqrestore","event->vif = NULL",
            "spin_unlock(&event->vif_event_lock)")
    ordered(borrow,"spin_lock_irqsave","if_epoch + !event->if_epoch_bound","fweh_retiring","dev_hold(*ndev)",
            "fweh_p2pdev_ready","!ifp->vif","wdev.registered","refcount_inc","spin_unlock_irqrestore")
    ordered(remove,"brcmf_fweh_close_if","brcmf_proto_del_if","brcmf_del_if")
    ordered(delete,"brcmf_rx_unpublish_if","brcmf_p2p_ifp_removed","brcmf_fweh_p2pdev_put")
    ordered(removed,"if (!vif)","cfg80211_unregister_wdev","brcmf_retire_vif")
    ordered(retire,"brcmf_btcoex_retire_vif","list_del")
    ordered(free,"brcmf_retire_vif","kfree(vif)")
    ordered(worker,"brcmf_fweh_borrow_if","if (!ifp)","brcmf_fweh_call_event_handler","dev_put(ndev)","else","brcmf_fweh_p2pdev_put(ifp)","event_free:")
    require("refcount_t fweh_p2pdev_refs" in header and "kfree(ifp)" not in delete and
            "brcmf_free_vif(vif)" not in removed and "kfree" not in retire,
            "non-netdev ownership must preserve pair until final put")
    for token in ("wait_for", "mutex_lock", "rtnl_lock", "wiphy_lock", "flush_work", "cancel_work", "brcmf_fil_"):
        require(token not in put, "last reference cannot wait: "+token)
    with tempfile.TemporaryDirectory(prefix="p2pdev-storage-host-") as tmp:
        cfile,binary=Path(tmp)/"test.c",Path(tmp)/"test"
        cfile.write_text(STUB+close+borrow+put+TEST)
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
    print("FWEH_P2PDEV_STORAGE_BORROW_SOURCE_HOST=PASS (ready/registration admission, both reference release orders, unbound disposal, retained netdev path)")
    print("OPEN=FWEH_INTERFACE_LEASE (storage only; special IF events, cfg80211 unregister and handler protocol resources, wire epochs, producer lifetime and real concurrency unresolved)")
    print("FORTY_SIX_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

def verify(source,verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="p2pdev-storage-") as tmp:
        tree=Path(tmp)/"tree"
        prior["verify"](source,verified_tree=tree)
        apply_checked(tree,PATCH,SHA,PATHS)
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
