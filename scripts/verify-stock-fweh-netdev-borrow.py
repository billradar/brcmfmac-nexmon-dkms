#!/usr/bin/env python3
"""Check ordinary FWEH registered-netdev borrows; not a kernel lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-generation-buffer.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-fweh-netdev-borrow.patch"
SHA = "2785d7b3e29cdfd3017a4838136c35e532e3460eb21bc33584a2fc1f648878fd"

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
struct brcmf_if {
    bool fweh_netdev_ready, fweh_retiring;
    struct brcmf_pub *drvr;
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
static u32 atomic_read(u32 *v) { return *v; }
static void dev_hold(struct net_device *d) { assert(d->refs>0); d->refs++; }
static void dev_put(struct net_device *d) { assert(d->refs>0); d->refs--; }
"""
TEST = r"""
int main(void) {
    struct brcmf_pub d={.if_event_epoch={4,8}};
    struct net_device nd={.reg_state=NETREG_REGISTERED,.refs=1};
    struct brcmf_if i={.drvr=&d,.ndev=&nd,.fweh_netdev_ready=true};
    struct brcmf_fweh_queue_item e={.if_epoch=4,.if_epoch_bound=true};
    struct net_device *lease;
    d.iflist[0]=&i;
    assert(brcmf_fweh_borrow_if(&d,&e,0,&lease)==&i && lease==&nd && nd.refs==2);
    assert(brcmf_fweh_close_if(&i) && !d.if_event_lock);
    struct net_device *rejected=lease;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&rejected) && !rejected && nd.refs==2);
    d.iflist[0]=NULL; d.if_event_epoch[0]++;
    dev_put(lease); assert(nd.refs==1);
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease) && !lease);
    d.iflist[0]=&i; d.if_event_epoch[0]++;
    i.fweh_retiring=false;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease) && !lease);
    e.if_epoch=5; e.if_epoch_bound=false;
    assert(brcmf_fweh_borrow_if(&d,&e,0,&lease)==&i && nd.refs==2);
    dev_put(lease);
    i.fweh_netdev_ready=false;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease) && !lease);
    i.fweh_netdev_ready=true; nd.reg_state=0;
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease) && !lease);
    i.ndev=NULL; i.fweh_netdev_ready=false;
    /* Non-netdev P2P is a legacy unpinned path, deliberately not a lease. */
    assert(brcmf_fweh_borrow_if(&d,&e,0,&lease)==&i && !lease);
    assert(!brcmf_fweh_close_if(&i));
    assert(!brcmf_fweh_borrow_if(&d,&e,0,&lease) && !lease);
    assert(!d.if_event_lock && nd.refs==1);
    return 0;
}
"""


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-netdev-borrow-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/core.h", "brcmfmac/core.c", "brcmfmac/fweh.c"])
        core = (tree / "brcmfmac/core.c").read_text()
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        close = section(core,"static bool brcmf_fweh_close_if(", "void brcmf_net_detach(")
        borrow = section(fweh,"static struct brcmf_if *\nbrcmf_fweh_borrow_if(", "/**\n * brcmf_fweh_event_worker()")
        ordered(close,"spin_lock_irqsave","fweh_retiring = true","ready = ifp->fweh_netdev_ready","spin_unlock_irqrestore","return ready")
        ordered(borrow,"*ndev = NULL","spin_lock_irqsave","if_epoch + !event->if_epoch_bound","smp_load_acquire","fweh_retiring","fweh_netdev_ready","NETREG_REGISTERED","dev_hold(*ndev)","spin_unlock_irqrestore","return ifp")
        attach = section(core,"int brcmf_net_attach(", "static bool brcmf_fweh_close_if(")
        ordered(attach,"cfg80211_register_netdevice","register_netdev","if (err != 0)","ndev->priv_destructor = brcmf_cfg80211_free_netdev","spin_lock_irqsave","fweh_netdev_ready = true","spin_unlock_irqrestore")
        detach = section(core,"void brcmf_net_detach(", "static int brcmf_net_mon_open(")
        ordered(detach,"brcmf_fweh_close_if","brcmf_rx_unpublish_if","NETREG_REGISTERED","cfg80211_unregister_netdevice","unregister_netdev","else if (!ready)","brcmf_cfg80211_free_netdev","free_netdev")
        remove = section(core,"void brcmf_remove_interface(", "static int brcmf_bus_coredump(")
        ordered(remove,"brcmf_fweh_close_if","brcmf_btcoex_retire_vif","brcmf_proto_del_if","brcmf_del_if")
        worker = section(fweh,"static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(")
        ordered(worker,"brcmf_fweh_handle_if_event","goto event_free","brcmf_fweh_borrow_if","if (!ifp)","brcmf_fweh_call_event_handler","dev_put(ndev)","event_free:")
        require("cancel_work_sync" not in close and "wait_for_completion" not in close,"close must not wait for worker")
        cfile = Path(tmp) / "test.c"
        binary = Path(tmp) / "test"
        cfile.write_text(STUB + close + borrow + TEST)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(cfile), "-o", str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
        if verified_tree is not None:
            shutil.copytree(tree,verified_tree)
        print("FWEH_NETDEV_BORROW_SOURCE_HOST=PASS (registered netdev reference and early close only; non-netdev P2P, special IF events, unregister lock paths and handler resource lifetime unresolved)")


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
