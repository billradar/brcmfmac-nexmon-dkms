#!/usr/bin/env python3
"""Pin special IF_DEL/CHANGE queue epoch filtering, not an interface lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-if-change-waiter-match.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-fweh-if-event-epoch.patch"
SHA = "aa724e055de396f6dffb96bee945e71ca474b3e53c932e99c9111d6b7c22902e"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
typedef uint32_t u32;
typedef uint8_t u8;
typedef int gfp_t;
#define BRCMF_MAX_IFS 4
#define BRCMF_E_IF 1
#define BRCMF_E_TDLS_PEER_EVENT 2
#define BRCMF_DCMD_MAXLEN 4096
#define BRCMF_E_IF_ADD 1
#define BRCMF_E_IF_DEL 2
#define BRCMF_E_IF_CHANGE 3
#define BRCMF_E_IF_FLAG_NOIF 1
#define BRCMF_E_IF_ROLE_P2P_CLIENT 4
#define BRCMF_E_IF_ROLE_STA 0
#define BRCMF_FWEH_IF_DEL_HANDOFF 17
#define ETH_ALEN 6
#define brcmf_dbg(...) ((void)0)
#define bphy_err(...) ((void)0)
#define IS_ERR(p) (!(p))
#define READ_ONCE(x) (x)
#define smp_load_acquire(p) (*(p))
#define spin_lock_irqsave(m,f) do { assert(!*(m)); *(m)=1; (f)=0; } while(0)
#define spin_unlock_irqrestore(m,f) do { assert(*(m)); *(m)=0; (void)(f); } while(0)
#define struct_size(p,field,n) (sizeof(*(p))+(n))
static u32 atomic_read(u32 *p) { return *p; }
static u32 get_unaligned_be32(const u32 *p) { return *p; }
static void *kzalloc(size_t n, gfp_t g) { (void)g; return calloc(1,n); }
#define kfree free
struct brcmf_if_event { u8 ifidx, action, flags, bsscfgidx, role; };
struct brcmf_event_msg { u32 datalen,event_code; char ifname[16]; u8 addr[6]; };
struct brcmf_event_msg_be { u32 event_type,datalen; u8 ifidx,bsscfgidx; };
struct brcmf_event { struct brcmf_event_msg_be msg; struct {u8 h_dest[6];} eth; };
struct brcmf_fweh_queue_item { u32 code,datalen,if_epoch; u8 ifidx,ifaddr[6]; bool if_epoch_bound; struct brcmf_event_msg_be emsg; u8 data[]; };
struct brcmf_fweh_info { unsigned int num_event_codes; bool p2pdev_setup_ongoing; bool evt_handler[4]; };
struct brcmf_if { int ifidx; };
struct brcmf_pub { struct brcmf_fweh_info *fweh; int if_event_lock; u32 if_event_epoch[4]; struct brcmf_if *iflist[4]; };
static struct brcmf_fweh_queue_item *queued;
static int resets,calls,adds,removes,result;
static struct brcmf_if *called;
static struct brcmf_if added;
static void brcmf_fweh_queue_event(struct brcmf_fweh_info *f,struct brcmf_fweh_queue_item *e) { (void)f; assert(!queued); queued=e; }
static struct brcmf_if *brcmf_add_if(struct brcmf_pub *d,int b,int i,bool p,const char *n,u8 *a) {
    (void)b;(void)p;(void)n;(void)a; assert(!d->if_event_lock); adds++; added.ifidx=i; return &added;
}
static void brcmf_proto_add_if(struct brcmf_pub *d,struct brcmf_if *i) { (void)d;(void)i; }
static int brcmf_net_attach(struct brcmf_if *i,bool locked) { (void)i;(void)locked; return 0; }
static void brcmf_proto_reset_if(struct brcmf_pub *d,struct brcmf_if *i) { assert(!d->if_event_lock && i); resets++; }
static int brcmf_fweh_call_event_handler(struct brcmf_pub *d,struct brcmf_if *i,u32 code,struct brcmf_event_msg *e,void *data) {
    (void)code;(void)e;(void)data; assert(!d->if_event_lock); calls++; called=i; return result;
}
static void brcmf_remove_interface(struct brcmf_if *i,bool locked) { assert(i && !locked); removes++; }
"""

TEST = r"""
static struct brcmf_fweh_info f={.num_event_codes=4,.evt_handler={false,true,true,false}};
static struct brcmf_pub d={.fweh=&f,.if_event_epoch={0,3,7,0}};
static struct brcmf_if i={1}, replacement={1}, other={2};
static void enqueue(u8 action,u8 payload_idx,u8 payload_bss,u8 header_bss,u32 len) {
    size_t n=sizeof(struct brcmf_event)+len;
    struct brcmf_event *pkt=calloc(1,n);
    struct brcmf_if_event p={payload_idx,action,0,payload_bss,0};
    pkt->msg.event_type=BRCMF_E_IF; pkt->msg.datalen=len; pkt->msg.bsscfgidx=header_bss;
    memcpy(&pkt[1],&p,len);
    brcmf_fweh_process_event(&d,pkt,n,0);
    free(pkt);
}
static void dispatch(void) {
    struct brcmf_event_msg e={.datalen=queued->datalen,.event_code=BRCMF_E_IF};
    brcmf_fweh_handle_if_event(&d,&e,queued);
    free(queued); queued=NULL;
    assert(!d.if_event_lock);
}
int main(void) {
    enqueue(BRCMF_E_IF_DEL,1,1,2,2); assert(!queued);
    d.iflist[1]=&i; d.iflist[2]=&other;
    enqueue(BRCMF_E_IF_CHANGE,1,1,2,5);
    assert(queued && queued->if_epoch==3 && queued->if_epoch_bound);
    dispatch(); assert(resets==1 && calls==1 && called==&i);
    enqueue(BRCMF_E_IF_DEL,1,1,2,5);
    d.iflist[1]=&replacement; d.if_event_epoch[1]+=2;
    dispatch(); assert(calls==1 && !removes);
    enqueue(BRCMF_E_IF_CHANGE,2,1,2,5);
    dispatch(); assert(calls==1 && resets==1);
    enqueue(BRCMF_E_IF_DEL,1,1,2,5); result=BRCMF_FWEH_IF_DEL_HANDOFF;
    dispatch(); assert(calls==2 && called==&replacement && !removes);
    enqueue(BRCMF_E_IF_DEL,1,1,2,5); result=0;
    dispatch(); assert(calls==3 && removes==1);
    d.iflist[1]=NULL; d.if_event_epoch[1]++;
    enqueue(BRCMF_E_IF_CHANGE,1,1,2,5);
    assert(!queued->if_epoch_bound);
    d.iflist[1]=&i; d.if_event_epoch[1]++;
    dispatch(); assert(calls==4 && resets==2 && called==&i);
    d.iflist[1]=NULL; d.if_event_epoch[1]++;
    enqueue(BRCMF_E_IF_DEL,1,1,2,5);
    d.iflist[1]=&replacement; d.if_event_epoch[1]+=3;
    dispatch(); assert(calls==4 && removes==1);
    enqueue(BRCMF_E_IF_ADD,1,1,2,5); d.if_event_epoch[1]++;
    dispatch(); assert(adds==1 && calls==5 && called==&added);
    enqueue(BRCMF_E_IF_DEL,1,255,2,5);
    dispatch(); assert(calls==5 && removes==1);
    return 0;
}
"""

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-if-epoch-") as tmp:
        tree = Path(tmp)/"tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/fweh.c"])
        data = (tree/"brcmfmac/fweh.c").read_text()
        lookup = section(data, "static struct brcmf_if *\nbrcmf_fweh_lookup_if_event(", "/**\n * brcmf_fweh_handle_if_event")
        handler = section(data, "static void brcmf_fweh_handle_if_event(", "static void brcmf_fweh_map_event_code(")
        process = data[data.index("void brcmf_fweh_process_event("):]
        worker = section(data, "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(")
        ordered(lookup, "spin_lock_irqsave", "event->if_epoch + !event->if_epoch_bound", "smp_load_acquire", "ifp->ifidx != ifevent->ifidx", "spin_unlock_irqrestore")
        ordered(handler, "emsg->datalen < sizeof(*ifevent)", "ifevent->bsscfgidx >= BRCMF_MAX_IFS", "brcmf_fweh_lookup_if_event", "if (!ifp)", "return;", "brcmf_add_if", "brcmf_proto_reset_if", "brcmf_fweh_call_event_handler", "result != BRCMF_FWEH_IF_DEL_HANDOFF")
        ordered(process, "datalen + sizeof(*event_packet) > packet_len", "datalen < sizeof(*ifevent)", "bss = ifevent->bsscfgidx", "spin_lock_irqsave", "event->if_epoch =", "event->if_epoch_bound =", "spin_unlock_irqrestore", "brcmf_fweh_queue_event")
        ordered(worker, "brcmf_fweh_handle_if_event(drvr, &emsg, event)", "goto event_free", "brcmf_fweh_borrow_if")
        cfile,binary=Path(tmp)/"test.c",Path(tmp)/"test"
        cfile.write_text(STUB+lookup+handler+process+TEST)
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("FWEH_IF_EVENT_EPOCH_SOURCE_HOST=PASS (payload slot snapshot, stale and foreign DEL/CHANGE filtering, next-publication allowance, unchanged ADD and handoff)")
        print("OPEN=FWEH_INTERFACE_LEASE (no sleeping-handler lease; same-generation delayed wire events, occupied-slot replacement compatibility, wrap, IF_ADD ownership and non-netdev lifetime unresolved)")
        print("FORTY_THREE_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        for gate in ("ASYNC_TEARDOWN","TARGET_COMPILE","RUNTIME_PREPARATION","RUNTIME_TRIAL","INSTALL_GATE"):
            print(gate+("=NOT_RUN" if gate=="TARGET_COMPILE" else "=BLOCKED"))
