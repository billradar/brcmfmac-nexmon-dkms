#!/usr/bin/env python3
"""Host-only test of the patched reorder state machine with stub kernel APIs."""
import argparse
import os
from pathlib import Path
import re
import hashlib
import runpy
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
parser.add_argument("--sanitize", action="store_true")
args = parser.parse_args()
ROOT = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
guards = runpy.run_path(str(ROOT / "scripts/verify-stock-local-guards.py"))
patch = (ROOT / "patches/stock-reorder-window.patch").read_bytes()
if hashlib.sha256(patch).hexdigest() != "80aac0780ca858f3beb0574ae419295f8be9e2583f4701c345c5f9714b0ca7d6":
    raise ValueError("reorder patch hash mismatch")
files = base["checked_files"](args.source)
with tempfile.TemporaryDirectory(prefix="stock-reorder-source-") as tmp:
    tree = Path(tmp)
    for rel, digest in files.items():
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(args.source / rel, dst)
        if base["sha"](dst) != digest:
            raise ValueError("stock source copy mismatch")
    guards["prepare_local_guards"](tree)
    subprocess.run(["git", "apply", "--check", "--whitespace=error", "-"],
                   input=patch, cwd=tree, check=True)
    subprocess.run(["git", "apply", "--whitespace=error", "-"],
                   input=patch, cwd=tree, check=True)
    src = (tree / "brcmfmac/fwsignal.c").read_text()
    hdr = (tree / "brcmfmac/core.h").read_text()
    proto = (tree / "brcmfmac/proto.h").read_text()
def struct(text, name):
    begin = text.index("struct " + name + " {")
    return text[begin:text.index("};", begin) + 2]

defs = "\n".join(re.findall(r"^#define BRCMF_RXREORDER_.*$", src, re.M))
funcs = src[src.index("static void brcmf_rxreorder_get_skb_list("):
            src.index("void brcmf_fws_hdrpull(")]
pre = r"""
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
struct sk_buff { unsigned freed, delivered; _Alignas(void *) unsigned char cb[48]; };
struct sk_buff_head { unsigned len; struct sk_buff *items[257]; };
#define brcmf_dbg(...) ((void)0)
#define bphy_err(d, ...) ((void)(d))
#define struct_size(p, member, n) (sizeof(*(p)) + (n) * sizeof((p)->member[0]))
#define GFP_ATOMIC 0
static bool fail_alloc;
static unsigned allocations;
static void *kzalloc(size_t size, int flags) {
    (void)flags;
    if (fail_alloc) return NULL;
    void *p = calloc(1, size);
    assert(p);
    allocations++;
    return p;
}
static void kfree(void *p) { assert(p && allocations); allocations--; free(p); }
static void brcmu_pkt_buf_free_skb(struct sk_buff *s) { assert(!s->freed && !s->delivered); s->freed++; }
static void __skb_queue_head_init(struct sk_buff_head *h) { h->len=0; }
static void __skb_queue_tail(struct sk_buff_head *h, struct sk_buff *s) { assert(h->len<257); h->items[h->len++]=s; }
static void __skb_unlink(struct sk_buff *s, struct sk_buff_head *h) {
    assert(h->len && h->items[0]==s);
    memmove(h->items, h->items+1, (--h->len)*sizeof(h->items[0]));
}
#define skb_queue_len(h) ((h)->len)
#define skb_queue_walk_safe(h,p,n) for ((p)=(h)->len?(h)->items[0]:NULL,(n)=NULL; (p) && ((void)(n),1); (p)=(h)->len?(h)->items[0]:NULL)
"""
mid = r"""
struct brcmf_pub { struct brcmf_ampdu_rx_reorder *reorder_flows[256]; };
struct brcmf_if { struct brcmf_pub *drvr; };
static void brcmf_netif_rx(struct brcmf_if *ifp, struct sk_buff *s) {
    (void)ifp; assert(!s->freed && !s->delivered); s->delivered++;
}
"""
main = r"""
static void input(struct brcmf_if *ifp, struct sk_buff *pkt, u8 flags, u8 max, u8 cur, u8 exp) {
    u8 metadata[10]={0};
    metadata[BRCMF_RXREORDER_MAXIDX_OFFSET]=max;
    metadata[BRCMF_RXREORDER_FLAGS_OFFSET]=flags;
    metadata[BRCMF_RXREORDER_CURIDX_OFFSET]=cur;
    metadata[BRCMF_RXREORDER_EXPIDX_OFFSET]=exp;
    ((struct brcmf_skb_reorder_data *)pkt->cb)->reorder=metadata;
    brcmf_fws_rxreorder(ifp,pkt);
}
int main(void) {
    struct brcmf_pub d={0}; struct brcmf_if ifp={.drvr=&d};
    struct sk_buff p[8]={0};
    input(&ifp,&p[0],BRCMF_RXREORDER_NEW_HOLE,3,1,0);
    assert(d.reorder_flows[0]->max_idx==3 && d.reorder_flows[0]->pend_pkts==1);
    input(&ifp,&p[1],BRCMF_RXREORDER_NEW_HOLE,7,6,0);
    assert(p[0].delivered==1 && d.reorder_flows[0]->max_idx==7 && d.reorder_flows[0]->pktslots[6]==&p[1]);
    input(&ifp,&p[2],BRCMF_RXREORDER_NEW_HOLE,1,1,0);
    assert(p[1].delivered==1 && d.reorder_flows[0]->max_idx==1 && d.reorder_flows[0]->pktslots[1]==&p[2]);
    puts("PASS: window growth and shrink drain previous slots");
    fail_alloc=true;
    input(&ifp,&p[3],BRCMF_RXREORDER_NEW_HOLE,7,6,0);
    fail_alloc=false;
    assert(p[3].delivered==1 && d.reorder_flows[0]->max_idx==1 && d.reorder_flows[0]->pktslots[1]==&p[2]);
    puts("PASS: allocation failure preserves old window");
    input(&ifp,&p[4],BRCMF_RXREORDER_CURIDX_VALID,7,2,0);
    input(&ifp,&p[5],BRCMF_RXREORDER_NEW_HOLE,1,0,2);
    assert(p[4].freed==1 && p[5].freed==1 && d.reorder_flows[0]->pend_pkts==1);
    puts("PASS: invalid window indices rejected without state mutation");
    input(&ifp,&p[6],BRCMF_RXREORDER_DEL_FLOW,255,255,255);
    assert(!d.reorder_flows[0] && p[2].delivered==1 && p[6].delivered==1 && !allocations);
    puts("PASS: deletion drains and releases flow (unused indices ignored)");
    input(&ifp,&p[7],BRCMF_RXREORDER_NEW_HOLE,1,2,0);
    assert(p[7].freed==1 && !d.reorder_flows[0] && !allocations);
    puts("PASS: invalid initial window does not allocate");
    struct brcmf_ampdu_rx_reorder *r = brcmf_rxreorder_alloc(255);
    struct sk_buff slots[256]={0}, replacement={0};
    struct sk_buff_head drained;
    assert(r);
    for (unsigned i=0; i<256; ++i)
        brcmf_rxreorder_store(r, (u8)i, &slots[i]);
    assert(r->pend_pkts==255);
    brcmf_rxreorder_store(r, 127, &replacement);
    assert(slots[127].freed==1 && r->pend_pkts==255);
    brcmf_rxreorder_get_skb_list(r,0,1,&drained);
    assert(drained.len==1 && r->pend_pkts==255);
    brcmf_rxreorder_get_skb_list(r,1,2,&drained);
    assert(drained.len==1 && r->pend_pkts==254);
    brcmf_rxreorder_get_skb_list(r,2,2,&drained);
    assert(drained.len==254 && !r->pend_pkts);
    for (unsigned i=0;i<256;++i) assert(!r->pktslots[i]);
    brcmf_rxreorder_get_skb_list(r,0,0,&drained);
    assert(!drained.len && !r->pend_pkts);
    kfree(r);
    assert(!allocations);
    puts("PASS: 256 slots, duplicate replacement, saturated count and wraparound drain");
    return 0;
}
"""
if src.index("if (data_len < 2)", src.index("void brcmf_fws_hdrpull(")) > src.index("len = signal_data[1]", src.index("void brcmf_fws_hdrpull(")):
    raise ValueError("short TLV guard must precede length read")
print("PASS: short TLV header guard (source check)")
with tempfile.TemporaryDirectory(prefix="brcmf-reorder-window-") as tmp:
    c = Path(tmp) / "test.c"
    b = Path(tmp) / "test"
    c.write_text("\n".join([pre, defs, struct(hdr, "brcmf_ampdu_rx_reorder"),
                            struct(proto, "brcmf_skb_reorder_data"), mid, funcs, main]))
    cmd = [args.cc, "-std=c11", "-Wall", "-Wextra", "-Werror"]
    if args.sanitize:
        cmd += ["-fsanitize=address,undefined", "-g"]
    subprocess.run(cmd + [str(c), "-o", str(b)], check=True)
    subprocess.run([str(b)], check=True)

print("STOCK_REORDER_HOST=PASS; TARGET_COMPILE=NOT_RUN; INSTALL_GATE=BLOCKED")
