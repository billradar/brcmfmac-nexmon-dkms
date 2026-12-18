#!/usr/bin/env python3
"""Pinned stack application and synchronous BCDC RX lifecycle stub checks."""
import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("--sanitize", action="store_true")
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(root / "scripts/verify-stock-baseline.py"))
guards = runpy.run_path(str(root / "scripts/verify-stock-local-guards.py"))
patches = {
    "stock-reorder-window.patch": "80aac0780ca858f3beb0574ae419295f8be9e2583f4701c345c5f9714b0ca7d6",
    "stock-reorder-ownership.patch": "6b95cd232f98cd0fe0e13f40ce8b5d04000d7c6cb610a39eab433d381ef26dae",
    "stock-rx-interface-lifetime.patch": "a9bb2c48fe85f6402a12466e1bf775942b9f9640fe4ea41339c1982d4fb1bd54",
}
files = base["checked_files"](args.source)
with tempfile.TemporaryDirectory(prefix="stock-rx-lifetime-") as tmp:
    tree = Path(tmp)
    for rel, digest in files.items():
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(args.source / rel, dst)
        if base["sha"](dst) != digest:
            raise ValueError("stock source copy mismatch")
    guards["prepare_local_guards"](tree)
    for name, digest in patches.items():
        patch = (root / "patches" / name).read_bytes()
        if hashlib.sha256(patch).hexdigest() != digest:
            raise ValueError("patch hash mismatch: " + name)
        subprocess.run(["git", "apply", "--check", "--whitespace=error", "-"],
                       input=patch, cwd=tree, check=True)
        subprocess.run(["git", "apply", "--whitespace=error", "-"],
                       input=patch, cwd=tree, check=True)
    core = (tree / "brcmfmac/core.c").read_text()
    cfg = (tree / "brcmfmac/cfg80211.c").read_text()
    p2p = (tree / "brcmfmac/p2p.c").read_text()
    fweh = (tree / "brcmfmac/fweh.c").read_text()
    for rel in ("brcmfmac/core.h", "brcmfmac/proto.h", "brcmfmac/fweh.h"):
        if base["sha"](tree / rel) != files[Path(rel)]:
            raise ValueError("shared header mismatch: " + rel)


def section(s, begin, end):
    i = s.index(begin)
    return s[i:s.index(end, i + len(begin))]


lookup = section(core, "struct brcmf_if *brcmf_get_ifp(", "void brcmf_configure_arp_nd_offload(")
rx = section(core, "static int brcmf_rx_hdrpull(", "void brcmf_txfinalize(")
pre = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
typedef int s32;
typedef int gfp_t;
#define BRCMF_MAX_IFS 16
#define BRCMF_BSSIDX_INVALID -1
#define BRCMF_PROTO_BCDC 1
#define GFP_KERNEL 0
#define GFP_ATOMIC 1
#define BCMILCP_SUBTYPE_VENDOR_LONG 1
#define ETH_HLEN 14
#define ENODATA 61
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define smp_load_acquire(p) (*(p))
#define brcmf_dbg(...) ((void)0)
#define bphy_err(d,...) ((void)(d))
struct brcmf_if;
struct brcmf_pub;
struct brcmf_bus { int proto_type; struct brcmf_pub *drvr; };
struct brcmf_pub {
    struct brcmf_bus *bus_if;
    struct brcmf_if *iflist[16]; int if2bss[16];
};
struct net_device { struct { int rx_errors; } stats; };
struct brcmf_if { struct brcmf_pub *drvr; struct net_device *ndev; int bsscfgidx, ifidx; };
struct device { struct brcmf_bus *bus; };
struct sk_buff { int len, protocol, reorder, freed, delivered; };
#define dev_get_drvdata(d) ((d)->bus)
#define skb_headlen(s) ((s)->len)
static int readers, graces, events, parse_fail;
static struct brcmf_pub *expected;
static void rcu_read_lock(void) { assert(!readers); readers++; }
static void rcu_read_unlock(void) { assert(readers==1); readers--; }
static void synchronize_rcu(void) {
    assert(!readers && !expected->iflist[1] && expected->if2bss[2]==-1);
    graces++;
}
static void brcmu_pkt_buf_free_skb(struct sk_buff *s) { assert(!s->freed && !s->delivered); s->freed++; }
static int eth_type_trans(struct sk_buff *s, struct net_device *d) {
    assert(s->len>=14 && d && readers); return 1;
}
"""
mid = r"""
static int brcmf_proto_hdrpull(struct brcmf_pub *drvr, bool f, struct sk_buff *s, struct brcmf_if **out) {
    (void)f; (void)s; assert(readers);
    if (parse_fail) return -1;
    *out=brcmf_get_ifp(drvr,2);
    return *out ? 0 : -1;
}
static bool brcmf_proto_is_reorder_skb(struct sk_buff *s) { return s->reorder; }
static void brcmf_netif_rx(struct brcmf_if *i, struct sk_buff *s) {
    assert(readers && i && !s->freed && !s->delivered); s->delivered++;
}
static void brcmf_proto_rxreorder(struct brcmf_if *i, struct sk_buff *s) { brcmf_netif_rx(i,s); }
static void brcmf_fweh_process_skb(struct brcmf_pub *d, struct sk_buff *s, int t, gfp_t g) {
    (void)t; assert(readers && d && s && g==GFP_ATOMIC); events++;
}
"""
main = r"""
int main(void) {
    struct brcmf_pub p={0};
    struct brcmf_bus bus={.proto_type=BRCMF_PROTO_BCDC,.drvr=&p};
    struct device dev={.bus=&bus};
    struct net_device n={0};
    struct brcmf_if i={.drvr=&p,.ndev=&n,.bsscfgidx=1,.ifidx=2};
    struct brcmf_if other=i;
    expected=&p; p.bus_if=&bus; p.iflist[1]=&i; p.if2bss[2]=1;
    struct sk_buff q[5]={{.len=14},{.len=14,.reorder=1},{.len=14},{.len=13},{.len=14}};
    brcmf_rx_frame(&dev,&q[0],true,false);
    assert(q[0].delivered && events==1 && !readers);
    brcmf_rx_frame(&dev,&q[1],true,false);
    assert(q[1].delivered && events==1 && !readers);
    brcmf_rx_event(&dev,&q[2]);
    assert(q[2].freed && events==2 && !readers);
    brcmf_rx_frame(&dev,&q[3],true,false);
    assert(q[3].freed && !readers && n.stats.rx_errors==1);
    parse_fail=1;
    brcmf_rx_event(&dev,&q[4]);
    assert(q[4].freed && !readers);
    puts("PASS: synchronous frame, reorder, event and error paths balance RCU");
    assert(!brcmf_rx_unpublish_if(&other) && !graces && p.iflist[1]==&i);
    assert(brcmf_rx_unpublish_if(&i) && graces==1);
    assert(!brcmf_get_ifp(&p,2) && !brcmf_rx_unpublish_if(&i) && graces==1);
    puts("PASS: unpublish both mappings before grace period; stale and repeated removal rejected");
    return 0;
}
"""
with tempfile.TemporaryDirectory(prefix="stock-rx-lifetime-test-") as tmp:
    test = Path(tmp) / "test.c"
    binary = Path(tmp) / "test"
    test.write_text(pre + lookup + mid + rx + main)
    cmd = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror"]
    if args.sanitize:
        cmd += ["-fsanitize=address,undefined", "-g"]
    subprocess.run(cmd + [str(test), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)

add = section(core, "struct brcmf_if *brcmf_add_if(", "static void brcmf_del_if(")
detach = section(core, "void brcmf_net_detach(", "static int brcmf_net_mon_open(")
delete = section(core, "static void brcmf_del_if(", "void brcmf_remove_interface(")
assert add.index("init_waitqueue_head") < add.index("smp_store_release") < add.index("WRITE_ONCE(drvr->if2bss")
assert detach.index("brcmf_rx_unpublish_if") < detach.index("NETREG_REGISTERED")
assert delete.index("brcmf_rx_unpublish_if") < delete.index("kfree(ifp)")
for source in (cfg, p2p):
    pos = source.index("err = brcmf_net_attach(ifp, true);")
    tail = source[pos:pos+450]
    assert "brcmf_remove_interface(ifp, true);" in tail and "return ERR_PTR(err);" in tail
    assert "free_netdev(ifp->ndev)" not in tail
assert "brcmf_remove_interface(ifp, false);" in section(fweh, "if (!READ_ONCE(drvr->fweh->evt_handler[BRCMF_E_IF]))", "if (ifp && ifevent->action == BRCMF_E_IF_CHANGE)")
print("PASS: publication, detach and registration failure call-site checks")
print("STOCK_RX_LIFETIME_HOST=PASS; TARGET_COMPILE=NOT_RUN; INSTALL_GATE=BLOCKED")
