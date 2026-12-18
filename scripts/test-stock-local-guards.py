#!/usr/bin/env python3
"""Host-stub and source checks for narrow stock guards (not kernel tests)."""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
core = (root / "brcmfmac/core.c").read_text()
fweh = (root / "brcmfmac/fweh.c").read_text()
bcdc = (root / "brcmfmac/bcdc.c").read_text()
fws = (root / "brcmfmac/fwsignal.c").read_text()
def sec(src, a, b):
    i = src.index(a)
    return src[i:src.index(b, i + len(a))]
get = sec(core, "struct brcmf_if *brcmf_get_ifp(", "void brcmf_configure_arp_nd_offload(")
hdr = sec(core, "static int brcmf_rx_hdrpull(", "void brcmf_rx_frame(")
tx = sec(core, "void brcmf_txfinalize(", "static void brcmf_ethtool_get_drvinfo(")
stubs = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <arpa/inet.h>
#define BRCMF_MAX_IFS 4
#define ETH_HLEN 14
#define ETH_P_PAE 0x888e
#define ENODATA 61
typedef int s32;
typedef uint16_t u16;
struct ethhdr { unsigned char addr[12]; u16 h_proto; };
struct net_device { struct { unsigned int rx_errors, tx_errors; } stats; };
struct brcmf_if { struct net_device *ndev; int pend_8021x_cnt, pend_8021x_wait; };
struct brcmf_pub { int if2bss[4]; struct brcmf_if *iflist[4]; };
struct sk_buff { unsigned char *data; unsigned int len; u16 protocol; };
#define READ_ONCE(x) (x)
#define bphy_err(d, ...) ((void)(d))
#define skb_headlen(s) ((s)->len)
#define atomic_dec(x) (--*(x))
#define smp_mb__after_atomic() ((void)0)
#define waitqueue_active(x) (*(x))
#define wake_up(x) (++wakes)
static unsigned int frees, wakes, eth_calls;
static int parse_ret;
static struct brcmf_if *parse_if;
static void brcmu_pkt_buf_free_skb(struct sk_buff *s) { assert(s); frees++; }
static u16 eth_type_trans(struct sk_buff *s, struct net_device *d) {
    assert(s->len >= ETH_HLEN && d); eth_calls++; return 0;
}
static int brcmf_proto_hdrpull(struct brcmf_pub *d, bool f, struct sk_buff *s,
                             struct brcmf_if **out) {
    (void)d; (void)f; (void)s;
    if (parse_ret) return parse_ret;
    *out = parse_if;
    return 0;
}
"""
main = r"""
int main(void) {
    struct net_device dev = {0};
    struct brcmf_if iface = { .ndev=&dev, .pend_8021x_cnt=1, .pend_8021x_wait=1 };
    struct brcmf_pub pub = { .if2bss={-1,1,5,0}, .iflist={NULL,&iface,NULL,NULL} };
    assert(!brcmf_get_ifp(&pub,-1) && !brcmf_get_ifp(&pub,4));
    assert(!brcmf_get_ifp(&pub,0) && !brcmf_get_ifp(&pub,2));
    assert(brcmf_get_ifp(&pub,1)==&iface);
    struct ethhdr eth = {.h_proto=htons(ETH_P_PAE)};
    struct sk_buff skb = {.data=(unsigned char *)&eth,.len=14};
    struct brcmf_if *out=&iface;
    parse_ret=-1;
    assert(brcmf_rx_hdrpull(&pub,&skb,&out)==-ENODATA && !out);
    assert(frees==1 && eth_calls==0 && dev.stats.rx_errors==0);
    parse_ret=0; parse_if=&iface; skb.len=13;
    assert(brcmf_rx_hdrpull(&pub,&skb,&out)==-ENODATA);
    assert(frees==2 && dev.stats.rx_errors==1 && eth_calls==0);
    skb.len=14;
    assert(brcmf_rx_hdrpull(&pub,&skb,&out)==0 && eth_calls==1);
    puts("PASS: RX lookup bounds, failed parse output, short and valid header");
    skb.len=13;
    brcmf_txfinalize(&iface,&skb,false);
    assert(frees==3 && iface.pend_8021x_cnt==1 && dev.stats.tx_errors==0);
    skb.len=14;
    brcmf_txfinalize(NULL,&skb,false);
    iface.ndev=NULL;
    brcmf_txfinalize(&iface,&skb,false);
    assert(frees==5);
    iface.ndev=&dev;
    brcmf_txfinalize(&iface,&skb,false);
    assert(frees==6 && iface.pend_8021x_cnt==0 && wakes==1 && dev.stats.tx_errors==1);
    puts("PASS: TX finalizer invalid and valid completion");
}
"""
if "--rx-only" in sys.argv:
    tx = ""
    main = main[:main.index("    skb.len=13;\n    brcmf_txfinalize")] + "}\n"
with tempfile.TemporaryDirectory(prefix="stock-guards-") as d:
    p=Path(d)
    # wakes is used only in the full test; keep warning checks for C code.
    (p/"test.c").write_text(stubs+get+hdr+tx+main)
    subprocess.run(["cc","-Wall","-Wextra","-Werror","-Wno-unused-variable",
                    str(p/"test.c"),"-o",str(p/"test")],check=True)
    subprocess.run([str(p/"test")],check=True)
parse=sec(bcdc,"brcmf_proto_bcdc_hdrpull(","static int brcmf_proto_bcdc_tx_queue_data(")
assert parse.index("skb_headlen(pktbuf) < BCDC_HEADER_LEN") < parse.index("h = (struct")
assert parse.index("h->data_offset << 2") < parse.index("tmp_if = brcmf_get_ifp")
print("PASS: BCDC pre-parse bounds (source check)")
if "--rx-only" not in sys.argv:
    handler=sec(fweh,"static int brcmf_fweh_call_event_handler(","static void brcmf_fweh_handle_if_event(")
    assert "fwcode >= fweh->num_event_codes" in handler
    assert "handler = READ_ONCE" in handler and "err = handler(" in handler
    register=sec(fweh,"int brcmf_fweh_register(","void brcmf_fweh_unregister(")
    assert register.index("evt_handler_idx >= fweh->num_event_codes") < register.index("cmpxchg(")
    commit=sec(fws,"static int brcmf_fws_commit_skb(","static int brcmf_fws_assign_htod(")
    assert commit.index("requested = brcmf_skb_if_flags_get_field") < commit.index("rc = brcmf_proto_txdata")
    assert "skcb->" not in commit[commit.index("rc = brcmf_proto_txdata"):commit.index("if (rc < 0)")]
    assert "skb" not in commit[commit.index("fws->stats.pkt2bus++"):commit.index("rollback:")]
    print("PASS: mapped event bounds, handler snapshot and TX transfer (source checks)")
