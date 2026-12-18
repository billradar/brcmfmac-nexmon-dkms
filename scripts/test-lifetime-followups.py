#!/usr/bin/env python3
"""Host tests of narrow follow-ups; no real kernel execution."""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
core = (root / "core.c").read_text()
fweh = (root / "fweh.c").read_text()
cfg = (root / "cfg80211.c").read_text()
fws = (root / "fwsignal.c").read_text()
p2p = (root / "p2p.c").read_text()
def section(src, first, last):
    return src[src.index(first):src.index(last, src.index(first)+len(first))]
# The caller's ownership result must determine delete, not a post-wake recheck.
handoff = section(fweh, "static void brcmf_fweh_handle_if_event(", "static struct brcmf_fweh_queue_item *")
assert "result != BRCMF_FWEH_IF_DEL_HANDOFF" in handoff
assert "brcmf_cfg80211_vif_event_armed" not in handoff
callback = section(cfg, "static s32 brcmf_notify_vif_event(", "static void brcmf_init_conf(")
assert "return BRCMF_FWEH_IF_DEL_HANDOFF;" in callback
assert "vif = event->vif;" in callback
print("PASS: IF_DEL uses captured handoff outcome (text checks)")
# Successful TX cannot read skb after bus ownership transfer.
commit = section(fws, "static int brcmf_fws_commit_skb(", "static int brcmf_fws_assign_htod(")
assert commit.index("requested = brcmf_skb_if_flags_get_field") < commit.index("rc = brcmf_proto_txdata")
success = commit[commit.index("fws->stats.pkt2bus++"):commit.index("rollback:")]
assert "skb" not in success
assert "skcb->" not in commit[commit.index("rc = brcmf_proto_txdata"):commit.index("if (rc < 0)")]
print("PASS: no success-path skb reads after bus submission (text checks)")
for src in (cfg, p2p):
    attach = src[src.index("err = brcmf_net_attach(ifp, true);"):]
    assert "brcmf_remove_interface(ifp, true);" in attach[:attach.index("return ERR_PTR(err);")+20]
    assert "free_netdev" not in attach[:attach.index("return ERR_PTR(err);")]
attach = section(core, "int brcmf_net_attach(", "static void brcmf_rxreorder_purge(")
assert "iflist[" not in attach[attach.index("fail:"):]
assert attach.index("ndev_global = ndev;") > attach.index("if (err != 0)")
print("PASS: attached vif ownership is retained for normal failure cleanup (text checks)")

# Compile exact TX finalizer with minimal host primitives; check single free
# and that invalid/absent interfaces do not touch stats or wait queues.
fn = section(core, "void brcmf_txfinalize(", "static void brcmf_ethtool_get_drvinfo(")
stubs = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <stdio.h>
typedef uint16_t u16;
#define ETH_HLEN 14
#define ETH_P_PAE 0x888e
struct ethhdr { unsigned char addr[12]; u16 h_proto; };
struct sk_buff { unsigned char *data; unsigned int len; };
struct net_device { struct { unsigned int tx_errors; } stats; };
struct brcmf_if { struct net_device *ndev; int pend_8021x_cnt, pend_8021x_wait; };
static unsigned int frees, wakes;
#define pskb_may_pull(skb, n) ((skb)->len >= (n))
#define atomic_dec(x) (--*(x))
#define waitqueue_active(x) (*(x))
#define wake_up(x) (++wakes)
static void brcmu_pkt_buf_free_skb(struct sk_buff *skb) { assert(skb); frees++; }
"""
main = r"""
int main(void) {
    struct ethhdr header = {.h_proto=htons(ETH_P_PAE)};
    struct sk_buff skb = {.data=(unsigned char *)&header,.len=14};
    struct net_device dev = {0};
    struct brcmf_if iface = {.ndev=&dev,.pend_8021x_cnt=2,.pend_8021x_wait=1};
    brcmf_txfinalize(NULL,&skb,false);
    assert(frees==1 && wakes==0);
    iface.ndev=NULL;
    brcmf_txfinalize(&iface,&skb,false);
    assert(frees==2 && wakes==0);
    iface.ndev=&dev;
    skb.len=13;
    brcmf_txfinalize(&iface,&skb,false);
    assert(frees==3 && iface.pend_8021x_cnt==2 && dev.stats.tx_errors==0);
    skb.len=14;
    brcmf_txfinalize(&iface,&skb,false);
    assert(frees==4 && iface.pend_8021x_cnt==1 && dev.stats.tx_errors==1 && wakes==1);
    brcmf_txfinalize(&iface,&skb,true);
    assert(frees==5 && iface.pend_8021x_cnt==0 && dev.stats.tx_errors==1 && wakes==2);
    puts("PASS: TX finalizer missing interface, short header, normal and failed completion (host stubs)");
}
"""
with tempfile.TemporaryDirectory(prefix="brcmf-lifetime-") as temp:
    p = Path(temp)
    (p / "test.c").write_text(stubs + fn + main)
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", str(p / "test.c"),
                    "-o", str(p / "test")], check=True)
    subprocess.run([str(p / "test")], check=True)
