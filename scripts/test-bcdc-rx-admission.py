#!/usr/bin/env python3
"""Host-stub checks of exact RX admission lookup and close ordering, not RCU proof."""
from pathlib import Path
import subprocess
import sys
import tempfile

source = Path(sys.argv[1])
core = (source / "core.c").read_text()
start = core.index("struct brcmf_if *brcmf_rx_get_ifp(")
end = core.index("void brcmf_configure_arp_nd_offload(", start)
functions = core[start:end]
harness = r"""
#include <assert.h>
#include <stdio.h>
#include <stddef.h>
#define BRCMF_MAX_IFS 4
typedef int s32;
struct brcmf_if;
struct brcmf_pub {
    int if2bss[4];
    struct brcmf_if *rx_iflist[4];
};
struct brcmf_if {
    struct brcmf_pub *drvr;
    int ifidx, bsscfgidx, rx_wait, rx_users;
};
static int steps;
static struct brcmf_if *closing;
#define READ_ONCE(x) (x)
#define RCU_LOCKDEP_WARN(cond, msg) do { (void)(msg); } while (0)
#define might_sleep() do {} while (0)
#define rcu_dereference(x) (x)
#define rcu_access_pointer(x) (x)
#define rcu_assign_pointer(x, v) ((x) = (v))
#define atomic_read(p) (*(p))
static void synchronize_rcu(void) {
    assert(closing->drvr->rx_iflist[closing->bsscfgidx] != closing);
    assert(steps == 0 || steps == 2);
    steps++;
}
#define wait_event(q, cond) do { \
    assert(steps == 1); \
    closing->rx_users = 0; \
    assert(cond); \
    steps++; \
} while (0)
"""
main = r"""
int main(void) {
    struct brcmf_pub d = { .if2bss = {-1,2,3,-1} };
    struct brcmf_if a = { .drvr = &d, .ifidx=1, .bsscfgidx=2, .rx_users=1 };
    struct brcmf_if b = { .drvr = &d, .ifidx=3, .bsscfgidx=3 };
    d.rx_iflist[2] = &a;
    d.rx_iflist[3] = &b;
    assert(brcmf_rx_get_ifp(&d,-1) == NULL);
    assert(brcmf_rx_get_ifp(&d,4) == NULL);
    assert(brcmf_rx_get_ifp(&d,0) == NULL);
    assert(brcmf_rx_get_ifp(&d,2) == NULL);
    assert(brcmf_rx_get_ifp(&d,1) == &a);
    closing = &a;
    brcmf_rx_quiesce(&a);
    assert(steps == 3 && d.rx_iflist[3] == &b);
    assert(brcmf_rx_get_ifp(&d,1) == NULL);
    steps = 0;
    brcmf_rx_quiesce(&a);
    assert(steps == 3);
    puts("PASS: BCDC admission lookup, unpublish/drain order and repeated close (host stubs)");
    return 0;
}
"""
with tempfile.TemporaryDirectory(prefix="brcmf-admission-") as tmp:
    path = Path(tmp)
    (path / "test.c").write_text(harness + functions + main)
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", str(path / "test.c"),
                    "-o", str(path / "test")], check=True)
    subprocess.run([str(path / "test")], check=True)

# Check essential call-site order in exact integrated source. These are
# text assertions, not an independent concurrency or locking test.
frame = core[core.index("void brcmf_rx_frame("):core.index("void brcmf_rx_event(")]
assert frame.index("atomic_inc(&ifp->rx_users)") < frame.index("skb->protocol = eth_type_trans")
assert frame.index("brcmf_netif_rx(ifp, skb)") < frame.index("atomic_dec_and_test")
remove = core[core.index("void brcmf_remove_interface("):core.index("static int brcmf_psm_watchdog_notify(")]
assert remove.index("brcmf_rx_quiesce(ifp)") < remove.index("brcmf_rxreorder_stop_if(ifp)") < remove.index("brcmf_proto_del_if(")
print("PASS: synchronous RX acquire/release and teardown call-site order (text checks)")
