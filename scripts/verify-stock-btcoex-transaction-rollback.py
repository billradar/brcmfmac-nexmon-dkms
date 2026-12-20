#!/usr/bin/env python3
"""Check BTCOEX transaction rollback and early stop; no kernel lock proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-netdev-borrow.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-btcoex-transaction-rollback.patch"
SHA = "11a0ebee1c3561790ecf072207026dbc0a812b9d535ccd31ca494f5076e8d392"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <string.h>
typedef uint32_t u32;
typedef uint16_t u16;
#define brcmf_dbg(...) ((void)0)
#define brcmf_err(...) ((void)0)
#define GFP_KERNEL 0
#define WRITE_ONCE(x,v) ((x)=(v))
#define msecs_to_jiffies(x) (x)
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
struct brcmf_if { int dummy; };
struct brcmf_pub { struct brcmf_if *ifp; };
struct brcmf_cfg80211_info { struct brcmf_pub *pub; };
struct brcmf_cfg80211_vif { struct brcmf_if *ifp; int wdev; };
struct mutex { int held; };
struct work_struct { int queued; };
struct timer_list { unsigned long expires; bool active; };
typedef int refcount_t;
struct completion { int unused; };
static unsigned long jiffies=100;
static int writes, fail_write, fail_rollback, notifications;
static u32 regs[80], orig[80];
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held=1; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held=0; }
static void schedule_work(struct work_struct *w) { w->queued=1; }
static void timer_delete_sync(struct timer_list *t) { t->active=false; }
static void mod_timer(struct timer_list *t,unsigned long expires) { t->expires=expires; t->active=true; }
static void cfg80211_crit_proto_stopped(int *wdev,int gfp) { (void)wdev; (void)gfp; notifications++; }
static struct brcmf_if *brcmf_get_ifp(struct brcmf_pub *p,int idx) { assert(idx==0); return p->ifp; }
static int brcmf_btcoex_params_read(struct brcmf_if *ifp,u32 r,u32 *v) { assert(ifp && r<80); *v=regs[r]; return 0; }
static int brcmf_btcoex_params_write(struct brcmf_if *ifp,u32 r,u32 v) {
    assert(ifp && r<80);
    writes++;
    if (writes==fail_write || writes==fail_rollback) return -EIO;
    regs[r]=v; return 0;
}
"""
TEST = r"""
static struct brcmf_if ifp;
static struct brcmf_pub pub={&ifp};
static struct brcmf_cfg80211_info cfg={&pub};
static struct brcmf_cfg80211_vif vif={&ifp,0};
static struct brcmf_btcoex_info bt;
static void init(void) {
    memset(&bt,0,sizeof(bt));
    bt.vif=&vif; bt.cfg=&cfg; bt.timeout=5000;
    for (u32 i=0;i<80;i++) orig[i]=regs[i]=1000+i;
    writes=fail_write=fail_rollback=notifications=0;
}
static void run(void) {
    bt.work.queued=0; brcmf_btcoex_handler(&bt.work);
    assert(!bt.admission_lock.held);
}
static void restored(void) { assert(!memcmp(regs,orig,sizeof(regs))); }
int main(void) {
    for (int i=1;i<=3;i++) {
        init(); fail_write=i;
        assert(brcmf_btcoex_dhcp_start(&bt)==-EIO);
        assert(!bt.closing && !bt.saved_regs_part1 && !bt.work.queued);
        assert(bt.bt_state==BRCMF_BT_DHCP_IDLE);
        restored();
    }
    init(); fail_write=2; fail_rollback=3;
    assert(brcmf_btcoex_dhcp_start(&bt)==-EIO);
    assert(bt.closing && bt.saved_regs_part1 && !bt.work.queued && writes==5);
    init(); assert(!brcmf_btcoex_dhcp_start(&bt));
    brcmf_btcoex_dhcp_end(&bt);
    assert(bt.work.queued && bt.dhcp_done && !bt.timer_on);
    run();
    assert(!bt.vif && bt.bt_state==BRCMF_BT_DHCP_IDLE && notifications==1);
    assert(!bt.timer.active && !bt.saved_regs_part1 && !bt.saved_regs_part2);
    restored(); run(); assert(notifications==1);
    for (int i=1;i<=5;i++) {
        init(); assert(!brcmf_btcoex_dhcp_start(&bt)); run();
        assert(bt.bt_state==BRCMF_BT_DHCP_OPPR_WIN && bt.timer.active);
        fail_write=writes+i;
        run();
        assert(!bt.vif && !bt.closing && !bt.timer_on && !bt.saved_regs_part2);
        assert(bt.bt_state==BRCMF_BT_DHCP_IDLE && notifications==1);
        restored();
    }
    init(); assert(!brcmf_btcoex_dhcp_start(&bt)); run();
    fail_write=writes+2; fail_rollback=writes+3;
    run();
    assert(bt.closing && bt.saved_regs_part2 && !bt.vif && notifications==1);
    assert(!bt.timer_on && bt.bt_state==BRCMF_BT_DHCP_IDLE);
    init(); assert(!brcmf_btcoex_dhcp_start(&bt)); run(); run();
    assert(bt.bt_state==BRCMF_BT_DHCP_FLAG_FORCE_TIMEOUT && bt.saved_regs_part2);
    int w=writes; assert(brcmf_btcoex_boost_wifi(&bt,true) && writes==w);
    run(); restored(); assert(notifications==1 && !bt.vif);
    init(); bt.timeout=1000; assert(!brcmf_btcoex_dhcp_start(&bt)); run();
    assert(bt.bt_state==BRCMF_BT_DHCP_FLAG_FORCE_TIMEOUT && bt.timer.expires==jiffies+1000);
    assert(!bt.saved_regs_part2);
    run(); restored(); assert(notifications==1);
    return 0;
}
"""


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="btcoex-transaction-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/btcoex.c"])
        bt = (tree / "brcmfmac/btcoex.c").read_text()
        defs = section(bt,"/* T1 start SCO/eSCO", "/**\n * brcmf_btcoex_params_write()")
        boost = section(bt,"static bool brcmf_btcoex_boost_wifi(", "/**\n * brcmf_btcoex_is_sco_active()")
        save_restore = section(bt,"static bool btcmf_btcoex_save_part1(", "/*\n * brcmf_btcoex_timerfunc()")
        worker = section(bt,"static void brcmf_btcoex_handler(", "/* No caller RTNL/wiphy locks")
        start_end = section(bt,"static int brcmf_btcoex_dhcp_start(", "/*\n * brcmf_btcoex_set_mode")
        ordered(worker,"mutex_lock(&btci->admission_lock)","case BRCMF_BT_DHCP_START:","if (btci->dhcp_done)","goto idle","if (!brcmf_btcoex_boost_wifi(btci, true))","goto idle","idle:","brcmf_btcoex_boost_wifi(btci, false)","brcmf_btcoex_restore_part1","cfg80211_crit_proto_stopped","btci->vif = NULL","mutex_unlock")
        ordered(start_end,"btcmf_btcoex_save_part1","if (brcmf_btcoex_params_write","brcmf_btcoex_restore_part1","closing, true","return -EIO","BRCMF_BT_DHCP_START","schedule_work","static void brcmf_btcoex_dhcp_end","dhcp_done = true","timer_delete_sync","schedule_work")
        require("brcmf_btcoex_restore_part1" not in start_end.split("static void brcmf_btcoex_dhcp_end(",1)[1],"stop must not independently restore")
        cfile=Path(tmp)/"test.c"
        binary=Path(tmp)/"test"
        cfile.write_text(STUB+defs+boost+save_restore+worker+start_end+TEST)
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
        if verified_tree is not None:
            shutil.copytree(tree,verified_tree)
        print("BTCOEX_TRANSACTION_ROLLBACK_SOURCE_HOST=PASS (override failures, rollback, early stop and short timeout; cfg/vif lifetime, firmware and callback lock order unresolved)")
        print("FORTY_PATCH_SOURCE=PASS (pinned source reconstruction and host/text checks only)")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    try:
        verify(parser.parse_args().source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")
