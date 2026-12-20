#!/usr/bin/env python3
"""Verify P2P delete event admission on the pinned forty-patch predecessor.

Only no-op/unsupported admission is changed. No claim of P2P lifetime,
IF_DEL late-event race, protocol-resource lifetime, or kernel lock proof.
"""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-transaction-rollback.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-p2p-delete-arm-admission.patch"
SHA = "bdfc58bb811fa86eea0e8a6c1ebacdbb99732f9e3f103f70cf1b986d1891727f"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <errno.h>
#include <string.h>
#ifndef ENOTSUPP
#define ENOTSUPP 524
#endif
#define brcmf_dbg(...) ((void)0)
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define BRCMF_P2P_DISABLE_TIMEOUT 100
#define BRCMF_VIF_EVENT_TIMEOUT 200
#define BRCMF_VIF_STATUS_DISCONNECTING 0
#define BRCMF_P2P_STATUS_GO_NEG_PHASE 0
#define BRCMF_E_IF_DEL 2
enum nl80211_iftype { NL80211_IFTYPE_STATION, NL80211_IFTYPE_P2P_CLIENT,
                     NL80211_IFTYPE_P2P_GO, NL80211_IFTYPE_P2P_DEVICE };
enum { P2PAPI_BSSCFG_DEVICE, P2PAPI_BSSCFG_CONNECTION, P2PAPI_BSSCFG_CONNECTION2 };
struct wireless_dev { enum nl80211_iftype iftype; };
struct brcmf_if { int unused; };
struct brcmf_cfg80211_vif { struct wireless_dev wdev; struct brcmf_if *ifp; unsigned long sme_state; };
struct brcmf_p2p_info { struct { struct brcmf_cfg80211_vif *vif; } bss_idx[3]; unsigned long status; };
struct brcmf_cfg80211_info { struct brcmf_p2p_info p2p; int vif_disabled; };
struct wiphy { struct brcmf_cfg80211_info *cfg; };
static struct brcmf_cfg80211_vif *armed, *expected;
static int arms, disarms, releases, waits, disable_waits, removals, cancels, deinit;
static int disable_result, release_result, event_result;
static struct brcmf_cfg80211_info *wiphy_to_cfg(struct wiphy *w) { return w->cfg; }
static bool test_bit(int bit, unsigned long *v) { return !!(*v & (1UL<<bit)); }
static void clear_bit(int bit, unsigned long *v) { *v &= ~(1UL<<bit); }
static void brcmf_cfg80211_arm_vif_event(struct brcmf_cfg80211_info *c, struct brcmf_cfg80211_vif *v) {
    (void)c;
    if (v) { assert(v==expected && !armed); arms++; }
    else { assert(armed==expected && removals==1); disarms++; }
    armed=v;
}
static int brcmf_p2p_disable_p2p_if(struct brcmf_cfg80211_vif *v) { assert(armed==v); return disable_result; }
static void brcmf_p2p_cancel_remain_on_channel(struct brcmf_if *i) { assert(armed==expected && i==expected->ifp); cancels++; }
static void brcmf_p2p_deinit_discovery(struct brcmf_p2p_info *p) { (void)p; assert(armed==expected); deinit++; }
static int wait_for_completion_timeout(int *c,int timeout) { (void)c; assert(armed==expected && timeout==100); disable_waits++; return 1; }
static void brcmf_vif_clear_mgmt_ies(struct brcmf_cfg80211_vif *v) { assert(armed==v); }
static int brcmf_p2p_release_p2p_if(struct brcmf_cfg80211_vif *v) { assert(armed==v); releases++; return release_result; }
static int brcmf_cfg80211_wait_vif_event(struct brcmf_cfg80211_info *c,int action,int timeout) {
    (void)c; assert(armed==expected && action==BRCMF_E_IF_DEL && timeout==200); waits++; return event_result;
}
static void brcmf_remove_interface(struct brcmf_if *i,bool locked) { assert(armed==expected && i==expected->ifp && locked); removals++; }
"""
TEST = r"""
static struct brcmf_cfg80211_info cfg;
static struct wiphy w={&cfg};
static struct brcmf_if ifp;
static struct brcmf_cfg80211_vif vif, other;
static void init(enum nl80211_iftype type) {
    memset(&cfg,0,sizeof(cfg)); memset(&vif,0,sizeof(vif));
    vif.wdev.iftype=type; vif.ifp=&ifp; expected=&vif; armed=NULL;
    arms=disarms=releases=waits=disable_waits=removals=cancels=deinit=0;
    disable_result=release_result=0; event_result=1;
    cfg.p2p.status=1;
}
static int run(void) { return brcmf_p2p_del_vif(&w,&vif.wdev); }
static void inactive(void) {
    assert(!arms && !disarms && !releases && !waits && !disable_waits &&
           !removals && !cancels && !deinit && cfg.p2p.status==1);
}
static void done(void) { assert(arms==1 && disarms==1 && removals==1 && !armed && !cfg.p2p.status); }
int main(void) {
    init(NL80211_IFTYPE_STATION); assert(run()==-ENOTSUPP); inactive(); assert(!armed);
    init(NL80211_IFTYPE_P2P_DEVICE); assert(run()==0); inactive(); assert(!armed);
    /* No-op and unsupported requests must not overwrite someone else's arm. */
    init(NL80211_IFTYPE_STATION); armed=&other; assert(run()==-ENOTSUPP); inactive(); assert(armed==&other);
    init(NL80211_IFTYPE_P2P_DEVICE); armed=&other; assert(run()==0); inactive(); assert(armed==&other);
    init(NL80211_IFTYPE_P2P_CLIENT); vif.sme_state=1;
    cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif=&vif;
    assert(run()==0); done(); assert(releases==1 && waits==1 && disable_waits==1);
    assert(!cfg.p2p.bss_idx[P2PAPI_BSSCFG_CONNECTION].vif);
    init(NL80211_IFTYPE_P2P_GO); assert(run()==0); done(); assert(releases==1 && waits==1 && disable_waits==1);
    init(NL80211_IFTYPE_P2P_GO); disable_result=-EIO; release_result=-EIO;
    assert(run()==-EIO); done(); assert(releases==1 && !waits && !disable_waits);
    init(NL80211_IFTYPE_P2P_CLIENT); event_result=0; assert(run()==-EIO); done(); assert(waits==1);
    init(NL80211_IFTYPE_P2P_DEVICE); cfg.p2p.bss_idx[P2PAPI_BSSCFG_DEVICE].vif=&vif;
    assert(run()==0); done(); assert(cancels==1 && deinit==1 && waits==1 && !releases);
    init(NL80211_IFTYPE_P2P_DEVICE); cfg.p2p.bss_idx[P2PAPI_BSSCFG_DEVICE].vif=&vif;
    event_result=0; assert(run()==-EIO); done(); assert(cancels==1 && deinit==1 && waits==1);
    return 0;
}
"""

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="p2p-delete-arm-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/p2p.c"])
        data = (tree / "brcmfmac/p2p.c").read_text()
        fn = section(data, "int brcmf_p2p_del_vif(", "void brcmf_p2p_ifp_removed(")
        ordered(fn, "switch (iftype)", "case NL80211_IFTYPE_P2P_CLIENT:",
                "brcmf_cfg80211_arm_vif_event(cfg, vif)", "case NL80211_IFTYPE_P2P_GO:",
                "brcmf_cfg80211_arm_vif_event(cfg, vif)", "brcmf_p2p_disable_p2p_if",
                "case NL80211_IFTYPE_P2P_DEVICE:", "return 0;",
                "brcmf_cfg80211_arm_vif_event(cfg, vif)", "brcmf_p2p_cancel_remain_on_channel",
                "default:", "return -ENOTSUPP;", "brcmf_cfg80211_wait_vif_event",
                "brcmf_remove_interface(vif->ifp, true)", "brcmf_cfg80211_arm_vif_event(cfg, NULL)")
        require(fn.count("brcmf_cfg80211_arm_vif_event(cfg, vif)") == 3 and
                fn.count("brcmf_cfg80211_arm_vif_event(cfg, NULL)") == 1,
                "unexpected arm/disarm count")
        cfile, binary = Path(tmp)/"test.c", Path(tmp)/"test"
        cfile.write_text(STUB+fn+TEST)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(cfile), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("P2P_DELETE_ARM_ADMISSION_SOURCE_HOST=PASS (no-op/unsupported paths do not arm; active success/error/timeout keep previous ordering)")
        print("OPEN=FWEH_NON_NETDEV_P2P (non-netdev lifetime and late IF_DEL ownership not resolved)")
        print("FORTY_ONE_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        for gate in ("ASYNC_TEARDOWN", "TARGET_COMPILE", "RUNTIME_PREPARATION", "RUNTIME_TRIAL", "INSTALL_GATE"):
            print(gate + ("=NOT_RUN" if gate == "TARGET_COMPILE" else "=BLOCKED"))
