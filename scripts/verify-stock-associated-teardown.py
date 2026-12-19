#!/usr/bin/env python3
"""Offline, pinned eight-patch teardown source and callback host regression."""
import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
EXTRA = {
    "stock-regulatory-lifetime.patch": "b5bdda279f8471ae4fa52fc70c7c6f4fe4f0359b29f4b1a1e21bd6a582fbd7b9",
    "stock-cfg80211-unwind.patch": "1de7c0bd8fe22c207cf16ceca8c718bf273e7f778b76f1b7712ed3932219fdd9",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def section(text, begin, end):
    i = text.index(begin)
    return text[i:text.index(end, i + len(begin))]


def ordered(text, *items):
    pos = -1
    for item in items:
        pos = text.index(item, pos + 1)


STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <errno.h>
#include <sched.h>
typedef int32_t s32;
#define BRCMF_BUS_UP 1
#define READ_ONCE(x) (x)
#define bphy_err(...) ((void)0)
#define brcmf_dbg(...) ((void)0)
#define pr_debug(...) ((void)0)
struct brcmf_bus { int state; };
struct brcmf_cfg80211_info { int unused; };
struct brcmf_pub;
struct brcmf_if { struct brcmf_pub *drvr; };
struct brcmf_pub {
    pthread_mutex_t reg_lock;
    bool reg_closed;
    struct brcmf_cfg80211_info *config;
    struct brcmf_if *ifp;
    struct brcmf_bus *bus_if;
};
struct wiphy { struct brcmf_pub *priv; };
struct regulatory_request { char alpha2[2]; int initiator; };
struct brcmf_fil_country_le { char country_abbrev[2]; };
char saved_ccode[2];
static int gets, sets, refreshes, get_err, set_err, translate_err;
static char country[2] = {'0','0'};
static char applied_country[2];
static atomic_bool pause_refresh, refresh_entered, release_refresh, close_started, close_done;
static struct brcmf_pub *wiphy_priv(struct wiphy *w) { return w->priv; }
static void mutex_lock(pthread_mutex_t *m) { assert(!pthread_mutex_lock(m)); }
static void mutex_unlock(pthread_mutex_t *m) { assert(!pthread_mutex_unlock(m)); }
static void held(struct brcmf_pub *d) { assert(pthread_mutex_trylock(&d->reg_lock)==EBUSY); }
static struct brcmf_if *brcmf_get_ifp(struct brcmf_pub *d, int idx) {
    assert(idx==0); held(d); return d->ifp;
}
static s32 brcmf_fil_iovar_data_get(struct brcmf_if *p, const char *n, void *data, size_t len) {
    assert(p && !strcmp(n,"country") && len==sizeof(struct brcmf_fil_country_le));
    held(p->drvr); gets++; memcpy(data,country,2); return get_err;
}
static s32 brcmf_translate_country_code(struct brcmf_pub *d, char *a, struct brcmf_fil_country_le *r) {
    held(d); memcpy(r->country_abbrev,a,2); return translate_err;
}
static s32 brcmf_fil_iovar_data_set(struct brcmf_if *p, const char *n, void *data, size_t len) {
    assert(p && !strcmp(n,"country") && len==sizeof(struct brcmf_fil_country_le));
    held(p->drvr); sets++; memcpy(applied_country,data,2); return set_err;
}
static struct brcmf_pub drvr;
static int brcmf_setup_wiphybands(struct brcmf_cfg80211_info *c) {
    assert(c==drvr.config); held(&drvr); refreshes++;
    if (atomic_load(&pause_refresh)) {
        atomic_store(&refresh_entered,true);
        while (!atomic_load(&release_refresh)) sched_yield();
    }
    return 0;
}
"""

MAIN = r"""
static struct brcmf_cfg80211_info cfg;
static struct brcmf_bus bus = { BRCMF_BUS_UP };
static struct brcmf_if ifp = { &drvr };
static struct wiphy wiphy = { &drvr };
static struct regulatory_request req = {{'U','S'},0};
static void unlocked(void) {
    assert(!pthread_mutex_trylock(&drvr.reg_lock));
    mutex_unlock(&drvr.reg_lock);
}
static void call(void) { brcmf_cfg80211_reg_notifier(&wiphy,&req); unlocked(); }
static void *reader(void *unused) {
    (void)unused; brcmf_cfg80211_reg_notifier(&wiphy,&req); return NULL;
}
static void *closer(void *unused) {
    (void)unused; atomic_store(&close_started,true);
    brcmf_reg_close(&drvr);
    drvr.ifp=NULL; drvr.config=NULL;
    atomic_store(&close_done,true); return NULL;
}
int main(void) {
    assert(!pthread_mutex_init(&drvr.reg_lock,NULL));
    drvr.config=&cfg; drvr.ifp=&ifp; drvr.bus_if=&bus;
    call(); assert(gets==1 && sets==1 && refreshes==1 && !memcmp(applied_country,"US",2));
    drvr.ifp=NULL; call(); drvr.ifp=&ifp;
    drvr.config=NULL; call(); drvr.config=&cfg;
    bus.state=0; call(); bus.state=BRCMF_BUS_UP;
    assert(gets==1 && sets==1 && refreshes==1);
    get_err=-1; call(); get_err=0;
    translate_err=-1; call(); translate_err=0;
    req.alpha2[0]='?'; call(); req.alpha2[0]='U';
    set_err=-1; call(); set_err=0;
    assert(gets==5 && sets==2 && refreshes==1);
    memcpy(req.alpha2,"00",2); call();
    memcpy(saved_ccode,"CA",2); call();
    assert(sets==3 && refreshes==2 && !memcmp(applied_country,"CA",2));
    memcpy(country,"US",2); call(); assert(sets==3 && refreshes==2);
    memcpy(req.alpha2,"US",2);
    puts("PASS: normal regulatory policy, missing cfg/ifp, bus-down and error exits");
    pthread_t a,b;
    atomic_store(&pause_refresh,true);
    assert(!pthread_create(&a,NULL,reader,NULL));
    while (!atomic_load(&refresh_entered)) sched_yield();
    assert(!pthread_create(&b,NULL,closer,NULL));
    while (!atomic_load(&close_started)) sched_yield();
    assert(pthread_mutex_trylock(&drvr.reg_lock)==EBUSY);
    assert(!atomic_load(&close_done));
    atomic_store(&release_refresh,true);
    assert(!pthread_join(a,NULL)); assert(!pthread_join(b,NULL));
    assert(atomic_load(&close_done) && drvr.reg_closed && !drvr.ifp && !drvr.config);
    call(); assert(refreshes==3 && sets==4);
    brcmf_reg_close(&drvr); unlocked();
    puts("PASS: in-flight band refresh excludes teardown; late callback and repeated close safe");
    assert(!pthread_mutex_destroy(&drvr.reg_lock)); return 0;
}
"""


def verify(source, *, verified_tree=None):
    base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
    files = base["checked_files"](source)
    with tempfile.TemporaryDirectory(prefix="stock-associated-teardown-",
                                     dir=verified_tree.parent if verified_tree is not None else None) as tmp:
        tree = Path(tmp) / "source"
        tree.mkdir()
        for rel, digest in files.items():
            dst = tree / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / rel, dst)
            require(base["sha"](dst) == digest, "source copy mismatch")
        applied, changed = base["prepare_stack"](tree, source, files, full=True)
        require(len(applied) == 6, "unexpected historical stack")
        for name, digest in EXTRA.items():
            data = (ROOT / "patches" / name).read_bytes()
            require(hashlib.sha256(data).hexdigest() == digest, "patch mismatch " + name)
            for options in (["--check"], []):
                subprocess.run(["git", "apply", *options, "--whitespace=error", "-"],
                               cwd=tree, input=data, check=True)
        changed = {str(rel) for rel, digest in files.items() if base["sha"](tree / rel) != digest}
        require(changed == base["FULL_FILES"] | {"brcmfmac/core.h"}, "unexpected source changes")
        require({p.relative_to(tree) for p in tree.rglob("*") if p.is_file()} == set(files),
                "unexpected extra source files")
        core = (tree / "brcmfmac/core.c").read_text()
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        close = section(core, "void brcmf_reg_close(", "/* Interface writers")
        notifier = section(cfg, "static void brcmf_cfg80211_reg_notifier(", "static void brcmf_free_wiphy")
        ordered(notifier, "mutex_lock(&drvr->reg_lock)", "if (drvr->reg_closed)", "cfg = drvr->config",
                "ifp = brcmf_get_ifp", "if (!cfg || !ifp", "brcmf_fil_iovar_data_get",
                "brcmf_setup_wiphybands(cfg)", "out:", "mutex_unlock(&drvr->reg_lock)")
        require("return;" not in notifier and "rcu_read_lock" not in notifier, "notifier exit/locking")
        ordered(close, "mutex_lock", "reg_closed = true", "mutex_unlock")
        unpublish = section(core, "static bool brcmf_rx_unpublish_if(", "void brcmf_configure_arp_nd_offload")
        ordered(unpublish, "if (!bss)", "brcmf_reg_close", "WRITE_ONCE(drvr->if2bss",
                "WRITE_ONCE(drvr->iflist", "synchronize_rcu")
        remove = section(core, "void brcmf_remove_interface(", "static int brcmf_psm_watchdog_notify")
        ordered(remove, "if (!ifp->bsscfgidx)", "brcmf_reg_close", "brcmf_proto_del_if", "brcmf_del_if")
        detach = section(core, "void brcmf_detach(", "void brcmf_free(")
        ordered(detach, "brcmf_reg_close", "brcmf_bus_change_state", "brcmf_remove_interface")
        alloc = section(core, "int brcmf_alloc(", "int brcmf_attach(")
        ordered(alloc, "mutex_init(&drvr->reg_lock)", "reg_closed = false", "drvr->bus_if->drvr")
        unwind = section(cfg, "wiphy_unreg_out:", "void brcmf_cfg80211_detach(")
        ordered(unwind, "brcmf_reg_close", "wiphy_unregister", "priv_out:", "brcmf_reg_close",
                "wl_deinit_priv", "wiphy_out:", "drvr->config = NULL", "kfree(cfg)")
        final = cfg[cfg.index("void brcmf_cfg80211_detach("):]
        ordered(final, "brcmf_reg_close", "wiphy_unregister", "wl_deinit_priv", "cfg->pub->config = NULL", "kfree(cfg)")
        priv = section(cfg, "static void wl_deinit_priv(", "static void init_vif_event")
        ordered(priv, "timer_shutdown_sync", "cancel_work_sync", "brcmf_abort_scanning", "brcmf_deinit_priv_mem")
        print("PASS: close before unpublication, protocol detach and cfg unwind; timer before work drain", flush=True)
        c = Path(tmp) / "test.c"
        c.write_text(STUB + close + notifier + MAIN)
        binary = Path(tmp) / "test"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", str(c), "-o", str(binary)],
                       check=True, timeout=30)
        subprocess.run([str(binary)], check=True, timeout=15)
        # Compile caller receives the same checked tree, never the user's source.
        result = {"patches": dict(applied, **EXTRA),
                  "changed_source_sha256": {str(rel): base["sha"](tree / rel)
                                            for rel in files if str(rel) in changed}}
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
            require(all(base["sha"](verified_tree / rel) == base["sha"](tree / rel)
                        for rel in files), "verified tree copy mismatch")
    print("ASSOCIATED_TEARDOWN_SOURCE=PASS (eight pinned patches; host stubs and source checks only)")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    args = p.parse_args()
    try:
        verify(args.source.resolve())
    finally:
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    main()
