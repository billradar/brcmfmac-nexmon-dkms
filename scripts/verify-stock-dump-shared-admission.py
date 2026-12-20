#!/usr/bin/env python3
"""Pinned dump producer admission and extracted C tests; no kernel lifetime proof."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-reset-request-locks.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-dump-shared-admission.patch"
SHA = "ca1b133c0196357819c357d85f736faffeaf2453f5935115c7682f45c10ff60b"
STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <errno.h>
#define brcmf_dbg(...) ((void)0)
struct device { int tag; };
struct brcmf_bus {
    struct device *dev, *reset_dump_alias;
    int bus_reset_lock, reset_dump_done;
    bool reset_ready, removing, reset_pm_paused, reset_dumping, reset_deferred;
};
static struct device f1, f2, foreign;
static struct brcmf_bus bus, stale;
static struct brcmf_bus *brcmf_dump_registry;
static int brcmf_dump_registry_lock, calls, scheduled, result, nested;
static const void *want_data;
static size_t want_len;
#define list_for_each_entry(p,h,m) for ((p)=*(h); (p); (p)=NULL)
static void mutex_lock(int *m) { assert(!*m); *m=1; }
static void mutex_unlock(int *m) { assert(*m); *m=0; }
static void reinit_completion(int *p) { *p=0; }
static void complete_all(int *p) { *p=1; }
static bool brcmf_bus_reset_admitted(struct brcmf_bus *b) {
    return b->reset_ready && !b->removing && !b->reset_pm_paused;
}
static void brcmf_bus_schedule_reset_locked(struct brcmf_bus *b) {
    assert(b->bus_reset_lock && !b->reset_dumping);
    if (brcmf_bus_reset_admitted(b)) scheduled++;
}
static int brcmf_bus_coredump(struct device *, struct brcmf_bus *, bool, const void *, size_t);
static int brcmf_debug_create_memdump(struct brcmf_bus *b, const void *data, size_t len) {
    assert(b==&bus && b->reset_dumping && !b->bus_reset_lock && !brcmf_dump_registry_lock);
    assert(data==want_data && len==want_len);
    calls++;
    if (nested==1) assert(brcmf_bus_coredump(&f2,NULL,true,NULL,0)==-EBUSY);
    if (nested==2) { b->removing=true; brcmf_dump_registry=NULL; }
    return result;
}
"""
TEST = r"""
static void init(void) {
    bus=(struct brcmf_bus){ .dev=&f1, .reset_dump_alias=&f2, .reset_ready=true, .reset_dump_done=1 };
    stale=bus;
    brcmf_dump_registry=&bus;
    brcmf_dump_registry_lock=calls=scheduled=result=nested=0;
    want_data=NULL; want_len=0;
}
static void check(struct device *d, struct brcmf_bus *b, bool crash, int err, int n, int reset) {
    assert(brcmf_bus_coredump(d,b,crash,want_data,want_len)==err);
    assert(calls==n && scheduled==reset);
    assert(!bus.bus_reset_lock && !brcmf_dump_registry_lock);
}
int main(void) {
    const char data[]="watchdog";
    init(); check(&f1,NULL,false,0,1,0); assert(bus.reset_dump_done && !bus.reset_dumping);
    init(); check(&f2,NULL,false,0,1,0);
    init(); check(&foreign,NULL,false,-ENODEV,0,0);
    init(); check(NULL,NULL,false,-ENODEV,0,0);
    init(); check(&f1,&stale,false,-ENODEV,0,0);
    init(); brcmf_dump_registry=NULL; check(&f1,&bus,false,-ENODEV,0,0);
    init(); bus.reset_pm_paused=true; check(&f1,NULL,false,-ESHUTDOWN,0,0);
    init(); bus.reset_ready=false; check(&f2,NULL,true,-ESHUTDOWN,0,0);
    init(); bus.reset_dumping=true; check(&f1,NULL,false,-EBUSY,0,0); assert(!bus.reset_deferred);
    init(); want_data=data; want_len=sizeof(data); check(&f1,&bus,false,0,1,0);
    init(); result=-EIO; check(&f1,NULL,true,-EIO,1,1); assert(bus.reset_dump_done);
    init(); nested=1; check(&f1,&bus,false,0,1,1); assert(!bus.reset_deferred);
    init(); nested=2; check(&f1,NULL,true,0,1,0); assert(bus.reset_dump_done);
    return 0;
}
"""


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="dump-shared-admission-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/bus.h", "brcmfmac/bcmsdh.c", "brcmfmac/core.c"])
        core = (tree / "brcmfmac/core.c").read_text()
        sd = (tree / "brcmfmac/bcmsdh.c").read_text()
        ordered(sd, "sdiodev->dev = &sdiodev->func1->dev;", "bus_if->reset_dump_alias = &func->dev;", "err = brcmf_sdiod_probe(sdiodev)")
        watchdog = section(core, "static int brcmf_psm_watchdog_notify(", "#ifdef CONFIG_INET")
        ordered(watchdog, "brcmf_bus_coredump(drvr->bus_if->dev, drvr->bus_if, false,", "data, evtmsg->datalen)", "return err")
        require(core.count("brcmf_debug_create_memdump(")==1, "dump producer bypasses shared admission")
        fn = section(core, "/* Registry membership pins acquisition", "void brcmf_dev_coredump(")
        ordered(fn, "mutex_lock(&brcmf_dump_registry_lock)", "bus_if->reset_dump_alias == dev",
                "expected_bus == bus_if", "mutex_lock(&bus_if->bus_reset_lock)",
                "brcmf_bus_reset_admitted", "reset_dumping = true", "mutex_unlock(&bus_if->bus_reset_lock)",
                "mutex_unlock(&brcmf_dump_registry_lock)", "brcmf_debug_create_memdump(bus_if, data, len)",
                "mutex_lock(&bus_if->bus_reset_lock)", "reset_dumping = false", "complete_all", "mutex_unlock")
        cfile = Path(tmp) / "test.c"
        binary = Path(tmp) / "test"
        cfile.write_text(STUB + fn + TEST)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(cfile), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("DUMP_SHARED_ADMISSION_SOURCE_HOST=PASS (watchdog and alias admission only; ifp/device/transport lifetime unresolved)")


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
