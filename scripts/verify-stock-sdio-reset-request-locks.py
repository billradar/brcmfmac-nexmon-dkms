#!/usr/bin/env python3
"""Pinned SDIO Reset request locks: extracted C control flow, not kernel lock proof."""
import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-terminal-state.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-sdio-reset-request-locks.patch"
SHA = "15417b0c8f0fba22ddc6aaa1c2fe8ab7c75567cdd8bc5da6fd1fc2546b5dd4f6"
MMC_HASHES = {
    "drivers/mmc/core/core.c": "0f92d89757d402cd23a2816c11559397bfefb01ba837c2891d1ea00f18917f5d",
    "drivers/mmc/core/sdio.c": "cfc4635e4ae8c5690535b3933a4fd5387d3fbe6256f575c8794b074248fbf8f6",
    "drivers/mmc/core/sdio_bus.c": "94612fa9fe14c1c78fefd741367fc240a0a4b03cdf3cece33531904e6392ca50",
    "drivers/base/dd.c": "fd27f4315a8c4a9a882b2aa68a66b38e06b285488617b95b4c01b9ba7e6bfec6",
}
STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stddef.h>
#define brcmf_dbg(...) ((void)0)
#define brcmf_err(...) ((void)0)
struct device { void *driver, *data; int busy, held; };
struct card { int sdio_funcs_probed; };
struct sdio_func { struct device dev; struct card *card; };
struct brcmf_sdio_dev { struct sdio_func *func1, *func2; bool reset_transport_removed; };
struct brcmf_bus { struct { struct brcmf_sdio_dev *sdio; } bus_priv; int bus_reset_lock; bool removing, reset_ready; };
static struct card card;
static struct sdio_func f1, f2;
static struct brcmf_sdio_dev sd;
static struct brcmf_bus bus;
static int host, reset_calls, remove_calls, irq_calls, result, drop_binding, drop_count;
static int atomic_read(int *v) { return *v; }
static void *dev_get_drvdata(struct device *d) { return d->data; }
static void mutex_lock(int *p) { assert(!*p); *p=1; }
static void mutex_unlock(int *p) { assert(*p); *p=0; }
static void brcmf_sdiod_intr_unregister(struct brcmf_sdio_dev *s) {
    assert(s==&sd && !host && !f1.dev.held && !f2.dev.held); irq_calls++;
}
static int brcmf_sdiod_remove(struct brcmf_sdio_dev *s) {
    assert(s==&sd && !host && !f1.dev.held && !f2.dev.held); remove_calls++;
    if (drop_binding) f2.dev.driver=NULL;
    if (drop_count) card.sdio_funcs_probed=1;
    return 0;
}
static void sdio_claim_host(struct sdio_func *f) { assert(f==&f1 && !host && !f1.dev.held && !f2.dev.held); host=1; }
static void sdio_release_host(struct sdio_func *f) { assert(f==&f1 && host && !f1.dev.held && !f2.dev.held); host=0; }
static int device_trylock(struct device *d) { assert(host && !d->held); if (d->busy) return 0; d->held=1; return 1; }
static void device_unlock(struct device *d) { assert(host && d->held); d->held=0; }
static int mmc_hw_reset(struct card *c) {
    assert(c==&card && host && f1.dev.held && f2.dev.held && sd.reset_transport_removed);
    assert(c->sdio_funcs_probed>1 && f1.dev.driver && f1.dev.driver==f2.dev.driver);
    reset_calls++; return result;
}
"""
TEST = r"""
static void init(void) {
    card=(struct card){2};
    f1=(struct sdio_func){{&card,&bus,0,0},&card};
    f2=f1;
    sd=(struct brcmf_sdio_dev){&f1,&f2,false};
    bus=(struct brcmf_bus){{&sd},0,false,false};
    host=reset_calls=remove_calls=irq_calls=drop_binding=drop_count=0;
    result=1;
}
static void check(int expected, int resets, int removals) {
    assert(brcmf_sdio_bus_reset(&f1.dev)==expected);
    assert(reset_calls==resets && remove_calls==removals && irq_calls==removals);
    assert(!host && !f1.dev.held && !f2.dev.held && !bus.bus_reset_lock);
}
int main(void) {
    init(); card.sdio_funcs_probed=1; check(-EOPNOTSUPP,0,0); assert(bus.reset_ready);
    init(); f1.dev.busy=1; check(-EBUSY,0,1); assert(sd.reset_transport_removed && !bus.reset_ready);
    init(); f2.dev.busy=1; check(-EBUSY,0,1);
    init(); drop_binding=1; check(-ENODEV,0,1);
    init(); drop_count=1; check(-ENODEV,0,1);
    init(); f2.dev.data=NULL; check(-ENODEV,0,1);
    init(); f2.dev.driver=&sd; check(-ENODEV,0,1);
    init(); check(1,1,1);
    init(); result=0; check(-EIO,1,1);
    init(); result=-EIO; check(-EIO,1,1);
    return 0;
}
"""


def check_mmc(source):
    for rel, expected in MMC_HASHES.items():
        p = source / rel
        require(p.is_file() and not p.is_symlink() and
                hashlib.sha256(p.read_bytes()).hexdigest() == expected, "MMC source mismatch: " + rel)
    runpy.run_path(str(ROOT / "scripts/audit-stock-mmc-reset-lock-path.py"))["audit"](source)
    print("MMC_SOURCE_PINS=PASS")


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="sdio-reset-request-locks-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/sdio.c"])
        data = (tree / "brcmfmac/sdio.c").read_text()
        reset = section(data, "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(")
        ordered(reset, "brcmf_sdiod_remove(sdiodev)", "reset_transport_removed = true",
                "sdio_claim_host(func)", "ret = -EBUSY", "device_trylock(f1)", "goto release_host",
                "device_trylock(f2)", "goto unlock_f1", "f1->driver != f2->driver",
                "dev_get_drvdata(f1) != bus_if", "dev_get_drvdata(f2) != bus_if",
                "atomic_read(&func->card->sdio_funcs_probed) <= 1", "goto unlock_f2",
                "ret = mmc_hw_reset(func->card)", "unlock_f2:", "device_unlock(f2)",
                "unlock_f1:", "device_unlock(f1)", "release_host:", "sdio_release_host(func)")
        require("device_lock(" not in reset, "blocking device lock")
        cfile = Path(tmp) / "test.c"
        binary = Path(tmp) / "test"
        cfile.write_text(STUB + reset + TEST)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(cfile), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("SDIO_RESET_REQUEST_LOCKS_SOURCE_HOST=PASS (extracted control flow; no kernel lock/lifetime proof)")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("--mmc-source", type=Path)
    a = p.parse_args()
    try:
        if a.mmc_source:
            check_mmc(a.mmc_source.resolve())
        else:
            print("MMC_SOURCE_PINS=NOT_RUN")
        verify(a.source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")
