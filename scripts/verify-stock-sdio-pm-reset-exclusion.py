#!/usr/bin/env python3
"""Reconstruct twenty pinned patches and test the incremental PM/reset admission guard."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
abi = runpy.run_path(str(ROOT / "scripts/verify-stock-twenty-patch-evidence.py"))
build = abi["build"]
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-vif-retirement.py"))
require, section, ordered, apply_checked = (prior[k] for k in
    ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-sdio-pm-reset-exclusion.patch"
SHA = "c7850d1ecd01d9015eb5eb9769b862e218407f0d69560e7a23ca277781e14cc6"
STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <errno.h>
#include <stdio.h>
#define WRITE_ONCE(x,v) ((x)=(v))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
struct work_struct { unsigned busy; };
struct brcmf_bus {
    bool removing, reset_ready, reset_pm_paused;
    int bus_reset_lock;
    struct work_struct bus_reset;
};
static unsigned resets, queued;
static void mutex_lock(int *m) { assert(!*m); *m=1; }
static void mutex_unlock(int *m) { assert(*m); *m=0; }
static unsigned work_busy(struct work_struct *w) { return w->busy; }
static void schedule_work(struct work_struct *w) { w->busy=1; queued++; }
static void brcmf_bus_reset(struct brcmf_bus *b) {
    assert(!b->bus_reset_lock && !b->reset_ready && !b->reset_pm_paused); resets++;
}
"""
TEST = r"""
int main(void) {
    struct brcmf_bus b = { .reset_ready=true };
    assert(brcmf_bus_pause_reset_work(&b)==0 && b.reset_pm_paused);
    brcmf_bus_schedule_reset(&b);
    brcmf_core_bus_reset(&b.bus_reset);
    assert(!queued && !resets && b.reset_ready);
    assert(brcmf_bus_pause_reset_work(&b)==-EBUSY);
    brcmf_bus_resume_reset_work(&b);
    brcmf_bus_schedule_reset(&b);
    assert(queued==1 && brcmf_bus_pause_reset_work(&b)==-EBUSY);
    b.bus_reset.busy=2;
    assert(brcmf_bus_pause_reset_work(&b)==-EBUSY);
    brcmf_core_bus_reset(&b.bus_reset);
    assert(resets==1 && !b.reset_ready);
    b.bus_reset.busy=0;
    assert(brcmf_bus_pause_reset_work(&b)==-EBUSY);
    b.reset_ready=true;
    assert(brcmf_bus_pause_reset_work(&b)==0);
    b.removing=true;
    brcmf_bus_resume_reset_work(&b);
    brcmf_bus_schedule_reset(&b);
    brcmf_core_bus_reset(&b.bus_reset);
    assert(queued==1 && resets==1 && b.removing);
    assert(brcmf_bus_pause_reset_work(&b)==-EBUSY);
    puts("PASS: PM first, queued/running reset first, not ready, duplicate pause, permanent close");
}
"""

def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="sdio-pm-reset-") as tmp:
        tree = Path(tmp) / "tree"
        _, changed, _ = build["prepare"](source, tree, build["sixteen"]["SOURCE_SHA256"])
        require(changed == abi["SOURCE_SHA256"], "twenty patch baseline differs")
        apply_checked(tree, PATCH, SHA, ["brcmfmac/bcmsdh.c", "brcmfmac/bus.h", "brcmfmac/core.c"])
        core = (tree / "brcmfmac/core.c").read_text()
        sdh = (tree / "brcmfmac/bcmsdh.c").read_text()
        suspend = section(sdh, "static int brcmf_ops_sdio_suspend(", "static int brcmf_ops_sdio_resume(")
        resume = section(sdh, "static int brcmf_ops_sdio_resume(", "static DEFINE_SIMPLE_DEV_PM_OPS")
        ordered(suspend, "brcmf_bus_pause_reset_work", "if (ret)", "return ret", "sdiodev = bus_if->bus_priv.sdio",
                "brcmf_sdiod_freezer_on", "brcmf_sdiod_remove", "thaw:", "disable_irq_wake",
                "brcmf_sdiod_freezer_off", "reopen:", "brcmf_bus_resume_reset_work")
        require("brcmf_bus_cancel_reset_work" not in suspend and "cancel_work_sync" not in suspend,
                "PM must not wait for reset work")
        ordered(resume, "READ_ONCE(bus_if->reset_pm_paused)", "sdiodev = bus_if->bus_priv.sdio",
                "brcmf_sdiod_probe", "brcmf_sdiod_freezer_off", "if (!ret)", "brcmf_bus_resume_reset_work")
        schedule = section(core, "static void brcmf_bus_schedule_reset(", "/* Close reset admission")
        pm = section(core, "int brcmf_bus_pause_reset_work(", "static void brcmf_core_bus_reset(")
        worker = section(core, "static void brcmf_core_bus_reset(", "void brcmf_bus_reset_init(")
        ordered(pm, "mutex_lock", "!bus_if->removing", "!bus_if->reset_pm_paused", "bus_if->reset_ready",
                "!work_busy", "WRITE_ONCE(bus_if->reset_pm_paused, true)", "mutex_unlock")
        unit = Path(tmp) / "pm.c"
        unit.write_text(STUB + schedule + pm + worker + TEST)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(unit), "-o", str(unit.with_suffix(""))], check=True)
        subprocess.run([str(unit.with_suffix(""))], check=True)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("SDIO_PM_RESET_EXCLUSION_SOURCE_HOST=PASS (admission and PM order only; work_busy advisory, MMC callback recursion and transport lifetime unresolved)")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")
