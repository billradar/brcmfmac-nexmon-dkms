#!/usr/bin/env python3
"""Test the incremental SDIO reset outcome / completed-teardown guard.

Target MMC contract (owner-provided 6.18.67 source excerpt): >1 probed
functions schedules rescan and returns 1; synchronous reset returns 0;
negative errno denotes failure. Host tests do not model MMC/device locks.
"""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-session-drain.py"))
abi = runpy.run_path(str(ROOT / "scripts/verify-stock-twenty-five-patch-evidence.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-sdio-reset-outcome.patch"
SHA = "b56bf75f168036d93f93fc842ef1c23c4d161393865ebf2aae7b7ec3ed9d978e"
STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#define brcmf_dbg(...) ((void)0)
#define brcmf_err(...) ((void)0)
#define BRCMF_SDIOD_DOWN 0
struct device { void *data; };
struct mmc_card { int sdio_funcs_probed; };
struct sdio_func { struct device dev; struct mmc_card *card; int num; };
struct brcmf_sdio_dev {
    struct sdio_func *func1, *func2;
    void *bus;
    bool reset_transport_removed;
};
struct brcmf_bus {
    struct { struct brcmf_sdio_dev *sdio; } bus_priv;
    int bus_reset_lock;
    bool removing, reset_ready;
};
static int irq, removed, claims, resets, frees, drains, down, disabled;
static int result, teardown_result;
static void *dev_get_drvdata(struct device *d) { return d->data; }
static void dev_set_drvdata(struct device *d, void *v) { d->data = v; }
static int atomic_read(int *v) { return *v; }
static void mutex_lock(int *m) { assert(!*m); *m = 1; }
static void mutex_unlock(int *m) { assert(*m); *m = 0; }
static void brcmf_sdiod_intr_unregister(struct brcmf_sdio_dev *s) { assert(s); irq++; }
static int brcmf_sdiod_remove(struct brcmf_sdio_dev *s) { assert(s); removed++; s->bus = NULL; return teardown_result; }
static void sdio_claim_host(struct sdio_func *f) { assert(f && !claims); claims++; }
static int mmc_hw_reset(struct mmc_card *c) { assert(c && claims == 1); resets++; return result; }
static void sdio_release_host(struct sdio_func *f) { assert(f && claims == 1); claims--; }
static void brcmf_bus_cancel_reset_work(struct brcmf_bus *b) { assert(b && !claims); drains++; b->removing = true; }
static void brcmf_sdiod_change_state(struct brcmf_sdio_dev *s, int state) { assert(s && state == BRCMF_SDIOD_DOWN); down++; }
static void brcmf_sdio_disable_datawork(void *b) { (void)b; disabled++; }
static void kfree(void *p) { assert(p); frees++; }
"""
TEST = r"""
static void trial(int n, int hw, int torn, bool closing, int want) {
    struct mmc_card c = { .sdio_funcs_probed = n };
    struct brcmf_bus b = { .removing = closing };
    struct sdio_func f1 = { .dev = {&b}, .card = &c, .num = 1 };
    struct sdio_func f2 = { .dev = {&b}, .card = &c, .num = 2 };
    struct brcmf_sdio_dev s = { .func1 = &f1, .func2 = &f2, .bus = &b };
    b.bus_priv.sdio = &s;
    irq = removed = claims = resets = frees = drains = down = disabled = 0;
    result = hw;
    teardown_result = torn;
    assert(brcmf_sdio_bus_reset(&f1.dev) == want);
    assert(!claims);
    assert(b.reset_ready == (n <= 1 && !closing));
    if (n <= 1) {
        assert(!irq && !removed && !resets && !s.reset_transport_removed);
    } else {
        assert(irq == 1 && removed == 1);
        assert(resets == !torn && s.reset_transport_removed == !torn);
    }
    /* Model removal only after the reset worker returns. */
    teardown_result = 0;
    brcmf_ops_sdio_remove(&f2);
    assert(!frees);
    brcmf_ops_sdio_remove(&f1);
    assert(drains == 2 && frees == 2 && !f1.dev.data && !f2.dev.data);
    assert(removed == ((n > 1 && torn) ? 2 : 1));
    assert(down == (n <= 1 || torn) && disabled == down);
    assert(irq == ((n > 1 && !torn) ? 1 : (n > 1 ? 3 : 2)));
}
int main(void) {
    trial(1, 0, 0, false, -EOPNOTSUPP);
    trial(1, 0, 0, true, -EOPNOTSUPP);
    trial(2, 1, 0, false, 1);
    trial(2, 0, 0, false, -EIO);
    trial(2, -ETIMEDOUT, 0, false, -ETIMEDOUT);
    trial(2, 1, -EIO, false, -EIO);
    puts("PASS: single-function refusal, terminal close, async/sync/error outcomes, completed transport not removed twice");
}
"""


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="sdio-reset-outcome-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        _, changed = abi["build"]["inventory"](tree, abi["base"]["checked_files"](source))
        require(changed == abi["SOURCE_SHA256"], "twenty-five patch baseline differs")
        apply_checked(tree, PATCH, SHA, ["brcmfmac/bcmsdh.c", "brcmfmac/sdio.c", "brcmfmac/sdio.h"])
        sdio = (tree / "brcmfmac/sdio.c").read_text()
        sdh = (tree / "brcmfmac/bcmsdh.c").read_text()
        reset = section(sdio, "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(")
        remove = section(sdh, "static void brcmf_ops_sdio_remove(", "void brcmf_sdio_wowl_config(")
        ordered(reset, "sdio_funcs_probed", "return -EOPNOTSUPP", "brcmf_sdiod_intr_unregister", "ret = brcmf_sdiod_remove", "if (ret)", "reset_transport_removed = true",
                "sdio_claim_host(func)", "ret = mmc_hw_reset(func->card)", "sdio_release_host(func)", "if (ret < 0)", "else if (ret == 0)", "return -EIO", "return ret")
        require("sdiodev->" not in reset[reset.index("ret = mmc_hw_reset"):], "post-reset transport dereference")
        require("brcmf_bus_change_state" not in reset, "post-reset bus state transition")
        ordered(remove, "brcmf_bus_cancel_reset_work", "if (!sdiodev->reset_transport_removed)", "brcmf_sdiod_intr_unregister", "if (func->num != 1)", "if (!sdiodev->reset_transport_removed)", "brcmf_sdiod_remove", "kfree(bus_if)")
        unit = Path(tmp) / "test.c"
        binary = Path(tmp) / "test"
        unit.write_text(STUB + reset + remove + TEST)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(unit), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("SDIO_RESET_OUTCOME_SOURCE_HOST=PASS (outcomes and teardown marker only; MMC/device-core lock and transport lifetime proof unresolved)")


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
