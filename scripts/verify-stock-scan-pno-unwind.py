#!/usr/bin/env python3
"""Pinned nine-patch source check and extracted C regression for scan/PNO unwind."""
import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile
import sys

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-associated-teardown.py"))
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
require, section, ordered = (prior[k] for k in ("require", "section", "ordered"))
PATCH = "stock-scan-pno-unwind.patch"
DIGEST = "e2cf3374431640a994df42ceb1b95f841e04a31f12e65e059396f93a38adde0f"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(i) (UINT32_C(1) << (i))
#define __ffs(x) ((u32)__builtin_ctz(x))
#define brcmf_dbg(...) ((void)0)
#define cfg_to_wiphy(cfg) (cfg)
struct brcmf_cfg80211_info {
    bool dongle_up;
    int escan_timeout, escan_timeout_work;
    u32 int_escan_map;
    void *pno;
};
static struct brcmf_cfg80211_info *active;
static int phase, lookups, results, last_bucket, pno_frees;
static u64 seen[32];
static void timer_shutdown_sync(int *p) {
    assert(p == &active->escan_timeout && phase == 0); phase = 1;
}
static void cancel_work_sync(int *p) {
    assert(p == &active->escan_timeout_work && phase == 1); phase = 2;
}
static void brcmf_abort_scanning(struct brcmf_cfg80211_info *cfg) {
    assert(cfg == active && phase == 2); phase = 3;
}
static void brcmf_pno_detach(struct brcmf_cfg80211_info *cfg) {
    assert(cfg == active && cfg->pno && phase == 3);
    cfg->pno = NULL; pno_frees++; phase = 4;
}
static void brcmf_deinit_priv_mem(struct brcmf_cfg80211_info *cfg) {
    assert(cfg == active && !cfg->pno && (phase == 3 || phase == 4)); phase = 5;
}
static void brcmf_clear_assoc_ies(struct brcmf_cfg80211_info *cfg) {
    assert(cfg == active && phase == 5); phase = 6;
}
static u64 brcmf_pno_find_reqid_by_bucket(void *pi, u32 bucket) {
    assert(pi && bucket < 32 && (int)bucket > last_bucket);
    last_bucket = (int)bucket; lookups++; return 1000 + bucket;
}
static void cfg80211_sched_scan_results(struct brcmf_cfg80211_info *cfg, u64 reqid) {
    assert(cfg == active && results < 32); seen[results++] = reqid;
}
"""
MAIN = r"""
int main(void) {
    int pno;
    struct brcmf_cfg80211_info cfg = {.dongle_up = true};
    active = &cfg;
    last_bucket = -1;
    cfg.int_escan_map = UINT32_MAX;
    consume(&cfg, true);
    assert(!cfg.int_escan_map && !lookups && !results);
    cfg.pno = &pno;
    cfg.int_escan_map = BIT(0) | BIT(3) | BIT(31);
    consume(&cfg, false);
    assert(!cfg.int_escan_map && lookups == 3 && results == 3);
    assert(seen[0] == 1000 && seen[1] == 1003 && seen[2] == 1031);
    consume(&cfg, false);
    assert(lookups == 3 && results == 3);
    wl_deinit_priv(&cfg);
    assert(phase == 6 && !cfg.pno && !cfg.dongle_up && pno_frees == 1);
    struct brcmf_cfg80211_info failed_attach = {.dongle_up = true};
    active = &failed_attach;
    phase = 0;
    wl_deinit_priv(&failed_attach);
    assert(phase == 6 && !failed_attach.pno && pno_frees == 1);
    return 0;
}
"""


def verify(source):
    with tempfile.TemporaryDirectory(prefix="stock-scan-pno-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        before = {p.relative_to(tree): base["sha"](p) for p in tree.rglob("*") if p.is_file()}
        patch = ROOT / "patches" / PATCH
        require(base["sha"](patch) == DIGEST, "ninth patch hash mismatch")
        for flags in (["--check"], []):
            subprocess.run(["git", "apply", *flags, "--whitespace=error", str(patch)],
                           cwd=tree, check=True)
        after = {p.relative_to(tree): base["sha"](p) for p in tree.rglob("*") if p.is_file()}
        require(before.keys() == after.keys() and
                {str(p) for p in before if before[p] != after[p]} == {"brcmfmac/cfg80211.c"},
                "unexpected ninth-patch changes")
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        completion = section(cfg, "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(")
        loop = section(completion, "\t\twhile (cfg->int_escan_map)", "\n\t} else if (scan_request)")
        ordered(loop, "cfg->int_escan_map &= ~BIT(bucket)", "if (!aborted)",
                "brcmf_pno_find_reqid_by_bucket", "cfg80211_sched_scan_results")
        require(completion.count("brcmf_pno_find_reqid_by_bucket") == 1, "extra PNO lookup")
        private = section(cfg, "static void wl_deinit_priv(", "static void init_vif_event")
        ordered(private, "timer_shutdown_sync", "cancel_work_sync", "brcmf_abort_scanning",
                "if (cfg->pno)", "brcmf_pno_detach(cfg)", "brcmf_deinit_priv_mem")
        require(cfg.count("brcmf_pno_detach(cfg)") == 1, "unexpected PNO destruction site")
        unwind = section(cfg, "\ndetach:\n\tbrcmf_btcoex_detach(cfg);", "void brcmf_cfg80211_detach(")
        ordered(unwind, "wiphy_unregister", "priv_out:", "wl_deinit_priv")
        final = cfg[cfg.index("void brcmf_cfg80211_detach("):]
        ordered(final, "wiphy_unregister", "wl_deinit_priv", "brcmf_free_wiphy", "kfree(cfg)")
        require("brcmf_pno_detach" not in unwind + final, "early PNO destruction")
        c = Path(tmp) / "test.c"
        c.write_text(STUB + "\nstatic void consume(struct brcmf_cfg80211_info *cfg, bool aborted) {\n"
                     "u32 bucket; u64 reqid;\n" + loop + "\n}\n" + private + MAIN)
        exe = Path(tmp) / "test"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(c), "-o", str(exe)],
                       check=True, timeout=30)
        subprocess.run([str(exe)], check=True, timeout=10)
        print("SCAN_PNO_HOST=PASS (abort skips PNO lookup; successful results unchanged; PNO freed after drain)")
        print("SCAN_PNO_SOURCE=PASS (nine pinned patches; cfg80211.c only in ninth)")
        print("PATCH_SHA256=" + DIGEST)
        print("CFG80211_SHA256=" + after[Path("brcmfmac/cfg80211.c")])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    a = p.parse_args()
    try:
        verify(a.source.resolve())
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("SCAN_PNO_SOURCE=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("TARGET_COMPILE=NOT_RUN")
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
