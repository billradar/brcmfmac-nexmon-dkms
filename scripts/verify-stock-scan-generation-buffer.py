#!/usr/bin/env python3
"""Check generation-bound scan buffer, not terminal request or cfg lifetime."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-dump-shared-admission.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-scan-generation-buffer.patch"
SHA = "6df006c99b57239934c60569f01481daea08ed940fbfaad83f29afdbcd9ad2f6"

STUB = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint16_t u16;
#define READ_ONCE(x) (x)
#define WL_ESCAN_RESULTS_FIXED_SIZE 12
struct brcmf_scan_results { u32 version, count, buflen; };
struct brcmf_cfg80211_info {
    int escan_buf_lock;
    u32 scan_sync_id;
    bool scan_closing;
    struct { void *escan_buf; } escan_info;
};
static void mutex_lock(int *m) { assert(!*m); *m=1; }
static void mutex_unlock(int *m) { assert(*m); *m=0; }
static u32 atomic_inc_return(u32 *v) { return ++*v; }
static u32 atomic_read(u32 *v) { return *v; }
"""
TEST = r"""
int main(void) {
    struct brcmf_scan_results b={7,9,4096};
    struct brcmf_cfg80211_info c={.scan_sync_id=0x1233,.escan_info={&b}};
    u32 old=c.scan_sync_id, next;
    assert(brcmf_escan_generation_current(&c, old));
    assert(brcmf_escan_begin_generation(&c,&next)==0);
    assert(next==old+1 && !c.escan_buf_lock);
    assert(!b.version && !b.count && b.buflen==WL_ESCAN_RESULTS_FIXED_SIZE);
    assert(!brcmf_escan_generation_current(&c, old));
    assert(brcmf_escan_generation_current(&c, next));
    c.scan_sync_id=next+0x10000;
    assert((u16)c.scan_sync_id==(u16)next);
    assert(!brcmf_escan_generation_current(&c,next));
    assert(brcmf_escan_generation_current(&c,c.scan_sync_id));
    c.scan_closing=true;
    assert(!brcmf_escan_generation_current(&c,c.scan_sync_id));
    assert(brcmf_escan_begin_generation(&c,&next)==-ESHUTDOWN);
    assert(next==old+1 && c.scan_sync_id==next+0x10000 && !c.escan_buf_lock);
    c.scan_closing=false;
    c.escan_info.escan_buf=0;
    assert(brcmf_escan_begin_generation(&c,&next)==-ESHUTDOWN);
    assert(next==old+1 && c.scan_sync_id==next+0x10000 && !c.escan_buf_lock);
    c.escan_info.escan_buf=&b;
    c.scan_sync_id=UINT32_MAX;
    assert(brcmf_escan_begin_generation(&c,&next)==0 && next==0);
    assert(!brcmf_escan_generation_current(&c,UINT32_MAX));
    return 0;
}
"""


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="scan-generation-buffer-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/cfg80211.c", "brcmfmac/cfg80211.h", "brcmfmac/p2p.c"])
        cfg = (tree / "brcmfmac/cfg80211.c").read_text()
        p2p = (tree / "brcmfmac/p2p.c").read_text()
        helper = section(cfg, "int brcmf_escan_begin_generation(", "static s32\nbrcmf_run_escan(")
        ordered(helper, "mutex_lock(&cfg->escan_buf_lock)", "atomic_inc_return", "results->version = 0", "results->count = 0", "results->buflen = WL_ESCAN_RESULTS_FIXED_SIZE", "mutex_unlock", "return 0")
        require(cfg.count("atomic_inc_return(&cfg->scan_sync_id)")==1, "unexpected generation mutation")
        require("atomic_inc_return(&p2p->cfg->scan_sync_id)" not in p2p, "P2P bypasses generation owner")
        ordered(section(cfg,"static s32\nbrcmf_run_escan(","static s32\nbrcmf_do_escan("), "brcmf_escan_begin_generation(cfg, &id)", 'brcmf_fil_iovar_data_set(ifp, "escan"')
        ordered(section(p2p,"static s32 brcmf_p2p_escan(","static s32 brcmf_p2p_run_escan("), "brcmf_escan_begin_generation(p2p->cfg, &id)", 'brcmf_fil_bsscfg_data_set(vif->ifp, "p2p_scan"')
        report = section(cfg, "static s32 brcmf_inform_bss(", "static s32 brcmf_inform_ibss(")
        ordered(report, "mutex_lock", "brcmf_escan_generation_current(cfg, id)", "return -ESTALE", "kmemdup", "mutex_unlock", "brcmf_inform_single_bss")
        event = section(cfg,"static s32\nbrcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(")
        ordered(event, "id = (u32)atomic_read", "(u16)id", "mutex_lock(&cfg->escan_buf_lock)", "!brcmf_escan_generation_current(cfg, id)", "memcpy", "unlock_result:", "mutex_unlock", "mutex_lock", "!brcmf_escan_generation_current(cfg, id)", "WL_ESCAN_STATE_IDLE", "brcmf_inform_bss(cfg, id) == -ESTALE", "brcmf_notify_escan_complete")
        timeout = section(cfg,"static void brcmf_cfg80211_escan_timeout_worker(", "static void brcmf_escan_timeout(")
        ordered(timeout, "scan_timeout_work_id", "wiphy_lock", "brcmf_inform_bss(cfg, id) != -ESTALE", "brcmf_escan_generation_current(cfg, id)", "brcmf_notify_escan_complete", "wiphy_unlock")
        cfile = Path(tmp) / "test.c"
        binary = Path(tmp) / "test"
        cfile.write_text(STUB + helper + TEST)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(cfile), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("SCAN_GENERATION_BUFFER_SOURCE_HOST=PASS (generation/buffer pairing and stale callback checks only; request claim, untagged/wrapped events, P2P and cfg lifetime unresolved)")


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
