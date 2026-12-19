#!/usr/bin/env python3
"""Pinned eleventh-patch FWEH queue admission and disposal checks."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-terminal.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-fweh-terminal-admission.patch"
SHA = "a9c5e3003366d74f448b15ec339743699c9957c5f104a3e164352356e7b21bf1"

STUB = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
typedef unsigned long ulong;
struct brcmf_fweh_queue_item { int q; };
struct brcmf_fweh_info {
    int evt_q_lock, event_q;
    bool closing;
    struct { int func; } event_work;
    void *event_mask;
};
struct brcmf_pub { struct brcmf_fweh_info *fweh; };
static struct brcmf_fweh_info *active;
static struct brcmf_fweh_queue_item *queued;
static int scheduled, canceled, freed_event, freed_other;
#define spin_lock_irqsave(lock,flags) do { assert(!*(lock)); *(lock)=1; (flags)=0; } while (0)
#define spin_unlock_irqrestore(lock,flags) do { assert(*(lock) && !(flags)); *(lock)=0; } while (0)
static void list_add_tail(int *q,int *head) {
    assert(active->evt_q_lock && !active->closing && head==&active->event_q && !queued);
    queued=(struct brcmf_fweh_queue_item *)q;
}
#define schedule_work(w) do { assert((w)==&active->event_work && active->evt_q_lock && !active->closing); scheduled++; } while (0)
#define cancel_work_sync(w) do { assert((w)==&active->event_work && active->closing && !active->evt_q_lock); canceled++; } while (0)
static struct brcmf_fweh_queue_item *brcmf_fweh_dequeue_event(struct brcmf_fweh_info *f) {
    assert(f==active && f->closing && canceled);
    struct brcmf_fweh_queue_item *e=queued; queued=NULL; return e;
}
static void kfree(void *p) {
    assert(!active->evt_q_lock);
    if (p==active || p==active->event_mask) freed_other++;
    else freed_event++;
}
"""
MAIN = r"""
int main(void) {
    int mask;
    struct brcmf_fweh_info f={.event_work={.func=1}, .event_mask=&mask};
    struct brcmf_pub drvr={.fweh=&f};
    struct brcmf_fweh_queue_item a={0}, b={0};
    active=&f;
    brcmf_fweh_queue_event(&f,&a);
    assert(queued==&a && scheduled==1);
    brcmf_fweh_detach(&drvr);
    assert(f.closing && !queued && canceled==1 && freed_event==1 && freed_other==2 && !drvr.fweh);
    /* Exercise rejection on a still-owned closed queue, not after real free. */
    struct brcmf_fweh_info closed={.closing=true};
    active=&closed;
    brcmf_fweh_queue_event(&closed,&b);
    assert(!queued && scheduled==1 && freed_event==2);
    return 0;
}
"""


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="fweh-terminal-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/fweh.c", "brcmfmac/fweh.h"])
        fweh = (tree / "brcmfmac/fweh.c").read_text()
        core = (tree / "brcmfmac/core.c").read_text()
        q = section(fweh, "static void brcmf_fweh_queue_event(", "static int brcmf_fweh_call_event_handler(")
        d = section(fweh, "void brcmf_fweh_detach(", "/**\n * brcmf_fweh_register")
        ordered(q, "spin_lock_irqsave", "if (fweh->closing)", "kfree(event)", "list_add_tail",
                "schedule_work", "spin_unlock_irqrestore")
        ordered(d, "spin_lock_irqsave", "fweh->closing = true", "spin_unlock_irqrestore",
                "cancel_work_sync", "brcmf_fweh_dequeue_event", "drvr->fweh = NULL", "kfree(fweh)")
        ordered(section(fweh, "static void brcmf_fweh_handle_if_event(", "static void brcmf_fweh_map_event_code("),
                "brcmf_fweh_call_event_handler", "result != BRCMF_FWEH_IF_DEL_HANDOFF", "brcmf_remove_interface")
        ordered(section(core, "void brcmf_detach(", "void brcmf_free("), "brcmf_remove_interface",
                "brcmf_bus_stop", "brcmf_fweh_detach")
        c = Path(tmp) / "test.c"
        c.write_text(STUB + q + d + MAIN)
        exe = Path(tmp) / "test"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(c), "-o", str(exe)], check=True, timeout=30)
        subprocess.run([str(exe)], check=True, timeout=10)
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("FWEH_TERMINAL_SOURCE_HOST=PASS (queue close/disposal only; early worker/ifp lifetime unresolved)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    a = p.parse_args()
    try:
        verify(a.source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    main()
