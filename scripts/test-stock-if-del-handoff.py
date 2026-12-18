#!/usr/bin/env python3
"""Extract and stub the IF_DEL callback on the pinned stock patch stack."""
import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("source", type=Path)
p.add_argument("--sanitize", action="store_true")
args = p.parse_args()
root = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(root / "scripts/verify-stock-baseline.py"))
guards = runpy.run_path(str(root / "scripts/verify-stock-local-guards.py"))
pins = {
    "stock-reorder-window.patch": "80aac0780ca858f3beb0574ae419295f8be9e2583f4701c345c5f9714b0ca7d6",
    "stock-reorder-ownership.patch": "6b95cd232f98cd0fe0e13f40ce8b5d04000d7c6cb610a39eab433d381ef26dae",
    "stock-rx-interface-lifetime.patch": "a9bb2c48fe85f6402a12466e1bf775942b9f9640fe4ea41339c1982d4fb1bd54",
    "stock-if-del-handoff.patch": "bf0869f2cd8395356b6bdce68de3e075812ccadc1bcaabc3082f4ac60257cf0b",
}
files = base["checked_files"](args.source)
with tempfile.TemporaryDirectory(prefix="stock-handoff-") as tmp:
    tree = Path(tmp)
    for rel, digest in files.items():
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(args.source / rel, dst)
        if base["sha"](dst) != digest:
            raise ValueError("source copy mismatch")
    guards["prepare_local_guards"](tree)
    for name, digest in pins.items():
        data = (root / "patches" / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("patch hash mismatch: " + name)
        subprocess.run(["git", "apply", "--check", "--whitespace=error", "-"],
                       cwd=tree, input=data, check=True)
        subprocess.run(["git", "apply", "--whitespace=error", "-"],
                       cwd=tree, input=data, check=True)
    cfg = (tree / "brcmfmac/cfg80211.c").read_text()
    fweh = (tree / "brcmfmac/fweh.c").read_text()
    header = (tree / "brcmfmac/fweh.h").read_text()

def section(text, a, b):
    start = text.index(a)
    return text[start:text.index(b, start + len(a))]

callback = section(cfg, "static s32 brcmf_notify_vif_event(", "static void brcmf_init_conf(")
macro = next(line for line in header.splitlines() if line.startswith("#define BRCMF_FWEH_IF_DEL_HANDOFF "))
pre = r"""
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
typedef int s32;
#define BRCMF_E_IF_ADD 1
#define BRCMF_E_IF_DEL 2
#define BRCMF_E_IF_CHANGE 3
#define EBADF 9
#define EINVAL 22
#define brcmf_dbg(...) ((void)0)
#define SET_NETDEV_DEV(n,d) ((void)(n))
struct brcmf_if;
struct net_device { void *ieee80211_ptr; };
struct brcmf_cfg80211_vif { struct brcmf_if *ifp; struct {struct net_device *netdev;} wdev; };
struct brcmf_cfg80211_vif_event {
    int vif_event_lock, action, vif_wq;
    struct brcmf_cfg80211_vif *vif;
};
struct brcmf_cfg80211_info { struct brcmf_cfg80211_vif_event vif_event; };
struct brcmf_pub { struct brcmf_cfg80211_info *config; };
struct brcmf_if { struct brcmf_pub *drvr; struct brcmf_cfg80211_vif *vif; struct net_device *ndev; };
struct brcmf_event_msg { int unused; };
struct brcmf_if_event { int action; };
static struct brcmf_cfg80211_vif_event *current;
static int wakes;
static void spin_lock(int *l) { assert(!*l); *l=1; }
static void spin_unlock(int *l) { assert(*l); *l=0; }
static void wake_up(int *w) {
    (void)w;
    assert(!current->vif_event_lock);
    wakes++;
    /* Simulate a waiter immediately clearing its registration. */
    current->vif=NULL;
}
"""
main = r"""
int main(void) {
    struct brcmf_cfg80211_info c={0};
    struct brcmf_pub d={.config=&c};
    struct brcmf_cfg80211_vif a={0}, b={0};
    struct brcmf_if i={.drvr=&d,.vif=&a};
    struct brcmf_event_msg e={0}; struct brcmf_if_event payload={.action=BRCMF_E_IF_DEL};
    current=&c.vif_event;
    current->vif=&b;
    assert(brcmf_notify_vif_event(&i,&e,&payload)==0);
    assert(!wakes && !current->action && current->vif==&b);
    current->vif=NULL;
    assert(brcmf_notify_vif_event(&i,&e,&payload)==0 && !wakes);
    current->vif=&a;
    assert(brcmf_notify_vif_event(&i,&e,&payload)==BRCMF_FWEH_IF_DEL_HANDOFF);
    assert(wakes==1 && !current->vif && current->action==BRCMF_E_IF_DEL);
    puts("PASS: matched IF_DEL retains handoff result after wake; foreign and unarmed events do not wake");
    return 0;
}
"""
with tempfile.TemporaryDirectory(prefix="handoff-test-") as tmp:
    test = Path(tmp) / "test.c"
    binfile = Path(tmp) / "test"
    test.write_text(pre + "\n" + macro + "\n" + callback + main)
    cmd = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"]
    if args.sanitize:
        cmd += ["-fsanitize=address,undefined", "-g"]
    subprocess.run(cmd + [str(test), "-o", str(binfile)], check=True)
    subprocess.run([str(binfile)], check=True)
worker = section(fweh, "static void brcmf_fweh_handle_if_event(", "static void brcmf_fweh_map_event_code")
tail = worker[worker.index("result = brcmf_fweh_call_event_handler"):]
assert "brcmf_cfg80211_vif_event_armed" not in tail
assert tail.index("result != BRCMF_FWEH_IF_DEL_HANDOFF") < tail.index("brcmf_remove_interface")
detach = section(fweh, "void brcmf_fweh_detach(", "int brcmf_fweh_register(")
assert detach.index("cancel_work_sync") < detach.index("brcmf_fweh_dequeue_event") < detach.index("kfree(fweh)")
print("PASS: worker captured-result decision and cancelled-queue disposal (source checks)")
print("STOCK_IF_DEL_HOST=PASS; TARGET_COMPILE=NOT_RUN; INSTALL_GATE=BLOCKED")
