#!/usr/bin/env python3
"""Inventory matching netdev/cfg80211 unregister paths against forty-patch source.

Read-only source evidence, not a lockdep result or approval to load modules.
Kernel file digests are collected for subsequent review, not pre-attested.
"""
import argparse
import hashlib
from pathlib import Path
import re
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
KERNEL_FILES = (
    "net/core/dev.c", "net/core/rtnetlink.c", "net/wireless/core.c",
    "net/wireless/nl80211.c", "include/net/cfg80211.h",
    "include/linux/netdevice.h", "net/wireless/rdev-ops.h",
)
DRIVER_FILES = ("fweh.c", "core.c", "cfg80211.c", "p2p.c", "proto.h", "bcdc.c", "fwsignal.c")

# Preserve source offsets while masking comments and quoted strings.
MASK = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)
def masked(data):
    return MASK.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), data)

def require(ok, message):
    if not ok:
        raise ValueError(message)

def bodies(data, name):
    clean = masked(data)
    pattern = r"(?m)^[ \t]*(?:[A-Za-z_]\w*[ \t\n*]+)*" + re.escape(name) + r"\s*\([^;{}]*\)\s*\{"
    for match in re.finditer(pattern, clean):
        start = match.start()
        # Exclude control statements that happened to contain a call.
        if re.search(r"\b(?:if|while|for|switch|return)\b", clean[start:match.end()].split(name, 1)[0]):
            continue
        depth = 1
        pos = match.end()
        while depth and pos < len(clean):
            depth += (clean[pos] == "{") - (clean[pos] == "}")
            pos += 1
        require(depth == 0, "unterminated definition " + name)
        yield clean[start:pos], data[start:pos], data.count("\n", 0, start) + 1

def read_files(root, names, prefix):
    files = {}
    for name in names:
        p = root / name
        require(p.is_file() and not p.is_symlink(), "missing regular source " + str(p))
        raw = p.read_bytes()
        files[name] = raw.decode("utf-8")
        print(prefix, name, hashlib.sha256(raw).hexdigest())
    return files

EDGE = re.compile(
    r"\b(?:[A-Za-z_0-9]*(?:lock|unlock|unregister|destructor|allrefs|refcnt|"
    r"refcount|wait|synchronize|free_netdev|free_vif|netdev_run_todo|"
    r"netdev_put|netdev_hold|dev_put|dev_hold|remove_interface|"
    r"p2p_ifp_removed|fweh_borrow_if|fweh_call_event_handler|handle_if_event|"
    r"proto_del_if|proto_reset_if|rx_unpublish_if|fweh_close_if|"
    r"del_interface|cleanup|deinit|reorder_stop|flush_work|cancel_work|wake_up|"
    r"ASSERT_RTNL|call_netdevice_notifiers|ndo_stop|list_del|ref_tracker|"
    r"net_detach|del_if|del_iface|del_vif|del_apsta_iface|quiesce|"
    r"arm_vif_event|retire_vif|kfree|del_virtual_intf|pre_doit|post_doit)"
    r"[A-Za-z_0-9]*\s*\(|(?:priv_destructor|needs_free_netdev|reg_state|"
    r"fweh_retiring|fweh_netdev_ready|NETREG_[A-Z_]+|NL80211_FLAG_[A-Z_]+|"
    r"if_epoch_bound|if_event_epoch|BRCMF_FWEH_IF_DEL_HANDOFF|fws_desc)\b)"
)

def show(files, name, required=False, full=False):
    found = [(rel, *fn) for rel, data in files.items() for fn in bodies(data, name)]
    if not found:
        print("DEFINITION_NOT_FOUND", name)
        require(not required, "missing required definition " + name)
        return None
    if len(found) > 1:
        print("MULTIPLE_DEFINITIONS", name, len(found), "(conditional alternatives; not resolved)")
    for rel, clean, raw, line in found:
        print("FUNCTION", rel, name, line)
        for i, (src, code) in enumerate(zip(raw.splitlines(), clean.splitlines())):
            if full or EDGE.search(code):
                print(f"  {rel}:{line+i} {src.strip()}")
    return found[0][1]

def ordered(body, *tokens):
    pos = 0
    for token in tokens:
        idx = body.find(token, pos)
        require(idx != -1, "missing/out of order: " + token)
        pos = idx + len(token)

def driver_audit(files):
    print("EDGE=FWEH_ORDINARY_AND_SPECIAL")
    b = show(files, "brcmf_fweh_borrow_if", True)
    ordered(b, "spin_lock_irqsave", "if_event_epoch", "fweh_retiring",
            "dev_hold(*ndev)", "spin_unlock_irqrestore")
    b = show(files, "brcmf_fweh_event_worker", True)
    ordered(b, "brcmf_fweh_handle_if_event", "brcmf_fweh_borrow_if",
            "brcmf_fweh_call_event_handler", "dev_put(ndev)")
    show(files, "brcmf_fweh_handle_if_event", True)
    show(files, "brcmf_notify_vif_event", True)
    print("EDGE=DRIVER_REMOVE_AND_DESTRUCTOR")
    b = show(files, "brcmf_remove_interface", True)
    ordered(b, "brcmf_fweh_close_if", "brcmf_proto_del_if", "brcmf_del_if")
    for name in ("brcmf_del_if", "brcmf_net_detach", "brcmf_rx_unpublish_if",
                 "brcmf_cfg80211_free_netdev", "brcmf_free_vif",
                 "brcmf_proto_del_if", "brcmf_proto_bcdc_del_if",
                 "brcmf_fws_del_interface", "brcmf_fweh_quiesce"):
        show(files, name, True)
    print("EDGE=DRIVER_WAITER_AND_NON_NETDEV")
    for name in ("brcmf_cfg80211_del_iface", "brcmf_cfg80211_del_apsta_iface",
                 "brcmf_cfg80211_wait_vif_event", "brcmf_p2p_del_vif",
                 "brcmf_p2p_ifp_removed"):
        show(files, name, True)
    print("FWEH_DRIVER_EDGE_INVENTORY=PASS (source shape only)")

def kernel_audit(files, full=False):
    found = {}
    def kernel_show(name):
        found[name] = show(files, name, full=full) is not None
    print("EDGE=NETDEV_UNREGISTER_AND_FINAL_FREE")
    for name in ("unregister_netdev", "unregister_netdevice",
                 "unregister_netdevice_queue", "unregister_netdevice_many",
                 "unregister_netdevice_many_notify", "netdev_run_todo",
                 "netdev_wait_allrefs", "netdev_wait_allrefs_any",
                 "free_netdev", "netdev_hold", "netdev_put", "dev_hold", "dev_put"):
        kernel_show(name)
    print("EDGE=RTNL_RELEASE")
    for name in ("rtnl_unlock", "__rtnl_unlock", "rtnl_lock"):
        kernel_show(name)
    print("EDGE=CFG80211_UNREGISTER_AND_NL80211_DELETE")
    for name in ("cfg80211_unregister_netdevice", "cfg80211_unregister_wdev",
                 "_cfg80211_unregister_wdev", "cfg80211_netdev_notifier_call",
                 "nl80211_del_interface", "nl80211_pre_doit", "nl80211_post_doit",
                 "rdev_del_virtual_intf"):
        kernel_show(name)
    # The operation-table flags are not in the function body.
    data = files["net/wireless/nl80211.c"]
    ops = list(re.finditer(r"\.doit\s*=\s*nl80211_del_interface\b", masked(data)))
    require(ops, "missing nl80211 delete operation-table entry")
    for m in ops:
        before = data.rfind("{", 0, m.start())
        after = data.find("}", m.end())
        require(before >= 0 and after > m.end(), "missing operation table entry")
        print("NL80211_DELETE_OP", data.count("\n", 0, before)+1)
        print(data[before:after+1])
    essential = ("unregister_netdev", "netdev_run_todo", "free_netdev",
                 "rtnl_unlock", "cfg80211_unregister_wdev", "nl80211_del_interface",
                 "nl80211_pre_doit", "nl80211_post_doit")
    missing = [name for name in essential if not found[name]]
    if not (found["netdev_wait_allrefs"] or found["netdev_wait_allrefs_any"]):
        missing.append("netdev reference wait")
    require(not missing, "missing essential definitions: " + ", ".join(missing))
    print("NETDEV_CFG80211_SOURCE_INVENTORY=PASS (definitions/edges only; optional missing definitions are visible)")

def self_test():
    data = 'static void test(void)\n{\n /* } fake(); */\n lock();\n if (x) { unlock(); }\n}\n'
    found = list(bodies(data, "test"))
    require(len(found) == 1, "definition extraction failed")
    ordered(found[0][0], "lock();", "unlock();")
    require("fake" not in found[0][0], "comment masking failed")
    require(not list(bodies("void test(void);\n", "test")), "prototype accepted")
    require(not list(bodies("void other(void) {\n if (test()) { x(); }\n}\n", "test")), "call accepted")
    try:
        ordered(found[0][0], "unlock();", "lock();")
    except ValueError:
        pass
    else:
        raise ValueError("reversed order accepted")
    print("FWEH_UNREGISTER_LOCK_PATH_SELF_TEST=PASS (synthetic)")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel_source", type=Path, nargs="?")
    p.add_argument("--source", type=Path, help="original pinned brcm80211 tree")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--full-kernel", action="store_true", help="print full extracted kernel functions for lock-order review")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not a.kernel_source and not a.source, "self-test takes no paths")
            self_test()
            return 0
        require(a.kernel_source and a.source, "kernel source and --source required")
        build = runpy.run_path(str(ROOT / "scripts/build-stock-forty-patch.py"))
        build["mmc"]["check_mmc"](a.kernel_source.resolve())
        files = read_files(a.kernel_source.resolve(), KERNEL_FILES, "KERNEL_SOURCE_SHA256")
        with tempfile.TemporaryDirectory(prefix="fweh-unregister-audit-") as tmp:
            tree = Path(tmp) / "forty"
            build["prepare"](a.source.resolve(), tree, build["thirtyfive"]["SOURCE_SHA256"])
            driver_audit(read_files(tree / "brcmfmac", DRIVER_FILES, "DRIVER_SOURCE_SHA256"))
        kernel_audit(files, a.full_kernel)
        for name, old in files.items():
            require((a.kernel_source / name).read_bytes() == old.encode(), "source changed: " + name)
        print("OPEN=FWEH_NETDEV_DRAIN (determine actual RTNL/wiphy ownership during reference wait and destructor)")
        print("OPEN=FWEH_PROTOCOL_RESOURCES (netdev storage reference does not establish protocol/cfg resource lifetime)")
        print("OPEN=FWEH_IF_DEL_HANDOFF (worker must not wait on a lock held by a waiter for that same worker)")
        print("OPEN=FWEH_NON_NETDEV_P2P (separate lifetime and unregister ordering required)")
        print("FWEH_UNREGISTER_LOCK_PATH_INVENTORY=PASS (read-only inventory, no concurrency proof)")
        return 0
    except (OSError, ValueError, UnicodeError, KeyError) as exc:
        print("FWEH_UNREGISTER_LOCK_PATH_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        for gate in ("RUNTIME_PREPARATION", "ASYNC_TEARDOWN", "RUNTIME_TRIAL", "INSTALL_GATE"):
            print(gate + "=BLOCKED")

if __name__ == "__main__":
    sys.exit(main())
