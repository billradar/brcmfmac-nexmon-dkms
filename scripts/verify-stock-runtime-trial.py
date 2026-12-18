#!/usr/bin/env python3
"""Compare a controlled stock-firmware trial with its original stock baseline.

This script only observes. It never loads a module, triggers traffic, switches
firmware, restarts networking, or changes persistent state. The operator must
separately approve a temporary trial at a physical console and review kernel
logs and connectivity. A matching srcversion is not cryptographic live proof.
"""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
pre = runpy.run_path(str(ROOT / "scripts/verify-stock-runtime-preflight.py"))
require, snapshot, check_stock = (pre[k] for k in ("require", "snapshot", "check_stock"))
REQUIRED = pre["REQUIRED"]
management_ready = pre["management_ready"]


def compare(before, after, phase):
    require(before.get("trial_baseline_eligible") is True and management_ready(before),
            "baseline not eligible; inventory-only snapshots cannot authorize a trial")
    require(management_ready(after), "current management route unresolved")
    require(before["management_path"]["status"] == after["management_path"]["status"],
            "management session type changed")
    for key in ("target", "management_iface", "wifi_iface", "report_sha256",
                "firmware_files", "live_firmware"):
        # The firmware and driver identification strings must stay unchanged
        # during this stock-firmware-only trial.
        require(before[key] == after[key], "baseline changed: " + key)
    require(before["boot_id"] and after["boot_id"], "missing boot identity")
    if phase == "candidate":
        require(before["boot_id"] == after["boot_id"], "trial is not on baseline boot")
    if before["ssh_route_iface"]:
        require(after["ssh_route_iface"] == before["ssh_route_iface"], "management route changed")
    require(set(before["modules"]) == set(after["modules"]), "module set changed")
    check_stock(before)
    for name, old in before["modules"].items():
        new = after["modules"][name]
        for key in ("installed_path", "installed_sha256", "installed_srcversion",
                    "candidate_sha256", "candidate_srcversion", "vermagic"):
            require(old[key] == new[key], "module file/metadata changed: " + name + " " + key)
        require(old["loaded"] == new["loaded"],
                "loaded module set differs: " + name)
        if name in REQUIRED or new["loaded"]:
            expected = old["candidate_srcversion"] if phase == "candidate" else old["installed_srcversion"]
            require(new["loaded"] and expected and new["loaded_srcversion"] == expected,
                    "loaded module identity unresolved: " + name)
    if phase == "rollback":
        check_stock(after)


def self_test():
    import copy
    modules = {n: dict(installed_path=n, installed_sha256="stock", installed_srcversion="S",
                       candidate_sha256="candidate", candidate_srcversion="C",
                       vermagic="magic", loaded=n in REQUIRED, loaded_srcversion="S")
               for n in pre["MODULES"]}
    before = dict(target="target", management_iface="eth", wifi_iface="wlan",
                  report_sha256="report", firmware_files={}, live_firmware={},
                  ssh_route_iface="eth", boot_id="boot", modules=modules,
                  management_path={"status": "DIRECT_WIRED"}, trial_baseline_eligible=True)
    candidate = copy.deepcopy(before)
    for name in REQUIRED:
        candidate["modules"][name]["loaded_srcversion"] = "C"
    compare(before, candidate, "candidate")
    compare(before, before, "rollback")
    for key in ("firmware_files", "boot_id", "live_firmware", "ssh_route_iface"):
        bad = copy.deepcopy(candidate)
        bad[key] = "changed"
        try:
            compare(before, bad, "candidate")
        except ValueError:
            continue
        raise ValueError("changed " + key + " accepted")
    bad = copy.deepcopy(candidate)
    bad["modules"]["brcmfmac"]["loaded_srcversion"] = "S"
    try:
        compare(before, bad, "candidate")
    except ValueError:
        pass
    else:
        raise ValueError("stock driver accepted as candidate")
    for bad in (dict(before, trial_baseline_eligible=False),
                dict(before, management_path={"status": "UNRESOLVED"})):
        try:
            compare(bad, candidate, "candidate")
        except ValueError:
            continue
        raise ValueError("ineligible inventory baseline accepted")
    print("PASS: candidate and rollback comparison; changed firmware, boot, route and identity rejected")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path, nargs="?")
    p.add_argument("--baseline", type=Path)
    p.add_argument("--phase", choices=("candidate", "rollback"))
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    try:
        if args.self_test:
            self_test()
        else:
            require(args.evidence and args.baseline and args.phase, "evidence, baseline and phase required")
            before = json.loads(args.baseline.read_text())
            after = snapshot(args.evidence, before["management_iface"], before["wifi_iface"])
            compare(before, after, args.phase)
            print(json.dumps(after, indent=2, sort_keys=True))
            print("STOCK_TRIAL_OBSERVATION=PASS (" + args.phase +
                  "; manual connectivity and kernel log review still required)", file=sys.stderr)
        return 0
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        print("STOCK_TRIAL_OBSERVATION=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
