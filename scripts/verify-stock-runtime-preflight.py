#!/usr/bin/env python3
"""Read-only exact-target inventory for a temporary, stock-firmware driver trial.

No module, package, firmware, network, or boot changes. Capture stdout to a
private JSON file. A physical console and explicit approval are still required
before a separate trial. No authorization is implied by a successful snapshot.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
TARGET, MODULES = base["TARGET"], base["MODULES"]
REQUIRED = {"brcmutil", "brcmfmac", "brcmfmac_cyw"}
sha, run = base["sha"], base["run"]
REPORT_SHA = "141cc64dc751cae87b7ca8f264cd992fcea40e2db64d11003b3549a638435faf"
GUARD_REPORT_SHA = "c869fae08ec45cbb07f22b2194fff52ff4b319d51edf9582666a37d337768156"
REBUILT_STOCK_REPORT_SHA = "968405a19278f8b00afef23074908e51b1ef14846833530874dc0028cdfff6ab"
REVIEWED_REPORTS = {
    REBUILT_STOCK_REPORT_SHA: ("rebuilt-stock", "stock-only compile; installation blocked", []),
    REPORT_SHA: ("full", "stock plus full safety stack compile; installation blocked",
                 ["import set differs from installed: brcmfmac"]),
    GUARD_REPORT_SHA: ("guards", "stock plus pinned local guards compile; installation blocked", []),
}
CANDIDATE_FIRMWARE_SHA = "095050ad579167710d43c772c205ab4a55c751726181b25499026f0d53580f5f"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def optional_read(path):
    return path.read_text().strip() if path.is_file() else None


def info(field, path):
    return run("modinfo", "-F", field, str(path))


def safe_iface(name):
    require(name and len(name) <= 15 and all(c.isalnum() or c in "_.-" for c in name)
            and not name.startswith("-") and name not in (".", ".."), "invalid interface")
    return Path("/sys/class/net") / name


def firmware_snapshot():
    names = set()
    result = {}
    for root in (Path("/lib/firmware"), Path("/usr/lib/firmware")):
        for subdir in ("brcm", "cypress"):
            directory = root / subdir
            if not directory.is_dir():
                continue
            for path in sorted(directory.glob("*43455*")):
                if not path.is_file():
                    continue
                key = str(path)
                if key in names:
                    continue
                names.add(key)
                resolved = path.resolve(strict=True)
                result[key] = {"resolved": str(resolved), "sha256": sha(resolved)}
    require(any(".bin" in Path(k).name for k in result), "no 43455 firmware file found")
    require(all(v["sha256"] != CANDIDATE_FIRMWARE_SHA for v in result.values()),
            "candidate firmware already present in active search directory")
    return result


def reviewed_report(evidence):
    path = evidence / "build-report.json"
    require(path.is_file() and not path.is_symlink(), "missing regular report")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(digest in REVIEWED_REPORTS, "unreviewed report SHA256")
    report = json.loads(data)
    _, mode, failures = REVIEWED_REPORTS[digest]
    require(report["target"] == TARGET and report["mode"] == mode and
            report["failures"] == failures and set(report["modules"]) == set(MODULES) and
            report["stock_exports"] == report["built_exports"] == 33,
            "unexpected reviewed report metadata")
    return report, digest


def module_snapshot(evidence, report):
    result = {}
    for name, rel in MODULES.items():
        artifact = evidence / Path(rel).name
        require(artifact.is_file() and not artifact.is_symlink() and
                sha(artifact) == report["modules"][name]["sha256"], "candidate mismatch: " + name)
        installed = Path(run("modinfo", "-n", name)).resolve(strict=True)
        require(info("intree", installed) == "Y", "installed module not stock: " + name)
        require(info("vermagic", installed) == info("vermagic", artifact), "vermagic mismatch: " + name)
        loaded = Path("/sys/module") / name
        result[name] = {
            "installed_path": str(installed), "installed_sha256": sha(installed),
            "installed_srcversion": info("srcversion", installed),
            "candidate_sha256": sha(artifact), "candidate_srcversion": info("srcversion", artifact),
            "loaded": loaded.is_dir(), "loaded_srcversion": optional_read(loaded / "srcversion"),
            "vermagic": info("vermagic", installed),
        }
    return result


def firmware_version(iface):
    output = run("ethtool", "-i", iface)
    fields = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    require(fields.get("driver") == "brcmfmac", "Wi-Fi interface not brcmfmac")
    require(fields.get("firmware-version"), "no live firmware version")
    return {k: fields.get(k) for k in ("driver", "version", "firmware-version", "bus-info")}


def ssh_path(management, connection, query=run):
    """Inspect the server-to-client tuple, without exposing addresses in JSON."""
    if not connection:
        return {"status": "NO_SSH_SESSION", "route_iface": None,
                "local_on_management": None}
    parts = connection.split()
    require(len(parts) == 4, "invalid SSH_CONNECTION")
    peer, peer_port, local, local_port = parts
    peer, local = ipaddress.ip_address(peer), ipaddress.ip_address(local)
    require(peer.version == local.version, "SSH address families differ")
    require(all(p.isdecimal() and 0 < int(p) <= 65535
                for p in (peer_port, local_port)), "invalid SSH port")
    family = "-6" if local.version == 6 else "-4"
    result = {"status": "UNRESOLVED", "route_iface": None,
              "local_on_management": False, "address_family": local.version}
    try:
        addresses = json.loads(query("ip", family, "-j", "addr", "show", "dev", management))
        result["local_on_management"] = any(
            ipaddress.ip_address(a["local"]) == local
            for iface in addresses for a in iface.get("addr_info", []) if "local" in a)
        selected = json.loads(query("ip", family, "-j", "route", "get", str(peer),
                                    "from", str(local), "ipproto", "tcp",
                                    "sport", local_port, "dport", peer_port))
        if len(selected) == 1:
            result["route_iface"] = selected[0].get("dev")
            result["table"] = selected[0].get("table")
        if result["local_on_management"] and result["route_iface"] == management:
            result["status"] = "DIRECT_WIRED"
        else:
            result["reason"] = "tuple route or SSH local address not on designated Ethernet"
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        result["reason"] = "tuple route/address query could not be verified"
    return result


def management_ready(state):
    return state["management_path"]["status"] in ("DIRECT_WIRED", "NO_SSH_SESSION")


def self_test():
    def query_for(dev, bound=True):
        def query(*args):
            if "addr" in args:
                return json.dumps([{"addr_info": [{"local": "2001:db8::2"}]}] if bound else [])
            require(args == ("ip", "-6", "-j", "route", "get", "2001:db8::1",
                             "from", "2001:db8::2", "ipproto", "tcp", "sport",
                             "22022", "dport", "44502"), "wrong route tuple")
            return json.dumps([{"dev": dev, "table": "2022"}])
        return query
    session = "2001:db8::1 44502 2001:db8::2 22022"
    direct = ssh_path("end0", session, query_for("end0"))
    tunneled = ssh_path("end0", session, query_for("Mihomo"))
    other = ssh_path("end0", session, query_for("end0", False))
    require(management_ready({"management_path": direct}), "direct route rejected")
    require(not management_ready({"management_path": tunneled}), "TUN route accepted")
    require(not management_ready({"management_path": other}), "unbound source accepted")
    require(tunneled["route_iface"] == "Mihomo", "missing TUN evidence")
    print("PASS: exact IPv6 SSH tuple; TUN and non-Ethernet source stay blocked")


def snapshot(evidence, management, wifi):
    require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
    require(os.geteuid() != 0, "run as ordinary user")
    mgmt, wlan = safe_iface(management), safe_iface(wifi)
    require(mgmt != wlan and mgmt.is_dir() and wlan.is_dir(), "missing interface")
    require(not (mgmt / "wireless").exists() and not (mgmt / "phy80211").exists(),
            "management interface is wireless")
    require(optional_read(mgmt / "type") == "1" and optional_read(mgmt / "carrier") == "1",
            "wired carrier not established")
    path = ssh_path(management, os.environ.get("SSH_CONNECTION", ""))
    require(shutil.disk_usage(evidence).free >= 512 * 1024**2, "less than 512 MiB free")
    kdir = Path("/lib/modules") / TARGET / "build"
    report, report_digest = reviewed_report(evidence)
    require(sha(kdir / "Module.symvers") == report["kernel_symvers_sha256"] and
            sha(kdir / ".config") == report["kernel_config_sha256"], "kernel build evidence changed")
    return {
        "target": TARGET, "boot_id": optional_read(Path("/proc/sys/kernel/random/boot_id")),
        "management_iface": management, "ssh_route_iface": path["route_iface"],
        "management_path": path, "wifi_iface": wifi,
        "live_firmware": firmware_version(wifi), "firmware_files": firmware_snapshot(),
        "modules": module_snapshot(evidence, report), "report_sha256": report_digest,
    }


def check_stock(state):
    for name in REQUIRED:
        m = state["modules"][name]
        require(m["loaded"] and m["installed_srcversion"] and
                m["loaded_srcversion"] == m["installed_srcversion"],
                "loaded stock identity unresolved: " + name)
    core = state["modules"]["brcmfmac"]
    require(core["candidate_srcversion"], "candidate srcversion absent")
    if state.get("report_sha256") != REBUILT_STOCK_REPORT_SHA:
        require(core["candidate_srcversion"] != core["installed_srcversion"],
                "candidate cannot be distinguished by srcversion")
    # The exact reviewed unpatched rebuild can legitimately have stock's same
    # srcversion. Its explicit digest-verified insmod is observed by the trial
    # runner, not independently distinguished by srcversion.


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path, nargs="?")
    p.add_argument("--inventory-only", action="store_true", help="capture read-only inventory even when the SSH path is unresolved; not a trial baseline")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--management-iface", default="end0")
    p.add_argument("--wifi-iface", default="wlan0")
    args = p.parse_args()
    try:
        if args.self_test:
            self_test()
            return 0
        require(args.evidence is not None, "evidence directory required")
        state = snapshot(args.evidence, args.management_iface, args.wifi_iface)
        check_stock(state)
        state["trial_baseline_eligible"] = management_ready(state) and not args.inventory_only
        print(json.dumps(state, indent=2, sort_keys=True))
        print("MANAGEMENT_ROUTE=" + state["management_path"]["status"], file=sys.stderr)
        if args.inventory_only:
            print("STOCK_RUNTIME_INVENTORY=PASS (not a trial baseline)", file=sys.stderr)
        else:
            require(state["trial_baseline_eligible"], "SSH management path unresolved; use inventory-only or a physical console")
            print("STOCK_RUNTIME_PREFLIGHT=PASS", file=sys.stderr)
        return 0
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        print("STOCK_RUNTIME_PREFLIGHT=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
