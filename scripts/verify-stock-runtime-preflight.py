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


def module_snapshot(evidence):
    report_file = evidence / "build-report.json"
    require(report_file.is_file() and not report_file.is_symlink() and sha(report_file) == REPORT_SHA,
            "reviewed report mismatch")
    report = json.loads(report_file.read_text())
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


def snapshot(evidence, management, wifi):
    require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
    require(os.geteuid() != 0, "run as ordinary user")
    mgmt, wlan = safe_iface(management), safe_iface(wifi)
    require(mgmt != wlan and mgmt.is_dir() and wlan.is_dir(), "missing interface")
    require(not (mgmt / "wireless").exists() and not (mgmt / "phy80211").exists(),
            "management interface is wireless")
    require(optional_read(mgmt / "type") == "1" and optional_read(mgmt / "carrier") == "1",
            "wired carrier not established")
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    route = None
    if ssh:
        require(len(ssh) == 4, "invalid SSH_CONNECTION")
        peer = str(ipaddress.ip_address(ssh[0]))
        selected = json.loads(run("ip", "-j", "route", "get", peer))
        require(len(selected) == 1 and selected[0].get("dev") == management,
                "SSH route not through designated Ethernet")
        route = management
    require(shutil.disk_usage(evidence).free >= 512 * 1024**2, "less than 512 MiB free")
    kdir = Path("/lib/modules") / TARGET / "build"
    report = json.loads((evidence / "build-report.json").read_text())
    require(sha(kdir / "Module.symvers") == report["kernel_symvers_sha256"] and
            sha(kdir / ".config") == report["kernel_config_sha256"], "kernel build evidence changed")
    return {
        "target": TARGET, "boot_id": optional_read(Path("/proc/sys/kernel/random/boot_id")),
        "management_iface": management, "ssh_route_iface": route, "wifi_iface": wifi,
        "live_firmware": firmware_version(wifi), "firmware_files": firmware_snapshot(),
        "modules": module_snapshot(evidence), "report_sha256": REPORT_SHA,
    }


def check_stock(state):
    for name in REQUIRED:
        m = state["modules"][name]
        require(m["loaded"] and m["installed_srcversion"] and
                m["loaded_srcversion"] == m["installed_srcversion"],
                "loaded stock identity unresolved: " + name)
    require(state["modules"]["brcmfmac"]["candidate_srcversion"] and
            state["modules"]["brcmfmac"]["candidate_srcversion"] !=
            state["modules"]["brcmfmac"]["installed_srcversion"],
            "candidate cannot be distinguished by srcversion")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path)
    p.add_argument("--management-iface", default="end0")
    p.add_argument("--wifi-iface", default="wlan0")
    args = p.parse_args()
    try:
        state = snapshot(args.evidence, args.management_iface, args.wifi_iface)
        check_stock(state)
        print(json.dumps(state, indent=2, sort_keys=True))
        print("STOCK_RUNTIME_PREFLIGHT=PASS", file=sys.stderr)
        return 0
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        print("STOCK_RUNTIME_PREFLIGHT=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
