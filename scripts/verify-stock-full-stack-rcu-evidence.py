#!/usr/bin/env python3
"""Read-only, exact-target review of the retained #36 RCU-only ABI delta.

Does not change the strict baseline, rebuild, load modules or authorize installation.
"""
import argparse
import json
from pathlib import Path
import platform
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
guards = runpy.run_path(str(ROOT / "scripts/verify-stock-local-guards.py"))
TARGET, MODULES = base["TARGET"], base["MODULES"]
sha, run, symvers, imports, compare_exports, import_delta = (
    base[k] for k in ("sha", "run", "symvers", "imports", "compare_exports", "import_delta"))
PATCHES = dict(guards["PATCHES"] + base["FULL_PATCHES"])
REPORT_SHA = "141cc64dc751cae87b7ca8f264cd992fcea40e2db64d11003b3549a638435faf"
MAGIC = TARGET + " SMP preempt mod_unload modversions aarch64"
RCU = {"__rcu_read_lock": 0x8d522714, "__rcu_read_unlock": 0x2469810f,
       "synchronize_rcu": 0x6091797f}
GPL_LICENSES = {"GPL", "GPL v2", "GPL and additional rights",
                "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def regular(path):
    require(path.is_file() and not path.is_symlink(), "missing regular file: " + str(path))
    return path


def expected_delta(name):
    return {"added": sorted(RCU) if name == "brcmfmac" else [],
            "removed": [], "crc_changed": []}


def check_delta(name, original, candidate, stock):
    require(import_delta(original, candidate) == expected_delta(name),
            "unexpected import delta: " + name)
    if name == "brcmfmac":
        for sym, crc in RCU.items():
            require(stock.get(sym) == (crc, "vmlinux", "EXPORT_SYMBOL_GPL", ""),
                    "unexpected RCU export metadata: " + sym)
            require(candidate.get(sym) == crc, "unexpected RCU CRC: " + sym)


def verify(directory):
    require(platform.machine() == "aarch64" and platform.release() == TARGET,
            "wrong target")
    report_path = regular(directory / "build-report.json")
    require(sha(report_path) == REPORT_SHA, "report differs from owner-reviewed #36 evidence")
    report = json.loads(report_path.read_text())
    require(report["target"] == TARGET and
            report["mode"] == "stock plus full safety stack compile; installation blocked",
            "wrong report target/mode")
    require(report["failures"] == ["import set differs from installed: brcmfmac"],
            "unexpected strict ABI result")
    require(report["stock_exports"] == report["built_exports"] == 33,
            "unexpected export counts")
    require(report["source_manifest_sha256"] == sha(base["MANIFEST"]),
            "manifest mismatch")
    require(report["patches"] == PATCHES, "patch list mismatch")
    require(set(report["changed_source_sha256"]) == base["FULL_FILES"],
            "changed paths mismatch")
    for name, digest in PATCHES.items():
        require(sha(regular(ROOT / "patches" / name)) == digest,
                "patch hash mismatch: " + name)
    require(set(report["modules"]) == set(MODULES), "incomplete module evidence")
    kdir = Path("/lib/modules") / TARGET / "build"
    table, config = kdir / "Module.symvers", kdir / ".config"
    require(sha(table) == report["kernel_symvers_sha256"], "kernel symvers changed")
    require(sha(config) == report["kernel_config_sha256"], "kernel config changed")
    stock = symvers(table)
    saved_table = regular(directory / "Module.symvers")
    built = symvers(saved_table)
    saved_table_hash = sha(saved_table)
    require(len(built) == 33 and not compare_exports(stock, built),
            "saved exports mismatch")
    installed_modules = {}
    saved_modules = {}
    for name, rel in MODULES.items():
        info = report["modules"][name]
        artifact = regular(directory / Path(rel).name)
        require(sha(artifact) == info["sha256"], "artifact hash mismatch: " + name)
        require(info["stock_comparison"] is True and info["vermagic"] == MAGIC and
                info["import_delta"] == expected_delta(name), "unexpected report metadata: " + name)
        installed = Path(run("modinfo", "-n", name)).resolve(strict=True)
        require(run("modinfo", "-F", "intree", str(installed)) == "Y", "not stock: " + name)
        installed_modules[name] = (installed, sha(installed))
        saved_modules[artifact] = info["sha256"]
        for module in (artifact, installed):
            require(run("modinfo", "-F", "name", str(module)) == name,
                    "module name mismatch: " + name)
            require(run("modinfo", "-F", "vermagic", str(module)) == MAGIC,
                    "vermagic mismatch: " + name)
        actual = imports(run("modprobe", "--show-modversions", str(artifact)))
        original = imports(run("modprobe", "--show-modversions", str(installed)))
        require(len(actual) == info["imports"], "import count mismatch: " + name)
        namespaces = set(run("modinfo", "-F", "import_ns", str(artifact)).split())
        require(namespaces == set(run("modinfo", "-F", "import_ns", str(installed)).split()),
                "namespace set mismatch: " + name)
        for sym, crc in actual.items():
            require(sym in stock and stock[sym][0] == crc, "import CRC mismatch: " + sym)
            require(not stock[sym][3] or stock[sym][3] in namespaces,
                    "namespace missing: " + sym)
        check_delta(name, original, actual, stock)
        if name == "brcmfmac":
            license = run("modinfo", "-F", "license", str(artifact))
            require(license in GPL_LICENSES and
                    license == run("modinfo", "-F", "license", str(installed)),
                    "GPL export licensing mismatch")
    for name, (path, digest) in installed_modules.items():
        require(Path(run("modinfo", "-n", name)).resolve(strict=True) == path and
                sha(path) == digest, "installed module changed: " + name)
    for path, digest in saved_modules.items():
        require(sha(path) == digest, "saved module changed")
    require(sha(table) == report["kernel_symvers_sha256"] and
            sha(config) == report["kernel_config_sha256"] and
            sha(report_path) == REPORT_SHA and sha(saved_table) == saved_table_hash,
            "evidence changed during review")
    print("STRICT_STOCK_ABI=BLOCKED (original import-set gate unchanged)")
    print("RCU_IMPORT_DELTA=PASS (3 exact additions; no removed or changed imports)")
    print("FULL_STACK_SAVED_ABI_REVIEW=PASS (33 exports; 5 modules; scoped RCU delta)")
    print("REPORT_SHA256=" + REPORT_SHA)


def self_test():
    stock = {sym: (crc, "vmlinux", "EXPORT_SYMBOL_GPL", "") for sym, crc in RCU.items()}
    orig = {"existing": 1}
    built = dict(orig, **RCU)
    check_delta("brcmfmac", orig, built, stock)
    check_delta("brcmutil", orig, orig, stock)
    for fn in (
        lambda: check_delta("brcmfmac", orig, dict(built, unexpected=3), stock),
        lambda: check_delta("brcmfmac", orig, dict(built, existing=2), stock),
        lambda: check_delta("brcmfmac", orig, RCU, stock),
        lambda: check_delta("brcmfmac", orig, built, dict(stock, synchronize_rcu=(1, "vmlinux", "EXPORT_SYMBOL_GPL", ""))),
        lambda: check_delta("brcmfmac", orig, built, dict(stock, synchronize_rcu=(RCU["synchronize_rcu"], "vmlinux", "EXPORT_SYMBOL", ""))),
        lambda: check_delta("brcmfmac", orig, built, dict(stock, synchronize_rcu=(RCU["synchronize_rcu"], "vmlinux", "EXPORT_SYMBOL_GPL", "OTHER"))),
        lambda: check_delta("brcmutil", orig, built, stock),
    ):
        try:
            fn()
        except ValueError:
            continue
        raise ValueError("negative self-test accepted")
    print("PASS: exact RCU delta and unexpected import, CRC, export kind, namespace rejection (synthetic)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path, nargs="?")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    try:
        if args.self_test:
            self_test()
        else:
            require(args.directory is not None, "saved #36 evidence directory required")
            verify(args.directory)
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print("FULL_STACK_SAVED_ABI_REVIEW=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
