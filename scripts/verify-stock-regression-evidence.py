#!/usr/bin/env python3
"""Read-only recheck of #25 and #29 saved compile/ABI evidence."""
import argparse
import json
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
guards = runpy.run_path(str(ROOT / "scripts/verify-stock-local-guards.py"))
TARGET, MODULES, REQUIRED = (base[k] for k in ("TARGET", "MODULES", "REQUIRED"))
sha, run, symvers, imports, compare_exports = (
    base[k] for k in ("sha", "run", "symvers", "imports", "compare_exports"))
PATCHES = dict(guards["PATCHES"])
CHANGED = {
    "brcmfmac/bcdc.c": "66f9be49f9ca61f248a0995f5cbf54b9cb3ec0e8a938382a864711f23362ed94",
    "brcmfmac/core.c": "b57203d0b49cfd64375d35d59bbf1104208285be229edadedcc2e7306787a5a0",
    "brcmfmac/fweh.c": "0fb4184579be30f9b9dd2022ce002b5d3f053249b54e22eda0cb6fa40beab335",
    "brcmfmac/fwsignal.c": "9b0bb81e28ff10012cff31aa8f5023fa73ca2bace320bef99c7f5c30f1c6b787",
}
MAGIC = TARGET + " SMP preempt mod_unload modversions aarch64"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_report(directory, patched):
    report = json.loads((directory / "build-report.json").read_text())
    mode = "stock plus pinned local guards" if patched else "stock-only"
    require(report["mode"] == mode + " compile; installation blocked", "wrong report mode")
    require(report["target"] == TARGET, "wrong report target")
    require(report["failures"] == [], "previous ABI failures")
    require(report["stock_exports"] == report["built_exports"] == 33, "wrong export count")
    require(report["source_manifest_sha256"] == sha(base["MANIFEST"]), "manifest mismatch")
    require(set(report["modules"]) == set(MODULES), "incomplete module evidence")
    if patched:
        require(report["patches"] == PATCHES, "patch mismatch")
        require(report["changed_source_sha256"] == CHANGED, "changed source mismatch")
    else:
        require("patches" not in report and "changed_source_sha256" not in report,
                "unexpected stock patch metadata")
    for name, rel in MODULES.items():
        module = directory / Path(rel).name
        info = report["modules"][name]
        require(module.is_file() and not module.is_symlink(), "missing regular module: " + name)
        require(sha(module) == info["sha256"], "artifact hash mismatch: " + name)
        require(info["vermagic"] == MAGIC, "report vermagic mismatch: " + name)
        require(type(info["imports"]) is int and info["imports"] > 0, "invalid import count")
        if name in REQUIRED:
            require(info["stock_comparison"] is True, "missing stock comparison: " + name)
    return report


def check_abi(directory, report, stock):
    built = symvers(directory / "Module.symvers")
    require(len(built) == 33 and not compare_exports(stock, built), "saved exports differ")
    for name, rel in MODULES.items():
        artifact = directory / Path(rel).name
        info = report["modules"][name]
        require(run("modinfo", "-F", "name", str(artifact)) == name, "module name mismatch")
        require(run("modinfo", "-F", "vermagic", str(artifact)) == MAGIC, "artifact vermagic mismatch")
        actual = imports(run("modprobe", "--show-modversions", str(artifact)))
        namespaces = set(run("modinfo", "-F", "import_ns", str(artifact)).split())
        require(len(actual) == info["imports"], "import count mismatch: " + name)
        for sym, crc in actual.items():
            require(sym in stock and stock[sym][0] == crc, "CRC mismatch: " + sym)
            require(not stock[sym][3] or stock[sym][3] in namespaces, "namespace missing: " + sym)
        if info["stock_comparison"] or name in REQUIRED:
            installed = Path(run("modinfo", "-n", name))
            require(run("modinfo", "-F", "intree", str(installed)) == "Y", "not stock: " + name)
            require(run("modinfo", "-F", "vermagic", str(installed)) == MAGIC, "stock magic mismatch")
            require(imports(run("modprobe", "--show-modversions", str(installed))) == actual,
                    "stock imports differ: " + name)
            require(set(run("modinfo", "-F", "import_ns", str(installed)).split()) == namespaces,
                    "stock namespaces differ: " + name)
    return built


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        report = dict(mode="stock plus pinned local guards compile; installation blocked",
                      target=TARGET, failures=[], stock_exports=33, built_exports=33,
                      source_manifest_sha256=sha(base["MANIFEST"]), patches=PATCHES,
                      changed_source_sha256=CHANGED, modules={})
        for name, rel in MODULES.items():
            artifact = directory / Path(rel).name
            artifact.write_bytes(name.encode())
            report["modules"][name] = dict(sha256=sha(artifact), vermagic=MAGIC,
                                           imports=1, stock_comparison=True)
        path = directory / "build-report.json"
        path.write_text(json.dumps(report))
        read_report(directory, True)
        artifact.write_bytes(b"tampered")
        try:
            read_report(directory, True)
        except ValueError as exc:
            require("artifact hash mismatch" in str(exc), "unexpected rejection")
        else:
            raise ValueError("tampered artifact accepted")
        print("PASS: report metadata acceptance and tampered artifact rejection (synthetic)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock_output", type=Path, nargs="?")
    parser.add_argument("guard_output", type=Path, nargs="?")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        if args.self_test:
            return self_test()
        require(args.stock_output and args.guard_output, "both evidence directories required")
        require(args.stock_output.resolve() != args.guard_output.resolve(), "distinct evidence required")
        require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
        for name, digest in PATCHES.items():
            require(sha(ROOT / "patches" / name) == digest, "repository patch mismatch")
        kdir = Path("/lib/modules") / TARGET / "build"
        table = kdir / "Module.symvers"
        kernel_hash, config_hash = sha(table), sha(kdir / ".config")
        stock = symvers(table)
        results = []
        for directory, patched in ((args.stock_output, False), (args.guard_output, True)):
            report = read_report(directory, patched)
            require(report["kernel_symvers_sha256"] == kernel_hash, "kernel export table changed")
            require(report["kernel_config_sha256"] == config_hash, "kernel config changed")
            results.append(check_abi(directory, report, stock))
            print(("GUARD" if patched else "STOCK") + "_SAVED_EVIDENCE=PASS")
            print("REPORT_SHA256=" + sha(directory / "build-report.json"))
        require(results[0] == results[1], "stock and guards export tables differ")
        require(sha(table) == kernel_hash and sha(kdir / ".config") == config_hash,
                "kernel evidence changed during check")
        print("REGRESSION_EVIDENCE=PASS (33 exports; 5 modules per build)")
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print("REGRESSION_EVIDENCE=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
