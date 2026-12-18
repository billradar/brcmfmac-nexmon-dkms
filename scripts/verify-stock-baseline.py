#!/usr/bin/env python3
"""Compile-only stock brcm80211 baseline or pinned local guards; compare exact ABI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "patches/stock-brcm80211-6.18.67-full.sha256"
TARGET = "6.18.67+rpt-rpi-v8"
MODULES = {
    "brcmutil": "brcmutil/brcmutil.ko",
    "brcmfmac": "brcmfmac/brcmfmac.ko",
    "brcmfmac_cyw": "brcmfmac/cyw/brcmfmac-cyw.ko",
    "brcmfmac_wcc": "brcmfmac/wcc/brcmfmac-wcc.ko",
    "brcmfmac_bca": "brcmfmac/bca/brcmfmac-bca.ko",
}
REQUIRED = {"brcmutil", "brcmfmac", "brcmfmac_cyw"}

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()

def checked_files(source):
    entries = {}
    for row in MANIFEST.read_text().splitlines():
        digest, name = row.split(maxsplit=1)
        rel = Path(name)
        if rel.is_absolute() or ".." in rel.parts or rel in entries:
            raise ValueError("unsafe or duplicate manifest path")
        p = source / rel
        if not p.is_file() or p.is_symlink() or sha(p) != digest:
            raise ValueError("stock source mismatch: " + name)
        entries[rel] = digest
    if not entries:
        raise ValueError("empty manifest")
    return entries

def symvers(path):
    result = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) not in (4, 5):
            raise ValueError("invalid Module.symvers record")
        crc, name, provider, kind = fields[:4]
        data = (int(crc, 16), Path(provider).name.replace("-", "_"),
                kind, fields[4] if len(fields) == 5 else "")
        if name in result and result[name] != data:
            raise ValueError("ambiguous symbol: " + name)
        result[name] = data
    return result

def imports(text):
    result = {}
    for line in text.splitlines():
        crc, name = line.split()
        data = int(crc, 16)
        if name in result and result[name] != data:
            raise ValueError("ambiguous import: " + name)
        result[name] = data
    if not result:
        raise ValueError("no versioned imports")
    return result

def compare_exports(stock, built):
    wanted = {k: v for k, v in stock.items() if v[1] in MODULES}
    if not wanted or not any(v[1] == "brcmfmac" for v in wanted.values()):
        raise ValueError("stock export evidence incomplete")
    return [name for name in sorted(wanted.keys() | built.keys())
            if wanted.get(name) != built.get(name)]

def self_test():
    stock = {"x": (1, "brcmfmac", "EXPORT_SYMBOL_GPL", "BRCMFMAC"),
             "y": (2, "vmlinux", "EXPORT_SYMBOL", "")}
    assert compare_exports(stock, {"x": stock["x"]}) == []
    assert compare_exports(stock, {}) == ["x"]
    assert compare_exports(stock, {"x": (1, "brcmfmac", "EXPORT_SYMBOL_GPL", "")}) == ["x"]
    assert compare_exports(stock, {"x": stock["x"], "z": stock["x"]}) == ["z"]
    assert imports("0x01 x\n0x02 y") == {"x": 1, "y": 2}
    print("PASS: exact exports, missing exports, namespace mismatch, extra exports, imports")
    return 0

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path, nargs="?")
    ap.add_argument("--output", type=Path)
    ap.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--source-only", action="store_true")
    ap.add_argument("--local-guards", action="store_true",
                    help="apply only the two pinned stock guard patches to the build copy")
    args = ap.parse_args()
    if args.local_guards and (args.source_only or args.self_test):
        ap.error("--local-guards requires an exact-target compile")
    label = "GUARDS" if args.local_guards else "STOCK"
    if args.self_test:
        return self_test()
    if args.source is None:
        ap.error("supply full stock brcm80211 source directory")
    try:
        files = checked_files(args.source)
        print(f"STOCK_FULL_SOURCE=PASS ({len(files)} pinned files)", flush=True)
        if args.source_only:
            return 0
        if os.geteuid() == 0 or platform.machine() != "aarch64" or platform.release() != TARGET:
            raise ValueError("run as ordinary user on exact ARM64 target")
        if args.output is None or args.output.exists():
            raise ValueError("fresh --output directory required")
        output = args.output.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        if run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) in ("tmpfs", "ramfs"):
            raise ValueError("disk-backed workspace required")
        if shutil.disk_usage(output.parent).free < 2 * 1024**3:
            raise ValueError("at least 2 GiB available required")
        kdir = Path("/lib/modules") / TARGET / "build"
        stock_table = kdir / "Module.symvers"
        if run("make", "-s", "-C", str(kdir), "kernelrelease") != TARGET:
            raise ValueError("header release mismatch")
        config = (kdir / ".config").read_text().splitlines()
        for item in ("CONFIG_BRCMUTIL=m", "CONFIG_BRCMFMAC=m",
                     "CONFIG_BRCMFMAC_SDIO=y", "CONFIG_BRCMFMAC_PROTO_BCDC=y",
                     "CONFIG_MODVERSIONS=y"):
            if item not in config:
                raise ValueError("required config absent: " + item)
        baseline = {}
        for name in MODULES:
            try:
                path = Path(run("modinfo", "-n", name)).resolve(strict=True)
            except (OSError, subprocess.CalledProcessError):
                if name in REQUIRED:
                    raise ValueError("required stock module missing: " + name)
                continue
            if run("modinfo", "-F", "intree", str(path)) != "Y":
                raise ValueError("not in-tree stock: " + name)
            baseline[name] = (path, sha(path))
        stock_hash = sha(stock_table)
        config_hash = sha(kdir / ".config")
        stock = symvers(stock_table)
        magic = run("modinfo", "-F", "vermagic", str(baseline["brcmfmac"][0]))
        if not magic or magic.split()[0] != TARGET:
            raise ValueError("stock vermagic mismatch")
        output.mkdir(exist_ok=False)
        with tempfile.TemporaryDirectory(prefix="stock-build-", dir=output) as tmp:
            tree = Path(tmp) / "brcm80211"
            for rel, digest in files.items():
                p = tree / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(args.source / rel, p)
                if sha(p) != digest:
                    raise ValueError("stock source changed during copy: " + str(rel))
            applied = {}
            changed = {}
            if args.local_guards:
                helper = runpy.run_path(str(ROOT / "scripts/verify-stock-local-guards.py"))
                applied = helper["prepare_local_guards"](tree)
                for rel, digest in files.items():
                    actual = sha(tree / rel)
                    if actual != digest:
                        changed[str(rel)] = actual
                expected = {"brcmfmac/bcdc.c", "brcmfmac/core.c",
                            "brcmfmac/fweh.c", "brcmfmac/fwsignal.c"}
                if set(changed) != expected:
                    raise ValueError("unexpected guard source changes")
                if {p.relative_to(tree) for p in tree.rglob("*") if p.is_file()} != set(files):
                    raise ValueError("unexpected added or removed source files")
            # Exclude unrelated SoftMAC from this external build. Keep target
            # configuration for FullMAC, utilities and vendor modules.
            subprocess.run(["make", "-C", str(kdir), "M=" + str(tree),
                            "CONFIG_BRCMSMAC=n", "modules", "-j" + str(args.jobs)], check=True)
            table = tree / "Module.symvers"
            built = symvers(table)
            failures = ["export mismatch: " + name for name in compare_exports(stock, built)]
            report = {"target": TARGET,
                      "mode": ("stock plus pinned local guards" if args.local_guards else "stock-only")
                              + " compile; installation blocked",
                      "source_manifest_sha256": sha(MANIFEST),
                      "kernel_symvers_sha256": stock_hash,
                      "kernel_config_sha256": config_hash, "modules": {},
                      "stock_exports": sum(v[1] in MODULES for v in stock.values()),
                      "built_exports": len(built), "failures": failures}
            if args.local_guards:
                report["patches"] = applied
                report["changed_source_sha256"] = changed
            shutil.copyfile(table, output / "Module.symvers")
            for name, rel in MODULES.items():
                module = tree / rel
                if run("modinfo", "-F", "name", str(module)) != name:
                    failures.append("module name mismatch: " + name)
                imps = imports(run("modprobe", "--show-modversions", str(module)))
                for sym, crc in imps.items():
                    if sym not in stock or stock[sym][0] != crc:
                        failures.append(f"{name}: import mismatch: {sym}")
                actual_magic = run("modinfo", "-F", "vermagic", str(module))
                if actual_magic != magic:
                    failures.append("vermagic mismatch: " + name)
                namespaces = set(run("modinfo", "-F", "import_ns", str(module)).split())
                for sym in imps:
                    if sym in stock and stock[sym][3] and stock[sym][3] not in namespaces:
                        failures.append(f"{name}: missing namespace {stock[sym][3]}")
                if name in baseline:
                    orig = baseline[name][0]
                    if imports(run("modprobe", "--show-modversions", str(orig))) != imps:
                        failures.append("import set differs from installed: " + name)
                    if set(run("modinfo", "-F", "import_ns", str(orig)).split()) != namespaces:
                        failures.append("namespace set differs from installed: " + name)
                dst = output / module.name
                shutil.copyfile(module, dst)
                report["modules"][name] = {"sha256": sha(dst), "imports": len(imps),
                    "vermagic": actual_magic, "stock_comparison": name in baseline}
            for name, (path, digest) in baseline.items():
                if sha(path) != digest or Path(run("modinfo", "-n", name)).resolve() != path:
                    failures.append("stock module changed: " + name)
            if sha(stock_table) != stock_hash or sha(kdir / ".config") != config_hash:
                failures.append("kernel header evidence changed")
            (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
            print(label + "_COMPILE_ONLY=PASS")
            print(f"{label}_EXPORTS={report['stock_exports']} BUILT_EXPORTS={len(built)}")
            for failure in failures:
                print("BLOCK:", failure)
            print(label + "_ABI=" + ("BLOCKED" if failures else "PASS"))
            return 1 if failures else 0
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(("GUARDS" if args.local_guards else "STOCK_BASELINE") + "=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED")

if __name__ == "__main__":
    sys.exit(main())
