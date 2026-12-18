#!/usr/bin/env python3
"""Read-only Cypress plugin ABI comparison. Never loads or installs modules."""
import argparse
import hashlib
import json
import runpy
from pathlib import Path
import subprocess
import sys

def symvers(text):
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        values = line.split()
        if len(values) not in (4, 5):
            raise ValueError("unexpected Module.symvers record")
        crc, symbol, provider, export = values[:4]
        record = (int(crc, 16), Path(provider).name, export,
                  values[4] if len(values) == 5 else "")
        if symbol in out and out[symbol] != record:
            raise ValueError("ambiguous symbol: " + symbol)
        out[symbol] = record
    return out

def imports(text):
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        crc, name = line.split()
        val = int(crc, 16)
        if name in out and out[name] != val:
            raise ValueError("ambiguous import: " + name)
        out[name] = val
    if not out:
        raise ValueError("no versioned imports")
    return out

def compare(needed, stock, candidate):
    rows = []
    failures = []
    for name, crc in sorted(needed.items()):
        if name not in stock or stock[name][0] != crc:
            failures.append(name + ": stock symbol missing or CRC mismatch")
            continue
        expected = stock[name]
        if expected[1] != "brcmfmac":
            continue
        if name not in candidate:
            rows.append((name, "MISSING"))
        elif candidate[name] != expected:
            rows.append((name, "MISMATCH"))
        else:
            rows.append((name, "MATCH"))
    if not rows:
        failures.append("no stock brcmfmac imports discovered")
    return rows, failures

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_report(report, module_hash, symvers_hash, magic, target,
                    manifest_hash, patches):
    if not isinstance(report, dict):
        raise ValueError("build report must be an object")
    expected = {
        "mode": "compile-only; installation blocked",
        "target": target,
        "module_sha256": module_hash,
        "symvers_sha256": symvers_hash,
        "vermagic": magic,
        "source_manifest_sha256": manifest_hash,
        "patches": patches,
    }
    for key, value in expected.items():
        if report.get(key) != value:
            raise ValueError("build report mismatch: " + key)
    if not magic or magic.split()[0] != target:
        raise ValueError("candidate kernel release mismatch")


def stack_identity():
    root = Path(__file__).resolve().parent.parent
    verifier = runpy.run_path(str(root / "scripts/verify-v3-stack.py"))
    patches = dict(verifier["PATCHES"])
    for name, digest in patches.items():
        if sha(root / "patches" / name) != digest:
            raise ValueError("local reviewed patch differs: " + name)
    return (verifier["TARGET"],
            sha(root / "patches/source-p0-p1-v2.sha256"), patches)


def namespace_check(needed, stock, namespaces):
    return sorted({stock[name][3] for name in needed
                   if name in stock and stock[name][1] == "brcmfmac"
                   and stock[name][3] and stock[name][3] not in namespaces})


def self_test():
    stock = symvers("0x01 foo drivers/brcmfmac/brcmfmac EXPORT_SYMBOL_GPL BRCMFMAC\n0x02 bar vmlinux EXPORT_SYMBOL")
    need = imports("0x01 foo\n0x02 bar")
    assert compare(need, stock, stock) == ([("foo", "MATCH")], [])
    assert compare(need, stock, {}) == ([("foo", "MISSING")], [])
    bad = symvers("0x01 foo /tmp/brcmfmac EXPORT_SYMBOL_GPL OTHER")
    assert compare(need, stock, bad) == ([("foo", "MISMATCH")], [])
    assert compare({"foo": 3}, stock, stock)[1]
    assert namespace_check(need, stock, {"BRCMFMAC"}) == []
    assert namespace_check(need, stock, set()) == ["BRCMFMAC"]
    args = ("a", "b", "6.18 SMP", "6.18", "c", {"p.patch": "d"})
    report = dict(mode="compile-only; installation blocked", target=args[3],
                  module_sha256=args[0], symvers_sha256=args[1],
                  vermagic=args[2], source_manifest_sha256=args[4],
                  patches=args[5])
    validate_report(report, *args)
    for key in report:
        for bad_report in ({**report, key: "wrong"},
                           {k: v for k, v in report.items() if k != key}):
            try:
                validate_report(bad_report, *args)
            except ValueError:
                pass
            else:
                raise AssertionError("accepted invalid report: " + key)
    print("PASS: export CRC/namespace and all report fields (missing/mismatch)")
    return 0

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stock-symvers", type=Path)
    ap.add_argument("--plugin", type=Path, help="explicit stock brcmfmac_cyw module file")
    ap.add_argument("--candidate-symvers", type=Path)
    ap.add_argument("--candidate-module", type=Path)
    ap.add_argument("--build-report", type=Path, help="report from verify-v3-stack.py")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not all((args.stock_symvers, args.plugin, args.candidate_symvers, args.candidate_module, args.build_report)):
        ap.error("all five evidence paths are required")
    def run(*cmd):
        return subprocess.check_output(cmd, text=True).strip()
    try:
        plugin = str(args.plugin.resolve(strict=True))
        module = str(args.candidate_module.resolve(strict=True))
        if run("modinfo", "-F", "name", plugin) != "brcmfmac_cyw":
            raise ValueError("unexpected stock plugin name")
        if run("modinfo", "-F", "intree", plugin) != "Y":
            raise ValueError("plugin is not the in-tree stock module")
        if run("modinfo", "-F", "name", module) != "brcmfmac":
            raise ValueError("unexpected candidate module name")
        plugin_magic = run("modinfo", "-F", "vermagic", plugin)
        candidate_magic = run("modinfo", "-F", "vermagic", module)
        candidate_hash = sha(Path(module))
        versions_hash = sha(args.candidate_symvers)
        target, manifest_hash, patches = stack_identity()
        validate_report(json.loads(args.build_report.read_text()), candidate_hash,
                        versions_hash, candidate_magic, target, manifest_hash, patches)
        needed = imports(run("modprobe", "--show-modversions", plugin))
        stock = symvers(args.stock_symvers.read_text())
        candidate = symvers(args.candidate_symvers.read_text())
        rows, failures = compare(needed, stock, candidate)
        namespaces = set(run("modinfo", "-F", "import_ns", plugin).split())
        for namespace in namespace_check(needed, stock, namespaces):
            failures.append("stock plugin lacks namespace import: " + namespace)
        if sha(Path(module)) != candidate_hash or sha(args.candidate_symvers) != versions_hash:
            failures.append("candidate evidence changed during audit")
        if not plugin_magic or plugin_magic != candidate_magic:
            failures.append("full vermagic mismatch")
        for name, status in rows:
            print(f"{status:8} {name}")
        for err in failures:
            print("BLOCK:", err)
        if failures or any(status != "MATCH" for _, status in rows):
            print("ABI_EXPORT_CHECK=BLOCKED")
            return 1
        print("ABI_EXPORT_CHECK=PASS (report-bound symbol evidence only; not load approval)")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print("ABI_EXPORT_CHECK=INCOMPLETE:", exc, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
