#!/usr/bin/env python3
"""Read-only Cypress plugin ABI comparison. Never loads or installs modules."""
import argparse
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

def self_test():
    stock = symvers("0x01 foo drivers/brcmfmac/brcmfmac EXPORT_SYMBOL_GPL BRCMFMAC\n0x02 bar vmlinux EXPORT_SYMBOL")
    need = imports("0x01 foo\n0x02 bar")
    assert compare(need, stock, stock) == ([("foo", "MATCH")], [])
    assert compare(need, stock, {}) == ([("foo", "MISSING")], [])
    bad = symvers("0x01 foo /tmp/brcmfmac EXPORT_SYMBOL_GPL OTHER")
    assert compare(need, stock, bad) == ([("foo", "MISMATCH")], [])
    assert compare({"foo": 3}, stock, stock)[1]
    print("PASS: exact-match, missing, namespace mismatch and stock CRC mismatch")
    return 0

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stock-symvers", type=Path)
    ap.add_argument("--plugin", type=Path, help="explicit stock brcmfmac_cyw module file")
    ap.add_argument("--candidate-symvers", type=Path)
    ap.add_argument("--candidate-module", type=Path)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not all((args.stock_symvers, args.plugin, args.candidate_symvers, args.candidate_module)):
        ap.error("all four evidence paths are required")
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
        needed = imports(run("modprobe", "--show-modversions", plugin))
        rows, failures = compare(needed, symvers(args.stock_symvers.read_text()),
                                 symvers(args.candidate_symvers.read_text()))
        if not plugin_magic or plugin_magic != candidate_magic:
            failures.append("full vermagic mismatch")
        for name, status in rows:
            print(f"{status:8} {name}")
        for err in failures:
            print("BLOCK:", err)
        if failures or any(status != "MATCH" for _, status in rows):
            print("ABI_EXPORT_CHECK=BLOCKED")
            return 1
        print("ABI_EXPORT_CHECK=PASS (symbol evidence only; not load approval)")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print("ABI_EXPORT_CHECK=INCOMPLETE:", exc, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
