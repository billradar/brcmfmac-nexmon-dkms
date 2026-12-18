#!/usr/bin/env python3
"""Read-only installed vs retained unpatched module comparison; never load modules."""
import argparse
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import platform
import runpy
import shlex
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
pre = runpy.run_path(str(ROOT / "scripts/verify-stock-runtime-preflight.py"))
NAMES = ("brcmutil", "brcmfmac", "brcmfmac_cyw")
FIELDS = ("srcversion", "vermagic", "intree", "depends", "parm", "parmtype")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def unpack(path):
    data = path.read_bytes()
    if path.suffix == ".xz":
        return lzma.decompress(data)
    if path.suffix == ".gz":
        return gzip.decompress(data)
    if path.suffix == ".zst":
        return subprocess.check_output(["zstd", "-dc", "--", str(path)])
    return data

def sections(data):
    # ARM64 target uses little-endian ELF64 relocatable kernel modules.
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("not little-endian ELF64")
    hdr = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    if hdr[1] != 1 or hdr[2] != 183:
        raise ValueError("not ARM64 relocatable ELF")
    off, entsize, count, strings = hdr[6], hdr[11], hdr[12], hdr[13]
    if entsize != 64 or not 0 < strings < count or off + count * entsize > len(data):
        raise ValueError("unsupported section table")
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, off + i * entsize)
            for i in range(count)]
    def payload(row):
        start, size = row[4:6]
        if start + size > len(data):
            raise ValueError("section outside ELF")
        return data[start:start + size]
    names = payload(rows[strings])
    out = {}
    for row in rows:
        nameoff, kind, flags = row[:3]
        if not (flags & 2 or kind in (4, 9)): # allocated or relocation
            continue
        end = names.find(b"\0", nameoff)
        if end < 0:
            raise ValueError("invalid section name")
        name = names[nameoff:end].decode("ascii")
        if name in out:
            raise ValueError("duplicate section " + name)
        out[name] = {"size": row[5], "flags": flags, "type": kind,
                     "sha256": None if kind == 8 else digest(payload(row))}
    return out

def options():
    config = pre["run"]("modprobe", "-c")
    results = []
    for line in config.splitlines():
        if not line.startswith("options "):
            continue
        fields = shlex.split(line)
        if len(fields) >= 2 and fields[1].replace("-", "_") in NAMES:
            results.append(line)
    return results

def live_params(name):
    result = {}
    for p in sorted((Path("/sys/module") / name / "parameters").glob("*")):
        try:
            result[p.name] = p.read_text().strip()
        except PermissionError:
            result[p.name] = "UNREADABLE (permission)"
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path)
    p.add_argument("baseline", type=Path)
    a = p.parse_args()
    try:
        pre["require"](platform.machine() == "aarch64" and platform.release() == pre["TARGET"], "wrong target")
        report, report_sha = pre["reviewed_report"](a.evidence)
        pre["require"](report_sha == pre["REBUILT_STOCK_REPORT_SHA"], "requires exact unpatched report")
        state = pre["module_snapshot"](a.evidence, report)
        baseline = json.loads(a.baseline.read_text())
        pre["require"](baseline["report_sha256"] == report_sha and baseline["target"] == pre["TARGET"], "wrong baseline")
        pre["check_stock"]({"modules": state, "report_sha256": report_sha})
        result = {"target": pre["TARGET"], "report_sha256": report_sha,
                  "modprobe_options": options(),
                  "kernel_module_options": [x for x in shlex.split(Path("/proc/cmdline").read_text())
                      if x.partition(".")[0].replace("-", "_") in NAMES and "." in x],
                  "modules": {}}
        kdir = Path("/lib/modules") / pre["TARGET"] / "build"
        for key, filename in (("kernel_config_sha256", ".config"), ("kernel_symvers_sha256", "Module.symvers")):
            pre["require"](pre["sha"](kdir / filename) == report[key], "kernel build evidence changed: " + filename)
        for name in NAMES:
            meta = state[name]
            pre["require"](meta["installed_sha256"] == baseline["modules"][name]["installed_sha256"], "installed bytes changed: " + name)
            orig = Path(meta["installed_path"])
            built = a.evidence / Path(pre["MODULES"][name]).name
            old, new = unpack(orig), unpack(built)
            pre["require"](pre["sha"](orig) == meta["installed_sha256"] and digest(new) == meta["candidate_sha256"], "artifact changed")
            s1, s2 = sections(old), sections(new)
            changed = {k: {"installed": s1.get(k), "rebuilt": s2.get(k)}
                       for k in sorted(s1.keys() | s2.keys()) if s1.get(k) != s2.get(k)}
            result["modules"][name] = {
                "installed_path": str(orig),
                "unpacked_sha256": {"installed": digest(old), "rebuilt": digest(new)},
                "metadata": {f: {"installed": pre["info"](f, orig), "rebuilt": pre["info"](f, built)} for f in FIELDS},
                "live_parameters": live_params(name),
                "allocated_or_relocation_sections_changed": list(changed),
                "executable_sections_changed": [k for k, v in changed.items() if any(
                    section and section["flags"] & 4 for section in v.values())],
                "section_details": changed}
        print(json.dumps(result, indent=2, sort_keys=True))
        print("STOCK_BUILD_RUNTIME_INVENTORY=PASS (differences require review)", file=sys.stderr)
        return 0
    except (OSError, ValueError, KeyError, TypeError, struct.error, subprocess.CalledProcessError) as exc:
        print("STOCK_BUILD_RUNTIME_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED", file=sys.stderr)

if __name__ == "__main__":
    sys.exit(main())
