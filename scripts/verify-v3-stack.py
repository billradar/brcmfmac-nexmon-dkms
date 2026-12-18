#!/usr/bin/env python3
"""Verify reviewed source and patch stack; optional isolated target compile only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PATCHES = [
    ("p0-p1-v3a-init.patch", "851abf3e8d0cc2a9de5ba82c29ac4d7db53f4b4012c68d47a993d58f09a1d2e8"),
    ("v3b-monitor-rx.patch", "387d474a375fac31b33073a88e977964acffbe7b6b5506e173c1032508bb7f83"),
    ("v3c-fweh-stop.patch", "effac1f5f7cd7cef525d37de4b1152c91461a9040391ba10707f9a3f6684c463"),
    ("v3c-fweh-bounds.patch", "a2b3e5fa52f19c76bdea7779e305a086883d9cc065849c7ff3da59eb2005d5bb"),
    ("v3d-rx-reorder-accounting.patch", "17c2fd5edb249046b203bf00d45c7ab0ac6e2c4ea193ca45987d96cab0b4b2db"),
    ("v3e-rx-reorder-window.patch", "092b3b31a738f6797f4345f81acb68ad8a9463895116a29a46d6c531c684ab1f"),
    ("v3f-rx-reorder-ownership.patch", "4dc86d3695aaf3d42bad7521cd321b8abc6d8762ec7ae0da46123793606e10e4"),
    ("v3h-duplicate-interface-cleanup.patch", "78ca7d5a53ca02defa939fca189313b7dbd01d259de152e0c4b60423cf8ab637"),
    ("v3i-bcdc-rx-admission.patch", "0629007ea319b61ccf00f684fb6f8f98ddcc3b906e360c8f8407ae976142e059"),
    ("v3j-event-delete-handoff.patch", "7575e6e110d44806a3e3bf7e42920e62af6e757697c3d616bb9e9514ce8c54b3"),
    ("v3k-tx-ownership.patch", "8455cc47e7072c5024072e5ff770eeaf807076057fe6aadb03281f770d4f824f"),
    ("v3l-registration-failure.patch", "06e349cd703341f816f387e005fdf230cf781f46ffe8ed9f04ce3b62559ec409"),
    ("v3m-rx-lock-contract.patch", "20f7d791af36616a32e572e03f97ee5f842a7a51101a2a0268aacfefa8ae5cea"),
]
TARGET = "6.18.67+rpt-rpi-v8"

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify_copy(source, target, manifest):
    for line in manifest.read_text().splitlines():
        expected, name = line.split(maxsplit=1)
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("unsafe manifest path")
        input_path = source / relative
        if not input_path.is_file() or input_path.is_symlink() or sha(input_path) != expected:
            raise ValueError("reviewed source differs: " + name)
        output_path = target / relative
        output_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(input_path, output_path)
        if sha(output_path) != expected:
            raise ValueError("copy changed: " + name)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path, help="exact reviewed P0/P1-v2 driver directory")
    ap.add_argument("--work-parent", type=Path, default=Path.cwd())
    ap.add_argument("--compile", action="store_true", help="compile only on exact Pi target")
    ap.add_argument("--output", type=Path, help="fresh output directory, required for compile")
    ap.add_argument("--jobs", type=int, default=2, choices=[1, 2, 3, 4])
    args = ap.parse_args()
    if args.compile:
        if os.geteuid() == 0:
            ap.error("run compile-only as an ordinary user, not root")
        if platform.machine() != "aarch64" or platform.release() != TARGET:
            ap.error("compile requires exact reviewed ARM64 target " + TARGET)
        if args.output is None or args.output.exists():
            ap.error("compile requires a new --output directory")
        kdir = Path("/lib/modules") / TARGET / "build"
        if not (kdir / "Module.symvers").is_file():
            ap.error("missing target Module.symvers")
        if subprocess.check_output(["make", "-s", "-C", str(kdir), "kernelrelease"], text=True).strip() != TARGET:
            ap.error("header release mismatch")
        for item in ("CONFIG_BRCMFMAC=m", "CONFIG_BRCMFMAC_SDIO=y", "CONFIG_BRCMFMAC_PROTO_BCDC=y", "CONFIG_MODVERSIONS=y"):
            if item not in (kdir / ".config").read_text().splitlines():
                ap.error("required kernel config absent: " + item)
    records = {}
    for name, expected in PATCHES:
        path = ROOT / "patches" / name
        digest = sha(path)
        if digest != expected:
            raise ValueError("patch hash mismatch: " + name)
        records[name] = digest
    with tempfile.TemporaryDirectory(prefix="brcmf-verify-", dir=args.work_parent) as temp:
        work = Path(temp)
        tree = work / "patches/driver/brcmfmac_6.18.y-nexmon"
        manifest = ROOT / "patches/source-p0-p1-v2.sha256"
        verify_copy(args.source, tree, manifest)
        for name, _ in PATCHES:
            patch = ROOT / "patches" / name
            subprocess.run(["git", "apply", "--check", "--whitespace=error", str(patch)], cwd=work, check=True)
            subprocess.run(["git", "apply", str(patch)], cwd=work, check=True)
        for test in ("test-rx-reorder-accounting.py", "test-rx-reorder-window.py",
                     "test-bcdc-rx-admission.py", "test-lifetime-followups.py"):
            subprocess.run([sys.executable, str(ROOT / "scripts" / test), str(tree)], check=True)
        print("STACK_VERIFY=PASS (text and host stub tests only)")
        if args.compile:
            subprocess.run(["make", "-C", str(kdir), "M=" + str(tree),
                            "CONFIG_BRCMFMAC=m", "CONFIG_BRCMFMAC_SDIO=y",
                            "CONFIG_BRCMFMAC_PROTO_BCDC=y", "CONFIG_BRCMFMAC_PROTO_MSGBUF=n",
                            "modules", "-j" + str(args.jobs)], check=True)
            module = tree / "brcmfmac.ko"
            versions = tree / "Module.symvers"
            if not module.is_file() or not versions.is_file():
                raise ValueError("missing candidate output or export table")
            magic = subprocess.check_output(["modinfo", "-F", "vermagic", str(module)], text=True).strip()
            if not magic or magic.split()[0] != TARGET:
                raise ValueError("candidate vermagic mismatch")
            args.output.mkdir(parents=True, exist_ok=False)
            shutil.copyfile(module, args.output / module.name)
            shutil.copyfile(versions, args.output / versions.name)
            report = dict(target=TARGET, module_sha256=sha(module), symvers_sha256=sha(versions),
                          source_manifest_sha256=sha(manifest), patches=records,
                          mode="compile-only; installation blocked", vermagic=magic)
            (args.output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
            print("COMPILE_ONLY=PASS; not installation approval")
        else:
            print("COMPILE_ONLY=NOT_RUN")
    return 0

if __name__ == "__main__":
    sys.exit(main())
