#!/usr/bin/env python3
"""Verify pinned stock source and two local guards without kernel compilation."""
import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PATCHES = (
    ("stock-rx-input-guards.patch", "6310e329e9dabd389457860cb24464a5f8a0de1dd7b64d104f0888b21cfc69f1"),
    ("stock-event-tx-guards.patch", "71e829e7a9f4cfba3060cac99a5f6c6930d74e9e3e65ca704dcf0776435fdd16"),
)
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("--work-parent", type=Path, default=Path.cwd())
    args = p.parse_args()
    baseline = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
    files = baseline["checked_files"](args.source)
    with tempfile.TemporaryDirectory(prefix="stock-local-guards-",dir=args.work_parent) as tmp:
        tree = Path(tmp)
        for rel, digest in files.items():
            dst = tree / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(args.source / rel, dst)
            if hashlib.sha256(dst.read_bytes()).hexdigest() != digest:
                raise ValueError("source copy mismatch: " + str(rel))
        for name, digest in PATCHES:
            path = ROOT / "patches" / name
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError("patch mismatch: " + name)
            subprocess.run(["git","apply","--check","--whitespace=error",str(path)],cwd=tree,check=True)
            subprocess.run(["git","apply",str(path)],cwd=tree,check=True)
        subprocess.run([sys.executable,str(ROOT/"scripts/test-stock-local-guards.py"),str(tree)],check=True)
    print("STOCK_LOCAL_GUARDS=PASS (patch application and host/text checks)")
    print("TARGET_COMPILE=NOT_RUN; INSTALL_GATE=BLOCKED")
    return 0
if __name__ == "__main__":
    sys.exit(main())
