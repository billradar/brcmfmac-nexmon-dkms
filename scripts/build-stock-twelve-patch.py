#!/usr/bin/env python3
"""Exact Pi compile only: twelve-patch candidate, separate strict and bundle ABI evidence."""
import argparse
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
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
review = runpy.run_path(str(ROOT / "scripts/verify-stock-full-stack-rcu-evidence.py"))
teardown = runpy.run_path(str(ROOT / "scripts/verify-stock-associated-teardown.py"))
TARGET, MODULES = base["TARGET"], base["MODULES"]
sha, run, symvers, delta = (base[k] for k in
                             ("sha", "run", "symvers", "import_delta"))
eight = runpy.run_path(str(ROOT / "scripts/verify-stock-associated-teardown-evidence.py"))
scan = runpy.run_path(str(ROOT / "scripts/verify-stock-scan-pno-unwind.py"))
terminal = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-terminal.py"))
REPORT_SHA, MAGIC = eight["REPORT_SHA"], review["MAGIC"]
EXTRA = {
    "stock-scan-pno-unwind.patch": "e2cf3374431640a994df42ceb1b95f841e04a31f12e65e059396f93a38adde0f",
    "stock-btcoex-terminal-quiesce.patch": "0b3bf4c5cea2278fdcb55ffdf362cd913486031cb18c3e79791b74d710d4f04b",
    "stock-fweh-terminal-admission.patch": "a9c5e3003366d74f448b15ec339743699c9957c5f104a3e164352356e7b21bf1",
    "stock-sdio-terminal-datawork.patch": "47e7e09d21d142a6031b144ac14aac18e264ab2b1cbc92d7c9946d5b6c578073",
}
PATCHES = dict(review["PATCHES"], **teardown["EXTRA"], **EXTRA)
CHANGED = {"brcmfmac/" + f for f in (
    "cfg80211.c", "core.c", "btcoex.c", "btcoex.h", "fweh.c", "fweh.h",
    "sdio.c", "sdio.h", "bcmsdh.c",
)}
require = review["require"]
regular = review["regular"]


# Share the same static ABI rules with the original eight-patch builder.
helpers = eight["build"]
compare_tables, family_entries, bundle_check, get_metadata, get_imports = (
    helpers[k] for k in ("compare_tables", "family_entries", "bundle_check",
                         "get_metadata", "get_imports"))

def prepare(source, tree, historical):
    files = base["checked_files"](source)
    require(len(files) == 136 and len(PATCHES) == 12, "unexpected source or patch count")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    # Reconstruct the eight-patch source independently and match its saved digests.
    with tempfile.TemporaryDirectory(prefix="eight-source-") as tmp:
        old = teardown["verify"](source, verified_tree=Path(tmp) / "old")
        require(old["changed_source_sha256"] == historical,
                "unexpected changed paths or hashes in retained eight-patch source")
    scan["verify"](source)
    terminal["verify"](source, verified_tree=tree)
    actual = {str(p): sha(tree / p) for p in files}
    require(set(actual) == {str(p.relative_to(tree)) for p in tree.rglob("*") if p.is_file()},
            "unexpected compile-tree membership")
    changed = {str(p): actual[str(p)] for p, digest in files.items() if actual[str(p)] != digest}
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED, "unexpected changed paths relative to retained eight-patch build")
    return actual, changed, diff

def self_test(source=None):
    helpers["self_test"]()
    eight["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="twelve-check-") as tmp:
            root = Path(tmp)
            old = teardown["verify"](source, verified_tree=root / "eight")
            prepare(source, root / "twelve", old["changed_source_sha256"])
            try:
                prepare(source, root / "negative", {})
            except ValueError as e:
                require("unexpected changed paths" in str(e), "unexpected negative test failure")
            else:
                raise ValueError("bad historical source evidence accepted")
            print("TWELVE_PATCH_PREPARE_SELF_TEST=PASS")
    print("TWELVE_PATCH_ABI_SELF_TEST=PASS")


def build(source, retained, full, output_arg, jobs):
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Recheck the exact retained #54 and #36 evidence, including all five hashes and live installed CRCs.
    eight["verify"](retained, full)
    old_report = json.loads((retained / "build-report.json").read_text())
    kdir = Path("/lib/modules") / TARGET / "build"
    table, conf = kdir / "Module.symvers", kdir / ".config"
    require(run("make", "-s", "-C", str(kdir), "kernelrelease") == TARGET,
            "header release mismatch")
    for setting in ("CONFIG_BRCMUTIL=m", "CONFIG_BRCMFMAC=m", "CONFIG_BRCMFMAC_SDIO=y",
                    "CONFIG_BRCMFMAC_PROTO_BCDC=y", "CONFIG_MODVERSIONS=y"):
        require(setting in conf.read_text().splitlines(), "required config absent: " + setting)
    stock = symvers(table)
    retained_table = symvers(regular(retained / "Module.symvers"))
    require(len(family_entries(stock)) == len(retained_table) == 33, "unexpected family export count")
    old_snapshots, stock_snapshots = {}, {}
    for name, rel in MODULES.items():
        old = regular(retained / Path(rel).name)
        installed = Path(run("modinfo", "-n", name)).resolve(strict=True)
        old_snapshots[name] = (old, get_metadata(old, name), get_imports(old))
        stock_snapshots[name] = (installed, get_metadata(installed, name), get_imports(installed))
    retained_table_hash = sha(retained / "Module.symvers")
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="teardown-build-", dir=output) as tmp:
        tree = Path(tmp) / "brcm80211"
        pre_hashes, actual, diff = prepare(source, tree, old_report["changed_source_sha256"])
        # No installation target, sudo, modprobe load, firmware write or sysfs write.
        subprocess.run(["make", "-C", str(kdir), "M=" + str(tree), "CONFIG_BRCMSMAC=n",
                        "modules", "-j" + str(jobs)], check=True)
        print("TWELVE_PATCH_COMPILE_ONLY=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus twelve-patch associated teardown compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
            "retained_module_symvers_sha256": retained_table_hash,
            "patches": PATCHES,
            "retained_full_stack_report_sha256": review["REPORT_SHA"],
            "async_teardown": "BLOCKED",
            "changed_source_sha256": actual,
            "changed_paths_vs_retained": sorted(diff),
            "stock_exports": len(family_entries(stock)),
            "built_exports": len(built),
            "export_delta_stock": compare_tables(family_entries(stock), built),
            "export_delta_retained": compare_tables(retained_table, built),
            "modules": {},
            "strict_stock_failures": strict,
            "bundle_consistency_failures": bundle_errors,
            "abi_review": "REQUIRED",
            "runtime_trial": "BLOCKED",
            "install_gate": "BLOCKED",
        }
        shutil.copyfile(tree / "Module.symvers", output / "Module.symvers")
        report["built_module_symvers_sha256"] = sha(output / "Module.symvers")
        for name, rel in MODULES.items():
            mod = regular(tree / rel)
            meta = get_metadata(mod, name)
            new = get_imports(mod)
            _, old_meta, old = old_snapshots[name]
            _, stock_meta, orig = stock_snapshots[name]
            changes_stock = delta(orig, new)
            changes_retained = delta(old, new)
            if any(changes_stock.values()):
                strict.append("stock import set/CRC differs: " + name)
            for key in ("vermagic", "license", "depends", "namespaces"):
                if meta[key] != stock_meta[key]:
                    strict.append(f"{name}: stock {key} differs")
                    bundle_errors.append(f"{name}: stock {key} differs")
            if meta["vermagic"] != MAGIC or not meta["srcversion"]:
                bundle_errors.append(f"{name}: invalid vermagic/srcversion")
            bundle_errors.extend(f"{name}: {e}" for e in bundle_check(
                stock, built, new, set(meta["namespaces"]), meta["license"]))
            # Record every versioned import for subsequent independent review.
            dst = output / mod.name
            shutil.copyfile(mod, dst)
            require(sha(dst) == meta["sha256"], "artifact copy mismatch: " + name)
            report["modules"][name] = dict(meta, imports=len(new),
                import_delta_stock=changes_stock, import_delta_retained=changes_retained,
                import_crcs={sym: f"0x{crc:08x}" for sym, crc in sorted(new.items())},
                installed=stock_meta, retained=old_meta)
            print("IMPORT_DELTA_RETAINED", name, json.dumps(changes_retained), flush=True)
            print("IMPORT_DELTA_STOCK", name, json.dumps(changes_stock), flush=True)
        # Do not accept moving headers, stock module paths or retained artifacts.
        for name in MODULES:
            installed, meta, _ = stock_snapshots[name]
            old, previous, _ = old_snapshots[name]
            require(sha(installed) == meta["sha256"] and
                    Path(run("modinfo", "-n", name)).resolve() == installed and
                    sha(old) == previous["sha256"], "stock or retained module changed: " + name)
        require(sha(table) == old_report["kernel_symvers_sha256"] and
                sha(conf) == old_report["kernel_config_sha256"] and
                sha(retained / "build-report.json") == REPORT_SHA and
                sha(retained / "Module.symvers") == retained_table_hash,
                "kernel or retained evidence changed during build")
        require(all(sha(tree / p) == digest for p, digest in pre_hashes.items()),
                "source changed during compilation")
        eight["verify"](retained, full)
        require(sha(base["MANIFEST"]) == old_report["source_manifest_sha256"] and
                all(sha(ROOT / "patches" / name) == digest for name, digest in PATCHES.items()),
                "manifest or patch changed during build")
        require(sha(output / "Module.symvers") == report["built_module_symvers_sha256"] and
                all(sha(output / Path(rel).name) == report["modules"][name]["sha256"]
                    for name, rel in MODULES.items()), "output artifact changed")
        report["strict_stock_abi"] = "BLOCKED" if strict else "PASS"
        report["bundle_link_check"] = "BLOCKED" if bundle_errors else "PASS"
        (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("TWELVE_PATCH_EXPORTS=" + str(report["stock_exports"]) +
              " BUILT_EXPORTS=" + str(report["built_exports"]))
        print("EXPORT_DELTA_RETAINED=" + json.dumps(report["export_delta_retained"]))
        for message in strict + bundle_errors:
            print("BLOCK:", message)
        print("STRICT_STOCK_ABI=" + report["strict_stock_abi"])
        print("BUNDLE_LINK_CHECK=" + report["bundle_link_check"] + " (static metadata/CRC only)")
        print("ABI_REVIEW=REQUIRED")
        print("OUTPUT=" + str(output))
        print("REPORT_SHA256=" + sha(output / "build-report.json"))
        return 1 if strict or bundle_errors else 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path, nargs="?")
    p.add_argument("--retained-full-stack", type=Path)
    p.add_argument("--retained-eight-patch", type=Path)
    p.add_argument("--output", type=Path)
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not any((a.retained_full_stack, a.retained_eight_patch, a.output)), "self-test takes optional source only")
            self_test(a.source.resolve() if a.source else None)
            return 0
        require(all((a.source, a.retained_full_stack, a.retained_eight_patch, a.output)), "source, both retained builds and fresh output required")
        return build(a.source.resolve(), a.retained_eight_patch.resolve(), a.retained_full_stack.resolve(), a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("TWELVE_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
