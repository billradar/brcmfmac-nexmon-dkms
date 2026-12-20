#!/usr/bin/env python3
"""Exact Pi compile only: thirty-five-patch candidate, separate strict and bundle ABI evidence."""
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
TARGET, MODULES = base["TARGET"], base["MODULES"]
sha, run, symvers, delta = (base[k] for k in
                             ("sha", "run", "symvers", "import_delta"))
eight = runpy.run_path(str(ROOT / "scripts/verify-stock-associated-teardown-evidence.py"))
terminal = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-terminal.py"))
MAGIC = review["MAGIC"]
twelve = runpy.run_path(str(ROOT / "scripts/verify-stock-twelve-patch-evidence.py"))
sixteen = runpy.run_path(str(ROOT / "scripts/verify-stock-sixteen-patch-evidence.py"))
twenty = runpy.run_path(str(ROOT / "scripts/verify-stock-twenty-patch-evidence.py"))
twentyfive = runpy.run_path(str(ROOT / "scripts/verify-stock-twenty-five-patch-evidence.py"))
thirty = runpy.run_path(str(ROOT / "scripts/verify-stock-thirty-patch-evidence.py"))
final = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-terminal-state.py"))
REPORT_SHA = thirty["REPORT_SHA"]
EXTRA = {'stock-btcoex-terminal-state.patch': 'a0b8dd035cd28556f59c45cf90e84c3b5164e940f163937227326d5d8a26c7a6',
 'stock-dump-published-lease.patch': '311edcfd9be24e9ec523e065fe6a74bfac468b1e938dcc3b6115730640a60692',
 'stock-fweh-empty-slot-epoch.patch': 'fc45e8e8b24ff7bf344b70426c79288f67b825bcc67e38bbadda60d5fcabf7e0',
 'stock-reset-explicit-owner.patch': '589767955d25aed808e92d16b762bef7d53b2de76bddd038a5e0385c63e6f6e6',
 'stock-scan-buffer-snapshot.patch': '2d617ef2507e03159551c60aacae6e78b98d14ee29ef737431c53b7d717457b6'}
PATCHES = dict(thirty["build"]["PATCHES"], **EXTRA)
CHANGED = {'brcmfmac/btcoex.c',
 'brcmfmac/bus.h',
 'brcmfmac/cfg80211.c',
 'brcmfmac/cfg80211.h',
 'brcmfmac/core.c',
 'brcmfmac/fweh.c'}
EXPECTED_SOURCE_SHA256 = {'brcmfmac/bcdc.c': '3a6d836c32652736647dae41a1c6a7407731eaa435bc9e99f75f360c10734ab4',
 'brcmfmac/bcdc.h': '1916cee44871fad073931ae1b21dc9257ef8231bef728966312d226800090153',
 'brcmfmac/bcmsdh.c': 'e0242cd03a289f5a11d1d3ed808810896ab70eb13f0e342008d3ab268a7b0b7c',
 'brcmfmac/btcoex.c': '6a1c5d31ac07c72b2ef1ee365e020461665a20098d9284e2a9a0dc6d219233b2',
 'brcmfmac/btcoex.h': '6f0d8f3f0cf6c7d644b98889db1d0c99dd0ceea80b841fb9133fb917d1d0ccfd',
 'brcmfmac/bus.h': '7bb693311ccb47abb12b60f977f2d03aa35df39dc61c5f8edce0bdf2add0e84d',
 'brcmfmac/cfg80211.c': '7187c70f77476686fcaabe178da8b40d585939c97fb4f38c1843b44b63df922f',
 'brcmfmac/cfg80211.h': '8bfff57beea2fdd80c832b46df6e7e34a93c22a8602224a5ae7accfeef6f5daf',
 'brcmfmac/core.c': 'a3523bcc536b0b9597e800f3ca78e13b092f3537461cc2859fe7ca11b10e2fa7',
 'brcmfmac/core.h': '1df107bd3d4de38a4cc1d4cd4389165423fdb4318d55d85fad40dc8e2241cddc',
 'brcmfmac/fweh.c': '268330a069a0631bf227db1b0a19c3cc868ae36a4c96f6ebf3e04618c7e47d6a',
 'brcmfmac/fweh.h': 'd98c1c17f32e57527ad20b28ea0262626bf630624a4cdde3379676f746d042c7',
 'brcmfmac/fwsignal.c': '1adccb213f98f7c8055c580034d26869d7eb7ab925fc6b3afe1fa9721f51113c',
 'brcmfmac/fwsignal.h': 'bf40f5f43266e668ae29665db2bbf75355d74347e3010421d2beed395c3a3526',
 'brcmfmac/p2p.c': '4a5651b0536c95a7253344e5c131df515553334ce5a3a0c5b8907a4bcc96ea8b',
 'brcmfmac/pcie.c': '0dd1bdd319572a68d6c76ccdee61bdcb2e51de4bca40c77aa255b4af2caa6c0c',
 'brcmfmac/sdio.c': '449aea40fe43013a9b0cf5d5cd987379f83e251537caa408da3c195934a13a97',
 'brcmfmac/sdio.h': 'edde1947ab68b88c970f48e38c2dc5803e15265b082e57d8860c7144aa5724d1',
 'brcmfmac/usb.c': '97d483abd1a65156fa24917c80c101934f4125c8ac9b5285cb846cbb3dd859d9'}
require = review["require"]
regular = review["regular"]


# Share the same static ABI rules with the original eight-patch builder.
helpers = eight["build"]
compare_tables, family_entries, bundle_check, get_metadata, get_imports = (
    helpers[k] for k in ("compare_tables", "family_entries", "bundle_check",
                         "get_metadata", "get_imports"))

def inventory(tree, files):
    actual = {str(p): sha(tree / p) for p in files}
    require(set(actual) == {str(p.relative_to(tree)) for p in tree.rglob("*") if p.is_file()},
            "unexpected compile-tree membership")
    changed = {str(p): actual[str(p)] for p, digest in files.items() if actual[str(p)] != digest}
    return actual, changed


def prepare(source, tree, historical):
    files = base["checked_files"](source)
    require(len(files) == 136 and len(PATCHES) == 35, "unexpected source or patch count")
    require(historical == thirty["SOURCE_SHA256"], "retained thirty-patch source digest mismatch")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    with tempfile.TemporaryDirectory(prefix="thirty-source-") as tmp:
        previous = Path(tmp) / "old"
        thirty["build"]["prepare"](source, previous, twentyfive["SOURCE_SHA256"])
        _, prior_hashes = inventory(previous, files)
        require(prior_hashes == historical, "reconstructed thirty-patch source mismatch")
    final["verify"](source, verified_tree=tree)
    actual, changed = inventory(tree, files)
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED, "unexpected changed paths relative to retained thirty-patch build")
    require(changed == EXPECTED_SOURCE_SHA256, "thirty-five-patch source digest mismatch")
    print("THIRTY_FIVE_PATCH_SOURCE=PASS (pinned source reconstruction and source checks only)")
    return actual, changed, diff


def self_test(source=None):
    helpers["self_test"]()
    eight["self_test"]()
    twelve["self_test"]()
    sixteen["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="thirty-five-check-") as tmp:
            root = Path(tmp)
            _, changed, diff = prepare(source, root / "thirty-five", thirty["SOURCE_SHA256"])
            require(len(changed) == 19 and diff == CHANGED, "unexpected changed source count")
            try:
                prepare(source, root / "negative", {})
            except ValueError as e:
                require("retained thirty-patch source digest mismatch" in str(e), "unexpected negative test failure")
            else:
                raise ValueError("bad historical source evidence accepted")
            print("THIRTY_FIVE_PATCH_PREPARE_SELF_TEST=PASS")
    print("THIRTY_FIVE_PATCH_ABI_SELF_TEST=PASS (inherited synthetic helpers only)")

def build(source, retained, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, output_arg, jobs):
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Recheck the exact retained #91/#83/#75/#68/#61/#54/#36 artifacts and static ABI evidence.
    thirty["verify"](retained, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
    old_report = json.loads((retained / "build-report.json").read_text())
    kdir = Path("/lib/modules") / TARGET / "build"
    table, conf = kdir / "Module.symvers", kdir / ".config"
    require(run("make", "-s", "-C", str(kdir), "kernelrelease") == TARGET,
            "header release mismatch")
    for setting in ("CONFIG_BRCMUTIL=m", "CONFIG_BRCMFMAC=m", "CONFIG_BRCMFMAC_SDIO=y",
                    "CONFIG_BRCMFMAC_PROTO_BCDC=y", "CONFIG_MODVERSIONS=y"):
        require(setting in conf.read_text().splitlines(), "required config absent: " + setting)
    require(sha(table) == old_report["kernel_symvers_sha256"] and
            sha(conf) == old_report["kernel_config_sha256"], "kernel evidence mismatch before build")
    stock = symvers(table)
    retained_table = symvers(regular(retained / "Module.symvers"))
    require(len(family_entries(stock)) == len(retained_table) == 33, "unexpected family export count")
    old_snapshots, stock_snapshots = {}, {}
    for name, rel in MODULES.items():
        old = regular(retained / Path(rel).name)
        installed = Path(run("modinfo", "-n", name)).resolve(strict=True)
        require(run("modinfo", "-F", "intree", str(installed)) == "Y", "not installed stock: " + name)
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
        print("THIRTY_FIVE_PATCH_COMPILE_ONLY=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus thirty-five-patch residual cleanup compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
            "retained_twenty_five_patch_report_sha256": twentyfive["REPORT_SHA"],
            "retained_twenty_patch_report_sha256": twenty["REPORT_SHA"],
            "retained_sixteen_patch_report_sha256": sixteen["REPORT_SHA"],
            "retained_twelve_patch_report_sha256": twelve["REPORT_SHA"],
            "retained_eight_patch_report_sha256": eight["REPORT_SHA"],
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
        thirty["verify"](retained, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
        require(sha(base["MANIFEST"]) == old_report["source_manifest_sha256"] and
                all(sha(ROOT / "patches" / name) == digest for name, digest in PATCHES.items()),
                "manifest or patch changed during build")
        require(sha(output / "Module.symvers") == report["built_module_symvers_sha256"] and
                all(sha(output / Path(rel).name) == report["modules"][name]["sha256"]
                    for name, rel in MODULES.items()), "output artifact changed")
        report["strict_stock_abi"] = "BLOCKED" if strict else "PASS"
        report["bundle_link_check"] = "BLOCKED" if bundle_errors else "PASS"
        (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("THIRTY_FIVE_PATCH_EXPORTS=" + str(report["stock_exports"]) +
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
    p.add_argument("--retained-twelve-patch", type=Path)
    p.add_argument("--retained-sixteen-patch", type=Path)
    p.add_argument("--retained-twenty-patch", type=Path)
    p.add_argument("--retained-twenty-five-patch", type=Path)
    p.add_argument("--retained-thirty-patch", type=Path)
    p.add_argument("--output", type=Path)
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not any((a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.retained_sixteen_patch, a.retained_twenty_patch, a.retained_twenty_five_patch, a.retained_thirty_patch, a.output)), "self-test takes optional source only")
            self_test(a.source.resolve() if a.source else None)
            print("TARGET_COMPILE=NOT_RUN")
            return 0
        require(all((a.source, a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.retained_sixteen_patch, a.retained_twenty_patch, a.retained_twenty_five_patch, a.retained_thirty_patch, a.output)), "source, seven retained builds and fresh output required")
        return build(a.source.resolve(), a.retained_thirty_patch.resolve(), a.retained_twenty_five_patch.resolve(), a.retained_twenty_patch.resolve(), a.retained_sixteen_patch.resolve(), a.retained_twelve_patch.resolve(), a.retained_eight_patch.resolve(), a.retained_full_stack.resolve(), a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("THIRTY_FIVE_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
