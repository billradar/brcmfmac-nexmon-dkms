#!/usr/bin/env python3
"""Exact Pi compile only: forty-patch candidate, separate strict and bundle ABI evidence."""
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
thirtyfive = runpy.run_path(str(ROOT / "scripts/verify-stock-thirty-five-patch-evidence.py"))
final = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-transaction-rollback.py"))
mmc = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-reset-request-locks.py"))
audit = runpy.run_path(str(ROOT / "scripts/audit-stock-forty-patch-residual.py"))
REPORT_SHA = thirtyfive["REPORT_SHA"]
EXTRA = {'stock-btcoex-transaction-rollback.patch': '11a0ebee1c3561790ecf072207026dbc0a812b9d535ccd31ca494f5076e8d392',
 'stock-dump-shared-admission.patch': 'ca1b133c0196357819c357d85f736faffeaf2453f5935115c7682f45c10ff60b',
 'stock-fweh-netdev-borrow.patch': '2785d7b3e29cdfd3017a4838136c35e532e3460eb21bc33584a2fc1f648878fd',
 'stock-scan-generation-buffer.patch': '6df006c99b57239934c60569f01481daea08ed940fbfaad83f29afdbcd9ad2f6',
 'stock-sdio-reset-request-locks.patch': '15417b0c8f0fba22ddc6aaa1c2fe8ab7c75567cdd8bc5da6fd1fc2546b5dd4f6'}
PATCHES = dict(thirtyfive["build"]["PATCHES"], **EXTRA)
CHANGED = {'brcmfmac/bcmsdh.c',
 'brcmfmac/btcoex.c',
 'brcmfmac/bus.h',
 'brcmfmac/cfg80211.c',
 'brcmfmac/cfg80211.h',
 'brcmfmac/core.c',
 'brcmfmac/core.h',
 'brcmfmac/fweh.c',
 'brcmfmac/p2p.c',
 'brcmfmac/sdio.c'}
EXPECTED_SOURCE_SHA256 = {'brcmfmac/bcdc.c': '3a6d836c32652736647dae41a1c6a7407731eaa435bc9e99f75f360c10734ab4',
 'brcmfmac/bcdc.h': '1916cee44871fad073931ae1b21dc9257ef8231bef728966312d226800090153',
 'brcmfmac/bcmsdh.c': '38fe9fef07b7e7169b96d3fddd20797ef4991ea656c0b9ee2cae3af3bfc1809b',
 'brcmfmac/btcoex.c': 'bc748734fb5c09b54f33adb71c8de95e6286f34859c95c3bc2f38ad7c604198c',
 'brcmfmac/btcoex.h': '6f0d8f3f0cf6c7d644b98889db1d0c99dd0ceea80b841fb9133fb917d1d0ccfd',
 'brcmfmac/bus.h': 'ec7ae70ac80c8b3cd2dc2ad0b6f4fcbcba9991499df26955f044947e91c88675',
 'brcmfmac/cfg80211.c': '3dc11713326d252243dc344ae60da548ac91e090d8efd1c13abaa8ede8498486',
 'brcmfmac/cfg80211.h': '2817643049f5b1398693d16220a69ac60fb1bfc1882d1487890d15bc40fdb2e7',
 'brcmfmac/core.c': '2b0a102c7205ace1707032026e8c625cdbbe8ba4364785378cfb5946d9251852',
 'brcmfmac/core.h': 'e586aab4c333b55fdadf898df856de0b18a1ac915f418794f77b7b8dda4b439a',
 'brcmfmac/fweh.c': '3f764dc44461d395d1617a4b019613c254832c3124fbc5230b6fcf0f2fe18d44',
 'brcmfmac/fweh.h': 'd98c1c17f32e57527ad20b28ea0262626bf630624a4cdde3379676f746d042c7',
 'brcmfmac/fwsignal.c': '1adccb213f98f7c8055c580034d26869d7eb7ab925fc6b3afe1fa9721f51113c',
 'brcmfmac/fwsignal.h': 'bf40f5f43266e668ae29665db2bbf75355d74347e3010421d2beed395c3a3526',
 'brcmfmac/p2p.c': '6508ae35feeda5ea4901e7bc2e6d8730d4ff5538cdaf8b78f84f39c1c3fbb1ff',
 'brcmfmac/pcie.c': '0dd1bdd319572a68d6c76ccdee61bdcb2e51de4bca40c77aa255b4af2caa6c0c',
 'brcmfmac/sdio.c': '68f5acd135628acb72cded3264d8a91434374eea7497ac714c7686f116998e5f',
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
    require(len(files) == 136 and len(PATCHES) == 40, "unexpected source or patch count")
    require(historical == thirtyfive["SOURCE_SHA256"], "retained thirty-five-patch source digest mismatch")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    final["verify"](source, verified_tree=tree)
    actual, changed = inventory(tree, files)
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED, "unexpected changed paths relative to retained thirty-five-patch build")
    require(changed == EXPECTED_SOURCE_SHA256, "forty-patch source digest mismatch")
    print("FORTY_PATCH_SOURCE=PASS (pinned source reconstruction and source checks only)")
    return actual, changed, diff


def self_test(source=None):
    helpers["self_test"]()
    eight["self_test"]()
    twelve["self_test"]()
    sixteen["self_test"]()
    thirtyfive["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="forty-check-") as tmp:
            root = Path(tmp)
            _, changed, diff = prepare(source, root / "forty", thirtyfive["SOURCE_SHA256"])
            require(len(changed) == 19 and diff == CHANGED, "unexpected changed source count")
            require(len(audit["audit"](root / "forty")) == 5, "unexpected residual count")
            try:
                prepare(source, root / "negative", {})
            except ValueError as e:
                require("retained thirty-five-patch source digest mismatch" in str(e), "unexpected negative test failure")
            else:
                raise ValueError("bad historical source evidence accepted")
            print("FORTY_PATCH_PREPARE_SELF_TEST=PASS")
    with tempfile.TemporaryDirectory(prefix="retained-discovery-test-") as tmp:
        root = Path(tmp)
        d = root / "arbitrary-name"
        d.mkdir()
        report = d / "build-report.json"
        report.write_text("synthetic evidence")
        pins = {"example": sha(report)}
        require(discover_history(root, pins) == {"example": d}, "history discovery failed")
        duplicate = root / "duplicate"
        duplicate.mkdir()
        shutil.copyfile(report, duplicate / "build-report.json")
        for bad in (pins, {"example": "0" * 64}):
            try:
                discover_history(root, bad)
            except ValueError:
                pass
            else:
                raise ValueError("ambiguous or missing history accepted")
        print("FORTY_PATCH_HISTORY_DISCOVERY_SELF_TEST=PASS")
    print("FORTY_PATCH_ABI_SELF_TEST=PASS (inherited synthetic helpers only)")

def build(source, mmc_source, retained, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, output_arg, jobs):
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Require matching MMC/device-core source and the complete pinned ABI history.
    mmc["check_mmc"](mmc_source)
    thirtyfive["verify"](retained, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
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
        obligations = audit["audit"](tree)
        # No installation target, sudo, modprobe load, firmware write or sysfs write.
        subprocess.run(["make", "-C", str(kdir), "M=" + str(tree), "CONFIG_BRCMSMAC=n",
                        "modules", "-j" + str(jobs)], check=True)
        print("FORTY_PATCH_COMPILE_ONLY=PASS", flush=True)
        print("TARGET_COMPILE=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus forty-patch residual cleanup compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
            "retained_thirty_patch_report_sha256": thirty["REPORT_SHA"],
            "mmc_source_sha256": mmc["MMC_HASHES"],
            "residual_open": obligations,
            "target_compile": "PASS",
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
        thirtyfive["verify"](retained, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
        require(all(sha(mmc_source / p) == digest for p, digest in mmc["MMC_HASHES"].items()),
                "MMC source changed during build")
        require(sha(base["MANIFEST"]) == old_report["source_manifest_sha256"] and
                all(sha(ROOT / "patches" / name) == digest for name, digest in PATCHES.items()),
                "manifest or patch changed during build")
        require(sha(output / "Module.symvers") == report["built_module_symvers_sha256"] and
                all(sha(output / Path(rel).name) == report["modules"][name]["sha256"]
                    for name, rel in MODULES.items()), "output artifact changed")
        report["strict_stock_abi"] = "BLOCKED" if strict else "PASS"
        report["bundle_link_check"] = "BLOCKED" if bundle_errors else "PASS"
        (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("FORTY_PATCH_EXPORTS=" + str(report["stock_exports"]) +
              " BUILT_EXPORTS=" + str(report["built_exports"]))
        print("EXPORT_DELTA_RETAINED=" + json.dumps(report["export_delta_retained"]))
        print("EXPORT_DELTA_STOCK=" + json.dumps(report["export_delta_stock"]))
        for message in strict + bundle_errors:
            print("BLOCK:", message)
        print("STRICT_STOCK_ABI=" + report["strict_stock_abi"])
        print("BUNDLE_LINK_CHECK=" + report["bundle_link_check"] + " (static metadata/CRC only)")
        print("ABI_REVIEW=REQUIRED")
        print("OUTPUT=" + str(output))
        print("REPORT_SHA256=" + sha(output / "build-report.json"))
        return 1 if strict or bundle_errors else 0


HISTORY = {
    "thirty-five": thirtyfive["REPORT_SHA"],
    "thirty": thirty["REPORT_SHA"],
    "twenty-five": twentyfive["REPORT_SHA"],
    "twenty": twenty["REPORT_SHA"],
    "sixteen": sixteen["REPORT_SHA"],
    "twelve": twelve["REPORT_SHA"],
    "eight": eight["REPORT_SHA"],
    "full-stack": review["REPORT_SHA"],
}


def discover_history(root, expected=None):
    require(root.is_dir(), "retained history root must be a directory")
    if expected is None:
        expected = HISTORY
    matches = {name: [] for name in expected}
    by_hash = {digest: name for name, digest in expected.items()}
    for path in sorted(root.glob("*/build-report.json")):
        if path.is_symlink() or not path.is_file() or path.parent.is_symlink():
            continue
        name = by_hash.get(sha(path))
        if name:
            matches[name].append(path.parent.resolve())
    for name, dirs in matches.items():
        require(len(dirs) == 1, f"expected exactly one pinned {name} report under {root}; found {len(dirs)}")
    result = {name: dirs[0] for name, dirs in matches.items()}
    for name, directory in result.items():
        print("RETAINED_REPORT", name, directory, expected[name])
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path, nargs="?")
    p.add_argument("--mmc-source", type=Path)
    p.add_argument("--retained-root", type=Path, default=Path.home())
    p.add_argument("--output", type=Path)
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not a.output and not a.mmc_source, "self-test takes optional source only")
            self_test(a.source.resolve() if a.source else None)
            print("TARGET_COMPILE=NOT_RUN")
            return 0
        require(a.source and a.mmc_source and a.output, "source, --mmc-source and fresh --output required")
        require(os.geteuid() != 0 and platform.machine() == "aarch64" and
                platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
        history = discover_history(a.retained_root.resolve())
        return build(a.source.resolve(), a.mmc_source.resolve(),
                     *(history[name] for name in HISTORY), a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("FORTY_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
