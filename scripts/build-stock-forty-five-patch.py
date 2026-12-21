#!/usr/bin/env python3
"""Exact Pi compile only: forty-five-patch candidate, separate strict and bundle ABI evidence."""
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
previous = runpy.run_path(str(ROOT / "scripts/build-stock-forty-three-patch.py"))
forty_three = runpy.run_path(str(ROOT / "scripts/verify-stock-forty-three-patch-evidence.py"))
forty = previous["forty"]
final = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-add-unclaimed.py"))
base, review, mmc, thirtyfive, thirty, twentyfive, twenty, sixteen, twelve, eight = (
    previous[k] for k in ("base", "review", "mmc", "thirtyfive", "thirty", "twentyfive", "twenty", "sixteen", "twelve", "eight"))
TARGET, MODULES, MAGIC = previous["TARGET"], previous["MODULES"], previous["MAGIC"]
require, regular, sha, run, symvers, delta, compare_tables, family_entries, bundle_check, get_metadata, get_imports = (
    previous[k] for k in ("require", "regular", "sha", "run", "symvers", "delta", "compare_tables", "family_entries", "bundle_check", "get_metadata", "get_imports"))
REPORT_SHA = forty_three["REPORT_SHA"]
EXTRA = {'stock-p2p-create-owned-rollback.patch': '5e71dcd2e02b68d8e20b4566aeda2089a3becb2766b3708c92db5a14ffc68908', 'stock-fweh-add-unclaimed.patch': 'c1b211258eb39cf8bf40a571c23349d09eb2939222bdd6d63b8bf2cd190653d5'}
PATCHES = dict(previous["PATCHES"], **EXTRA)
UPDATED = {'brcmfmac/p2p.c': '6a756bdda2bcc5ad0dbcbf9283098cfcfc441411164fb5e3f8fc204ab4935f91', 'brcmfmac/cfg80211.c': '7260ca620cecddd492b277400534f6782e8cfd9fa72b1fd8f49695e8ddd488c7', 'brcmfmac/cfg80211.h': '591a847ff7d23021652379a0c33abb1ef418663dcdbf98b1b552955855184a22', 'brcmfmac/core.c': 'fbfd496d785ee4c24cae15406c3e28b4f652f786faa527a5ef64b3b5de321fc6', 'brcmfmac/core.h': 'f8beb7b497e59f3aac64ecc3744e9caa60da28b0fa4e45ba04d28e0dcf23343f', 'brcmfmac/fweh.c': 'be954c1128737f0f69a4e0655071d0217d01cdcdaf3b546b1c2adcc7e1428cfe', 'brcmfmac/fweh.h': '3046f2d288fbaf031e5fb1607b4565df62a825cb0244cb82011970aa01c4480c'}
EXPECTED_SOURCE_SHA256 = dict(previous["EXPECTED_SOURCE_SHA256"], **UPDATED)
CHANGED = set(UPDATED)

def prepare(source, tree, historical):
    files = base["checked_files"](source)
    require(len(files) == 136 and len(PATCHES) == 45, "unexpected source or patch count")
    require(historical == forty_three["SOURCE_SHA256"], "retained forty-three-patch source digest mismatch")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    final["verify"](source, verified_tree=tree)
    actual, changed = previous["previous"]["inventory"](tree, files)
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED and changed == EXPECTED_SOURCE_SHA256, "forty-five-patch source digest mismatch")
    return actual, changed, diff

def residual(tree):
    obligations = previous["previous"]["audit"]["audit"](tree)
    obligations["FWEH_INTERFACE_LEASE"] = (
        "P2P create rollback and managed ADD refusal/unclaimed disposal improved; "
        "netdev final reference wait and ordinary nl80211 unlock order inventoried; "
        "sleeping handler resources, special and non-netdev lifetime, occupied-slot replacement compatibility, "
        "wire-late events, wrap, firmware restoration, cfg80211/RTNL lock order, legacy replacement and producer lifetime unresolved")
    print("OPEN=FWEH_INTERFACE_LEASE (" + obligations["FWEH_INTERFACE_LEASE"] + ")")
    print("FORTY_FIVE_PATCH_RESIDUAL_INVENTORY=PASS (five open proof obligations; not a runtime safety result)")
    return obligations

def self_test(source=None):
    forty_three["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="forty-five-check-") as tmp:
            root = Path(tmp)
            _, changed, diff = prepare(source, root / "candidate", forty_three["SOURCE_SHA256"])
            require(changed == EXPECTED_SOURCE_SHA256 and diff == CHANGED, "unexpected source manifest")
            require(set(residual(root / "candidate")) == forty_three["RESIDUAL_KEYS"], "unexpected residual set")
            try:
                prepare(source, root / "negative", {})
            except ValueError as exc:
                require("retained forty-three-patch source digest mismatch" in str(exc), "unexpected negative failure")
            else:
                raise ValueError("wrong predecessor accepted")
        print("FORTY_FIVE_PATCH_PREPARE_SELF_TEST=PASS (host/static only)")
    else:
        print("FORTY_FIVE_PATCH_PREPARE_SELF_TEST=NOT_RUN (no source)")
    with tempfile.TemporaryDirectory(prefix="history-check-") as tmp:
        root = Path(tmp)
        d = root / "one"
        d.mkdir()
        report = d / "build-report.json"
        report.write_text("synthetic forty report")
        pins = {"forty": sha(report)}
        require(discover_history(root, pins) == {"forty": d}, "history discovery differs")
        duplicate = root / "two"
        duplicate.mkdir()
        shutil.copyfile(report, duplicate / "build-report.json")
        try:
            discover_history(root, pins)
        except ValueError:
            pass
        else:
            raise ValueError("duplicate retained report accepted")
    print("FORTY_FIVE_PATCH_HISTORY_SELF_TEST=PASS")

def build(source, mmc_source, retained, forty_dir, thirtyfive_dir, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, output_arg, jobs):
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
    forty_three["verify"](retained, forty_dir, thirtyfive_dir, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, mmc_source=mmc_source)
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
        obligations = residual(tree)
        # No installation target, sudo, modprobe load, firmware write or sysfs write.
        subprocess.run(["make", "-C", str(kdir), "M=" + str(tree), "CONFIG_BRCMSMAC=n",
                        "modules", "-j" + str(jobs)], check=True)
        print("FORTY_FIVE_PATCH_COMPILE_ONLY=PASS", flush=True)
        print("TARGET_COMPILE=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus forty-five-patch residual cleanup compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
            "retained_forty_three_patch_report_sha256": REPORT_SHA,
            "retained_forty_patch_report_sha256": forty["REPORT_SHA"],
            "retained_thirty_five_patch_report_sha256": thirtyfive["REPORT_SHA"],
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
            "runtime_preparation": "BLOCKED",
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
            print("MODULE_SHA256", name, meta["sha256"], flush=True)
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
        forty_three["verify"](retained, forty_dir, thirtyfive_dir, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, mmc_source=mmc_source)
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
        print("FORTY_FIVE_PATCH_EXPORTS=" + str(report["stock_exports"]) +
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
    "forty-three": REPORT_SHA,
    "forty": forty["REPORT_SHA"],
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
        print("FORTY_FIVE_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("RUNTIME_PREPARATION=BLOCKED")
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
