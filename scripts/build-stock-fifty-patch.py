#!/usr/bin/env python3
"""Exact Pi compile only: fifty-patch candidate, separate strict and bundle ABI evidence."""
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
# The inherited verifier graph repeatedly imports identical definition-only
# scripts. Cache only default run_path imports within this scripts directory
# during initialization; execute every verification call normally afterward.
_original_run_path = runpy.run_path
_loaded = {}
def _load_once(path_name, init_globals=None, run_name=None):
    path = Path(path_name).resolve()
    if init_globals is not None or run_name is not None or path.parent != ROOT / "scripts":
        return _original_run_path(path_name, init_globals, run_name)
    if path not in _loaded:
        _loaded[path] = _original_run_path(str(path))
    return dict(_loaded[path])
try:
    runpy.run_path = _load_once
    forty_five = runpy.run_path(str(ROOT / "scripts/verify-stock-forty-five-patch-evidence.py"))
    previous = forty_five["build"]
    forty_three = previous["forty_three"]
    forty = previous["forty"]
    final = runpy.run_path(str(ROOT / "scripts/verify-stock-if-change-reset-admission.py"))
finally:
    runpy.run_path = _original_run_path
base, review, mmc, thirtyfive, thirty, twentyfive, twenty, sixteen, twelve, eight = (
    previous[k] for k in ("base", "review", "mmc", "thirtyfive", "thirty", "twentyfive", "twenty", "sixteen", "twelve", "eight"))
TARGET, MODULES, MAGIC = previous["TARGET"], previous["MODULES"], previous["MAGIC"]
require, regular, sha, run, symvers, delta, compare_tables, family_entries, bundle_check, get_metadata, get_imports = (
    previous[k] for k in ("require", "regular", "sha", "run", "symvers", "delta", "compare_tables", "family_entries", "bundle_check", "get_metadata", "get_imports"))
REPORT_SHA = forty_five["REPORT_SHA"]
EXTRA = {'stock-fweh-p2pdev-storage-borrow.patch': '8105152e405da7d54ecea7ba2f544369ddb4acf37ecd7ba4a49e9f7b031c4ac0', 'stock-fweh-p2pdev-special-storage.patch': '557bc201f275559b76de7962db5d129ccbc3c55e4d6e021a8f891dc31627c6c6', 'stock-netdev-create-owned-rollback.patch': '0c03826e66df1b27f02d8577fd5e4623e72c338fde9120cb001e5c9d942ead0a', 'stock-p2p-connection-slot-retirement.patch': 'b2709db3b43956dfaa78bb796c16a2d80d554945d68cb55560f8847de6bb9774', 'stock-if-change-reset-admission.patch': 'a4d744c46cff4bd25a49a3fb5b9a67609701a701b0dc413b517f3e90a26b6a57'}
PATCHES = dict(previous["PATCHES"], **EXTRA)
UPDATED = {'brcmfmac/p2p.c': '5d045aa0309885a8ca2fb1e4d21a15c9608be5995e4885db8e5f117eaf2c73c5', 'brcmfmac/cfg80211.c': 'bee67e4f19dc89ca2f43b48902bcfd866cd6e7fed7b14c073e012c9aaaf4790d', 'brcmfmac/cfg80211.h': 'b36ef2679759628fb77adad087b9fca9a84408677b15ad331c32907014650408', 'brcmfmac/core.h': '53ddd03d571602b32896ae3a0b1c485ff6ac448453eca7a94571fbe4dc23d6a3', 'brcmfmac/p2p.h': 'b5e9257017f7f873546685198c95d4750a51b1bfd9ba5267dcc73b17d15c3e0b', 'brcmfmac/fweh.c': 'ff64883f0b07c17d45759ae2306bbafa1e3be47f8a6b377019fce8c52f189a77', 'brcmfmac/core.c': '7707fe6d5a685c614bffa410858b4f634c68980682c8f3ff53a169d66c17e657'}
EXPECTED_SOURCE_SHA256 = dict(previous["EXPECTED_SOURCE_SHA256"], **UPDATED)
CHANGED = set(UPDATED)

def prepare(source, tree, historical):
    files = base["checked_files"](source)
    require(len(files) == 136 and len(PATCHES) == 50, "unexpected source or patch count")
    require(historical == forty_five["SOURCE_SHA256"], "retained forty-five-patch source digest mismatch")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    final["verify"](source, verified_tree=tree)
    actual, changed = previous["previous"]["previous"]["inventory"](tree, files)
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED and changed == EXPECTED_SOURCE_SHA256, "fifty-patch source digest mismatch")
    return actual, changed, diff

def residual(tree):
    obligations = previous["previous"]["previous"]["audit"]["audit"](tree)
    obligations["FWEH_INTERFACE_LEASE"] = (
        "P2P device storage, netdev create rollback, connection alias retirement and managed CHANGE reset admission improved; "
        "special netdev storage, sleeping handler/protocol resources, descriptor synchronization, wire-late events, "
        "occupied-slot replacement, wrap, producer/cfg lifetime, firmware restoration and cfg80211/RTNL order unresolved")
    print("OPEN=FWEH_INTERFACE_LEASE (" + obligations["FWEH_INTERFACE_LEASE"] + ")")
    print("FIFTY_PATCH_RESIDUAL_INVENTORY=PASS (five open proof obligations; not a runtime safety result)")
    return obligations

def self_test(source=None):
    forty_five["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="fifty-check-") as tmp:
            root = Path(tmp)
            _, changed, diff = prepare(source, root / "candidate", forty_five["SOURCE_SHA256"])
            require(changed == EXPECTED_SOURCE_SHA256 and diff == CHANGED, "unexpected source manifest")
            require(set(residual(root / "candidate")) == forty_five["RESIDUAL_KEYS"], "unexpected residual set")
            try:
                prepare(source, root / "negative", {})
            except ValueError as exc:
                require("retained forty-five-patch source digest mismatch" in str(exc), "unexpected negative failure")
            else:
                raise ValueError("wrong predecessor accepted")
        print("FIFTY_PATCH_PREPARE_SELF_TEST=PASS (host/static only)")
    else:
        print("FIFTY_PATCH_PREPARE_SELF_TEST=NOT_RUN (no source)")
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
    print("FIFTY_PATCH_HISTORY_SELF_TEST=PASS")

def check_history(history):
    require(set(history) == set(HISTORY), "incomplete pinned history")
    for name, digest in HISTORY.items():
        require(sha(regular(history[name] / "build-report.json")) == digest,
                "historical report changed: " + name)
    print("PINNED_HISTORICAL_REPORT_HASHES=PASS (prior reviewed history; no recursive rerun)")


def check_retained(directory):
    # The owner already completed the full #120 recursive ABI review.
    # Its exact report and module hashes are pinned; revalidate the actual
    # baseline artifacts and installed stock, not the old recursive log.
    report_path = regular(directory / "build-report.json")
    require(sha(report_path) == REPORT_SHA, "wrong retained 45-patch report")
    report = json.loads(report_path.read_text())
    require(report["target"] == TARGET and report["target_compile"] == "PASS" and
            report["strict_stock_abi"] == "BLOCKED" and
            report["bundle_link_check"] == "PASS" and
            report["abi_review"] == "REQUIRED" and
            report["install_gate"] == "BLOCKED" and
            report["async_teardown"] == "BLOCKED" and
            report["runtime_preparation"] == "BLOCKED" and
            report["runtime_trial"] == "BLOCKED", "baseline report gates differ")
    require(report["patches"] == previous["PATCHES"] and
            report["changed_source_sha256"] == forty_five["SOURCE_SHA256"] and
            report["mmc_source_sha256"] == mmc["MMC_HASHES"] and
            report["source_manifest_sha256"] == sha(base["MANIFEST"]), "baseline source evidence differs")
    kdir = Path("/lib/modules") / TARGET / "build"
    table, config = kdir / "Module.symvers", kdir / ".config"
    require(sha(table) == report["kernel_symvers_sha256"] and
            sha(config) == report["kernel_config_sha256"], "baseline kernel evidence differs")
    built_table = regular(directory / "Module.symvers")
    require(sha(built_table) == report["built_module_symvers_sha256"], "baseline export table changed")
    stock, built = symvers(table), symvers(built_table)
    require(len(family_entries(stock)) == len(built) == 33 and
            compare_tables(family_entries(stock), built) == forty_five["expected_exports"](stock=True),
            "baseline export delta differs")
    require(set(report["modules"]) == set(MODULES), "baseline modules incomplete")
    for name, rel in MODULES.items():
        info = report["modules"][name]
        cand = regular(directory / Path(rel).name)
        installed = Path(run("modinfo", "-n", name)).resolve(strict=True)
        require(run("modinfo", "-F", "intree", str(installed)) == "Y", "not installed stock: " + name)
        actual_meta, stock_meta = get_metadata(cand, name), get_metadata(installed, name)
        require(actual_meta["sha256"] == forty_five["MODULE_SHA256"][name] and
                all(info[k] == v for k, v in actual_meta.items()) and
                stock_meta == info["installed"], "baseline module metadata differs: " + name)
        actual, orig = get_imports(cand), get_imports(installed)
        require(info["imports"] == len(actual) and
                info["import_crcs"] == {sym: f"0x{crc:08x}" for sym, crc in actual.items()} and
                delta(orig, actual) == forty_five["expected_imports"](name, stock=True),
                "baseline module import delta differs: " + name)
        require(not bundle_check(stock, built, actual, set(actual_meta["namespaces"]), actual_meta["license"]),
                "baseline bundle CRC differs: " + name)
    print("FORTY_FIVE_PATCH_RETAINED_ARTIFACT_RECHECK=PASS (exact pinned SHA, live stock metadata/imports and bundle CRC)")


def build(source, mmc_source, history, output_arg, jobs):
    retained = history["forty-five"]
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Require matching MMC/device-core source and previously reviewed pinned evidence.
    mmc["check_mmc"](mmc_source)
    check_history(history)
    check_retained(retained)
    old_report = json.loads((retained / "build-report.json").read_text())
    require(sha(retained / "build-report.json") == REPORT_SHA, "retained report changed")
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
        print("FIFTY_PATCH_COMPILE_ONLY=PASS", flush=True)
        print("TARGET_COMPILE=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus fifty-patch residual cleanup compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
            "retained_forty_five_patch_report_sha256": REPORT_SHA,
            "retained_forty_three_patch_report_sha256": forty_three["REPORT_SHA"],
            "retained_review_mode": "pinned previously reviewed report and live 45-patch artifact/stock ABI recheck; historical report hashes rechecked, no recursive historical rerun",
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
        check_history(history)
        check_retained(retained)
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
        print("FIFTY_PATCH_EXPORTS=" + str(report["stock_exports"]) +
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


HISTORY = {"forty-five": REPORT_SHA, **previous["HISTORY"]}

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


def resolve_mmc_source(source, explicit, root):
    if explicit is not None:
        candidate = explicit.resolve()
        mmc["check_mmc"](candidate)
        return candidate
    # Prefer the source's Linux root. If MMC was extracted separately,
    # accept only a root with all four exact pinned source hashes.
    def matches(candidate):
        return all((candidate / rel).is_file() and
                   not (candidate / rel).is_symlink() and
                   sha(candidate / rel) == digest
                   for rel, digest in mmc["MMC_HASHES"].items())
    for candidate in source.parents:
        if matches(candidate):
            print("MMC_SOURCE=" + str(candidate))
            return candidate
    roots = set()
    for path in root.glob("**/drivers/mmc/core/sdio.c"):
        candidate = path.parents[3].resolve()
        if matches(candidate):
            roots.add(candidate)
    require(len(roots) == 1, "provide --mmc-source for exact MMC source root; matching roots found: " + str(len(roots)))
    candidate = roots.pop()
    print("MMC_SOURCE=" + str(candidate))
    return candidate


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
        require(a.source and a.output, "source and fresh --output required; --mmc-source optional")
        require(os.geteuid() != 0 and platform.machine() == "aarch64" and
                platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
        history = discover_history(a.retained_root.resolve())
        source = a.source.resolve()
        mmc_source = resolve_mmc_source(source, a.mmc_source, a.retained_root.resolve())
        return build(source, mmc_source, history, a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("FIFTY_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("RUNTIME_PREPARATION=BLOCKED")
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
