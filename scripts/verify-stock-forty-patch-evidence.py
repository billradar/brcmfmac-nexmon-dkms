#!/usr/bin/env python3
"""Read-only review of the exact owner-retained #108 forty-patch build.

Static evidence only. No load, installation, firmware change, or runtime approval.
"""
import argparse
import json
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
build = runpy.run_path(str(ROOT / "scripts/build-stock-forty-patch.py"))
base, review, twelve = (build[k] for k in ("base", "review", "twelve"))
TARGET, MODULES = build["TARGET"], build["MODULES"]
require, regular, sha, run, symvers, delta, compare_tables, family_entries, get_metadata, get_imports, bundle_check = (
    build[k] for k in ("require", "regular", "sha", "run", "symvers", "delta",
                       "compare_tables", "family_entries", "get_metadata", "get_imports", "bundle_check"))
REPORT_SHA = "3c6ab6fe19c125fb7d88925e7a0b669ded0de0646fd6fd0ee33f50382493f65c"
MODULE_SHA256 = {
    "brcmutil": "0dd306150e34191bc2f29c8570251e2963bdd19d507cf8db5e931126597bbd04",
    "brcmfmac": "308dd9b03178d9416985cb5f79d3d6635006ef99a4fbcfd917759ec9aff87526",
    "brcmfmac_cyw": "830f5daf48f5fd01f46fed2b845ad138ab0e29aabde5b55e6faaeb2fcbd1f520",
    "brcmfmac_wcc": "e6ff0af85c8aed3e78a27e87f0b594ab40ced9451b6ebd2aac63ec77c7860018",
    "brcmfmac_bca": "e78d00de187526f9af1d5542e3277256763bbd1ffcd95a5d936c4240bd4339a7",
}
ADDED = ("mutex_trylock", "preempt_schedule_notrace")
RESIDUAL_KEYS = {"RESET_PM_OWNERSHIP", "RESET_PRODUCER_LEASE", "SCAN_GENERATION",
                 "FWEH_INTERFACE_LEASE", "BTCOEX_LOCK_AND_REUSE"}
eight, sixteen, twenty, twentyfive, thirty, thirtyfive = (build[k] for k in ("eight", "sixteen", "twenty", "twentyfive", "thirty", "thirtyfive"))
CHANGED_PATHS = sorted(build["CHANGED"])
SOURCE_SHA256 = build["EXPECTED_SOURCE_SHA256"]
# Exact CRC transitions from the owner-provided #108 build output.
EXPORT_CRCS = {
    "brcmf_fil_bsscfg_data_get": (2408880648, 4195263677),
    "brcmf_fil_bsscfg_data_set": (3460553682, 3475021138),
    "brcmf_fil_cmd_data_get": (549539235, 2851512498),
    "brcmf_fil_cmd_data_set": (3638108757, 257415340),
    "brcmf_fil_iovar_data_get": (1533957992, 2321335803),
    "brcmf_fil_iovar_data_set": (566844824, 4061628057),
    "brcmf_fil_xtlv_data_get": (3861106187, 1154683621),
    "brcmf_fil_xtlv_data_set": (4207863404, 1841143347),
    "brcmf_fweh_register": (495603833, 533803057),
    "brcmf_fwvid_register_vendor": (101449410, 767702205),
    "brcmf_set_wsec": (98268100, 1060349419),
}
CRC_IMPORTS = {
    "brcmfmac_cyw": ["brcmf_fil_bsscfg_data_set", "brcmf_fil_cmd_data_get",
                    "brcmf_fil_iovar_data_set", "brcmf_fweh_register", "brcmf_fwvid_register_vendor"],
    "brcmfmac_wcc": ["brcmf_fwvid_register_vendor", "brcmf_set_wsec"],
    "brcmfmac_bca": ["brcmf_fwvid_register_vendor"],
}
PROVIDER = twelve["PROVIDER"]
STRICT = twelve["STRICT"]


def expected_exports(stock=False):
    if not stock:
        return {sym: {"old": (old, *PROVIDER), "new": (new, *PROVIDER)}
                for sym, (old, new) in EXPORT_CRCS.items()}
    result = thirtyfive["expected_exports"](stock=True)
    for sym, (old, new) in EXPORT_CRCS.items():
        require(result[sym]["new"] == (old, *PROVIDER), "retained CRC pin mismatch")
        result[sym]["new"] = (new, *PROVIDER)
    return result


def expected_imports(name, stock=False):
    if stock:
        result = thirtyfive["expected_imports"](name, stock=True)
        if name == "brcmfmac":
            result["added"] = sorted(result["added"] + list(ADDED))
        return result
    return {"added": list(ADDED) if name == "brcmfmac" else [],
            "removed": [], "crc_changed": CRC_IMPORTS.get(name, [])}


def check_exports(stock, retained, built):
    require(len(stock) == len(retained) == len(built) == 33, "export count mismatch")
    require(compare_tables(stock, retained) == thirtyfive["expected_exports"](stock=True),
            "unexpected thirty-five-patch export delta")
    require(compare_tables(retained, built) == expected_exports(), "unexpected retained export delta")
    require(compare_tables(stock, built) == expected_exports(stock=True), "unexpected stock export delta")


def check_imports(name, stock, retained, built, kernel, family, meta):
    require(delta(stock, built) == expected_imports(name, stock=True), "unexpected stock import delta: " + name)
    require(delta(retained, built) == expected_imports(name), "unexpected retained import delta: " + name)
    for sym in CRC_IMPORTS.get(name, []):
        prev, new = EXPORT_CRCS[sym]
        require(stock.get(sym) == eight["EXPORT_CRCS"][sym][0] and retained.get(sym) == prev
                and built.get(sym) == new, "unexpected consumer CRC: " + name + ":" + sym)
    if name == "brcmfmac":
        for sym in ("disable_work_sync", "flush_work", "debugfs_remove"):
            entry = kernel.get(sym)
            require(entry is not None and entry[1] == "vmlinux" and built.get(sym) == retained.get(sym) == entry[0],
                    sym + " does not resolve to pinned kernel")
            require(sym not in stock, sym + " unexpectedly present in stock")
        for sym in ADDED:
            entry = kernel.get(sym)
            require(entry is not None and entry[1] == "vmlinux" and built.get(sym) == entry[0]
                    and sym not in stock and sym not in retained, "unexpected new kernel import: " + sym)
        require("work_busy" not in stock and "work_busy" not in retained and "work_busy" not in built,
                "work_busy unexpectedly reintroduced")
        for sym, crc in review["RCU"].items():
            require(built.get(sym) == retained.get(sym) == crc, "RCU import mismatch: " + sym)
    errors = bundle_check(kernel, family, built, set(meta["namespaces"]), meta["license"])
    require(not errors, name + ": " + "; ".join(errors))


def verify(directory, retained, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, mmc_source=None):
    require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
    report_path = regular(directory / "build-report.json")
    require(sha(report_path) == REPORT_SHA, "not the owner-retained #108 report")
    report = json.loads(report_path.read_text())
    thirtyfive["verify"](retained, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
    old_path = regular(retained / "build-report.json")
    old = json.loads(old_path.read_text())
    require(report["target"] == TARGET and report["mode"] ==
            "stock plus forty-patch residual cleanup compile; installation blocked", "report target/mode")
    for key, value in {"strict_stock_abi": "BLOCKED", "bundle_link_check": "PASS",
                       "abi_review": "REQUIRED", "runtime_trial": "BLOCKED", "install_gate": "BLOCKED",
                       "strict_stock_failures": STRICT, "bundle_consistency_failures": [],
                       "stock_exports": 33, "built_exports": 33,
                       "changed_paths_vs_retained": CHANGED_PATHS,
                       "async_teardown": "BLOCKED",
                       "target_compile": "PASS",
                       "retained_report_sha256": thirtyfive["REPORT_SHA"],
                       "retained_thirty_patch_report_sha256": thirty["REPORT_SHA"],
                       "mmc_source_sha256": build["mmc"]["MMC_HASHES"],
                       "retained_twenty_five_patch_report_sha256": twentyfive["REPORT_SHA"],
                       "retained_twenty_patch_report_sha256": twenty["REPORT_SHA"],
                       "retained_sixteen_patch_report_sha256": sixteen["REPORT_SHA"],
                       "retained_twelve_patch_report_sha256": twelve["REPORT_SHA"],
                       "retained_eight_patch_report_sha256": eight["REPORT_SHA"],
                       "retained_full_stack_report_sha256": review["REPORT_SHA"]}.items():
        require(report[key] == value, "unexpected report field: " + key)
    patches = build["PATCHES"]
    require(report["patches"] == patches, "patch set mismatch")
    snapshots = {report_path: REPORT_SHA, old_path: thirtyfive["REPORT_SHA"]}
    require(set(report["residual_open"]) == RESIDUAL_KEYS and all(report["residual_open"].values()),
            "unexpected residual inventory")
    for name, digest in patches.items():
        snapshots[regular(ROOT / "patches" / name)] = digest
    for key in ("source_manifest_sha256", "kernel_symvers_sha256", "kernel_config_sha256"):
        require(report[key] == old[key], "retained evidence differs: " + key)
    snapshots[base["MANIFEST"]] = report["source_manifest_sha256"]
    before, after = old["changed_source_sha256"], report["changed_source_sha256"]
    require(sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p)) ==
            CHANGED_PATHS, "unexpected source changes")
    require(set(after) == set(before) | set(CHANGED_PATHS), "unexpected source file set")
    require(after == SOURCE_SHA256, "source digests differ from pinned forty-patch tree")
    kdir = Path("/lib/modules") / TARGET / "build"
    table, config = kdir / "Module.symvers", kdir / ".config"
    snapshots[table] = report["kernel_symvers_sha256"]
    snapshots[config] = report["kernel_config_sha256"]
    retained_table, new_table = (regular(d / "Module.symvers") for d in (retained, directory))
    snapshots[retained_table] = report["retained_module_symvers_sha256"]
    snapshots[new_table] = report["built_module_symvers_sha256"]
    def rehash():
        for path, digest in snapshots.items():
            require(sha(path) == digest, "hash mismatch: " + str(path))
    rehash()
    kernel = symvers(table)
    family = symvers(new_table)
    check_exports(family_entries(kernel), symvers(retained_table), family)
    want = json.loads(json.dumps(expected_exports()))
    want_stock = json.loads(json.dumps(expected_exports(stock=True)))
    require(report["export_delta_stock"] == want_stock and report["export_delta_retained"] == want,
            "reported export delta mismatch")
    require(set(report["modules"]) == set(MODULES) == set(MODULE_SHA256), "incomplete modules")
    installed_paths = {}
    for name, rel in MODULES.items():
        info = report["modules"][name]
        require(info["sha256"] == MODULE_SHA256[name], "candidate module hash differs from owner evidence: " + name)
        cand, prior = (regular(d / Path(rel).name) for d in (directory, retained))
        installed = Path(run("modinfo", "-n", name)).resolve(strict=True)
        installed_paths[name] = installed
        require(run("modinfo", "-F", "intree", str(installed)) == "Y", "not installed stock: " + name)
        for path, record in ((cand, info), (prior, info["retained"]), (installed, info["installed"])):
            meta = get_metadata(path, name)
            require(all(meta[k] == record[k] for k in meta), "module metadata/hash mismatch: " + str(path))
            require(meta["vermagic"] == review["MAGIC"] and meta["srcversion"], "bad module identity: " + name)
            snapshots[path] = meta["sha256"]
        require(info["retained"]["sha256"] == old["modules"][name]["sha256"], "prior artifact identity mismatch")
        for key in ("vermagic", "license", "depends", "namespaces"):
            require(info[key] == info["installed"][key] == info["retained"][key],
                    "module metadata differs: " + name + ":" + key)
        orig, prev, actual = map(get_imports, (installed, prior, cand))
        check_imports(name, orig, prev, actual, kernel, family, info)
        require(info["imports"] == len(actual) and info["import_crcs"] ==
                {sym: f"0x{crc:08x}" for sym, crc in actual.items()}, "import records differ: " + name)
        require(info["import_delta_stock"] == expected_imports(name, stock=True) and
                info["import_delta_retained"] == expected_imports(name), "reported import delta mismatch: " + name)
        print("MODULE_ABI_EVIDENCE=PASS", name)
    for name, installed in installed_paths.items():
        require(Path(run("modinfo", "-n", name)).resolve(strict=True) == installed, "installed path changed: " + name)
    thirtyfive["verify"](retained, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
    rehash()
    if mmc_source is not None:
        require(all(sha(mmc_source / path) == digest
                    for path, digest in build["mmc"]["MMC_HASHES"].items()), "MMC evidence changed")
    print("EXACT_EXPORT_CRC_DELTA=PASS (11 vs retained; 11 vs stock; 33 exports)")
    print("EXACT_CONSUMER_CRC_DELTA=PASS (vs retained: cyw=5 wcc=2 bca=1)")
    for sym in ADDED:
        print("NEW_KERNEL_IMPORT", sym, f"0x{kernel[sym][0]:08x}", kernel[sym][1])
    print("EXACT_KERNEL_IMPORT_DELTA=PASS (mutex_trylock and preempt_schedule_notrace added; eight kernel imports vs stock; no removals or other changes)")
    print("STRICT_STOCK_ABI=BLOCKED")
    print("BUNDLE_LINK_CHECK=PASS (static metadata/CRC only)")
    print("FORTY_PATCH_SAVED_ABI_REVIEW=PASS")
    print("REPORT_SHA256=" + REPORT_SHA)
    print("RUNTIME_PREPARATION=BLOCKED")


def self_test():
    stock = {k: v["old"] for k, v in expected_exports(stock=True).items()}
    old = {k: v["new"] for k, v in thirtyfive["expected_exports"](stock=True).items()}
    new = {k: v["new"] for k, v in expected_exports(stock=True).items()}
    extra = {f"same{i}": (i, *PROVIDER) for i in range(22)}
    for table in (stock, old, new):
        table.update(extra)
    check_exports(stock, old, new)
    rcu = review["RCU"]
    # Synthetic kernel CRCs, real checks use pinned target Module.symvers.
    previous = dict(rcu, disable_work_sync=12345, flush_work=12346, debugfs_remove=12347)
    candidate = dict(previous, mutex_trylock=12348, preempt_schedule_notrace=12349)
    kernel = dict(stock, **{k: (v, "vmlinux", "EXPORT_SYMBOL_GPL", "")
                            for k, v in candidate.items()})
    meta = {"namespaces": ["BRCMFMAC"], "license": "GPL"}
    for name in MODULES:
        a = {sym: stock[sym][0] for sym in CRC_IMPORTS.get(name, [])}
        b = {sym: old[sym][0] for sym in a}
        c = {sym: new[sym][0] for sym in a}
        if name == "brcmfmac":
            b.update(previous)
            c.update(candidate)
        check_imports(name, a, b, c, kernel, new, meta)
    sym = "brcmf_fwvid_register_vendor"
    a, b, c = {sym: stock[sym][0]}, {sym: old[sym][0]}, {sym: new[sym][0]}
    bad_cases = [
        lambda: check_exports(stock, old, dict(new, same0=(99, *PROVIDER))),
        lambda: check_exports(stock, old, dict(new, **{sym: (new[sym][0], "brcmutil", *PROVIDER[1:])})),
        lambda: check_imports("brcmfmac_bca", a, b, b, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, dict(c, unknown=1), kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, {}, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, c, kernel, new, dict(meta, namespaces=[])),
        lambda: check_imports("brcmfmac", {}, previous, dict(candidate, unexpected=1), kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, previous, {k:v for k,v in candidate.items() if k!="flush_work"}, kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, previous, dict(candidate, work_busy=1), kernel, new, meta),
    ]
    for bad in bad_cases:
        must_reject(bad)
    for added in ADDED:
        must_reject(lambda: check_imports("brcmfmac", {}, previous,
                   {k:v for k,v in candidate.items() if k!=added}, kernel, new, meta))
        must_reject(lambda: check_imports("brcmfmac", {}, previous,
                   dict(candidate, **{added:999}), kernel, new, meta))
        must_reject(lambda: check_imports("brcmfmac", {}, previous, candidate,
                   dict(kernel, **{added:(candidate[added], "other", "EXPORT_SYMBOL_GPL", "")}), new, meta))
        must_reject(lambda: check_imports("brcmfmac", {}, dict(previous, **{added:candidate[added]}), candidate, kernel, new, meta))
    print("FORTY_PATCH_ABI_SELF_TEST=PASS (synthetic positive and negative cases)")


def must_reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("negative self-test accepted")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path, nargs="?")
    p.add_argument("--retained-root", type=Path, default=Path.home())
    p.add_argument("--source", type=Path)
    p.add_argument("--mmc-source", type=Path)
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    try:
        if args.self_test:
            require(not args.directory and not args.source and not args.mmc_source, "self-test takes no paths")
            self_test()
        else:
            require(args.directory and args.source and args.mmc_source, "candidate directory, --source and --mmc-source required")
            directory = args.directory.resolve()
            path = regular(directory / "build-report.json")
            require(sha(path) == REPORT_SHA, "not the pinned owner report")
            report = json.loads(path.read_text())
            build["mmc"]["check_mmc"](args.mmc_source.resolve())
            with tempfile.TemporaryDirectory(prefix="forty-evidence-") as tmp:
                tree = Path(tmp) / "forty"
                _, changed, _ = build["prepare"](args.source.resolve(), tree, thirtyfive["SOURCE_SHA256"])
                require(changed == report["changed_source_sha256"], "source/report digest mismatch")
                require(build["audit"]["audit"](tree) == report["residual_open"], "source/report residual mismatch")
                print("FORTY_PATCH_SOURCE_REPORT_MATCH=PASS")
            require(sha(path) == REPORT_SHA, "report changed during reconstruction")
            history = build["discover_history"](args.retained_root.resolve())
            verify(directory, *(history[name] for name in build["HISTORY"]),
                   mmc_source=args.mmc_source.resolve())
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("FORTY_PATCH_SAVED_ABI_REVIEW=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
