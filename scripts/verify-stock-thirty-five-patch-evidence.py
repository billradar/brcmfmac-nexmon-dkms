#!/usr/bin/env python3
"""Read-only review of the exact owner-retained #99 thirty-five-patch build.

Static evidence only. No load, installation, firmware change, or runtime approval.
"""
import argparse
import json
from pathlib import Path
import platform
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
build = runpy.run_path(str(ROOT / "scripts/build-stock-thirty-five-patch.py"))
base, review, twelve = (build[k] for k in ("base", "review", "twelve"))
TARGET, MODULES = build["TARGET"], build["MODULES"]
require, regular, sha, run, symvers, delta, compare_tables, family_entries, get_metadata, get_imports, bundle_check = (
    build[k] for k in ("require", "regular", "sha", "run", "symvers", "delta",
                       "compare_tables", "family_entries", "get_metadata", "get_imports", "bundle_check"))
REPORT_SHA = "3cfcf8816ca5c34bd9c6653a3cc7408da4cd7870115e6bf59393a1e2f55b05ff"
eight, sixteen, twenty, twentyfive, thirty = (build[k] for k in ("eight", "sixteen", "twenty", "twentyfive", "thirty"))
CHANGED_PATHS = sorted(build["CHANGED"])
SOURCE_SHA256 = build["EXPECTED_SOURCE_SHA256"]
# Exact CRC transitions from the owner-provided #99 build output.
EXPORT_CRCS = {
    "brcmf_fil_bsscfg_data_get": (1777456341, 2408880648),
    "brcmf_fil_bsscfg_data_set": (2874568645, 3460553682),
    "brcmf_fil_cmd_data_get": (2872468412, 549539235),
    "brcmf_fil_cmd_data_set": (882281999, 3638108757),
    "brcmf_fil_iovar_data_get": (341047893, 1533957992),
    "brcmf_fil_iovar_data_set": (1386645542, 566844824),
    "brcmf_fil_xtlv_data_get": (3155343719, 3861106187),
    "brcmf_fil_xtlv_data_set": (2588205419, 4207863404),
    "brcmf_fweh_register": (3099734036, 495603833),
    "brcmf_fwvid_register_vendor": (1503679972, 101449410),
    "brcmf_set_wsec": (3492722408, 98268100),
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
    result = thirty["expected_exports"](stock=True)
    for sym, (old, new) in EXPORT_CRCS.items():
        require(result[sym]["new"] == (old, *PROVIDER), "retained CRC pin mismatch")
        result[sym]["new"] = (new, *PROVIDER)
    return result


def expected_imports(name, stock=False):
    if stock:
        result = thirty["expected_imports"](name, stock=True)
        if name == "brcmfmac":
            result["added"] = [sym for sym in result["added"] if sym != "work_busy"]
        return result
    return {"added": [], "removed": ["work_busy"] if name == "brcmfmac" else [], "crc_changed": CRC_IMPORTS.get(name, [])}


def check_exports(stock, retained, built):
    require(len(stock) == len(retained) == len(built) == 33, "export count mismatch")
    require(compare_tables(stock, retained) == thirty["expected_exports"](stock=True),
            "unexpected thirty-patch export delta")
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
        entry = kernel.get("work_busy")
        require(entry is not None and entry[1] == "vmlinux" and retained.get("work_busy") == entry[0]
                and "work_busy" not in built and "work_busy" not in stock, "unexpected work_busy removal")
        for sym, crc in review["RCU"].items():
            require(built.get(sym) == retained.get(sym) == crc, "RCU import mismatch: " + sym)
    errors = bundle_check(kernel, family, built, set(meta["namespaces"]), meta["license"])
    require(not errors, name + ": " + "; ".join(errors))


def verify(directory, retained, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full):
    require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
    report_path = regular(directory / "build-report.json")
    require(sha(report_path) == REPORT_SHA, "not the owner-retained #99 report")
    report = json.loads(report_path.read_text())
    thirty["verify"](retained, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
    old_path = regular(retained / "build-report.json")
    old = json.loads(old_path.read_text())
    require(report["target"] == TARGET and report["mode"] ==
            "stock plus thirty-five-patch residual cleanup compile; installation blocked", "report target/mode")
    for key, value in {"strict_stock_abi": "BLOCKED", "bundle_link_check": "PASS",
                       "abi_review": "REQUIRED", "runtime_trial": "BLOCKED", "install_gate": "BLOCKED",
                       "strict_stock_failures": STRICT, "bundle_consistency_failures": [],
                       "stock_exports": 33, "built_exports": 33,
                       "changed_paths_vs_retained": CHANGED_PATHS,
                       "async_teardown": "BLOCKED",
                       "retained_report_sha256": thirty["REPORT_SHA"],
                       "retained_twenty_five_patch_report_sha256": twentyfive["REPORT_SHA"],
                       "retained_twenty_patch_report_sha256": twenty["REPORT_SHA"],
                       "retained_sixteen_patch_report_sha256": sixteen["REPORT_SHA"],
                       "retained_twelve_patch_report_sha256": twelve["REPORT_SHA"],
                       "retained_eight_patch_report_sha256": eight["REPORT_SHA"],
                       "retained_full_stack_report_sha256": review["REPORT_SHA"]}.items():
        require(report[key] == value, "unexpected report field: " + key)
    patches = build["PATCHES"]
    require(report["patches"] == patches, "patch set mismatch")
    snapshots = {report_path: REPORT_SHA, old_path: thirty["REPORT_SHA"]}
    for name, digest in patches.items():
        snapshots[regular(ROOT / "patches" / name)] = digest
    for key in ("source_manifest_sha256", "kernel_symvers_sha256", "kernel_config_sha256"):
        require(report[key] == old[key], "retained evidence differs: " + key)
    snapshots[base["MANIFEST"]] = report["source_manifest_sha256"]
    before, after = old["changed_source_sha256"], report["changed_source_sha256"]
    require(sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p)) ==
            CHANGED_PATHS, "unexpected source changes")
    require(set(after) == set(before) | set(CHANGED_PATHS), "unexpected source file set")
    require(after == SOURCE_SHA256, "source digests differ from pinned thirty-five-patch tree")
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
    require(set(report["modules"]) == set(MODULES), "incomplete modules")
    installed_paths = {}
    for name, rel in MODULES.items():
        info = report["modules"][name]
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
    thirty["verify"](retained, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full)
    rehash()
    print("EXACT_EXPORT_CRC_DELTA=PASS (11 vs retained; 11 vs stock; 33 exports)")
    print("EXACT_CONSUMER_CRC_DELTA=PASS (vs retained: cyw=5 wcc=2 bca=1)")
    print("EXACT_KERNEL_IMPORT_DELTA=PASS (work_busy removed vs retained; six kernel imports retained vs stock; no other changes)")
    print("STRICT_STOCK_ABI=BLOCKED")
    print("BUNDLE_LINK_CHECK=PASS (static metadata/CRC only)")
    print("THIRTY_FIVE_PATCH_SAVED_ABI_REVIEW=PASS")
    print("REPORT_SHA256=" + REPORT_SHA)


def self_test():
    stock = {k: v["old"] for k, v in expected_exports(stock=True).items()}
    old = {k: v["new"] for k, v in thirty["expected_exports"](stock=True).items()}
    new = {k: v["new"] for k, v in expected_exports(stock=True).items()}
    extra = {f"same{i}": (i, *PROVIDER) for i in range(22)}
    for table in (stock, old, new):
        table.update(extra)
    check_exports(stock, old, new)
    rcu = review["RCU"]
    # Synthetic values only; the real work CRCs must resolve against the pinned kernel.
    work = {"disable_work_sync": 12345, "flush_work": 12346}
    added = {"debugfs_remove": 12347, "work_busy": 12348}
    kernel = dict(stock, **{k: (v, "vmlinux", "EXPORT_SYMBOL_GPL", "")
                            for k, v in dict(rcu, **work, **added).items()})
    meta = {"namespaces": ["BRCMFMAC"], "license": "GPL"}
    for name in MODULES:
        a = {sym: stock[sym][0] for sym in CRC_IMPORTS.get(name, [])}
        b = {sym: old[sym][0] for sym in a}
        c = {sym: new[sym][0] for sym in a}
        if name == "brcmfmac":
            b.update(rcu, **work, **added)
            c.update(b)
            del c["work_busy"]
        check_imports(name, a, b, c, kernel, new, meta)
    sym = "brcmf_fwvid_register_vendor"
    a, b, c = {sym: stock[sym][0]}, {sym: old[sym][0]}, {sym: new[sym][0]}
    previous = dict(rcu, **work, **added)
    candidate = {k: v for k, v in previous.items() if k != "work_busy"}
    for bad in (
        lambda: check_exports(stock, old, dict(new, same0=(99, *PROVIDER))),
        lambda: check_exports(stock, old, dict(new, **{sym: (new[sym][0], "brcmutil", *PROVIDER[1:])})),
        lambda: check_imports("brcmfmac_bca", a, b, b, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, dict(c, unknown=1), kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, {}, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, c, kernel, new, dict(meta, namespaces=[])),
        lambda: check_imports("brcmfmac", {}, previous, dict(candidate, unexpected=1), kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, previous, {k: v for k, v in candidate.items() if k != "flush_work"}, kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, previous, dict(candidate, flush_work=999), kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, previous, candidate,
                              dict(kernel, flush_work=(12346, "other", "EXPORT_SYMBOL_GPL", "")), new, meta),
        lambda: check_imports("brcmfmac", {}, previous, dict(candidate, debugfs_remove=999), kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, previous, dict(candidate, work_busy=previous["work_busy"]), kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, previous, candidate,
                              dict(kernel, debugfs_remove=(12347, "other", "EXPORT_SYMBOL_GPL", "")), new, meta),
        lambda: check_imports("brcmfmac", {}, {k: v for k, v in previous.items() if k != "work_busy"}, candidate, kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, dict(previous, work_busy=999), candidate, kernel, new, meta),
    ):
        try:
            bad()
        except ValueError:
            continue
        raise ValueError("negative self-test accepted")
    print("THIRTY_FIVE_PATCH_ABI_SELF_TEST=PASS (synthetic positive and negative cases)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path, nargs="?")
    p.add_argument("retained", type=Path, nargs="?")
    p.add_argument("twentyfive_dir", type=Path, nargs="?")
    p.add_argument("twenty_dir", type=Path, nargs="?")
    p.add_argument("sixteen_dir", type=Path, nargs="?")
    p.add_argument("twelve_dir", type=Path, nargs="?")
    p.add_argument("eight_dir", type=Path, nargs="?")
    p.add_argument("full", type=Path, nargs="?")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    try:
        if args.self_test:
            require(not (args.directory or args.retained or args.twentyfive_dir or args.twenty_dir or args.sixteen_dir or args.twelve_dir or args.eight_dir or args.full), "self-test takes no paths")
            self_test()
        else:
            require(args.directory and args.retained and args.twentyfive_dir and args.twenty_dir and args.sixteen_dir and args.twelve_dir and args.eight_dir and args.full, "all eight evidence directories required")
            verify(args.directory, args.retained, args.twentyfive_dir, args.twenty_dir, args.sixteen_dir, args.twelve_dir, args.eight_dir, args.full)
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("THIRTY_FIVE_PATCH_SAVED_ABI_REVIEW=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
