#!/usr/bin/env python3
"""Read-only review of the exact owner-retained #119 forty-five-patch build.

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
build = runpy.run_path(str(ROOT / "scripts/build-stock-forty-five-patch.py"))
base, review, twelve, forty, forty_three = (build[k] for k in ("base", "review", "twelve", "forty", "forty_three"))
TARGET, MODULES = build["TARGET"], build["MODULES"]
require, regular, sha, run, symvers, delta, compare_tables, family_entries, get_metadata, get_imports, bundle_check = (
    build[k] for k in ("require", "regular", "sha", "run", "symvers", "delta",
                       "compare_tables", "family_entries", "get_metadata", "get_imports", "bundle_check"))
REPORT_SHA = "7d2b7361795dda5e7bbb818b5db3216ba3b920dfb345ecb67b7bb300bb3f3473"
MODULE_SHA256 = {
    "brcmutil": "0dd306150e34191bc2f29c8570251e2963bdd19d507cf8db5e931126597bbd04",
    "brcmfmac": "8f0040aac7af70c8032513181037c1d75bf706bd22ca0bcf03c490cdc21b68a5",
    "brcmfmac_cyw": "0fa120776198523c8cf96df20ad138f738b0dcafd0c59f3a31ae84577214fdff",
    "brcmfmac_wcc": "fc881e310a4d1eb88ecee977536058969b1b385292d2210f2beffa58d0f50dbf",
    "brcmfmac_bca": "64b5c712801dbd5a0070ee08e2d7e66141ac27eb4423e53f9ff057614af13d7d",
}
RESIDUAL_KEYS = forty["RESIDUAL_KEYS"]
CHANGED_PATHS = sorted(build["CHANGED"])
SOURCE_SHA256 = build["EXPECTED_SOURCE_SHA256"]
STRICT = forty["STRICT"]
PROVIDER = forty["PROVIDER"]
CRC_IMPORTS = forty["CRC_IMPORTS"]
KERNEL_ADDITIONS = ("__rcu_read_lock", "__rcu_read_unlock", "debugfs_remove",
                    "disable_work_sync", "flush_work", "mutex_trylock",
                    "preempt_schedule_notrace", "synchronize_rcu")
NEW_IMPORT_CRCS = {"mutex_trylock": 0xbb9ed3bf, "preempt_schedule_notrace": 0xf70e4a4d}


EXPORT_CRCS = {
    "brcmf_fweh_register": (533803057, 1771837032),
    "brcmf_fwvid_register_vendor": (767702205, 2815079181),
    "brcmf_set_wsec": (1060349419, 3109406285),
}
RETAINED_CRC_IMPORTS = {
    "brcmfmac_cyw": ["brcmf_fweh_register", "brcmf_fwvid_register_vendor"],
    "brcmfmac_wcc": ["brcmf_fwvid_register_vendor", "brcmf_set_wsec"],
    "brcmfmac_bca": ["brcmf_fwvid_register_vendor"],
}


def expected_exports(stock=False):
    if not stock:
        return {sym: {"old": (old, *PROVIDER), "new": (new, *PROVIDER)}
                for sym, (old, new) in EXPORT_CRCS.items()}
    result = forty_three["expected_exports"](stock=True)
    for sym, (old, new) in EXPORT_CRCS.items():
        require(result[sym]["new"] == (old, *PROVIDER), "retained CRC pin mismatch")
        result[sym]["new"] = (new, *PROVIDER)
    return result


def expected_imports(name, stock=False):
    return forty_three["expected_imports"](name, stock=True) if stock else {
        "added": [], "removed": [], "crc_changed": RETAINED_CRC_IMPORTS.get(name, [])}


def check_exports(stock, retained, built):
    require(len(stock) == len(retained) == len(built) == 33, "export count mismatch")
    require(compare_tables(stock, retained) == forty_three["expected_exports"](stock=True),
            "unexpected forty-three-patch export delta")
    require(compare_tables(retained, built) == expected_exports(), "unexpected retained export delta")
    require(compare_tables(stock, built) == expected_exports(stock=True), "unexpected stock export delta")


def check_imports(name, stock, retained, built, kernel, family, meta):
    require(delta(stock, built) == expected_imports(name, stock=True), "unexpected stock import delta: " + name)
    require(delta(retained, built) == expected_imports(name), "unexpected retained import delta: " + name)
    for sym in CRC_IMPORTS.get(name, []):
        old, new = expected_exports(stock=True)[sym]["old"][0], expected_exports(stock=True)[sym]["new"][0]
        prior = forty_three["expected_exports"](stock=True)[sym]["new"][0]
        require(stock.get(sym) == old and retained.get(sym) == prior and built.get(sym) == new,
                "unexpected consumer CRC: " + name + ":" + sym)
    if name == "brcmfmac":
        require(expected_imports(name, stock=True)["added"] == list(KERNEL_ADDITIONS), "kernel import pin mismatch")
        for sym in KERNEL_ADDITIONS:
            entry = kernel.get(sym)
            require(entry is not None and entry[1] == "vmlinux" and built.get(sym) == entry[0]
                    and sym not in stock, "unexpected kernel import: " + sym)
        for sym, crc in dict(review["RCU"], **NEW_IMPORT_CRCS).items():
            require(built.get(sym) == crc, "pinned kernel import CRC mismatch: " + sym)
        require("work_busy" not in stock and "work_busy" not in retained and "work_busy" not in built,
                "work_busy unexpectedly reintroduced")
    errors = bundle_check(kernel, family, built, set(meta["namespaces"]), meta["license"])
    require(not errors, name + ": " + "; ".join(errors))


def verify(directory, retained, forty_dir, thirtyfive_dir, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, mmc_source=None):
    require(mmc_source is not None, "MMC source required")
    require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
    report_path = regular(directory / "build-report.json")
    require(sha(report_path) == REPORT_SHA, "not the owner-retained #119 report")
    report = json.loads(report_path.read_text())
    forty_three["verify"](retained, forty_dir, thirtyfive_dir, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, mmc_source=mmc_source)
    old_path = regular(retained / "build-report.json")
    old = json.loads(old_path.read_text())
    require(report["target"] == TARGET and report["mode"] ==
            "stock plus forty-five-patch residual cleanup compile; installation blocked", "report target/mode")
    for key, value in {"strict_stock_abi": "BLOCKED", "bundle_link_check": "PASS",
                       "abi_review": "REQUIRED", "runtime_trial": "BLOCKED", "install_gate": "BLOCKED",
                       "strict_stock_failures": STRICT, "bundle_consistency_failures": [],
                       "stock_exports": 33, "built_exports": 33,
                       "changed_paths_vs_retained": CHANGED_PATHS,
                       "async_teardown": "BLOCKED",
                       "target_compile": "PASS",
                       "retained_report_sha256": forty_three["REPORT_SHA"],
                       "retained_forty_three_patch_report_sha256": forty_three["REPORT_SHA"],
                       "runtime_preparation": "BLOCKED",
                       "retained_forty_patch_report_sha256": forty["REPORT_SHA"],
                       "retained_thirty_five_patch_report_sha256": build["thirtyfive"]["REPORT_SHA"],
                       "retained_thirty_patch_report_sha256": build["thirty"]["REPORT_SHA"],
                       "mmc_source_sha256": build["mmc"]["MMC_HASHES"],
                       "retained_twenty_five_patch_report_sha256": build["twentyfive"]["REPORT_SHA"],
                       "retained_twenty_patch_report_sha256": build["twenty"]["REPORT_SHA"],
                       "retained_sixteen_patch_report_sha256": build["sixteen"]["REPORT_SHA"],
                       "retained_twelve_patch_report_sha256": build["twelve"]["REPORT_SHA"],
                       "retained_eight_patch_report_sha256": build["eight"]["REPORT_SHA"],
                       "retained_full_stack_report_sha256": review["REPORT_SHA"]}.items():
        require(report[key] == value, "unexpected report field: " + key)
    patches = build["PATCHES"]
    require(report["patches"] == patches, "patch set mismatch")
    snapshots = {report_path: REPORT_SHA, old_path: forty_three["REPORT_SHA"]}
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
    require(after == SOURCE_SHA256, "source digests differ from pinned forty-five-patch tree")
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
    forty_three["verify"](retained, forty_dir, thirtyfive_dir, thirty_dir, twentyfive_dir, twenty_dir, sixteen_dir, twelve_dir, eight_dir, full, mmc_source=mmc_source)
    rehash()
    if mmc_source is not None:
        require(all(sha(mmc_source / path) == digest
                    for path, digest in build["mmc"]["MMC_HASHES"].items()), "MMC evidence changed")
    print("EXACT_EXPORT_CRC_DELTA=PASS (3 vs retained; 11 vs stock; 33 exports)")
    print("EXACT_CONSUMER_CRC_DELTA=PASS (vs retained: cyw=2 wcc=2 bca=1; vs stock: cyw=5 wcc=2 bca=1)")
    print("EXACT_KERNEL_IMPORT_DELTA=PASS (no changes vs retained; eight kernel imports vs stock)")
    print("STRICT_STOCK_ABI=BLOCKED")
    print("BUNDLE_LINK_CHECK=PASS (static metadata/CRC only)")
    print("FORTY_FIVE_PATCH_SAVED_ABI_REVIEW=PASS")
    print("REPORT_SHA256=" + REPORT_SHA)


def self_test():
    stock = {k: v["old"] for k, v in expected_exports(stock=True).items()}
    prev = {k: v["new"] for k, v in forty_three["expected_exports"](stock=True).items()}
    new = {k: v["new"] for k, v in expected_exports(stock=True).items()}
    extra = {f"same{i}": (i, *PROVIDER) for i in range(22)}
    for table in (stock, prev, new):
        table.update(extra)
    check_exports(stock, prev, new)
    kernel_imports = dict(review["RCU"], **NEW_IMPORT_CRCS,
                          disable_work_sync=12345, flush_work=12346, debugfs_remove=12347)
    kernel = dict(stock, **{k: (v, "vmlinux", "EXPORT_SYMBOL_GPL", "")
                            for k, v in kernel_imports.items()})
    meta = {"namespaces": ["BRCMFMAC"], "license": "GPL"}
    for name in MODULES:
        a = {sym: stock[sym][0] for sym in CRC_IMPORTS.get(name, [])}
        b = {sym: prev[sym][0] for sym in a}
        c = {sym: new[sym][0] for sym in a}
        if name == "brcmfmac":
            b.update(kernel_imports)
            c.update(kernel_imports)
        check_imports(name, a, b, c, kernel, new, meta)
        must_reject(lambda: check_imports(name, a, b, dict(c, unknown=1), kernel, new, meta))
        for sym in RETAINED_CRC_IMPORTS.get(name, []):
            must_reject(lambda: check_imports(name, a, b, dict(c, **{sym:b[sym]}), kernel, new, meta))
            must_reject(lambda: check_imports(name, a, dict(b, **{sym:c[sym]}), c, kernel, new, meta))
            must_reject(lambda: check_imports(name, a, b, {k:v for k,v in c.items() if k!=sym}, kernel, new, meta))
        if name in RETAINED_CRC_IMPORTS:
            must_reject(lambda: check_imports(name, a, b, c, kernel, new, dict(meta, namespaces=[])))
    for sym in EXPORT_CRCS:
        must_reject(lambda: check_exports(stock, prev, dict(new, **{sym:prev[sym]})))
        must_reject(lambda: check_exports(stock, dict(prev, **{sym:new[sym]}), new))
        must_reject(lambda: check_exports(stock, prev, dict(new, **{sym:(new[sym][0], "brcmutil", *PROVIDER[1:])})))
    must_reject(lambda: check_exports(stock, prev, dict(new, same0=(99, *PROVIDER))))
    must_reject(lambda: check_imports("brcmfmac", {}, kernel_imports, dict(kernel_imports, work_busy=1), kernel, new, meta))
    for sym in KERNEL_ADDITIONS:
        must_reject(lambda: check_imports("brcmfmac", {}, kernel_imports,
                   {k:v for k,v in kernel_imports.items() if k!=sym}, kernel, new, meta))
        must_reject(lambda: check_imports("brcmfmac", {}, kernel_imports,
                   dict(kernel_imports, **{sym:999}), kernel, new, meta))
        must_reject(lambda: check_imports("brcmfmac", {}, kernel_imports, kernel_imports,
                   dict(kernel, **{sym:(kernel_imports[sym], "other", "EXPORT_SYMBOL_GPL", "")}), new, meta))
    print("FORTY_FIVE_PATCH_ABI_SELF_TEST=PASS (synthetic positive and negative cases)")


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
            with tempfile.TemporaryDirectory(prefix="forty-five-evidence-") as tmp:
                tree = Path(tmp) / "forty-five"
                _, changed, _ = build["prepare"](args.source.resolve(), tree, forty_three["SOURCE_SHA256"])
                require(changed == report["changed_source_sha256"], "source/report digest mismatch")
                require(build["residual"](tree) == report["residual_open"], "source/report residual mismatch")
                print("FORTY_FIVE_PATCH_SOURCE_REPORT_MATCH=PASS")
            require(sha(path) == REPORT_SHA, "report changed during reconstruction")
            history = build["discover_history"](args.retained_root.resolve())
            verify(directory, *(history[name] for name in build["HISTORY"]),
                   mmc_source=args.mmc_source.resolve())
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("FORTY_FIVE_PATCH_SAVED_ABI_REVIEW=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("RUNTIME_PREPARATION=BLOCKED")
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
