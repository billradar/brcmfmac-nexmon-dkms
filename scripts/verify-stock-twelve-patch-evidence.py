#!/usr/bin/env python3
"""Read-only review of the exact owner-retained #61 twelve-patch build.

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
build = runpy.run_path(str(ROOT / "scripts/build-stock-twelve-patch.py"))
base, review, teardown = (build[k] for k in ("base", "review", "teardown"))
TARGET, MODULES = build["TARGET"], build["MODULES"]
require, regular, sha, run, symvers, delta, compare_tables, family_entries, get_metadata, get_imports, bundle_check = (
    build[k] for k in ("require", "regular", "sha", "run", "symvers", "delta",
                       "compare_tables", "family_entries", "get_metadata", "get_imports", "bundle_check"))
REPORT_SHA = "c833cd6ef203d5c6babc0c9324954b9fbf0093f54602c59103e416ecfd674702"
eight = build["eight"]
CHANGED_PATHS = sorted(build["CHANGED"])
SOURCE_SHA256 = {
    "brcmfmac/bcdc.c": "3a6d836c32652736647dae41a1c6a7407731eaa435bc9e99f75f360c10734ab4",
    "brcmfmac/bcdc.h": "1916cee44871fad073931ae1b21dc9257ef8231bef728966312d226800090153",
    "brcmfmac/bcmsdh.c": "e8023ee666fe0951ec1afbfa821e17d95ba9a1cce5201bedc9caf38c95aa1a44",
    "brcmfmac/btcoex.c": "b5d8b0b2ea58f916eee88839b5382f73de2807ad526dedbb5f37480465d7ccd0",
    "brcmfmac/btcoex.h": "43ee5ceb89092ea1de4eeff2e81751391974968ec2d359cbf7822afa59d05ec6",
    "brcmfmac/cfg80211.c": "ff12196a9e85b7fc50d1c1036d84710dc675a9708e7a55fcf68f4fc2990fe9f8",
    "brcmfmac/core.c": "5b843630f52a612a59c4ff0bf0d8c18df8f058ce7e509581f22de8d3d2d32e25",
    "brcmfmac/core.h": "df131d8ba506aef1f99f4fabe81fa278fa4afa100d641c841a76a4b1d5f3541f",
    "brcmfmac/fweh.c": "d1dddf153c028e5e75c4c4c4bf60159b11ed87d9e6aee82d8e8a5e641634dda7",
    "brcmfmac/fweh.h": "71240713701de3e24a8ba3d300d174b240a822788d1e401f4227a83bd6af60cc",
    "brcmfmac/fwsignal.c": "1adccb213f98f7c8055c580034d26869d7eb7ab925fc6b3afe1fa9721f51113c",
    "brcmfmac/fwsignal.h": "bf40f5f43266e668ae29665db2bbf75355d74347e3010421d2beed395c3a3526",
    "brcmfmac/p2p.c": "25c0a94d043e9863df8116cd8fca467683653204a69be14a61c05dd94a5f118e",
    "brcmfmac/sdio.c": "6edca087fae8982890568a819b3cff89c2cd051b6d51e8c29d5c2d7c141cf501",
    "brcmfmac/sdio.h": "e0584201ae5c9678f2dd9976edef9a45a52670fcfafe5ab73555da77ed4f6dd3",
}
# Exact CRC transitions from the owner-provided #61 report.
EXPORT_CRCS = {
    "brcmf_fil_bsscfg_data_get": (1568335161, 3885877765),
    "brcmf_fil_bsscfg_data_set": (3237655506, 3087269741),
    "brcmf_fil_cmd_data_get": (2487910451, 2113806879),
    "brcmf_fil_cmd_data_set": (1229575941, 2931584685),
    "brcmf_fil_iovar_data_get": (3995032684, 3436979955),
    "brcmf_fil_iovar_data_set": (305246536, 1980315583),
    "brcmf_fil_xtlv_data_get": (4266213322, 2425704057),
    "brcmf_fil_xtlv_data_set": (755725176, 663489442),
    "brcmf_fweh_register": (1071193745, 2344036899),
    "brcmf_fwvid_register_vendor": (578879025, 3352126639),
    "brcmf_set_wsec": (1581059684, 550485955),
}
CRC_IMPORTS = {
    "brcmfmac_cyw": sorted(("brcmf_fil_bsscfg_data_set", "brcmf_fil_cmd_data_get",
                            "brcmf_fil_iovar_data_set", "brcmf_fweh_register",
                            "brcmf_fwvid_register_vendor")),
    "brcmfmac_wcc": sorted(("brcmf_fwvid_register_vendor", "brcmf_set_wsec")),
    "brcmfmac_bca": ["brcmf_fwvid_register_vendor"],
}
PROVIDER = ("brcmfmac", "EXPORT_SYMBOL_GPL", "BRCMFMAC")
STRICT = ["stock export differs: " + sym for sym in sorted(EXPORT_CRCS)] + [
    "stock import set/CRC differs: " + name for name in MODULES if name != "brcmutil"]


def expected_exports(stock=False):
    return {sym: {"old": (eight["EXPORT_CRCS"][sym][0] if stock else old, *PROVIDER),
                  "new": (new, *PROVIDER)}
            for sym, (old, new) in EXPORT_CRCS.items()}


def expected_imports(name, stock=False):
    added = []
    if name == "brcmfmac":
        added = ["disable_work_sync"]
        if stock:
            added += list(review["RCU"])
    return {"added": sorted(added), "removed": [], "crc_changed": CRC_IMPORTS.get(name, [])}


def check_exports(stock, retained, built):
    require(len(stock) == len(retained) == len(built) == 33, "export count mismatch")
    require(compare_tables(stock, retained) == eight["expected_exports"](), "unexpected eight-patch export delta")
    require(compare_tables(retained, built) == expected_exports(), "unexpected retained export delta")
    require(compare_tables(stock, built) == expected_exports(stock=True), "unexpected stock export delta")


def check_imports(name, stock, retained, built, kernel, family, meta):
    require(delta(stock, built) == expected_imports(name, stock=True), "unexpected stock import delta: " + name)
    require(delta(retained, built) == expected_imports(name), "unexpected retained import delta: " + name)
    for sym in CRC_IMPORTS.get(name, []):
        old, new = EXPORT_CRCS[sym]
        require(stock.get(sym) == eight["EXPORT_CRCS"][sym][0] and retained.get(sym) == old
                and built.get(sym) == new, "unexpected consumer CRC: " + name + ":" + sym)
    if name == "brcmfmac":
        entry = kernel.get("disable_work_sync")
        require(entry is not None and entry[1] == "vmlinux" and built.get("disable_work_sync") == entry[0],
                "disable_work_sync does not resolve to pinned kernel")
        for sym, crc in review["RCU"].items():
            require(built.get(sym) == retained.get(sym) == crc, "RCU import mismatch: " + sym)
    errors = bundle_check(kernel, family, built, set(meta["namespaces"]), meta["license"])
    require(not errors, name + ": " + "; ".join(errors))


def verify(directory, retained, full):
    require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
    report_path = regular(directory / "build-report.json")
    require(sha(report_path) == REPORT_SHA, "not the owner-retained #61 report")
    report = json.loads(report_path.read_text())
    eight["verify"](retained, full)
    old_path = regular(retained / "build-report.json")
    old = json.loads(old_path.read_text())
    require(report["target"] == TARGET and report["mode"] ==
            "stock plus twelve-patch associated teardown compile; installation blocked", "report target/mode")
    for key, value in {"strict_stock_abi": "BLOCKED", "bundle_link_check": "PASS",
                       "abi_review": "REQUIRED", "runtime_trial": "BLOCKED", "install_gate": "BLOCKED",
                       "strict_stock_failures": STRICT, "bundle_consistency_failures": [],
                       "stock_exports": 33, "built_exports": 33,
                       "changed_paths_vs_retained": CHANGED_PATHS,
                       "async_teardown": "BLOCKED",
                       "retained_report_sha256": eight["REPORT_SHA"],
                       "retained_full_stack_report_sha256": review["REPORT_SHA"]}.items():
        require(report[key] == value, "unexpected report field: " + key)
    patches = build["PATCHES"]
    require(report["patches"] == patches, "patch set mismatch")
    snapshots = {report_path: REPORT_SHA, old_path: eight["REPORT_SHA"]}
    for name, digest in patches.items():
        snapshots[regular(ROOT / "patches" / name)] = digest
    for key in ("source_manifest_sha256", "kernel_symvers_sha256", "kernel_config_sha256"):
        require(report[key] == old[key], "retained evidence differs: " + key)
    snapshots[base["MANIFEST"]] = report["source_manifest_sha256"]
    before, after = old["changed_source_sha256"], report["changed_source_sha256"]
    require(sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p)) ==
            CHANGED_PATHS, "unexpected source changes")
    require(set(after) == set(before) | set(CHANGED_PATHS), "unexpected source file set")
    require(after == SOURCE_SHA256, "source digests differ from independently reconstructed twelve-patch tree")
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
    eight["verify"](retained, full)
    rehash()
    print("EXACT_EXPORT_CRC_DELTA=PASS (11 changed; 33 exports)")
    print("EXACT_CONSUMER_CRC_DELTA=PASS (cyw=5 wcc=2 bca=1)")
    print("EXACT_KERNEL_IMPORT_DELTA=PASS (disable_work_sync + 3 retained RCU imports vs stock)")
    print("STRICT_STOCK_ABI=BLOCKED")
    print("BUNDLE_LINK_CHECK=PASS (static metadata/CRC only)")
    print("TWELVE_PATCH_SAVED_ABI_REVIEW=PASS")
    print("REPORT_SHA256=" + REPORT_SHA)


def self_test():
    stock = {k: (v[0], *PROVIDER) for k, v in eight["EXPORT_CRCS"].items()}
    old = {k: (v[0], *PROVIDER) for k, v in EXPORT_CRCS.items()}
    new = {k: (v[1], *PROVIDER) for k, v in EXPORT_CRCS.items()}
    extra = {f"same{i}": (i, *PROVIDER) for i in range(22)}
    for table in (stock, old, new):
        table.update(extra)
    check_exports(stock, old, new)
    rcu = review["RCU"]
    # Synthetic CRC only: real CRC comes exclusively from the pinned kernel table.
    work = {"disable_work_sync": 12345}
    kernel = dict(stock, **{k: (v, "vmlinux", "EXPORT_SYMBOL_GPL", "")
                            for k, v in dict(rcu, **work).items()})
    meta = {"namespaces": ["BRCMFMAC"], "license": "GPL"}
    for name in MODULES:
        a = {s: stock[s][0] for s in CRC_IMPORTS.get(name, [])}
        b = {s: old[s][0] for s in a}
        c = {s: new[s][0] for s in a}
        if name == "brcmfmac":
            b.update(rcu)
            c.update(rcu)
            c.update(work)
        check_imports(name, a, b, c, kernel, new, meta)
    sym = "brcmf_fwvid_register_vendor"
    a, b, c = {sym: stock[sym][0]}, {sym: old[sym][0]}, {sym: new[sym][0]}
    for bad in (
        lambda: check_exports(stock, old, dict(new, same0=(99, *PROVIDER))),
        lambda: check_exports(stock, old, dict(new, **{sym: (new[sym][0], "brcmutil", *PROVIDER[1:])})),
        lambda: check_imports("brcmfmac_bca", a, b, b, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, dict(c, unknown=1), kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, {}, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, b, c, kernel, new, dict(meta, namespaces=[])),
        lambda: check_imports("brcmfmac", {}, rcu, rcu, kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, rcu, dict(rcu, disable_work_sync=12346), kernel, new, meta),
        lambda: check_imports("brcmfmac", {}, rcu, dict(rcu, **work),
                              dict(kernel, disable_work_sync=(12345, "other", "EXPORT_SYMBOL_GPL", "")), new, meta),
    ):
        try:
            bad()
        except ValueError:
            continue
        raise ValueError("negative self-test accepted")
    print("TWELVE_PATCH_ABI_SELF_TEST=PASS (synthetic positive and negative cases)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path, nargs="?")
    p.add_argument("retained", type=Path, nargs="?")
    p.add_argument("full", type=Path, nargs="?")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    try:
        if args.self_test:
            require(not (args.directory or args.retained or args.full), "self-test takes no paths")
            self_test()
        else:
            require(args.directory and args.retained and args.full, "all three evidence directories required")
            verify(args.directory, args.retained, args.full)
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("TWELVE_PATCH_SAVED_ABI_REVIEW=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
