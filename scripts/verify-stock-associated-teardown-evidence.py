#!/usr/bin/env python3
"""Read-only review of the exact owner-retained #54 eight-patch build.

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
build = runpy.run_path(str(ROOT / "scripts/build-stock-associated-teardown.py"))
base, review, teardown = (build[k] for k in ("base", "review", "teardown"))
TARGET, MODULES = build["TARGET"], build["MODULES"]
require, regular, sha, run, symvers, delta, compare_tables, family_entries, get_metadata, get_imports, bundle_check = (
    build[k] for k in ("require", "regular", "sha", "run", "symvers", "delta",
                       "compare_tables", "family_entries", "get_metadata", "get_imports", "bundle_check"))
REPORT_SHA = "1df080fab6ecc81ffc70f3c9b6e3ed107ac26032002f430ec08981e7a9487472"
CHANGED_PATHS = sorted(("brcmfmac/core.c", "brcmfmac/core.h", "brcmfmac/cfg80211.c"))
EXPORT_CRCS = {
    "brcmf_fil_bsscfg_data_get": (1800748580, 1568335161),
    "brcmf_fil_bsscfg_data_set": (3195796883, 3237655506),
    "brcmf_fil_cmd_data_get": (1445067368, 2487910451),
    "brcmf_fil_cmd_data_set": (869644573, 1229575941),
    "brcmf_fil_iovar_data_get": (665529097, 3995032684),
    "brcmf_fil_iovar_data_set": (3154359774, 305246536),
    "brcmf_fil_xtlv_data_get": (3831116398, 4266213322),
    "brcmf_fil_xtlv_data_set": (2257562750, 755725176),
    "brcmf_fweh_register": (1751659148, 1071193745),
    "brcmf_fwvid_register_vendor": (1189214719, 578879025),
    "brcmf_set_wsec": (1391486240, 1581059684),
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


def expected_exports():
    return {sym: {"old": (old, *PROVIDER), "new": (new, *PROVIDER)}
            for sym, (old, new) in EXPORT_CRCS.items()}


def expected_imports(name, stock=False):
    return {"added": sorted(review["RCU"]) if stock and name == "brcmfmac" else [],
            "removed": [], "crc_changed": CRC_IMPORTS.get(name, [])}


def check_exports(stock, retained, built):
    require(len(stock) == len(retained) == len(built) == 33, "export count mismatch")
    require(retained == stock, "retained family not identical to stock")
    require(compare_tables(stock, built) == expected_exports(), "unexpected family export delta")


def check_imports(name, stock, retained, built, kernel, family, meta):
    require(delta(stock, built) == expected_imports(name, stock=True), "unexpected stock import delta: " + name)
    require(delta(retained, built) == expected_imports(name), "unexpected retained import delta: " + name)
    for sym in CRC_IMPORTS.get(name, []):
        old, new = EXPORT_CRCS[sym]
        require(stock.get(sym) == retained.get(sym) == old and built.get(sym) == new,
                "unexpected old/new consumer CRC: " + name + ":" + sym)
    errors = bundle_check(kernel, family, built, set(meta["namespaces"]), meta["license"])
    require(not errors, name + ": " + "; ".join(errors))


def verify(directory, retained):
    require(platform.machine() == "aarch64" and platform.release() == TARGET, "wrong target")
    report_path = regular(directory / "build-report.json")
    require(sha(report_path) == REPORT_SHA, "not the owner-retained #54 report")
    report = json.loads(report_path.read_text())
    review["verify"](retained)
    old_path = regular(retained / "build-report.json")
    old = json.loads(old_path.read_text())
    require(report["target"] == TARGET and report["mode"] ==
            "stock plus eight-patch associated teardown compile; installation blocked", "report target/mode")
    for key, value in {"strict_stock_abi": "BLOCKED", "bundle_link_check": "PASS",
                       "abi_review": "REQUIRED", "runtime_trial": "BLOCKED", "install_gate": "BLOCKED",
                       "strict_stock_failures": STRICT, "bundle_consistency_failures": [],
                       "stock_exports": 33, "built_exports": 33,
                       "changed_paths_vs_retained": CHANGED_PATHS,
                       "retained_report_sha256": review["REPORT_SHA"]}.items():
        require(report[key] == value, "unexpected report field: " + key)
    patches = dict(review["PATCHES"], **teardown["EXTRA"])
    require(report["patches"] == patches, "patch set mismatch")
    snapshots = {report_path: REPORT_SHA, old_path: review["REPORT_SHA"]}
    for name, digest in patches.items():
        snapshots[regular(ROOT / "patches" / name)] = digest
    for key in ("source_manifest_sha256", "kernel_symvers_sha256", "kernel_config_sha256"):
        require(report[key] == old[key], "retained evidence differs: " + key)
    snapshots[base["MANIFEST"]] = report["source_manifest_sha256"]
    before, after = old["changed_source_sha256"], report["changed_source_sha256"]
    require(sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p)) ==
            CHANGED_PATHS, "unexpected source changes")
    require(set(after) == set(before) | {"brcmfmac/core.h"}, "unexpected source file set")
    require(all(isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)
                for v in after.values()), "invalid source digests")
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
    require(report["export_delta_stock"] == report["export_delta_retained"] == want,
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
    rehash()
    print("EXACT_EXPORT_CRC_DELTA=PASS (11 changed; 33 exports)")
    print("EXACT_CONSUMER_CRC_DELTA=PASS (cyw=5 wcc=2 bca=1; RCU=3 vs stock)")
    print("STRICT_STOCK_ABI=BLOCKED")
    print("BUNDLE_LINK_CHECK=PASS (static metadata/CRC only)")
    print("ASSOCIATED_TEARDOWN_SAVED_ABI_REVIEW=PASS")
    print("REPORT_SHA256=" + REPORT_SHA)


def self_test():
    old = {k: (v[0], *PROVIDER) for k, v in EXPORT_CRCS.items()}
    new = {k: (v[1], *PROVIDER) for k, v in EXPORT_CRCS.items()}
    extra = {f"same{i}": (i, *PROVIDER) for i in range(22)}
    old.update(extra)
    new.update(extra)
    check_exports(old, old, new)
    rcu = review["RCU"]
    kernel = dict(old, **{k: (v, "vmlinux", "EXPORT_SYMBOL_GPL", "") for k, v in rcu.items()})
    meta = {"namespaces": ["BRCMFMAC"], "license": "GPL"}
    for name in MODULES:
        a = {s: old[s][0] for s in CRC_IMPORTS.get(name, [])}
        b = dict(a, **(rcu if name == "brcmfmac" else {}))
        c = {s: new[s][0] for s in a}
        c.update(rcu if name == "brcmfmac" else {})
        check_imports(name, a, b, c, kernel, new, meta)
    sym = "brcmf_fwvid_register_vendor"
    a, c = {sym: old[sym][0]}, {sym: new[sym][0]}
    for bad in (
        lambda: check_exports(old, old, dict(new, same0=(99, *PROVIDER))),
        lambda: check_exports(old, old, dict(new, **{sym: (new[sym][0], "brcmutil", *PROVIDER[1:])})),
        lambda: check_imports("brcmfmac_bca", a, a, a, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, a, dict(c, unknown=1), kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, a, {}, kernel, new, meta),
        lambda: check_imports("brcmfmac_bca", a, a, c, kernel, new, dict(meta, namespaces=[])),
    ):
        try:
            bad()
        except ValueError:
            continue
        raise ValueError("negative self-test accepted")
    print("ASSOCIATED_TEARDOWN_ABI_SELF_TEST=PASS (synthetic positive and negative cases)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path, nargs="?")
    p.add_argument("retained", type=Path, nargs="?")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    try:
        if args.self_test:
            require(not (args.directory or args.retained), "self-test takes no paths")
            self_test()
        else:
            require(args.directory and args.retained, "both evidence directories required")
            verify(args.directory, args.retained)
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("ASSOCIATED_TEARDOWN_SAVED_ABI_REVIEW=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
