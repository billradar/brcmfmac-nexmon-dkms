#!/usr/bin/env python3
"""Exact Pi compile only: twenty-five-patch candidate, separate strict and bundle ABI evidence."""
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
final = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-session-drain.py"))
REPORT_SHA = twenty["REPORT_SHA"]
EXTRA = {'stock-btcoex-session-drain.patch': '88a565925a167e0a4abf2b103599d81ef84d09a0de145d8753668b6b47ed9e2f',
 'stock-fweh-slot-epoch-unwind.patch': '27beab10d5430c765446216e2b7eec153765ae5a21655a06ecb2e3f22c4e810f',
 'stock-reset-producer-admission.patch': '60861f6ae171cd03d41c9a9f16bb061e22615d006054a94bcb3553ccc103f58e',
 'stock-scan-tagged-completion.patch': '2a1d79652e2ac35f0869956b14c6025711c7f4dce3a7d87819c42cabb2f26d04',
 'stock-sdio-pm-reset-exclusion.patch': 'c7850d1ecd01d9015eb5eb9769b862e218407f0d69560e7a23ca277781e14cc6'}
PATCHES = dict(twenty["build"]["PATCHES"], **EXTRA)
CHANGED = {'brcmfmac/bcmsdh.c',
 'brcmfmac/btcoex.c',
 'brcmfmac/bus.h',
 'brcmfmac/cfg80211.c',
 'brcmfmac/cfg80211.h',
 'brcmfmac/core.c',
 'brcmfmac/core.h',
 'brcmfmac/fweh.c',
 'brcmfmac/p2p.c'}
EXPECTED_SOURCE_SHA256 = {'brcmfmac/bcdc.c': '3a6d836c32652736647dae41a1c6a7407731eaa435bc9e99f75f360c10734ab4',
 'brcmfmac/bcdc.h': '1916cee44871fad073931ae1b21dc9257ef8231bef728966312d226800090153',
 'brcmfmac/bcmsdh.c': 'cc449709ef5a6d2951ecb6289c528789b93c42921435f7a29f5861466a9b6684',
 'brcmfmac/btcoex.c': '1a5337499df21f38f4d69b67efc8b29c6b41882f9e623caa4957bfeb7ef9d8b9',
 'brcmfmac/btcoex.h': '6f0d8f3f0cf6c7d644b98889db1d0c99dd0ceea80b841fb9133fb917d1d0ccfd',
 'brcmfmac/bus.h': 'fc0a2d85f8b249e165c2d461173a4115fa36bdfddf0e581c186694c2e6778fda',
 'brcmfmac/cfg80211.c': '51e3eff35dca0206a3ce1ab5c78e82df4b7f0f1cf09b13bf2417a747f7e67d72',
 'brcmfmac/cfg80211.h': 'e15ff21519ad06b95bf97631207506c04adb56e065cc635bea696b9acba65078',
 'brcmfmac/core.c': 'f1ce6e851ba7b44668114a4d5bb5b4dfb7baa2a04be1a184349aac20913d4abf',
 'brcmfmac/core.h': '3fdaf50964b7011d6e610fb84bd5fd83affca011a60c45d74951214a918e6b56',
 'brcmfmac/fweh.c': 'c09f03313e0d55cc160cfdcbb2e75f2f4fe0b068dd31ad0dd424f745151475bf',
 'brcmfmac/fweh.h': 'd98c1c17f32e57527ad20b28ea0262626bf630624a4cdde3379676f746d042c7',
 'brcmfmac/fwsignal.c': '1adccb213f98f7c8055c580034d26869d7eb7ab925fc6b3afe1fa9721f51113c',
 'brcmfmac/fwsignal.h': 'bf40f5f43266e668ae29665db2bbf75355d74347e3010421d2beed395c3a3526',
 'brcmfmac/p2p.c': '4a5651b0536c95a7253344e5c131df515553334ce5a3a0c5b8907a4bcc96ea8b',
 'brcmfmac/pcie.c': '0dd1bdd319572a68d6c76ccdee61bdcb2e51de4bca40c77aa255b4af2caa6c0c',
 'brcmfmac/sdio.c': '97a92119aba150e6699033942b23b9702fe37c9132d3bf1240aab65ebf3ed614',
 'brcmfmac/sdio.h': 'e0584201ae5c9678f2dd9976edef9a45a52670fcfafe5ab73555da77ed4f6dd3',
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
    require(len(files) == 136 and len(PATCHES) == 25, "unexpected source or patch count")
    require(historical == twenty["SOURCE_SHA256"], "retained twenty-patch source digest mismatch")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    with tempfile.TemporaryDirectory(prefix="twenty-source-") as tmp:
        previous = Path(tmp) / "old"
        twenty["build"]["prepare"](source, previous, sixteen["SOURCE_SHA256"])
        _, prior_hashes = inventory(previous, files)
        require(prior_hashes == historical, "reconstructed twenty-patch source mismatch")
    final["verify"](source, verified_tree=tree)
    actual, changed = inventory(tree, files)
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED, "unexpected changed paths relative to retained twenty-patch build")
    require(changed == EXPECTED_SOURCE_SHA256, "twenty-five-patch source digest mismatch")
    print("TWENTY_FIVE_PATCH_SOURCE=PASS (pinned source reconstruction and source checks only)")
    return actual, changed, diff


def self_test(source=None):
    helpers["self_test"]()
    eight["self_test"]()
    twelve["self_test"]()
    sixteen["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="twenty-five-check-") as tmp:
            root = Path(tmp)
            _, changed, diff = prepare(source, root / "twenty-five", twenty["SOURCE_SHA256"])
            require(len(changed) == 19 and diff == CHANGED, "unexpected changed source count")
            try:
                prepare(source, root / "negative", {})
            except ValueError as e:
                require("retained twenty-patch source digest mismatch" in str(e), "unexpected negative test failure")
            else:
                raise ValueError("bad historical source evidence accepted")
            print("TWENTY_FIVE_PATCH_PREPARE_SELF_TEST=PASS")
    print("TWENTY_FIVE_PATCH_ABI_SELF_TEST=PASS (inherited synthetic helpers only)")

def build(source, retained, sixteen_dir, twelve_dir, eight_dir, full, output_arg, jobs):
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Recheck the exact retained #75/#68/#61/#54/#36 artifacts and static ABI evidence.
    twenty["verify"](retained, sixteen_dir, twelve_dir, eight_dir, full)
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
        print("TWENTY_FIVE_PATCH_COMPILE_ONLY=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus twenty-five-patch residual cleanup compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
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
        twenty["verify"](retained, sixteen_dir, twelve_dir, eight_dir, full)
        require(sha(base["MANIFEST"]) == old_report["source_manifest_sha256"] and
                all(sha(ROOT / "patches" / name) == digest for name, digest in PATCHES.items()),
                "manifest or patch changed during build")
        require(sha(output / "Module.symvers") == report["built_module_symvers_sha256"] and
                all(sha(output / Path(rel).name) == report["modules"][name]["sha256"]
                    for name, rel in MODULES.items()), "output artifact changed")
        report["strict_stock_abi"] = "BLOCKED" if strict else "PASS"
        report["bundle_link_check"] = "BLOCKED" if bundle_errors else "PASS"
        (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("TWENTY_FIVE_PATCH_EXPORTS=" + str(report["stock_exports"]) +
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
    p.add_argument("--output", type=Path)
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not any((a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.retained_sixteen_patch, a.retained_twenty_patch, a.output)), "self-test takes optional source only")
            self_test(a.source.resolve() if a.source else None)
            print("TARGET_COMPILE=NOT_RUN")
            return 0
        require(all((a.source, a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.retained_sixteen_patch, a.retained_twenty_patch, a.output)), "source, five retained builds and fresh output required")
        return build(a.source.resolve(), a.retained_twenty_patch.resolve(), a.retained_sixteen_patch.resolve(), a.retained_twelve_patch.resolve(), a.retained_eight_patch.resolve(), a.retained_full_stack.resolve(), a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("TWENTY_FIVE_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
