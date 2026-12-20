#!/usr/bin/env python3
"""Exact Pi compile only: twenty-patch candidate, separate strict and bundle ABI evidence."""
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
final = runpy.run_path(str(ROOT / "scripts/verify-stock-btcoex-vif-retirement.py"))
REPORT_SHA = sixteen["REPORT_SHA"]
EXTRA = {'stock-btcoex-vif-retirement.patch': '84c4b9471677c088bd4827532302703b39ba0216d25295568c35036b6bcf4a83',
 'stock-bus-reset-owner.patch': '98ba6a26f6a5ff920505f4903108aae4f541e64110aeb6f65352af71c5e5385c',
 'stock-fweh-start-unwind.patch': 'ba3511756d1c80dc9bead041e4e354210f487e2e3c298989b7e03f990dd2f0f3',
 'stock-scan-completion-owner.patch': 'a070fc1cd51ac4c51251fcdd867b7f55278cf055e9bf99de863202301c75f3c6'}
PATCHES = dict(sixteen["build"]["PATCHES"], **EXTRA)
CHANGED = {'brcmfmac/bcmsdh.c',
 'brcmfmac/btcoex.c',
 'brcmfmac/btcoex.h',
 'brcmfmac/bus.h',
 'brcmfmac/cfg80211.c',
 'brcmfmac/cfg80211.h',
 'brcmfmac/core.c',
 'brcmfmac/core.h',
 'brcmfmac/fweh.c',
 'brcmfmac/pcie.c',
 'brcmfmac/usb.c'}
EXPECTED_SOURCE_SHA256 = {'brcmfmac/bcdc.c': '3a6d836c32652736647dae41a1c6a7407731eaa435bc9e99f75f360c10734ab4',
 'brcmfmac/bcdc.h': '1916cee44871fad073931ae1b21dc9257ef8231bef728966312d226800090153',
 'brcmfmac/bcmsdh.c': 'a15f4706b7ae9363d51da998c381fd46645dc7b2abc72001efa4094d97f90da4',
 'brcmfmac/btcoex.c': '3f713436e2a09c37c64fda731053c22a72dc00facb6540b54dedd4f1a96d25be',
 'brcmfmac/btcoex.h': '6f0d8f3f0cf6c7d644b98889db1d0c99dd0ceea80b841fb9133fb917d1d0ccfd',
 'brcmfmac/bus.h': 'da38515d20d7a5c2205181596a35a721f4459fd29e9f35b96a7023ad037c52dd',
 'brcmfmac/cfg80211.c': '4cbef3d5b0e0ec6d3f7e33d7add3083f51ec2952941fe11f9f1f9047d1045dc4',
 'brcmfmac/cfg80211.h': '4b9698137fba6b76efdc4b155be740d5f4acd643beef891dd72c351d4942356c',
 'brcmfmac/core.c': '3b2672e52f3bf20f8af308772e643ff95542821e4a985705fc05e6df999eba60',
 'brcmfmac/core.h': 'c7cb342b2984e1d7a6df34cf3972de2a0661e72ec441b60c50f1b7f6266d5076',
 'brcmfmac/fweh.c': 'e552e6fdf95a7d6f1ccfe2757f2478c786937872c8dce34c1593b81f2ece341d',
 'brcmfmac/fweh.h': 'd98c1c17f32e57527ad20b28ea0262626bf630624a4cdde3379676f746d042c7',
 'brcmfmac/fwsignal.c': '1adccb213f98f7c8055c580034d26869d7eb7ab925fc6b3afe1fa9721f51113c',
 'brcmfmac/fwsignal.h': 'bf40f5f43266e668ae29665db2bbf75355d74347e3010421d2beed395c3a3526',
 'brcmfmac/p2p.c': '25c0a94d043e9863df8116cd8fca467683653204a69be14a61c05dd94a5f118e',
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
    require(len(files) == 136 and len(PATCHES) == 20, "unexpected source or patch count")
    require(historical == sixteen["SOURCE_SHA256"], "retained sixteen-patch source digest mismatch")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    with tempfile.TemporaryDirectory(prefix="sixteen-source-") as tmp:
        previous = Path(tmp) / "old"
        sixteen["build"]["final"]["verify"](source, verified_tree=previous)
        _, prior_hashes = inventory(previous, files)
        require(prior_hashes == historical, "reconstructed sixteen-patch source mismatch")
    final["verify"](source, verified_tree=tree)
    actual, changed = inventory(tree, files)
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED, "unexpected changed paths relative to retained sixteen-patch build")
    require(changed == EXPECTED_SOURCE_SHA256, "twenty-patch source digest mismatch")
    print("TWENTY_PATCH_SOURCE=PASS (pinned source reconstruction and source checks only)")
    return actual, changed, diff


def self_test(source=None):
    helpers["self_test"]()
    eight["self_test"]()
    twelve["self_test"]()
    sixteen["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="twenty-check-") as tmp:
            root = Path(tmp)
            _, changed, diff = prepare(source, root / "twenty", sixteen["SOURCE_SHA256"])
            require(len(changed) == 19 and diff == CHANGED, "unexpected changed source count")
            try:
                prepare(source, root / "negative", {})
            except ValueError as e:
                require("retained sixteen-patch source digest mismatch" in str(e), "unexpected negative test failure")
            else:
                raise ValueError("bad historical source evidence accepted")
            print("TWENTY_PATCH_PREPARE_SELF_TEST=PASS")
    print("TWENTY_PATCH_ABI_SELF_TEST=PASS (inherited synthetic helpers only)")

def build(source, retained, twelve_dir, eight_dir, full, output_arg, jobs):
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Recheck the exact retained #68/#61/#54/#36 artifacts and static ABI evidence.
    sixteen["verify"](retained, twelve_dir, eight_dir, full)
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
        print("TWENTY_PATCH_COMPILE_ONLY=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus twenty-patch residual cleanup compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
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
        sixteen["verify"](retained, twelve_dir, eight_dir, full)
        require(sha(base["MANIFEST"]) == old_report["source_manifest_sha256"] and
                all(sha(ROOT / "patches" / name) == digest for name, digest in PATCHES.items()),
                "manifest or patch changed during build")
        require(sha(output / "Module.symvers") == report["built_module_symvers_sha256"] and
                all(sha(output / Path(rel).name) == report["modules"][name]["sha256"]
                    for name, rel in MODULES.items()), "output artifact changed")
        report["strict_stock_abi"] = "BLOCKED" if strict else "PASS"
        report["bundle_link_check"] = "BLOCKED" if bundle_errors else "PASS"
        (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("TWENTY_PATCH_EXPORTS=" + str(report["stock_exports"]) +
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
    p.add_argument("--output", type=Path)
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not any((a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.retained_sixteen_patch, a.output)), "self-test takes optional source only")
            self_test(a.source.resolve() if a.source else None)
            print("TARGET_COMPILE=NOT_RUN")
            return 0
        require(all((a.source, a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.retained_sixteen_patch, a.output)), "source, four retained builds and fresh output required")
        return build(a.source.resolve(), a.retained_sixteen_patch.resolve(), a.retained_twelve_patch.resolve(), a.retained_eight_patch.resolve(), a.retained_full_stack.resolve(), a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("TWENTY_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
