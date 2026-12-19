#!/usr/bin/env python3
"""Exact Pi compile only: sixteen-patch candidate, separate strict and bundle ABI evidence."""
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
final = runpy.run_path(str(ROOT / "scripts/verify-stock-sdio-reset-admission.py"))
REPORT_SHA = twelve["REPORT_SHA"]
EXTRA = {
    "stock-scan-terminal-owner.patch": "b2b09abb552b9694fbac8cc9fe314bb769671dff938d833445cee2b88f61e3ad",
    "stock-fweh-sdio-drain.patch": "d85044af7c0d5c8d27ea04334875ac8907389c3c2bb6d7c6a07ee5913c7b5c0d",
    "stock-btcoex-session-order.patch": "972b9525a71c367432d17884a17cf052d29137fc3b002facbda5c6926fb170d7",
    "stock-sdio-reset-admission.patch": "17ee6dbef56805ebb454a88b7267f0baacad3eb4e30c701203aa46bf1838175a",
}
PATCHES = dict(twelve["build"]["PATCHES"], **EXTRA)
CHANGED = {"brcmfmac/" + f for f in (
    "cfg80211.c", "cfg80211.h", "core.c", "btcoex.c", "fweh.c", "fweh.h",
    "sdio.c", "bus.h", "bcmsdh.c",
)}
EXPECTED_SOURCE_SHA256 = {
    "brcmfmac/bcdc.c": "3a6d836c32652736647dae41a1c6a7407731eaa435bc9e99f75f360c10734ab4",
    "brcmfmac/bcdc.h": "1916cee44871fad073931ae1b21dc9257ef8231bef728966312d226800090153",
    "brcmfmac/bcmsdh.c": "06099cbf77ef717ef01f8ddff82395bbdaf22f6635ad6384d375560d80b7fbee",
    "brcmfmac/btcoex.c": "0898f806c823219accb8d6f7c18618f98742a82221c50180585dae7ff4b4244f",
    "brcmfmac/btcoex.h": "43ee5ceb89092ea1de4eeff2e81751391974968ec2d359cbf7822afa59d05ec6",
    "brcmfmac/bus.h": "9b9905a28bf04cf271853a79e0be9d2fa2afe7d25bd69f5a0c563983d5a6e9ea",
    "brcmfmac/cfg80211.c": "df6233eaabee98ba75104902dcdc1cf3b784c82edb10b4e03b838b79620c89db",
    "brcmfmac/cfg80211.h": "639718ad1d2ea93ec9fecebbc1878613aaef4d1956da927c23b36542168c96be",
    "brcmfmac/core.c": "142dfacb6ccb19a9905e9f2daad2ba23ef7991009909609e693c48195d50e230",
    "brcmfmac/core.h": "df131d8ba506aef1f99f4fabe81fa278fa4afa100d641c841a76a4b1d5f3541f",
    "brcmfmac/fweh.c": "3124f80d5bcca8e880f6ef4d0cddeafc4d97c954361b9f3da97d275543585454",
    "brcmfmac/fweh.h": "d98c1c17f32e57527ad20b28ea0262626bf630624a4cdde3379676f746d042c7",
    "brcmfmac/fwsignal.c": "1adccb213f98f7c8055c580034d26869d7eb7ab925fc6b3afe1fa9721f51113c",
    "brcmfmac/fwsignal.h": "bf40f5f43266e668ae29665db2bbf75355d74347e3010421d2beed395c3a3526",
    "brcmfmac/p2p.c": "25c0a94d043e9863df8116cd8fca467683653204a69be14a61c05dd94a5f118e",
    "brcmfmac/sdio.c": "97a92119aba150e6699033942b23b9702fe37c9132d3bf1240aab65ebf3ed614",
    "brcmfmac/sdio.h": "e0584201ae5c9678f2dd9976edef9a45a52670fcfafe5ab73555da77ed4f6dd3",
}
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
    require(len(files) == 136 and len(PATCHES) == 16, "unexpected source or patch count")
    require(historical == twelve["SOURCE_SHA256"], "retained twelve-patch source digest mismatch")
    for name, digest in PATCHES.items():
        require(sha(ROOT / "patches" / name) == digest, "patch hash mismatch: " + name)
    with tempfile.TemporaryDirectory(prefix="twelve-source-") as tmp:
        previous = Path(tmp) / "old"
        terminal["verify"](source, verified_tree=previous)
        _, prior_hashes = inventory(previous, files)
        require(prior_hashes == historical, "reconstructed twelve-patch source mismatch")
    final["verify"](source, verified_tree=tree)
    actual, changed = inventory(tree, files)
    diff = {p for p in historical.keys() | changed.keys() if historical.get(p) != changed.get(p)}
    require(diff == CHANGED, "unexpected changed paths relative to retained twelve-patch build")
    require(changed == EXPECTED_SOURCE_SHA256, "sixteen-patch source digest mismatch")
    print("SIXTEEN_PATCH_SOURCE=PASS (pinned source reconstruction and source checks only)")
    return actual, changed, diff


def self_test(source=None):
    helpers["self_test"]()
    eight["self_test"]()
    twelve["self_test"]()
    if source is not None:
        with tempfile.TemporaryDirectory(prefix="sixteen-check-") as tmp:
            root = Path(tmp)
            _, changed, diff = prepare(source, root / "sixteen", twelve["SOURCE_SHA256"])
            require(len(changed) == 17 and diff == CHANGED, "unexpected changed source count")
            try:
                prepare(source, root / "negative", {})
            except ValueError as e:
                require("retained twelve-patch source digest mismatch" in str(e), "unexpected negative test failure")
            else:
                raise ValueError("bad historical source evidence accepted")
            print("SIXTEEN_PATCH_PREPARE_SELF_TEST=PASS")
    print("SIXTEEN_PATCH_ABI_SELF_TEST=PASS (inherited synthetic helpers only)")

def build(source, retained, eight_dir, full, output_arg, jobs):
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Recheck the exact retained #61/#54/#36 artifacts and static ABI evidence.
    twelve["verify"](retained, eight_dir, full)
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
        print("SIXTEEN_PATCH_COMPILE_ONLY=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus sixteen-patch residual cleanup compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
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
        twelve["verify"](retained, eight_dir, full)
        require(sha(base["MANIFEST"]) == old_report["source_manifest_sha256"] and
                all(sha(ROOT / "patches" / name) == digest for name, digest in PATCHES.items()),
                "manifest or patch changed during build")
        require(sha(output / "Module.symvers") == report["built_module_symvers_sha256"] and
                all(sha(output / Path(rel).name) == report["modules"][name]["sha256"]
                    for name, rel in MODULES.items()), "output artifact changed")
        report["strict_stock_abi"] = "BLOCKED" if strict else "PASS"
        report["bundle_link_check"] = "BLOCKED" if bundle_errors else "PASS"
        (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("SIXTEEN_PATCH_EXPORTS=" + str(report["stock_exports"]) +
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
    p.add_argument("--output", type=Path)
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not any((a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.output)), "self-test takes optional source only")
            self_test(a.source.resolve() if a.source else None)
            print("TARGET_COMPILE=NOT_RUN")
            return 0
        require(all((a.source, a.retained_full_stack, a.retained_eight_patch, a.retained_twelve_patch, a.output)), "source, three retained builds and fresh output required")
        return build(a.source.resolve(), a.retained_twelve_patch.resolve(), a.retained_eight_patch.resolve(), a.retained_full_stack.resolve(), a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("SIXTEEN_PATCH_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
