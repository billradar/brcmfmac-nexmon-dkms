#!/usr/bin/env python3
"""Exact Pi compile only: eight-patch candidate, separate strict and bundle ABI evidence."""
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
teardown = runpy.run_path(str(ROOT / "scripts/verify-stock-associated-teardown.py"))
TARGET, MODULES = base["TARGET"], base["MODULES"]
sha, run, symvers, imports, delta = (base[k] for k in
                                    ("sha", "run", "symvers", "imports", "import_delta"))
REPORT_SHA, MAGIC = review["REPORT_SHA"], review["MAGIC"]
require = review["require"]
regular = review["regular"]


def compare_tables(old, new):
    """Record full family export delta, with CRC distinguished from metadata."""
    return {k: {"old": old.get(k), "new": new.get(k)}
            for k in sorted(old.keys() | new.keys()) if old.get(k) != new.get(k)}


def family_entries(table):
    return {k: v for k, v in table.items() if v[1] in MODULES}


def bundle_check(stock, built, imps, namespaces, license):
    """Mixed CRCs are never accepted: family imports resolve only to new exports."""
    errors = []
    old_family = family_entries(stock)
    for sym in sorted(old_family.keys() | built.keys()):
        old, new = old_family.get(sym), built.get(sym)
        if old is None or new is None or old[1:] != new[1:]:
            errors.append("family export name/provider/kind/namespace differs: " + sym)
    for sym, crc in sorted(imps.items()):
        orig = stock.get(sym)
        # No fallback to old CRC for any family provider, even if export is missing.
        entry = built.get(sym) if orig and orig[1] in MODULES else orig
        if entry is None or entry[0] != crc:
            errors.append("unresolved import/CRC: " + sym)
            continue
        if entry[3] and entry[3] not in namespaces:
            errors.append("missing import namespace: " + sym)
        if "GPL" in entry[2] and license not in review["GPL_LICENSES"]:
            errors.append("GPL-incompatible import: " + sym)
    return errors


def get_metadata(path, name):
    require(run("modinfo", "-F", "name", str(path)) == name, "module name mismatch: " + name)
    return {
        "sha256": sha(path),
        "srcversion": run("modinfo", "-F", "srcversion", str(path)),
        "vermagic": run("modinfo", "-F", "vermagic", str(path)),
        "license": run("modinfo", "-F", "license", str(path)),
        "depends": sorted(filter(None, run("modinfo", "-F", "depends", str(path)).split(","))),
        "namespaces": sorted(set(run("modinfo", "-F", "import_ns", str(path)).split())),
    }


def get_imports(path):
    return imports(run("modprobe", "--show-modversions", str(path)))


def self_test():
    stock = {"family": (1, "brcmfmac", "EXPORT_SYMBOL_GPL", "F"),
             "kernel": (2, "vmlinux", "EXPORT_SYMBOL_GPL", "")}
    built = {"family": (3, "brcmfmac", "EXPORT_SYMBOL_GPL", "F")}
    good = {"family": 3, "kernel": 2}
    require(not bundle_check(stock, built, good, {"F"}, "GPL"), "valid bundle rejected")
    for case, table, imp, ns, lic in (
        ("old family CRC", built, {"family": 1}, {"F"}, "GPL"),
        ("external CRC changed", built, {"kernel": 3}, {"F"}, "GPL"),
        ("missing export", {}, good, {"F"}, "GPL"),
        ("extra export", dict(built, extra=(1, "brcmfmac", "EXPORT_SYMBOL", "")), good, {"F"}, "GPL"),
        ("different provider", {"family": (3, "brcmutil", "EXPORT_SYMBOL_GPL", "F")}, good, {"F"}, "GPL"),
        ("namespace metadata", {"family": (3, "brcmfmac", "EXPORT_SYMBOL_GPL", "G")}, good, {"G"}, "GPL"),
        ("missing namespace", built, good, set(), "GPL"),
        ("non GPL", built, good, {"F"}, "Proprietary"),
        ("unknown symbol", built, {"unknown": 1}, {"F"}, "GPL"),
    ):
        require(bundle_check(stock, table, imp, ns, lic), "false acceptance: " + case)
    require(set(compare_tables(family_entries(stock), built)) == {"family"}, "CRC delta missing")
    require(delta({"family": 1}, {"family": 3, "kernel": 2}) ==
            {"added": ["kernel"], "removed": [], "crc_changed": ["family"]}, "import delta mismatch")
    print("ASSOCIATED_BUILD_ABI_SELF_TEST=PASS (synthetic: internal CRC, external CRC, provider, namespace, GPL, missing/extra exports)")


def build(source, retained, output_arg, jobs):
    require(os.geteuid() != 0 and platform.machine() == "aarch64" and
            platform.release() == TARGET, "run as ordinary user on exact ARM64 target")
    require(not output_arg.exists() and not output_arg.is_symlink(), "fresh output directory required")
    output = output_arg.resolve()
    require(output.parent.is_dir(), "output parent must exist")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", str(output.parent)) not in
            ("tmpfs", "ramfs"), "disk-backed output required")
    require(shutil.disk_usage(output.parent).free >= 2 * 1024**3, "at least 2 GiB free required")
    require(len(base["checked_files"](source)) == 136, "unexpected stock source manifest")
    # Recheck the exact retained #36 evidence, including all five hashes and live installed CRCs.
    review["verify"](retained)
    old_report = json.loads((retained / "build-report.json").read_text())
    kdir = Path("/lib/modules") / TARGET / "build"
    table, conf = kdir / "Module.symvers", kdir / ".config"
    require(run("make", "-s", "-C", str(kdir), "kernelrelease") == TARGET,
            "header release mismatch")
    for setting in ("CONFIG_BRCMUTIL=m", "CONFIG_BRCMFMAC=m", "CONFIG_BRCMFMAC_SDIO=y",
                    "CONFIG_BRCMFMAC_PROTO_BCDC=y", "CONFIG_MODVERSIONS=y"):
        require(setting in conf.read_text().splitlines(), "required config absent: " + setting)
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
        evidence = teardown["verify"](source, verified_tree=tree)
        require(evidence["patches"] == dict(review["PATCHES"], **teardown["EXTRA"]), "unexpected eight-patch stack")
        historical = old_report["changed_source_sha256"]
        actual = evidence["changed_source_sha256"]
        diff = {p for p in historical.keys() | actual.keys() if historical.get(p) != actual.get(p)}
        require(diff == {"brcmfmac/core.c", "brcmfmac/core.h", "brcmfmac/cfg80211.c"},
                "unexpected changed paths relative to retained six-patch build")
        for rel, digest in actual.items():
            require(sha(tree / rel) == digest, "compile tree changed: " + rel)
        # No installation target, sudo, modprobe load, firmware write or sysfs write.
        subprocess.run(["make", "-C", str(kdir), "M=" + str(tree), "CONFIG_BRCMSMAC=n",
                        "modules", "-j" + str(jobs)], check=True)
        print("ASSOCIATED_TEARDOWN_COMPILE_ONLY=PASS", flush=True)
        built = symvers(regular(tree / "Module.symvers"))
        strict = ["stock export differs: " + sym for sym in compare_tables(family_entries(stock), built)]
        bundle_errors = []
        report = {
            "target": TARGET,
            "mode": "stock plus eight-patch associated teardown compile; installation blocked",
            "source_manifest_sha256": sha(base["MANIFEST"]),
            "kernel_symvers_sha256": sha(table),
            "kernel_config_sha256": sha(conf),
            "retained_report_sha256": REPORT_SHA,
            "retained_module_symvers_sha256": retained_table_hash,
            "patches": evidence["patches"],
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
        report["strict_stock_abi"] = "BLOCKED" if strict else "PASS"
        report["bundle_link_check"] = "BLOCKED" if bundle_errors else "PASS"
        (output / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("ASSOCIATED_TEARDOWN_EXPORTS=" + str(report["stock_exports"]) +
              " BUILT_EXPORTS=" + str(report["built_exports"]))
        print("EXPORT_DELTA_RETAINED=" + json.dumps(report["export_delta_retained"]))
        for message in strict + bundle_errors:
            print("BLOCK:", message)
        print("STRICT_STOCK_ABI=" + report["strict_stock_abi"])
        print("BUNDLE_LINK_CHECK=" + report["bundle_link_check"] + " (static metadata/CRC only)")
        print("ABI_REVIEW=REQUIRED")
        print("REPORT_SHA256=" + sha(output / "build-report.json"))
        return 1 if strict or bundle_errors else 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path, nargs="?")
    p.add_argument("--retained-full-stack", type=Path)
    p.add_argument("--output", type=Path)
    p.add_argument("--jobs", type=int, choices=(1, 2), default=1)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            require(not any((a.source, a.retained_full_stack, a.output)), "self-test takes no build paths")
            self_test()
            return 0
        require(all((a.source, a.retained_full_stack, a.output)), "source, retained full-stack and fresh output required")
        return build(a.source.resolve(), a.retained_full_stack.resolve(), a.output, a.jobs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("ASSOCIATED_TEARDOWN_BUILD=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
