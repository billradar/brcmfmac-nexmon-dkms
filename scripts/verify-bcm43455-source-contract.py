#!/usr/bin/env python3
"""Offline source/firmware compatibility contract for BCM43455 SDIO.

This is preparation for a functional port, not an implementation of raw RX.
Verify the exact stock source and full safety stack, and the saved firmware
artifact. Report the stock driver contract and the remaining adaptation gap.
No capability overrides, frame transmission, firmware or module activation.
"""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
fw = runpy.run_path(str(ROOT / "scripts/verify-bcm43455-firmware-evidence.py"))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check_contract(tree):
    driver = tree / "brcmfmac"
    common = (driver / "common.c").read_text()
    feature = (driver / "feature.c").read_text()
    core = (driver / "core.c").read_text()
    cfg = (driver / "cfg80211.c").read_text()
    # These are source contracts for the exact pinned tree, not general
    # C parsing or a claim about live firmware behavior.
    require('brcmf_fil_iovar_data_get(ifp, "ver"' in common and
            "strrchr(buf, ' ')" in common and
            "strscpy(ifp->drvr->fwver, ptr + 1" in common,
            "firmware version parser changed")
    require("strcmp(e->fwid, drv->fwver)" in feature and
            '"01-b677b91b"' not in feature, "firmware override map changed")
    require("ARPHRD_IEEE80211_RADIOTAP" in cfg, "stock monitor netdev contract changed")
    header = core.split("static int brcmf_rx_hdrpull(", 1)[1].split("void brcmf_rx_frame(", 1)[0]
    receive = core.split("void brcmf_rx_frame(", 1)[1].split("void brcmf_rx_event(", 1)[0]
    require("brcmf_proto_hdrpull(" in header and
            ("eth_type_trans(" in header or "eth_type_trans(" in receive),
            "ordinary network RX header handling changed")
    require("brcmf_netif_mon_rx(" not in receive, "raw monitor routing contract changed")
    return {"fwid_parser": "last token of first line of firmware ver response",
            "firmware_quirk_map": "expected FWID not a stock override",
            "stock_monitor_netdev": "present",
            "bcdc_rx": "ordinary Ethernet route; no monitor delivery in brcmf_rx_frame",
            "candidate_raw_rx_contract": "UNVERIFIED",
            "feature_override": "NOT_AUTHORIZED",
            "live_firmware_identity": "NOT_CHECKED"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("firmware_directory", type=Path)
    p.add_argument("--base", type=Path, help="optional exact original firmware")
    args = p.parse_args()
    try:
        files = base["checked_files"](args.source)
        with tempfile.TemporaryDirectory(prefix="firmware-contract-") as tmp:
            tree = Path(tmp) / "brcm80211"
            for rel, digest in files.items():
                dst = tree / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(args.source / rel, dst)
                require(base["sha"](dst) == digest, "stock source changed: " + str(rel))
            base["prepare_stack"](tree, args.source, files, full=True)
            contract = check_contract(tree)
        report = fw["read_regular"](args.firmware_directory / "build-report.txt", 16384)
        fw["report_fields"](report.decode("utf-8"))
        expected = fw["EXPECTED"]
        data = fw["read_regular"](args.firmware_directory / fw["NAME"], int(expected["patched_size"]))
        fw["verify_bytes"](data, expected["patched_size"], expected["patched_sha256"],
                           expected["version_marker"])
        if args.base is not None:
            data = fw["read_regular"](args.base, int(expected["base_size"]))
            fw["verify_bytes"](data, expected["base_size"], expected["base_sha256"])
        contract["candidate_firmware_artifact"] = "PASS"
        contract["base_bytes"] = "PASS" if args.base else "NOT_CHECKED"
        print(json.dumps(contract, indent=2))
        print("FIRMWARE_SOURCE_CONTRACT=PASS")
        print("FUNCTIONAL_PORT=BLOCKED (live ver response and candidate RX format/lifetime evidence required)")
        return 0
    except (OSError, KeyError, TypeError, ValueError, IndexError, subprocess.CalledProcessError) as exc:
        print("FIRMWARE_SOURCE_CONTRACT=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
