#!/usr/bin/env python3
"""Read-only identity and architecture audit of uploaded stock source subset."""
import argparse
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "patches/stock-brcm80211-6.18.67-reviewed.sha256"
NEEDED = {
    "__brcmf_dbg", "brcmf_cfg80211_mgmt_tx", "brcmf_fil_bsscfg_data_set",
    "brcmf_fil_cmd_data_get", "brcmf_fil_iovar_data_set", "brcmf_fweh_event_name",
    "brcmf_fweh_register", "brcmf_fwvid_register_vendor",
    "brcmf_fwvid_unregister_vendor",
}
SHARED = (
    "include/brcm_hw_ids.h", "include/brcmu_d11.h", "include/brcmu_utils.h",
    "include/brcmu_wifi.h", "include/chipcommon.h", "include/defs.h",
    "include/soc.h",
)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path, help="stock brcm80211 directory")
    args = ap.parse_args()
    try:
        count = 0
        for row in MANIFEST.read_text().splitlines():
            digest, rel = row.split(maxsplit=1)
            p = Path(rel)
            if p.is_absolute() or ".." in p.parts:
                raise ValueError("unsafe manifest location")
            path = args.source / p
            if not path.is_file() or path.is_symlink():
                raise ValueError("missing reviewed file: " + rel)
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError("reviewed file differs: " + rel)
            count += 1
        driver = args.source / "brcmfmac"
        exports = {}
        for path in sorted(driver.glob("*.c")):
            for sym in re.findall(r"^BRCMF_EXPORT_SYMBOL_GPL\((\w+)\);",
                                  path.read_text(), re.M):
                exports[sym] = path.name
        for sym in sorted(NEEDED):
            if sym not in exports:
                raise ValueError("missing stock export declaration: " + sym)
            print(f"DECLARED {sym} [{exports[sym]}]")
        print(f"REVIEWED_FILES={count}; STOCK_EXPORT_DECLARATIONS={len(exports)}")
        print("STOCK_SOURCE_REVIEW=PASS (identity of reviewed subset only)")
        missing = [p for p in SHARED if not (args.source / p).is_file()]
        if missing:
            print("STOCK_BUILD_INPUT=INCOMPLETE")
            for p in missing:
                print("MISSING_HEADER", p)
            return 1
        print("STOCK_SHARED_HEADERS=PRESENT (not yet hash-pinned)")
        print("STOCK_BUILD_INPUT=UNVERIFIED")
        return 0
    except (OSError, ValueError) as exc:
        print("STOCK_SOURCE_REVIEW=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED")

if __name__ == "__main__":
    sys.exit(main())
