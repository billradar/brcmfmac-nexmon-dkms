#!/usr/bin/env python3
"""Read-only check of the previously built BCM43455 7.45.265 artifact."""
import argparse
import hashlib
from pathlib import Path
import sys

NAME = "cyfmac43455-sdio-standard-nexmon.bin"
EXPECTED = {
    "build_mode": "firmware-only; no install, alternatives change, module unload/load, or reboot",
    "nexmon_commit": "1654e1857766df92086dbfbed5ffd288efc9bd8c",
    "firmware_version": "7.45.265",
    "firmware_fwid_expected": "01-b677b91b",
    "base_size": "609309",
    "base_sha256": "d608f866582519c0a28d86db43040f4f1b98dd1d153e72e9752586546b4a36c3",
    "patched_size": "609309",
    "patched_sha256": "095050ad579167710d43c772c205ab4a55c751726181b25499026f0d53580f5f",
    "version_marker": "7.45.265 (28bca26 CY nexmon.org: 1654e-1)",
}

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def report_fields(report):
    result = {}
    for line in report.splitlines():
        key, sep, value = line.partition("=")
        require(sep and key not in result, "invalid or duplicate report field")
        result[key] = value
    require(set(result) == set(EXPECTED) | {"output"}, "unexpected report keys")
    for key, value in EXPECTED.items():
        require(result[key] == value, "report mismatch: " + key)
    require(Path(result["output"]).name == NAME, "report output basename mismatch")
    return result

def verify_bytes(data, size, digest, marker=None):
    require(len(data) == int(size), "firmware size mismatch")
    require(hashlib.sha256(data).hexdigest() == digest, "firmware SHA256 mismatch")
    if marker:
        require(marker.encode("ascii") in data, "firmware version marker absent")

def read_regular(path, max_size):
    require(path.is_file() and not path.is_symlink(), "not a regular artifact: " + str(path))
    with path.open("rb") as stream:
        data = stream.read(max_size + 1)
    require(len(data) <= max_size, "artifact exceeds expected maximum")
    return data

def self_test():
    report = "\n".join(f"{k}={v}" for k, v in EXPECTED.items()) + "\noutput=" + NAME
    report_fields(report)
    sample = b"synthetic marker"
    digest = hashlib.sha256(sample).hexdigest()
    verify_bytes(sample, len(sample), digest, "marker")
    for fn in (lambda: report_fields(report + "\npatched_size=1"),
               lambda: verify_bytes(b"x" + sample[1:], len(sample), digest),
               lambda: verify_bytes(sample, len(sample), digest, "missing")):
        try:
            fn()
        except ValueError:
            continue
        raise ValueError("negative self-test accepted")
    print("PASS: report parsing, duplicate rejection, byte hash and marker rejection (synthetic)")
    return 0

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path, nargs="?")
    p.add_argument("--base", type=Path, help="optional exact unpatched source firmware")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    try:
        if args.self_test:
            return self_test()
        require(args.directory is not None, "firmware-only output directory required")
        report = read_regular(args.directory / "build-report.txt", 16384)
        report_fields(report.decode("utf-8"))
        data = read_regular(args.directory / NAME, int(EXPECTED["patched_size"]))
        verify_bytes(data, EXPECTED["patched_size"], EXPECTED["patched_sha256"],
                     EXPECTED["version_marker"])
        print("FIRMWARE_ARTIFACT=PASS")
        print("FIRMWARE_SHA256=" + EXPECTED["patched_sha256"])
        if args.base:
            verify_bytes(read_regular(args.base, int(EXPECTED["base_size"])),
                         EXPECTED["base_size"], EXPECTED["base_sha256"])
            print("BASE_BYTES=PASS")
        else:
            print("BASE_BYTES=NOT_CHECKED (report pin only)")
        print("EXPECTED_FWID=" + EXPECTED["firmware_fwid_expected"] + " (report pin, not live)")
        print("FIRMWARE_RUNTIME=NOT_RUN")
        return 0
    except (OSError, ValueError) as exc:
        print("FIRMWARE_EVIDENCE=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("INSTALL_GATE=BLOCKED")

if __name__ == "__main__":
    sys.exit(main())
