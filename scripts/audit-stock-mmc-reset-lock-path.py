#!/usr/bin/env python3
"""Read-only checks of the matching Raspberry Pi MMC/device-core source.

These checks inventory the normal rescan path; independent unbind, PM and
transport lifetime are not certified by this audit.
"""
import argparse
import hashlib
from pathlib import Path
import re
import sys

FILES = ("drivers/mmc/core/core.c", "drivers/mmc/core/sdio.c",
         "drivers/mmc/core/sdio_bus.c", "drivers/base/dd.c")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def function(data, name):
    # Match a definition, not its forward declaration or call.
    matches = list(re.finditer(r"(?m)^[\w \t*]+\b" + re.escape(name) +
                               r"\s*\([^;{}]*\)\s*\{", data))
    require(len(matches) == 1, "expected exactly one definition: " + name)
    start = matches[0].start()
    end = re.search(r"(?m)^}", data[matches[0].end():])
    require(end is not None, "missing function end: " + name)
    return data[start:matches[0].end() + end.end()], data.count("\n", 0, start) + 1


def ordered(data, name, *tokens, report=True):
    body, line = function(data, name)
    pos = 0
    for token in tokens:
        idx = body.find(token, pos)
        require(idx >= 0, "missing or out of order in " + name + ": " + token)
        if report:
            print(f"  {name}:{line + body.count(chr(10), 0, idx)} {token}")
        pos = idx + len(token)
    return body


def audit(source):
    contents = {}
    for rel in FILES:
        path = source / rel
        require(path.is_file() and not path.is_symlink(), "missing regular source: " + rel)
        raw = path.read_bytes()
        contents[rel] = raw.decode()
        print("SOURCE_SHA256", rel, hashlib.sha256(raw).hexdigest())
    core, sdio, bus, dd = (contents[p] for p in FILES)
    print("EDGE=MMC_RESET_OUTCOMES")
    ordered(core, "mmc_hw_reset", "host = card->host", "host->bus_ops->hw_reset(host)", "return ret")
    reset = ordered(sdio, "mmc_sdio_hw_reset", "atomic_read(&card->sdio_funcs_probed) > 1",
                    "mmc_card_removed(card)", "return 1", "mmc_card_set_removed(card)",
                    "_mmc_detect_change(host, 0, false)", "return 1",
                    "mmc_power_cycle", "mmc_sdio_reinit_card")
    require("device_release_driver(" not in reset and "mmc_sdio_remove(" not in reset,
            "direct remove in reset path")
    print("EDGE=MMC_RESCAN_REMOVE")
    ordered(core, "mmc_rescan", "host->bus_ops->detect(host)", "mmc_claim_host(host)",
            "mmc_rescan_try_freq", "mmc_release_host(host)")
    ordered(sdio, "mmc_sdio_detect", "mmc_claim_host(host)", "_mmc_detect_card_removed(host)",
            "mmc_release_host(host)", "mmc_sdio_remove(host)", "mmc_claim_host(host)",
            "mmc_detach_bus(host)", "mmc_power_off(host)", "mmc_release_host(host)")
    ordered(sdio, "mmc_sdio_remove", "for (i = 0", "sdio_remove_func(host->card->sdio_func[i])",
            "host->card->sdio_func[i] = NULL", "mmc_remove_card(host->card)", "host->card = NULL")
    ordered(bus, "sdio_remove_func", "device_del(&func->dev)", "put_device(&func->dev)")
    ordered(bus, "sdio_bus_remove", "drv->remove(func)", "atomic_dec(&func->card->sdio_funcs_probed)")
    print("EDGE=DEVICE_CORE_UNBIND")
    ordered(dd, "device_release_driver_internal", "__device_driver_lock(dev, parent)",
            "__device_release_driver(dev, parent)", "__device_driver_unlock(dev, parent)")
    ordered(dd, "__device_release_driver", "device_remove(dev)", "device_unbind_cleanup(dev)")
    ordered(dd, "device_release_driver", "device_release_driver_internal(dev, NULL, NULL)")
    print("MMC_NORMAL_RESCAN_ORDER=PASS (source shape only; host released before normal remove)")
    print("OPEN=INDEPENDENT_SIBLING_UNBIND (normal rescan ordering does not serialize independent device unbind)")
    print("OPEN=RESET_TEARDOWN_LOCK_ORDER (do not hold both device locks over synchronous driver teardown without proof)")
    print("OPEN=TRANSPORT_PM_AND_REPROBE (device and card lifetime, callbacks and transport state unresolved)")
    print("MMC_RESET_LOCK_PATH_INVENTORY=PASS (not a kernel execution or safety result)")


def self_test():
    good = "static void test(void)\n{\n\tclaim();\n\trelease();\n\tremove();\n}\n"
    ordered(good, "test", "claim();", "release();", "remove();", report=False)
    for bad in (good.replace("release();", "no_release();"),
                good.replace("release();\n\tremove();", "remove();\n\trelease();"),
                "void test(void);\n"):
        # Use complete token to prevent accepting no_release as release.
        try:
            ordered(bad, "test", "\tclaim();", "\trelease();", "\tremove();", report=False)
        except ValueError:
            continue
        raise ValueError("negative order test accepted")
    print("MMC_RESET_LOCK_PATH_SELF_TEST=PASS (synthetic only)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, nargs="?")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        require(bool(args.source) != args.self_test, "provide source or --self-test")
        if args.self_test:
            self_test()
        else:
            audit(args.source.resolve())
        return 0
    except (ValueError, OSError, UnicodeError) as exc:
        print("MMC_RESET_LOCK_PATH=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
