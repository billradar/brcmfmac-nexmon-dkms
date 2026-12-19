#!/usr/bin/env python3
"""Pinned twelve-patch source checks for permanent SDIO datawork shutdown."""
import argparse
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(ROOT / "scripts/verify-stock-fweh-terminal.py"))
require, section, ordered, apply_checked = (prior[k] for k in ("require", "section", "ordered", "apply_checked"))
PATCH = "stock-sdio-terminal-datawork.patch"
SHA = "47e7e09d21d142a6031b144ac14aac18e264ab2b1cbc92d7c9946d5b6c578073"


def verify(source, verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="sdio-terminal-") as tmp:
        tree = Path(tmp) / "tree"
        prior["verify"](source, verified_tree=tree)
        apply_checked(tree, PATCH, SHA, ["brcmfmac/sdio.c", "brcmfmac/sdio.h", "brcmfmac/bcmsdh.c"])
        sdio = (tree / "brcmfmac/sdio.c").read_text()
        sdh = (tree / "brcmfmac/bcmsdh.c").read_text()
        ordered(section(sdio, "int brcmf_sdio_probe(", "void brcmf_sdio_disable_datawork("),
                "INIT_WORK(&bus->datawork", "timer_setup(&bus->timer", "alloc_ordered_workqueue",
                "brcmf_sdio_probe_attach", "fail:", "brcmf_sdio_remove")
        helper = section(sdio, "void brcmf_sdio_disable_datawork(", "void brcmf_sdio_remove(")
        ordered(helper, "if (bus)", "disable_work_sync(&bus->datawork)")
        remove = section(sdio, "void brcmf_sdio_remove(", "void brcmf_sdio_wd_timer(")
        ordered(remove, "timer_shutdown_sync", "kthread_stop_put", "brcmf_sdiod_intr_unregister",
                "brcmf_sdiod_change_state", "brcmf_sdio_disable_datawork", "brcmf_detach", "brcmf_free", "destroy_workqueue", "kfree(bus)")
        for anchor, end in (("static void brcmf_ops_sdio_remove(", "static int brcmf_ops_sdio_suspend("),
                            ("static int brcmf_ops_sdio_suspend(", "static int brcmf_ops_sdio_resume(")):
            part = section(sdh, anchor, end)
            ordered(part, "brcmf_sdiod_intr_unregister", "brcmf_sdiod_change_state(sdiodev, BRCMF_SDIOD_DOWN)",
                    "brcmf_sdio_disable_datawork", "brcmf_bus_cancel_reset_work", "brcmf_sdiod_remove")
        require(sdh.count("brcmf_sdio_disable_datawork(") == 2, "unexpected disable call sites")
        require("brcmf_sdio_cancel_datawork" not in sdh + sdio, "old work cancellation helper")
        ordered(section(sdio, "static int brcmf_sdio_bus_txdata(", "#ifdef DEBUG"),
                "if (sdiodev->state != BRCMF_SDIOD_DATA)", "return -EIO")
        ordered(section(sdio, "brcmf_sdio_bus_txctl(", "brcmf_sdio_trigger_dpc(bus);"),
                "if (sdiodev->state != BRCMF_SDIOD_DATA)", "return -EIO")
        print("SDIO_TERMINAL_SOURCE=PASS (permanent remove/probe unwind only; no kernel execution)")
        if verified_tree is not None:
            shutil.copytree(tree, verified_tree)
        print("TWELVE_PATCH_SOURCE=PASS")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    a = p.parse_args()
    try:
        verify(a.source.resolve())
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("TARGET_COMPILE=NOT_RUN")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    main()
