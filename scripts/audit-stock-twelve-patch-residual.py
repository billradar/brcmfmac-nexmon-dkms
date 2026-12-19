#!/usr/bin/env python3
"""Residual lifetime ordering audit for the exact twelve-patch stock candidate.

Source evidence only. These edges identify proof obligations, not reproduced
races, exploitability findings, or a runtime authorization.
"""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
abi = runpy.run_path(str(ROOT / "scripts/verify-stock-twelve-patch-evidence.py"))
build = abi["build"]
require, sha, regular = (abi[k] for k in ("require", "sha", "regular"))


def audit(tree):
    def edge(file, start, end, *tokens):
        data = (tree / "brcmfmac" / file).read_text()
        begin = data.index(start)
        stop = data.index(end, begin + len(start)) if end else len(data)
        pos = begin
        for token in tokens:
            pos = data.index(token, pos, stop)
            print(f"  {file}:{data.count(chr(10), 0, pos) + 1} {token}")
            pos += len(token)

    print("EDGE=SCAN_TIMEOUT_OWNER")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "brcmf_bus_change_state(bus_if, BRCMF_BUS_DOWN)",
         "brcmf_remove_interface(ifp, false)", "brcmf_cfg80211_detach(drvr->config)")
    edge("cfg80211.c", "static void brcmf_cfg80211_escan_timeout_worker(", "static void brcmf_escan_timeout(",
         "brcmf_inform_bss(cfg)", "brcmf_notify_escan_complete(cfg, cfg->escan_info.ifp, true, true)")
    edge("cfg80211.c", "static void brcmf_escan_timeout(", "static s32\nbrcmf_compare_update_same_bss(",
         "schedule_work(&cfg->escan_timeout_work)")
    edge("cfg80211.c", "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(",
         "timer_delete_sync", "brcmf_feat_is_enabled(ifp", "brcmf_scan_config_mpc(ifp")
    edge("cfg80211.c", "void brcmf_cfg80211_detach(", None, "wiphy_unregister", "wl_deinit_priv", "kfree(cfg)")
    edge("cfg80211.c", "static void wl_deinit_priv(", "static void init_vif_event(",
         "timer_shutdown_sync", "cancel_work_sync", "brcmf_abort_scanning", "brcmf_pno_detach")
    print("OPEN=SCAN_TIMEOUT_OWNER (terminal drain is late; prove admission, work drain and scan completion before ifp release)")

    print("EDGE=FWEH_CALLBACK_OWNER")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "brcmf_remove_interface(ifp, false)", "brcmf_bus_stop", "brcmf_fweh_detach")
    edge("fweh.c", "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(",
         "brcmf_fweh_dequeue_event", "ifp = drvr->iflist[emsg.bsscfgidx]", "brcmf_fweh_call_event_handler")
    edge("fweh.c", "static int brcmf_fweh_call_event_handler(", "static void brcmf_fweh_handle_if_event(",
         "fweh = ifp->drvr->fweh", "handler = READ_ONCE", "err = handler(ifp")
    edge("fweh.c", "void brcmf_fweh_detach(", "int brcmf_fweh_register(",
         "fweh->closing = true", "cancel_work_sync", "drvr->fweh = NULL", "kfree(fweh)")
    edge("cfg80211.c", "static int brcmf_cfg80211_del_apsta_iface(", "static\nint brcmf_cfg80211_del_iface(",
         "brcmf_cfg80211_arm_vif_event", "brcmf_cfg80211_wait_vif_event", "brcmf_remove_interface(ifp, true)")
    print("OPEN=FWEH_CALLBACK_OWNER (drain before freeing consumers only after preserving or resolving armed IF_DEL handoff)")

    print("EDGE=BTCOEX_PARTIAL_VIF")
    edge("btcoex.c", "int brcmf_btcoex_set_mode(", None,
         "mutex_lock(&btci->admission_lock)", "btci->vif = vif", "brcmf_btcoex_dhcp_start")
    edge("btcoex.c", "static void brcmf_btcoex_handler(", "int brcmf_btcoex_attach(",
         "cfg80211_crit_proto_stopped(&btci->vif->wdev", "btci->vif = NULL")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "brcmf_btcoex_quiesce", "brcmf_remove_interface(ifp, false)")
    edge("cfg80211.c", "void brcmf_free_vif(", "static bool brcmf_is_linkup(",
         "kfree(vif)", "brcmf_free_vif(vif)")
    edge("core.c", "void brcmf_remove_interface(", "static int brcmf_psm_watchdog_notify(",
         "brcmf_proto_del_if", "brcmf_del_if")
    print("OPEN=BTCOEX_PARTIAL_VIF (full-device close exists; partial-delete ownership and callback lifetime still need proof)")

    print("EDGE=SDIO_RESET_OWNER")
    edge("core.c", "static void brcmf_bus_schedule_reset(", "void brcmf_bus_allow_reset_work(",
         "mutex_lock(&bus_if->bus_reset_lock)", "schedule_work", "mutex_unlock",
         "mutex_lock(&bus_if->bus_reset_lock)", "bus_if->removing = true", "cancel_work_sync")
    edge("bcmsdh.c", "static void brcmf_ops_sdio_remove(", "void brcmf_sdio_wowl_config(",
         "brcmf_sdio_disable_datawork(sdiodev->bus)", "brcmf_bus_cancel_reset_work", "brcmf_sdiod_remove(sdiodev)")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "brcmf_sdiod_intr_unregister", "brcmf_sdiod_remove", "mmc_hw_reset")
    edge("bcmsdh.c", "int brcmf_sdiod_remove(", "static void brcmf_sdiod_host_fixup(",
         "brcmf_sdio_remove(sdiodev->bus)", "sdiodev->bus = NULL", "brcmf_sdiod_freezer_detach")
    edge("sdio.c", "void brcmf_sdio_remove(", "void brcmf_sdio_wd_timer(",
         "brcmf_sdio_disable_datawork", "brcmf_detach", "brcmf_free", "kfree(bus)")
    print("OPEN=SDIO_RESET_OWNER (reset and external removal share destruction; prove object ownership before accessing datawork and draining reset)")
    print("TWELVE_PATCH_RESIDUAL_INVENTORY=PASS (4 open proof obligations; no race reproduction)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        path = regular(args.report)
        require(sha(path) == abi["REPORT_SHA"], "not pinned #61 report")
        report = json.loads(path.read_text())
        require(report["patches"] == build["PATCHES"], "patch set differs")
        require(report["changed_source_sha256"] == abi["SOURCE_SHA256"], "source digests differ")
        require(report["async_teardown"] == report["runtime_trial"] == report["install_gate"] == "BLOCKED",
                "report gate differs")
        with tempfile.TemporaryDirectory(prefix="twelve-residual-") as tmp:
            root = Path(tmp)
            old = build["teardown"]["verify"](args.source.resolve(), verified_tree=root / "eight")
            _, changed, _ = build["prepare"](args.source.resolve(), root / "twelve",
                                              old["changed_source_sha256"])
            require(changed == report["changed_source_sha256"], "reconstructed source differs")
            require(sha(path) == abi["REPORT_SHA"], "report changed")
            print("TWELVE_PATCH_SOURCE_REPORT_MATCH=PASS")
            audit(root / "twelve")
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("TWELVE_PATCH_RESIDUAL_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
