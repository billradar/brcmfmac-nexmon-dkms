#!/usr/bin/env python3
"""Read-only lifetime audit on the pinned sixteen-patch source reconstruction.

Source edges identify remaining proof obligations, not reproduced races.
No target build, module load, firmware changes or installation authorization.
"""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
abi = runpy.run_path(str(ROOT / "scripts/verify-stock-sixteen-patch-evidence.py"))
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
        return data[begin:stop]

    print("EDGE=REGULATORY_ORIGINAL_OOPS")
    edge("core.c", "void brcmf_reg_close(", "static bool brcmf_rx_unpublish_if(",
         "mutex_lock(&drvr->reg_lock)", "drvr->reg_closed = true", "mutex_unlock")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "brcmf_reg_close(drvr)", "brcmf_remove_interface(ifp, false)")
    edge("cfg80211.c", "static void brcmf_cfg80211_reg_notifier(", "static void brcmf_free_wiphy(",
         "mutex_lock(&drvr->reg_lock)", "if (drvr->reg_closed)", "cfg = drvr->config",
         "ifp = brcmf_get_ifp(drvr, 0)", "if (!cfg || !ifp", "brcmf_fil_iovar_data_get",
         "brcmf_setup_wiphybands(cfg)", "mutex_unlock(&drvr->reg_lock)")
    print("REGULATORY_GUARD_SOURCE=PASS (original NULL-ifp path guarded; associated kernel regression not tested)")

    print("EDGE=SCAN_TIMEOUT_OWNER")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "brcmf_scan_quiesce(drvr->config)", "brcmf_remove_interface(ifp, false)",
         "brcmf_cfg80211_detach(drvr->config)")
    edge("cfg80211.c", "void brcmf_scan_quiesce(", "static void wl_deinit_priv(",
         "WRITE_ONCE(cfg->scan_closing, true)", "timer_shutdown_sync", "cancel_work_sync")
    edge("cfg80211.c", "brcmf_cfg80211_scan(", "static s32 brcmf_set_rts(",
         "READ_ONCE(cfg->scan_closing)", "cfg->scan_request = request", "brcmf_do_escan", "mod_timer")
    edge("cfg80211.c", "static void wl_deinit_priv(", "static void init_vif_event(",
         "brcmf_scan_quiesce(cfg)", "brcmf_abort_scanning(cfg)", "brcmf_pno_detach")
    edge("cfg80211.c", "void brcmf_abort_scanning(", "static void brcmf_cfg80211_escan_timeout_worker(",
         "cfg->int_escan_map || cfg->scan_request", "brcmf_notify_escan_complete(cfg, escan->ifp, true, true)")
    edge("cfg80211.c", "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(",
         "scan_request = cfg->scan_request", "cfg->scan_request = NULL", "brcmf_feat_is_enabled(ifp",
         "brcmf_scan_config_mpc(ifp", "cfg80211_scan_done")
    handler = edge("cfg80211.c", "brcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(",
                   "cfg = drvr->config", "brcmf_notify_escan_complete(cfg, ifp, aborted, false)")
    require("scan_closing" not in handler, "scan event admission has changed; re-audit")
    print("OPEN=SCAN_COMPLETION_OWNER (timeout producer drained; in-flight request/event and late abort still need exactly-once completion with live ifp)")

    print("EDGE=FWEH_CALLBACK_OWNER")
    edge("sdio.c", "void brcmf_sdio_remove(", "void brcmf_sdio_wd_timer(",
         "brcmf_sdio_disable_datawork(bus)", "brcmf_fweh_quiesce", "brcmf_detach", "brcmf_free")
    edge("fweh.c", "void brcmf_fweh_quiesce(", "void brcmf_fweh_detach(",
         "fweh->closing = true", "spin_unlock_irqrestore", "flush_work")
    edge("fweh.c", "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(",
         "ifp = drvr->iflist[emsg.bsscfgidx]", "brcmf_fweh_call_event_handler")
    edge("fweh.c", "static int brcmf_fweh_call_event_handler(", "static void brcmf_fweh_handle_if_event(",
         "fweh = ifp->drvr->fweh", "handler = READ_ONCE", "err = handler(ifp")
    edge("core.c", "fail:\n\tbphy_err(drvr, \"failed: %d", "int brcmf_alloc(",
         "brcmf_scan_quiesce", "brcmf_remove_interface", "brcmf_cfg80211_detach")
    edge("cfg80211.c", "static int brcmf_cfg80211_del_apsta_iface(", "int brcmf_cfg80211_del_iface(",
         "brcmf_cfg80211_arm_vif_event", "brcmf_cfg80211_wait_vif_event", "brcmf_remove_interface(ifp, true)")
    print("OPEN=FWEH_CALLBACK_OWNER (SDIO terminal drain exists; start-failure and ordinary VIF deletion still require ownership and IF_DEL handoff proof)")

    print("EDGE=BTCOEX_PARTIAL_VIF")
    edge("btcoex.c", "int brcmf_btcoex_set_mode(", None,
         "mutex_lock(&btci->admission_lock)", "btci->vif = vif", "brcmf_btcoex_dhcp_start")
    edge("btcoex.c", "static void brcmf_btcoex_handler(", "int brcmf_btcoex_attach(",
         "mutex_lock(&btci->admission_lock)", "cfg80211_crit_proto_stopped(&btci->vif->wdev",
         "btci->vif = NULL", "btci->bt_state = BRCMF_BT_DHCP_IDLE", "mutex_unlock")
    edge("btcoex.c", "void brcmf_btcoex_quiesce(", "void brcmf_btcoex_detach(",
         "mutex_unlock", "timer_shutdown_sync", "cancel_work_sync")
    edge("cfg80211.c", "void brcmf_free_vif(", "static bool brcmf_is_linkup(",
         "kfree(vif)", "brcmf_free_vif(vif)")
    edge("cfg80211.c", "static int brcmf_cfg80211_crit_proto_start(", "static s32\n",
         "brcmf_btcoex_set_mode", "brcmf_btcoex_set_mode")
    print("OPEN=BTCOEX_PARTIAL_VIF (session state serialized; partial VIF free has no explicit owner handoff; callback lock order unproven)")

    print("EDGE=SDIO_RESET_OWNER")
    edge("core.c", "static void brcmf_bus_schedule_reset(", "void brcmf_bus_allow_reset_work(",
         "mutex_lock(&bus_if->bus_reset_lock)", "schedule_work(&bus_if->drvr->bus_reset)", "mutex_unlock",
         "mutex_lock(&bus_if->bus_reset_lock)", "bus_if->removing = true", "mutex_unlock",
         "mutex_lock(&bus_if->bus_reset_lock)", "cancel_work_sync(&bus_if->drvr->bus_reset)", "mutex_unlock")
    edge("core.c", "static void brcmf_core_bus_reset(", "static ssize_t bus_reset_write(",
         "container_of(work, struct brcmf_pub", "brcmf_bus_reset(drvr->bus_if)")
    edge("bcmsdh.c", "static void brcmf_ops_sdio_remove(", "void brcmf_sdio_wowl_config(",
         "brcmf_bus_close_reset_admission", "brcmf_sdio_disable_datawork(sdiodev->bus)",
         "brcmf_bus_cancel_reset_work", "brcmf_sdiod_remove", "kfree(bus_if)")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "brcmf_sdiod_remove(sdiodev)", "mmc_hw_reset")
    edge("bcmsdh.c", "int brcmf_sdiod_remove(", "static void brcmf_sdiod_host_fixup(",
         "brcmf_sdio_remove(sdiodev->bus)", "sdiodev->bus = NULL")
    edge("sdio.c", "void brcmf_sdio_remove(", "void brcmf_sdio_wd_timer(",
         "brcmf_sdio_disable_datawork", "brcmf_detach", "brcmf_free", "kfree(bus)")
    edge("core.c", "void brcmf_free(", "s32 brcmf_iovar_data_set(",
         "bus_if->drvr = NULL", "wiphy_free(drvr->wiphy)")
    print("OPEN=SDIO_RESET_OWNER (early admission does not drain existing reset; work embedded in released driver; remove accesses DPC before reset drain; prove stable owner and lock-free wait)")
    print("SIXTEEN_PATCH_RESIDUAL_INVENTORY=PASS (four open proof obligations; no race reproduction)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--report", type=Path)
    mode.add_argument("--source-only", action="store_true")
    a = p.parse_args()
    try:
        if a.report:
            path = regular(a.report)
            require(sha(path) == abi["REPORT_SHA"], "not pinned #68 report")
            report = json.loads(path.read_text())
            require(report["patches"] == build["PATCHES"], "patch set differs")
            require(report["changed_source_sha256"] == abi["SOURCE_SHA256"], "source digests differ")
            require(all(report[k] == "BLOCKED" for k in ("async_teardown", "runtime_trial", "install_gate")),
                    "report gate differs")
        with tempfile.TemporaryDirectory(prefix="sixteen-residual-") as tmp:
            tree = Path(tmp) / "sixteen"
            _, changed, _ = build["prepare"](a.source.resolve(), tree, build["twelve"]["SOURCE_SHA256"])
            require(changed == abi["SOURCE_SHA256"], "source reconstruction mismatch")
            if a.report:
                require(changed == report["changed_source_sha256"] and sha(path) == abi["REPORT_SHA"],
                        "report/source changed")
                print("SIXTEEN_PATCH_SOURCE_REPORT_MATCH=PASS")
            else:
                print("SIXTEEN_PATCH_SOURCE_REPORT_MATCH=NOT_RUN (source-only)")
            audit(tree)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("SIXTEEN_PATCH_RESIDUAL_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
