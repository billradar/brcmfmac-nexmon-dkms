#!/usr/bin/env python3
"""Pinned twenty-five-patch source audit. Findings are source edges, not runtime reproductions."""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
abi = runpy.run_path(str(ROOT / "scripts/verify-stock-twenty-five-patch-evidence.py"))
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

    print("EDGE=RESET_PM_OWNERSHIP")
    edge("core.c", "int brcmf_bus_pause_reset_work(", "void brcmf_bus_resume_reset_work(",
         "mutex_lock", "!bus_if->reset_dumping", "!work_busy", "WRITE_ONCE(bus_if->reset_pm_paused, true)")
    edge("bcmsdh.c", "static int brcmf_ops_sdio_suspend(", "static int brcmf_ops_sdio_resume(",
         "brcmf_bus_pause_reset_work", "sdiodev = bus_if->bus_priv.sdio", "brcmf_sdiod_freezer_on", "brcmf_sdiod_remove", "brcmf_bus_resume_reset_work")
    edge("core.c", "static void brcmf_core_bus_reset(", "void brcmf_bus_reset_init(",
         "bus_if->reset_ready = false", "mutex_unlock", "brcmf_bus_reset(bus_if)")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "brcmf_sdiod_remove(sdiodev)", "sdio_claim_host", "mmc_hw_reset", "sdio_release_host", "brcmf_bus_change_state", "return 0")
    edge("core.c", "void brcmf_bus_cancel_reset_work(", "void brcmf_bus_allow_reset_work(",
         "brcmf_bus_close_reset_admission", "cancel_work_sync(&bus_if->bus_reset)")
    edge("bcmsdh.c", "static void brcmf_ops_sdio_remove(", "void brcmf_sdio_wowl_config(",
         "brcmf_bus_cancel_reset_work", "brcmf_sdiod_remove", "kfree(bus_if)", "kfree(sdiodev)")
    print("OPEN=RESET_PM_OWNERSHIP (PM admission improved; MMC reset return ignored; callback recursion and remove waiting on reset still require device-core proof)")

    print("EDGE=RESET_PRODUCER_LEASE")
    edge("core.c", "static void brcmf_bus_coredump(", "void brcmf_dev_coredump(",
         "mutex_lock", "reset_dumping = true", "mutex_unlock", "brcmf_debug_create_memdump", "mutex_lock", "reset_dumping = false")
    edge("core.c", "void brcmf_dev_coredump(", "void brcmf_detach(",
         "brcmf_bus_coredump(dev_get_drvdata(dev), false)", "brcmf_fw_crashed", "brcmf_bus_coredump(dev_get_drvdata(dev), true)")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "reset_ready = false", "mutex_unlock", "debugfs_remove(bus_if->reset_debugfs)", "brcmf_reg_close")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "brcmf_sdiod_remove(sdiodev)", "mmc_hw_reset")
    edge("sdio.c", "void brcmf_sdio_remove(", None,
         "brcmf_sdio_disable_datawork(bus)", "brcmf_fweh_quiesce", "brcmf_detach", "brcmf_free", "kfree(bus)")
    print("OPEN=RESET_PRODUCER_LEASE (protected reset debugfs and dump admission improved; reset cancellation alone does not drain arbitrary admitted dump callers; transport producer and reprobe lifetime need proof)")

    print("EDGE=SCAN_GENERATION")
    edge("cfg80211.c", "brcmf_cfg80211_scan(", "static s32 brcmf_set_rts(",
         "WRITE_ONCE(cfg->scan_request, request)", "brcmf_do_escan", "mod_timer", "scan_out:", "cmpxchg(&cfg->scan_request, request, NULL)")
    edge("cfg80211.c", "static void brcmf_cfg80211_escan_timeout_worker(", "static void brcmf_escan_timeout(",
         "READ_ONCE(cfg->scan_closing)", "brcmf_inform_bss(cfg)", "brcmf_notify_escan_complete(cfg, cfg->escan_info.ifp")
    edge("cfg80211.c", "static void brcmf_escan_timeout(", "static s32",
         "READ_ONCE(cfg->scan_closing)", "schedule_work(&cfg->escan_timeout_work)")
    edge("cfg80211.c", "brcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(",
         "e->datalen >= WL_ESCAN_RESULTS_FIXED_SIZE", "atomic_read(&cfg->scan_sync_id)", "BRCMF_E_STATUS_PARTIAL", "brcmf_notify_escan_complete")
    edge("cfg80211.c", "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(",
         "xchg(&cfg->scan_request, NULL)", "xchg(&cfg->int_escan_map, 0)", "timer_delete_sync", "while (internal_map)", "if (scan_request)", "cfg80211_scan_done")
    edge("cfg80211.c", "static int brcmf_start_internal_escan(", "static struct brcmf_pno_net_info_le *",
         "READ_ONCE(cfg->scan_closing)", "brcmf_abort_scanning", "WRITE_ONCE(cfg->int_escan_map, fwmap)", "brcmf_do_escan")
    edge("cfg80211.c", "void brcmf_scan_quiesce(", "static void wl_deinit_priv(",
         "WRITE_ONCE(cfg->scan_closing, true)", "timer_shutdown_sync", "cancel_work_sync", "xchg(&cfg->scan_request, NULL)")
    print("OPEN=SCAN_GENERATION (tagged events and independent claims improved; timeout worker reads current ifp/request, untagged terminal events remain accepted, tag wrap and overlapping event/scan ownership unresolved)")

    print("EDGE=FWEH_INTERFACE_LEASE")
    edge("fweh.c", "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(",
         "if_epoch_bound", "if_event_epoch[bss]", "goto event_free", "smp_load_acquire", "brcmf_fweh_call_event_handler")
    edge("fweh.c", "static int brcmf_fweh_call_event_handler(", "static void brcmf_fweh_handle_if_event(",
         "fweh = ifp->drvr->fweh", "handler = READ_ONCE", "err = handler(ifp")
    edge("cfg80211.c", "static int brcmf_cfg80211_del_apsta_iface(", "int brcmf_cfg80211_del_iface(",
         "brcmf_cfg80211_arm_vif_event", "brcmf_cfg80211_wait_vif_event", "brcmf_remove_interface(ifp, true)")
    edge("core.c", "static bool brcmf_rx_unpublish_if(", "void brcmf_configure_arp_nd_offload(",
         "atomic_inc(&drvr->if_event_epoch[bss])", "WRITE_ONCE(drvr->iflist[bss], NULL)", "synchronize_rcu")
    edge("core.c", "void brcmf_net_detach(", "static int brcmf_net_mon_open(",
         "brcmf_rx_unpublish_if", "cfg80211_unregister_netdevice", "free_netdev")
    edge("cfg80211.c", "err = brcmf_btcoex_attach(cfg);", "wiphy_unreg_out:",
         "brcmf_fweh_quiesce(drvr)", "brcmf_p2p_detach")
    print("OPEN=FWEH_INTERFACE_LEASE (queued stale events rejected and early unwind improved; epoch check and pointer load are separate, sleeping handler still lacks lifetime ownership across ordinary VIF deletion)")

    print("EDGE=BTCOEX_LOCK_AND_REUSE")
    edge("btcoex.c", "static void brcmf_btcoex_handler(", "static void brcmf_btcoex_retire_worker(",
         "mutex_lock(&btci->admission_lock)", "cfg80211_crit_proto_stopped", "mutex_unlock")
    edge("btcoex.c", "static void brcmf_btcoex_retire_worker(", "int brcmf_btcoex_attach(",
         "cancel_work_sync(&btci->work)", "mutex_lock", "retiring = false", "mutex_unlock")
    edge("btcoex.c", "void brcmf_btcoex_retire_vif(", "void brcmf_btcoex_detach(",
         "btci = cfg->btcoex", "mutex_lock", "retiring = true", "timer_delete_sync", "brcmf_btcoex_boost_wifi", "brcmf_btcoex_restore_part1", "cfg80211_crit_proto_stopped", "schedule_work(&btci->retire_work)", "mutex_unlock")
    edge("btcoex.c", "int brcmf_btcoex_set_mode(", None,
         "cfg->btcoex", "mutex_lock", "btci->retiring", "brcmf_get_ifp")
    edge("btcoex.c", "void brcmf_btcoex_detach(", "static int brcmf_btcoex_dhcp_start(",
         "brcmf_btcoex_quiesce", "mutex_destroy", "kfree(cfg->btcoex)", "cfg->btcoex = NULL")
    print("OPEN=BTCOEX_LOCK_AND_REUSE (retirement drain and notification improved; cfg/btci object lifetime and caller lock order with firmware I/O and cfg80211 callbacks still need proof)")
    print("TWENTY_FIVE_PATCH_RESIDUAL_INVENTORY=PASS (five open proof obligations; not a runtime safety result)")
    print("RUNTIME_PREPARATION=BLOCKED (resolve ownership and lock ordering before any new candidate load)")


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
            require(sha(path) == abi["REPORT_SHA"], "not pinned #83 report")
            report = json.loads(path.read_text())
            require(report["patches"] == build["PATCHES"], "patch set differs")
            require(report["changed_source_sha256"] == abi["SOURCE_SHA256"], "source digests differ")
            require(all(report[k] == "BLOCKED" for k in ("async_teardown", "runtime_trial", "install_gate")),
                    "report gate differs")
        with tempfile.TemporaryDirectory(prefix="twenty-five-residual-") as tmp:
            tree = Path(tmp) / "twenty-five"
            _, changed, _ = build["prepare"](a.source.resolve(), tree, build["twenty"]["SOURCE_SHA256"])
            require(changed == abi["SOURCE_SHA256"], "source reconstruction mismatch")
            if a.report:
                require(changed == report["changed_source_sha256"] and sha(path) == abi["REPORT_SHA"],
                        "report/source changed")
                print("TWENTY_FIVE_PATCH_SOURCE_REPORT_MATCH=PASS")
            else:
                print("TWENTY_FIVE_PATCH_SOURCE_REPORT_MATCH=NOT_RUN (source-only)")
            audit(tree)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("TWENTY_FIVE_PATCH_RESIDUAL_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
