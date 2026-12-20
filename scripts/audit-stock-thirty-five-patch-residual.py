#!/usr/bin/env python3
"""Pinned thirty-five-patch source audit. Findings are source edges, not runtime reproductions."""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
abi = runpy.run_path(str(ROOT / "scripts/verify-stock-thirty-five-patch-evidence.py"))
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
         "mutex_lock", "!bus_if->reset_dumping", "!bus_if->reset_inflight", "WRITE_ONCE(bus_if->reset_pm_paused, true)")
    edge("bcmsdh.c", "static int brcmf_ops_sdio_suspend(", "static int brcmf_ops_sdio_resume(",
         "brcmf_bus_pause_reset_work", "sdiodev = bus_if->bus_priv.sdio", "brcmf_sdiod_freezer_on", "brcmf_sdiod_remove", "brcmf_bus_resume_reset_work")
    edge("core.c", "static void brcmf_core_bus_reset(", "void brcmf_bus_reset_init(",
         "bus_if->reset_ready = false", "mutex_unlock", "brcmf_bus_reset(bus_if)", "mutex_lock", "reset_inflight = false")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "sdio_funcs_probed", "return -EOPNOTSUPP", "brcmf_sdiod_remove(sdiodev)", "reset_transport_removed = true", "sdio_claim_host", "mmc_hw_reset", "sdio_release_host", "if (ret < 0)", "else if (ret == 0)", "return ret")
    edge("core.c", "void brcmf_bus_cancel_reset_work(", "void brcmf_bus_allow_reset_work(",
         "brcmf_bus_close_reset_admission", "cancel_work_sync(&bus_if->bus_reset)", "wait_for_completion", "mutex_lock", "mutex_unlock")
    edge("bcmsdh.c", "static void brcmf_ops_sdio_remove(", "void brcmf_sdio_wowl_config(",
         "brcmf_bus_cancel_reset_work", "brcmf_sdiod_remove", "kfree(bus_if)", "kfree(sdiodev)")
    print("OPEN=RESET_PM_OWNERSHIP (explicit queued/running ownership replaces advisory work_busy; SDIO function count only advisory; device-core/host lock and sibling remove serialization unproven)")

    print("EDGE=RESET_PRODUCER_LEASE")
    edge("core.c", "static void brcmf_bus_coredump(", "void brcmf_dev_coredump(",
         "mutex_lock(&brcmf_dump_registry_lock)", "list_for_each_entry", "bus_if->dev == dev", "found:", "mutex_lock(&bus_if->bus_reset_lock)", "reinit_completion", "reset_dumping = true", "mutex_unlock(&bus_if->bus_reset_lock)", "mutex_unlock(&brcmf_dump_registry_lock)", "brcmf_debug_create_memdump", "mutex_lock", "reset_dumping = false", "complete_all", "mutex_unlock")
    edge("core.c", "void brcmf_dev_coredump(", "void brcmf_detach(",
         "brcmf_bus_coredump(dev, false)", "brcmf_fw_crashed", "brcmf_bus_coredump(dev, true)")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "reset_ready = false", "mutex_unlock", "wait_for_completion", "mutex_lock", "mutex_unlock", "debugfs_remove(bus_if->reset_debugfs)", "brcmf_reg_close")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "brcmf_sdiod_remove(sdiodev)", "mmc_hw_reset")
    edge("sdio.c", "void brcmf_sdio_remove(", None,
         "brcmf_sdio_disable_datawork(bus)", "brcmf_fweh_quiesce", "brcmf_detach", "brcmf_free", "kfree(bus)")
    edge("sdio.c", "static u32 brcmf_sdio_hostmail(", "static", 
         "HMB_DATA_FWHALT", "brcmf_fw_crashed(&sdiod->func1->dev)")
    print("OPEN=RESET_PRODUCER_LEASE (published bus lookup and admitted dump drain improved; device identity/alias matching, transport caller lifetime, host/device lock order and reprobe proof needed)")

    print("EDGE=SCAN_GENERATION")
    edge("cfg80211.c", "brcmf_cfg80211_scan(", "static s32 brcmf_set_rts(",
         "WRITE_ONCE(cfg->scan_request, request)", "brcmf_do_escan", "mod_timer", "scan_out:", "cmpxchg(&cfg->scan_request, request, NULL)")
    edge("cfg80211.c", "static void brcmf_cfg80211_escan_timeout_worker(", "static void brcmf_escan_timeout(",
         "READ_ONCE(cfg->scan_timeout_work_id)", "wiphy_lock", "READ_ONCE(cfg->scan_closing)", "id == (u32)atomic_read", "brcmf_inform_bss(cfg)", "brcmf_notify_escan_complete(cfg, cfg->escan_info.ifp", "wiphy_unlock")
    edge("cfg80211.c", "static void brcmf_escan_timeout(", "static s32",
         "READ_ONCE(cfg->scan_timeout_id)", "READ_ONCE(cfg->scan_closing)", "WRITE_ONCE(cfg->scan_timeout_work_id, id)", "schedule_work(&cfg->escan_timeout_work)")
    edge("cfg80211.c", "brcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(",
         "e->datalen >= WL_ESCAN_RESULTS_FIXED_SIZE", "atomic_read(&cfg->scan_sync_id)", "BRCMF_E_STATUS_PARTIAL", "mutex_lock(&cfg->escan_buf_lock)", "memcpy", "mutex_unlock(&cfg->escan_buf_lock)", "brcmf_notify_escan_complete")
    edge("cfg80211.c", "static s32 brcmf_inform_bss(", "static",
         "mutex_lock(&cfg->escan_buf_lock)", "kmemdup", "mutex_unlock(&cfg->escan_buf_lock)", "brcmf_inform_single_bss", "kfree(bss_list)")
    edge("cfg80211.c", "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(",
         "xchg(&cfg->scan_request, NULL)", "xchg(&cfg->int_escan_map, 0)", "timer_delete_sync", "while (internal_map)", "if (scan_request)", "cfg80211_scan_done")
    edge("cfg80211.c", "static int brcmf_start_internal_escan(", "static struct brcmf_pno_net_info_le *",
         "READ_ONCE(cfg->scan_closing)", "brcmf_abort_scanning", "WRITE_ONCE(cfg->int_escan_map, fwmap)", "brcmf_do_escan")
    edge("cfg80211.c", "void brcmf_scan_quiesce(", "static void wl_deinit_priv(",
         "WRITE_ONCE(cfg->scan_closing, true)", "wiphy_unlock", "timer_shutdown_sync", "cancel_work_sync", "wiphy_lock", "xchg(&cfg->scan_request, NULL)")
    print("OPEN=SCAN_GENERATION (buffer mutation and reporting snapshot serialized; generation of report snapshot, terminal completion, untagged events, wrap, current ifp and cfg lifetime unresolved)")

    print("EDGE=FWEH_INTERFACE_LEASE")
    edge("fweh.c", "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(",
         "spin_lock_irqsave(&drvr->if_event_lock", "event->if_epoch + !event->if_epoch_bound", "if_event_epoch[bss]", "goto event_free", "smp_load_acquire", "spin_unlock_irqrestore", "brcmf_fweh_call_event_handler")
    edge("fweh.c", "static int brcmf_fweh_call_event_handler(", "static void brcmf_fweh_handle_if_event(",
         "fweh = ifp->drvr->fweh", "handler = READ_ONCE", "err = handler(ifp")
    edge("cfg80211.c", "static int brcmf_cfg80211_del_apsta_iface(", "int brcmf_cfg80211_del_iface(",
         "brcmf_cfg80211_arm_vif_event", "brcmf_cfg80211_wait_vif_event", "brcmf_remove_interface(ifp, true)")
    edge("core.c", "static bool brcmf_rx_unpublish_if(", "void brcmf_configure_arp_nd_offload(",
         "spin_lock_irqsave", "atomic_inc(&drvr->if_event_epoch[bss])", "WRITE_ONCE(drvr->iflist[bss], NULL)", "spin_unlock_irqrestore", "synchronize_rcu")
    edge("core.c", "void brcmf_net_detach(", "static int brcmf_net_mon_open(",
         "brcmf_rx_unpublish_if", "cfg80211_unregister_netdevice", "free_netdev")
    edge("cfg80211.c", "err = brcmf_btcoex_attach(cfg);", "wiphy_unreg_out:",
         "brcmf_fweh_quiesce(drvr)", "brcmf_p2p_detach")
    print("OPEN=FWEH_INTERFACE_LEASE (empty-slot events restricted to next publication; lock released before sleeping handler; RCU RX grace period not a sleeping handler lease; epoch wrap and producer lifetime unresolved)")

    print("EDGE=BTCOEX_LOCK_AND_REUSE")
    edge("btcoex.c", "static void brcmf_btcoex_handler(", "static void brcmf_btcoex_retire_worker(",
         "mutex_lock(&btci->admission_lock)", "brcmf_btcoex_restore_part1", "cfg80211_crit_proto_stopped", "mutex_unlock")
    edge("btcoex.c", "static void brcmf_btcoex_retire_worker(", "int brcmf_btcoex_attach(",
         "cancel_work_sync(&btci->work)", "mutex_lock", "retiring = false", "mutex_unlock")
    edge("btcoex.c", "void brcmf_btcoex_retire_vif(", "void brcmf_btcoex_detach(",
         "brcmf_btcoex_get(cfg)", "mutex_lock", "retiring = true", "timer_delete_sync", "brcmf_btcoex_boost_wifi", "brcmf_btcoex_restore_part1", "cfg80211_crit_proto_stopped", "schedule_work(&btci->retire_work)", "mutex_unlock")
    edge("btcoex.c", "int brcmf_btcoex_set_mode(", None,
         "brcmf_btcoex_get(cfg)", "mutex_lock", "btci->retiring", "brcmf_get_ifp", "brcmf_btcoex_put")
    edge("btcoex.c", "void brcmf_btcoex_detach(", "static int brcmf_btcoex_dhcp_start(",
         "mutex_lock(&cfg->btcoex_owner_lock)", "cfg->btcoex = NULL", "mutex_unlock", "brcmf_btcoex_put", "wait_for_completion", "brcmf_btcoex_quiesce_info", "mutex_destroy", "kfree(btci)")
    edge("btcoex.c", "static struct brcmf_btcoex_info *brcmf_btcoex_get(", "static void brcmf_btcoex_put(",
         "mutex_lock(&cfg->btcoex_owner_lock)", "btci = cfg->btcoex", "refcount_inc", "mutex_unlock")
    edge("btcoex.c", "static void brcmf_btcoex_quiesce_info(", "void brcmf_btcoex_quiesce(",
         "mutex_lock(&btci->quiesce_lock)", "mutex_lock(&btci->admission_lock)", "mutex_unlock(&btci->admission_lock)", "cancel_work_sync", "mutex_lock(&btci->admission_lock)", "retiring = false", "mutex_unlock(&btci->admission_lock)", "mutex_unlock(&btci->quiesce_lock)")
    edge("cfg80211.c", "void brcmf_free_vif(", "void brcmf_cfg80211_free_netdev(",
         "brcmf_btcoex_retire_vif", "kfree(vif)")
    edge("cfg80211.c", "void brcmf_cfg80211_detach(", None,
         "brcmf_btcoex_quiesce(cfg)", "wiphy_unregister", "brcmf_btcoex_detach(cfg)", "cfg->pub->config = NULL", "kfree(cfg)")
    print("OPEN=BTCOEX_LOCK_AND_REUSE (restore-before-notify and terminal state locking improved; raw cfg lifetime and caller/worker lock ordering with firmware I/O and cfg80211 notification remain unresolved)")
    print("THIRTY_FIVE_PATCH_RESIDUAL_INVENTORY=PASS (five open proof obligations; not a runtime safety result)")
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
            require(sha(path) == abi["REPORT_SHA"], "not pinned #99 report")
            report = json.loads(path.read_text())
            require(report["patches"] == build["PATCHES"], "patch set differs")
            require(report["changed_source_sha256"] == abi["SOURCE_SHA256"], "source digests differ")
            require(all(report[k] == "BLOCKED" for k in ("async_teardown", "runtime_trial", "install_gate")),
                    "report gate differs")
        with tempfile.TemporaryDirectory(prefix="thirty-five-residual-") as tmp:
            tree = Path(tmp) / "thirty-five"
            _, changed, _ = build["prepare"](a.source.resolve(), tree, build["thirty"]["SOURCE_SHA256"])
            require(changed == abi["SOURCE_SHA256"], "source reconstruction mismatch")
            if a.report:
                require(changed == report["changed_source_sha256"] and sha(path) == abi["REPORT_SHA"],
                        "report/source changed")
                print("THIRTY_FIVE_PATCH_SOURCE_REPORT_MATCH=PASS")
            else:
                print("THIRTY_FIVE_PATCH_SOURCE_REPORT_MATCH=NOT_RUN (source-only)")
            audit(tree)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("THIRTY_FIVE_PATCH_RESIDUAL_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
