#!/usr/bin/env python3
"""Pinned twenty-patch source audit. Findings are source edges, not runtime reproductions."""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
abi = runpy.run_path(str(ROOT / "scripts/verify-stock-twenty-patch-evidence.py"))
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
    edge("core.c", "static void brcmf_core_bus_reset(", "void brcmf_bus_reset_init(",
         "container_of(work, struct brcmf_bus", "bus_if->reset_ready = false", "mutex_unlock", "brcmf_bus_reset(bus_if)")
    edge("core.c", "void brcmf_bus_cancel_reset_work(", "void brcmf_bus_allow_reset_work(",
         "brcmf_bus_close_reset_admission", "cancel_work_sync(&bus_if->bus_reset)")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "brcmf_sdiod_remove(sdiodev)", "sdio_claim_host", "mmc_hw_reset", "sdio_release_host")
    edge("bcmsdh.c", "int brcmf_sdiod_remove(", "static void brcmf_sdiod_host_fixup(",
         "brcmf_sdio_remove(sdiodev->bus)", "sdiodev->bus = NULL", "brcmf_sdiod_freezer_detach")
    edge("bcmsdh.c", "static void brcmf_sdiod_freezer_detach(", "static int brcmf_sdiod_freezer_on(",
         "kfree(sdiodev->freezer)", "sdiodev->freezer = NULL")
    edge("bcmsdh.c", "static int brcmf_ops_sdio_suspend(", "static int brcmf_ops_sdio_resume(",
         "if (sdiodev->wowl_enabled || !cap_power_off)", "brcmf_sdiod_freezer_on(sdiodev)", "brcmf_sdio_wd_timer(sdiodev->bus", "} else {", "brcmf_bus_cancel_reset_work")
    edge("bcmsdh.c", "static int brcmf_sdiod_freezer_on(", "static void brcmf_sdiod_freezer_off(",
         "sdiodev->freezer->thread_count", "brcmf_sdio_trigger_dpc(sdiodev->bus)", "wait_event")
    print("OPEN=RESET_PM_OWNERSHIP (keep-power suspend bypasses reset admission/drain; reset can release its bus/freezer; MMC callback recursion not proven)")
    edge("core.c", "static ssize_t bus_reset_write(", "static const struct file_operations bus_reset_fops",
         "file->private_data", "brcmf_bus_schedule_reset(drvr->bus_if)")
    edge("core.c", "void brcmf_fw_crashed(", "void brcmf_detach(",
         "bus_if->drvr", "brcmf_dev_coredump", "brcmf_bus_schedule_reset")
    print("OPEN=RESET_PRODUCER_LEASE (transport work storage fixed, but raw crash/debugfs producer lifetime and asynchronous reprobe still need proof)")

    print("EDGE=SCAN_GENERATION")
    edge("cfg80211.c", "brcmf_cfg80211_scan(", "static s32 brcmf_set_rts(",
         "READ_ONCE(cfg->scan_closing)", "cfg->scan_request = request", "brcmf_do_escan", "mod_timer", "scan_out:", "cfg->scan_request = NULL")
    edge("cfg80211.c", "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(",
         "READ_ONCE(cfg->scan_closing)", "xchg(&cfg->scan_request, NULL)", "timer_delete_sync", "brcmf_scan_config_mpc", "if (cfg->int_escan_map)", "else if (scan_request)", "cfg80211_scan_done", "test_and_clear_bit")
    edge("cfg80211.c", "brcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(",
         "READ_ONCE(cfg->scan_closing)", "cfg->escan_info.escan_buf", "brcmf_notify_escan_complete(cfg, ifp, aborted, false)")
    edge("cfg80211.c", "static int brcmf_start_internal_escan(", "static struct brcmf_pno_net_info_le *",
         "READ_ONCE(cfg->scan_closing)", "brcmf_abort_scanning", "brcmf_do_escan", "cfg->int_escan_map = fwmap")
    edge("cfg80211.c", "void brcmf_scan_quiesce(", "static void wl_deinit_priv(",
         "wiphy_lock", "WRITE_ONCE(cfg->scan_closing, true)", "wiphy_unlock", "timer_shutdown_sync", "cancel_work_sync", "wiphy_lock", "xchg(&cfg->scan_request, NULL)", "cfg80211_scan_done")
    print("OPEN=SCAN_GENERATION (atomic request claim is not an event-generation lease; closing check can race an admitted event/internal scan; request plus internal map must not discard completion)")

    print("EDGE=FWEH_INTERFACE_LEASE")
    edge("fweh.c", "void brcmf_fweh_quiesce(", "void brcmf_fweh_detach(",
         "spin_lock_irqsave", "fweh->closing = true", "spin_unlock_irqrestore", "flush_work")
    edge("fweh.c", "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(",
         "ifp = drvr->iflist[emsg.bsscfgidx]", "brcmf_fweh_call_event_handler")
    edge("fweh.c", "static int brcmf_fweh_call_event_handler(", "static void brcmf_fweh_handle_if_event(",
         "fweh = ifp->drvr->fweh", "handler = READ_ONCE", "err = handler(ifp")
    edge("cfg80211.c", "static int brcmf_cfg80211_del_apsta_iface(", "int brcmf_cfg80211_del_iface(",
         "brcmf_cfg80211_arm_vif_event", "brcmf_cfg80211_wait_vif_event", "brcmf_remove_interface(ifp, true)")
    edge("core.c", "static bool brcmf_rx_unpublish_if(", "static", "WRITE_ONCE(drvr->iflist[bss], NULL)", "synchronize_rcu")
    edge("core.c", "void brcmf_net_detach(", "static int brcmf_net_mon_open(",
         "brcmf_rx_unpublish_if", "cfg80211_unregister_netdevice", "free_netdev")
    edge("cfg80211.c", "detach:\n\tbrcmf_btcoex_quiesce(cfg);", "void brcmf_cfg80211_detach(",
         "brcmf_p2p_detach", "wiphy_unreg_out:", "brcmf_fweh_quiesce", "wiphy_unregister")
    print("OPEN=FWEH_INTERFACE_LEASE (terminal drain is not ordinary VIF deletion ownership; RCU RX grace period does not cover sleeping event worker; early P2P unwind precedes queue close)")

    print("EDGE=BTCOEX_LOCK_AND_REUSE")
    edge("btcoex.c", "static void brcmf_btcoex_handler(", "int brcmf_btcoex_attach(",
         "mutex_lock(&btci->admission_lock)", "cfg80211_crit_proto_stopped", "mutex_unlock")
    retire = edge("btcoex.c", "void brcmf_btcoex_retire_vif(", "void brcmf_btcoex_detach(",
         "mutex_lock", "vif->btcoex_retired = true", "WRITE_ONCE(btci->closing, true)", "timer_shutdown_sync", "brcmf_btcoex_boost_wifi", "brcmf_btcoex_restore_part1", "btci->vif = NULL", "mutex_unlock")
    require("cfg80211_crit_proto_stopped" not in retire, "retirement notification changed; re-audit")
    edge("btcoex.c", "int brcmf_btcoex_set_mode(", None,
         "cfg->btcoex", "mutex_lock(&btci->admission_lock)", "btci->closing || vif->btcoex_retired", "-ESHUTDOWN")
    edge("btcoex.c", "void brcmf_btcoex_detach(", "static void brcmf_btcoex_dhcp_start(",
         "brcmf_btcoex_quiesce", "mutex_destroy", "kfree(cfg->btcoex)", "cfg->btcoex = NULL")
    print("OPEN=BTCOEX_LOCK_AND_REUSE (active-owner removal permanently closes cfg; no explicit critical-protocol completion there; cfg object lease and callback/firmware lock order unresolved)")
    print("TWENTY_PATCH_RESIDUAL_INVENTORY=PASS (five open proof obligations; not a runtime safety result)")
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
            require(sha(path) == abi["REPORT_SHA"], "not pinned #75 report")
            report = json.loads(path.read_text())
            require(report["patches"] == build["PATCHES"], "patch set differs")
            require(report["changed_source_sha256"] == abi["SOURCE_SHA256"], "source digests differ")
            require(all(report[k] == "BLOCKED" for k in ("async_teardown", "runtime_trial", "install_gate")),
                    "report gate differs")
        with tempfile.TemporaryDirectory(prefix="twenty-residual-") as tmp:
            tree = Path(tmp) / "twenty"
            _, changed, _ = build["prepare"](a.source.resolve(), tree, build["sixteen"]["SOURCE_SHA256"])
            require(changed == abi["SOURCE_SHA256"], "source reconstruction mismatch")
            if a.report:
                require(changed == report["changed_source_sha256"] and sha(path) == abi["REPORT_SHA"],
                        "report/source changed")
                print("TWENTY_PATCH_SOURCE_REPORT_MATCH=PASS")
            else:
                print("TWENTY_PATCH_SOURCE_REPORT_MATCH=NOT_RUN (source-only)")
            audit(tree)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("TWENTY_PATCH_RESIDUAL_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
