#!/usr/bin/env python3
"""Forty-patch source-edge inventory; never a runtime or install approval."""
import argparse
import json
from pathlib import Path
import runpy
import tempfile
import sys

ROOT = Path(__file__).resolve().parent.parent


def audit(tree):
    residual = {}

    def edge(file, start, end, *tokens):
        data = (tree / "brcmfmac" / file).read_text()
        begin = data.index(start)
        stop = data.index(end, begin + len(start)) if end else len(data)
        pos = begin
        for token in tokens:
            pos = data.index(token, pos, stop)
            print(f"  {file}:{data.count(chr(10), 0, pos) + 1} {token}")
            pos += len(token)

    def opened(key, message):
        residual[key] = message
        print(f"OPEN={key} ({message})")

    print("EDGE=RESET_PM_OWNERSHIP")
    edge("core.c", "int brcmf_bus_pause_reset_work(", "void brcmf_bus_resume_reset_work(",
         "mutex_lock", "!bus_if->reset_dumping", "!bus_if->reset_inflight", "WRITE_ONCE(bus_if->reset_pm_paused, true)")
    edge("sdio.c", "static int brcmf_sdio_bus_reset(", "static void brcmf_sdio_bus_remove(",
         "sdio_funcs_probed", "brcmf_sdiod_remove(sdiodev)", "reset_transport_removed = true",
         "sdio_claim_host(func)", "device_trylock(f1)", "device_trylock(f2)", "sdio_funcs_probed",
         "mmc_hw_reset(func->card)", "device_unlock(f2)", "device_unlock(f1)", "sdio_release_host(func)")
    edge("core.c", "void brcmf_bus_cancel_reset_work(", "void brcmf_bus_allow_reset_work(",
         "brcmf_bus_close_reset_admission", "cancel_work_sync(&bus_if->bus_reset)", "wait_for_completion")
    edge("bcmsdh.c", "static void brcmf_ops_sdio_remove(", "void brcmf_sdio_wowl_config(",
         "brcmf_bus_cancel_reset_work", "brcmf_sdiod_remove", "kfree(bus_if)", "kfree(sdiodev)")
    opened("RESET_PM_OWNERSHIP", "nonblocking binding locks cover the reset request only; teardown precedes binding checks, independent unbind, host/device lock order, PM and reprobe unproven")

    print("EDGE=RESET_PRODUCER_LEASE")
    edge("core.c", "/* Registry membership pins acquisition", "void brcmf_dev_coredump(",
         "mutex_lock(&brcmf_dump_registry_lock)", "bus_if->reset_dump_alias == dev", "expected_bus == bus_if",
         "mutex_lock(&bus_if->bus_reset_lock)", "reset_dumping = true", "mutex_unlock(&bus_if->bus_reset_lock)",
         "mutex_unlock(&brcmf_dump_registry_lock)", "brcmf_debug_create_memdump", "mutex_lock(&bus_if->bus_reset_lock)",
         "reset_dumping = false", "complete_all")
    edge("core.c", "static int brcmf_psm_watchdog_notify(", "#ifdef CONFIG_INET",
         "brcmf_bus_coredump", "data, evtmsg->datalen")
    edge("sdio.c", "void brcmf_sdio_remove(", None,
         "brcmf_sdio_disable_datawork(bus)", "brcmf_fweh_quiesce", "brcmf_detach", "brcmf_free", "kfree(bus)")
    opened("RESET_PRODUCER_LEASE", "shared dump admission and alias matching improved; device/ifp/transport pointer acquisition, host/device dependencies, late callbacks and reprobe still need proof")

    print("EDGE=SCAN_GENERATION")
    edge("cfg80211.c", "int brcmf_escan_begin_generation(", "static bool brcmf_escan_generation_current(",
         "mutex_lock", "scan_closing", "atomic_inc_return", "results->count = 0", "mutex_unlock")
    edge("cfg80211.c", "static void brcmf_cfg80211_escan_timeout_worker(", "static void brcmf_escan_timeout(",
         "scan_timeout_work_id", "wiphy_lock", "brcmf_inform_bss(cfg, id)", "brcmf_escan_generation_current(cfg, id)", "brcmf_notify_escan_complete", "wiphy_unlock")
    edge("cfg80211.c", "brcmf_cfg80211_escan_handler(", "static void brcmf_init_escan(",
         "id = (u32)atomic_read", "BRCMF_E_STATUS_PARTIAL", "mutex_lock(&cfg->escan_buf_lock)", "memcpy",
         "brcmf_inform_bss(cfg, id)", "brcmf_notify_escan_complete")
    edge("cfg80211.c", "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(",
         "xchg(&cfg->scan_request, NULL)", "xchg(&cfg->int_escan_map, 0)", "timer_delete_sync", "cfg80211_scan_done")
    opened("SCAN_GENERATION", "generation-aware buffer pairing improved; completion claim is not bound atomically to that generation; untagged events, wire tag wrap, overlapping P2P, cfg and ifp lifetime unresolved")

    print("EDGE=FWEH_INTERFACE_LEASE")
    edge("fweh.c", "brcmf_fweh_borrow_if(", "static void brcmf_fweh_event_worker(",
         "spin_lock_irqsave", "if_event_epoch[bss]", "smp_load_acquire", "fweh_retiring", "fweh_netdev_ready",
         "dev_hold(*ndev)", "spin_unlock_irqrestore")
    edge("fweh.c", "static void brcmf_fweh_event_worker(", "void brcmf_fweh_p2pdev_setup(",
         "brcmf_fweh_handle_if_event", "brcmf_fweh_borrow_if", "brcmf_fweh_call_event_handler", "dev_put(ndev)")
    edge("core.c", "void brcmf_remove_interface(", "static int brcmf_bus_coredump(",
         "brcmf_fweh_close_if", "brcmf_btcoex_retire_vif", "brcmf_proto_del_if", "brcmf_del_if")
    edge("core.c", "void brcmf_net_detach(", "static int brcmf_net_mon_open(",
         "brcmf_fweh_close_if", "brcmf_rx_unpublish_if", "cfg80211_unregister_netdevice", "else if (!ready)", "free_netdev")
    opened("FWEH_INTERFACE_LEASE", "registered netdev ordinary event reference added; special IF events and non-netdev P2P unpinned; netdev destructor/wait lock paths, handler protocol resources, early event compatibility, epoch wrap and producer lifetime unresolved")

    print("EDGE=BTCOEX_LOCK_AND_REUSE")
    edge("btcoex.c", "static void brcmf_btcoex_handler(", "static void brcmf_btcoex_retire_worker(",
         "mutex_lock(&btci->admission_lock)", "if (!brcmf_btcoex_boost_wifi(btci, true))",
         "idle:", "brcmf_btcoex_restore_part1", "cfg80211_crit_proto_stopped", "mutex_unlock")
    edge("btcoex.c", "static int brcmf_btcoex_dhcp_start(", "static void brcmf_btcoex_dhcp_end(",
         "btcmf_btcoex_save_part1", "brcmf_btcoex_params_write", "brcmf_btcoex_restore_part1",
         "closing, true", "return -EIO", "schedule_work")
    edge("btcoex.c", "void brcmf_btcoex_retire_vif(", "void brcmf_btcoex_detach(",
         "brcmf_btcoex_get(cfg)", "mutex_lock", "timer_delete_sync", "brcmf_btcoex_boost_wifi",
         "brcmf_btcoex_restore_part1", "cfg80211_crit_proto_stopped", "schedule_work", "mutex_unlock")
    edge("btcoex.c", "void brcmf_btcoex_detach(", "static int brcmf_btcoex_dhcp_start(",
         "cfg->btcoex = NULL", "wait_for_completion", "brcmf_btcoex_quiesce_info", "kfree(btci)")
    opened("BTCOEX_LOCK_AND_REUSE", "failed override rollback and early stop improved; cfg/vif lifetime, scan suppression ownership, real firmware restoration and callback/firmware I/O lock ordering unresolved")

    print("FORTY_PATCH_RESIDUAL_INVENTORY=PASS (five open proof obligations; not a runtime safety result)")
    print("RUNTIME_PREPARATION=BLOCKED")
    return residual


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--source-only", action="store_true")
    mode.add_argument("--report", type=Path)
    a = p.parse_args()
    try:
        build = runpy.run_path(str(ROOT / "scripts/build-stock-forty-patch.py"))
        require, regular, sha = (build[k] for k in ("require", "regular", "sha"))
        if a.report:
            path = regular(a.report)
            digest = sha(path)
            report = json.loads(path.read_text())
            require(report["patches"] == build["PATCHES"], "patch set differs")
            require(report["changed_source_sha256"] == build["EXPECTED_SOURCE_SHA256"], "source digests differ")
            require(report["retained_report_sha256"] == build["REPORT_SHA"], "retained report mismatch")
            require(report["target_compile"] == "PASS", "report not compile evidence")
            require(all(report[k] == "BLOCKED" for k in ("async_teardown", "runtime_trial", "install_gate")), "gate differs")
        with tempfile.TemporaryDirectory(prefix="forty-residual-") as tmp:
            tree = Path(tmp) / "forty"
            _, changed, _ = build["prepare"](a.source.resolve(), tree, build["thirtyfive"]["SOURCE_SHA256"])
            obligations = audit(tree)
            if a.report:
                require(changed == report["changed_source_sha256"] and sha(path) == digest, "report/source changed")
                require(report["residual_open"] == obligations, "residual inventory differs")
                print("FORTY_PATCH_SOURCE_REPORT_MATCH=PASS (source metadata only; not independent ABI review)")
                print("REPORT_SHA256=" + digest)
            else:
                print("FORTY_PATCH_SOURCE_REPORT_MATCH=NOT_RUN (source-only)")
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("FORTY_PATCH_RESIDUAL_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
