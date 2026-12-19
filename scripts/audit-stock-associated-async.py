#!/usr/bin/env python3
"""Inventory specific unresolved teardown ownership/order edges in the pinned eight-patch tree.

This is a source audit, not a race reproducer or a runtime authorization. A
changed edge fails closed and requires a new review rather than implying a fix.
"""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
teardown = runpy.run_path(str(ROOT / "scripts/verify-stock-associated-teardown.py"))
base = runpy.run_path(str(ROOT / "scripts/verify-stock-baseline.py"))
require = teardown["require"]
REPORT_SHA = "1df080fab6ecc81ffc70f3c9b6e3ed107ac26032002f430ec08981e7a9487472"


def audit(tree):
    def edge(file, start, end, *tokens):
        text = (tree / "brcmfmac" / file).read_text()
        begin = text.index(start)
        stop = text.index(end, begin + len(start)) if end else len(text)
        pos = begin
        out = []
        for token in tokens:
            pos = text.index(token, pos, stop)
            out.append(f"{file}:{text.count(chr(10), 0, pos) + 1} {token}")
            pos += len(token)
        for line in out:
            print("  " + line)

    print("EDGE=BTCOEX_VIF_LIFETIME")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "brcmf_remove_interface(ifp, false)", "brcmf_cfg80211_detach(drvr->config)")
    edge("cfg80211.c", "void brcmf_cfg80211_detach(", None, "brcmf_btcoex_detach(cfg)")
    edge("btcoex.c", "void brcmf_btcoex_detach(", "static void brcmf_btcoex_dhcp_start(",
         "timer_shutdown_sync", "cancel_work_sync", "brcmf_btcoex_boost_wifi", "brcmf_btcoex_restore_part1")
    edge("btcoex.c", "static void brcmf_btcoex_restore_part1(", "static void brcmf_btcoex_timerfunc(",
         "if (btci->saved_regs_part1)", "ifp = btci->vif->ifp")
    edge("btcoex.c", "static void brcmf_btcoex_handler(", "int brcmf_btcoex_attach(",
         "mod_timer", "cfg80211_crit_proto_stopped(&btci->vif->wdev", "btci->vif = NULL")
    edge("btcoex.c", "int brcmf_btcoex_set_mode(", None,
         "struct brcmf_btcoex_info *btci = cfg->btcoex", "btci->vif = vif", "brcmf_btcoex_dhcp_start")
    edge("cfg80211.c", "void brcmf_free_vif(", "static bool brcmf_is_linkup(",
         "kfree(vif)", "brcmf_free_vif(vif)")
    print("BLOCKER=BTCOEX (late drain/restoration; producer and vif ownership not established)")

    print("EDGE=SCAN_PNO_DESTRUCTION")
    edge("cfg80211.c", "void brcmf_cfg80211_detach(", None,
         "brcmf_pno_detach(cfg)", "wl_deinit_priv(cfg)")
    edge("cfg80211.c", "static void wl_deinit_priv(", "static void init_vif_event(",
         "timer_shutdown_sync", "cancel_work_sync", "brcmf_abort_scanning", "brcmf_deinit_priv_mem")
    edge("cfg80211.c", "void brcmf_abort_scanning(", "static void brcmf_escan_timeout(",
         "if (cfg->int_escan_map || cfg->scan_request)", "brcmf_notify_escan_complete(cfg, escan->ifp",
         "brcmf_notify_escan_complete(cfg, cfg->escan_info.ifp")
    edge("cfg80211.c", "s32 brcmf_notify_escan_complete(", "static int brcmf_cfg80211_del_apsta_iface(",
         "brcmf_scan_config_mpc(ifp", "while (cfg->int_escan_map)", "brcmf_pno_find_reqid_by_bucket(cfg->pno")
    edge("pno.c", "void brcmf_pno_detach(", "void brcmf_pno_wiphy_params(",
         "cfg->pno = NULL", "kfree(pi)")
    edge("pno.c", "u64 brcmf_pno_find_reqid_by_bucket(", "u32 brcmf_pno_get_bucket_map(",
         "mutex_lock(&pi->req_lock)")
    print("BLOCKER=SCAN_PNO (ifp and PNO lifetime; conditional NULL path if internal scan survives)")

    print("EDGE=FWEH_QUEUE_HANDOFF")
    edge("fweh.c", "static void brcmf_fweh_queue_event(", "static int brcmf_fweh_call_event_handler(",
         "spin_lock_irqsave", "list_add_tail", "spin_unlock_irqrestore", "schedule_work")
    edge("core.c", "void brcmf_detach(", "void brcmf_free(",
         "brcmf_remove_interface(ifp, false)", "brcmf_bus_stop", "brcmf_fweh_detach", "brcmf_proto_detach")
    edge("fweh.c", "void brcmf_fweh_detach(", "int brcmf_fweh_register(",
         "cancel_work_sync", "brcmf_fweh_dequeue_event", "drvr->fweh = NULL", "kfree(fweh)")
    edge("fweh.c", "static void brcmf_fweh_handle_if_event(", "static void brcmf_fweh_map_event_code(",
         "brcmf_fweh_call_event_handler", "result != BRCMF_FWEH_IF_DEL_HANDOFF", "brcmf_remove_interface")
    edge("cfg80211.c", "static int brcmf_cfg80211_del_apsta_iface(", "static\nint brcmf_cfg80211_del_iface(",
         "brcmf_cfg80211_arm_vif_event", "brcmf_cfg80211_wait_vif_event", "brcmf_remove_interface(ifp, true)")
    print("BLOCKER=FWEH (must preserve armed IF_DEL completion while stopping new admission)")

    print("EDGE=SDIO_DATAWORK")
    edge("sdio.c", "void brcmf_sdio_remove(", "void brcmf_sdio_wd_timer(",
         "brcmf_sdiod_intr_unregister", "brcmf_detach", "brcmf_free",
         "cancel_work_sync(&bus->datawork)", "destroy_workqueue")
    edge("sdio.c", "void brcmf_sdio_trigger_dpc(", "void brcmf_sdio_isr(",
         "queue_work(bus->brcmf_wq, &bus->datawork)")
    edge("sdio.c", "static void brcmf_sdio_dataworker(", "static void\nbrcmf_sdio_drivestrengthinit(",
         "while (READ_ONCE(bus->dpc_triggered))", "brcmf_sdio_dpc")
    print("BLOCKER=SDIO (prove producers and in-flight datawork stop before freeing consumers; preserve control I/O)")

    print("EDGE=BUS_DOWN_NOT_A_DRAIN")
    edge("core.c", "void brcmf_bus_change_state(", "int __init brcmf_core_init(",
         "bus->state = state", "if (state == BRCMF_BUS_UP)")
    print("BLOCKER=BUS_DOWN (state assignment is not proof of workqueue or callback quiescence)")
    print("ASSOCIATED_ASYNC_SOURCE_INVENTORY=PASS (5 open edges, not fixes)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("--report", type=Path, help="optional exact #54 build-report.json to cross-check source")
    a = p.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="associated-async-audit-") as tmp:
            tree = Path(tmp) / "checked"
            evidence = teardown["verify"](a.source.resolve(), verified_tree=tree)
            if a.report:
                require(base["sha"](a.report) == REPORT_SHA, "not pinned #54 report")
                report = json.loads(a.report.read_text())
                for key in ("patches", "changed_source_sha256"):
                    require(report[key] == evidence[key], "source differs from report: " + key)
                require(base["sha"](a.report) == REPORT_SHA, "report changed")
                print("SOURCE_REPORT_MATCH=PASS")
            else:
                print("SOURCE_REPORT_MATCH=NOT_RUN")
            audit(tree)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("ASSOCIATED_ASYNC_SOURCE_INVENTORY=BLOCKED:", exc, file=sys.stderr)
        return 2
    finally:
        print("ASYNC_TEARDOWN=BLOCKED")
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    sys.exit(main())
