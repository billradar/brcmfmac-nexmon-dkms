# Raspberry Pi 4 / BCM43455 SDIO monitor-mode adaptation audit

Status: source audit only; no driver behavior has been changed or claimed to work.

## Target captured from the user's Raspberry Pi

- Board: Raspberry Pi 4 Model B Rev 1.2
- OS: Debian 13.8 / Raspberry Pi OS
- Kernel: `6.18.67+rpt-rpi-v8` (aarch64)
- Kernel headers and `Module.symvers`: present
- Compiler: GCC 14.2
- DKMS: 3.2.2
- Wi-Fi: BCM43455C0, SDIO device `02D0:A9A6` on `mmc1`
- Runtime firmware reported by `ethtool` and kernel log: version 7.45.265; FWID `01-b677b91b`; build date 2023-08-29. The kernel requests the firmware alias `brcm/brcmfmac43455-sdio`; the collector found a matching Cypress standard image (`cyfmac43455-sdio-standard.bin`, SHA-256 `d608f866582519c0a28d86db43040f4f1b98dd1d153e72e9752586546b4a36c3`) but did not prove the resolved symlink/path. Treat the runtime FWID as authoritative and resolve the firmware symlink on the next collection.
- Firmware strings in the Cypress minimal and standard images include `wlc_monitor_attach`; this is a static string clue, not proof of a supported or enabled runtime monitor path.
- Current runtime `iw phy` does not advertise monitor mode; supported interface modes omit `monitor`, and supported RX frame types are listed only for managed/AP/P2P modes.
- The active modules are the distribution's in-tree `brcmfmac`, `brcmfmac_cyw`, `brcmutil`, and `cfg80211`; `modinfo brcmfmac` resolves under `/lib/modules/6.18.67+rpt-rpi-v8/kernel/...`, not to the experimental repository build.
- The target has matching kernel headers and `Module.symvers`; the collector's debugfs probe found no `/sys/kernel/debug/brcmfmac` directory, so no runtime firmware capability dump was collected.

## Confirmed source-level blockers in the fork baseline

### 1. Monitor interface pointer is not wired

`core.h` has `struct brcmf_pub::mon_if`. The MSGBUF receive handler uses this pointer for packets marked `BRCMF_MSGBUF_PKT_FLAGS_FRAME_802_11`, and teardown checks it. In the audited source tree, no assignment to `drvr->mon_if` was found.

The Nexmon `brcmf_mon_add_vif()` allocates a monitor VIF and waits for `BRCMF_E_IF_ADD`. The event handler sets `ifp->vif`, `vif->ifp`, and the netdev's wireless_dev, but the imported baseline did not set `drvr->mon_if`. The `development` branch now sets `drvr->mon_if` after successful netdev registration and rejects a second monitor VIF; `brcmf_del_if()` clears the pointer before detaching the interface. This repairs the missing MSGBUF target pointer at source level, but it has not yet been compiled or hardware-tested, and concurrent RX-versus-delete lifetime safety still needs review. It does not by itself add an SDIO/BCDC RX path.

### 2. The target's BCDC/SDIO receive path has no raw-802.11 delivery path

The Raspberry Pi target is a BCM43455 SDIO device. In this source tree, SDIO delivers frames through `brcmf_sdio_readframes()` / `brcmf_sdio_rxglom()`, then the normal path calls `brcmf_rx_frame()`. The protocol layer is selected by `bus_if->proto_type`; the BCDC receive header contains interface index, priority, checksum and data-offset fields, but no MSGBUF-style `FRAME_802_11` packet-type flag. `brcmf_proto_bcdc_hdrpull()` removes the BCDC/FWS headers, and `brcmf_rx_hdrpull()` then applies `eth_type_trans()` before delivery to `brcmf_netif_rx()`.

The only existing raw-802.11 dispatch is in `brcmf_msgbuf_process_rx_complete()`, which checks `BRCMF_MSGBUF_PKT_FLAGS_FRAME_802_11` and calls `brcmf_netif_mon_rx()`. That is a different protocol path from the target's SDIO/BCDC path. BCDC does carry an interface index, so a firmware that routes monitor frames to the monitor VIF's ifidx could still be supported by adding a monitor-iftype branch after BCDC header removal. However, the current generic RX path does not make that distinction: it applies `eth_type_trans()` and sends the packet through `brcmf_netif_rx()`. The code audit alone cannot establish whether BCM43455 firmware actually emits raw monitor frames on the monitor VIF's BCDC ifidx.

Do not invent a new SDPCM channel or reinterpret ordinary Ethernet data as 802.11. First establish whether opening monitor mode causes raw 802.11 frames to arrive on the monitor VIF's ifidx, and identify their exact payload format (raw 802.11, D11 RX header, FCS handling, or radiotap). Only then implement the host RX branch.

### 3. Monitor feature advertisement is forced in the Nexmon build

With `NEXMON_MON_IF`, `brcmf_setup_ifmodes()` unconditionally sets `mon_flag = true`, independently of the firmware's runtime capability response. This can make cfg80211 advertise monitor mode even when the firmware/transport cannot deliver monitor frames. The target's stock runtime currently does not advertise monitor mode, so the adapted driver must distinguish interface creation support from raw RX capability.

### 4. Monitor VIF creation reuses the AP/MBSS request

`brcmf_mon_add_vif()` calls `brcmf_cfg80211_request_ap_if()`, which issues `bsscfg:ssid` to request a firmware interface. This is an AP/MBSS-oriented mechanism, not proof that the resulting firmware interface is a true monitor interface. Its compatibility with BCM43455C0 firmware must be tested and the lifecycle/error cleanup reviewed.

### 5. Radiotap conversion is currently placeholder-level

`brcmf_netif_mon_rx()` contains fallback code that prepends a minimal radiotap header and drops four trailing bytes; the HW RX header path also has TODOs for radiotap metadata. This must only be used after the actual incoming frame format and offsets are identified. Do not assume the fallback is correct for BCM43455 SDIO.

## Adaptation plan

1. Preserve `kali/master` as the imported upstream baseline; develop on `development`.
2. Build the unmodified fork against the exact 6.18.67 Raspberry Pi kernel first. Record module vermagic, dependencies, and load/unload behavior.
3. The first diagnostic collection is complete. It confirms the stock runtime does not advertise monitor mode, identifies the active firmware FWID, and shows that brcmfmac debugfs data is unavailable. The read-only collector now reports firmware symlink targets and resolved paths, hashes the resolved files, and includes `CONFIG_BRCMDBG`, `CONFIG_DEBUG_FS`, and debugfs mount state.
4. Build the repository's current `development` source against the exact 6.18.67 Raspberry Pi headers in an isolated build directory; do not install or replace the in-tree driver. Record compile output, vermagic, and module dependencies.
5. Add instrumentation-only diagnostics around IF_ADD/IF_DEL, monitor open/stop, and SDIO RX channel/offset/frame classification. Avoid logging packet payloads or sensitive traffic.
6. Verify the firmware `cap` iovar and monitor-related iovars/commands on the target. Firmware strings such as `wlc_monitor_attach` are clues, not proof of runtime support.
7. Only if a monitor VIF can be created safely, capture controlled SDIO RX metadata (channel, data offset, lengths, glom/subframe classification). Determine whether monitor traffic arrives on the monitor VIF's BCDC ifidx and record only bounded metadata, not payloads.
8. Only then implement the minimal correct SDIO raw-frame path and radiotap format, with bounds checks and skb ownership verified.
9. Add build CI for Raspberry Pi kernel headers and a hardware test checklist. Do not install the experimental module over the active system driver without a tested rollback path.

## Acceptance criteria

- Build succeeds against the target kernel with matching vermagic and symbol versions.
- Module load/unload and Wi-Fi reconnect are stable; no SDIO reset loop or boot regression.
- `iw phy` advertises monitor only when the firmware/transport path is actually usable.
- Monitor VIF creation and deletion do not leak interfaces or leave stale pointers.
- Captured packets are verified as 802.11 frames with valid radiotap metadata, not Ethernet frames relabeled as radiotap.
- Ordinary managed-mode networking remains functional after monitor mode is stopped.


## Follow-up static review — 2026-12-18

### P0/P1-v2 RCU lifetime gate: blocked

The compile-only P0/P1-v2 candidate contains a comment in `brcmf_get_ifp()` claiming that BCDC RX callers hold RCU. A re-review of the pinned Nexmon 6.18 source does not support that claim:

- The SDIO receive path calls `brcmf_rx_frame()` from `brcmf_sdio_readframes()` and `brcmf_sdio_rxglom()`.
- `brcmf_rx_frame()` calls `brcmf_rx_hdrpull()`, which calls `brcmf_proto_hdrpull()` and then `brcmf_proto_bcdc_hdrpull()`. The BCDC header parser calls `brcmf_get_ifp()`.
- The inspected `brcmf_rx_frame()` / `brcmf_rx_hdrpull()` and SDIO call path do not establish an `rcu_read_lock()` critical section around that lookup and subsequent use of `ifp`.
- `brcmf_get_ifp()` is also used by BCDC control-response and TX helpers outside this RX path; those call sites are not made RCU-safe by the P0/P1-v2 patch.
- `core.h` declares `iflist`, `if2bss`, and `mon_if` as ordinary pointer/index fields, not `__rcu` fields.

Consequently, the P0/P1-v2 use of `READ_ONCE()` / `WRITE_ONCE()` plus `synchronize_rcu()` is not sufficient to protect the observed SDIO/BCDC reader. `synchronize_rcu()` only waits for readers that actually enter the corresponding RCU read-side critical section. The candidate may compile, but this does not establish safe interface lifetime and it must not be installed or loaded.

Before revising this patch, audit the complete lifetime of `ifp` through RX delivery, including reorder handling and any sleepable event path. A valid design must protect the lookup and every later dereference (for example, a properly acquired netdev reference under an appropriate read-side protection, if the complete call chain supports it). Do not simply add an RCU lock around a path that may sleep or retain `ifp` asynchronously. Review the MSGBUF `mon_if` reader separately; the target currently uses SDIO/BCDC with MSGBUF disabled.

### Current safety state

- The P0/P1-v2 module was compile-only; it has not been installed, unloaded, signed, or loaded.
- The stock in-tree driver and firmware remain untouched.
- No Monitor Mode runtime behavior is claimed.
- Firmware identity must still be tied to the exact requested firmware alias and its resolved file, not inferred from a similarly named firmware image.


### RX lifetime details that constrain a fix

- `brcmf_rx_event()` calls `brcmf_fweh_process_skb(..., GFP_KERNEL)` after header parsing. `brcmf_rx_frame()` can also call the event processor with `GFP_KERNEL` when `handle_event` is true. A blanket RCU read lock around the whole RX dispatch would therefore need to be checked against sleepable paths; it must not be assumed safe.
- `brcmf_proto_rxreorder()` dispatches to `brcmf_fws_rxreorder()`. The reorder helper can retain skb pointers in per-flow `rfi->pktslots[]` and deliver them on a later packet. It does not retain the `ifp` pointer itself, but `eth_type_trans()` has already associated the skb with the netdev. Any netdev-reference design must account for skb ownership while packets remain queued, and must verify flow-delete/teardown ordering before releasing references.
- The safe fix is therefore not simply “add `rcu_read_lock()` to `brcmf_rx_frame()`”. First define exactly where the interface/netdev reference is acquired, how it survives every later dereference and any queued skb, and where it is released on every success/error/drop path.
