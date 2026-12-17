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
- Runtime firmware reported by `ethtool` and kernel log: version 7.45.265; FWID `01-b677b91b`; build date 2023-08-29. The kernel requests `brcm/brcmfmac43455-sdio`; the collector now confirms the resolved chain:
  `/usr/lib/firmware/brcm/brcmfmac43455-sdio.bin -> ../cypress/cyfmac43455-sdio.bin -> /etc/alternatives/cyfmac43455-sdio.bin -> /usr/lib/firmware/cypress/cyfmac43455-sdio-standard.bin`.
  The resolved standard image SHA-256 is `d608f866582519c0a28d86db43040f4f1b98dd1d153e72e9752586546b4a36c3`, matching the image inspected on the target.
- The stock 7.45.265 image does not enable Monitor Mode. Infineon has a support discussion for the exact same firmware version/FWID where `wl monitor 1` returns `-23` ("not supported"); Infineon states monitor support is an optional firmware feature and supplies a different monitor-capable 7.45.249 image. This is a stock-firmware limitation, not evidence that BCM43455 silicon cannot monitor.
- The pinned Nexmon commit `1654e1857766df92086dbfbed5ffd288efc9bd8c` contains an exact `bcm43455c0/7_45_265` firmware port. Its firmware patch declares monitor + Radiotap capabilities, and its `PROGRESS.md` records author-reported Raspberry Pi 4 hardware tests on kernel `6.18.39+rpt-rpi-v8`. That report is useful evidence but has not yet been independently reproduced on this Pi or kernel `6.18.67`.
- Current runtime `iw phy` does not advertise monitor mode; supported interface modes omit `monitor`. This is expected with the stock firmware currently selected.
- The active modules are the distribution's in-tree `brcmfmac`, `brcmfmac_cyw`, `brcmutil`, and `cfg80211`; `modinfo brcmfmac` resolves under `/lib/modules/6.18.67+rpt-rpi-v8/kernel/...`, not to the experimental repository build. The pinned Nexmon driver is a monolithic replacement and does not build the separate `brcmfmac_cyw` plugin; module transition and rollback must account for the currently loaded plugin.
- The target has matching kernel headers and `Module.symvers`. `CONFIG_BRCMDBG=y`, `CONFIG_DEBUG_FS=y`, and debugfs is mounted, but the collector found no `/sys/kernel/debug/brcmfmac` directory, so no runtime firmware capability dump was collected.

## Confirmed source-level blockers in the fork baseline

### 1. Monitor interface pointer is not wired

`core.h` has `struct brcmf_pub::mon_if`. The MSGBUF receive handler uses this pointer for packets marked `BRCMF_MSGBUF_PKT_FLAGS_FRAME_802_11`, and teardown checks it. In the audited source tree, no assignment to `drvr->mon_if` was found.

The Nexmon `brcmf_mon_add_vif()` allocates a monitor VIF and waits for `BRCMF_E_IF_ADD`. The event handler sets `ifp->vif`, `vif->ifp`, and the netdev's wireless_dev, but the imported baseline did not set `drvr->mon_if`. The `development` branch now sets `drvr->mon_if` after successful netdev registration and rejects a second monitor VIF; `brcmf_del_if()` clears the pointer before detaching the interface. This repairs the missing MSGBUF target pointer at source level, but it has not yet been compiled or hardware-tested, and concurrent RX-versus-delete lifetime safety still needs review. It does not by itself add an SDIO/BCDC RX path.

### 2. BCDC/SDIO monitor RX path: source and hardware evidence must be reconciled

The Raspberry Pi target is a BCM43455 SDIO device. SDIO delivers frames through `brcmf_sdio_readframes()` / `brcmf_sdio_rxglom()`, then the normal path calls `brcmf_rx_frame()`. The BCDC header carries an interface index; `brcmf_proto_bcdc_hdrpull()` maps that index through `brcmf_get_ifp()`, strips BCDC/FWS headers, and returns the selected `ifp`. The generic host path then calls `eth_type_trans()` and `brcmf_netif_rx()`. The helper `brcmf_netif_mon_rx()` is present for the MSGBUF raw-frame path, but the inspected source has no direct call to it from the BCDC RX path.

The exact 7.45.265 Nexmon firmware patch provides another intended route: `monitormode.c` hooks the firmware's `wl_monitor()` path, prepends a Radiotap header from the firmware RX status, and sends the packet through `wl_sendup_multiif()`. `brcmf_mon_add_vif()` creates a monitor VIF and sets its netdev type to `ARPHRD_IEEE80211_RADIOTAP`. The BCDC ifidx could therefore route the firmware-originated monitor packet to that VIF without the MSGBUF `FRAME_802_11` flag.

However, the host path's unconditional `eth_type_trans()` call and the firmware-generated Radiotap layout must be traced together. Do not assume the skb layout is correct merely because the source declares Radiotap support. The pinned Nexmon `PROGRESS.md` reports successful Pi 4 Radiotap captures on 7.45.265, but the report does not include a pcap artifact for independent byte-level review. Reproduce this on the user's target and verify the first bytes, Radiotap length, 802.11 frame control, FCS handling, RSSI, channel and packet count before declaring the BCDC path correct.

Do not invent a new SDPCM channel or reinterpret ordinary Ethernet data as 802.11. First reproduce the firmware-to-BCDC-ifidx route and inspect the actual skb layout. Only add a host RX branch if the captured bytes prove one is missing.

### 3. Monitor feature advertisement is forced in the Nexmon build

With `NEXMON_MON_IF`, `brcmf_setup_ifmodes()` unconditionally sets `mon_flag = true`, independently of the firmware's runtime capability response. This can make cfg80211 advertise monitor mode even when the firmware/transport cannot deliver monitor frames. The target's stock runtime currently does not advertise monitor mode, so the adapted driver must distinguish interface creation support from raw RX capability.

### 4. Monitor VIF creation reuses the AP/MBSS request

`brcmf_mon_add_vif()` calls `brcmf_cfg80211_request_ap_if()`, which issues `bsscfg:ssid` to request a firmware interface. This is an AP/MBSS-oriented mechanism, not proof that the resulting firmware interface is a true monitor interface. Its compatibility with BCM43455C0 firmware must be tested and the lifecycle/error cleanup reviewed.

### 5. Radiotap conversion is currently placeholder-level

`brcmf_netif_mon_rx()` contains fallback code that prepends a minimal radiotap header and drops four trailing bytes; the HW RX header path also has TODOs for radiotap metadata. This must only be used after the actual incoming frame format and offsets are identified. Do not assume the fallback is correct for BCM43455 SDIO.

## Adaptation plan

1. Preserve `kali/master` as the imported upstream baseline; develop on `development`.
2. Build the unmodified fork against the exact 6.18.67 Raspberry Pi kernel first. Record module vermagic, dependencies, and load/unload behavior.
3. The diagnostic collection is complete and resolves the active stock firmware alias to the exact standard image SHA-256. It confirms that stock 7.45.265 has monitor disabled; the exact pinned Nexmon source has a 7.45.265 firmware patch with author-reported Pi 4 hardware validation.
4. Build the exact 7.45.265 firmware patch in an isolated Nexmon worktree using `firmware-only`; verify the base-image SHA-256 before patching and verify the resulting Nexmon version marker and output SHA-256. Do not install or switch update-alternatives.
5. The existing candidate script compiles only the 6.18 driver, not the firmware image. Keep driver and firmware builds as separate artifacts. Rebuild the unmodified candidate driver against the exact 6.18.67 headers and record vermagic/dependencies; do not apply the P0/P1-v2 patch while its RCU lifetime proof is invalid.
6. Audit the monolithic replacement's module transition against the currently loaded `brcmfmac_cyw` plugin. Verify the active management route is through wired `end0` (or another independent adapter) before any unload/reload test. Prepare a tested restore of the stock driver and the stock firmware alternative.
7. Only after the two build artifacts pass static checks, run the first hardware test with managed networking preserved through the independent management link. Confirm the Nexmon firmware marker in dmesg before attempting to add a monitor VIF.
8. Reproduce Monitor RX and verify Radiotap/802.11 bytes, frame counts, channel, RSSI, FCS and no firmware TRAP. Then stress channel changes and A-MSDU traffic; the 7.45.265 port's documented A-MSDU patch is load-bearing and must not be dropped.
9. Keep P0/P1-v2 blocked until its interface lifetime design is corrected and independently reviewed. Do not install the experimental module over the active system driver without a tested rollback path.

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


## Hardware diagnostic update — 2026-12-18

### Stock firmware identity and monitor capability

The uploaded collector output confirms the exact alias chain and resolved stock image SHA-256 recorded above. The active runtime FWID is authoritative: `01-b677b91b`.

Infineon support discussion for the exact same 7.45.265 / FWID reports `wl monitor 1` returning `-23` ("not supported"). The accepted response says Monitor Mode is an optional firmware feature and provides a monitor-capable 7.45.249 image. This establishes that the user's current stock image lacks the feature; it does not establish a silicon limitation. See https://community.infineon.com/t5/Wi-Fi-Bluetooth-for-Linux/Monitor-Mode-Feature-on-CYW43455-not-working/td-p/710196.

### Exact Nexmon firmware port found

The pinned Nexmon commit `1654e1857766df92086dbfbed5ffd288efc9bd8c` contains:

- `firmwares/bcm43455c0/7_45_265/` with base firmware and derived address definitions.
- `patches/bcm43455c0/7_45_265/nexmon/src/monitormode.c`, `injection.c`, `ioctl.c`, and `version.c`.
- The monitor patch advertises `NEX_CAP_MONITOR_MODE` and `NEX_CAP_MONITOR_MODE_RADIOTAP`.
- The monitor hook creates Radiotap fields from firmware RX status. The source includes the 7.45.265 A-MSDU workaround at `0x1B3E6A`; the pinned `PROGRESS.md` says omitting this workaround caused a firmware crash during channel hopping and that the final port passed channel-hop and sustained-RX tests.
- The pinned `PROGRESS.md` reports successful Pi 4 hardware tests on `6.18.39+rpt-rpi-v8`, including Radiotap capture and channel hopping. This is upstream author-reported evidence, not a test on the user's current 6.18.67 kernel.

The candidate build script in this repository currently compiles only `brcmfmac.ko`; it does not build the 7.45.265 patched firmware. Firmware-only build and verification must be added as a separate, non-installing step.

### Current safety gate

- Stock firmware remains selected; no firmware or driver has been installed or replaced.
- The Nexmon 6.18 driver artifact remains compile-only.
- The exact 7.45.265 firmware patch source exists but has not yet been built on the user's Pi.
- `brcmfmac_cyw` is currently loaded. The pinned Nexmon driver is monolithic and does not build that plugin; a controlled module transition must remove the plugin before the replacement driver and restore the distribution modules on rollback.
- The wired `end0` link is up in the collector output, but the actual SSH/default route must be confirmed before any driver unload/reload.
- P0/P1-v2 remains blocked from loading because its RCU lifetime claim is not supported by the inspected BCDC RX call path.
