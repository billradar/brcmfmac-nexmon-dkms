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
- Firmware: `cyfmac43455-sdio-standard.bin`
- Firmware version: 7.45.265; FWID `01-b677b91b`; build date 2023-08-29
- Firmware SHA-256: `d608f866582519c0a28d86db43040f4f1b98dd1d153e72e9752586546b4a36c3`
- Current runtime `iw phy` does not advertise monitor mode.
- Active modules include `brcmfmac`, `brcmfmac_cyw`, `brcmutil`, and `cfg80211`.

## Confirmed source-level blockers in the fork baseline

### 1. Monitor interface pointer is not wired

`core.h` has `struct brcmf_pub::mon_if`. The MSGBUF receive handler uses this pointer for packets marked `BRCMF_MSGBUF_PKT_FLAGS_FRAME_802_11`, and teardown checks it. In the audited source tree, no assignment to `drvr->mon_if` was found.

The Nexmon `brcmf_mon_add_vif()` allocates a monitor VIF and waits for `BRCMF_E_IF_ADD`. The event handler sets `ifp->vif`, `vif->ifp`, and the netdev's wireless_dev, but does not set `drvr->mon_if`. Therefore the MSGBUF raw-802.11 receive path cannot resolve the monitor interface as written.

### 2. SDIO RX path has no raw-802.11 delivery path

The Raspberry Pi target uses SDIO. Its `brcmf_sdio_readframes()` / `brcmf_sdio_rxglom()` paths strip SDPCM framing and dispatch event-channel packets to `brcmf_rx_event()`; other packets go to `brcmf_rx_frame()`. That normal frame path performs protocol header pull and Ethernet protocol classification before `brcmf_netif_rx()`.

Unlike the MSGBUF path, the audited SDIO path does not inspect a raw-802.11 frame flag and does not call `brcmf_netif_mon_rx()`. Simply exposing a monitor interface and setting `BRCMF_C_SET_MONITOR` / promiscuous mode is not enough to prove raw frames can reach userspace on this SDIO device.

Do not add a speculative SDPCM channel or reinterpret ordinary data frames as 802.11. First establish the actual firmware-to-host framing and whether this firmware emits raw monitor frames over SDIO.

### 3. Monitor feature advertisement is forced in the Nexmon build

With `NEXMON_MON_IF`, `brcmf_setup_ifmodes()` unconditionally sets `mon_flag = true`, independently of the firmware's runtime capability response. This can make cfg80211 advertise monitor mode even when the firmware/transport cannot deliver monitor frames. The target's stock runtime currently does not advertise monitor mode, so the adapted driver must distinguish interface creation support from raw RX capability.

### 4. Monitor VIF creation reuses the AP/MBSS request

`brcmf_mon_add_vif()` calls `brcmf_cfg80211_request_ap_if()`, which issues `bsscfg:ssid` to request a firmware interface. This is an AP/MBSS-oriented mechanism, not proof that the resulting firmware interface is a true monitor interface. Its compatibility with BCM43455C0 firmware must be tested and the lifecycle/error cleanup reviewed.

### 5. Radiotap conversion is currently placeholder-level

`brcmf_netif_mon_rx()` contains fallback code that prepends a minimal radiotap header and drops four trailing bytes; the HW RX header path also has TODOs for radiotap metadata. This must only be used after the actual incoming frame format and offsets are identified. Do not assume the fallback is correct for BCM43455 SDIO.

## Adaptation plan

1. Preserve `kali/master` as the imported upstream baseline; develop on `development`.
2. Build the unmodified fork against the exact 6.18.67 Raspberry Pi kernel first. Record module vermagic, dependencies, and load/unload behavior.
3. Add instrumentation-only diagnostics around firmware capability query, IF_ADD/IF_DEL, monitor open/stop, and SDIO RX channel/offset/frame classification. Avoid logging packet payloads or sensitive traffic.
4. Verify the firmware `cap` iovar and monitor-related iovars/commands on the target. Firmware strings such as `wlc_monitor_attach` are clues, not proof of runtime support.
5. Capture controlled SDIO RX metadata (channel, data offset, lengths, glom/subframe classification) while the device receives ordinary traffic and while monitor mode is requested. Do not dump credentials or full user traffic.
6. Only then implement the minimal correct SDIO raw-frame path, monitor VIF lifecycle and radiotap format, with bounds checks and skb ownership verified.
7. Add build CI for Raspberry Pi kernel headers and a hardware test checklist. Do not install the experimental module over the active system driver without a tested rollback path.

## Acceptance criteria

- Build succeeds against the target kernel with matching vermagic and symbol versions.
- Module load/unload and Wi-Fi reconnect are stable; no SDIO reset loop or boot regression.
- `iw phy` advertises monitor only when the firmware/transport path is actually usable.
- Monitor VIF creation and deletion do not leak interfaces or leave stale pointers.
- Captured packets are verified as 802.11 frames with valid radiotap metadata, not Ethernet frames relabeled as radiotap.
- Ordinary managed-mode networking remains functional after monitor mode is stopped.
