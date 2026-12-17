# Raspberry Pi 4 BCM43455 runtime compatibility audit

Date: 2026-12-17

## Scope

Read-only audit of the Raspberry Pi 4B runtime reported with kernel
`6.18.67+rpt-rpi-v8`, and the Nexmon driver source in this repository.
No module was installed, unloaded, replaced, or loaded during this audit.

## Finding 1: this repository carries the legacy monolithic driver

The repository README identifies its source as the Seemoo Lab Nexmon
`brcmfmac` driver for the Raspberry Pi 6.6 kernel, based on commit
`ef25ce36700a`. Its Makefile links the driver from the monolithic
`brcmfmac.o` object list. The repository does not contain `fwvid.c`,
`fwvid.h`, or the `cyw/` plugin directory.

By contrast, Raspberry Pi's `rpi-6.18.y` branch has the firmware-vendor
abstraction:
- `brcmfmac.o` includes `fwvid.o`.
- When `CONFIG_BRCMFMAC=m`, the Makefile builds separate `wcc/`,
  `cyw/`, and `bca/` plugins.
- The CYW plugin builds as `brcmfmac-cyw.ko` (shown as
  `brcmfmac_cyw` in tools such as `lsmod`).
- Its module imports the `BRCMFMAC` symbol namespace and registers its
  operations using `brcmf_fwvid_register_vendor()`.
- The core exports that registration API from `fwvid.c`.

Therefore the currently loaded Raspberry Pi `brcmfmac-cyw` plugin is
not a standalone Wi-Fi driver. It is coupled to the matching modern
in-tree `brcmfmac` core. The legacy Nexmon `brcmfmac.ko` built from this
repository does not implement that FWVID registration ABI. Do not expect
the existing CYW plugin to remain loadable across replacement of its
matching core. A controlled replacement would need to account for the
plugin's module dependency and any lost CYW-specific features (notably
the external-auth/SAE hooks implemented by that plugin).

This is an ABI/architecture mismatch, not a vermagic mismatch. Matching
`vermagic` only confirms kernel release/build flags; it does not make
two driver-internal interfaces compatible.

## Finding 2: the target firmware is not yet validated

The reported active firmware is Cypress standard firmware FWID
`01-b677b91b`, version `7.45.265`. The Nexmon project's published
BCM43455 guidance identifies 7.45.154 and 7.45.189 as supported/tested
firmware versions, and notes that Raspberry Pi OS has shipped 7.45.206.
The currently reported 7.45.265 image is outside those documented
versions. This does not prove incompatibility; it means the firmware /
patchset combination has not yet been demonstrated.

A string such as `wlc_monitor_attach` found inside a firmware image is
not sufficient evidence that the corresponding feature is active,
patched, or compatible.

## Finding 3: a newer 6.18 Nexmon driver source exists

The Nexmon fork maintained by jayofelony contains a dedicated
`brcmfmac_6.18.y-nexmon` source tree. Its associated DKMS release notes
describe compatibility work for the 6.18 API (including cfg80211 callback
changes, timer API changes, and SDIO device-ID changes), plus fixes for
monitor-mode channel handling and promiscuous receive behavior.

This is a better source baseline for a 6.18.67 build-only follow-up than
continuing to treat the 6.6-derived source in this repository as the
final driver. The 6.18.39.3 release notes are not proof of compatibility
with 6.18.67; the exact target headers still need a clean build and
review.

## Recommended next step

1. Keep the current build-only PR draft and do not install its module.
2. Create a separate branch that imports/reconciles the dedicated
   `brcmfmac_6.18.y-nexmon` source, preserving this repository's DKMS,
   build diagnostics, and target-build safeguards.
3. Build that candidate against the exact
   `6.18.67+rpt-rpi-v8` headers; inspect unresolved symbols, module
   dependencies, vermagic, and the diff against the Raspberry Pi kernel.
4. Separately identify a known Nexmon-patched BCM43455 firmware image and
   verify its exact FWID/hash before any runtime experiment.
5. Only after those checks, design a rollback-safe test that accounts
   for unloading the CYW plugin before replacing its matching in-tree
   core. Do not perform that test as part of a build-only task.

## References

- [This repository README](https://github.com/billradar/brcmfmac-nexmon-dkms/blob/development/README.md)
- [Raspberry Pi Linux brcmfmac Makefile, rpi-6.18.y](https://github.com/raspberrypi/linux/blob/rpi-6.18.y/drivers/net/wireless/broadcom/brcm80211/brcmfmac/Makefile)
- [Raspberry Pi Linux FWVID implementation, rpi-6.18.y](https://github.com/raspberrypi/linux/blob/rpi-6.18.y/drivers/net/wireless/broadcom/brcm80211/brcmfmac/fwvid.c)
- [Raspberry Pi Linux CYW plugin, rpi-6.18.y](https://github.com/raspberrypi/linux/tree/rpi-6.18.y/drivers/net/wireless/broadcom/brcm80211/brcmfmac/cyw)
- [Nexmon BCM43455 documentation](https://github.com/seemoo-lab/nexmon)
- [6.18 Nexmon driver source](https://github.com/jayofelony/nexmon/tree/dev/patches/driver/brcmfmac_6.18.y-nexmon)
- [6.18.39.3 DKMS release notes](https://github.com/jayofelony/brcmfmac-nexmon-dkms/releases)
