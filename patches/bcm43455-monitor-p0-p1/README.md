# BCM43455 Nexmon Monitor RX — P0 + P1

This patchset targets the Raspberry Pi BCM43455 SDIO + BCDC receive path.

## Provenance

- Nexmon source pin: 1654e1857766df92086dbfbed5ffd288efc9bd8c
- Target reported during audit: 6.18.67+rpt-rpi-v8 (AArch64)
- Target config: CONFIG_BRCMFMAC=m, CONFIG_BRCMFMAC_SDIO=y, CONFIG_BRCMFMAC_PROTO_BCDC=y, CONFIG_BRCMFMAC_PROTO_MSGBUF=n

## Files

- brcmfmac-p0-monitor-lifecycle.patch — P0 monitor interface lifecycle and pointer hardening.
- brcmfmac-p1-sdio-bcdc-rx.patch — P1 routes SDIO/BCDC monitor RX through the monitor formatter.
- brcmfmac-p0-p1-combined.patch — both patches in order, for the pristine pinned source.
- SHA256SUMS — checksums for all patch files in this directory except this manifest.

## Apply

Run from the Nexmon submodule root (vendor/nexmon), not the outer DKMS repository root:

    git rev-parse HEAD
    # Must be: 1654e1857766df92086dbfbed5ffd288efc9bd8c

    git status --short -- patches/driver/brcmfmac_6.18.y-nexmon
    # Ensure there are no local modifications to the target source files.

    git apply --check /path/to/brcmfmac-p0-p1-combined.patch
    git apply /path/to/brcmfmac-p0-p1-combined.patch
    git diff --check

If P0 is already applied, apply only brcmfmac-p1-sdio-bcdc-rx.patch.

## Build status and safety

Patch application and static checks passed on the pinned source. Target-kernel compile/modpost and firmware runtime behavior have NOT yet been verified. Do not install, unload, or load the candidate module based only on this patchset. First run the repository's compile-only candidate build script and inspect build-report.txt and modinfo.txt.
