# BCM43455 Nexmon P0/P1 v2 follow-up

Pinned Nexmon source: `1654e1857766df92086dbfbed5ffd288efc9bd8c`  
Target previously built: `6.18.67+rpt-rpi-v8` (AArch64, SDIO/BCDC).

This is an **incremental patch** for the existing Raspberry Pi worktree where the original P0+P1 combined patch is already applied. It is not a clean-baseline patch. Do not apply it to pristine Nexmon source, and do not reapply the original P0/P1 patch afterward.

## Fixes

- **P0:** A monitor VIF can exist in the BCDC `ifidx -> ifp` lookup before `drvr->mon_if` is published. The follow-up removes the BCDC lookup entries even if `mon_if` was never published, clears `mon_if` when it points at the interface, and waits for an RCU grace period before unregistering/freeing the netdev. `brcmf_get_ifp()` uses single-copy reads paired with those unpublish writes.
- **P1:** If `BRCMF_C_SET_MONITOR` succeeds but `BRCMF_C_SET_PROMISC` fails, the driver best-effort disables promiscuous mode and monitor mode. It logs rollback failures but returns the original open error.

## Recommended execution

From the Raspberry Pi, download the runner and execute it with the repository path. It verifies the pinned submodule, downloads and checks the patch, applies it idempotently, compiles into a new output directory (preserving the earlier candidate), and writes a report file:

```sh
curl -fL "https://raw.githubusercontent.com/billradar/brcmfmac-nexmon-dkms/work/bcm43455-nexmon-6.18-candidate/scripts/apply-build-audit-brcmfmac-p0-p1-v2.sh" -o /tmp/apply-build-audit-brcmfmac-p0-p1-v2.sh
ROOT="$HOME/brcmfmac-nexmon-dkms" JOBS=2 bash /tmp/apply-build-audit-brcmfmac-p0-p1-v2.sh
```

The report is written to:
`~/brcmfmac-nexmon-dkms/build-target/nexmon-6.18-p0-p1-v2/brcmfmac-p0-p1-v2-audit.txt`

The module and build metadata are written to the same output directory.

## Manual patch verification

The incremental patch is `brcmfmac-p0-p1-v2-followup.patch`. Verify it with `SHA256SUMS`. It applies only on top of the existing P0+P1 candidate and must not be applied to a clean source tree.

## Exact 7.45.265 firmware-only build

The target collector confirmed stock firmware SHA-256
`d608f866582519c0a28d86db43040f4f1b98dd1d153e72e9752586546b4a36c3`.
The pinned Nexmon commit contains the matching
`firmwares/bcm43455c0/7_45_265` and
`patches/bcm43455c0/7_45_265/nexmon` trees.

Run the isolated firmware-only builder as a normal user:

```sh
bash scripts/build-bcm43455-7.45.265-firmware.sh
```

It verifies the pinned submodule and exact base-image SHA-256, creates a temporary
Git worktree, builds Nexmon tools and the 7.45.265 firmware patch, then verifies
the output size and `nexmon.org` version marker. The artifact and report are
written under `build-target/firmware-7.45.265/`.

This script does **not** install firmware, change update-alternatives, unload or
load modules, sign anything, or reboot. The stock firmware remains selected.
The 7.45.265 source port's `wlc_monitor_amsdu_patch` is part of the patch and
must not be removed; the pinned upstream progress notes report it is required
for stable channel hopping under A-MSDU traffic.

## Current RCU status

The P0/P1-v2 follow-up is **blocked from installation/loading**. Static review
found that the BCDC RX reader does not enter the RCU read-side critical section
assumed by its `synchronize_rcu()` cleanup. Do not run the P0/P1-v2 apply/build
runner as a path to runtime testing until that lifetime design is corrected.
Use the unmodified pinned candidate for firmware-only build work; keep the
driver compile-only until its lifecycle and module-transition review is complete.

## Safety boundary

The previous `b73d3449...` module hash belongs to the pre-v2 P0/P1 build and is **not** evidence that this follow-up compiled. The runner is compile-only: no install, unload, depmod, signing, or load; no firmware replacement. Runtime testing requires a separate review and rollback plan.
