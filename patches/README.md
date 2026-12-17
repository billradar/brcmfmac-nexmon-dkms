# BCM43455 Nexmon P0/P1 v2 follow-up

Pinned Nexmon source: `1654e1857766df92086dbfbed5ffd288efc9bd8c`  
Target previously built: `6.18.67+rpt-rpi-v8` (AArch64, SDIO/BCDC).

This is an **incremental patch** for the existing Raspberry Pi worktree where the original P0+P1 combined patch is already applied. It is not a clean-baseline patch. Do not apply it to pristine Nexmon source, and do not reapply the original P0/P1 patch afterward.

## Fixes

### P0 — monitor teardown before publication

A monitor VIF can exist in the BCDC `ifidx -> ifp` lookup before `drvr->mon_if` is published. If netdev registration then fails, checking only `mon_if == ifp` misses the teardown window.

The follow-up makes `brcmf_net_detach()` identify monitor VIFs by `wdev.iftype`, remove the BCDC lookup entries even if `mon_if` was never published, clear `mon_if` when it points at the interface, and wait for an RCU grace period before unregistering/freeing the netdev. `brcmf_get_ifp()` uses single-copy reads paired with those unpublish writes.

### P1 — monitor-open rollback

If `BRCMF_C_SET_MONITOR` succeeds but `BRCMF_C_SET_PROMISC` fails, the driver now best-effort disables promiscuous mode and monitor mode. It logs rollback failures but returns the original open error.

## Apply on the Raspberry Pi

From the outer repository root:

```sh
cd ~/brcmfmac-nexmon-dkms
PATCH_URL="https://raw.githubusercontent.com/billradar/brcmfmac-nexmon-dkms/work/bcm43455-nexmon-6.18-candidate/patches"
curl -fL "$PATCH_URL/brcmfmac-p0-p1-v2-followup.patch" -o /tmp/brcmfmac-p0-p1-v2-followup.patch
curl -fL "$PATCH_URL/SHA256SUMS" -o /tmp/brcmfmac-p0-p1-v2-SHA256SUMS
(cd /tmp && sha256sum -c brcmfmac-p0-p1-v2-SHA256SUMS)

cd ~/brcmfmac-nexmon-dkms/vendor/nexmon
git rev-parse HEAD
# Must be: 1654e1857766df92086dbfbed5ffd288efc9bd8c

git apply --check /tmp/brcmfmac-p0-p1-v2-followup.patch
git apply /tmp/brcmfmac-p0-p1-v2-followup.patch
git diff --check
```

If the follow-up patch is already applied, `git apply --reverse --check` should pass; do not apply it again.

## Compile-only validation

```sh
cd ~/brcmfmac-nexmon-dkms
JOBS=2 bash scripts/build-bcm43455-6.18-candidate.sh
```

Return the new `build-report.txt`, `modinfo.txt`, and:

```sh
git -C vendor/nexmon diff --check
git -C vendor/nexmon diff --stat
```

## Safety boundary

The previous `b73d3449...` module hash belongs to the pre-v2 P0/P1 build and is **not** evidence that this follow-up compiled. Do not install, unload, or load any module, and do not replace firmware. This patch has passed clean apply/reverse checks and static assertions, but still needs a target-kernel compile and separate runtime/rollback review.
