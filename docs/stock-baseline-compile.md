# Exact stock brcm80211 compile-only baseline

Owner supplied stock-brcm80211-full.tar.gz, SHA256
5adcc6ee865ea680614656dd4a3db74977219cdc9691482526c0b5acc0b6d766.
It contains 136 files in brcm80211. All 75 previously reviewed files
match; shared headers and parent Makefile/Kconfig are present. The full
manifest pins the provided source bytes, without claiming independent
package authentication.

Run scripts/verify-stock-baseline.py against the extracted brcm80211
directory, with --source-only first or a fresh --output directory on
the exact ARM64 6.18.67+rpt-rpi-v8 target. No sudo. Build the unmodified
stock FullMAC, utility and three vendor modules together, excluding
unrelated SoftMAC via CONFIG_BRCMSMAC=n. Keep target .config otherwise.
Compare every generated export against stock FullMAC/utility/vendor
exports in the kernel Module.symvers, and every versioned import
against the kernel table. Compare full vermagic, import namespaces and
import sets of installed counterpart modules (core, brcmutil and cyw
are mandatory; wcc/bca are checked against installed files if present).
Hashes of installed counterpart files and kernel build inputs are
checked again after successful build.

This is an ABI baseline, not proof of runtime equivalence or safe
installation. The script is locally syntax-checked, self-tested and
source-only validated; exact-target build is not yet executed.
No changes to stock source, module installation or firmware.

Do not replay the older patch stack on this baseline without a separate
review. If the stock build fails or differs in ABI, preserve the build
log and diagnose the precise package/configuration/toolchain difference
before considering any source modifications.
