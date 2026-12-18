# Stock Raspberry Pi 6.18.67 ABI architecture review

Input: owner-provided stock-brcmfmac-6.18.67-source.tar.gz,
SHA256 9e2979e1e640636f9b533ba5f738b43bdb614cc89a802a29f7a945c8b6b825be.
Owner's installed linux image and headers report source package
linux 1:6.18.67-1+rpt1~beta1. This is a user-provided subset, not an
independently authenticated complete package. The 75 received regular
files are pinned by patches/stock-brcm80211-6.18.67-reviewed.sha256.

## Confirmed target evidence

PR #23 compiled against 6.18.67+rpt-rpi-v8 (aarch64); 13 patches and
17 host checks passed. Candidate Module.symvers is empty (SHA256
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855).
Candidate module SHA256
738f18abdce084b149f1fe6c08faa49812099375535f1831f6519459e7775979.
All nine brcmfmac imports required by the installed Cypress module are
missing. Matching full vermagic cannot remedy these interfaces.

## Architectural differences (static evidence)
- Stock core Makefile includes fwvid.o and the Cypress, WCC and BCA
  vendor submodules in modular builds. Candidate has none of these.
- Stock has 15 namespaced GPL export declarations, including all nine
  Cypress imports observed on the target. The candidate has no such
  exports. Seven of the nine have internal candidate implementations
  (management TX is static); both vendor registration APIs are absent.
- Stock vendor registration associates vendor operations and module
  identity, while device attach links the bus into the vendor list.
  Vendor unregister removes associated devices before clearing its
  operations. Candidate lacks the corresponding ownership model.
- Stock brcmf_pub has vendor operations/private data and a pointer to
  separately allocated firmware event state. Candidate embeds an
  event object with a fixed handler array. The stock plugin directly
  accesses the stock objects and allocates a variable-sized event object.
  Core/public layout and callback semantics differ; copying exports or
  forcing CRCs would not establish binary compatibility.
- Direct comparison of brcmfmac files: 72 stock, 64 candidate, 56 common
  paths; 16 identical, 40 differ. This is not a trivial patch offset
  migration. Stock also already has serialized teardown code not present
  in the same form in the candidate; review per change instead of
  blindly replaying old patches.

## Recommended migration boundary
Retain the packaged split-driver architecture as the ordinary Wi-Fi
baseline. First obtain the full brcm80211 source from the same package,
including shared include/ and parent Makefile/Kconfig if present.
Independently compile the **unmodified stock source** on the exact
target, validate all stock export CRCs/namespaces and all module imports,
and record hashes. Only then reassess existing ordinary driver safety
fixes against the stock base; changes affecting shared structures
require coordinated rebuilding and ABI review. Do not substitute old
binaries, dummy exports, or forced version checks.

The uploaded archive omitted shared include/ because the previous
extraction command selected only brcmfmac/ and brcmutil/. The audit
script reports reviewed subset identity PASS but build input INCOMPLETE.
A complete source tree/baseline compile is still outstanding.
Neither this review nor the previous compile approves runtime changes.
