# Firmware identity and compatibility boundary
Target: BCM43455C0 SDIO, 7.45.265, expected FWID 01-b677b91b, exact Pi
kernel 6.18.67+rpt-rpi-v8 (ARM64). Owner-reported firmware-only build
used Nexmon commit 1654e1857766df92086dbfbed5ffd288efc9bd8c, 609309-byte
input and output, and the version marker pinned in the verifier.
The verifier checks the saved artifact against the owner-reported exact
hash, not just a textual version. The source base may be checked separately.
These pins are a provenance record, not a vendor signature or live FWID check.

Stock common.c extracts the final version token into fwver, used by
feature.c for firmware quirks. Do not replace that identity with a
Nexmon version marker or infer capabilities merely from the shared FWID.
Do not change regulatory data, force feature bits, or replace the vendor
plugin on this evidence. The stock source includes a monitor netdev path,
but the ordinary SDIO/BCDC RX path still interprets Ethernet headers;
the existence of that netdev does not prove raw monitor RX works with the
candidate firmware. This PR does not implement or claim that adaptation.

Before any live functional test, exact-target module build and ABI
review, rollback preparation and explicit runtime approval remain
required. The saved binary is never installed by this tool.
