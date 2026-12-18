# Stock driver ABI baseline

Device-reported evidence, 2026-12-18. Kernel `6.18.67+rpt-rpi-v8`, aarch64. Matching headers and 1.3 MB Module.symvers present. CONFIG_MODVERSIONS=y; CONFIG_MODULE_SIG is not set. CFG80211, BRCMUTIL and BRCMFMAC are modules; BCDC, SDIO and USB enabled; PCIe disabled. DKMS status empty.

Stock brcmfmac and brcmfmac_cyw are loaded. The latter imports namespace BRCMFMAC. All nine brcmfmac imports match the stock Module.symvers:

| Symbol | CRC |
|---|---|
| brcmf_fil_bsscfg_data_set | 0xbe7bfd93 |
| __brcmf_dbg | 0xcd65ae54 |
| brcmf_fweh_event_name | 0x12603fd7 |
| brcmf_fil_cmd_data_get | 0x5621fa68 |
| brcmf_cfg80211_mgmt_tx | 0xc052db76 |
| brcmf_fil_iovar_data_set | 0xbc03b5de |
| brcmf_fweh_register | 0x6868328c |
| brcmf_fwvid_register_vendor | 0x46e1f9ff |
| brcmf_fwvid_unregister_vendor | 0xac7ef19a |

Stock boot log reports BCM4345/6 firmware 7.45.265 (28bca26 CY), FWID 01-b677b91b. Missing txcap_blob (-2) precedes successful firmware initialization; retain as baseline warning, not a new regression. No symbol or version mismatch was reported in the supplied filtered log.

## Configuration preservation

- `/usr/lib/modprobe.d/rpi-brcmfmac.conf`: `options brcmfmac roamoff=1 feature_disable=0x282000`
- `/etc/modprobe.d/rfkill_default.conf`: `options rfkill default_state=0`
- Effective cfg80211 parameter: `ieee80211_regdom=CN`; source not established.

## Ordinary Wi-Fi acceptance gates

Preserve packaged modules and configuration. Do not infer compatibility from vermagic alone. Verify dependency and symbol compatibility, ordinary association, reconnect, DHCP, suspend/resume where applicable, and clean recovery of the stock module and configuration. No installation or runtime transition authorized by this record. Candidate ABI, lifetime safety, and rollback remain unverified. This is a documentation-only audit record, not a driver fix.
