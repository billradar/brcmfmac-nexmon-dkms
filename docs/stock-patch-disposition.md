# Re-review of the 13 legacy patches on the passing stock ABI baseline

User reported all five pristine stock modules compile, 33/33 exports
match, and STOCK_ABI=PASS on 6.18.67+rpt-rpi-v8. The 136-file input is
pinned by #25. This audit does not authorize installation.

| Old patch | Stock decision |
| --- | --- |
| v3a init | Carry ordinary parse output initialization and index guards only; no monitor or feature changes. |
| v3b monitor RX | Out of scope for this ordinary driver safety work. |
| v3c fweh stop | Re-design: stock FWEH object is separately allocated and vendor-owned; stop/drain and producer lifetime must be proven together. |
| v3c fweh bounds | BSS bounds already present; carry short IF payload, header minimum and name termination. |
| v3d reorder accounting | Stock uses u8 count/flexible array; do not blindly change shared layout; review accounting and 256-slot handling separately. |
| v3e reorder window | Still requires bounds/resize review for stock flexible-array allocation and valid firmware semantics. Deferred. |
| v3f reorder ownership | Needs coordinated shared layout/locking review; not ported. |
| v3h duplicate interface | Stock already serializes non-netdev P2P removal during full detach; duplicate-event cleanup still needs per-path lock/ownership review. Bounds only in this batch. |
| v3i BCDC RX admission | Not ported: stock shared core and plugin layouts differ. Must design safe reference ownership without assuming RCU protects unregistered objects. |
| v3j event handoff | Carry mapped-handler bounds/snapshot only. IF_DEL handoff and in-flight callback lifetime still require lock and ownership review. |
| v3k TX ownership | Carry skb metadata snapshot and truncated/missing-netdev guard. Stock already handles NULL ifp and a wait queue memory barrier; preserve those. |
| v3l registration failure | Stock AP/P2P direct failure paths still need ownership review; no speculative cleanup changes. |
| v3m lock contract | Depends on new lifetime design; defer. |

Two small local source patches are proposed for ordinary RX input guards
and event/TX guards. No public/shared structure field, API prototype,
export declaration, vendor registration, firmware behavior, or monitor
functionality is changed. This does not guarantee identical CRCs:
rebuild and compare against the stock baseline.

Limitations: short linear headers are discarded rather than relocating
skb data, preserving preexisting FWS metadata pointers. READ_ONCE
guards are not object references. Event handler snapshot does not drain
callbacks. Asynchronous events, registration failure ownership, reorder
lifetime/count/window, TX completion identity, and bus shutdown remain
open. Host stubs/source checks cannot prove runtime safety. Keep
installation and merge blocked pending real target regression.
