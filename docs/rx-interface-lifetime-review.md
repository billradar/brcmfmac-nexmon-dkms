# Ordinary RX lifetime and teardown: integration hold

Reviewed source: Nexmon 1654e1857766df92086dbfbed5ffd288efc9bd8c plus the
uploaded P0/P1-v2 snapshot, v3a/v3b and revised v3c through v3f (PR #10).
PR #7 is a compatible sibling, not a dependency of this branch.
The reorder lock in v3f protects flow storage, not every reference to an
interface or the driver. Host tests do not prove a kernel concurrency contract.

## Ownership review

| Path | Current owner / gap | Required verification |
| --- | --- | --- |
| BCDC RX (SDIO/USB), core RX frame/event | lookup, header processing, delivery and error paths have differing protection | acquire a stable interface reference before protocol header processing; release on every exit; no new references after close |
| Firmware event worker | may sleep and dereferences interface/vif outside RCU | explicit worker/handler lifetime contract; full detach queue stop is not dynamic-interface teardown |
| Reorder flows | #10 serializes flow storage and stops queueing per owner | confirm stable interface reference during RX, lock order and maximum critical-section latency |
| Interface publication, duplicate IF, netdev attach failure | canonical lookup table used by protocol and callbacks; direct free/overwrite paths | serialize writers, preserve primary interface lookup where required, route failure through one owned teardown |
| Protocol removal, non-RX readers, cfg80211/P2P and TX completion | raw references and asynchronous callbacks | verify each source of ownership separately; don't assume an RX grace period covers these |
| SDIO bus stop/reset | device shutdown and datawork cancellation have separate ordering | verify bus producer quiescence before driver object free |

## Proposed contract for follow-up implementation (not implemented here)

1. Separate RX admission from canonical protocol/cfg80211 lookups.
2. Acquire an explicit short-lived RX reference while admission lookup is
   protected. Release it on header parse failure, packet discard, normal
   delivery, event processing completion and all other exits.
3. Close admission before protocol/interface state teardown, then wait for
   admitted readers in a sleepable context without locks they need. Separate
   cached reorder skb ownership and event worker ownership from the RX reference.
4. Preserve the canonical lookup for callbacks that require it until those
   consumers are stopped. Avoid globally switching ordinary event allocations
   to atomic allocations merely to extend an RCU section.
5. Audit direct and failed registration cleanup paths, dynamic P2P interfaces,
   SDIO datawork/reset, USB completion and MSGBUF configuration separately.

## Required gates

- Build exact patch stack against 6.18.67+rpt-rpi-v8 headers, preserve
  Module.symvers and exact source/patch identities.
- Test normal STA data, malformed packet discard, registration failure,
  dynamic interface create/delete, disconnect/reconnect and shutdown races.
- Use lockdep, memory/lifetime instrumentation where available; explicitly
  record unsupported checks, failures and remaining platform variants.
- Check exact stock Cypress plugin ABI/imports and candidate export CRCs and namespaces.
- Obtain separate owner decision and rollback evidence before any system
  module/firmware or DKMS change.

**Status: BLOCKED for merge, installation and runtime transition.**
No claim that ordinary RX RCU lifetime or protocol teardown is complete.
