# v3j–v3m lifetime follow-up: compile-only review
Target: BCM43455 SDIO/BCDC, 6.18.67+rpt-rpi-v8, aarch64.

## Changes
- v3j: IF_DEL handler returns explicit ownership transfer based on its locked
  snapshot; worker no longer rechecks armed state after wake. Event handler
  lookup uses a single snapshot and registration checks the valid index and
  uses cmpxchg. Unregister does not drain callbacks.
- v3k: snapshot TX metadata before handing skb to bus; success path never
  reads that skb. Missing interface/netdev or short header in TX finalizer
  frees the packet without touching interface statistics.
- v3l: preserve canonical ownership after register failure and use the owned
  teardown path for AP/P2P and event fallback. Publish the global netdev only
  on successful registration and clear it on detach. This does not provide
  a reference for a concurrent global pointer reader.
- v3m: lockdep warning on BCDC RX lookup outside RCU and might_sleep at
  quiesce. These are diagnostic assertions, not locking primitives.

## Lock and lifetime acceptance matrix
| Boundary | Current evidence | Remaining requirement |
| --- | --- | --- |
| BCDC RX to interface close | RCU admission + synchronous reference; host stubs | prove writer serialization and context under actual kernel |
| IF_DEL handoff | locked snapshot, explicit result; source checks | validate timeout and unrelated/mismatched IF events; non-IF event callbacks still need stable vif ownership |
| FWS/TX | no success skb read; finalizer guard | completion identity after index reuse; other-interface FWS references; failed bus submission and descriptor reuse races |
| Registration failure | canonical owner handles dynamic failure; source checks | fault-injection on target; startup config teardown and late IF_ADD/IF_DEL still not proven |
| Lock order | quiesce assertions | lockdep with RTNL/wiphy lock, FWS spinlock, reorder lock, and wait paths; no sleep inside atomic context |
| Bus/device shutdown | event stop and reorder purge precedent | verify producers and TX workers drain before driver object free |
| PCIe/MSGBUF | outside exact target build | independent audit before enabling |

Important: the stack is not safe to merge or load merely because these
checks pass. The remaining issues are not resolved by the local changes.
No live stress, KASAN, KCSAN, lockdep, or exact ARM64 compile was executed.
The pinned 13 patches apply and 17 host/text test groups pass; ABI checker
self-test passes. Run exact-target compile-only next, and maintain the
merge/install hold until outstanding lifetime and rollback requirements
are addressed. No monitor or firmware functionality was added here.
