# v3i: synchronous BCDC RX admission (experimental)

This is a partial implementation of the ordinary RX lifetime contract in #11.
It is confined to source and compile-only verification, not installation.

- Keep BCDC RX admission separate from canonical control/protocol lookup.
- Publish a fully initialized admission entry before exposing the index.
- Header processing stays under RCU. Ordinary frame dispatch takes an active
  reference before leaving RCU, releases it after delivery/reorder or drop,
  and completes the last-user wake under RCU.
- Close admission and wait for both header readers and active users before
  protocol removal, reorder purge, netdev detach or registration failure.
  The second grace period covers the final wake touching the object's queue.
- Drain primary/P2P admission before startup failure destroys configuration.
- Keep existing GFP_KERNEL event allocation in sleepable core RX context;
  no blanket atomic allocation conversion.

Limitations: this assumes serialized interface writers, exactly as the
existing add/remove paths do; that assumption still needs call-site proof.
The separate asynchronous firmware event worker, FWS callbacks touching other
interfaces, TX completions, global netdev pointer, registration-failure
canonical/protocol ownership, and bus/driver lifetime remain open. MSGBUF
ordinary RX is not covered by this BCDC design. The target has SDIO/BCDC
enabled and PCIe disabled.

The new host stub runs the exact admission lookup and quiesce functions
with mock RCU/wait primitives and checks ordering. It cannot validate real
RCU, memory ordering, scheduler behavior, lock ordering, or allocation
reclaim. The integrated nine-patch apply and 13 test groups pass on the
review host; exact target compilation and runtime testing have not run.
Maintain the installation and merge block. In particular, verify that
all contexts calling quiesce can wait without holding locks required by
RX completion, and that no other RX caller bypasses admission.

Historical #3 integration status: GitHub now reports it mergeable,
with test merge commit f6344ac5db7941a38cfd9aae01c154ed82179633.
No rebase or merge was necessary or performed.
