#!/usr/bin/env python3
"""Read-only review of a saved trial log and corresponding kernel journal excerpt."""
import argparse
from collections import Counter
from pathlib import Path
import re

STEPS = ("rollback_autoprobe_off", "rollback_unbind", "rollback_remove",
         "rollback_load_brcmutil", "rollback_load_brcmfmac", "rollback_load_cyw",
         "rollback_bind", "rollback_wait_wifi", "rollback_autoprobe_on")
EXPECTED = ["rollback_start"] + [s + suffix for s in STEPS
                                  for suffix in ("_start", "_end")] + ["rollback_end"]
PHASE = re.compile(r"^PHASE=(\S+) TIME=\S+ MODE=(?:candidate|control)\s*$")
FATAL = re.compile(r"Unable to handle kernel NULL pointer|Internal error: Oops|"
                   r"\b(?:Oops|BUG|WARNING):|Call trace:|RCU stall|hung task|"
                   r"blocked for more than|kernel panic|Unable to handle kernel paging request",
                   re.IGNORECASE)


def review(trial, kernel):
    phases = [m.group(1) for line in trial.splitlines() if (m := PHASE.match(line))]
    starts = Counter(p[:-6] for p in phases if p.endswith("_start"))
    ends = Counter(p[:-4] for p in phases if p.endswith("_end"))
    pending = sorted(p for p in starts if p != "rollback" and
                     (p.startswith("rollback_") or p.startswith(("sdio_", "module_remove_")))
                     and starts[p] > ends[p])
    failed = [p for p in phases if p.endswith("_failed")]
    rollback = [p for p in phases if p in EXPECTED]
    faults = sum(bool(FATAL.search(line)) for line in kernel.splitlines())
    # This is an evidence review, not proof the excerpt covers the entire trial.
    result = "MANUAL_REVIEW_REQUIRED"
    if faults or failed or "ROLLBACK=BLOCKED" in trial or "ROLLBACK_OBSERVATION=BLOCKED" in trial:
        result = "BLOCKED"
    elif (rollback != EXPECTED or pending or not kernel.strip() or
          trial.count("STOCK_ROLLBACK_OBSERVATION=PASS") != 1):
        result = "INCONCLUSIVE"
    return result, faults, pending, failed


def self_test():
    complete = "\n".join(f"PHASE={p} TIME=2026-12-19T21:38:43+08:00 MODE=candidate"
                         for p in EXPECTED) + "\nSTOCK_ROLLBACK_OBSERVATION=PASS\n"
    assert review(complete, "ordinary kernel message")[0] == "MANUAL_REVIEW_REQUIRED"
    assert review(complete, "Internal error: Oops: 0000000096000007")[0] == "BLOCKED"
    assert review(complete, "")[0] == "INCONCLUSIVE"
    assert review(complete.replace("PHASE=rollback_unbind_end", "PHASE=other"), "log")[0] == "INCONCLUSIVE"
    historical = "PHASE=rollback_start TIME=2026-12-19T21:38:43+08:00 MODE=candidate\n"
    assert review(historical, "Unable to handle kernel NULL pointer dereference")[0] == "BLOCKED"
    assert review(historical, "ordinary kernel message")[0] == "INCONCLUSIVE"
    assert review(complete.replace("PHASE=rollback_end", "PHASE=rollback_end_failed"), "log")[0] == "BLOCKED"
    print("ROLLBACK_LOG_SELF_TEST=PASS")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("trial", nargs="?", type=Path)
    p.add_argument("kernel", nargs="?", type=Path)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    try:
        if a.self_test:
            if a.trial or a.kernel:
                p.error("self-test takes no logs")
            self_test()
            return 0
        if not a.trial or not a.kernel:
            p.error("provide saved trial log and same-window kernel excerpt")
        result, faults, pending, failed = review(a.trial.read_text(errors="replace"),
                                                a.kernel.read_text(errors="replace"))
        print("KERNEL_FAULT_LINES=" + str(faults))
        print("UNFINISHED_STAGES=" + (",".join(pending) or "none recorded"))
        print("FAILED_STAGES=" + (",".join(failed) or "none recorded"))
        print("ROLLBACK_LOG=" + result)
        print("Evidence must be checked for complete same-boot coverage; no runtime acceptance.")
        return 0 if result == "MANUAL_REVIEW_REQUIRED" else 2
    finally:
        print("RUNTIME_TRIAL=BLOCKED")
        print("INSTALL_GATE=BLOCKED")


if __name__ == "__main__":
    raise SystemExit(main())
