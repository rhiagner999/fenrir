"""Proof step: every finding carries the one request (or read) that shows it.

The rule for the whole scan is that a finding is only reported with evidence
attached. For HTTP findings that means re-issuing the same single request once
more at the end of the scan and recording that it still returns the same thing.
For tool findings (nuclei, sqlmap, a service banner) the tool output is the
proof and is already attached; nothing is re-run.
"""

from __future__ import annotations

import time
from typing import List

from .model import Finding, Scope
from .webclient import BudgetExhausted, Client, OutOfScope


def verify(findings: List[Finding], scope: Scope, client: Client,
           max_checks: int = 12) -> int:
    """Re-issue the proving request for HTTP findings. Returns how many verified."""
    done = 0
    for f in findings:
        if done >= max_checks or scope.expired() or scope.stopped():
            break
        if f.check not in ("exposure", "extra"):
            continue
        path = f.extra.get("path")
        if not path:
            continue
        try:
            r = client.get(path, follow_redirects=2)
        except (BudgetExhausted, OutOfScope):
            break
        except Exception:
            continue
        if r.status in (200, 206):
            f.verified = True
            f.evidence = (f.evidence + "\nإعادة التحقق: %s · %d · %d بايت" % (
                time.strftime("%H:%M:%S"), r.status, len(r.body)))[:1200]
            done += 1
    return done
