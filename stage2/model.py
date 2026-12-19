"""Core data types for the Mirsad stage-2 checks.

Rules of engagement (hard-coded, not configurable):
  * A check may only request a host that Scope.authorize returns True for. That
    callback is the deployed guard.Guard.authorize; this package never keeps its
    own allowlist and never caches a positive answer across a scan.
  * Nothing destructive: no writes, no uploads, no shells, no persistence, no
    floods. Proof of a finding is one request (or one read) that shows the
    problem exists.
  * No denial of service: bounded request budget, bounded concurrency, bounded
    response size, per-request timeouts and a hard scan deadline.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")

SEVERITY_AR = {
    "critical": "حرجة",
    "high": "عالية",
    "medium": "متوسطة",
    "low": "منخفضة",
    "info": "معلومة",
}

# Same penalty scale rules.py / fahis.py use, so the score keeps meaning.
SEVERITY_POINTS = {
    "critical": 40,
    "high": 22,
    "medium": 13,
    "low": 6,
    "info": 0,
}


@dataclass
class Finding:
    check: str                 # exposure | extra | services | cve | injection
    severity: str
    title_ar: str
    what_ar: str               # إيه اللي اتشاف
    why_ar: str                # ليه مهم
    fix_ar: str                # إزاي يتصلح
    evidence: str = ""         # the single proof (request + response excerpt, redacted)
    url: str = ""
    confidence: str = "confirmed"   # confirmed | likely
    verified: bool = False
    extra: Dict[str, str] = field(default_factory=dict)

    def points(self) -> int:
        return SEVERITY_POINTS.get(self.severity, 0)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity_ar"] = SEVERITY_AR.get(self.severity, self.severity)
        d["points"] = self.points()
        return d


@dataclass
class Scope:
    """What a check is allowed to do, and how much of it."""

    host: str
    base_url: str
    authorize: Callable[[str], bool]
    max_requests: int = 320
    deadline_s: float = 240.0
    per_request_timeout: float = 8.0
    max_body: int = 96 * 1024
    max_concurrency: int = 8
    should_stop: Optional[Callable[[], bool]] = None
    user_agent: str = "Fenrir/1.1 (authorized owner scan)"
    started_at: float = field(default_factory=time.time)

    requests_made: int = 0
    requests_blocked: int = 0
    notes: List[str] = field(default_factory=list)

    def remaining_requests(self) -> int:
        return max(0, self.max_requests - self.requests_made)

    def remaining_time(self) -> float:
        return self.deadline_s - (time.time() - self.started_at)

    def expired(self) -> bool:
        return self.remaining_time() <= 1.0

    def stopped(self) -> bool:
        if self.should_stop is None:
            return False
        try:
            return bool(self.should_stop())
        except Exception:
            return False

    def may_scan(self, host: str) -> bool:
        """Re-ask the guard for every host we touch. Never assume."""
        if not host:
            return False
        try:
            return bool(self.authorize(host))
        except Exception:
            return False
