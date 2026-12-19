"""Runs the stage-2 checks in order, inside one shared scope and budget."""

from __future__ import annotations

from typing import Callable, Dict, List, Optional, Tuple

from . import auth as auth_mod
from . import proof
from .checks import crawl as crawl_check
from .checks import jsanalyze as js_check
from .checks import subdomains as sub_check
from .checks import cve as cve_check
from .checks import exposure as exposure_check
from .checks import extra as extra_check
from .checks import injection as injection_check
from .checks import services as services_check
from .model import Finding, Scope
from .webclient import BudgetExhausted, Client, OutOfScope


class DeepScan:
    def __init__(self, scope: Scope, client: Client, log: Optional[Callable] = None):
        self.scope = scope
        self.client = client
        self.log = log or (lambda *a, **k: None)
        self.findings: List[Finding] = []
        self.services: List[services_check.Service] = []
        self.open_ports: List[int] = []
        self.param_urls: List[str] = []
        self.pages: List[dict] = []
        self.js_files: List[str] = []
        self.auth_result: Dict[str, object] = {"mode": "none", "ok": False, "cookies": 0}

    def _safe(self, fn, *args, **kw):
        try:
            return fn(*args, **kw)
        except (BudgetExhausted, OutOfScope):
            self.log("stage2", "الفحص وقف: الميزانية أو الوقت خلص")
            return []
        except Exception as exc:
            self.log("stage2", "فحص فرعي فشل: %s: %s" % (type(exc).__name__, exc))
            return []

    # ---------------------------------------------------------------- session
    def session(self, spec) -> dict:
        if spec is None:
            return self.auth_result
        self.auth_result = auth_mod.apply(self.client, self.scope, spec, self.log) or {}
        return self.auth_result

    # ------------------------------------------------------------------ crawl
    def crawl(self, spec=None) -> List[Finding]:
        seeds = []
        landing = (self.auth_result or {}).get("landing") or ""
        if landing:
            seeds.append(landing)
        result = self._safe(crawl_check.run, self.scope, self.client, 15, self.log,
                            seeds) or {}
        if not isinstance(result, dict):
            result = {}
        self.pages = result.get("pages") or []
        self.js_files = result.get("js") or []
        for u in (result.get("params") or []):
            if u not in self.param_urls:
                self.param_urls.append(u)
        found = crawl_check.findings(self.scope, result, self.auth_result or {})
        if spec is not None:
            found = [auth_mod.redact_finding(f, spec) for f in found]
        self.findings.extend(found)
        return found

    # ----------------------------------------------------------- subdomains
    def subdomains(self, domain: str) -> List[Finding]:
        found = self._safe(sub_check.run, self.scope, self.client, domain, self.log) or []
        self.findings.extend(found)
        return found

    # ------------------------------------------------------------ javascript
    def javascript(self) -> List[Finding]:
        found = self._safe(js_check.run, self.scope, self.client, self.js_files,
                           self.log) or []
        self.findings.extend(found)
        return found

    # ------------------------------------------------------------------ web
    def web(self) -> List[Finding]:
        found: List[Finding] = []
        found.extend(self._safe(exposure_check.run, self.scope, self.client))
        self.param_urls = self._safe(injection_check.discover_param_urls,
                                     self.scope, self.client) or []
        found.extend(self._safe(extra_check.run, self.scope, self.client, self.param_urls))
        self.findings.extend(found)
        return found

    # ------------------------------------------------------------- services
    def services_phase(self, known_ports: List[int], nmap_bin: str,
                       datadir: str) -> List[Finding]:
        res = self._safe(services_check.run, self.scope, self.scope.host,
                         known_ports, nmap_bin, datadir, self.log)
        if isinstance(res, tuple) and len(res) == 3:
            found, services, ports = res
        else:
            found, services, ports = [], [], known_ports
        self.services = services
        self.open_ports = ports
        self.findings.extend(found)
        return found

    # ------------------------------------------------------------------ cve
    def cve_phase(self, nuclei_bin: str, templates: str) -> List[Finding]:
        found = self._safe(cve_check.run, self.scope, self.scope.host,
                           nuclei_bin, templates, 75, self.log, self.services)
        self.findings.extend(found)
        return found

    # ------------------------------------------------------------- injection
    def inject_phase(self, sqlmap_bin: str) -> List[Finding]:
        found = self._safe(injection_check.run, self.scope, self.client,
                           sqlmap_bin, 2, self.log)
        self.findings.extend(found)
        return found

    # ----------------------------------------------------------------- proof
    def proof_phase(self) -> int:
        return proof.verify(self.findings, self.scope, self.client) or 0
