import os
import sys
import time

ROOT = "/downloads/mirsad/mirsad"
sys.path.insert(0, ROOT)
os.environ.setdefault("NUCLEI_BIN", "/tmp/mt/nuclei")
os.environ.setdefault("NUCLEI_TEMPLATES", os.path.expanduser("~/nuclei-templates"))
os.environ.setdefault("SQLMAP_BIN", os.path.expanduser("~/.local/bin/sqlmap"))

import guard  # noqa: E402
from stage2.model import Scope  # noqa: E402
from stage2.webclient import Client  # noqa: E402
from stage2.runner import DeepScan  # noqa: E402

g = guard.Guard(os.path.join(ROOT, "targets.json"))
host = sys.argv[1] if len(sys.argv) > 1 else "rafiq-nursing.com"
g.authorize(host)


def auth(h):
    try:
        g.authorize(h)
        return True
    except Exception:
        return False


sc = Scope(host=host, base_url="https://" + host, authorize=auth, deadline_s=200)
cl = Client(sc, on_request=lambda l: None)
d = DeepScan(sc, cl, log=lambda t, x: print("[%s] %s" % (t, x), flush=True))
t0 = time.time()
d.web()
print("web findings:", len(d.findings), "param urls:", d.param_urls, flush=True)
d.services_phase([], os.environ.get("NMAP_BIN", ""), "/usr/share/nmap")
print("services:", [(s.port, s.product, s.version) for s in d.services],
      "ports:", d.open_ports, flush=True)
d.cve_phase(os.environ["NUCLEI_BIN"], os.environ["NUCLEI_TEMPLATES"])
d.inject_phase(os.environ["SQLMAP_BIN"])
n = d.proof_phase()
print("verified:", n, "requests:", sc.requests_made, "time: %.1fs" % (time.time() - t0), flush=True)
for f in d.findings:
    print("[%s] %s | %s" % (f.severity, f.title_ar,
                           (f.evidence or "").replace("\n", " | ")[:150]), flush=True)
