# Troubleshooting

**The server starts but the page is blank.**
Check `python3 server.py` printed a port and open that exact URL. If you set `FENRIR_KEY`, the URL needs `?key=`.

**"الموقع مش في قايمة أهدافك"**
By design. Add it from the home screen — tick the ownership box once — or add it to `targets.json`.

**"استنى 10 ثانية بين كل فحص والتاني"**
The rate limiter. Wait, or lower `min_seconds_between_scans` in `targets.json`.

**The nmap phase says version detection is not available.**
Your nmap is a static build without the NSE library (`could not locate nse_main.lua`). Ports still work; CVE matching needs `apt install nmap`.

**The nuclei phase is skipped.**
Either the binary or the templates are missing. Check `~/fenrir-tools/nuclei` and `~/fenrir-tools/tpl`, or set `NUCLEI_BIN` and `NUCLEI_TEMPLATES`.

**A scan hangs on a slow target.**
Phases have their own timeouts, but a very slow host can stretch the whole scan. Use the quick profile, or stop it — the findings collected so far are kept.

**crt.sh times out.**
It is a free public service and it is often slow. The mail scan continues without the subdomain part; run it again later.

**The summary says "Gemini مش راد".**
The key is missing, wrong, or the quota is spent. The rule-based summary is used instead — same content, no AI.

**A repo scan says it could not clone.**
Private repos need credentials on the machine running Fenrir. Upload a zip instead.

**The score looks harsh on a site with many small issues.**
The score is a weighted average across areas, not a flat subtraction: a site strong on TLS but weak on headers lands mid-range instead of at zero.

**Old deployment stopped working after upgrading.**
It shouldn't — `X-Mirsad-Key`, `MIRSAD_KEY` and `data/mirsad.db` are all still read. If something else broke, the change is in the log.
