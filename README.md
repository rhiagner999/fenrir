# Fenrir · فينرير

**An Arabic-first security scanner that runs real tools and explains every finding in plain Arabic — what it is, why it matters, and exactly how to fix it.**

<p align="center">
  <img src="assets/hero.png" alt="Fenrir — فاحص أمني بالعربي" width="100%">
</p>

<p align="center">
  <a href="#install"><img alt="python" src="https://img.shields.io/badge/python-3.9%2B-0b0b0c?style=flat-square&logo=python&logoColor=white"></a>
  <a href="#license"><img alt="license" src="https://img.shields.io/badge/license-MIT-0b0b0c?style=flat-square"></a>
  <img alt="deps" src="https://img.shields.io/badge/dependencies-none-0b0b0c?style=flat-square">
  <img alt="lang" src="https://img.shields.io/badge/%D8%B9%D8%B1%D8%A8%D9%8A-RTL-0b0b0c?style=flat-square">
  <img alt="version" src="https://img.shields.io/badge/version-1.1-0b0b0c?style=flat-square">
</p>

<p align="center">
  <img src="screenshots/web-01-scan.png" width="24%" alt="home">
  <img src="screenshots/web-02-running.png" width="24%" alt="live scan">
  <img src="screenshots/web-03-findings.png" width="24%" alt="findings">
  <img src="screenshots/web-05-schedules.png" width="24%" alt="schedules">
</p>

Fenrir wraps nmap, nuclei, sqlmap and its own HTTP/TLS/DNS checks behind one Arabic interface. It runs on your machine, scans only the targets you add yourself, and never stores a password it used to log in.

---

## Why it exists

Most security tooling answers in English, in nmap's output format, to someone who already knows what `TLS 1.0 accepted` means. Fenrir answers in Arabic, in the words of the person who owns the site:

> **عالية: ترويسة CSP مش موجودة** — من غيرها أي سكربت يتحقن في الصفحة (XSS) بيشتغل بكل صلاحيات الصفحة، فيقدر يقرا الكوكيز ويسرق الحساب.
> **إزاي تصلّح:** ابدأ بسياسة `default-src 'self'; object-src 'none'`، وبعدها وسّعها للمصادر اللي بتستخدمها فعلاً.

Every finding carries four things: **إيه ده** (what it is), **الدليل** (the evidence from your own server), **ليه مهم** (why it matters), and **إزاي تصلّح** (how to fix it) — plus a ready-to-paste config block for Cloudflare, nginx, Apache or `next.config`.

---

## Six target types

| Type | What it actually does | Needs |
|---|---|---|
| **موقع (site)** | Headers, cookies, HTTPS redirect, TLS chain, DNS, 11 sensitive paths, nmap ports, nuclei templates, optional login and crawl behind it, JS secret analysis, subdomains, version CVEs, sqlmap injection checks, and a single-request proof per HTTP finding | nothing extra |
| **سيرفر / IP** | `nmap -sT -sV` per port, then CVE matching for every detected service version against the NVD API (circl.lu as fallback) | `nmap` |
| **تطبيق أندرويد (APK)** | Parses the binary `AndroidManifest.xml` itself (no aapt): package, version, dangerous permissions, network-security policy. Then scans dex/xml/js inside the package for hardcoded keys, JWTs, private keys and cleartext endpoints | nothing extra |
| **API** | Unauthenticated access per endpoint, BOLA/IDOR by replaying one identity's token against another's object, rate limiting by timed burst, API security headers | nothing extra |
| **تسريب أسرار** | Clones a repo or takes an archive, then scans every text file for provider keys, private keys, JWTs, passwords and `.env` files | `git` for repos |
| **بريد ونطاق** | SPF, DKIM selector probing, DMARC policy, forgotten subdomains from crt.sh, and ports that should never be public on a mail domain | `dig`, `nmap` |

Everything is optional except Python: if `nmap`, `nuclei`, `dig` or `git` are missing, the affected phase logs it and the scan finishes with the rest.

<p align="center">
  <img src="screenshots/kind-server.png" width="19%" alt="server">
  <img src="screenshots/kind-apk.png" width="19%" alt="apk">
  <img src="screenshots/kind-api.png" width="19%" alt="api">
  <img src="screenshots/kind-secrets.png" width="19%" alt="secrets">
  <img src="screenshots/kind-mail.png" width="19%" alt="mail">
</p>

---

## Install

```bash
git clone https://github.com/rhiagner999/fenrir.git
cd fenrir
python3 server.py          # http://127.0.0.1:8000
```

That is the whole install. **No pip, no node, no build step** — the server, the scanners, the store and the UI are Python standard library plus plain HTML/CSS/JS.

Optional tools, which unlock more phases:

```bash
sudo apt install -y nmap dnsutils git      # ports, DNS, repo cloning
```

`nuclei` (single binary, no root):

```bash
mkdir -p ~/fenrir-tools && cd ~/fenrir-tools
curl -L -o nuclei.zip https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_3.11.1_linux_amd64.zip
unzip -o nuclei.zip && chmod +x nuclei
curl -L -o tpl.zip https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip
unzip -q -o tpl.zip && mv nuclei-templates-main tpl
```

Fenrir looks for tools on `PATH`, then in `~/fenrir-tools/`. Override with `NMAP_BIN`, `NUCLEI_BIN`, `NUCLEI_TEMPLATES`, `NMAP_DATADIR`.

---

## Quick start

1. Open <http://127.0.0.1:8000>.
2. Pick a target type, fill the field, press the button.
3. Watch the live console: every line from nmap, nuclei and the HTTP checks appears as it happens.
4. Read the report: score out of 100, severity counts, the analyst's summary, then one card per finding.

### From the API instead

```bash
# a site
curl -s -X POST localhost:8000/api/scans -H 'Content-Type: application/json' \
  -d '{"target":"example.com","profile":"quick"}'

# a server, specific ports
curl -s -X POST localhost:8000/api/scans -H 'Content-Type: application/json' \
  -d '{"kind":"server","target":"example.com","spec":{"host":"example.com","ports":"22,80,443,3306"}}'

# an API with two identities
curl -s -X POST localhost:8000/api/scans -H 'Content-Type: application/json' \
  -d '{"kind":"api","target":"api.example.com",
       "spec":{"base":"https://api.example.com","endpoints":["/v1/me"],
               "token_a":"<user-a-token>","token_b":"<user-b-token>"}}'

# a repo
curl -s -X POST localhost:8000/api/scans -H 'Content-Type: application/json' \
  -d '{"kind":"secrets","target":"repo","spec":{"repo":"https://github.com/user/repo"}}'

# an APK (base64 in the body)
curl -s -X POST localhost:8000/api/scans -H 'Content-Type: application/json' \
  -d "{\"kind\":\"apk\",\"target\":\"app.apk\",\"file_b64\":\"$(base64 -w0 app.apk)\"}"

# a mail domain
curl -s -X POST localhost:8000/api/scans -H 'Content-Type: application/json' \
  -d '{"kind":"mail","target":"example.com","spec":{"host":"example.com"}}'
```

---

## API

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/state` | targets, recent scans, analyst status, limits |
| `POST` | `/api/targets` | add a target to the allowlist |
| `DELETE` | `/api/targets?host=` | remove one |
| `POST` | `/api/scans` | start a scan — `kind`, `target`, `spec`, `file_b64` |
| `GET` | `/api/scans/<id>` | snapshot: status, percent, score, findings, summary |
| `GET` | `/api/scans/<id>/stream` | live SSE stream of the scan |
| `POST` | `/api/scans/<id>/ask` | ask the analyst a question about the report |
| `POST` | `/api/scans/<id>/stop` | stop a running scan |
| `GET` | `/api/scans/<id>/report.md` | the report as Markdown |
| `GET` | `/api/scans` | scan history |
| `POST` | `/api/shares` | create a read-only share link |
| `GET` | `/r/<token>` | the shared report (secrets masked) |
| `POST` | `/api/schedules` | periodic re-scan of a target |
| `POST` | `/api/tick` | heartbeat that fires due schedules |

---

## Configuration

All configuration is environment variables — no config file to learn.

| Variable | Default | Meaning |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8000` | where the server listens |
| `FENRIR_KEY` | *(unset)* | if set, every request needs this key (`?key=`, `X-Fenrir-Key`, or `Authorization: Bearer`) |
| `FENRIR_TICK_TOKEN` | *(unset)* | enables the `/api/tick` heartbeat for scheduled scans |
| `FENRIR_DEEP_REQUESTS` | `320` | max requests the deep phase may send |
| `FENRIR_DEEP_SECONDS` | `210` | time budget for the deep phase |
| `GEMINI_API_KEY` | *(unset)* | free key from Google AI Studio; without it the analyst uses the built-in Arabic rules |
| `GEMINI_MODEL` | `gemini-2.5-flash` | model name |
| `NMAP_BIN` / `NUCLEI_BIN` / `NUCLEI_TEMPLATES` / `NMAP_DATADIR` | auto | tool locations |

The old `MIRSAD_*` names and the `X-Mirsad-Key` header still work, so an existing deployment keeps running after the rename.

Targets live in `targets.json`; scans and findings live in SQLite under `data/`.

---

## Security model

Fenrir is built to be pointed at your own things, and it enforces that:

- **Allowlist only.** Nothing is scanned unless it is in `targets.json`. A new host triggers a single confirmation ("الهدف ده بتاعي أو مصرّح لي باختباره") and only then joins the list.
- **No internal network.** Any hostname resolving to a private, loopback, link-local or reserved address is refused.
- **Rate limited.** A minimum gap between scans and a cap per hour, enforced server-side.
- **No exploitation.** No brute force, no sqlmap writes, no file uploads. Injection checks run at `level 1, risk 1` with boolean/error only. Every HTTP finding is proven with exactly one extra request.
- **Credentials stay in memory.** A login used for an authenticated scan lives in the scan's memory, is never written to disk, and is masked out of reports and share links.
- **Local by default.** Binds `127.0.0.1`. If you expose it, set `FENRIR_KEY` — the key gate is what protects it.

---

## How it works

```
target ──▶ guard (allowlist, private-IP check, rate limit)
        ──▶ engine phase runner
              ├─ web / tls / dns / paths   (built-in checks)
              ├─ nmap · nuclei · sqlmap    (external tools, streamed)
              └─ targets/<kind>.py         (server · apk · api · secrets · mail)
        ──▶ findings normalized: {severity, title, what, why, fix, evidence}
        ──▶ analyst (Gemini or local Arabic rules)
        ──▶ score + report + SSE stream + SQLite history
```

Every phase emits events as it runs, which is what the browser renders — the console is the real tool output, not a replayed log.

---

## Documentation

| | |
|---|---|
| [Install and run](docs/install.md) | requirements, optional tools, deployment, the key gate |
| [Target types](docs/target-types.md) | the six kinds, with a request example for each |
| [API](docs/api.md) | every endpoint, the SSE stream, snapshots, shares, schedules |
| [Configuration](docs/configuration.md) | env vars, files, the analyst |
| [Security model](docs/security.md) | allowlist, rate limits, what is never done, what leaves the machine |
| [Troubleshooting](docs/troubleshooting.md) | the errors you will actually hit |

---

## Roadmap

- [x] Arabic-first UI, RTL, mobile and desktop
- [x] Live streaming of every tool line
- [x] Score, severity counts, share links, scheduled re-scans
- [x] Six target types: site, server, APK, API, secrets, mail
- [x] Mono Fenrir identity, splash, icon
- [ ] PDF export alongside Markdown
- [ ] Signed Android build of the scanner
- [ ] Team mode: several users, per-user allowlists

---

## License

MIT — see [LICENSE](LICENSE).

---

<div dir="rtl">

## بالعربي

**فينرير** فاحص أمني بالعربي، بيشغّل أدوات حقيقية (nmap، nuclei، sqlmap وفحوصات داخلية) وبيشرح كل نتيجة بالعربي: إيه هي، ليه مهمة، وإزاي تتصلّح — ومعاها الإعداد الجاهز اللي تنسخه وتحطه في السيرفر.

**ستة أنواع من الأهداف:** موقع، سيرفر أو IP، تطبيق أندرويد (APK)، API، تسريب أسرار، وبريد ونطاق.

**التشغيل:**

```bash
git clone https://github.com/rhiagner999/fenrir.git && cd fenrir
python3 server.py      # http://127.0.0.1:8000
```

مفيش أي مكتبات تتنزّل: بايثون بس. و`nmap` و`nuclei` و`dig` و`git` اختيارية — لو مش موجودة الفحص بيكمل من غيرها.

**الأمان:** مفيش فحص لأي هدف مش مضافه بنفسك، مفيش عناوين داخلية، مفيش استغلال ثغرات ولا تخمين باسورد، وفيه حد لعدد الفحوصات في الساعة. البيانات اللي بتستخدمها للدخول على موقع بتفضل في ذاكرة الفحص بس.

**المحلل:** بيكتب ملخّص عربي بالذكاء الاصطناعي لو حطيت مفتاح Gemini مجاني، ولو مش موجود بيكتب نفس الملخّص بقواعد عربية مكتوبة بإيد.

</div>
