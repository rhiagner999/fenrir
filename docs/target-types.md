# Target types

Every scan starts with a `kind`. The default is `domain`, which is the full site scan. The other five live in `targets/`.

## domain — موقع

```bash
curl -s -X POST localhost:8000/api/scans -H 'Content-Type: application/json' \
  -d '{"target":"example.com","profile":"full"}'
```

Phases: headers, cookies, HTTPS redirect, TLS chain and protocol versions, DNS records, 11 sensitive paths, nmap ports, nuclei templates, optional authenticated crawl, subdomain enumeration, JavaScript secret analysis, service versions, version CVEs, sqlmap injection, and a single-request proof for every HTTP finding.

`profile: "quick"` runs the first six phases only.

Optional authenticated scan:

```json
{"target":"example.com","auth":{"mode":"cookie","cookie":"session=abc123"}}
{"target":"example.com","auth":{"mode":"form","login_url":"/login","username":"me","password":"..."}}
```

One login attempt, credentials in memory only, never in the report.

## server — سيرفر / IP

```json
{"kind":"server","target":"example.com","spec":{"host":"example.com","ports":"22,80,443,3306"}}
```

Runs `nmap -sT -sV`, then matches each detected product/version against the NVD API (circl.lu as fallback) and reports CVEs with their CVSS score.

If the local nmap cannot do version detection (a static build without the NSE library), the scanner falls back to a plain port scan and adds an info finding explaining that versions were not available — it does not fail.

## apk — تطبيق أندرويد

```json
{"kind":"apk","target":"app.apk","file_b64":"<base64 of the apk>"}
```

Parses the binary `AndroidManifest.xml` directly: package name, version, dangerous permissions, and whether a network security config exists. Then walks `classes.dex`, assets and XML inside the package for:

- provider keys (Google, AWS, Stripe, Slack, GitHub)
- private keys and JWTs
- hardcoded passwords
- cleartext `http://` endpoints

The file is written to a temp path for the duration of the scan and removed after.

## api — API

```json
{"kind":"api","target":"api.example.com",
 "spec":{"base":"https://api.example.com","endpoints":["/v1/me","/v1/orders"],
         "token_a":"<user a>","token_b":"<user b>"}}
```

Three real checks:

1. **Auth enforcement** — each endpoint without a token. A 2xx with a body is a critical finding.
2. **BOLA / IDOR** — with `token_a`, takes the object IDs in the response and asks for the neighbouring IDs with the same token. A 200 with different content means one user can read another's object.
3. **Rate limiting** — 15 rapid requests; if none return 429, that's a finding.

Plus HSTS and `X-Content-Type-Options` on the API responses.

## secrets — تسريب أسرار

```json
{"kind":"secrets","target":"repo","spec":{"repo":"https://github.com/user/repo"}}
```

or upload an archive with `file_b64`. Skips binaries, `node_modules`, `.git`, `dist` and `build`. Flags provider keys, private keys, JWTs, password assignments and `.env`-style files, each with the file and line number.

If the repo is private, `git clone` needs credentials — the scanner reports that it could not clone instead of guessing.

## mail — بريد ونطاق

```json
{"kind":"mail","target":"example.com","spec":{"host":"example.com"}}
```

- **SPF** — missing, `~all` (soft), or `+all` (critical).
- **DKIM** — probes 11 common selectors.
- **DMARC** — missing, or `p=none` (monitor only).
- **Forgotten subdomains** — from crt.sh; names that no longer resolve are flagged as takeover candidates.
- **Ports that should not be public** on a mail domain — SMTP, IMAP, POP3, 445, 3306, 5432, 6379, 3389.

> A domain that does not send mail at all will legitimately report "no SPF / no DMARC". That is the correct result, not a bug — publishing SPF there is still good practice.
