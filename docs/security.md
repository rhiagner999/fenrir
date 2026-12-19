# Security model

Fenrir scans other people's servers for a living. These are the rails that keep it on your own property.

## Allowlist

A scan can only start for a host in `targets.json`. A new host triggers one explicit confirmation — *"الهدف ده بتاعي، أو مصرّح لي باختباره"* — and only then is it added. Subdomains of an allowed host inherit permission.

## No internal network

Every target is resolved before the scan starts. If any address is private (`10/8`, `172.16/12`, `192.168/16`), loopback, link-local (`169.254/16`), reserved or multicast, the scan is refused with the reason.

## Rate limits

- minimum gap between scans (default 10s)
- maximum scans per hour (default 20)
- one scan at a time per target

All enforced server-side, not in the UI.

## No exploitation

- No brute force, no password spraying, no hash cracking.
- sqlmap runs at `--level 1 --risk 1` with boolean and error techniques only — no writes, no `--os-shell`.
- nuclei runs detection templates only: `intrusive`, `fuzz`, `dos`, `brute-force` and `headless` tags are excluded.
- Every HTTP finding is proven with exactly one extra request, then stops.

## Credentials

A login used for an authenticated scan exists only in that scan's memory. It is not written to the database, not included in the Markdown report, and masked out of share links. The UI says so before you type it.

## What leaves the machine

- the target itself (that's the scan)
- NVD / circl.lu queries for detected service versions
- crt.sh for subdomain discovery
- Gemini, only if you configured a key

Nothing else. No telemetry, no analytics, no accounts.

## Known limits

- It sees the outside only. A finding-free scan is not a clean bill of health.
- The allowlist is a guardrail against accidents, not a legal permission. Only scan what you are allowed to scan.
- A public deployment without `FENRIR_KEY` is an open scanner. Set the key.
