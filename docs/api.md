# HTTP API

All endpoints return JSON unless stated. Errors are `{"error": "<arabic message>"}` with a 4xx code.

If `FENRIR_KEY` is set, every request needs it: `?key=…`, `X-Fenrir-Key: …`, or `Authorization: Bearer …`.

## State

```
GET /api/state
```
```json
{"targets":[{"host":"example.com"}],"scans":[…],"ai":{"ai":false},
 "limits":{"min_seconds_between_scans":10,"max_scans_per_hour":20},
 "phases":[{"key":"web","label":"الاتصال والهيدرات"}]}
```

## Targets

```
POST   /api/targets          {"host":"example.com","note":"my site"}
DELETE /api/targets?host=example.com
```

Adding a target is what makes it scannable. Subdomains of an allowed host are allowed automatically.

## Scans

```
POST /api/scans
```
| Field | Type | Meaning |
|---|---|---|
| `kind` | string | `domain` (default), `server`, `apk`, `api`, `secrets`, `mail` |
| `target` | string | host, filename, or label |
| `profile` | string | `full` or `quick` |
| `spec` | object | per-kind inputs (see target-types.md) |
| `file_b64` | string | base64 APK or archive for `apk` / `secrets` |
| `auth` | object | optional login for `domain` |

Returns `{"ok":true,"id":"…","target":"…"}`.

```
GET  /api/scans/<id>          # snapshot
GET  /api/scans              # history
POST /api/scans/<id>/stop
GET  /api/scans/<id>/report.md
POST /api/scans/<id>/ask     {"question":"إيه أخطر حاجة؟"}
```

Snapshot shape:

```json
{"id":"…","target":"example.com","status":"done","percent":100,"score":70,
 "counts":{"critical":0,"high":3,"medium":2,"low":9,"info":2,"good":8},
 "findings":[{"severity":"high","title":"…","what":"…","why":"…","fix":"…",
              "tool":"checks","evidence":"…"}],
 "summary":"…","summary_source":"rules"}
```

## Live stream

```
GET /api/scans/<id>/stream      # text/event-stream
```

Event types: `line` (tool output), `phase` (start/done), `progress`, `finding`, `summary`, `done`, `failed`. A finished scan replays as a single `snapshot` event.

## Shares

```
POST /api/shares              {"scan_id":"…"}
GET  /r/<token>               # read-only HTML report, secrets masked
DELETE /api/shares?token=…    # revoke
```

## Schedules

```
POST   /api/schedules         {"target":"example.com","every_hours":24}
DELETE /api/schedules?target=example.com
POST   /api/tick              # heartbeat; requires FENRIR_TICK_TOKEN
```
