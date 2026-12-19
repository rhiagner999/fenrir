# Configuration

Everything is an environment variable. Nothing else to learn.

| Variable | Default | Meaning |
|---|---|---|
| `HOST` | `127.0.0.1` | interface to bind |
| `PORT` | `8000` | port |
| `FENRIR_KEY` | *(unset)* | access key; unset means no gate (local only) |
| `FENRIR_TICK_TOKEN` | *(unset)* | enables `/api/tick` for scheduled scans |
| `FENRIR_DEEP_REQUESTS` | `320` | request budget for the deep phase |
| `FENRIR_DEEP_SECONDS` | `210` | time budget for the deep phase |
| `FENRIR_VERBOSE` | *(unset)* | log every HTTP request to stdout |
| `GEMINI_API_KEY` | *(unset)* | free key from Google AI Studio |
| `GEMINI_MODEL` | `gemini-2.5-flash` | model name |
| `NMAP_BIN` | auto | path to nmap |
| `NMAP_DATADIR` | auto | nmap data directory |
| `NUCLEI_BIN` | auto | path to nuclei |
| `NUCLEI_TEMPLATES` | `~/fenrir-tools/tpl` | templates directory |

Backwards compatibility after the rename: `MIRSAD_KEY`, `MIRSAD_TICK_TOKEN`, `MIRSAD_DEEP_*`, `MIRSAD_VERBOSE` and the `X-Mirsad-Key` / `X-Mirsad-Tick` headers are all still read.

## Files

```
targets.json        the allowlist and rate limits
data/fenrir.db      scans, findings, shares, schedules (SQLite)
data/settings.json  optional: {"gemini_api_key": "…"}
```

`targets.json`:

```json
{
  "targets": [{"host": "example.com", "note": "my site"}],
  "limits": {"min_seconds_between_scans": 10, "max_scans_per_hour": 20}
}
```

## The analyst

Without a key, the summary is written by the built-in Arabic rules — hand-written per finding type, same voice, no network call. With `GEMINI_API_KEY`, the same findings are sent to Gemini for the summary paragraph; if the call fails, it silently falls back to the rules. The badge in the top-right of the app says which one is active.
