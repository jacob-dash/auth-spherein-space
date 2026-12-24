# Data and wire conventions for spherein.space apps

One set of rules for how every app stores data and answers over HTTP. The shared code is `clients/sphere-kit.mjs`,
`clients/sphere_kit.py` and `clients/rust/sphere_kit.rs`, vendored into each app by `npm run clients:sync`
(listed in `clients/consumers.json`). Fix the canonical file, never a copy.

Existing apps follow these rules at their boundaries (health, saves, logs). Internal field names and error strings
that a page's own JavaScript already reads stay as they are. New code follows them fully.

## Storage: pick by size and shape

| What | Format | Why |
|---|---|---|
| Config people edit | JSON, pretty-printed (`writeJson(f, v, { pretty: true })`) | readable diffs |
| Small machine state (under ~256 KB, rewritten whole) | compact JSON through `writeJson` / `write_json` | no tooling needed, safe save |
| Large or often-changed state (many records, partial updates) | SQLite: WAL, `synchronous=NORMAL`, `busy_timeout`, schema steps tracked in `PRAGMA user_version` (`connect_sqlite` + `migrate` in Python) | a change writes kilobytes, not the whole file; no 30 MB `JSON.stringify` spike |
| Append-only events and logs | JSONL, one file per UTC day, gzipped once the day is over (`gzipOld`) | JSON lines compress 8-12x; `readLines` reads `.jsonl` and `.jsonl.gz` |
| Bulk binary (images, video, samples) | real binary: WebP/AVIF thumbnails, HEVC video, fixed-width records, blobs in SQLite; content-addressed when deduplication helps (DoujinVault `store/`) | never hex or base64 inside JSON |
| Secrets | their own file (`*.key`, `.env`, DPAPI), never inside a state file that is copied around | |

Every whole-file write goes through `writeAtomic` / `write_atomic`: a unique temp file, fsync, rename, retried while
Windows briefly holds the target. A plain `writeFileSync` / `open(..., "w")` / `fs::write` over a file that matters
can leave it empty or half-written after a crash or a kill.

Don't add a second format for the same record. When a format changes, read the old one once, write the new one, and
keep the old file renamed `*.before-<change>` (the weekly sweep archives those after 7 days).

## Timestamps

- **Stored:** integer milliseconds since the Unix epoch (`nowMs()`, `now_ms()`). Field names say the unit when it
  isn't obvious (`createdMs`, `created_ms`). Existing seconds fields stay seconds; don't mix units inside one record.
- **Over HTTP for people or other services:** ISO 8601 UTC with milliseconds (`iso(ms)` -> `2026-12-09T14:07:00.000Z`).

## HTTP

- **Health:** every app answers `GET /healthz` with `200 {"ok": true, ...}` or `503 {"ok": false, "problems": [...]}`,
  JSON, no sign-in, no secrets, no site names in public bodies. `health(ok, extra)` builds the body. Older paths
  (`/api/health`, plain-text `ok`) keep working as aliases.
- **Errors (new endpoints):** `{"error": {"code": "not_found", "message": "No such thing"}}` with a matching status
  (`sendError`, `error_body`). Existing endpoints whose pages read `error` as a string keep that shape.
- **Unhandled errors and 500s:** recorded once per distinct problem in the app's own database by `sphere-errors`
  (`docs/errors.md`); Nova messages the owner about a new one.
- **Request log lines:** `requestLine` / `request_line` builds them: method, route template, status, time and the
  gateway's trace id (`request GET /api/leads/:id 500 12ms trace_id=<32 hex>`), so `npm run requests -- --id <id>` and
  the app's own log lead to each other. Pass the `traceparent` header the gateway sends and the route's **template**.
  Never log the address asked for, a query, a body, a network address or who it was. The gateway already logs every
  request, so an app writes the line for failures (status 500 and up) and slow ones (over a second), not for all.
- **Bodies:** compact JSON, UTF-8, `Content-Length` set. Cloudflare brotli-compresses text at the edge, and manga,
  west and anime gzip their own pages, so don't add compression middleware in front of them.
- **Casing:** each language's own (camelCase in JS, snake_case in Python and Rust) inside an app. Shared files and
  APIs read by several apps (`sphere.config.json`, `/v1/*`) use camelCase.

## Where shared facts live

- **Sites, ports, health paths, owners:** `sphere.config.json` in this repo. Owner GitHub ids are
  `allowedGithubIds` there; apps read that one list (directly or through the assertion's `sub`) instead of another
  app's `.env`.
- **Cross-app reads of read-only data** (game stats, service status) go through the API on `127.0.0.1:8700`
  with a key, never another app's private files. Anything that restarts services (Nova's repair, NewsMap's watchdog)
  keeps its own direct checks so it can bring the gateway back.
