# Error table: one row per distinct problem

When an app throws an unhandled error or answers 500, `sphere-errors` records it in the app's own database, and Nova
messages the owner the first time the problem appears (and again if it returns after being resolved). No extra
service runs for this: it is one small table per app, written through the pool the app already has.

Code: `clients/sphere-errors.mjs`, `clients/sphere_errors.py`, `clients/rust/sphere_errors.rs`, vendored like
sphere-kit (`clients/consumers.json`). It is its own file rather than a part of sphere-kit, so an app that does not
use it gets no change. `clients/errors-vectors.json` holds the scrubbing cases all three must pass.

## Where the table lives, and who can read it

`sphere_errors` is a table in **each app's own database**, owned by the app's own role.

- The app needs no new credential, role, connection or network rule.
- An app cannot read another app's errors: its role has no privilege on the other databases' tables.
- Nova's role gets `SELECT` on this one table and `UPDATE` on its `resolved_ms` column, nothing else there. The helper
  grants it when it creates the table (the app owns it, so it may), and only if a role `nova` exists.
- The nightly dump covers it; the restore test uses `--no-acl`, so the grant does not matter there.
- An app without PostgreSQL (jobs) uses the same table in its own SQLite file, `errors.db`, separate from its data, so
  Nova never opens the app's own database.

One shared table was the other choice. It would have needed a role and a second pool per app, or insert-only grants
plus a security-definer function to hide other apps' rows: more memory and more to get wrong.

## The row

| Column | |
|---|---|
| `fingerprint` | primary key; hash of app + error type + top frames |
| `app`, `kind` | app name; error type, with its code when it has one (`error[23505]`) |
| `message` | scrubbed, at most 200 characters; empty for apps that keep no messages |
| `frames` | up to 5 frames, `file:function:line`, file name only |
| `route` | method and route template (`GET /api/leads/:id`), never the path that was asked for |
| `count` | times recorded (a floor: a flood past the rate limit is not counted) |
| `first_seen_ms`, `last_seen_ms` | |
| `first_build`, `last_build` | short commit |
| `trace_id` | of the latest one: `npm run requests -- --id <id>` finds the request |
| `resolved_ms` | set by Nova; null = open |
| `reopened_ms`, `reopens` | set when a resolved problem is seen again, which also clears `resolved_ms` |

**Fingerprint.** App, type, and the top 5 frames of the app's own code as `file:function`. Line numbers are left out,
so a deploy that only moves code does not make an old problem new. When the top function has no name the route is
added. With no frames (a Rust error answer), the place, the route and the scrubbed message stand in; an app that keeps no
messages uses only place and route. A Rust panic's place is `file:line` (release builds carry no symbols), so there a
moved line does count as new.

**Retention.** Rows not seen for 90 days are deleted, and at most the 500 most recently seen are kept (checked hourly
by the helper while it writes). A table already holding 1000 rows takes no new fingerprints.

## Privacy

Never passed to the helper, so never stored: bodies, cookies, headers (except the trace id, checked to be 32 hex digits), query
strings, addresses, who was signed in. The helper takes an error, a method, a route template and a `traceparent`.

Messages can quote anything, so they are scrubbed word by word: only the first line; everything in quotes; URLs, paths,
addresses with `@`, IPs, `name=value` values, what follows a label such as `password` or `user`, anything token-like; every number
becomes `N`. Routes are cut at `?`, and a segment that does not look like fixed route text becomes `:x`.

Limit: a bare name in plain prose ("Smith was not found") looks like any other word. So an app that holds people's data or
messages, or whose errors name what someone watches (crm, jobs, relays, NewsMap, anime), is set to `messages: false` and stores type, place and route only.

Nova's message names the app, the error type and the count. The rest is shown when asked for.

## Never harming the app

- `report()` only updates a map in memory. It never throws, waits, or touches the database.
- At most 50 distinct problems wait at a time and 60 reports a minute are looked at; the rest are dropped and counted.
- One writer, one statement at a time, through the app's pool, 10 s limit. Failure is silent: what waits is kept, and
  the next try comes after 5 s, doubling to 5 min.
- The helper's own failures are caught and never reported, so it cannot feed itself.
- A crash cannot wait for the database: with `spool` set, waiting rows go to a small file (scrubbed, like the table), which
  the next start reads and deletes. The crash itself happens as before.
- Without a store the helper does nothing.

## Nova

`app/error_watch.py` and `plugins/error_watch.py` in her repo. Every minute she reads the open rows of each app with a
short-lived connection. New and returned problems found in one look go into one message through the same outbox as
phone alerts, held over the same quiet hours. After a message the next waits at least 10 min, doubling to 60 while new
ones keep coming, and holds everything found meanwhile; it lists 5 and counts the rest. Asking her lists, shows and resolves problems.

## The gateway itself

`src/server.js` reports what its request and upgrade handlers catch, and what `survived()` logs. App name `auth`, no
messages; the route is only which part answered (`/portal`, `/api`, `/proxy`). Rows go through the store's own pool,
outside its write queue, so a sign-in never waits behind one. With the SQLite store nothing is recorded.

## Adding an app

1. Add the file to `clients/consumers.json` and sync.
2. Create the helper at start with the app's pool; pass `messages: false` if errors could quote people's data.
3. Report from the one place that turns an exception into a 500, with the route template. Not for 4xx, for a visitor who
   hung up, or for an upstream being away (502, 503).
4. Add the app to `APPS` in Nova's `app/error_watch.py`.
