<img src="assets/logo-192.png" width="64" height="64" alt="">

# auth.spherein.space

One sign-in for every `*.spherein.space` site: **GitHub + YubiKey** (WebAuthn), or the
YubiKey alone with its PIN. Each site's own "Sign in with GitHub" keeps working too.

```
browser ──► Cloudflare ──► cloudflared ──► sphere-auth (127.0.0.1:8700) ──► the site's own port
                                              │  auth.spherein.space = portal
                                              └─ signed in? add X-Sphere-Auth (signed, 60 s, per host)
```

It is written for one person's set of self-hosted apps on one Windows PC behind a
Cloudflare Tunnel, but nothing in it is specific to that domain: copy
`sphere.config.example.json` to `sphere.config.json` and fill in your own.

## How it works

- The tunnel sends every site hostname to the gateway; the gateway proxies each to the
  site's local port (`sphere.config.json`), HTTP and websockets, keeping the `Host` header.
- **Portal session** (`__Secure-sphere`, cookie on `.spherein.space`, 14 days). The gateway
  strips it before anything reaches a site, and strips any `X-Sphere-Auth` a visitor sends.
- **Signed in at the portal** → every proxied request carries `X-Sphere-Auth`
  (`src/assertion.js`), which the site verifies and treats as signed in. The verifiers
  (`clients/sphere_auth.py`, `clients/sphere-auth.mjs`, `clients/rust/sphere_auth.rs`; v2 only,
  host pinned, 120 s lifetime cap, `amr` required) are the single source: each site keeps a
  vendored copy, listed in `clients/consumers.json`. Edit only the file in `clients/`, then
  `npm run clients:sync`; `npm run clients:check` (also part of `npm test`) fails when a copy
  drifts. `npm run clients:test` tests the JS, Python and Rust versions.
  - `v2` (per site, `"assertion": "v2"`): Ed25519. The gateway makes a fresh key pair on
    every start, keeps the private half in memory only, and writes the public half to
    `%LOCALAPPDATA%\sphere-auth\signing.pub`, which the verifiers read on every check. A site
    that leaks its files can't forge anything.
  - `v1` (the default, for sites not yet updated): HMAC with `shared.key`, which every v1 site
    holds, so one leaking site can mint for all of them. Move sites to v2, and once none is
    left on v1 the gateway stops making the key: delete `shared.key`. Test v1 with
    `node scripts/mint.mjs <host>`.
  - Each assertion names the host it was made for. By default the verifiers compare that
    to the request's `Host` header; pin the site's own name instead with
    `identity(token, null, { expectHost: 'west.spherein.space' })` /
    `identity(token, None, expect_host="west.spherein.space")` (a list is allowed), so the
    header is never trusted.
- **Not signed in** → the portal's sign-in page, on every site. `enforce` sites send any
  page visit there (API calls get a 401). The `login` paths a site lists (its own `/login`,
  `/auth/github`, ...) are sent there too, so even an `sso` site signs in at the portal.
  With a portal session those paths pass through, so a site that doesn't trust the header
  yet can still finish its own sign-in.

Per-site settings:

| Key | |
| --- | --- |
| `mode` | `enforce` (no portal session, no site, except the `open` paths; the home-screen manifest, `/favicon.ico` and `/robots.txt` are always open), `sso` (open to anyone; signed-in visitors get the header), `public` (no header, no wall) |
| `open` | exact paths that skip the wall (icons, a manifest) |
| `openFile` | a JSON file `{"open": [...]}` outside the repo for secret open paths (a tunnel client's websocket path); `%VARS%` expand, re-read when it changes |
| `login` | the site's own sign-in paths, sent to the portal while signed out |
| `guests` | `true` to allow guest links (off by default: never on an admin panel) |
| `assertion` | `v1` (default) or `v2` |
| `hidden` | left off the portal's app list |

## Signing in

1. **Security key**: discoverable credential, PIN required. One touch.
2. **GitHub, then the security key**. GitHub on its own only works until the first key is
   registered; after that it is never enough on its own.
3. **Another device**, for a TV or phone that can't use the key: "Sign in with another
   device" shows a code (valid 10 min). On a browser signed in with a key, open
   `auth.spherein.space/link` (or "Sign in a device" in the portal), enter it and approve.
   Only the browser that asked for the code can pick up the session. A session made this
   way lasts `deviceSessionDays` (default 7) and can't approve other devices, add, rename
   or remove keys, or sign other browsers out. Type the code yourself: `/link` never takes
   it from the address, so nobody can send you a ready-to-approve link.

Adding or removing keys needs a session that used a key. The last key can't be removed
(that would quietly let GitHub alone sign in again): add the replacement first. Register at
least two keys (a spare YubiKey, or a phone passkey) so losing one doesn't lock you out.

**Enrolment without GitHub:** `npm run enroll` on the PC prints a one-time link (15 min)
that signs you in for an hour, just long enough to register a key. It is also the way back
in if every key is lost.

## Guest links

To let someone use one app (one with `"guests": true`) without an account: right-click it in the portal (or
**Guest links → New link**), pick how long it works (1 hour to 30 days) and copy the link,
`https://<site>/.sphere/pass/<token>`. Opening it leaves a host-only `__Host-sphere-pass`
cookie on that site, so it lets them into that site and nothing else: no portal, no other
app. **Turn off** in the portal stops it on their next request. The link works on any number
of devices until then, and is shown only once (only its hash is stored).

Sites only trust your GitHub id, so the assertion carries your id as `sub`, with
`login: "guest"` and `amr: ["guest"]`. The verifiers in `clients/` turn guests away unless the
site asks for them (`identity(token, host, { guests: true })` / `guests=True`), and a site
that does must keep them out of settings and anything else only you should do. Making or
turning off links needs a key-made session, like approving devices.

A link can cover several apps: tick more than one. It then opens on the portal,
`https://auth.<domain>/pass/<token>`, a page with one button per app; each button is that
app's own `/.sphere/pass/<token>`, so each app still gets its own host-only cookie.

## People

**People → Add person** gives someone a lasting sign-in of their own for the apps you pick
(again only `"guests": true` ones), until you remove them or until an end date (1 week to
1 year). You get a one-time invite link, `https://auth.<domain>/invite/<token>`, valid 7 days;
opening it makes a passkey on their device (phone, laptop, password manager or security key).
From then on they sign in on the normal sign-in page ("Sign in with passkey or key"). A new
invite link (to add a passkey on another device) replaces any unused one.

To the sites a person is a guest: the same assertion a guest link gives (`sub` = your id,
`login: "guest"`), with `amr: ["guest", "member"]`, so every site that already limits guests
limits them the same way and nothing on a site needs to change. Their session and passkeys use
the user id `m:<id>`, which no owner check accepts: the portal shows them only a page with
their apps and a sign-out button. An app outside their set shows "Your access doesn't include
…" instead of sending them to sign in again. Removing someone (or their end date passing)
stops their passkeys and sessions on the next request. Managing people needs a key-made session.

## API (`api.<domain>`)

With `"apiHost"` in the config, the gateway answers that host itself (no extra process,
`src/api.js`): a read-only API for stats and web tools, with a reference page at `/` (an
interactive client, styled like the status page) and the OpenAPI 3.1 document at
`/openapi.json` (import it into any OpenAPI tool). Those two answer without a key and name no
site. Everything under `/v1` needs an API key: **API keys → New key** in the portal (key-made
session), pick scopes and an end date, copy it once (only its hash is stored, plus its last
four characters to tell keys apart). Send it as `Authorization: Bearer sph_...` or
`X-API-Key`; a key in the URL is refused.

| Scope | Endpoints |
|---|---|
| `health` | `/v1/status`, `/v1/overview`, `/v1/services`, `/v1/services/{id}`: up/down, response time, uptime (checked every minute, 24 h kept in memory) |
| `traffic` | `/v1/traffic?since=1h&step=5m&service=`: requests, status classes, failures, p50/p95/p99, per service and over time (5-minute buckets for 24 h, fed live from the request log and read back from it after a restart) |
| `web` | `/v1/web/read` (title, meta, headings, readable text, links), `/v1/web/check` (status, redirects, TLS certificate, security headers), `/v1/web/dns` |

`/v1/me` works with any scope. Limits: 120 requests a minute per key, 30 of them for web tools
(`RateLimit-*` headers); 20 wrong keys from one address lock it out of key checks for 10 minutes.
Answers never contain upstream addresses or ports, file paths, visitor IPs, user ids or request
paths; services are named by the first label of their public host name. The web tools resolve
every hop (redirects too) and refuse private, loopback, link-local and reserved addresses and
LAN-only names, then connect to exactly the checked address; only ports 80, 443, 8080 and 8443,
10 s and 2 MB per fetch. DNS goes to public resolvers, never the PC's own.

## What the gateway enforces on the way through

- A GET, HEAD or OPTIONS (or websocket upgrade) that says it has a body (`Content-Length`
  other than 0, or `Transfer-Encoding`) gets a 400 and never reaches the site: servers that
  don't read GET bodies would take that body for a second, unchecked request. Those methods
  are always forwarded without a body.
- Requests must use a plain `/path` target; for `enforce` sites without a session, `open`
  paths match only exactly (no dot segments, encoded `.`/`/`/`\`, or `//`).
- Visitor-sent `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Sphere-*` and any header with
  `_` in its name are dropped; the gateway sets `X-Forwarded-Host`/`-Proto`/`-For` itself.
- A site's `Set-Cookie` for the portal's cookies is dropped, and every site answer gets
  HSTS if it has none.
- Answers behind the wall (and anything an `sso` site sends a signed-in visitor) get
  `CDN-Cache-Control: no-store` and lose `public`, so Cloudflare can't hand them to the next
  visitor. Open paths and `public` sites keep the site's own caching.
- A POST/PUT/DELETE or websocket whose `Origin` is not the site itself (a sibling subdomain
  included) goes through without your identity, so an `enforce` site answers 401. Every site
  shares the portal cookie, so this keeps one site's script-injection bug from acting as you
  on the others. Requests with no `Origin` (scripts, tunnel and TV clients) are unaffected.
- If several cookies carry the session's name (another subdomain can plant one for a
  narrower path), each is tried, so a planted one can't sign you out.
- Sign-in starts are rate limited per address, IPv6 per /64 (30 per 10 min; device codes 10
  per 10 min, 3 waiting at once), and a site that hasn't started answering in 95 s gets a 504.

## Request log and tracing

Every request (and websocket, logged when it closes) becomes one JSON line in
`requests/YYYY-MM-DD.jsonl` in the data folder, with OpenTelemetry field names: time,
duration, trace and span id, host, method, path, status, bytes, client address and country,
`Cf-Ray`, a short device label, the gateway's decision (`sphere.outcome`: proxy, wall,
redirect, portal, guest_link, refused, unknown_host), who it was for (`sphere.auth`), the
site's time to first byte, and an `error.type` (`ECONNREFUSED`, `ETIMEDOUT`, `client_abort`).

- Never written: query strings, cookies, `Authorization`, bodies, full user agents.
  Token-shaped path segments become `:token`, guest-link tokens and a site's `openFile`
  paths are hidden, and an unknown `Host` is logged as `unknown`.
- Every request starts a new [W3C trace](https://www.w3.org/TR/trace-context/). The
  visitor's `traceparent`, `tracestate`, `baggage` and `X-Request-Id` are dropped (the
  gateway is the trust boundary); the site gets a fresh `traceparent`, and the answer
  carries its trace id as `X-Request-Id` (replacing any the site set), error pages included.
- Kept 7 days. `"requestLog": { "days": 14 }` changes that (1-90); `"enabled": false` turns
  the log off (trace headers stay).

```
npm run requests                         # per-site summary, last hour (--since 15m|6h|2d, --host)
npm run requests -- --errors 20          # latest failing requests
npm run requests -- --slow 20            # slowest requests
npm run requests -- --id <X-Request-Id>  # one request
```

Add `--json` for machine-readable output.

## Running it

| | |
| --- | --- |
| Service | scheduled task **SphereAuth** (`scripts/install-task.ps1`, hidden via `scripts/sphere-auth-hidden.vbs`) |
| Config | `sphere.config.json` (not in git; start from `sphere.config.example.json`, or point `SPHERE_AUTH_CONFIG` elsewhere) |
| Data | `%LOCALAPPDATA%\sphere-auth\` (`SPHERE_AUTH_DATA` overrides): `github.json`, `shared.key`, `signing.pub`, `state.db` (the records: keys, sessions, guest links, people, API keys), `gateway.log`, `requests/`, `ingress-backup.json` |
| GitHub app | OAuth app with callback `https://<authHost>/auth/github/callback`; save `{"client_id","client_secret"}` as `github.json` |
| Allowed accounts | `allowedGithubIds` in `sphere.config.json` (numeric ids, not logins) |

```
npm run tunnel:status     # what each hostname points at, and what it answers
npm run tunnel:cutover    # back up the ingress, route the sites through the gateway (auto-rollback if anything gets worse)
npm run tunnel:rollback   # put the tunnel back exactly as it was
npm test
```

Cloudflare credentials come from `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`,
`CLOUDFLARE_ZONE_ID` and `CLOUDFLARE_TUNNEL_ID`, or from a JSON file named by
`CLOUDFLARE_CONFIG` (`cloudflare_key_file`, `cloudflare_account_id`, `cloudflare_zone_id`,
`cloudflare_tunnel_id`).

## What it keeps, and running more than one

The gateway answers every lookup from memory and writes each change as one row, so a sign-in
costs one small write however many sessions there are.

| | One instance (this PC) | Several instances (a server) |
| --- | --- | --- |
| Records that last: security keys, sessions (hashes only), guest links, people, invites, API keys | `state.db` in the data folder (SQLite, WAL, `synchronous = FULL`) | PostgreSQL, set with `SPHERE_AUTH_DATABASE_URL`: every instance writes through and hears the others' changes (`LISTEN`/`NOTIFY`), so a sign-out on one ends the session on all within milliseconds |
| What lasts minutes: sign-in flows, device codes, every rate-limit counter | the process's memory | Redis, set with `SPHERE_AUTH_REDIS_URL` (`SPHERE_AUTH_REDIS_PREFIX` to share one Redis between setups) |
| The v2 signing key | made fresh on every start, never written down | `SPHERE_AUTH_SIGNING_KEY_FILE`: one Ed25519 private key (PEM) every instance loads, so the sites verify all of them with one public key |

- Any of those three may also be given as `NAME_FILE`, a file holding the value (how containers mount secrets).
- `SPHERE_AUTH_BIND` changes the listen address from `127.0.0.1` (a container needs `0.0.0.0`). Whatever can
  reach the port is trusted to say who the visitor is (`CF-Connecting-IP`), so only the tunnel may reach it.
- A challenge, an OAuth state and an approved device code are each taken from the store in one step, so a
  replayed answer gets nothing on whichever instance it lands.
- If Redis is away, sign-in answers 503 (nothing half-made) and rate limits are counted by each instance on
  its own until it is back. If PostgreSQL is away, sessions already known keep working, a new sign-in
  answers 503, and a sign-out is queued and applied when it returns.
- Still per instance: the request log files and the API's traffic numbers, requests open at once per
  address, the site health and icon caches, and `enroll.json` (run `npm run enroll` where the data folder is).
- `state.db` needs `node:sqlite`: Node 22.13 or newer, or 22.5 to 22.12 started with `--experimental-sqlite`
  (`npm start`, the scheduled task and `npm test` pass it). A `state.json` from before is imported once
  into an empty `state.db` and renamed `state.before-sqlite.json`.
- `npm run state -- counts | export <file> | import <file> [--merge]` looks at the records and moves them
  (PC to server: `export` here, `import` there with `SPHERE_AUTH_DATABASE_URL` set).
- `npm test` also runs the PostgreSQL, Redis and two-instance tests when `SPHERE_TEST_DATABASE_URL` and
  `SPHERE_TEST_REDIS_URL` name throwaway servers; without them those tests are skipped.
- `Dockerfile` builds the gateway for a server. The compose file, secrets layout and runbook are kept
  outside this repo (`sphere-server` next to it).

## Adding a site

```
npm run add-site -- <name> <port> [options]            # print what each step would do
npm run add-site -- <name> <port> [options] --apply    # do it
npm run tunnel-add -- <host> [--dry-run]               # only the tunnel rule + DNS record
```

`scripts/add-site.mjs` runs the deploy steps in order and skips each one that is already
done, so a run that stopped halfway can simply be repeated:

1. refuses a port that is listening, used by another site or monitored service, or listed as
   taken in the port map notes (`SPHERE_MD`, default `~/.claude/SPHERE.md`); `--force-port`
   allows one that is listening because the app is already running;
2. adds the site to `sphere.config.json` as one inserted entry (every other line is left as it
   was): mode `enforce` unless `--mode sso|public`, `"assertion": "v2"` for non-public sites,
   `--guests`, `--login /a,/b`, `--open /x`, `--title`, `--description`, `--icon`;
3. restarts the gateway with `sphere-restart.ps1` (skipped when the running gateway started
   after the config last changed);
4. publishes the host with `scripts/tunnel-add.mjs`;
5. adds a `services` entry (url, `--health` path, `--project`) to Nova's `config.json`
   (`NOVA_CONFIG`) and checks the result parses to the old file plus that one entry; Nova is
   not restarted, the script says when that is needed;
6. with `--exe <path> [--cwd <dir>] [--log <file>|none] [--args ...]`, registers a scheduled
   task (`--task`, default `Sphere<Name>`) that starts the app from its folder, at logon and
   from a 1-minute "start if not running" trigger with IgnoreNew; output goes to the log
   through a one-shot hidden wrapper, or `--log none` starts the exe directly;
7. prints the port-map row to record.

Edited configs are backed up to `%LOCALAPPDATA%\sphere-auth\add-site-backups\` first. In Git
Bash, set `MSYS_NO_PATHCONV=1` so `--login /login` is not rewritten into a Windows path.

`scripts/tunnel-add.mjs [add|remove] <host> [--dry-run]` is the one copy of the per-site
tunnel script. `add` is a no-op when the rule and the CNAME are already there; otherwise it
refuses a name whose DNS record or rule points elsewhere, backs up the ingress
(`%LOCALAPPDATA%\sphere-auth\tunnel-backups\`), inserts one rule to the gateway before the
catch-all, probes every other hostname before and after and restores the ingress if any got
worse, then creates the proxied CNAME (restoring the ingress if that fails). `remove` drops
the rule and only DNS records these scripts made. `--dry-run` does every read and no write.
Credentials: the `CLOUDFLARE_*` variables, or a JSON file named by `CLOUDFLARE_CONFIG`,
`TUNNEL_CONFIG` or `NOVA_CONFIG` (default: Nova's `config.json`).

Then (optionally) have the site trust `X-Sphere-Auth` using one of the verifiers in `clients/`.
