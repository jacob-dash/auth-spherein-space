<img src="assets/logo-192.png" width="64" height="64" alt="">

# sphere-auth

A self-hosted single sign-on gateway: one sign-in (GitHub plus a security key, or the key alone) in front of every site on a domain.

![Node.js 22.13+](https://img.shields.io/badge/node-%3E%3D22.13-339933?logo=nodedotjs&logoColor=white)
![WebAuthn](https://img.shields.io/badge/auth-WebAuthn%20%2B%20GitHub-555)
![Self-hosted](https://img.shields.io/badge/self--hosted-Cloudflare%20Tunnel-F38020?logo=cloudflare&logoColor=white)

sphere-auth sits between a Cloudflare Tunnel and a set of self-hosted web apps. Every hostname on the
tunnel points at the gateway; the gateway proxies each one to the app's own local port, and tells the app
who the visitor is with a short-lived, per-host, Ed25519-signed header (`X-Sphere-Auth`). The apps never run
their own login. The portal at `auth.<domain>` is where you sign in, manage security keys and devices, and
hand out guest links, member accounts and API keys.

It was written for one person's set of apps on `spherein.space`, but nothing in it is tied to that domain:
copy [`sphere.config.example.json`](sphere.config.example.json) to `sphere.config.json` and fill in your own.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Signing in](#signing-in)
- [Guest links and People](#guest-links-and-people)
- [Verifying the header in a site](#verifying-the-header-in-a-site)
- [API host](#api-host)
- [Security model](#security-model)
- [Request log and tracing](#request-log-and-tracing)
- [Storage and running several instances](#storage-and-running-several-instances)
- [Deployment](#deployment)
- [Scripts](#scripts)
- [Development](#development)
- [Project layout](#project-layout)

## Features

**Sign-in**
- Security key alone (discoverable WebAuthn credential, PIN required), or GitHub OAuth followed by the key.
  GitHub on its own only works until the first key is registered.
- Optional Discord OAuth as an alternative first step for an owner; the security key still finishes it.
- Device codes for TVs and phones that can't use a key, approved from a browser that signed in with one.
- One-time enrolment link from the command line, for the first key or for getting back in after losing every key.

**Access control per site**
- Three modes: `enforce` (private), `sso` (public, signed-in visitors are identified), `public` (no header, no wall).
- `requireAmr` to accept only sessions made with a given method (for example only security-key sessions on an admin panel).
- Open paths (icons, manifests) and secret open paths read from a file the app can rewrite.

**Sharing**
- Guest links: a time-limited link into one or several sites, no account needed, revocable from the portal.
- People: named members with their own passkey, a chosen set of sites and an optional end date.

**API host** (optional)
- `api.<domain>` answered by the gateway itself: service health, traffic, web tools and per-deployment app views,
  with scoped API keys, rate limits, an OpenAPI 3.1 document and a stateless MCP server.

**Operations**
- One JSON line per request with OpenTelemetry field names, W3C trace ids returned as `X-Request-Id`.
- Per-address traffic limits on every host.
- SQLite store for one instance; PostgreSQL plus Redis for several instances behind a balancer.
- Shared verifier libraries for Node, Python and Rust in [`clients/`](clients), synced into each app.
- Scripts to add a site end to end and to publish a hostname on the tunnel with automatic rollback.

## How it works

```mermaid
flowchart LR
    B[Browser] --> CF[Cloudflare]
    CF --> T[cloudflared tunnel]
    T --> G["sphere-auth gateway<br/>(port 8700)"]
    G -->|"auth.&lt;domain&gt;"| P[Portal: sign-in, keys,<br/>guest links, People, API keys]
    G -->|"api.&lt;domain&gt;"| A[API, answered in-process]
    G -->|"site host + X-Sphere-Auth"| S1[App on its own port]
    G --> S2[App on its own port]
    G -.-> DB[("Records:<br/>SQLite or PostgreSQL")]
    G -.-> R[("Short-lived state:<br/>memory or Redis")]
```

1. The tunnel sends every site hostname to the gateway. The gateway proxies HTTP and websockets to the
   site's `upstream`, keeping the `Host` header.
2. The portal session is the `__Secure-sphere` cookie on the parent domain (lifetime
   `sessionDays`; 14 in the example config). The gateway strips it, and any visitor-sent `X-Sphere-Auth`, before anything reaches a site.
3. When the visitor has a session, every proxied request carries a fresh `X-Sphere-Auth` assertion
   ([`src/assertion.js`](src/assertion.js)):

   ```
   v2.<base64url(JSON payload)>.<base64url(Ed25519 signature over "v2." + payload)>
   payload: { sub, login, host, amr, iat, exp }      lifetime 60 s
   ```

   `sub` is the owner's GitHub id, `host` the site it was minted for, and `amr` the sign-in methods
   (`github`, `discord`, `hwk`, `device`, `guest`, `member`, `api`, ...).
4. Without a session, `enforce` sites send page visits to the portal's sign-in page and answer API calls and
   websockets with 401. A site's own `login` paths are sent to the portal too, so every site signs in the same way.

```mermaid
sequenceDiagram
    participant V as Visitor
    participant G as Gateway
    participant P as Portal (auth.<domain>)
    participant S as Site
    V->>G: GET https://app.<domain>/
    G-->>V: 303 to /login?rd=... (enforce site, no session)
    V->>P: Security key (or GitHub, then key)
    P-->>V: Set __Secure-sphere, 303 back to the site
    V->>G: GET https://app.<domain>/ (with cookie)
    G->>S: GET / + X-Sphere-Auth (v2, host-pinned, 60 s)
    S-->>G: 200
    G-->>V: 200 (+ security headers, X-Request-Id)
```

## Requirements

- Node.js 22.13 or newer (the record store uses `node:sqlite`, which needed a flag before that). The Docker image
  runs Node 26.
- A domain on Cloudflare with a Cloudflare Tunnel (`cloudflared`) whose hostnames point at the gateway.
- A GitHub OAuth app (callback `https://<authHost>/auth/github/callback`).
- A security key or passkey that supports discoverable credentials.
- Optional, for several instances: PostgreSQL (`pg` package) and Redis or a Redis-compatible server such as
  Valkey (`ioredis` package). Both packages are optional dependencies that `npm install` brings in.

## Quick start

```sh
git clone https://github.com/jacob-dash/auth-spherein-space.git
cd auth-spherein-space
npm install
cp sphere.config.example.json sphere.config.json   # then edit: domain, hosts, upstreams, your GitHub id
```

Create a GitHub OAuth app with the callback `https://<authHost>/auth/github/callback` and save its
credentials as `github.json` in the data folder (see [Storage](#storage-and-running-several-instances)):

```json
{ "client_id": "...", "client_secret": "..." }
```

Then start it and point the tunnel at it:

```sh
npm start                    # listens on 127.0.0.1:<port> from the config
npm run tunnel:status        # what each hostname points at now
npm run tunnel:cutover       # route the configured hosts through the gateway (backs up the ingress first)
```

Open `https://<authHost>/`, sign in with GitHub, and register at least two security keys (a spare key or a
phone passkey) so losing one doesn't lock you out. From then on GitHub alone is never enough.

> [!IMPORTANT]
> Whatever can reach the gateway's port is believed about the visitor's address (`CF-Connecting-IP`). Keep it
> on `127.0.0.1` or a private network only the tunnel can reach, and set `SPHERE_AUTH_TRUSTED_PROXIES` when
> it listens anywhere else.

## Configuration

### Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `SPHERE_AUTH_CONFIG` | `sphere.config.json` in the repo | Path to the config file. |
| `SPHERE_AUTH_DATA` | `sphere-auth` under `%LOCALAPPDATA%` (Windows) or `$HOME/.local/share` | Data folder: OAuth app files, `signing.pub`, `state.db`, request logs. |
| `SPHERE_AUTH_BIND` | `127.0.0.1` | Listen address. The port comes from the config. |
| `SPHERE_AUTH_TRUSTED_PROXIES` | unset (any peer is believed) | Addresses or CIDRs, comma separated. `CF-Connecting-IP` then counts only from these peers; from anyone else the peer's own address is used. Name every address the tunnel connector can arrive from, or all visitors share one rate-limit bucket. |
| `SPHERE_AUTH_DATABASE_URL` | unset (SQLite) | PostgreSQL connection string for the records. Also accepted as `SPHERE_AUTH_DATABASE_URL_FILE`. |
| `SPHERE_AUTH_REDIS_URL` | unset (memory) | Redis URL for sign-in flows, device codes and rate-limit counters. Also `_FILE`. |
| `SPHERE_AUTH_REDIS_PREFIX` | `sphere:` | Key prefix, to share one Redis between setups. |
| `SPHERE_AUTH_SIGNING_KEY_FILE` | unset (fresh key per start) | Ed25519 private key (PEM, PKCS#8) that every instance loads. |
| `SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE` | unset | PEM public keys (up to 7) the sites must keep accepting besides the signing key, written after it in `signing.pub`. Used while the signing key is replaced (see [Replacing the signing key](#replacing-the-signing-key)). |
| `SPHERE_AUTH_ALERT_OUTBOX` | unset | A folder that alerts (sign-in, config, API keys) are also written to, one JSON file each. |
| `SPHERE_AUTH_BODY_IDLE_MS` | `120000` | How long a proxied request body may go without a byte before the request gets a 408. |
| `SPHERE_AUTH_LOG_FLUSH_MS` | `1000` | How often the request log is flushed to disk. |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_TUNNEL_ID` | unset | Credentials for the tunnel scripts. |
| `CLOUDFLARE_CONFIG` | unset | Alternatively, a JSON file with `cloudflare_key_file` (a file holding the token), `cloudflare_account_id`, `cloudflare_zone_id`, `cloudflare_tunnel_id`. |

### Top-level config keys

| Key | Meaning |
| --- | --- |
| `domain` | Parent domain. The session cookie and the WebAuthn relying party use it. |
| `authHost` | The portal's hostname, for example `auth.example.com`. |
| `apiHost` | Optional. A hostname the gateway answers itself as the [API host](#api-host). Must not also be a site or the portal. |
| `port` | Listen port (8700 in the example). |
| `sessionDays` | Lifetime of a portal session. |
| `deviceSessionDays` | Lifetime of a session made with a device code (default 7, never longer than `sessionDays`). |
| `allowedGithubIds` | Numeric GitHub ids (not logins) of the owners. Only these can sign in as owner. |
| `discordOwners` | Optional. Map of Discord user id to an owner's GitHub id, for Discord as a first step. |
| `requestLog` | Optional. `{ "days": 7, "enabled": true }`; `days` is 1 to 90. |
| `games`, `apiSources` | Optional. Data sources for the API host's game and app views (see [`src/games.js`](src/games.js), [`src/apps.js`](src/apps.js)). |
| `sites` | The list of sites (below). |

### Site keys

| Key | Meaning |
| --- | --- |
| `host` | The site's hostname. |
| `upstream` | Where to proxy it, for example `http://127.0.0.1:8720`. |
| `name`, `description`, `icon` | Shown on the portal's app list. `icon` is a path on the site, fetched through the gateway, or `builtin:<name>` for a drawing in `public/icons/`. |
| `group` | The portal panel it sits in: `main`, `media`, `games`, `tools` or `system`. Without it `statusGroup` decides; anything else is Main. |
| `mode` | `enforce`: nothing reaches the site without a session except open paths. `sso`: open to anyone, signed-in visitors get the header. `public`: no header, no wall. Left out: `enforce`. |
| `open` | Exact paths that skip the wall on an `enforce` site. `/favicon.ico`, `/robots.txt`, `/manifest.json` and `/manifest.webmanifest` are always open. |
| `openFile` | A JSON file `{"open": [...]}` outside the repo with secret open paths (for example a tunnel client's websocket path). `%VARS%` expand; the file is re-read when it changes. Paths from it are never cached at the edge and are hidden in the request log. |
| `login` | The site's own sign-in paths. While signed out they are sent to the portal; with a session they pass through. |
| `guests` | `true` to allow guest links and People on this site. Off by default; never on an admin panel. Ignored on `public` sites. |
| `requireAmr` | For example `["hwk"]`: only a session made with one of these methods counts as signed in here. Any other session (device code, enrolment link) is treated as signed out. Such a site never takes guests or People. Open paths are unaffected. |
| `assertion` | `v2`, the default and the only kind. Anything else stops the gateway at start. |
| `hidden` | Left off the portal's app list and the API's service list. |
| `passHeaders` | `X-Sphere-*` request headers the site's own clients send it and the gateway lets through (the Sphere hub's `X-Sphere-Key`, `X-Sphere-Fleet` and `X-Sphere-Client`). Every other `x-sphere-*` header a visitor sends is deleted; `X-Sphere-Auth` and `X-Sphere-User` can never be listed. |

Other keys in a site entry are ignored by the gateway, so the same entry can carry fields for your own
monitoring tools (the `add-site` script writes `health`, `id`, `task`, `public` and `status*` fields there).

## Signing in

1. **Security key.** Discoverable credential, PIN required. One touch.
2. **GitHub, then the security key.** GitHub alone only works until the first key is registered.
3. **Discord, then the security key** (optional). Only for Discord ids listed in `discordOwners`, and refused
   until that owner has a key. The session's `amr` is `["discord", "hwk"]`. Save the Discord application's
   credentials as `discord.json` in the data folder (redirect `https://<authHost>/auth/discord/callback`, scope `identify`).
4. **Another device.** A TV or phone that can't use the key chooses "Sign in with another device" and gets a
   code (valid 10 minutes). On a browser signed in with a key, open `https://<authHost>/link`, type the code and
   approve. Only the browser that asked for the code can pick up the session. Such a session lasts
   `deviceSessionDays` and can't approve other devices, manage keys or sign other browsers out. `/link` never
   reads the code from the address, so nobody can send you a ready-to-approve link.

Adding or removing keys needs a session that used a key. The last key can't be removed (that would quietly let
GitHub alone sign in again): add the replacement first.

**Showing the key again.** Changes that hand out or keep access (making or editing API keys, adding or removing
security keys, adding or changing People and their invites, guest links, approving a device) also need the key
shown in this session within `security.keyCheckMinutes` (default 10; 0 turns it off). Otherwise the portal asks
for one touch of the key first (`/webauthn/check/options` and `/verify`) and then makes the change. A session
cookie copied out of a browser is not enough on its own. Taking access away (revoking, signing out, removing
someone) never asks. An enrolment session and an account without any key yet have nothing to show and are not
asked. Failed checks count like failed sign-ins (method `key_check`).

**Enrolment without GitHub.** `npm run enroll` prints a one-time link (15 minutes) that signs you in for an
hour, long enough to register a key. Run it with the gateway's own environment so the link lands where the
running gateway looks: with `SPHERE_AUTH_DATABASE_URL` set it is stored in PostgreSQL and any instance honours it
once (in a container: `kubectl exec <gateway-pod> -- node scripts/enroll.mjs`); otherwise it is `enroll.json`
in the data folder. `npm run enroll -- --check` only says where a link would go.

## Guest links and People

### Guest links

To let someone use one app with `"guests": true` without an account: right-click it in the portal (or
**Guest links > New link**), choose how long it works (1 hour, 1 day, 7 days or 30 days) and copy the link,
`https://<site>/.sphere/pass/<token>`. Opening it leaves a host-only `__Host-sphere-pass` cookie on that site,
so it opens that site and nothing else: no portal, no other app. The link works on any number of devices until
it expires or you press **Turn off** in the portal, which stops it on the next request. It is shown once; only its
hash is stored. **Extend** adds time to a link that still works (up to 90 days from now) without changing it, and
the person button next to it lists who used it: address, country and browser, the newest 50, kept until the link is turned off or a day after it ends (the sign-in activity keeps each opening for 90 days).

A link can cover several apps. It then opens on the portal, `https://<authHost>/pass/<token>`, a page with one
button per app, each going to that app's own `/.sphere/pass/<token>`.

Sites see a guest with the owner's id as `sub`, `login: "guest"` and `amr: ["guest"]`. The verifiers turn guests
away unless the site asks for them, and a site that does must keep guests out of anything only the owner should do.

### People

**People > Add person** gives someone a lasting sign-in of their own for the apps you pick (again only
`"guests": true` ones), until you remove them or until an end date (1 week to 1 year, or none). You get a
one-time invite link, `https://<authHost>/invite/<token>`, valid 7 days; opening it makes a passkey on their
device. After that they sign in on the normal sign-in page.

To the sites a person is a guest with `amr: ["guest", "member"]`, so every site that already limits guests
limits them the same way. Their sessions use the user id `m:<id>`, which no owner check accepts: the portal
shows them only their apps and a sign-out button. Removing someone (or their end date passing) stops their
passkeys and sessions on the next request. The clock button next to a person lists their sign-ins with address and browser.

Making or ending guest links, People and API keys needs a session that used a security key.

## Verifying the header in a site

The verifiers in [`clients/`](clients) are the single source; each app keeps a vendored copy.

| Language | File | Needs |
| --- | --- | --- |
| Node | [`clients/sphere-auth.mjs`](clients/sphere-auth.mjs) | nothing beyond Node |
| Python | [`clients/sphere_auth.py`](clients/sphere_auth.py) | `cryptography` |
| Rust | [`clients/rust/sphere_auth.rs`](clients/rust/sphere_auth.rs) | `ring` 0.17, `base64` 0.22, `serde_json` 1 |

```js
import { identity, isGuest } from './sphere-auth.mjs';
const who = identity(req.headers['x-sphere-auth'], null, { expectHost: 'app.example.com' });
if (who && OWNER_IDS.includes(who.sub)) { /* signed in as an owner */ }
```

```python
from sphere_auth import identity, is_guest
who = identity(request.headers.get("X-Sphere-Auth"), None, expect_host="app.example.com")
```

Rules every verifier enforces:

- `expectHost` / `expect_host` is required (a list is allowed). Without it nobody is signed in. The request's
  `Host` header is never used for this: the sender picks it, so an assertion for another site could be replayed
  under a matching one.
- v2 only, signature checked against the public key, lifetime capped at 120 s, `amr` required.
- Guests are refused unless the site passes `guests: true` / `guests=True`; then check `isGuest` / `is_guest`
  before anything a guest shouldn't do.
- The public key is read from `signing.pub` in the gateway's data folder, or from `SPHERE_AUTH_PUBLIC_KEY_FILE`.
  It is read again whenever the file's modification time changes, since the gateway may write a new one on start.
  The file may list up to 8 keys: a signature by any of them counts.

### Replacing the signing key

`npm run rotate-key` makes and inspects key files (`new <folder>`, `show <file>...`, `bundle <file>...`); it
changes nothing that is running. The order, each step live before the next:

1. Every site runs a verifier that reads several keys (an older Rust copy refuses a file with two keys).
2. `rotate-key new <folder>` makes the key; keep the `.pem` readable by the gateway only.
3. Where the sites read `signing.pub`, write `rotate-key bundle <old.pub> <new.pub>`: they now accept both.
4. Point `SPHERE_AUTH_SIGNING_KEY_FILE` at the new `.pem` and `SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE` at the old
   `.pub`, and restart the gateway. `/healthz` shows `signing_key.kid` (the new id) and `accepted` (the old).
5. A few minutes later (assertions live 60 s), unset the accept file, restart, and leave only the new `.pub`.

Change only the files in `clients/`, then run `npm run clients:sync`. [`clients/consumers.json`](clients/consumers.json)
lists the copies (paths relative to the folder holding this repo, or `SPHERE_SITES_ROOT`); `npm run clients:check`
fails when a copy drifts. The same mechanism ships the shared helpers `sphere-kit.mjs`, `sphere_kit.py` and
`rust/sphere_kit.rs` (atomic writes, JSON, log gzip, `/healthz` and error bodies) described in
[`docs/conventions.md`](docs/conventions.md), and `rust/sphere_pg.rs` (a queued PostgreSQL client for Rust apps).

## API host

With `"apiHost"` in the config, the gateway answers that host itself ([`src/api.js`](src/api.js)): a read-only
API (apart from the few write endpoints below), with an interactive reference page at `/` and the OpenAPI 3.1 document at `/openapi.json`. Those, their
assets and `/healthz` answer without a key and name no site. Everything under `/v1` needs an API key.

Create keys in the portal (**API keys > New key**, from a key-made session): pick scopes and an end date, copy
the key once (only its hash and last four characters are stored). Send it as `Authorization: Bearer sph_...`
or `X-API-Key: sph_...`; a key in the URL is refused. The portal shows each key's most-called endpoints and can
change a key's name and scopes in place.

### Endpoints

| Method | Path | Auth | What it does |
| --- | --- | --- | --- |
| GET | `/`, `/reference` | none | Interactive reference page |
| GET | `/openapi.json` | none | OpenAPI 3.1 document |
| GET | `/healthz` | none | Liveness: `{"ok":true}` |
| GET | `/v1/me` | any key | The key's scopes, dates and calls per endpoint |
| GET | `/v1/summary[?only=...]` | any key | Headline of every part the key's scopes allow; a part that fails or takes over 8 s is `null` and listed under `unavailable` |
| GET | `/v1/status`, `/v1/overview`, `/v1/services`, `/v1/services/{id}` | `health` | Up/down, response time, uptime (checked every minute, 24 h kept in memory) |
| GET | `/v1/traffic?since=&step=&service=` | `traffic` | Requests, status classes, failures, p50/p95/p99, per service and over time (5-minute buckets for 24 h) |
| GET | `/v1/traffic/errors`, `/v1/traffic/slow?min_ms=` | `traffic` | Last 500 failed and 500 slow requests: time, service, status, duration (an event stream in the slow list: time to its first answer), request id |
| GET | `/v1/web/read` | `web` | Title, meta, headings, readable text and links of a public page |
| GET | `/v1/web/check` | `web` | Status, redirects, TLS certificate, security headers |
| GET | `/v1/web/dns` | `web` | DNS lookup (A, AAAA, CNAME, MX, TXT, NS, CAA, SOA, SRV) |
| GET | `/v1/{game}`, `/v1/{game}/players/{player}[/seen\|stats\|names\|chats\|deaths]`, `/v1/{game}/uuid/{name}`, `/v1/{game}/search`, `/v1/{game}/leaderboard` | `games` | Player data for `minecraft` and `hytale` from game proxies' PostgreSQL views |
| GET | `/v1/security/signins?since=&outcome=&limit=` | `security` | Sign-in attempts (yours, your People's, and those that named no account): outcome, method, reason, country, device, service. Never an address, name or id |
| POST | `/mcp` | any key | Stateless Model Context Protocol server |

<details>
<summary>Deployment-specific app connectors</summary>

[`src/apps.js`](src/apps.js) adds read-only views of the owner's own apps under further scopes: `flights`,
`stays`, `news`, `threads`, `media`, `vpn`, `metrics`, `crm` (pipeline, due today, outreach by week, sending and
payments status: counts and company names, never contacts, calls or emails), plus `/v1/status/apps|history` under `health` and
`/v1/{game}/online` under `games`. They call fixed GET endpoints on each app's upstream with `Host` set to its
public name and a v2 assertion for the key's owner with `amr: ["api"]` (never `hwk` or `guest`), and keep only
listed fields. Sources that are not sites can be pointed elsewhere with `"apiSources"` in the config. They are
only useful with matching apps; `/openapi.json` on a running gateway lists every path with its parameters.
Further scopes `nova`, `captcha`, `relays`, `translate`, `subdomains`, `jobs` and `eve` are reserved for the connectors
being added app by app; each reads nothing until its routes land.

A site lets those calls in route by route: the verifiers in `clients/` have `amrAllows` (Python `amr_allows`,
Rust `amr_allows`, and a Go copy in the donut hub), which takes an `apiRoutes` list such as
`["/api/stats", "POST /api/items/*/skip"]`. A plain path is GET and HEAD only, a method in front allows that method
only for an `amr` that also has `write`, `*` is one segment of letters, digits, `_` or `-`, and anything not listed
still needs a security key (`hwk`, and no `api`).

Writes: the owner allowed a few changes through the API (translating an image, skipping a captcha check, starting a subdomain scan). A write
route is a `POST`, needs the `write` scope as well as the app's own, counts in its app's hourly bucket (translate 30,
captcha 20, subdomains 20), reads its body only after every check (64 KB unless the route says more), calls the app once with
`amr: ["api", "write"]`, is never shared, cached or retried, and is never an MCP tool.

Nothing is served after a failed read: calls within 5 s share one upstream read (searches: 1 minute), an app that
is down is a 503, never its last answer.

</details>

### Format and limits

- Compact JSON (`?pretty=1` indents), snake_case, ISO 8601 UTC times ending in `_at`, units in names
  (`_seconds`, `_ms`, `_bytes`, ...), `null` for unknown, `total` on lists that can be cut.
- Every 200 has a strong `ETag` (`cache-control: private, no-cache`); `If-None-Match` gets an empty 304.
- 120 requests a minute per key, 30 of them for web tools, plus narrower buckets on slow routes and writes
  (`RateLimit-*` headers show the tightest that applies). 20 wrong keys from one address lock it out of key
  checks for 10 minutes.
- Answers never contain upstream addresses or ports, file paths, visitor IPs, user ids or request paths.
  Services are named by the first label of their public hostname.
- The web tools resolve every hop (redirects too), refuse private, loopback, link-local and reserved addresses,
  then connect to exactly the checked address. Only ports 80, 443, 8080 and 8443; 10 s and 2 MB per fetch. DNS
  goes to public resolvers.

### MCP

`POST /mcp` with a key is a stateless MCP server (Streamable HTTP, JSON answers). It speaks revision 2026-07-28, where
every request carries its version, and answers `initialize` for older clients (2025-11-25, 2025-06-18, 2025-03-26 and
2024-11-05); `src/mcp.js` tells them apart. A request with an `Origin` other than the API's own is a 403; programs send
none. Tools are generated from the OpenAPI document (one read-only tool per GET, named by
`operationId`; write endpoints are never tools), `tools/list` shows only the key's scopes, and `tools/call` runs the endpoint exactly like a GET.
Each tool publishes an `outputSchema` made from its OpenAPI answer, and the endpoint tests check their answers against
it (`test/fits.mjs`). Bad arguments come back as tool errors, so a model can correct itself.
Each MCP request counts once toward the limit. For Claude Code:

```sh
claude mcp add --transport http sphere https://api.example.com/mcp --header "Authorization: Bearer sph_..."
```

## Security model

The gateway is the trust boundary. What it enforces on the way through:

- **Identity.** The portal cookie never reaches a site, and a visitor-sent `X-Sphere-Auth` is dropped. Sites only
  hold the public key, so a site that leaks everything it has still can't mint an assertion. Each assertion names
  its host and lives 60 s.
- **Signing key.** Made fresh on every start and kept in memory; its public half is written to `signing.pub`.
  With several instances, one key is loaded from `SPHERE_AUTH_SIGNING_KEY_FILE`. The old v1 (one HMAC key shared by
  every site) is gone: nothing can mint or check one, and `"assertion": "v1"` stops the gateway at start.
- **Cross-site requests.** A POST, PUT, DELETE or websocket whose `Origin` is not the site itself (a sibling
  subdomain included) goes through without the visitor's identity, so an `enforce` site answers 401. Requests with
  no `Origin` (scripts, tunnel and TV clients) are unaffected. Portal POSTs from any other origin get 403.
- **Request smuggling.** A GET, HEAD or OPTIONS (or websocket upgrade) that says it has a body gets a 400 and never
  reaches the site. Only origin-form targets (`/path`) are accepted; open paths match exactly (no dot segments,
  encoded separators or `//`).
- **Header spoofing.** Visitor-sent `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Sphere-*` and any header with `_`
  in its name are dropped. The gateway sets `X-Forwarded-Host`, `-Proto` and `-For` itself.
- **Response headers.** A site's `Set-Cookie` for the portal's cookies is dropped. Every answer gets HSTS,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin` if it has none, and
  `X-Frame-Options: SAMEORIGIN` if it sends neither that nor a CSP `frame-ancestors`. A site's own value wins.
- **Edge caching.** Answers behind the wall, and anything an `sso` site sends a signed-in visitor, get
  `CDN-Cache-Control: no-store` and lose `public`, so Cloudflare can't hand them to the next visitor.
- **Planted cookies.** If several cookies carry the session's name (another subdomain can set one for a narrower
  path), each token-shaped one (up to 32) is tried, so a planted cookie can't sign you out.
- **Rate limits.** Sign-in starts are limited per address, IPv6 per /64 (30 per 10 minutes; device codes 10 per
  10 minutes and 3 waiting at once). Traffic is limited per address on every host: signed out 600 requests a
  minute and 64 open at once, guests and People 1500 and 128; owner sessions and local requests without
  `CF-Connecting-IP` are not counted. Over the limit: 429 with `Retry-After`.
- **Timeouts.** A site that hasn't started answering in 95 s gets a 504; a request body idle for
  `SPHERE_AUTH_BODY_IDLE_MS` gets a 408; request headers have 30 s.
- **Resilience.** One unexpected error is logged and survived; 20 within a minute make the process exit so its
  supervisor starts a clean one.

## Request log and tracing

Every request (and websocket, logged when it closes) becomes one JSON line in `requests/YYYY-MM-DD.jsonl` in the
data folder, with OpenTelemetry field names: time, duration, trace and span id, host, method, path, status,
bytes, client address and country, `Cf-Ray`, a short device label, the gateway's decision (`sphere.outcome`:
proxy, wall, redirect, portal, guest_link, refused, rate_limited, unknown_host), who it was for (`sphere.auth`),
the site's time to first byte, `sphere.event_stream` for a page's event stream (its duration is how long the page
kept it open; the traffic figures and the "Site slow" alert use its time to first byte), and an `error.type`. Finished days are gzipped.

- Never written: query strings, cookies, `Authorization`, bodies, full user agents. Token-shaped path segments
  become `:token`, and guest-link tokens and `openFile` paths are hidden. An unknown `Host` is logged as `unknown`.
- Every request starts a new [W3C trace](https://www.w3.org/TR/trace-context/). The visitor's `traceparent`,
  `tracestate`, `baggage` and `X-Request-Id` are dropped; the site gets a fresh `traceparent`, and the answer
  carries the trace id as `X-Request-Id`, error pages included.
- Kept 7 days by default (`requestLog.days`, 1 to 90); `"enabled": false` turns the log off (trace headers stay).

```sh
npm run requests                         # per-site summary, last hour (--since 15m|6h|2d, --host <host>)
npm run requests -- --errors 20          # latest failing requests
npm run requests -- --slow 20            # slowest requests (event streams by their first answer)
npm run requests -- --id <X-Request-Id>  # one request
```

Add `--json` for machine-readable output.

## Storage and running several instances

The gateway answers every lookup from memory and writes each change as one row, so a sign-in costs one small
write however many sessions there are.

| What | One instance | Several instances |
| --- | --- | --- |
| Records that last: security keys, sessions (hashes only), guest links, People, invites, API keys | `state.db` in the data folder (SQLite, WAL) | PostgreSQL via `SPHERE_AUTH_DATABASE_URL`: every instance writes through and hears the others' changes (`LISTEN`/`NOTIFY`), so a sign-out on one ends the session on all |
| Enrolment link | `enroll.json` in the data folder | a record in PostgreSQL, used once by whichever instance is asked |
| Short-lived state: sign-in flows, device codes, rate-limit counters | process memory | Redis via `SPHERE_AUTH_REDIS_URL` |
| The v2 signing key | made fresh on every start, never written down | `SPHERE_AUTH_SIGNING_KEY_FILE`, loaded by every instance |

Data folder contents: `github.json` and optional `discord.json` (OAuth app credentials, which you create),
`signing.pub`, `state.db`, `requests/`, `ingress-backup.json` (from `tunnel:cutover`).

- Any of the three settings above may be given as `NAME_FILE`, a file holding the value (how containers mount secrets).
- A device approval in the shared store carries the gateway's own seal (`src/approval.js`, a MAC keyed from the signing
  key), so whatever else can write to that Redis cannot approve a code for itself.
- A challenge, an OAuth state and an approved device code are each taken from the store in one step, so a replayed
  answer gets nothing on whichever instance it lands.
- If Redis is away, sign-in answers 503 (nothing half-made) and rate limits are counted per instance until it is
  back. If PostgreSQL is away, known sessions keep working, a new sign-in answers 503, and a sign-out is queued
  and applied when it returns. An instance that hasn't heard the others for a minute fails `/healthz`, so a
  balancer stops sending to it.
- Still per instance: request log files, the API's traffic numbers, requests open at once per address, and the
  site health and icon caches.
- A `state.json` from older versions is imported once into an empty `state.db` and renamed `state.before-sqlite.json`.
- `npm run state -- counts | export <file> | import <file> [--merge]` looks at and moves the records (one machine to
  another: `export` there, `import` here with the target's environment set).

## Checks before and after a change

```
npm run config:check -- [file] [--against <running copy>] [--json]   # would the gateway load this config?
npm run canary -- [--root <checkout>] [--json]                       # a whole sign-in against a throwaway gateway
```

`config:check` runs the gateway's own config code offline: exit 1 and the reason when the gateway would refuse
the file, and with `--against` what the change does and which fields would wait for a restart.

`canary` starts `src/server.js` from a checkout (default this one; give a worktree of the deployed commit to
check that code) on a free loopback port with its own temp config and data, drops every `SPHERE_AUTH_*` setting
of the shell, and signs in with a software security key: health check, the wall, the key sign-in, the assertion
a site receives (checked with the verifier in `clients/`), the portal, the key check and the "not answering" page.

Running gateways also watch themselves: a config they refuse, a change that needs a restart, and instances that
run different config revs for two checks in a row (with Redis) each raise an alert, as do API keys unused for
30 days and keys ending within 7 days (the portal marks those too).

## Deployment

### Docker

The [`Dockerfile`](Dockerfile) builds a production image on `node:26-alpine` (pinned by digest), running as the
`node` user with `SPHERE_AUTH_DATA=/data` and `SPHERE_AUTH_CONFIG=/config/sphere.config.json`.

```sh
docker build -t sphere-auth .
```

At run time it needs the config mounted at `/config/sphere.config.json`, a writable `/data`, and for several
instances the database, Redis and signing key as `*_FILE` variables. Set `SPHERE_AUTH_BIND` to an address on a
network only the tunnel or balancer shares; never publish the port to the internet. The image's `HEALTHCHECK`
asks `/healthz` with `Host: <authHost>` (the portal answers it only under its own name).

### Kubernetes

The gateway runs as several replicas when given PostgreSQL, Redis and a shared signing key. Points to keep:

- The config file is watched and reloaded within a few seconds of a change (checked with the same code as at
  start; a bad file is refused and the running config kept). `port`, `domain`, `authHost`, `apiHost` and
  `requestLog` still need a restart. The portal's `/healthz` shows `config.rev`, `config.error` and
  `config.needs_restart`, so two pods on different configs show there.
- Set `SPHERE_AUTH_TRUSTED_PROXIES` to the addresses the tunnel connector reaches the pods from.
- Use the portal's `/healthz` (with the auth host as `Host`) as the readiness probe.
- Make enrolment links from inside a pod: `kubectl exec <gateway-pod> -- node scripts/enroll.mjs`.
- The image stops cleanly on SIGTERM (finishes pending writes, up to 8 s).

### Windows

[`scripts/install-task.ps1`](scripts/install-task.ps1) registers a scheduled task that starts the gateway at logon
without a window (through [`scripts/sphere-auth-hidden.vbs`](scripts/sphere-auth-hidden.vbs)) and restarts it every
minute if it stops.

### Cloudflare Tunnel

```sh
npm run tunnel:status     # what each hostname points at, and what it answers
npm run tunnel:cutover    # back up the ingress, route the sites and auth host through the gateway (auto-rollback if anything gets worse)
npm run tunnel:rollback   # restore the ingress from the backup
```

## Scripts

### Adding a site

```sh
npm run add-site -- <name> <port> [options]            # print what each step would do
npm run add-site -- <name> <port> [options] --apply    # do it
npm run tunnel-add -- <host> [--dry-run]               # only the tunnel rule and DNS record
```

[`scripts/add-site.mjs`](scripts/add-site.mjs) runs the deploy steps in order and skips each one already done, so a
run that stopped halfway can be repeated: it checks the port is free, inserts the site entry into
`sphere.config.json` (every other line left as it was), restarts the gateway, publishes the hostname with
`tunnel-add`, and with `--exe` registers a Windows scheduled task for the app. Common options: `--mode
enforce|sso|public`, `--guests`, `--login /a,/b`, `--open /x`, `--title`, `--description`, `--icon`, `--exe <path>
[--cwd <dir>] [--log <file>|none] [--args ...]`, `--skip-gateway-restart`, `--skip-tunnel`. The full list,
including fields for the owner's monitoring setup, is in the script's header. Edited configs are backed up first.
In Git Bash, set `MSYS_NO_PATHCONV=1` so `--login /login` is not rewritten into a Windows path.

[`scripts/tunnel-add.mjs`](scripts/tunnel-add.mjs) `[add|remove] <host> [--dry-run]` publishes one hostname on the
existing tunnel. `add` does nothing when the rule and the CNAME are already there; otherwise it refuses a name whose
DNS record or rule points elsewhere, backs up the ingress (`TUNNEL_BACKUP_DIR`), inserts one rule to the gateway
before the catch-all, probes every other hostname before and after and restores the ingress if any got worse, then
creates the proxied CNAME. `remove` drops the rule and only DNS records these scripts made. `--dry-run` does every
read and no write. Credentials: the `CLOUDFLARE_*` variables, or a JSON file named by `CLOUDFLARE_CONFIG` or
`TUNNEL_CONFIG`.

### All npm scripts

| Command | What it does |
| --- | --- |
| `npm start` | Start the gateway |
| `npm test` | Run the test suite |
| `npm run enroll [-- --check]` | One-time enrolment link |
| `npm run requests -- ...` | Read the request log |
| `npm run state -- counts\|export\|import` | Inspect and move the records |
| `npm run tunnel:status\|tunnel:cutover\|tunnel:rollback` | Point the tunnel at the gateway, or back |
| `npm run tunnel-add -- <host>` | Publish one hostname |
| `npm run add-site -- <name> <port>` | Add a site end to end |
| `npm run clients:sync` / `clients:check` | Copy the verifiers into each app / check for drift |
| `npm run clients:test` | Test the JS, Python and Rust verifiers and kits |

## Development

```sh
npm install
npm test             # node --test test/*.test.js
npm run clients:test # also runs cargo test on clients/rust
```

- The verifier test for Python runs when a Python with `cryptography` is found (`SPHERE_PYTHON` names one); the drift
  check runs only when the apps sit next to this repo.
- PostgreSQL, Redis and two-instance tests run when `SPHERE_TEST_DATABASE_URL` and `SPHERE_TEST_REDIS_URL` name
  throwaway servers; the game API tests need `SPHERE_TEST_GAMES_URL`. Without them those tests are skipped. The
  npm package `embedded-postgres` in a scratch folder is enough for a local PostgreSQL.
- `cargo test --manifest-path clients/rust-pg/Cargo.toml` tests `sphere_pg.rs` and `sphere_gamedb.rs`
  (with `SPHERE_TEST_PG_URL` set, against a throwaway database too: retried and refused writes, a lost
  COMMIT answer, the spool file across a restart). `npm run clients:test` does not run it.
- The portal's own static files are kept in memory and picked up within 5 s of a change, so page work needs no restart.

## Project layout

```
.
├── src/
│   ├── server.js       gateway: portal, sign-in flows, site proxying, traffic limits
│   ├── proxy.js        HTTP and websocket reverse proxy
│   ├── assertion.js    X-Sphere-Auth signing (v2, Ed25519)
│   ├── store.js        records in memory + SQLite; data folder, OAuth app files, signing key
│   ├── store-pg.js     PostgreSQL backend for several instances
│   ├── shared.js       short-lived state and rate-limit counters (memory or Redis)
│   ├── pages.js        portal HTML
│   ├── telemetry.js    request log and W3C trace context
│   ├── api.js          API host: keys, limits, core routes, MCP
│   ├── openapi.js      OpenAPI 3.1 document
│   ├── apps.js         app connectors for the API host
│   ├── games.js        game player data for the API host
│   ├── web.js          web tools with private-address protection
│   └── sphere-kit.js   vendored copy of clients/sphere-kit.mjs
├── public/             portal and API reference scripts and styles
├── assets/             logo and favicons
├── clients/            canonical verifiers and shared kits (Node, Python, Rust) + consumers.json
├── scripts/            enroll, state, requests, tunnel, tunnel-add, add-site, clients-sync, Windows task
├── docs/conventions.md data and wire conventions for the apps behind the gateway
├── test/               node:test suites
├── Dockerfile
└── sphere.config.example.json
```

## Contributing

This is a personal project, built for one setup. Issues and suggestions are welcome.
