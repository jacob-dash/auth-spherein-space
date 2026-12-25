# sphere-auth (auth-spherein-space)

The single sign-on gateway for every `*.spherein.space` site: GitHub + security key (WebAuthn) sign-in,
then a reverse proxy that hands each site a signed `X-Sphere-Auth` (v2, Ed25519) assertion. It also
answers api.spherein.space itself (`src/api.js`), and runs guest links, People, API keys and the
Anubis gate. Node 22, ES modules, no build step. Machine specifics (ports, cluster, data folders,
secrets) are in the owner's private notes (SPHERE.md), not here.

## Layout
- `src/server.js` the gateway; `src/config.js` reads and checks `sphere.config.json`;
  `src/store.js` / `store-pg.js` records; `src/shared.js` flows and rate limits; `src/proxy.js`;
  `src/api.js` + `apps.js` + `games.js` the API; `src/telemetry.js` request log.
- `clients/` the verifiers and helpers every site vendors (see below). `test/` node:test suites.
- `sphere.config.example.json` shows the config shape.

## Running and tests
- `npm start` / `npm test`. Both pass `--experimental-sqlite`: a bare `node src/server.js` exits at
  once on Node 22 (node:sqlite). Tests that spawn the server add the flag themselves.
- `npm test` is safe to run anywhere: every suite uses temp folders, free ports and its own config
  (`SPHERE_AUTH_CONFIG`, `SPHERE_AUTH_DATA`). Never point a test or script at the live config or
  data folder.
- `npm run test:full` is what the pre-push hook runs: everything, with the database and two-instance tests on a
  throwaway PostgreSQL (npm `embedded-postgres`) and Redis (`scripts/test-services.mjs`; `SPHERE_TEST_REDIS_BIN`, else
  one on PATH, else in the WSL distro `SPHERE_TEST_WSL_DISTRO`). A skipped test that is not on its `SKIPS_OK` list fails
  it. Name files to run only those. `test/two.mjs` is the two-gateway harness with cuttable database and Redis links.
- In plain `npm test` database tests skip unless given throwaway databases. Use npm `embedded-postgres` in a scratch folder
  (nothing installed), make two databases, then
  `SPHERE_TEST_DATABASE_URL=... SPHERE_TEST_GAMES_URL=... npm test`. Two-instance tests also want
  `SPHERE_TEST_REDIS_URL`. Never use the live cluster's database for this.
- `npm run clients:test` adds the Python and Rust client tests.
- `npm run canary` signs in end to end against a throwaway gateway (temp config and data, a software security
  key, every `SPHERE_AUTH_*` variable of the shell dropped). `--root <worktree>` checks another commit. It is
  also part of `npm test` (`test/ops.test.js`). `npm run config:check -- [file] [--against <copy>]` says whether
  the gateway would load a config before it is saved where the gateway reads it.

## clients/ is vendored
`clients/` is the only source of the verifiers (`sphere_auth.py`, `sphere-auth.mjs`,
`rust/sphere_auth.rs`), `sphere-kit`, `tv.js` and friends. The copies in each site (and `src/sphere-kit.js`,
`public/tv.js` here) are generated from `clients/consumers.json`. Never edit a vendored copy: change
`clients/`, run `npm run clients:sync` (it leaves a copy with uncommitted changes alone and says so), then rebuild/restart the sites. `npm run clients:check` (part of
`npm test`) fails on drift.

## Config: hot reload
- The gateway watches its config file (fs.watch on the folder plus a stat every 2 s; settles 500 ms).
  A change is built with the same code as at start (`buildConfig` in `src/config.js`), beside the
  running one, and swapped in only if all of it worked. A bad file is refused: the old config stays,
  one log line says why, and the portal's `/healthz` shows it under `config.error`.
- `config.rev` in `/healthz` is a hash of the file the instance runs; compare it across instances.
- Still need a restart (the old value stays in use, logged as `<field> changed: needs a restart`,
  listed in `/healthz` `config.needs_restart`): `port`, `domain`, `authHost`, `apiHost`, `requestLog`.
  Not in the file but also fixed at start: the store backend, Redis, the signing key, the bind address
  and trusted proxies (environment).
- In code: read config through the live reference `C` in `server.js` when it is used; never keep a value
  from it in a module-level constant. Within a site request, pass the routed `sitecfg` down instead of
  looking the host up again after an await (`test/config-swap.test.js`). Anything derived (sites, Anubis, API site views) must be rebuilt in
  the reload path. `test/config.test.js` covers reloads.
- api.spherein.space `/healthz` stays exactly `{"ok":true}` (public and documented that way).

## Sign-in log, lockout and alerts
- `src/security.js` is the one place that records sign-in attempts (store kind `signins`), counts failures per
  address and per account, slows and locks, and raises alerts. A new sign-in path must call `security.check`
  before its work and `failed(...)` / `security.success(...)` after it; never count failures anywhere else.
- Thresholds are `"security"` in the config (`SECURITY_DEFAULTS` in `src/config.js`, hot-reloaded).
- Read the log with `npm run signins -- [--failed] [--since 7d] [--user x] [--ip a] [--json]` (read-only).
- Alerts go to the log as `ALERT ...` and, when `SPHERE_AUTH_ALERT_OUTBOX` names a folder, as a `msg-*.json`
  file there. An account lock must stay impossible for a stranger to cause (it needs a passed first step or a
  known key id), it holds back only sign-ins that start with GitHub or Discord (`ACCOUNT_HELD`; the key alone
  is never held by it), and the enrolment link must stay usable while anything is locked. A failure a browser
  sent on behalf of another site's page (`crossSiteFetch`: a GET or HEAD with Sec-Fetch-Dest other than a document;
  never a POST, whose fetch metadata the client wrote itself) is logged with
  the flag `cross_site` and never counted, so no page can lock its visitors' addresses out; keep that true for
  new paths. An address has three counts (`classOf`): sign-in attempts lock; wrong links (guest links, invites,
  OAuth callbacks nothing started) and wrong enrolment links only slow down and alert, each in its own count, so
  a neighbour on a shared public address can lock nobody out of signing in or recovery. Give a new failure path
  a `method` (and `check(req, { method })` before it) so it lands in the right count.

## Taking access away
- Records change by field, never whole: `state`/backend `update(kind, key, fields)` merges in the database. Writing a
  whole record from memory can bring back access another instance took away meanwhile.
- A connection that outlives its request (websocket, stream, download, API call) is registered with `holdOpen`
  (`src/live.js`), which asks again whether its session, link, member or key may still, and cuts it when not. A new kind
  of long connection made for someone must do the same; sites do not check again themselves.
- What is taken away also goes to the other instance through Redis (`src/access-share.js`), for when PostgreSQL is away.
  Entries there are sealed, and may only ever narrow access. `test/revoke.test.js` covers all of this with two instances.

## The shared store is not trusted for who someone is
- With several instances the short-lived state (`src/shared.js`) is a Redis that other things may reach too. Nothing
  read from it may by itself say who a visitor is: a device approval carries the gateway's seal (`src/approval.js`,
  checked in `devicePoll`), and every other flow still ends in a key or passkey check. Anything new kept there that
  turns into a session must be sealed the same way.

## Key check before sensitive changes
- Portal changes that hand out or keep access (API keys made or edited, security keys added or removed,
  People made, changed or re-invited, guest links made or extended, device approval) call `needKey(res, s)` after their
  `canApprove` check: the key must have been shown in this session within `security.keyCheckMinutes`
  (session field `authAt`, `keyCheckedAt()` in `src/store.js`). A new change of that kind must call it too.
  Taking access away never does. The portal's `post()` answers the 403 (`keyCheck: true`) with a key touch
  at `/webauthn/check/*` and retries.

## Signing key
- `signing.pub` may list several keys and the verifiers accept any of them (at most 8). Replace the key with
  `npm run rotate-key` in the order its header gives; never put two keys in a site's `signing.pub` before
  every Rust site runs the multi-key verifier (an older copy refuses the file). `/healthz` `signing_key.kid`
  shows which key each instance signs with.

## Deploying
- The live gateway runs in the k3s cluster (2 replicas). Code changes deploy with
  `scripts/apply-gateway.sh` in the k8s kit (sphere-server/k8s); see the owner's private notes.
- Never start the old Windows `SphereAuth` task or `npm start` against the live data folder: it would
  replace the public signing key and every site would refuse sign-ins.
- `.githooks/pre-push` runs `npm run test:full` before a push (`SPHERE_CHECKS=off` skips it). Enable per clone:
  `git config privacy-guard.localhooks .githooks`.
- A privacy guard checks every commit and push: no machine paths, names, emails or secret locations
  in the repo.

## Bugs and regressions
- Before fixing a bug, write a test that fails because of it, then fix it and watch the test pass. Keep the test.
- For a production incident, reproduce it locally from the live state (a copy of the data, never the live store) before changing code, and call it fixed only when that same reproduction is clean.
