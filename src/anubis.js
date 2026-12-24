// Anubis (the browser check NewsMap uses) for the parts of spherein.space a stranger can reach.
//
// The gateway asks one Anubis, run in subrequest mode (TARGET=" "), about each request from a
// visitor who is not signed in, on the hosts listed in the config's "anubis" section (the public
// sites and the portal's sign-in pages). Signed-in visitors, People, API keys, open paths
// (health checks, icons, a site's secret openFile paths) and this PC itself are never asked:
// the sign-in wall already covers the private sites, and native clients (the VPN tunnel, noo's
// bridge, Orbi's play socket, the TV apps) could not solve a challenge.
//
//   "anubis": { "url": "http://anubis.sphere.svc.cluster.local:8923",
//               "hosts": ["spherein.space", "auth.spherein.space"],
//               "exempt": { "auth.spherein.space": ["/device/start"] },
//               "cookiePrefix": "sphere-anubis" }
//
// Anubis answers the check with 200 (pass, or an allowed crawler), 401 (no valid pass: the
// visitor is sent to /.within.website/, the challenge page, which this gateway proxies to
// Anubis on the same host so its cookie lands there) or 403 (denied). Anything else, or no
// answer within CHECK_WAIT, lets the request through and is logged: a stuck check must not
// take the homepage down, and the per-address rate limits still apply. After BREAKER.failures
// such checks in a row the gate stops asking for BREAKER.openMs (requests go straight through,
// instead of each waiting out CHECK_WAIT first), then lets one check try again.
import http from 'node:http';

const CHECK_PATH = '/.within.website/x/cmd/anubis/api/check';
export const ANUBIS_PREFIX = '/.within.website/';
const CHECK_WAIT = 3000;
const BREAKER = { failures: 3, openMs: 30e3 };
// Headers Anubis's rules may read (user agent, language, fetch metadata); nothing else of the
// visitor's travels to it, and of the cookies only its own.
const PASSED = ['user-agent', 'accept', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'sec-fetch-site',
  'sec-fetch-dest', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform'];
const NO_STORE = { 'cache-control': 'no-store', 'cdn-cache-control': 'no-store', 'cloudflare-cdn-cache-control': 'no-store' };
// The gate's own short answers (redirect to the challenge, denied, not a browser) carry the same
// basics as every other answer of the gateway.
const OWN = { ...NO_STORE, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY',
  'strict-transport-security': 'max-age=31536000; includeSubDomains' };

// `opts` (tests): checkMs, failures, openMs.
export function createAnubis(cfg, log, opts = {}) {
  const checkMs = opts.checkMs ?? CHECK_WAIT, failures = opts.failures ?? BREAKER.failures, openMs = opts.openMs ?? BREAKER.openMs;
  if (!cfg || !cfg.url || !Array.isArray(cfg.hosts) || !cfg.hosts.length) return null;
  const base = new URL(cfg.url);
  if (base.protocol !== 'http:') throw new Error('anubis.url must be http://');
  const hosts = new Set(cfg.hosts.map((h) => String(h).toLowerCase()));
  const exempt = new Map(Object.entries(cfg.exempt || {}).map(([h, list]) => [h.toLowerCase(), new Set(list)]));
  const prefix = String(cfg.cookiePrefix || 'sphere-anubis');
  const agent = new http.Agent({ keepAlive: true, maxSockets: 64 });
  const target = { hostname: base.hostname, port: base.port || 80, agent };

  // Only Anubis's cookies go to Anubis (never the portal session, a guest pass or a site's own).
  const ownCookies = (req) => String(req.headers.cookie || '').split(';').map((c) => c.trim())
    .filter((c) => c.startsWith(prefix)).join('; ');
  const forwarded = (req, host, ip) => ({
    host, 'x-real-ip': ip, 'x-forwarded-for': ip, 'x-forwarded-proto': 'https', 'x-forwarded-host': host,
  });

  let lastComplaint = 0;
  const complain = (msg) => {
    if (Date.now() - lastComplaint < 60e3) return;
    lastComplaint = Date.now();
    log(`anubis: ${msg}; letting requests through`);
  };

  // The breaker: checks that failed in a row, until when the gate does not ask, and whether
  // the one trial check after that is out.
  const brk = { fails: 0, openUntil: 0, trial: false };
  function settle(ok, isTrial) {
    if (isTrial) brk.trial = false;
    if (ok) { brk.fails = 0; brk.openUntil = 0; return; }
    if (++brk.fails >= failures || isTrial) {
      if (!brk.openUntil || isTrial) log(`anubis: ${brk.fails} checks failed in a row; not asking for ${Math.round(openMs / 1000)} s`);
      brk.openUntil = Date.now() + openMs;
    }
  }

  // 'pass' | 'challenge' | 'deny' | 'unavailable'
  function check(req, host, ip) {
    let isTrial = false;
    if (brk.openUntil) {
      if (Date.now() < brk.openUntil || brk.trial) return Promise.resolve('unavailable');
      brk.trial = isTrial = true;
    }
    return new Promise((resolve) => {
      const headers = forwarded(req, host, ip);
      headers['x-forwarded-uri'] = req.url;
      for (const k of PASSED) if (req.headers[k] !== undefined) headers[k] = req.headers[k];
      const c = ownCookies(req);
      if (c) headers.cookie = c;
      let done = false;
      const end = (v) => { if (!done) { done = true; settle(v !== 'unavailable', isTrial); resolve(v); } };
      const rq = http.request({ ...target, path: CHECK_PATH, method: 'GET', headers }, (r) => {
        r.resume();
        const s = r.statusCode;
        if (s === 200) return end('pass');
        if (s === 401) return end('challenge');
        if (s === 403) return end('deny');
        complain(`check answered ${s}`);
        end('unavailable');
      });
      rq.setTimeout(checkMs, () => rq.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })));
      rq.on('error', (e) => { complain(`check failed (${e.code || e.message})`); end('unavailable'); });
      rq.end();
    });
  }

  // The challenge page, its scripts and the pass endpoint, on the visitor's own host.
  function proxyChallenge(req, res, host, ip, fix) {
    const headers = forwarded(req, host, ip);
    for (const k of PASSED) if (req.headers[k] !== undefined) headers[k] = req.headers[k];
    const c = ownCookies(req);
    if (c) headers.cookie = c;
    const rq = http.request({ ...target, path: req.url, method: req.method, headers }, (r) => {
      const h = {};
      for (const [k, v] of Object.entries(r.headers)) if (!['connection', 'keep-alive', 'transfer-encoding'].includes(k)) h[k] = v;
      res.writeHead(r.statusCode, fix({ ...h, ...NO_STORE }));
      r.pipe(res);
      r.on('error', () => res.destroy());
    });
    rq.setTimeout(15e3, () => rq.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })));
    rq.on('error', (e) => {
      complain(`challenge page failed (${e.code || e.message})`);
      if (res.headersSent) return res.destroy();
      // Anubis is away: back to where the visitor was going, which the check now lets through.
      const redir = new URL(req.url, `https://${host}`).searchParams.get('redir');
      // A path on this host, whatever the link said: "//other.example" (or "/\\other.example") in a
      // Location is another site to a browser, so the path starts with exactly one slash.
      let to = '/';
      try { const u = new URL(redir || '/', `https://${host}`); if (u.host === host) to = '/' + (u.pathname + u.search).replace(/^[/\\]+/, ''); } catch { /* front page */ }
      res.writeHead(307, { location: to, ...OWN });
      res.end();
    });
    req.pipe(rq);
  }

  // Handles the request and returns true when Anubis decides it; false lets it carry on.
  // `skip` is true for visitors the gateway already knows (signed in, a member, this PC);
  // `open` for paths that must work without a browser.
  async function gate(req, res, { host, path, ip, skip, open, fix, t }) {
    if (!hosts.has(host)) return false;
    if (path.startsWith(ANUBIS_PREFIX)) {
      if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'POST') {
        res.writeHead(405, { 'content-type': 'text/plain', ...OWN }); res.end('Method not allowed'); return true;
      }
      t.outcome = 'anubis';
      proxyChallenge(req, res, host, ip, fix);
      return true;
    }
    if (skip || open || req.method === 'OPTIONS' || exempt.get(host)?.has(path)) return false;
    const verdict = await check(req, host, ip);
    t.anubis = verdict;
    if (verdict === 'pass' || verdict === 'unavailable') return false;
    t.outcome = 'anubis_' + verdict;
    if (verdict === 'deny') {
      res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', ...OWN });
      res.end('Access denied.');
      return true;
    }
    if (req.method === 'GET' || req.method === 'HEAD') {
      res.writeHead(307, { location: `${ANUBIS_PREFIX}?redir=${encodeURIComponent(`https://${host}${req.url}`)}`, ...OWN });
      res.end();
      return true;
    }
    res.writeHead(401, { 'content-type': 'application/json', ...OWN });
    res.end(JSON.stringify({ error: `Open https://${host}/ in a browser first.` }));
    return true;
  }

  return { gate, hosts, breaker: () => ({ ...brk }) };
}
