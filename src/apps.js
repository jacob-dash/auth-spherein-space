// App connectors for api.<domain>: /v1/flights, /v1/stays, /v1/music, /v1/manga, /v1/west, /v1/anime,
// /v1/news, /v1/vpn, /v1/{game}/online, /v1/threads, /v1/nova, /v1/captcha, /v1/crm, /v1/jobs, /v1/translate, /v1/eve, /v1/relays, /v1/status/apps and /v1/metrics, plus the
// per-app parts of /v1/summary.
//
// The gateway calls a fixed set of GET endpoints on each app's local port, the way it proxies a
// signed-in visitor: Host = the site's public name, X-Sphere-Auth = a fresh v2 assertion for the
// key's owner with amr ["api"] (no "hwk", no "guest"). Then it keeps only the fields listed here.
// Three sources are not sites: sphere-metrics (loopback only), NewsMap's node port (news and the
// one AniList client on the PC, asked as "this PC") and the thread tracker (loopback only). Nothing the caller sends reaches
// an app except the few checked query values below. Every upstream path is fixed, and every call
// is a GET except the write routes below.
//
// Writes: the API is read-only by design, with the few exceptions the owner allowed (translating an
// image, skipping a captcha check). A write route sits in `routes` under "POST /v1/...", with its
// own `bucket` (APP_BUCKETS) and `maxBody`; its run gets the request body as a fourth argument and
// calls the app with send(). api.js checks that the key has the route's scope AND "write" before
// it reads the body, and /mcp never offers a write. The app is called with amr ["api", "write"]
// and must list the route with its method ("POST /api/...") in its apiRoutes (clients/: amrAllows).
// A write is never shared with another call or repeated.
//
// Freshness: an answer is never older than what the app itself holds. The gateway only joins
// calls that arrive within FRESH ms of each other into one upstream request (so a burst of
// scripts costs the app one request) and never serves an answer after a failed refresh: an app
// that is down is an error, not old data. Only searches, whose results are not live state,
// are kept a minute.
//
// Wire format (docs/conventions.md): snake_case, times ISO 8601 UTC with an `_at` suffix (or
// `time` for "as of"), durations and sizes carry their unit (`_seconds`, `_ms`, `_mb`, `_bytes`,
// `_kbps`), counts are integers, missing values are null (never "" or 0 standing in for unknown),
// years are integers, lists that can be cut carry `total`.
//
// What answers never contain: connection links or credentials (VPN profiles), IP addresses,
// local ports or paths, upstream error text (it can quote URLs with keys), stream or player
// links, playback positions, process ids or exe names, account names.
import http from 'node:http';
import { WebError } from './web.js';

const TIMEOUT = 15e3;
const MAX_BODY = 8 * 1024 * 1024;
const FRESH = 5e3;        // calls this close together share one upstream request
const SEARCH = 60e3;      // search results are kept a minute
const STAYS_TIMEOUT = 100e3;   // a car search runs a headless browser for up to 45 s, after a queue
const NEWS_MAX_BODY = 24 * 1024 * 1024;   // every live event (about 9 MB)

export const APP_SCOPES = {
  flights: 'Flight fare watch: best fares, deals, collector status',
  media: 'Music library and playlists, manga and anime lists, new chapters and episodes, West watch list and calendar',
  vpn: 'VPN health, exits and traffic totals (never connection links or addresses)',
  metrics: 'CPU and memory per app, now and history',
  news: 'News map: live events, one event in full, the archive, the morning brief, sources and model spend',
  stays: 'Hotel and rental car prices on demand (slow: a car search can take a minute; 12 searches an hour)',
  threads: 'Tracked forum threads relayed to Discord, and finding live threads to track',
  // Connectors being added app by app (board cards "API: ..."): until an app's routes land, its scope
  // reads nothing. Writes (translate an image, skip a captcha check) also need the "write" scope.
  nova: 'Nova: status, model spend and plan usage, the T3 jobs she started, upcoming schedules (never chat, memory or mail)',
  // The brief reads the inbox and calendar, so it is never implied by "nova".
  nova_brief: "Nova's morning brief as text: personal (it names new mail, calendar events and reminders)",
  captcha: 'Captcha desk: solve counts and the open queue (counts only); skipping a check needs a write key',
  crm: 'CRM: pipeline counts and values, what is due today, weekly outreach numbers (never contacts, calls or emails)',
  relays: 'Discord relays: accounts connected, rules and relay counts (never messages, members or tokens)',
  translate: "Image translation: status and today's count; translating an image needs a write key",
  subdomains: 'Subdomain Finder: scans and what they found; starting a scan needs a write key',
  jobs: 'Job search: feeds polled, new postings and the application pipeline (never the profile or answers)',
  eve: 'EVE intel (donut): sightings in the last hour and day, where the clients are, one system, wormholes, gate jumps and the launcher version (never pilot, corporation or alliance names)',
};
// Extra per-key limits for slow or costly routes, on top of the general one (api.js rate()).
// `what` names the calls in the 429 message and the reference.
export const APP_BUCKETS = {
  stays: { limit: 12, windowMs: 3600e3, what: 'Hotel and car searches' },
  translate: { limit: 30, windowMs: 3600e3, what: 'Translations' },
  captcha: { limit: 20, windowMs: 3600e3, what: 'Captcha skips' },
  subdomains: { limit: 20, windowMs: 3600e3, what: 'Subdomain scans' },
};
// The largest body a write route may take unless it says otherwise (translate sets its own, 12 MB).
export const WRITE_MAX_BODY = 64 * 1024;
export const DEFAULT_SOURCES = {
  metrics: { url: 'http://127.0.0.1:8890' },
  // NewsMap's node port answers only Host localhost:3000 and treats a loopback caller as this PC. From the cluster
  // (config-sync.sh) the source is NewsMap's cluster port instead, where a caller is the owner only with NewsMap's
  // cluster key: "keyHeader" names the header and "keyEnv" the environment variable that holds the key.
  newsmap: { url: 'http://127.0.0.1:3001', host: 'localhost:3000' },
  // The thread tracker answers only Host 127.0.0.1:<port> or localhost:<port>.
  threads: { url: 'http://127.0.0.1:8875' },
};

const iso = (t) => (Number.isFinite(t) && t > 0 ? new Date(t).toISOString() : null);
const isoS = (sec) => (Number.isFinite(sec) && sec > 0 ? new Date(sec * 1000).toISOString() : null);
// Apps mix Unix seconds, ms and ISO strings: any of them in, ISO UTC out.
const when = (at) => {
  if (typeof at === 'string') { const t = Date.parse(at); return Number.isFinite(t) ? new Date(t).toISOString() : null; }
  return at > 1e12 ? iso(at) : isoS(at);
};
const num = (v) => (v !== null && v !== '' && v !== undefined && Number.isFinite(Number(v)) ? Number(v) : null);
const int = (v) => { const n = num(v); return n === null ? null : Math.round(n); };
const year = (v) => { const m = /\d{4}/.exec(String(v ?? '')); return m ? Number(m[0]) : null; };
const text = (v) => (typeof v === 'string' && v.trim() ? v : null);
const intParam = (u, name, def, min, max) => {
  const v = u.searchParams.get(name);
  if (v === null || v === '') return def;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new WebError('bad_param', `${name} is a whole number from ${min} to ${max}.`, 400);
  return n;
};
const boolParam = (u, name) => {
  const v = u.searchParams.get(name);
  if (v === null || v === '') return false;
  if (v === 'true' || v === '1') return true;
  if (v === 'false' || v === '0') return false;
  throw new WebError('bad_param', `${name} is true or false.`, 400);
};
const enumParam = (u, name, list, def) => {
  const v = u.searchParams.get(name) ?? def;
  if (!list.includes(v)) throw new WebError('bad_param', `${name} is one of: ${list.join(', ')}.`, 400);
  return v;
};
const query = (u, min = 2, max = 100) => {
  const q = String(u.searchParams.get('q') || '').trim();
  if (q.length < min || q.length > max) throw new WebError('bad_query', `q is ${min} to ${max} characters.`, 400);
  return q;
};
const page = (list, limit, offset = 0) => ({ total: list.length, items: list.slice(offset, offset + limit) });

// extra (tests only): ({ call, send }) => more routes, keyed like `routes`.
export function createApps({ sites, assertFor, sources = {}, log = () => {}, fresh = FRESH, extra = null }) {
  const src = Object.fromEntries(Object.entries(DEFAULT_SOURCES).map(([n, d]) => [n, { ...d, ...(sources[n] || {}) }]));
  // Sites by the first label of their host (flights, music, ...). Only these get connectors.
  const site = (label) => sites.find((s) => !s.hidden && s.host.toLowerCase().split('.')[0] === label) || null;

  // ---------- upstream ----------
  const inflight = new Map();   // key -> { at, ttl, p }
  function fetchJson(origin, hostHeader, path, headers, { timeout = TIMEOUT, maxBody = MAX_BODY } = {}) {
    const u = new URL(origin);
    return new Promise((resolve, reject) => {
      const rq = http.get({ hostname: u.hostname === 'localhost' ? '127.0.0.1' : u.hostname, port: u.port || 80, path,
        headers: { host: hostHeader, accept: 'application/json', ...headers }, timeout }, (r) => {
        const chunks = []; let size = 0;
        r.on('data', (c) => { size += c.length; if (size > maxBody) { rq.destroy(new Error('answer too large')); return; } chunks.push(c); });
        r.on('end', () => {
          if (r.statusCode < 200 || r.statusCode >= 300) return reject(Object.assign(new Error(`status ${r.statusCode}`), { status: r.statusCode }));
          try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(new Error('not json')); }
        });
        r.on('error', reject);
      });
      rq.on('timeout', () => rq.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
      rq.on('error', reject);
    });
  }
  // A failed request is dropped at once, so the next call asks again instead of repeating the error
  // (or worse, an older answer).
  function shared(key, ttl, make) {
    const hit = inflight.get(key);
    if (hit && Date.now() - hit.at < hit.ttl) return hit.p;
    const p = make().catch((e) => { if (inflight.get(key)?.p === p) inflight.delete(key); throw e; });
    inflight.set(key, { at: Date.now(), ttl, p });
    if (inflight.size > 200) for (const [ck, v] of inflight) if (Date.now() - v.at > v.ttl) inflight.delete(ck);
    return p;
  }
  // One app endpoint, as the key's owner. ttl 0: never shared or kept, for answers of many MB.
  function call(label, path, k, ttl = fresh, opts) {
    const s = site(label);
    if (!s) return Promise.reject(new WebError('not_configured', 'That app is not set up on this server.', 404));
    const ask = () => fetchJson(s.upstream, s.host.toLowerCase(), path, { 'x-sphere-auth': assertFor(s, k) }, opts).catch((e) => { throw upstreamError(s.name, e); });
    return ttl === 0 ? ask() : shared(`${label} ${path}`, ttl, ask);
  }
  // A write: one POST to the app as the key's owner, amr ["api", "write"]. Never shared or cached,
  // never retried. `body` is a Buffer or string, sent as `type`.
  function send(label, path, k, body, { type = 'application/json', timeout = TIMEOUT, maxBody = MAX_BODY } = {}) {
    const s = site(label);
    if (!s) return Promise.reject(new WebError('not_configured', 'That app is not set up on this server.', 404));
    const u = new URL(s.upstream), data = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ''), 'utf8');
    return new Promise((resolve, reject) => {
      const rq = http.request({ method: 'POST', hostname: u.hostname === 'localhost' ? '127.0.0.1' : u.hostname, port: u.port || 80, path,
        headers: { host: s.host.toLowerCase(), accept: 'application/json', 'content-type': type, 'content-length': data.length,
          'x-sphere-auth': assertFor(s, k, { write: true }) }, timeout }, (r) => {
        const chunks = []; let size = 0;
        r.on('data', (c) => { size += c.length; if (size > maxBody) { rq.destroy(new Error('answer too large')); return; } chunks.push(c); });
        r.on('end', () => {
          if (r.statusCode < 200 || r.statusCode >= 300) return reject(Object.assign(new Error(`status ${r.statusCode}`), { status: r.statusCode }));
          try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(new Error('not json')); }
        });
        r.on('error', reject);
      });
      rq.on('timeout', () => rq.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
      rq.on('error', reject);
      rq.end(data);
    }).catch((e) => { throw upstreamError(s.name, e); });
  }
  // A local source that is not a site (no assertion).
  function local(name, label, path, ttl = fresh, opts) {
    const s = src[name], host = s.host || new URL(s.url).host;
    const key = s.keyHeader && s.keyEnv ? String(process.env[s.keyEnv] || '').trim() : '';
    return shared(`${name} ${path}`, ttl, () => fetchJson(s.url, host, path, key ? { [String(s.keyHeader).toLowerCase()]: key } : {}, opts).catch((e) => { throw upstreamError(label, e); }));
  }
  // NewsMap: news and its AniList routes, a local source, not a site.
  const aniList = (path) => local('newsmap', 'Anime', path);
  const newsMap = (path, ttl, opts) => local('newsmap', 'News', path, ttl, opts);
  function upstreamError(name, e) {
    if (e instanceof WebError) return e;
    if (e.code === 'ETIMEDOUT') return new WebError('app_timeout', `${name} took too long to answer.`, 504);
    if (e.code === 'ECONNREFUSED' || e.code === 'ECONNRESET') return new WebError('app_down', `${name} is not running right now.`, 503);
    if (e.status === 400) return new WebError('bad_param', `${name} did not accept that request.`, 400);
    if (e.status === 404) return new WebError('not_found', `${name} has no such item.`, 404);
    if (e.status === 413) return new WebError('too_large', `${name} did not take a body that large.`, 413);
    if (e.status === 429 || e.status === 503) return new WebError('app_busy', `${name} is busy. Try again shortly.`, 503);
    log(`api: ${name}: ${e.message}`);
    // The app's own status stays on the error (never its text), for callers that tell cases apart.
    return Object.assign(new WebError('app_error', `${name} could not answer.`, 502), { upstreamStatus: e.status || null });
  }

  // ---------- flights ----------
  const legOf = (b) => ({ from: b.from, to: b.to, price: num(b.price), kind: text(b.kind), source: text(b.source),
    // Only plain Google Flights search links; other sites' deep links can carry session tokens.
    link: typeof b.link === 'string' && /^https:\/\/www\.google\.com\/travel\/flights[/?]/.test(b.link) ? b.link : null });
  const fare = (b, single) => (b ? { price: num(b.price), single_ticket_price: num(single), route: text(b.route) || (b.nodes || []).join(' > ') || null,
    tickets: int(b.tickets), leave: text(b.leave), arrive: text(b.arrive), come_back: text(b.comeBack), home: text(b.home),
    stay_days: int(b.stay), verified_at: when(b.verifiedAt || b.at), separate_journeys: !!b.separateJourneys,
    legs: (b.bookings || []).map(legOf) } : null);
  const watch = (w) => (w && typeof w === 'object' ? { origin: w.origin, destination: w.dest, start: w.start, end: w.end, stay_min_days: int(w.stayMin), stay_max_days: int(w.stayMax) } : null);
  const MODES = { rt: 'round_trip', ow: 'one_way', back: 'one_way_home' };

  // ---------- music ----------
  const track = (t) => ({ id: t.id, title: t.title, artist: text(t.artist), album: text(t.album), album_artist: text(t.album_artist),
    track_no: int(t.track_no), year: year(t.year), duration_seconds: int(t.duration), codec: text(t.codec),
    bitrate_kbps: num(t.bitrate) === null ? null : Math.round(t.bitrate / 1000), liked: !!t.liked,
    plays: int(t.plays) ?? 0, last_played_at: when(t.last_played), added_at: when(t.added_at) });
  const playlist = (p) => ({ id: p.id, name: p.name, description: text(p.description), track_count: int(p.count),
    duration_seconds: int(p.duration), created_at: when(p.created_at), updated_at: when(p.updated_at) });
  const SORTS = {
    added: (a, b) => (b.added_at || 0) - (a.added_at || 0),
    plays: (a, b) => (b.plays || 0) - (a.plays || 0) || (b.last_played || 0) - (a.last_played || 0),
    played: (a, b) => (b.last_played || 0) - (a.last_played || 0),
    title: (a, b) => String(a.title).localeCompare(String(b.title)),
    artist: (a, b) => String(a.artist).localeCompare(String(b.artist)) || String(a.album).localeCompare(String(b.album)) || (a.track_no || 0) - (b.track_no || 0),
  };

  // ---------- manga and anime (both AniList media) ----------
  const media = (m, kind) => ({ id: m.id, title: m.title, english: text(m.english), format: text(m.format),
    status: text(m.mediaStatus), year: year(m.year ?? m.season), score: int(m.score), genres: Array.isArray(m.genres) ? m.genres : [],
    adult: !!m.adult, cover: text(m.coverLarge) || text(m.cover), url: text(m.url) || (m.id ? `https://anilist.co/${kind}/${m.id}` : null) });
  const manga = (m) => ({ ...media(m, 'manga'), chapters: int(m.chapters) });
  const anime = (m) => ({ ...media(m, 'anime'), episodes: int(m.episodes), episode_minutes: int(m.duration) });
  function readingList(r) {
    const entries = (r.entries || []).map((e) => {
      const latest = num(e.latest?.n), progress = int(e.progress) ?? 0;
      return { ...manga(e), progress, list_status: text(e.status), latest_chapter: latest, latest_at: when(e.latest?.at),
        unread: latest !== null ? Math.max(0, Math.floor(latest) - progress) : null, updated_at: when(e.updatedAt) };
    });
    return { connected: !!r.connected, unread_total: entries.reduce((a, e) => a + (e.unread || 0), 0), entries };
  }
  function watchingList(r) {
    const entries = (r.entries || []).map((e) => {
      const progress = int(e.progress) ?? 0, next = int(e.next?.episode);
      const aired = next !== null ? next - 1 : e.mediaStatus === 'FINISHED' ? int(e.episodes) : null;
      return { ...anime(e), progress, list_status: text(e.status), aired_episodes: aired,
        behind: aired !== null ? Math.max(0, aired - progress) : null,
        next_episode: next, next_airs_at: when(e.next?.at), updated_at: when(e.updatedAt) };
    });
    return { connected: !!r.connected, behind_total: entries.reduce((a, e) => a + (e.behind || 0), 0), entries };
  }

  // ---------- west ----------
  const card = (c) => ({ id: c.id, type: c.type, name: c.name, year: year(c.year), rating: num(c.rating),
    genres: Array.isArray(c.genres) ? c.genres : [], poster: text(c.poster), description: text(c.text) });

  // ---------- vpn ----------
  const exitView = (r) => (r && typeof r === 'object' ? { ok: !!r.ok, tested_at: when(r.started),
    country: text(r.country), colo: text(r.colo), warp: r.warp === 'on' ? true : r.warp === 'off' ? false : null,
    tor: typeof r.isTor === 'boolean' ? r.isTor : null, latency_ms: num(r.latencyMs), mbps: num(r.mbps), grade: text(r.grade) } : null);
  const healthView = (h = {}) => ({ ok: !!h.ok, sing_box: !!h.singbox, tor: !!h.tor, tor_bootstrap_percent: int(h.torBootstrap),
    warp: typeof h.warp === 'boolean' ? h.warp : null, remote: typeof h.remote === 'boolean' ? h.remote : null });

  // ---------- status page ----------
  const STATUS_RANK = { down: 3, degraded: 2, unknown: 1, up: 0 };

  // ---------- metrics ----------
  const SINCE = /^(\d{1,3})(m|h|d)$/;
  const MS = { m: 60e3, h: 3600e3, d: 86400e3 };
  const appId = /^[a-z0-9_-]{1,40}$/;

  // ---------- news (NewsMap) ----------
  const newsHost = () => site('news')?.host.toLowerCase() || null;
  const eventLink = (id) => (newsHost() && id ? `https://${newsHost()}/e/${encodeURIComponent(id)}` : null);
  const newsEvent = (e) => ({ id: e.id, headline: e.headline, summary: text(e.summary), category: text(e.category),
    severity: int(e.severity), score: int(e.score), status: text(e.status), place: text(e.place),
    country: text(e.countryCode) || text(e.country), precision: text(e.precision), lat: num(e.lat), lon: num(e.lon),
    source_count: int(e.sourceCount) ?? (Array.isArray(e.sources) ? e.sources.length : 0), trust: int(e.maxTrust),
    first_seen_at: when(e.firstSeen), last_update_at: when(e.lastUpdate), url: eventLink(e.id) });
  const newsSource = (s) => ({ name: text(s.name), title: text(s.title), title_en: text(s.titleEn), url: text(s.url),
    at: when(s.ts), country: text(s.country), lang: text(s.lang), trust: int(s.trust) });
  const newsUpdate = (x) => ({ at: when(x.ts), headline: text(x.headline), summary: text(x.summary), source: text(x.source), url: text(x.url) });
  const newsDetail = (e, archived) => ({ ...newsEvent(e), archived, sources: (e.sources || []).map(newsSource), updates: (e.updates || []).map(newsUpdate) });
  const DAY = /^\d{4}-\d{2}-\d{2}$/;
  const dayParam = (u, name, required = false) => {
    const v = u.searchParams.get(name);
    if (v === null || v === '') { if (required) throw new WebError('bad_param', `${name} is a date (YYYY-MM-DD).`, 400); return null; }
    if (!DAY.test(v) || new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) !== v) throw new WebError('bad_param', `${name} is a date (YYYY-MM-DD).`, 400);
    return v;
  };
  const NEWS_SORTS = {
    recent: (a, b) => String(b.lastUpdate || '').localeCompare(String(a.lastUpdate || '')),
    severity: (a, b) => (b.severity || 0) - (a.severity || 0) || (b.score || 0) - (a.score || 0) || String(b.lastUpdate || '').localeCompare(String(a.lastUpdate || '')),
  };
  // The live list from NewsMap: it keeps two lists (the last day and everything live), so any
  // window up to 24 h reads the first and anything longer the second.
  const liveEvents = (hours) => newsMap(`/api/events?hours=${hours <= 24 ? 24 : 9999}`, fresh, { maxBody: NEWS_MAX_BODY });

  // ---------- stays (Flights' hotel and car search) ----------
  const placeParam = (u) => {
    const v = String(u.searchParams.get('place') || '').replace(/\s+/g, ' ').trim();
    if (v.length < 2 || v.length > 80 || /[\u0000-\u001f\u007f]/.test(v)) throw new WebError('bad_param', 'place is a city, an address or an airport code (2 to 80 characters).', 400);
    return v;
  };
  const hourParam = (u, name) => intParam(u, name, null, 0, 23);
  async function stays(kind, qs, k) {
    try {
      return await call('flights', `/api/${kind}?${qs}`, k, fresh, { timeout: STAYS_TIMEOUT });
    } catch (e) {
      if (e.code === 'bad_param') throw new WebError('bad_param', kind === 'hotels'
        ? 'Flights did not accept that search: check-in must be today or later and within about 11 months, at most 30 nights, 1 to 6 adults.'
        : 'Flights did not accept that search: pick-up must be today or later and within about 11 months, at most 60 days, and the place needs an airport nearby.', 400);
      // Flights answers 502 when Google or Kayak failed; anything else is Flights itself.
      if (e.code === 'app_error' && e.upstreamStatus === 502) throw new WebError('source_failed', kind === 'hotels' ? 'Google Hotels gave no results this time. Try again in a few minutes.' : 'Kayak gave no results this time. Try again in a few minutes.', 502);
      throw e;
    }
  }
  const googleLink = (v) => (typeof v === 'string' && /^https:\/\/www\.google\.com\/travel\//.test(v) ? v : null);
  const kayakLink = (v) => (typeof v === 'string' && /^https:\/\/www\.kayak\.com\/cars\//.test(v) ? v : null);
  const hotel = (h) => ({ name: h.name, kind: text(h.kind), stars: num(h.stars), rating: num(h.rating), reviews: int(h.reviews),
    nightly: num(h.nightly), total: num(h.total), before_tax: num(h.beforeTax), deal: text(h.deal), address: text(h.address),
    lat: num(h.lat), lon: num(h.lng), link: googleLink(h.link) });
  const car = (c) => ({ car: text(c.car), class: text(c.class), seats: int(c.seats), bags: int(c.bags),
    automatic: typeof c.automatic === 'boolean' ? c.automatic : null, agency: text(c.agency), site: text(c.site),
    total: num(c.total), per_day: num(c.perDay), free_cancellation: !!c.freeCancellation, pay_at_pickup: !!c.payAtPickup,
    mileage: text(c.mileage), pickup_location: text(c.pickupAt), score: num(c.score) });

  // ---------- who is online on the game proxies (noo and Orbi panels) ----------
  // The panel's own instance list, cut down to how each bot is doing. Never its name, server,
  // account, address, port, position or the play/bridge link, and nothing that controls it.
  const GAME_SITE = { minecraft: 'noo', hytale: 'orbi' };
  function bot(game, i) {
    const st = (i.reachable && i.status && typeof i.status === 'object') ? i.status : {};
    const p = st.player && typeof st.player === 'object' ? st.player : {};
    return { id: String(i.id), process: text(i.proc), reachable: !!i.reachable, state: i.reachable ? text(st.state) : null,
      connected_since: isoS(num(st.online_since)), status_at: isoS(num(i.status_at)), restarts: int(i.restarts) ?? 0,
      tps: num(st.tps) === null ? null : Math.round(st.tps * 10) / 10, health: num(p.health), controlled: !!st.controller,
      ...(game === 'minecraft' ? {
        ping_ms: num(p.ping_ms), spectators: Array.isArray(st.spectators) ? st.spectators.length : 0,
        queue: st.queue && typeof st.queue === 'object' ? { position: int(st.queue.position), eta_seconds: int(st.queue.eta_seconds), priority: !!st.queue.priority } : null,
      } : { players_online: int(st.players_online) }) };
  }
  async function online(game, k) {
    const list = await call(GAME_SITE[game], '/api/instances', k);
    const bots = (Array.isArray(list) ? list : []).map((i) => bot(game, i));
    return { game, time: iso(Date.now()), total: bots.length, online: bots.filter((b) => b.state === 'online').length,
      queued: bots.filter((b) => b.state === 'queue').length, bots };
  }

  // ---------- thread tracker ----------
  const board = (u) => {
    const v = String(u.searchParams.get('board') || '').replace(/\//g, '').trim().toLowerCase();
    if (!/^[a-z0-9]{1,6}$/.test(v)) throw new WebError('bad_param', 'board is a board name such as a or pol.', 400);
    return v;
  };
  const chanLink = (b, no) => (/^[a-z0-9]{1,6}$/.test(String(b)) && int(no) ? `https://boards.4chan.org/${b}/thread/${int(no)}` : null);
  const tracker = (t) => ({ id: t.id, name: text(t.name), board: t.board, query: text(t.query), thread: int(t.thread),
    subject: text(t.subject), url: chanLink(t.board, t.thread), state: text(t.state), replies: int(t.replies),
    relayed: int(t.relayed) ?? 0, skipped: int(t.skipped) ?? 0, failing: !!t.error,
    last_post_at: when(num(t.last_post_at)), created_at: when(num(t.created)) });

  // ---------- nova (her web port, as the owner with amr ["api"]) ----------
  // She lets that assertion through on these GETs only (waifu app/weblogin.py API_ROUTES).
  // Never chat, memory, mail, a T3 job's title (it is the prompt), places, calendars, reminder ids,
  // her billing text or the plan note (they can name files).
  const spend = (t) => (t && typeof t === 'object' ? { calls: int(t.calls) ?? 0, cost_usd: num(t.cost), unpriced_calls: int(t.unpriced_calls) ?? 0,
    input_tokens: int(t.input), output_tokens: int(t.output), cache_read_tokens: int(t.cache_read),
    subscription_calls: int(t.subscription_calls) ?? 0, subscription_value_usd: num(t.subscription_value) } : null);
  const planLimit = (l) => {
    const used = num(l.percent);
    return { name: text(l.name), model: text(l.model), percent_used: used, percent_left: used === null ? null : Math.max(0, Math.round((100 - used) * 10) / 10),
      resets_at: when(l.resets_at) };
  };
  const JOB_STATES = { needs: 'needs_answer', working: 'working', failed: 'failed', done: 'done' };
  const novaJob = (state) => (j) => ({ project: text(j.project), state: JOB_STATES[state], started_at: when(num(j.created)),
    updated_at: when(num(j.updated)), finished_at: state === 'failed' || state === 'done' ? when(num(j.updated)) : null });
  const novaStatus = async (k) => {
    const r = await call('nova', '/api/status', k);
    const boot = num(r.boot);
    return { time: iso(Date.now()), up: true, started_at: isoS(boot), uptime_seconds: boot ? Math.max(0, Math.round(Date.now() / 1000 - boot)) : null,
      model: text(r.model), busy: !!r.busy, waiting_messages: int(r.waiting) ?? 0 };
  };
  const novaUsage = (k) => call('nova', '/api/usage', k);

  // ---------- captcha desk (inside Nova, captcha.<domain>, as the owner with amr ["api"]) ----------
  // The desk lets that assertion through on GET /api/stats, GET /api/items and (amr "write") POST
  // /api/items/{id}/skip only (waifu app/captcha.py API_ROUTES), and lists open checks to the API
  // without their page address, job or what it was doing. Kept here: ids, site, kind, state, times.
  // Never a picture or the live view: solving stays in the page.
  const CAPTCHA_OPEN = ['waiting', 'checking'];
  const waited = (at, t) => { const ms = Date.parse(at); return Number.isFinite(ms) ? Math.max(0, Math.round((t - ms) / 1000)) : null; };
  const tally = (s) => ({ checks: int(s.checks) ?? 0, solved: int(s.solved) ?? 0, failed: int(s.gave_up) ?? 0, blocked: int(s.blocked) ?? 0, waiting: int(s.waiting) ?? 0 });
  const captchaQueue = async (k) => {
    const r = await call('captcha', '/api/items', k);
    const t = Date.now();
    const items = (Array.isArray(r.open) ? r.open : []).filter((i) => i && typeof i === 'object' && Number.isInteger(i.id))
      .map((i) => ({ id: i.id, site: text(i.site), kind: text(i.kind), state: CAPTCHA_OPEN.includes(i.state) ? i.state : 'waiting',
        waiting_seconds: waited(i.added_at, t), expires_at: when(i.expires_at) }));
    const per = new Map();
    for (const i of items) {
      const s = per.get(i.site) || { site: i.site, open: 0, oldest_waiting_seconds: null };
      s.open += 1;
      if (i.waiting_seconds !== null) s.oldest_waiting_seconds = Math.max(s.oldest_waiting_seconds ?? 0, i.waiting_seconds);
      per.set(i.site, s);
    }
    const waits = items.map((i) => i.waiting_seconds).filter((w) => w !== null);
    return { time: iso(t), open: items.length, oldest_waiting_seconds: waits.length ? Math.max(...waits) : null,
      sites: [...per.values()].sort((a, b) => b.open - a.open || (b.oldest_waiting_seconds ?? 0) - (a.oldest_waiting_seconds ?? 0)), items };
  };
  const captchaStats = async (k) => {
    const r = await call('captcha', '/api/stats', k);
    const sites = (Array.isArray(r.sites) ? r.sites : []).filter((s) => s && typeof s === 'object').map((s) => {
      // median_seconds is newer on the desk's side; median_minutes (0.1 min) before it.
      const mins = num(s.median_minutes);
      return { site: text(s.site), ...tally(s), median_solve_seconds: int(s.median_seconds) ?? (mins === null ? null : Math.round(mins * 60)),
        last_check_at: when(s.last_at) };
    });
    const totals = sites.reduce((a, s) => { for (const n of Object.keys(a)) a[n] += s[n]; return a; }, { checks: 0, solved: 0, failed: 0, blocked: 0, waiting: 0 });
    return { time: iso(Date.now()), days: int(r.days), totals, sites,
      today: r.today && typeof r.today === 'object' ? { since: when(r.today.since), ...tally(r.today) } : null };
  };

  // ---------- translate (translate.<domain>) ----------
  // The app lets the API through on GET /api/status (amr ["api"]) and POST /api/translate (amr ["api",
  // "write"]) only (translate server.py API_ROUTES). The image goes on as it came, typed by its own first
  // bytes (the caller's Content-Type is not trusted or passed); nothing else of the caller's but the
  // checked target and model. The app stores neither the image nor its text.
  const translateStatus = async (k) => {
    const r = await call('translate', '/api/status', k);
    return { time: iso(Date.now()), up: r.up !== false, busy: !!r.busy, backend: r.backend === 'local' ? 'local' : 'claude', model: text(r.model),
      fallback_model: text(r.fallback_model), translations_today: int(r.translations_today) ?? 0, failures_today: int(r.failures_today) ?? 0,
      average_seconds: num(r.average_seconds), started_at: when(num(r.started)) };
  };
  const IMAGE_TYPES = [['image/png', [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]], ['image/jpeg', [0xff, 0xd8, 0xff]], ['image/gif', [0x47, 0x49, 0x46, 0x38]]];
  const imageType = (b) => {
    if (!Buffer.isBuffer(b)) return null;
    for (const [type, magic] of IMAGE_TYPES) if (b.length > magic.length && magic.every((x, i) => b[i] === x)) return type;
    if (b.length > 12 && b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
    return null;
  };
  // ---------- Subdomain Finder (subdomainfinder.<domain>) ----------
  // The app lets the API through on GET /api/scans and /api/jobs/{id} (amr ["api"]) and POST /api/scans (amr ["api",
  // "write"]). The app checks the domain itself (public registrable domains only); here only its shape.
  const SCAN_STATES = ['waiting', 'running', 'done', 'failed'];
  const SCAN_BODY = 24 * 1024 * 1024;   // 20,000 names, the app's most
  const scanHead = (s) => ({ id: int(s.id), domain: text(s.domain), status: SCAN_STATES.includes(s.status) ? s.status : 'failed', url: text(s.url),
    started_at: when(s.started_at), finished_at: when(s.finished_at), private: s.private === true, wordlist: s.wordlist === true, error: text(s.error) });
  const scanStart = async (k, body) => {
    let b;
    try { b = JSON.parse(Buffer.from(body || '').toString('utf8')); } catch { b = null; }
    if (!b || typeof b !== 'object' || Array.isArray(b)) throw new WebError('bad_body', 'Send a JSON object such as {"domain":"example.com"}.', 400);
    if (typeof b.domain !== 'string' || !b.domain.trim() || b.domain.length > 253) throw new WebError('bad_param', 'domain is a registrable domain, such as example.com.', 400);
    for (const n of ['private', 'wordlist', 'fresh']) if (b[n] !== undefined && typeof b[n] !== 'boolean') throw new WebError('bad_param', `${n} is true or false.`, 400);
    const ask = { domain: b.domain.trim(), private: b.private === true, wordlist: b.wordlist === true, fresh: b.fresh === true };
    let r;
    try { r = await send('subdomainfinder', '/api/scans', k, JSON.stringify(ask)); } catch (e) {
      if (e.code === 'bad_param') throw new WebError('bad_param', 'domain must be a public registrable domain, such as example.com: no subdomain, address or path.', 400);
      throw e;
    }
    return { ...scanHead(r), reused: r.reused === true };
  };
  const scanOne = async (k, u, id) => {
    const limit = intParam(u, 'limit', 500, 1, 20000), offset = intParam(u, 'offset', 0, 0, 20000), up = boolParam(u, 'resolving');
    const r = await call('subdomainfinder', `/api/jobs/${id}`, k, 0, { maxBody: SCAN_BODY });
    const st = r.stats, p = r.progress, all = objs(r.results).filter((x) => !up || x.state === 'up');
    return { time: iso(Date.now()), ...scanHead(r),
      progress: p ? { step: text(p.step), names: int(p.names) ?? 0, looked_up: int(p.looked_up) ?? 0, to_look_up: int(p.to_look_up) ?? 0 } : null,
      counts: st ? { found: int(st.found) ?? 0, resolving: int(st.up) ?? 0, unique_ips: int(st.unique_ips) ?? 0, cloudflare_on: int(st.cloudflare_on) ?? 0, cloudflare_off: int(st.cloudflare_off) ?? 0,
        wildcard_names: int(st.wildcard_names) ?? 0 } : null,
      wildcard_dns: st ? (st.wildcard_dns || []).map(String) : [], wildcard_certificates: st ? (st.wildcard_certificates || []).map(String) : [],
      sources: objs(r.sources).map((s) => ({ id: text(s.id), name: text(s.label), state: text(s.state), names: int(s.names) ?? 0, note: text(s.note) })),
      notes: (Array.isArray(r.notes) ? r.notes : []).map(String),
      total: all.length, offset, subdomains: all.slice(offset, offset + limit).map((x) => ({ name: text(x.name), state: text(x.state), ips: (x.ips || []).map(String),
        cloudflare: typeof x.cloudflare === 'boolean' ? x.cloudflare : null, alias_of: text(x.cname), wildcard: x.wildcard === true, sources: (x.sources || []).map(String) })) };
  };

  const TRANSLATE_TARGET = /^[A-Za-z][A-Za-z ()]{1,39}$/;
  const TRANSLATE_TIMEOUT = 170e3;   // the app's own limits: 150 s for a local model, 180 s for Claude
  const translateImage = async (k, u, body) => {
    const type = imageType(body);
    if (!type) throw new WebError('not_an_image', 'Send the image itself as the body: PNG, JPEG, WebP or GIF.', 415);
    const target = u.searchParams.get('target') || 'English';
    if (!TRANSLATE_TARGET.test(target)) throw new WebError('bad_param', 'target is a language name, such as English or Japanese.', 400);
    const model = u.searchParams.get('model') ? enumParam(u, 'model', ['haiku', 'sonnet', 'local']) : null;
    const qs = new URLSearchParams({ target, ...(model ? { model } : {}) });
    const r = await send('translate', `/api/translate?${qs}`, k, body, { type, timeout: TRANSLATE_TIMEOUT });
    const box = (b) => (Array.isArray(b) && b.length === 4 && b.every((v) => Number.isFinite(v) && v >= 0 && v <= 1) ? b : null);
    const size = Array.isArray(r.size) ? r.size : [];
    return { source_language: text(r.source), target: text(r.target), model: text(r.model), fallback: r.fallback === true,
      text: text(r.text), original: text(r.original),
      blocks: objs(r.blocks).map((b) => ({ box: box(b.box), original: text(b.original), translation: text(b.translation) })),
      width: int(size[0]), height: int(size[1]), took_ms: int(r.ms), cost_usd: num(r.cost_usd) };
  };

  // ---------- CRM (crm.<domain>, as the owner with amr ["api"]) ----------
  // The CRM lets that assertion through on five GETs only (crm server/http.js API_ROUTES): /api/summary,
  // /api/today, /api/report, /api/outreach/status, /api/payments/status; /api/today answers it company
  // names and counts only. Kept here: counts, money in cents, company names, times. Never a contact,
  // phone, address, email address, call note, deal title, the do-not-call or suppression lists, or a key.
  const CRM_STAGES = ['new', 'contacted', 'interested', 'won', 'lost'];
  const CRM_OPEN = ['new', 'contacted', 'interested'];
  const CRM_EVENTS = { reply: 'replies', bounce: 'bounces', complaint: 'complaints', unsubscribe: 'unsubscribes' };
  const objs = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : []);
  // Setting and key names the CRM says are missing (`STRIPE_SECRET_KEY (not a ...)` keeps its name only).
  const names = (v) => (Array.isArray(v) ? v.map((x) => /^[A-Za-z][A-Za-z0-9_.]{0,63}/.exec(String(x))?.[0]).filter(Boolean) : []);
  const crmSummary = async (k) => {
    const r = await call('crm', '/api/summary', k);
    const by = new Map(objs(r.stages).map((s) => [s.stage, s]));
    const stages = CRM_STAGES.map((st) => ({ stage: st, deals: int(by.get(st)?.n) ?? 0, value_cents: int(by.get(st)?.value_cents) ?? 0 }));
    const sum = (pick, f) => stages.filter((s) => pick.includes(s.stage)).reduce((a, s) => a + s[f], 0);
    return { time: iso(Date.now()), stages,
      open_deals: sum(CRM_OPEN, 'deals'), open_value_cents: sum(CRM_OPEN, 'value_cents'), won_deals: sum(['won'], 'deals'), won_value_cents: sum(['won'], 'value_cents'),
      companies: int(r.companies), contacts: int(r.contacts), call_queue: int(r.call_queue), calls_7d: int(r.calls_7d), emails_7d: int(r.emails_7d),
      callbacks_due: int(r.callbacks_due) };
  };
  const crmToday = async (k) => {
    const r = await call('crm', '/api/today', k);
    const t = num(r.now) ?? Date.now();
    const callbacks = objs(r.callbacks).map((c) => ({ company_id: int(c.company_id), company: text(c.company_name), due_at: iso(num(c.callback_ms)),
      due: num(c.callback_ms) !== null && num(c.callback_ms) <= t }));
    const sequences = objs(r.outreach).map((o) => ({ name: text(o.name), emails: int(o.n) ?? 0, first_at: iso(num(o.first_ms)) }));
    const stalled = objs(r.stalled).map((d) => ({ company_id: int(d.company_id), company: text(d.company_name), stage: CRM_STAGES.includes(d.stage) ? d.stage : null,
      value_cents: int(d.value_cents), last_activity_at: iso(num(d.last_ms)) }));
    // Events and the call queue are counts; a CRM that sends the lists is counted here.
    const ev = r.events;
    const events = Object.fromEntries(Object.entries(CRM_EVENTS).map(([type, name]) => [name,
      Array.isArray(ev) ? ev.filter((v) => v?.type === type).length : int(ev?.[type]) ?? 0]));
    return { time: iso(t),
      callbacks: { due_now: callbacks.filter((c) => c.due).length, total: callbacks.length, items: callbacks },
      follow_ups: { emails_due_24h: sequences.reduce((a, s) => a + s.emails, 0), sequences },
      stalled_deals: { total: stalled.length, items: stalled },
      registry_expiring: objs(r.registry).map((x) => ({ area_code: /^\d{3}$/.test(String(x.area_code)) ? String(x.area_code) : null,
        expires_at: iso(num(x.expires_ms)), expired: !!x.expired, leads: int(x.leads) })),
      email_events_7d: events,
      call_queue: Array.isArray(r.queue) ? r.queue.length : int(r.queue) ?? 0 };
  };
  const crmOutreach = async (k) => {
    const [o, p] = await Promise.all([call('crm', '/api/outreach/status', k), call('crm', '/api/payments/status', k)]);
    return { time: iso(Date.now()),
      emails: { provider: text(o.provider), live: !!o.live, sender_ready: !!o.sender_ready, missing: names(o.missing),
        daily_cap: int(o.daily_cap), cap_used_24h: int(o.cap_used_24h) },
      payments: { mode: ['stub', 'test', 'live'].includes(p.mode) ? p.mode : null, live_approved: !!p.live_approved, allowed: !!p.allowed,
        webhook_ready: !!p.webhook_ready, missing: names(p.missing) } };
  };

  // ---------- jobs (jobs.<domain>, as the owner with amr ["api"]) ----------
  // Jobs lets that assertion through on three GETs only (jobs server/http.js API_ROUTES): /api/state,
  // /api/postings and /api/postings/{id}; to it /api/postings/{id} leaves out the kit, the notes and the fit
  // detail. Kept here: counts, times, and the postings themselves (public job ads: title, company, place, link,
  // text). Never the profile or saved answers (resume, phone number), the kit or its files, the owner's notes,
  // which skills matched, the sources' tokens, key names or an error's text.
  const JOB_STAGES = ['new', 'tailored', 'applied', 'interview', 'rejected'];
  const JOB_ACTIVE = ['applied', 'interview'];
  const webLink = (v) => (typeof v === 'string' && /^https?:\/\/[^\s]+$/i.test(v) && v.length <= 1000 ? v : null);
  const bool = (v) => (typeof v === 'boolean' ? v : null);
  const jobPosting = (p) => ({ id: int(p.id), title: text(p.title), company: text(p.company), location: text(p.location), remote: bool(p.remote),
    posted_at: when(p.posted_at), seen_at: when(p.seen_at), score: int(p.fit), status: JOB_STAGES.includes(p.status) ? p.status : null,
    link: webLink(p.url), source: text(p.kind), credit: text(p.credit) });
  const jobsState = async (k) => {
    const r = await call('jobs', '/api/state', k);
    const f = r.feeds && typeof r.feeds === 'object' ? r.feeds : {};
    const lp = f.last_pass && typeof f.last_pass === 'object' ? f.last_pass : null;
    return { time: iso(Date.now()),
      feeds: { enabled: int(f.enabled), failing: int(f.failing ?? r.sources?.failing), last_run_at: when(f.last_run_at) },
      last_pass: lp ? { started_at: when(lp.started_at), finished_at: when(lp.finished_at), sources_run: int(lp.sources_run) } : null,
      new_postings: { since_last_run: int(f.new_since_last_run), today: int(f.new_today), last_24h: int(f.new_24h) },
      postings_total: int(r.postings_total) };
  };
  const jobsPipeline = async (k) => {
    const r = await call('jobs', '/api/state', k);
    const stages = JOB_STAGES.map((st) => ({ stage: st, postings: int(r.counts?.[st]) ?? 0 }));
    return { time: iso(Date.now()), stages, in_progress: stages.filter((x) => JOB_ACTIVE.includes(x.stage)).reduce((a, x) => a + x.postings, 0) };
  };
  const jobOne = async (k, id) => {
    const p = await call('jobs', `/api/postings/${id}`, k);
    const history = objs(p.events).filter((e) => e.kind === 'status' && JOB_STAGES.includes(e.new))
      .map((e) => ({ at: when(e.at), from: JOB_STAGES.includes(e.old) ? e.old : null, to: e.new }));
    const description = text(p.description);
    return { ...jobPosting(p), posted_exact: p.posted_exact === true, closed_at: when(p.closed_at), applied_at: when(p.applied_at), salary: text(p.salary),
      apply_link: webLink(p.apply_url) || webLink(p.url), description, description_missing: description === null, history };
  };

  // ---------- EVE (donut.<domain>, the hub, as the owner with amr ["api"]) ----------
  // The hub lets that assertion through on its eveAPIRoutes only (hub-go api_eve.go), as GETs:
  // /api/eve/stats, /api/eve/coverage, /api/eve/system, /api/eve/jumps and /api/wh; /api/launcher/version
  // is public. Kept here: counts, system names and ids, regions, times. Never a pilot, character,
  // corporation or alliance, a client's account, process or address, recon streams or frames, client
  // tokens, admin or cyno data. Pilot names (/api/intel/pilots) are left out on purpose: they are other
  // players' identities, and nothing here needs them.
  const EVE_NAME = /^[A-Za-z0-9][A-Za-z0-9 _-]{0,63}$/;
  const eveName = (v, what) => {
    const s = typeof v === 'string' ? v.trim() : '';
    if (!EVE_NAME.test(s)) throw new WebError('bad_param', `${what} is a system name or id (1 to 64 letters, digits, spaces, - or _).`, 400);
    return s;
  };
  const eveClasses = (v) => objs(v).filter((c) => text(c.category)).map((c) => ({ class: c.category, ships: int(c.ships) ?? 0 }));
  const eveWindow = (w) => ({ ships: int(w?.ships) ?? 0, pilots: int(w?.pilots) ?? 0, systems: int(w?.systems) ?? 0 });
  const eveStats = async (k) => {
    const r = await call('donut', '/api/eve/stats', k);
    const sc = r.scans || {};
    return { time: isoS(num(r.now)), last_hour: eveWindow(r.sightings?.hour), last_day: eveWindow(r.sightings?.day),
      classes_day: eveClasses(r.categoriesDay),
      busiest_systems_day: objs(r.topSystemsDay).map((s) => ({ id: int(s.id), name: text(s.name), ships: int(s.ships) ?? 0 })),
      tracked_ships: int(r.tracked?.ships), tracked_capital_ships: int(r.tracked?.capitalShips),
      scans: { last_hour: int(sc.hour), last_day: int(sc.day), lit_cynos: int(sc.litCynos) },
      last_sighting_at: isoS(num(r.lastSightingAt)), last_scan_at: isoS(num(r.lastScanAt)) };
  };
  const eveCoverage = async (k) => {
    const r = await call('donut', '/api/eve/coverage', k);
    const systems = objs(r.systems).map((s) => ({ id: int(s.id), name: text(s.name), region: text(s.region), clients: int(s.clients) ?? 0, docked: int(s.docked) ?? 0 }));
    return { time: isoS(num(r.now)), clients: int(r.clients) ?? 0, docked: int(r.docked) ?? 0, unknown_location: int(r.unknown) ?? 0,
      total: systems.length, systems };
  };
  const eveSystem = async (k, name) => {
    const r = await call('donut', `/api/eve/system?${new URLSearchParams({ name })}`, k);
    const sc = r.scan && typeof r.scan === 'object' ? r.scan : null;
    return { time: isoS(num(r.now)), id: int(r.id), name: text(r.name), region: text(r.region), security: num(r.security), clients: int(r.clients) ?? 0,
      scan: sc && { lit: sc.lit === true, cyno: num(sc.cyno), local_cynos: num(sc.localCynos), interference: num(sc.interference),
        seen_at: isoS(num(sc.seenAt)), changed_at: isoS(num(sc.changedAt)) },
      ships: { last_hour: int(r.ships?.hour) ?? 0, last_day: int(r.ships?.day) ?? 0, last_seen_at: isoS(num(r.ships?.lastSeenAt)),
        classes_day: eveClasses(r.ships?.categoriesDay) } };
  };
  const eveWormholes = async (k) => {
    const r = await call('donut', '/api/wh', k);
    const items = objs(r.wormholes).map((w) => ({ from: text(w.from), to: text(w.to), from_id: int(w.fromId), to_id: int(w.toId),
      signature: text(w.sig), size: text(w.size), life: text(w.life), age_seconds: int(w.ageSeconds) }));
    return { time: iso(Date.now()), total: items.length, items };
  };
  const eveJumps = async (k, u) => {
    const from = eveName(u.searchParams.get('from'), 'from');
    const to = String(u.searchParams.get('to') || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!to.length || to.length > 10) throw new WebError('bad_param', 'to is 1 to 10 system names or ids, comma separated.', 400);
    to.forEach((t) => eveName(t, 'to'));
    const r = await call('donut', `/api/eve/jumps?${new URLSearchParams({ from, to: to.join(',') })}`, k);
    const sys = (s) => ({ id: int(s?.id), name: text(s?.name) });
    return { from: sys(r.from), to: objs(r.to).map((t) => ({ ...sys(t), jumps: int(t.jumps) })) };
  };
  const eveLauncher = async (k) => {
    const r = await call('donut', '/api/launcher/version', k);
    return { version: text(r.version), released_at: isoS(num(r.at)), size_bytes: int(r.size), hub_version: text(r.hubVersion) };
  };

  // ---------- relays (relays.<domain>, as the owner with amr ["api"]) ----------
  // The app lets that assertion through on its API_ROUTES only (relays src/web.rs: /api/state and
  // /api/activity, GETs) and answers /api/state a cut-down view for it. Kept here: ids, states, counts,
  // times. Never a message, member, search, media, token, webhook, or an account, rule, destination,
  // server or channel name (mirrored Discord data or the owner's own labels for it).
  const RELAY_STATES = ['new', 'starting', 'connecting', 'reconnecting', 'online', 'paused', 'off', 'token_rejected', 'needs_attention', 'error'];
  const RELAY_ERRORS = ['token_rejected', 'needs_attention', 'error', 'paused'];
  const relayState = (s) => (RELAY_STATES.includes(s) ? s : 'unknown');
  const relaysState = async (k) => {
    const r = await call('relays', '/api/state', k);
    const items = objs(r.accounts).map((a) => {
      const state = relayState(a.state);
      return { id: int(a.id), kind: a.kind === 'bot' ? 'bot' : 'user', enabled: a.enabled === true, state, connected: state === 'online',
        since: iso(num(a.state_ms)), servers: int(a.guilds) ?? 0 };
    });
    const dests = objs(r.destinations);
    return { time: iso(num(r.time_ms)), leader: r.leader === true, paused: r.paused === true,
      accounts: { total: items.length, enabled: items.filter((a) => a.enabled).length, connected: items.filter((a) => a.connected).length,
        down: items.filter((a) => a.enabled && !a.connected).length, items },
      rules: { total: int(r.rules?.total) ?? 0, enabled: int(r.rules?.enabled) ?? 0 },
      destinations: { total: dests.length, enabled: dests.filter((d) => d.enabled === true).length, frozen: dests.filter((d) => d.frozen === true).length,
        held: dests.reduce((a, d) => a + (int(d.held) ?? 0), 0) },
      utils_bot: { configured: r.utils?.configured === true, online: r.utils?.online === true },
      last_relay_at: iso(num(r.last_relay_ms)),
      errors: { accounts: items.filter((a) => a.enabled && RELAY_ERRORS.includes(a.state)).map((a) => ({ id: a.id, state: a.state })),
        failed_deliveries_24h: int(r.failed_24h) ?? 0 } };
  };
  const relaysActivity = async (k) => {
    const r = await call('relays', '/api/activity', k);
    return { time: iso(num(r.time_ms)), last_relay_at: iso(num(r.last_relay_ms)),
      totals: { last_hour: int(r.hour) ?? 0, last_24h: int(r.day) ?? 0, last_7d: int(r.week) ?? 0, copies_skipped_24h: int(r.copies_day) ?? 0,
        failed_24h: int(r.failed_day) ?? 0 },
      destinations: objs(r.destinations).map((d) => ({ id: int(d.id), enabled: d.enabled === true, last_hour: int(d.hour) ?? 0,
        last_24h: int(d.day) ?? 0, last_7d: int(d.week) ?? 0, last_relay_at: iso(num(d.last_ms)) })) };
  };

  // ---------- the views ----------
  // Each returns the answer for its route; the summary sections below reuse them.
  const view = {
    async flights(k) {
      const [s, h] = await Promise.all([call('flights', '/api/summary', k), call('flights', '/api/health', k)]);
      const c = s.collector || {};
      return { watch: watch(s.watch), updated_at: when(s.updated),
        best: { round_trip: fare(s.roundTrip?.best, s.roundTrip?.singleTicket), one_way: fare(s.oneWay?.best, s.oneWay?.singleTicket),
          one_way_home: fare(s.oneWayHome?.best, s.oneWayHome?.singleTicket) },
        collector: { ok: !!h.ok, healthy: !c.error && !c.sourceError, phase: text(c.phase) || text(h.phase), queued: int(c.queued ?? h.queued),
          fetched: int(c.fetched), last_answer_at: when(h.lastSourceAnswer), last_verify_at: when(c.lastVerify), running_since: when(c.startedAt) },
        sources: Object.fromEntries(Object.entries(s.sources || {}).map(([id, v]) => [id, { enabled: !!v.enabled, requests: int(v.requests),
          errors: int(v.errors), failing: !!v.lastError, last_ok_at: when(v.lastOk) }])) };
    },
    music: (k) => call('music', '/api/state', k),
    reading: async (k) => readingList(await call('manga', '/api/reading', k)),
    watching: async (k) => watchingList(await aniList('/api/anime/watching')),
    async continueWatching(k) {
      const r = await call('west', '/api/continue', k);
      return (r.items || []).map((i) => ({ id: i.id, type: i.type, name: i.name, poster: text(i.poster),
        season: int(i.s), episode: int(i.e), episode_name: text(i.ep), new_episodes: int(i.new) ?? 0, fresh: !!i.fresh, watched_at: when(i.at) }));
    },
    async calendar(k) {
      const r = await call('west', '/api/calendar', k);
      return (r.items || []).map((i) => ({ id: i.id, name: i.name, poster: text(i.poster), season: int(i.s), episode: int(i.e),
        episode_name: text(i.ep), airs_at: when(i.at), seen: !!i.seen }));
    },
    async vpn(k) {
      const st = await call('vpn', '/api/state', k);
      const res = st.results || {}, tr = st.traffic || {};
      return { time: when(st.time), exit: text(st.exit), testing: !!st.testing, tor_over_warp: typeof st.torOverWarp === 'boolean' ? st.torOverWarp : null,
        health: healthView(st.health),
        processes: Object.fromEntries(Object.entries(st.processes || {}).map(([n, p]) => [n.replace(/-/g, '_'), { running: !!p.running,
          running_since: when(p.since), restarts: int(p.restarts) ?? 0, last_exit_code: p.lastExit ? int(p.lastExit.code) : null }])),
        exits: { warp: exitView(res.warp), tor: exitView(res.tor), remote: exitView(res.remote),
          direct: res.direct ? { ok: !!res.direct.ok, tested_at: when(res.direct.started), latency_ms: num(res.direct.latencyMs), mbps: num(res.direct.mbps) } : null },
        traffic: { up_bytes: int(tr.up), down_bytes: int(tr.down), open_connections: int(tr.open),
          connections_by_exit: tr.byExit && typeof tr.byExit === 'object' ? Object.fromEntries(Object.entries(tr.byExit).map(([x, n]) => [x, int(n) ?? 0])) : null,
          remote_profiles_in_use: Array.isArray(tr.remoteProfiles) ? tr.remoteProfiles.length : 0 } };
    },
    async newsStatus() {
      const r = await newsMap('/api/status');
      const so = r.sources || {}, st = r.stats || {}, llm = r.llm || {}, today = r.usage?.today || {};
      const cl = llm.claude || {};
      return { time: when(r.now), events: int(r.events), queued: int(r.queue),
        triage: { mode: text(r.triage?.mode), model: text(r.triage?.model), last_run_at: when(st.lastTriageAt) },
        sources: { total: int(so.total), enabled: int(so.enabled), ok: int(so.ok), failing: int(so.failing), dead: int(so.dead),
          quiet: int(so.quiet), pending: int(so.pending), last_poll_at: when(so.lastPollAt) },
        pipeline: { since: when(st.startedAt), ingested: int(st.ingested), triaged: int(st.triaged), shown: int(st.shown), dropped: int(st.dropped) },
        claude: { mode: text(cl.mode), ready: typeof cl.ready === 'boolean' ? cl.ready : null, paused_until: when(cl.pausedUntil) },
        spend: { today_usd: num(llm.spentToday) ?? num(today.total?.cost),
          caps_usd: llm.caps && typeof llm.caps === 'object' ? Object.fromEntries(Object.entries(llm.caps).map(([n, v]) => [n, num(v)])) : null,
          calls_today: int(today.total?.calls),
          by_stage: (today.rows || []).map((x) => ({ stage: text(x.stage), model: text(x.model), calls: int(x.calls) ?? 0,
            items: int(x.items) ?? 0, input_tokens: int(x.in) ?? 0, output_tokens: int(x.out) ?? 0, cost_usd: num(x.cost) })) } };
    },
    async metricsNow() {
      const r = await local('metrics', 'Metrics', '/api/now');
      return { time: when(r.time), cpus: int(r.cpus),
        pc: r.pc ? { cpu_percent: num(r.pc.cpu), memory_used_mb: num(r.pc.mem_used_mb), memory_total_mb: num(r.pc.mem_total_mb) } : null,
        apps: (r.apps || []).map((a) => ({ id: a.id, cpu_percent: num(a.cpu), private_mb: num(a.private_mb), working_set_mb: num(a.working_set_mb), processes: int(a.processes) })) };
    },
  };

  const routes = {
    // ---- flights ----
    '/v1/flights': { scope: 'flights', run: (k) => view.flights(k) },
    '/v1/flights/deals': { scope: 'flights', run: async (k, u) => {
      const mode = enumParam(u, 'mode', Object.keys(MODES), 'rt');
      const limit = intParam(u, 'limit', 10, 1, 40);
      const b = await call('flights', `/api/board?mode=${mode}`, k);
      const deals = page((b.deals || []).map((d) => fare(d)), limit);
      const est = page((b.estimates || []).map((e) => ({ route: (e.nodes || []).join(' > ') || null, depart: text(e.depart),
        return: text(e.ret), estimate: num(e.est), price: num(e.price), verdict: text(e.verdict) })), limit);
      return { mode: MODES[mode], watch: watch(b.watch), updated_at: when(b.updated),
        total: deals.total, deals: deals.items, estimates_total: est.total, estimates: est.items };
    } },

    // ---- music ----
    '/v1/music': { scope: 'media', run: async (k) => {
      const st = await view.music(k);
      const tr = st.tracks || [];
      return { track_count: tr.length, playlist_count: (st.playlists || []).length, liked_count: tr.filter((t) => t.liked).length,
        total_seconds: Math.round(tr.reduce((a, t) => a + (Number(t.duration) || 0), 0)),
        library_mb: num(st.library_bytes) === null ? null : Math.round(st.library_bytes / 1048576), downloads_running: int(st.active_jobs) ?? 0,
        recently_added: [...tr].sort(SORTS.added).slice(0, 5).map(track),
        recently_played: tr.filter((t) => t.last_played).sort(SORTS.played).slice(0, 5).map(track) };
    } },
    '/v1/music/tracks': { scope: 'media', run: async (k, u) => {
      const sort = enumParam(u, 'sort', Object.keys(SORTS), 'added');
      const limit = intParam(u, 'limit', 50, 1, 500), offset = intParam(u, 'offset', 0, 0, 1e6);
      const q = String(u.searchParams.get('q') || '').trim().toLowerCase().slice(0, 100);
      const liked = boolParam(u, 'liked');
      let tr = (await view.music(k)).tracks || [];
      if (q) tr = tr.filter((t) => [t.title, t.artist, t.album, t.album_artist].some((x) => String(x || '').toLowerCase().includes(q)));
      if (liked) tr = tr.filter((t) => t.liked);
      const p = page([...tr].sort(SORTS[sort]), limit, offset);
      return { total: p.total, offset, tracks: p.items.map(track) };
    } },
    '/v1/music/playlists': { scope: 'media', run: async (k) => {
      const r = await call('music', '/api/playlists', k);
      return { playlists: (r.playlists || []).map(playlist) };
    } },

    // ---- manga ----
    '/v1/manga/reading': { scope: 'media', run: (k) => view.reading(k) },
    '/v1/manga/updates': { scope: 'media', run: async (k, u) => {
      const limit = intParam(u, 'limit', 30, 1, 100);
      const r = await call('manga', '/api/updates', k);
      const p = page((r.items || []).map((m) => ({ ...manga(m), chapter: num(m.chapter), released_at: when(m.at) })), limit);
      return { total: p.total, items: p.items };
    } },
    '/v1/manga/search': { scope: 'media', web: true, run: async (k, u) => {
      const q = query(u);
      const r = await call('manga', `/api/find?q=${encodeURIComponent(q)}`, k, SEARCH);
      return { query: q, results: (r.results || []).map(manga) };
    } },

    // ---- anime (NewsMap's AniList account) ----
    '/v1/anime/watching': { scope: 'media', run: (k) => view.watching(k) },
    '/v1/anime/schedule': { scope: 'media', run: async (k, u) => {
      const days = intParam(u, 'days', 7, 1, 7), onlyWatching = boolParam(u, 'watching');
      const [s, w] = await Promise.all([aniList('/api/anime/schedule'), view.watching(k)]);
      const mine = new Set(w.entries.map((e) => e.id));
      const from = Date.now() - 86400e3, to = Date.now() + days * 86400e3;
      const items = (s.items || []).map((i) => ({ ...anime(i), episode: int(i.episode), airs_at: isoS(num(i.airingAt)), on_list: mine.has(i.id) }))
        .filter((i) => i.airs_at && Date.parse(i.airs_at) >= from && Date.parse(i.airs_at) <= to && (!onlyWatching || i.on_list))
        .sort((a, b) => Date.parse(a.airs_at) - Date.parse(b.airs_at));
      return { time: when(s.fetchedAt), total: items.length, items };
    } },
    '/v1/anime/stats': { scope: 'media', run: async (k) => {
      const s = await aniList('/api/anime/stats');
      const t = s.totals || {};
      return { time: when(s.at), totals: { titles: int(t.titles), episodes: int(t.episodes), minutes: int(t.minutes), mean_score: num(t.meanScore) },
        weeks: (s.weeks || []).map((x) => ({ start_at: when(x.start), episodes: int(x.episodes) ?? 0, minutes: int(x.minutes) ?? 0 })),
        recent: (s.recent || []).map((x) => ({ at: when(x.at), id: x.id, title: x.title, action: text(x.status), progress: text(String(x.progress ?? '')), episodes: int(x.episodes) })) };
    } },

    // ---- west ----
    '/v1/west/continue': { scope: 'media', run: async (k) => ({ items: await view.continueWatching(k) }) },
    '/v1/west/library': { scope: 'media', run: async (k) => {
      const r = await call('west', '/api/library', k);
      return { watch_list: (r.list || []).map((i) => ({ id: i.id, type: i.type, name: i.name, year: year(i.year), poster: text(i.poster), added_at: when(i.at) })),
        history: (r.history || []).map((i) => ({ id: i.id, type: i.type, name: i.name, year: year(i.year), poster: text(i.poster),
          watched: int(i.watched) ?? 0, done: !!i.done, on_watch_list: !!i.listed, last_watched_at: when(i.at) })) };
    } },
    '/v1/west/calendar': { scope: 'media', run: async (k) => ({ items: await view.calendar(k) }) },
    '/v1/west/search': { scope: 'media', web: true, run: async (k, u) => {
      const q = query(u);
      const r = await call('west', `/api/search?q=${encodeURIComponent(q)}`, k, SEARCH);
      return { query: q, movies: (r.movies || []).map(card), series: (r.series || []).map(card) };
    } },

    // ---- stays (Flights) ----
    '/v1/stays/hotels': { scope: 'stays', bucket: 'stays', run: async (k, u) => {
      const place = placeParam(u), checkin = dayParam(u, 'checkin', true), checkout = dayParam(u, 'checkout', true);
      const adults = intParam(u, 'adults', 2, 1, 6);
      const r = await stays('hotels', new URLSearchParams({ place, checkin, checkout, adults: String(adults) }), k);
      const list = (r.hotels || []).map(hotel);
      return { place: text(r.place), checkin: text(r.checkin), checkout: text(r.checkout), nights: int(r.nights), adults: int(r.adults),
        currency: text(r.currency), source: text(r.source), searched_at: when(r.searchedAt), link: googleLink(r.link),
        total: list.length, hotels: list };
    } },
    '/v1/stays/cars': { scope: 'stays', bucket: 'stays', run: async (k, u) => {
      const place = placeParam(u), pickup = dayParam(u, 'pickup', true), dropoff = dayParam(u, 'dropoff', true);
      const ph = hourParam(u, 'pickup_hour'), dh = hourParam(u, 'dropoff_hour');
      const qs = new URLSearchParams({ place, pickup, dropoff });
      if (ph !== null) qs.set('pickupHour', String(ph));
      if (dh !== null) qs.set('dropoffHour', String(dh));
      const r = await stays('cars', qs, k);
      const list = (r.cars || []).map(car);
      return { place: text(r.place), airport: text(r.code), pickup: text(r.pickup), dropoff: text(r.dropoff), pickup_hour: int(r.pickupHour),
        dropoff_hour: int(r.dropoffHour), days: int(r.days), currency: text(r.currency), source: text(r.source), searched_at: when(r.searchedAt),
        complete: !!r.complete, link: kayakLink(r.link), offers_total: int(r.count) ?? list.length,
        classes: (r.classes || []).map((c) => ({ class: text(c.class), from: num(c.from), count: int(c.count) })),
        total: list.length, cars: list };
    } },

    // ---- news (NewsMap) ----
    '/v1/news/events': { scope: 'news', run: async (_k, u) => {
      const hours = intParam(u, 'hours', 24, 1, 720);
      const category = u.searchParams.get('category') || null;
      if (category !== null && !/^[a-z]{2,20}$/.test(category)) throw new WebError('bad_param', 'category is one of the categories in the answer.', 400);
      const country = (u.searchParams.get('country') || '').toUpperCase() || null;
      if (country !== null && !/^[A-Z]{2}$/.test(country)) throw new WebError('bad_param', 'country is a two-letter code such as US.', 400);
      const minSeverity = intParam(u, 'min_severity', 1, 1, 5);
      const q = String(u.searchParams.get('q') || '').trim().toLowerCase().slice(0, 100);
      const sort = enumParam(u, 'sort', Object.keys(NEWS_SORTS), 'recent');
      const limit = intParam(u, 'limit', 50, 1, 200), offset = intParam(u, 'offset', 0, 0, 1e5);
      const r = await liveEvents(hours);
      const since = Date.now() - hours * 3600e3;
      const list = (r.events || []).filter((e) => Date.parse(e.lastUpdate) >= since && (int(e.severity) ?? 0) >= minSeverity
        && (!category || e.category === category) && (!country || (e.countryCode || e.country) === country)
        && (!q || [e.headline, e.summary, e.place].some((x) => String(x || '').toLowerCase().includes(q))));
      const p = page(list.sort(NEWS_SORTS[sort]), limit, offset);
      return { time: when(r.now), hours, categories: Array.isArray(r.categories) ? r.categories : [], total: p.total, offset, events: p.items.map(newsEvent) };
    } },
    '/v1/news/archive': { scope: 'news', run: async (_k, u) => {
      const q = String(u.searchParams.get('q') || '').trim();
      if (q.length > 200) throw new WebError('bad_query', 'q is at most 200 characters.', 400);
      const from = dayParam(u, 'from'), to = dayParam(u, 'to');
      if (!q && !from) throw new WebError('bad_param', 'Give q (words) or from (a date), or both.', 400);
      if (from && to && to < from) throw new WebError('bad_param', 'to is on or after from.', 400);
      const limit = intParam(u, 'limit', 50, 1, 200);
      const qs = new URLSearchParams({ limit: String(limit + 1) });
      if (q) qs.set('q', q);
      if (from) qs.set('from', from);
      if (to) qs.set('to', to);
      const r = await newsMap(`/api/archive?${qs}`, SEARCH);
      const list = (r.events || []).map(newsEvent);
      return { query: q || null, from, to, more: list.length > limit, events: list.slice(0, limit) };
    } },
    '/v1/news/brief': { scope: 'news', run: async () => {
      const r = await newsMap('/api/digest');
      const d = r.digest && typeof r.digest === 'object' ? r.digest : null;
      return { enabled: !!r.enabled, hour: int(r.hour), day: d ? text(d.day) : null, written_at: d ? when(d.at) : null,
        text: d ? text(d.text) : null, failing: !!r.error };
    } },
    '/v1/news/status': { scope: 'news', run: () => view.newsStatus() },

    // ---- thread tracker ----
    '/v1/threads': { scope: 'threads', run: async () => {
      const r = await local('threads', 'Thread tracker', '/api/trackers');
      const list = (r.trackers || []).map(tracker);
      return { total: list.length, live: list.filter((t) => t.state === 'live').length, threads: list };
    } },
    '/v1/threads/find': { scope: 'threads', web: true, run: async (_k, u) => {
      const b = board(u), q = query(u);
      const r = await local('threads', 'Thread tracker', `/api/find?${new URLSearchParams({ board: b, q })}`, SEARCH);
      return { board: b, query: q, threads: (r.threads || []).map((t) => ({ thread: int(t.no), subject: text(t.subject), teaser: text(t.teaser),
        replies: int(t.replies) ?? 0, images: int(t.images) ?? 0, bump_limit: !!t.bumplimit, url: chanLink(b, t.no) })) };
    } },

    // ---- vpn ----
    '/v1/vpn': { scope: 'vpn', run: (k) => view.vpn(k) },

    // ---- nova ----
    '/v1/nova/status': { scope: 'nova', run: (k) => novaStatus(k) },
    '/v1/nova/usage': { scope: 'nova', run: async (k) => {
      // The plan read is extra: when it fails the spend still answers, with plan null.
      const [u, p] = await Promise.all([novaUsage(k), call('nova', '/api/plan-usage', k).catch(() => null)]);
      return { time: iso(Date.now()), today: spend(u.today), month: u.month ? { month: text(u.month.month), ...spend(u.month) } : null,
        plan: p && p.ok !== false ? { plan: text(p.plan), read_at: when(num(p.at)), stale: !!p.stale,
          limits: (Array.isArray(p.limits) ? p.limits : []).filter((l) => l && typeof l === 'object').map(planLimit) } : null };
    } },
    '/v1/nova/jobs': { scope: 'nova', run: async (k, u) => {
      const hours = intParam(u, 'hours', 24, 1, 720);
      const r = await call('nova', `/api/t3/jobs?hours=${hours}`, k);
      const g = r.groups && typeof r.groups === 'object' ? r.groups : {};
      const jobs = Object.keys(JOB_STATES).flatMap((s) => (Array.isArray(g[s]) ? g[s] : []).map(novaJob(s)));
      return { time: when(num(r.at)), hours,
        counts: Object.fromEntries(Object.entries(JOB_STATES).map(([s, name]) => [name, int(r.counts?.[s]) ?? 0])), total: jobs.length, jobs };
    } },
    '/v1/nova/schedule': { scope: 'nova', run: async (k, u) => {
      // Each day is one calendar read on her side, hence the short range.
      const days = intParam(u, 'days', 7, 1, 14);
      const r = await call('nova', `/api/schedule?days=${days}`, k);
      const t = Date.now() / 1000;
      // Upcoming: not yet started, an all-day item of today, or a reminder that is due and not yet sent.
      const items = (Array.isArray(r.events) ? r.events : []).filter((e) => e && typeof e === 'object' && num(e.at) !== null
        && (e.at >= t || (e.allDay && e.at >= t - 86400) || (e.kind === 'reminder' && e.late)))
        .sort((a, b) => a.at - b.at)
        .map((e) => ({ title: text(e.title), at: isoS(num(e.at)), all_day: !!e.allDay, kind: ['event', 'holiday', 'reminder'].includes(e.kind) ? e.kind : 'event' }));
      return { time: when(num(r.generated)), days, total: items.length, items };
    } },
    '/v1/nova/brief': { scope: 'nova_brief', run: async (k) => {
      // The cached brief, plain text: refresh=0 never forces a rebuild, view=0 leaves "since your last brief" alone.
      const r = await call('nova', '/api/brief/text?refresh=0&view=0&markdown=0', k);
      return { text: text(r.text), written_at: when(num(r.generated)) };
    } },

    // ---- captcha desk (the skip write is matched by id in match()) ----
    '/v1/captcha/stats': { scope: 'captcha', run: (k) => captchaStats(k) },
    '/v1/captcha/queue': { scope: 'captcha', run: (k) => captchaQueue(k) },

    // ---- translate (owner's decision: translating an image is one of the API's writes) ----
    '/v1/translate/status': { scope: 'translate', run: (k) => translateStatus(k) },
    'POST /v1/translate': { scope: 'translate', bucket: 'translate', maxBody: 12 * 1048576, run: (k, u, _lim, body) => translateImage(k, u, body) },

    // ---- Subdomain Finder (/v1/subdomains/scans/{id} is matched in match()) ----
    '/v1/subdomains/scans': { scope: 'subdomains', run: async (k, u) => {
      const limit = intParam(u, 'limit', 20, 1, 100), offset = intParam(u, 'offset', 0, 0, 100000);
      const q = String(u.searchParams.get('q') || '').trim();
      if (q.length > 253) throw new WebError('bad_param', 'q is part of a domain.', 400);
      const r = await call('subdomainfinder', `/api/scans?${new URLSearchParams({ q, limit: String(limit), offset: String(offset) })}`, k);
      return { time: iso(Date.now()), total: int(r.total) ?? 0, offset, items: objs(r.scans).map((s) => ({ ...scanHead(s), found: int(s.found), resolving: int(s.up) })) };
    } },
    'POST /v1/subdomains/scans': { scope: 'subdomains', bucket: 'subdomains', maxBody: 4096, run: (k, _u, _lim, body) => scanStart(k, body) },

    // ---- CRM (reads only; never contacts, calls, emails or the lists) ----
    '/v1/crm/summary': { scope: 'crm', run: (k) => crmSummary(k) },
    '/v1/crm/today': { scope: 'crm', run: (k) => crmToday(k) },
    '/v1/crm/report': { scope: 'crm', run: async (k, u) => {
      const weeks = intParam(u, 'weeks', 4, 1, 26);
      // days=7 keeps the CRM's per-source tables (not passed on) to one week's companies.
      const r = await call('crm', `/api/report?days=7&weeks=${weeks}`, k);
      return { time: iso(Date.now()), weeks: objs(r.weeks).map((w) => ({ start_at: iso(num(w.start_ms)), end_at: iso(num(w.end_ms)),
        emails_sent: int(w.sent) ?? 0, emails_recorded_only: int(w.sent_stub) ?? 0, replies: int(w.replied) ?? 0, calls: int(w.calls) ?? 0,
        reached: int(w.reached) ?? 0, interested: int(w.interested) ?? 0, won: int(w.won) ?? 0, won_value_cents: int(w.won_cents) ?? 0 })) };
    } },
    '/v1/crm/outreach': { scope: 'crm', run: (k) => crmOutreach(k) },

    // ---- jobs (reads only; never the profile, answers or kit; /v1/jobs/postings/{id} is matched in match()) ----
    '/v1/jobs/state': { scope: 'jobs', run: (k) => jobsState(k) },
    '/v1/jobs/postings': { scope: 'jobs', run: async (k, u) => {
      const status = enumParam(u, 'status', [...JOB_STAGES, 'all'], 'new');
      const limit = intParam(u, 'limit', 20, 1, 100), offset = intParam(u, 'offset', 0, 0, 100000);
      // Only postings a filter matched (and every one the owner moved on), newest first: what the page lists.
      const qs = new URLSearchParams({ status, matched: '1', sort: 'posted', limit: String(limit), offset: String(offset) });
      const r = await call('jobs', `/api/postings?${qs}`, k);
      return { time: iso(Date.now()), status, total: int(r.total) ?? 0, offset, items: objs(r.postings).map(jobPosting) };
    } },
    '/v1/jobs/pipeline': { scope: 'jobs', run: (k) => jobsPipeline(k) },

    // ---- EVE, the donut hub (reads only; /v1/eve/systems/{name} is matched in match()) ----
    '/v1/eve/intel/stats': { scope: 'eve', run: (k) => eveStats(k) },
    '/v1/eve/coverage': { scope: 'eve', run: (k) => eveCoverage(k) },
    '/v1/eve/wormholes': { scope: 'eve', run: (k) => eveWormholes(k) },
    '/v1/eve/jumps': { scope: 'eve', run: (k, u) => eveJumps(k, u) },
    '/v1/eve/launcher': { scope: 'eve', run: (k) => eveLauncher(k) },

    // ---- relays (reads only, counts only; never messages, members, search or media; the watermark
    // trace stays on the relays page and is not in this API) ----
    '/v1/relays/state': { scope: 'relays', run: (k) => relaysState(k) },
    '/v1/relays/activity': { scope: 'relays', run: (k) => relaysActivity(k) },

    // ---- status page (Nova's status.spherein.space data) ----
    '/v1/status/apps': { scope: 'health', run: async (k) => {
      const r = await call('status', '/status/api', k);
      const apps = new Map((r.apps || []).map((a) => [a.id, { id: a.id, name: a.name, status: STATUS_RANK[a.status] !== undefined ? a.status : 'unknown',
        latency_ms: num(a.latency_ms), detail: text(a.detail) }]));
      return { time: when(r.time), check_seconds: int(r.interval),
        groups: (r.groups || []).map((g) => {
          const members = (g.members || []).map((id) => apps.get(id)).filter(Boolean);
          const worst = members.reduce((w, a) => (STATUS_RANK[a.status] > STATUS_RANK[w] ? a.status : w), 'up');
          return { id: g.id, name: g.name, status: members.length ? worst : 'unknown', apps: members };
        }) };
    } },
    '/v1/status/history': { scope: 'health', run: async (k, u) => {
      const id = u.searchParams.get('id');
      if (id !== null && !appId.test(id)) throw new WebError('bad_param', 'id is an app id from /v1/status/apps.', 400);
      const r = await call('status', '/status/api', k);
      const ser = r.series || {};
      if (id && !ser[id]) throw new WebError('not_found', 'No app with that id.', 404);
      const rows = (list) => list.map(([t, up, degraded, down, avg, max]) => ({ time: isoS(t), up: int(up) ?? 0, degraded: int(degraded) ?? 0,
        down: int(down) ?? 0, avg_ms: num(avg), max_ms: num(max) }));
      return { bucket_seconds: int(r.bucket_seconds), window_seconds: int(r.window_seconds),
        apps: Object.fromEntries(Object.entries(ser).filter(([sid]) => !id || sid === id).map(([sid, list]) => [sid, rows(list || [])])) };
    } },

    // ---- metrics (sphere-metrics) ----
    '/v1/metrics/now': { scope: 'metrics', run: () => view.metricsNow() },
    '/v1/metrics/history': { scope: 'metrics', run: async (_k, u) => {
      const since = SINCE.exec(String(u.searchParams.get('since') || '24h'));
      const sinceMs = since ? Number(since[1]) * MS[since[2]] : 0;
      if (!since || sinceMs < 5 * 60e3 || sinceMs > 7 * 86400e3) throw new WebError('bad_since', 'since is a duration from 5m to 7d, such as 1h, 24h or 7d.', 400);
      // Never finer than the default for the window, so one call stays small.
      const minStep = sinceMs <= 6 * 3600e3 ? 1 : sinceMs <= 48 * 3600e3 ? 5 : 60;
      const step = intParam(u, 'step_minutes', minStep, minStep, 1440);
      const ids = String(u.searchParams.get('ids') || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (ids.length > 30 || !ids.every((x) => appId.test(x))) throw new WebError('bad_param', 'ids is a comma list of app ids from /v1/metrics/now.', 400);
      const qs = `since=${since[1]}${since[2]}&step=${step}m${ids.length ? `&ids=${[...ids, '_pc'].join(',')}` : ''}`;
      const r = await local('metrics', 'Metrics', `/api/history?${qs}`);
      const series = r.series || {};
      return { since: when(r.since), step_minutes: step, cpus: int(r.cpus),
        pc: (series._pc || []).map(([t, cpu, cpuMax, used, total]) => ({ time: isoS(t), cpu_percent: num(cpu), cpu_max_percent: num(cpuMax), memory_used_mb: num(used), memory_total_mb: num(total) })),
        apps: Object.fromEntries(Object.entries(series).filter(([id]) => id !== '_pc').map(([id, rows]) => [id, (rows || []).map(([t, cpu, cpuMax, priv, ws]) => ({
          time: isoS(t), cpu_percent: num(cpu), cpu_max_percent: num(cpuMax), private_mb: num(priv), working_set_mb: num(ws) }))])) };
    } },
  };
  if (extra) Object.assign(routes, extra({ call, send }));
  // A route's name is its key: the path for a GET, "POST /v1/..." for a write (usage counts and
  // the 405 answers go by it). The method is taken from the key, so a write cannot be filed as a GET.
  for (const [name, r] of Object.entries(routes)) {
    r.name = name;
    r.method = /^POST /.test(name) ? 'POST' : 'GET';
  }

  // Paths with an id in them. A write with an id in its path is matched above the method check
  // (name it "POST /v1/.../{id}/..."); everything after it is a GET.
  function match(p, method = 'GET') {
    // Skip one open captcha check (owner's decision: the one captcha write). Nothing the caller
    // sends goes on: the desk gets an empty JSON object.
    const sk = method === 'POST' && /^\/v1\/captcha\/items\/(\d{1,9})\/skip$/.exec(p);
    if (sk) return { name: 'POST /v1/captcha/items/{id}/skip', scope: 'captcha', bucket: 'captcha', maxBody: 1024, run: async (k) => {
      const id = Number(sk[1]);
      const r = await send('captcha', `/api/items/${id}/skip`, k, '{}');
      return { id, skipped: r.skipped === true, state: text(r.state) };
    } };
    if (method !== 'GET') return null;
    const pl = /^\/v1\/music\/playlists\/(\d{1,9})$/.exec(p);
    if (pl) return { name: '/v1/music/playlists/{id}', scope: 'media', run: async (k) => {
      const r = await call('music', `/api/playlists/${pl[1]}`, k);
      return { ...playlist(r.playlist || {}), tracks: (r.tracks || []).map(track) };
    } };
    const ev = /^\/v1\/news\/events\/([\w-]{1,40})$/.exec(p);
    if (ev) return { name: '/v1/news/events/{id}', scope: 'news', run: async () => {
      try {
        const r = await newsMap(`/api/events/${ev[1]}`);
        return newsDetail(r.event || {}, false);
      } catch (e) {
        if (e.code !== 'not_found') throw e;
        // No longer live: the archive (it reads the day files, so it is kept like a search).
        const a = await newsMap(`/api/archive?${new URLSearchParams({ id: ev[1], limit: '1' })}`, SEARCH);
        if (!a.events?.length) throw new WebError('not_found', 'No event with that id.', 404);
        return newsDetail(a.events[0], true);
      }
    } };
    const jp = /^\/v1\/jobs\/postings\/(\d{1,9})$/.exec(p);
    if (jp) return { name: '/v1/jobs/postings/{id}', scope: 'jobs', method: 'GET', run: (k) => jobOne(k, Number(jp[1])) };
    const sd = /^\/v1\/subdomains\/scans\/(\d{1,12})$/.exec(p);
    if (sd) return { name: '/v1/subdomains/scans/{id}', scope: 'subdomains', method: 'GET', run: (k, u) => scanOne(k, u, Number(sd[1])) };
    const es = /^\/v1\/eve\/systems\/([^/]{1,192})$/.exec(p);
    if (es) return { name: '/v1/eve/systems/{name}', scope: 'eve', run: async (k) => {
      let name;
      try { name = decodeURIComponent(es[1]); } catch { name = ''; }
      return eveSystem(k, eveName(name, 'name'));
    } };
    const on = /^\/v1\/(minecraft|hytale)\/online$/.exec(p);
    if (on) return { name: '/v1/{game}/online', scope: 'games', run: (k) => online(on[1], k) };
    return null;
  }

  // ---------- /v1/summary sections ----------
  // The headline of each app, small enough for a phone widget. Each needs its view's scope.
  const brief = (f) => (f ? { price: f.price, route: f.route, leave: f.leave, verified_at: f.verified_at } : null);
  const sections = {
    flights: { scope: 'flights', run: async (k) => {
      const f = await view.flights(k);
      return { watch: f.watch ? `${f.watch.origin}-${f.watch.destination}` : null, updated_at: f.updated_at, collector_ok: f.collector.ok,
        round_trip: brief(f.best.round_trip), one_way: brief(f.best.one_way), one_way_home: brief(f.best.one_way_home) };
    } },
    music: { scope: 'media', run: async (k) => {
      const tr = (await view.music(k)).tracks || [];
      const last = tr.filter((t) => t.last_played).sort(SORTS.played)[0];
      return { track_count: tr.length, liked_count: tr.filter((t) => t.liked).length,
        last_played: last ? { id: last.id, title: last.title, artist: text(last.artist), at: when(last.last_played) } : null };
    } },
    manga: { scope: 'media', run: async (k) => {
      const r = await view.reading(k);
      return { reading_count: r.entries.length, unread_total: r.unread_total,
        unread: r.entries.filter((e) => e.unread > 0).sort((a, b) => b.unread - a.unread).slice(0, 3)
          .map((e) => ({ id: e.id, title: e.title, unread: e.unread, latest_chapter: e.latest_chapter })) };
    } },
    anime: { scope: 'media', run: async (k) => {
      const w = await view.watching(k);
      return { watching_count: w.entries.length, behind_total: w.behind_total,
        next_airing: w.entries.filter((e) => e.next_airs_at).sort((a, b) => Date.parse(a.next_airs_at) - Date.parse(b.next_airs_at)).slice(0, 3)
          .map((e) => ({ id: e.id, title: e.title, episode: e.next_episode, airs_at: e.next_airs_at })) };
    } },
    west: { scope: 'media', run: async (k) => {
      const [c, cal] = await Promise.all([view.continueWatching(k), view.calendar(k)]);
      const now = Date.now();
      return { in_progress_count: c.length, new_episodes_total: c.reduce((a, i) => a + i.new_episodes, 0),
        next_airing: cal.filter((i) => i.airs_at && Date.parse(i.airs_at) >= now && !i.seen).sort((a, b) => Date.parse(a.airs_at) - Date.parse(b.airs_at)).slice(0, 3)
          .map((i) => ({ id: i.id, name: i.name, season: i.season, episode: i.episode, airs_at: i.airs_at })) };
    } },
    vpn: { scope: 'vpn', run: async (k) => {
      const v = await view.vpn(k);
      return { ok: v.health.ok, exit: v.exit, warp_ok: v.exits.warp?.ok ?? null, tor_ok: v.exits.tor?.ok ?? null, open_connections: v.traffic.open_connections };
    } },
    news: { scope: 'news', run: async () => {
      const r = await liveEvents(24);
      const since = Date.now() - 86400e3;
      const day = (r.events || []).filter((e) => Date.parse(e.lastUpdate) >= since);
      return { events_24h: day.length, top: [...day].sort(NEWS_SORTS.severity).slice(0, 3)
        .map((e) => ({ id: e.id, headline: e.headline, severity: int(e.severity), place: text(e.place), last_update_at: when(e.lastUpdate), url: eventLink(e.id) })) };
    } },
    games: { scope: 'games', run: async (k) => {
      // A game whose panel is not set up here is left out; one that fails fails the part.
      const games = Object.keys(GAME_SITE).filter((g) => site(GAME_SITE[g]));
      const all = await Promise.all(games.map((g) => online(g, k)));
      return Object.fromEntries(all.map((o) => [o.game, { bots: o.total, online: o.online, queued: o.queued }]));
    } },
    nova: { scope: 'nova', run: async (k) => {
      const [s, u] = await Promise.all([novaStatus(k), novaUsage(k)]);
      return { up: s.up, busy: s.busy, waiting_messages: s.waiting_messages, model: s.model,
        spend_today_usd: num(u.today?.cost), spend_month_usd: num(u.month?.cost) };
    } },
    captcha: { scope: 'captcha', run: async (k) => {
      const [q, s] = await Promise.all([captchaQueue(k), captchaStats(k)]);
      return { open: q.open, oldest_waiting_seconds: q.oldest_waiting_seconds, solved_today: s.today ? s.today.solved : null };
    } },
    crm: { scope: 'crm', run: async (k) => {
      const [t, s] = await Promise.all([crmToday(k), crmSummary(k)]);
      return { callbacks_due: t.callbacks.due_now, follow_ups_due_24h: t.follow_ups.emails_due_24h, open_deals: s.open_deals, open_value_cents: s.open_value_cents };
    } },
    jobs: { scope: 'jobs', run: async (k) => {
      const [s, p] = await Promise.all([jobsState(k), jobsPipeline(k)]);
      return { new_today: s.new_postings.today, applications_in_progress: p.in_progress, feeds_failing: s.feeds.failing };
    } },
    eve: { scope: 'eve', run: async (k) => {
      const [s, c] = await Promise.all([eveStats(k), eveCoverage(k)]);
      return { ships_last_hour: s.last_hour.ships, ships_last_day: s.last_day.ships, systems_last_hour: s.last_hour.systems,
        clients: c.clients, systems_covered: c.total };
    } },
    relays: { scope: 'relays', run: async (k) => {
      const [s, a] = await Promise.all([relaysState(k), relaysActivity(k)]);
      return { accounts_down: s.accounts.down, relays_last_hour: a.totals.last_hour, paused: s.paused };
    } },
    threads: { scope: 'threads', run: async () => {
      const r = await local('threads', 'Thread tracker', '/api/trackers');
      const list = (r.trackers || []).map(tracker);
      return { total: list.length, live: list.filter((t) => t.state === 'live').length, failing: list.filter((t) => t.failing).length };
    } },
    metrics: { scope: 'metrics', run: async () => {
      const m = await view.metricsNow();
      return { cpu_percent: m.pc?.cpu_percent ?? null, memory_used_mb: m.pc?.memory_used_mb ?? null, memory_total_mb: m.pc?.memory_total_mb ?? null,
        top_memory: [...m.apps].sort((a, b) => (b.private_mb || 0) - (a.private_mb || 0)).slice(0, 3).map((a) => ({ id: a.id, private_mb: a.private_mb })) };
    } },
  };

  // route(path, method): the GET route for a path, or with method "POST" the write route.
  // Whatever a write route says, a route found for POST is a write (api.js checks "write" by it).
  const route = (p, method = 'GET') => {
    if (method !== 'POST') return routes[p] || match(p, 'GET') || null;
    const r = routes[`POST ${p}`] || match(p, 'POST');
    return r ? Object.assign(r, { method: 'POST' }) : null;
  };
  return { route, paths: Object.keys(routes), sections };
}
