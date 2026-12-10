// App connectors for api.<domain>: /v1/flights, /v1/stays, /v1/music, /v1/manga, /v1/west, /v1/anime,
// /v1/news, /v1/vpn, /v1/{game}/online, /v1/threads, /v1/status/apps and /v1/metrics, plus the
// per-app parts of /v1/summary.
//
// The gateway calls a fixed set of GET endpoints on each app's local port, the way it proxies a
// signed-in visitor: Host = the site's public name, X-Sphere-Auth = a fresh v2 assertion for the
// key's owner with amr ["api"] (no "hwk", no "guest"). Then it keeps only the fields listed here.
// Three sources are not sites: sphere-metrics (loopback only), NewsMap's node port (news and the
// one AniList client on the PC, asked as "this PC") and the thread tracker (loopback only). Nothing the caller sends reaches
// an app except the few checked query values below, and nothing here can write: every upstream
// path is fixed and every call is a GET.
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
};
// Extra per-key limits for slow routes, on top of the general one (api.js rate()).
export const APP_BUCKETS = { stays: { limit: 12, windowMs: 3600e3 } };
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

export function createApps({ sites, assertFor, sources = {}, log = () => {}, fresh = FRESH }) {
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
  // One app endpoint, as the key's owner.
  function call(label, path, k, ttl = fresh, opts) {
    const s = site(label);
    if (!s) return Promise.reject(new WebError('not_configured', 'That app is not set up on this server.', 404));
    return shared(`${label} ${path}`, ttl, () => fetchJson(s.upstream, s.host.toLowerCase(), path, { 'x-sphere-auth': assertFor(s, k) }, opts)
      .catch((e) => { throw upstreamError(s.name, e); }));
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
  for (const [name, r] of Object.entries(routes)) r.name = name;

  // Paths with an id in them.
  function match(p) {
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

  return { route: (p) => routes[p] || match(p), paths: Object.keys(routes), sections };
}
