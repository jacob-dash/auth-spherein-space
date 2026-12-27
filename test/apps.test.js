// The app connectors (/v1/flights, /v1/stays, /v1/music, /v1/manga, /v1/anime, /v1/west, /v1/news,
// /v1/vpn, /v1/{game}/online, /v1/threads, /v1/status/*, /v1/metrics/*) against a fake app server
// shaped like the real ones: what reaches the app, and what never leaves it.
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, test } from 'node:test';
import { createApps } from '../src/apps.js';
import { fits } from './fits.mjs';

const now = Math.floor(Date.now() / 1000);
const seen = [];   // { host, path, auth }
const answers = {
  'flights.test /api/summary': { watch: { origin: 'AAA', dest: 'BBB', start: '2027-02-01', end: '2027-03-31', stayMin: 5, stayMax: 21 }, updated: Date.now(),
    roundTrip: { best: { price: 711, route: 'AAA > CCC > BBB', tickets: 2, leave: '2027-02-01T19:35', arrive: '2027-02-04T03:55', comeBack: '2027-02-09T06:05', home: '2027-02-10T18:35',
      stay: 6, verifiedAt: Date.now(), separateJourneys: false, bookings: [
        { from: 'AAA', to: 'CCC', price: 90, kind: 'road', source: 'road', link: null, flights: [] },
        { from: 'CCC', to: 'BBB', price: 400, kind: 'ow', source: 'kiwi', link: 'https://www.kiwi.com/deep?token=SECRET', flights: [] },
        { from: 'BBB', to: 'AAA', price: 221, kind: 'ow', source: 'google', link: 'https://www.google.com/travel/flights?q=x', flights: [] }] }, singleTicket: 890 },
    oneWay: { best: null, singleTicket: null },
    collector: { phase: 'idle', queued: 0, error: 'GET https://api.example/?key=SECRETKEY failed', startedAt: Date.now() },
    sources: { google: { enabled: true, requests: 3, errors: 1, lastOk: Date.now(), lastError: 'https://x/?apikey=SECRETKEY' } } },
  'flights.test /api/health': { ok: true, phase: 'idle', lastSourceAnswer: Date.now(), queued: 0 },
  'flights.test /api/board?mode=ow': { watch: null, updated: Date.now(), deals: [{ id: 'internal-id', nodes: ['AAA', 'BBB'], price: 300, tickets: 1, at: Date.now(), bookings: [] }],
    estimates: [{ id: 'x', nodes: ['AAA', 'BBB'], depart: '2027-02-02', ret: null, est: 280, price: null, verdict: 'cheap' }], collector: { error: 'SECRETKEY' } },
  'music.test /api/state': { active_jobs: 0, library_bytes: 10485760, library_path: 'C:\\Users\\someone\\Music', user: 'owner-login', yt_dlp: '1',
    playlists: [{ id: 1 }], tracks: [
      { id: 1, title: 'Alpha', artist: 'Band', album: 'One', duration: 200.4, bitrate: 128000, codec: 'opus', liked: true, plays: 5, last_played: now - 10, added_at: now - 1000, source_id: 'yt:abc' },
      { id: 2, title: 'Beta', artist: 'Other', album: 'Two', duration: 100, bitrate: 256000, codec: 'aac', liked: false, plays: 0, last_played: 0, added_at: now - 10, source_id: 'sha256:x' }] },
  'music.test /api/playlists/7': { playlist: { id: 7, name: 'Mix', count: 1, duration: 200, created_at: now, updated_at: now }, tracks: [{ id: 1, title: 'Alpha', artist: 'Band', duration: 200 }] },
  'manga.test /api/reading': { connected: true, entries: [{ id: 5, title: 'Some Manga', progress: 10, status: 'CURRENT', mediaStatus: 'RELEASING', chapters: null, latest: { n: 13.5, src: 'md', at: now }, updatedAt: now }] },
  'manga.test /api/find?q=one%20piece': { results: [{ id: 30013, title: 'One Piece', format: 'MANGA', genres: ['Action'] }] },
  'west.test /api/continue': { items: [{ id: 'tt1', type: 'series', name: 'Show', s: 1, e: 2, ep: 'Two', t: 1234, d: 3000, new: 1, fresh: true, at: now }] },
  'vpn.test /api/state': { time: '2026-12-09T00:00:00Z', exit: 'warp', testing: false, torOverWarp: false,
    health: { ok: true, singbox: true, tor: true, torBootstrap: 100, warp: true, remote: true },
    processes: { 'sing-box': { running: true, since: '2026-12-09T00:00:00Z', restarts: 0, lastExit: null, blocked: false } },
    results: { warp: { ok: true, ip: '203.0.113.9', country: 'US', colo: 'ATL', warp: 'on', latencyMs: 30, mbps: 90, grade: 'A', error: null, started: now * 1000 },
      direct: { ok: true, ip: '198.51.100.7', latencyMs: 10, mbps: 300 } },
    traffic: { up: 1000, down: 5000, open: 3, byExit: { warp: 2, tor: 1, direct: 0, other: 0 }, remoteProfiles: ['phone', 'laptop'] },
    profiles: [{ name: 'phone', link: 'vless://uuid-secret@host:443?path=/secretpath' }],
    local: { http: '127.0.0.1:2080' }, warpDevice: { registered: true, endpoint: '162.159.1.1:2408' } },
  'status.test /status/api': { time: now + 0.5, interval: 15, bucket_seconds: 300, window_seconds: 86400,
    apps: [{ id: 'a', name: 'A', status: 'up', latency_ms: 1.2, detail: 'Healthy', icon: 'x' }, { id: 'b', name: 'B', status: 'down', latency_ms: null, detail: 'Not answering' }],
    groups: [{ id: 'g', name: 'Group', members: ['a', 'b'] }], series: { a: [[now - 300, 20, 0, 0, 1.5, 3]], b: [[now - 300, 0, 0, 20, null, null]] } },
  'news-src.test /api/anime/watching': { connected: true, entries: [
    { id: 11, title: 'Airing Show', format: 'TV', episodes: 12, mediaStatus: 'RELEASING', season: 'Fall 2026', score: 80, genres: ['Action'], progress: 7, status: 'CURRENT', next: { episode: 10, at: now + 3600 }, updatedAt: now },
    { id: 12, title: 'Done Show', format: 'TV', episodes: 24, mediaStatus: 'FINISHED', progress: 20, status: 'CURRENT', next: null, updatedAt: now - 99 }] },
  'news-src.test /api/anime/schedule': { fetchedAt: new Date().toISOString(), mfc: 'OWNERNAME', account: { user: { name: 'OWNERNAME' } }, items: [
    { id: 11, title: 'Airing Show', episode: 10, airingAt: now + 3600 }, { id: 99, title: 'Other', episode: 3, airingAt: now + 7200 },
    { id: 98, title: 'Old', episode: 1, airingAt: now - 3 * 86400 }, { id: 97, title: 'Far', episode: 1, airingAt: now + 9 * 86400 }] },
  'news-src.test /api/anime/stats': { totals: { titles: 5, episodes: 100, minutes: 2400, meanScore: 75 }, weeks: [{ start: Date.now(), episodes: 3, minutes: 72 }],
    recent: [{ at: Date.now(), id: 11, title: 'Airing Show', status: 'watched episode', progress: '7', episodes: 1 }], at: new Date().toISOString() },
  'west.test /api/calendar': { items: [{ id: 'tt9', name: 'Next', s: 2, e: 1, ep: 'Premiere', at: now + 86400, seen: false }] },
  // NewsMap (news-src.test, the same source as anime)
  ...(() => {
    const h = (n) => new Date(Date.now() - n * 3600e3).toISOString();
    const base = { lat: 1, lon: 2, precision: 'city', createdAt: Date.now(), triagedBy: 'claude', deskModel: 'claude-haiku', status: 'new', maxTrust: 2 };
    const e1 = { ...base, id: 'ev_a', headline: 'Strike hits city', summary: 'A strike.', category: 'conflict', severity: 4, score: 70, place: 'Chernihiv', country: 'UA', countryCode: 'UA', sourceCount: 2, firstSeen: h(3), lastUpdate: h(1), lastSeen: h(0) };
    const e2 = { ...base, id: 'ev_b', headline: 'Markets fall', summary: '', category: 'economy', severity: 2, score: 50, place: 'New York', country: 'US', countryCode: 'US', sourceCount: 1, firstSeen: h(40), lastUpdate: h(30), lastSeen: h(30) };
    const e3 = { ...base, id: 'ev_c', headline: 'Quake felt', summary: 'Shaking.', category: 'disaster', severity: 3, score: 60, place: 'Lima', country: 'PE', countryCode: 'PE', sourceCount: 3, firstSeen: h(2), lastUpdate: h(2), lastSeen: h(2) };
    const cats = ['conflict', 'economy', 'disaster'];
    return {
      'news-src.test /api/events?hours=24': { events: [e1, e3], categories: cats, now: new Date().toISOString() },
      'news-src.test /api/events?hours=9999': { events: [e1, e3, e2], categories: cats, now: new Date().toISOString() },
      'news-src.test /api/events/ev_a': { event: { ...e1, sources: [{ sourceId: 'internal:x', name: 'Wire', title: 'Original', titleEn: 'English', url: 'https://news.example/a', ts: h(3), trust: 2, country: 'UA', lang: 'uk' }],
        updates: [{ ts: h(1), headline: 'Toll rises', summary: 'More hurt.', source: 'Wire', url: 'https://news.example/b' }] } },
      'news-src.test /api/archive?id=ev_old&limit=1': { events: [{ ...e2, id: 'ev_old', sources: [], updates: [] }], now: new Date().toISOString() },
      'news-src.test /api/archive?limit=3&q=quake': { events: [e3, e3, e3], now: new Date().toISOString() },
      'news-src.test /api/digest': { enabled: true, hour: 7, digest: { day: '2026-12-09', at: h(10), text: 'Opening.\n\n- **A:** b' }, error: null },
      'news-src.test /api/status': { now: new Date().toISOString(), events: 3060, queue: 42, triage: { mode: 'claude', model: 'claude-haiku', provider: 'claude', reason: 'C:\\secret' },
        sources: { total: 10, enabled: 9, ok: 8, failing: 1, dead: 0, pending: 0, quiet: 1, lastPollAt: h(0) }, stats: { ingested: 5, triaged: 4, shown: 1, dropped: 3, startedAt: h(1), lastTriageAt: h(0), lastError: 'SECRETKEY' },
        llm: { claude: { mode: 'cli', ready: true, pausedUntil: null, lastError: 'SECRETKEY' }, spentToday: 2.28, caps: { pipeline: 2.5, brief: 3 } },
        usage: { today: { rows: [{ model: 'claude-haiku', stage: 'screen', calls: 10, items: 100, in: 1000, out: 200, cost: 1.1 }, { model: 'free', stage: 'merge', calls: 1, items: 1, in: 1, out: 1, cost: null }], total: { calls: 11, cost: 1.1 } } },
        auth: { publicUrl: 'https://secret.example' }, vault: { locked: true, path: 'C:\\Users\\x' }, tunnel: { token: 'SECRETKEY' } },
    };
  })(),
  // Flights' hotel and car search
  'flights.test /api/hotels?place=Lisbon&checkin=2027-03-01&checkout=2027-03-04&adults=2': { kind: 'hotels', source: 'Google Hotels', searchedAt: Date.now(), place: 'Lisbon', checkin: '2027-03-01', checkout: '2027-03-04', nights: 3, adults: 2,
    currency: 'USD', link: 'https://www.google.com/travel/search?q=hotels', count: 1, note: 'x',
    hotels: [{ name: 'Hotel A', stars: 4, kind: 'Hotel', rating: 4.5, reviews: 900, nightly: 120, total: 400, beforeTax: 360, deal: null, address: 'Rua 1', lat: 38.7, lng: -9.1, link: 'https://evil.example/?t=SECRET' }] },
  'flights.test /api/cars?place=LIS&pickup=2027-03-01&dropoff=2027-03-04&pickupHour=10': { kind: 'cars', source: 'Kayak', searchedAt: Date.now(), code: 'LIS', place: 'Lisbon (LIS)', pickup: '2027-03-01', dropoff: '2027-03-04',
    pickupHour: 10, dropoffHour: 10, days: 3, currency: 'USD', link: 'https://www.kayak.com/cars/LIS/x', complete: true, count: 50,
    classes: [{ class: 'Small', from: 90, count: 10 }], cars: [{ car: 'Fiat 500', class: 'Small', seats: 4, bags: 1, automatic: false, agency: 'A', site: 'B', total: 90, perDay: 30, freeCancellation: true, payAtPickup: false, mileage: 'Unlimited', pickupAt: 'In the terminal', score: 8 }] },
  // the game panels (noo: minecraft, orbi: hytale)
  'noo.test /api/instances': [{ id: 'c72b380e', name: 'SecretBotName', kind: 'managed', url: null, port: 26001, mc_port: 25570, autostart: true, tags: ['main'], created_at: now - 999,
    proc: 'running', pid: 4321, since: now - 500, exit: null, restarts: 1, reachable: true, attached: true, status_at: now,
    status: { state: 'queue', account: { username: 'SecretAcct', uuid: 'u' }, server: 'secret.server.example:25565', queue: { position: 120, eta_seconds: 3600, priority: false },
      player: null, controller: null, spectators: ['SpecName'], online_since: now - 100, tps: null, auth: { state: 'device_code', user_code: 'SECRETCODE' }, modules: ['AutoReconnect'] } },
    { id: 'd0', name: 'Stopped', kind: 'managed', proc: 'stopped', reachable: false, restarts: 0, status: { state: 'online' }, status_at: now - 9999 }],
  'orbi.test /api/instances': [{ id: '71ae9e54', name: 'OrbiSecret', kind: 'managed', server: 'secret.hytale.example:5520', profile: { account_id: 'a', uuid: 'u', username: 'SecretHy' }, play_path: '/play/SECRETKEY',
    proc: 'running', reachable: true, restarts: 0, status_at: now, game_here: false,
    status: { state: 'online', online_since: now - 50, tps: 20, players_online: 7, player: { x: 1, y: 2, z: 3, health: 80, yaw: 1 }, controller: 'OwnerName', game_address: 'localhost:5520', world: 'secretworld' } }],
  // the thread tracker (threads-src.test)
  'threads-src.test /api/trackers': { trackers: [{ id: 'buy', board: 'a', query: 'buyfag', name: 'buy', thread: 292718398, subject: 'Buyfag Thread', state: 'live', relayed: 475, skipped: 0,
    last_post_at: now - 60, channel_id: '1579415417020092416', guild_id: '1535344128089391194', created: now - 5000.25, error: null, replies: 120 },
    { id: 'old', board: 'pol', query: 'x', name: 'old', thread: 1, subject: null, state: 'archived', relayed: 5, skipped: 1, last_post_at: null, channel_id: '1', guild_id: '2', created: now - 9000, error: 'boom', replies: 0 }] },
  'threads-src.test /api/find?board=a&q=buyfag': { threads: [{ no: 292718398, subject: 'Buyfag Thread', replies: 120, images: 30, bumplimit: false, url: 'https://boards.4chan.org/a/thread/292718398', teaser: 'post' }] },
  'metrics.test /api/now': { time: now, cpus: 16, pc: { cpu: 10, mem_used_mb: 1000, mem_total_mb: 2000 }, apps: [{ id: 'a', cpu: 1, private_mb: 5, working_set_mb: 6, processes: 1, cpu_seconds: 3 }] },
};
let server, port, apps;
const K = { id: 'k1', owner: '42' };
const url = (p) => new URL(`https://api.test${p}`);
const run = (p) => { const u = url(p); const r = apps.route(u.pathname); assert.ok(r, `no route ${u.pathname}`); return fits(u.pathname, r.run(K, u)); };

before(async () => {
  server = http.createServer((req, res) => {
    const host = String(req.headers.host).split('.')[0] + '.test';
    seen.push({ host: req.headers.host, path: req.url, auth: req.headers['x-sphere-auth'], method: req.method });
    const key = `${host.replace(/:\d+\.test$/, '.test').replace(/^127\.test$/, 'metrics.test')} ${req.url}`;
    const body = answers[req.url.startsWith('/api/now') ? `metrics.test ${req.url}` : key];
    if (req.url === '/api/playlists/99' || /^\/api\/events\/ev_(old|none)$/.test(req.url) || req.url.startsWith('/api/archive?id=ev_none')) {
      if (req.url.startsWith('/api/archive')) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"events":[]}'); }
      res.writeHead(404); return res.end('{}');
    }
    if (req.url.includes('place=Elsewhere')) { res.writeHead(502); return res.end('{"error":"Google Hotels answered HTTP 429 https://x/?key=SECRET"}'); }
    if (req.url.includes('place=Nowhere')) { res.writeHead(400); return res.end('{"error":"C:\\\\secret"}'); }
    if (!body) { res.writeHead(500); return res.end('{"error":"C:\\\\secret\\\\path"}'); }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
  const up = `http://127.0.0.1:${port}`;
  const sites = ['flights', 'music', 'manga', 'west', 'vpn', 'status', 'noo', 'orbi', 'news'].map((l) => ({ host: `${l}.test`, name: l, upstream: up }));
  sites.push({ host: 'gone.test', name: 'Gone', upstream: 'http://127.0.0.1:1' });
  apps = createApps({ sites, sources: { metrics: { url: up }, newsmap: { url: up, host: 'news-src.test' }, threads: { url: up, host: 'threads-src.test' } }, assertFor: (s, k) => `v2.for-${s.host}-${k.owner}` });
});
after(() => server.close());

test('flights: summary keeps fares, drops error text and deep links', async () => {
  const r = await run('/v1/flights');
  assert.equal(r.watch.destination, 'BBB');
  assert.equal(r.best.round_trip.price, 711);
  assert.equal(r.best.round_trip.single_ticket_price, 890);
  assert.equal(r.best.one_way, null);
  const links = r.best.round_trip.legs.map((l) => l.link);
  assert.deepEqual(links, [null, null, 'https://www.google.com/travel/flights?q=x']);
  assert.equal(r.collector.healthy, false);
  assert.equal(r.sources.google.failing, true);
  assert.doesNotMatch(JSON.stringify(r), /SECRET/);
  const call = seen.find((s) => s.path === '/api/summary');
  assert.equal(call.host, 'flights.test');
  assert.equal(call.auth, 'v2.for-flights.test-42');
  assert.equal(call.method, 'GET');
});

test('flights: deals checks mode and limit', async () => {
  const r = await run('/v1/flights/deals?mode=ow&limit=5');
  assert.equal(r.mode, 'one_way');
  assert.equal(r.deals[0].route, 'AAA > BBB');
  assert.equal(r.estimates[0].estimate, 280);
  assert.doesNotMatch(JSON.stringify(r), /SECRET|internal-id/);
  await assert.rejects(run('/v1/flights/deals?mode=evil'), { code: 'bad_param', status: 400 });
  await assert.rejects(run('/v1/flights/deals?limit=1000'), { code: 'bad_param' });
});

test('music: summary, filtered tracks, playlist; no paths or source ids', async () => {
  const s = await run('/v1/music');
  assert.equal(s.track_count, 2); assert.equal(s.liked_count, 1); assert.equal(s.library_mb, 10);
  assert.equal(s.recently_played.length, 1);
  assert.doesNotMatch(JSON.stringify(s), /Users|owner-login|yt:abc|sha256/);
  const t = await run('/v1/music/tracks?q=band&sort=plays');
  assert.equal(t.total, 1); assert.equal(t.tracks[0].bitrate_kbps, 128); assert.equal(t.tracks[0].duration_seconds, 200);
  assert.equal((await run('/v1/music/tracks?liked=true')).total, 1);
  const p = await run('/v1/music/playlists/7');
  assert.equal(p.name, 'Mix'); assert.equal(p.track_count, 1); assert.equal(p.tracks[0].title, 'Alpha');
  assert.equal(t.tracks[0].last_played_at.endsWith('Z'), true);
  await assert.rejects(run('/v1/music/tracks?liked=maybe'), { code: 'bad_param' });
  await assert.rejects(run('/v1/music/playlists/99'), { code: 'not_found', status: 404 });
  assert.equal(apps.route('/v1/music/playlists/abc'), null);
});

test('manga: unread counts, search is a web call and encodes q', async () => {
  const r = await run('/v1/manga/reading');
  assert.equal(r.entries[0].unread, 3);
  assert.equal(r.unread_total, 3);
  assert.equal(apps.route('/v1/manga/search').web, true);
  const s = await run('/v1/manga/search?q=one piece');
  assert.equal(s.results[0].url, 'https://anilist.co/manga/30013');
  await assert.rejects(run('/v1/manga/search?q=x'), { code: 'bad_query' });
});

test('west: continue drops playback positions', async () => {
  const r = await run('/v1/west/continue');
  assert.equal(r.items[0].episode, 2);
  assert.equal(r.items[0].new_episodes, 1);
  assert.equal('t' in r.items[0] || 'd' in r.items[0], false);
});

test('vpn: never links, addresses or profile names', async () => {
  const r = await run('/v1/vpn');
  assert.equal(r.exit, 'warp');
  assert.equal(r.exits.warp.country, 'US');
  assert.equal(r.traffic.remote_profiles_in_use, 2);
  assert.equal(r.processes.sing_box.running, true);
  const text = JSON.stringify(r);
  assert.doesNotMatch(text, /vless|secret|203\.0\.113|198\.51\.100|127\.0\.0\.1|162\.159|phone|laptop/);
});

test('status page: groups take their worst member', async () => {
  const r = await run('/v1/status/apps');
  assert.equal(r.groups[0].status, 'down');
  assert.equal(r.groups[0].apps.length, 2);
  assert.match(r.time, /^\d{4}-/);
  const h = await run('/v1/status/history?id=a');
  assert.deepEqual(Object.keys(h.apps), ['a']);
  assert.equal(h.apps.a[0].up, 20);
  await assert.rejects(run('/v1/status/history?id=zzz'), { code: 'not_found' });
  await assert.rejects(run('/v1/status/history?id=../x'), { code: 'bad_param' });
});

test('metrics: host is the metrics address, history params are capped', async () => {
  const r = await run('/v1/metrics/now');
  assert.equal(r.apps[0].private_mb, 5);
  assert.equal(r.pc.memory_total_mb, 2000);
  assert.equal(seen.find((s) => s.path === '/api/now').host, `127.0.0.1:${port}`);
  assert.equal(seen.find((s) => s.path === '/api/now').auth, undefined);
  await assert.rejects(run('/v1/metrics/history?since=30d'), { code: 'bad_since' });
  await assert.rejects(run('/v1/metrics/history?since=24h&step_minutes=1'), { code: 'bad_param' });
  await assert.rejects(run('/v1/metrics/history?ids=a%26b'), { code: 'bad_param' });
});

test('answers are cached and shared; a stopped app is a 503', async () => {
  const before = seen.filter((s) => s.path === '/api/continue').length;
  await run('/v1/west/continue');
  assert.equal(seen.filter((s) => s.path === '/api/continue').length, before);
  const gone = createApps({ sites: [{ host: 'west.test', name: 'West', upstream: 'http://127.0.0.1:1' }], assertFor: () => 'x' });
  await assert.rejects(gone.route('/v1/west/continue').run(K, url('/v1/west/continue')), { code: 'app_down', status: 503 });
  const none = createApps({ sites: [], assertFor: () => 'x' });
  await assert.rejects(none.route('/v1/west/continue').run(K, url('/v1/west/continue')), { code: 'not_configured', status: 404 });
});

test('an app error never passes its text on', async () => {
  const r = apps.route('/v1/west/library');
  await assert.rejects(r.run(K, url('/v1/west/library')), (e) => e.code === 'app_error' && e.status === 502 && !/secret/.test(e.message));
});

test('anime: behind counts, schedule window and filter, no account names', async () => {
  const w = await run('/v1/anime/watching');
  assert.equal(w.entries[0].aired_episodes, 9);
  assert.equal(w.entries[0].behind, 2);
  assert.equal(w.entries[1].behind, 4);
  assert.equal(w.behind_total, 6);
  assert.equal(w.entries[0].year, 2026);
  assert.equal(seen.find((x) => x.path === '/api/anime/watching').auth, undefined, 'NewsMap is asked as this PC, not with an assertion');
  const s = await run('/v1/anime/schedule?days=2');
  assert.deepEqual(s.items.map((i) => i.id), [11, 99]);
  assert.equal(s.items[0].on_list, true);
  assert.deepEqual((await run('/v1/anime/schedule?watching=true')).items.map((i) => i.id), [11]);
  assert.doesNotMatch(JSON.stringify(s), /OWNERNAME/);
  await assert.rejects(run('/v1/anime/schedule?days=9'), { code: 'bad_param' });
  const st = await run('/v1/anime/stats');
  assert.equal(st.totals.minutes, 2400);
  assert.equal(st.recent[0].action, 'watched episode');
});

test('summary sections give each app a headline', async () => {
  const S = apps.sections;
  assert.equal((await S.anime.run(K)).next_airing[0].episode, 10);
  assert.equal((await S.manga.run(K)).unread_total, 3);
  assert.equal((await S.music.run(K)).last_played.title, 'Alpha');
  assert.equal((await S.west.run(K)).next_airing[0].id, 'tt9');
  assert.equal((await S.vpn.run(K)).exit, 'warp');
  assert.equal((await S.flights.run(K)).round_trip.price, 711);
  assert.equal((await S.metrics.run(K)).top_memory[0].id, 'a');
  const n = await S.news.run(K);
  assert.equal(n.events_24h, 2);
  assert.equal(n.top[0].id, 'ev_a');
  assert.deepEqual(await S.games.run(K), { minecraft: { bots: 2, online: 0, queued: 1 }, hytale: { bots: 1, online: 1, queued: 0 } });
  assert.deepEqual(await S.threads.run(K), { total: 2, live: 1, failing: 1 });
  for (const [name, sec] of Object.entries(S)) assert.ok(['flights', 'media', 'vpn', 'metrics', 'news', 'games', 'threads', 'nova', 'captcha', 'crm', 'jobs', 'eve', 'relays'].includes(sec.scope), name);
});

test('every time is ISO UTC and no field is an empty string', async () => {
  const walk = (v, where) => {
    if (typeof v === 'string') assert.notEqual(v, '', where);
    if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${where}[${i}]`));
    else if (v && typeof v === 'object') for (const [key, x] of Object.entries(v)) {
      if ((key.endsWith('_at') || key === 'time') && x !== null) assert.match(x, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/, `${where}.${key}`);
      walk(x, `${where}.${key}`);
    }
  };
  for (const p of ['/v1/flights', '/v1/music', '/v1/manga/reading', '/v1/anime/watching', '/v1/anime/schedule', '/v1/anime/stats', '/v1/west/continue', '/v1/west/calendar', '/v1/vpn', '/v1/status/apps', '/v1/metrics/now',
    '/v1/news/events?hours=72', '/v1/news/events/ev_a', '/v1/news/brief', '/v1/news/status', '/v1/minecraft/online', '/v1/hytale/online', '/v1/threads',
    '/v1/stays/hotels?place=Lisbon&checkin=2027-03-01&checkout=2027-03-04', '/v1/stays/cars?place=LIS&pickup=2027-03-01&dropoff=2027-03-04&pickup_hour=10']) walk(await run(p), p);
});

test('never old data: a failure is not kept, and an answer is not served after its app fails', async () => {
  let n = 0, fail = true;
  const srv = http.createServer((req, res) => {
    n++;
    if (fail) { res.writeHead(500); return res.end('{}'); }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ items: [{ id: 'tt' + n, type: 'movie', name: 'N' + n, at: now }] }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const a = createApps({ sites: [{ host: 'west.test', name: 'West', upstream: `http://127.0.0.1:${srv.address().port}` }], assertFor: () => 'x', fresh: 50 });
  const go = () => a.route('/v1/west/continue').run(K, url('/v1/west/continue'));
  try {
    await assert.rejects(go(), { code: 'app_error' });
    fail = false;
    assert.equal((await go()).items[0].id, 'tt2', 'the failure was not kept');
    assert.equal((await go()).items[0].id, 'tt2', 'calls close together share one read');
    await new Promise((r) => setTimeout(r, 80));
    fail = true;
    await assert.rejects(go(), { code: 'app_error' }, 'an app that fails is an error, not its last answer');
  } finally { srv.close(); }
});

test('news: filters, sorts, links to the map; never internal fields or admin status', async () => {
  const r = await run('/v1/news/events');
  assert.deepEqual(r.events.map((e) => e.id), ['ev_a', 'ev_c']);
  assert.equal(r.total, 2);
  assert.deepEqual(r.categories, ['conflict', 'economy', 'disaster']);
  assert.equal(r.events[0].url, 'https://news.test/e/ev_a');
  assert.equal(r.events[0].country, 'UA');
  assert.equal('triagedBy' in r.events[0] || 'deskModel' in r.events[0], false);
  assert.equal(seen.find((x) => x.path === '/api/events?hours=24').auth, undefined, 'NewsMap is asked as this PC');
  assert.equal(seen.find((x) => x.path === '/api/events?hours=24').host, 'news-src.test');
  assert.deepEqual((await run('/v1/news/events?hours=72')).events.map((e) => e.id), ['ev_a', 'ev_c', 'ev_b']);
  assert.deepEqual((await run('/v1/news/events?hours=72&sort=severity&min_severity=3')).events.map((e) => e.id), ['ev_a', 'ev_c']);
  assert.deepEqual((await run('/v1/news/events?country=pe')).events.map((e) => e.id), ['ev_c']);
  assert.deepEqual((await run('/v1/news/events?category=conflict&q=strike')).events.map((e) => e.id), ['ev_a']);
  assert.equal((await run('/v1/news/events?hours=72')).events[2].summary, null, 'an empty summary is null');
  await assert.rejects(run('/v1/news/events?country=USA'), { code: 'bad_param' });
  await assert.rejects(run('/v1/news/events?category=../x'), { code: 'bad_param' });
  await assert.rejects(run('/v1/news/events?hours=0'), { code: 'bad_param' });

  const d = await run('/v1/news/events/ev_a');
  assert.equal(d.archived, false);
  assert.equal(d.sources[0].title_en, 'English');
  assert.equal('sourceId' in d.sources[0], false);
  assert.equal(d.updates[0].headline, 'Toll rises');
  assert.equal(apps.route('/v1/news/events/ev_a').name, '/v1/news/events/{id}');
  const old = await run('/v1/news/events/ev_old');
  assert.equal(old.archived, true);
  await assert.rejects(run('/v1/news/events/ev_none'), { code: 'not_found', status: 404 });
  assert.equal(apps.route('/v1/news/events/a%2Fb'), null);

  const a = await run('/v1/news/archive?q=quake&limit=2');
  assert.equal(a.more, true);
  assert.equal(a.events.length, 2);
  await assert.rejects(run('/v1/news/archive'), { code: 'bad_param' });
  await assert.rejects(run('/v1/news/archive?from=2026-02-30'), { code: 'bad_param' });

  const b = await run('/v1/news/brief');
  assert.equal(b.day, '2026-12-09');
  assert.match(b.text, /Opening/);

  const st = await run('/v1/news/status');
  assert.equal(st.spend.today_usd, 2.28);
  assert.equal(st.spend.by_stage[1].cost_usd, null);
  assert.equal(st.sources.failing, 1);
  assert.doesNotMatch(JSON.stringify(st), /SECRET|secret|Users/);
});

test('stays: checked params, slow bucket, only known links, clear errors', async () => {
  assert.equal(apps.route('/v1/stays/hotels').bucket, 'stays');
  assert.equal(apps.route('/v1/stays/cars').bucket, 'stays');
  const h = await run('/v1/stays/hotels?place=Lisbon&checkin=2027-03-01&checkout=2027-03-04');
  assert.equal(h.nights, 3);
  assert.equal(h.hotels[0].total, 400);
  assert.equal(h.hotels[0].lon, -9.1);
  assert.equal(h.hotels[0].link, null, 'only Google Travel links pass');
  assert.match(h.link, /^https:\/\/www\.google\.com\/travel\//);
  const c = await run('/v1/stays/cars?place=LIS&pickup=2027-03-01&dropoff=2027-03-04&pickup_hour=10');
  assert.equal(c.airport, 'LIS');
  assert.equal(c.cars[0].per_day, 30);
  assert.equal(c.offers_total, 50);
  await assert.rejects(run('/v1/stays/hotels?place=Lisbon&checkin=2027-3-1&checkout=2027-03-04'), { code: 'bad_param' });
  await assert.rejects(run('/v1/stays/hotels?place=L&checkin=2027-03-01&checkout=2027-03-04'), { code: 'bad_param' });
  await assert.rejects(run('/v1/stays/hotels?place=Lisbon&checkin=2027-03-01&checkout=2027-03-04&adults=9'), { code: 'bad_param' });
  await assert.rejects(run('/v1/stays/cars?place=LIS&pickup=2027-03-01&dropoff=2027-03-04&pickup_hour=24'), { code: 'bad_param' });
  await assert.rejects(run('/v1/stays/hotels?place=Nowhere&checkin=2027-03-01&checkout=2027-03-04'),
    (e) => e.code === 'bad_param' && /Flights did not accept/.test(e.message) && !/secret/.test(e.message));
  await assert.rejects(run('/v1/stays/hotels?place=Elsewhere&checkin=2027-03-01&checkout=2027-03-04'), (e) => e.code === 'source_failed' && e.status === 502 && !/SECRET/.test(e.message));
  await assert.rejects(run('/v1/stays/hotels?place=Unknown&checkin=2027-03-01&checkout=2027-03-04'), { code: 'app_error' }, 'Flights failing itself is not blamed on the source');
});

test('game bots: state only, never names, servers, accounts, positions or links', async () => {
  const m = await run('/v1/minecraft/online');
  assert.equal(m.total, 2);
  assert.equal(m.queued, 1);
  assert.equal(m.bots[0].queue.position, 120);
  assert.equal(m.bots[0].spectators, 1);
  assert.equal(m.bots[1].state, null, 'an unreachable bot has no state');
  assert.equal(seen.find((x) => x.host === 'noo.test').auth, 'v2.for-noo.test-42');
  const hy = await run('/v1/hytale/online');
  assert.equal(hy.bots[0].players_online, 7);
  assert.equal(hy.bots[0].controlled, true);
  assert.equal('queue' in hy.bots[0], false);
  assert.doesNotMatch(JSON.stringify([m, hy]), /Secret|secret|SpecName|OwnerName|26001|25570|4321|localhost|play\//);
  assert.equal(apps.route('/v1/minecraft/online').name, '/v1/{game}/online');
  assert.equal(apps.route('/v1/other/online'), null);
});

test('threads: no Discord ids; find is a web call with a checked board', async () => {
  const t = await run('/v1/threads');
  assert.equal(t.total, 2);
  assert.equal(t.threads[0].url, 'https://boards.4chan.org/a/thread/292718398');
  assert.equal(t.threads[1].failing, true);
  assert.equal(t.threads[1].last_post_at, null);
  assert.doesNotMatch(JSON.stringify(t), /1579415417020092416|1535344128089391194|boom/);
  assert.equal(seen.find((x) => x.path === '/api/trackers').host, 'threads-src.test');
  assert.equal(apps.route('/v1/threads/find').web, true);
  const f = await run('/v1/threads/find?board=/a/&q=buyfag');
  assert.equal(f.threads[0].thread, 292718398);
  assert.equal(f.threads[0].bump_limit, false);
  await assert.rejects(run('/v1/threads/find?board=a/../b&q=xx'), { code: 'bad_param' });
});

test('connector scopes: one per app, each described; the slow or costly ones have an hourly bucket', async () => {
  const { APP_SCOPES, APP_BUCKETS } = await import('../src/apps.js');
  for (const s of ['nova', 'captcha', 'crm', 'relays', 'translate', 'subdomains', 'jobs', 'eve']) {
    assert.ok(typeof APP_SCOPES[s] === 'string' && APP_SCOPES[s].length > 20, `scope ${s}`);
  }
  // What each app's connector must never hand out is said in its scope, so a key's owner sees it.
  assert.match(APP_SCOPES.nova, /never chat, memory or mail/);
  assert.match(APP_SCOPES.crm, /never contacts/);
  assert.match(APP_SCOPES.relays, /never messages, members or tokens/);
  assert.match(APP_SCOPES.jobs, /never the profile/);
  for (const [name, b] of Object.entries(APP_BUCKETS)) {
    assert.ok(Number.isInteger(b.limit) && b.limit > 0 && b.windowMs === 3600e3 && b.what, `bucket ${name}`);
  }
  assert.equal(APP_BUCKETS.translate.limit, 30);
  assert.ok(APP_BUCKETS.captcha.limit <= 30);
});

test('every connector route is a GET until a write is added on purpose; POST finds none of them', () => {
  const both = new Set(['/v1/subdomains/scans']);  // a write that shares its address with a read, on purpose
  for (const p of apps.paths) {
    if (p.startsWith('POST ')) continue;
    const r = apps.route(p);
    assert.equal(r.method, 'GET', p);
    if (!both.has(p)) assert.equal(apps.route(p, 'POST'), null, `${p} must not take POST`);
  }
  assert.equal(apps.route('/v1/music/playlists/7', 'POST'), null, 'id paths too');
  assert.equal(apps.route('/v1/news/events/ev_a', 'POST'), null);
  assert.equal(apps.route('POST /v1/anything'), null);
});
