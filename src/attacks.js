// The live attack view: requests from outside that the gateway blocked, or that probed for
// something no visitor of these sites asks for (a .env file, WordPress, a path traversal).
// Read-only: it watches the request log events (telemetry.onEvent) and never changes what
// happens to a request.
//
// What counts (classify):
//   - blocked here: rate limited, refused (malformed or smuggled), Anubis denied or challenged,
//     signed out on a private site (the wall), a host nothing is published at;
//   - probes by signed-out visitors, whatever the site answered: known attack paths, and
//     patterns in the path or query (traversal, injection). The query is looked at once, when
//     the request finishes (classifyUrl, called by telemetry.finish), and only the name of the
//     pattern is kept ("sphere.threat"); the query itself is still never written.
//   - not: anything from a private address (pods, monitors and this PC reach the gateway
//     directly; on 2026-12-20 that was 1388 of the 1436 "wall" answers), signed-in requests.
//
// Each instance keeps its own last day: recent rows (newest KEEP), counts per hour and kind,
// and per address. With a shared store (Valkey) it also writes them there every few seconds
// when they changed, and view() adds the other instances' (attacks:pods, attacks:<instance>).
import fs from 'node:fs';
import path from 'node:path';
import { LOG_FILE_RE, readLog } from './telemetry.js';
import { KINDS, classify } from './threats.js';

export { KINDS, classify, classifyUrl, isPrivate } from './threats.js';

const HOUR = 3600e3, DAY = 86400e3;
const KEEP = 1000;          // recent rows kept per instance
const SHARE_ROWS = 300;     // of them, written to the shared store
const ADDRS_MAX = 5000;     // addresses counted in a day, per instance
const SHARE_ADDRS = 300;
const MAX_PEERS = 16;

// One row as it is kept and shown.
function rowOf(ev, kind, at) {
  return { at, kind, host: ev['server.address'] || null, method: ev['http.request.method'] || null, path: ev['url.path'] || null,
    status: Number(ev['http.response.status_code']) || null, outcome: ev['sphere.outcome'] || null,
    ip: ev['client.address'] || null, country: ev['geo.country.iso_code'] || null, rid: ev.trace_id || null };
}

// ---------- keeping and sharing ----------
export function createAttacks({ onEvent, dataDir = null, shared = null, instance = 'local', everyMs = 3e3, pullMs = 3e3, backfill = true, log = () => {} }) {
  const rows = [];                     // newest last
  const hours = new Map();             // hour -> { kind: n }
  const addrs = new Map();             // ip -> { n, last, country, kinds: { kind: n } }
  const started = Date.now();
  let dirty = false, lastPrune = 0;

  function add(ev, at = Date.parse(ev?.time)) {
    if (!(at > Date.now() - DAY)) return;
    const kind = classify(ev);
    if (!kind) return;
    const row = rowOf(ev, kind, at);
    rows.push(row);
    if (rows.length > KEEP * 1.2) { rows.sort((a, b) => a.at - b.at); rows.splice(0, rows.length - KEEP); }
    const h = Math.floor(at / HOUR);
    const hk = hours.get(h) || {};
    hk[kind] = (hk[kind] || 0) + 1;
    hours.set(h, hk);
    if (row.ip) {
      let a = addrs.get(row.ip);
      if (!a) {
        if (addrs.size >= ADDRS_MAX) pruneAddrs(true);
        addrs.set(row.ip, (a = { n: 0, last: 0, country: row.country, kinds: {} }));
      }
      a.n++; a.last = Math.max(a.last, at); a.kinds[kind] = (a.kinds[kind] || 0) + 1;
      if (row.country) a.country = row.country;
    }
    dirty = true;
    if (Date.now() - lastPrune > 60e3) prune();
  }
  function pruneAddrs(full) {
    const from = Date.now() - DAY;
    for (const [k, a] of addrs) if (a.last < from) addrs.delete(k);
    // Still full: drop the quietest half (a scan from thousands of addresses must not grow this).
    if (full && addrs.size >= ADDRS_MAX) {
      const keep = [...addrs].sort((x, y) => y[1].n - x[1].n || y[1].last - x[1].last).slice(0, ADDRS_MAX / 2);
      addrs.clear();
      for (const [k, v] of keep) addrs.set(k, v);
    }
  }
  function prune() {
    lastPrune = Date.now();
    const from = Date.now() - DAY, oldest = Math.floor(from / HOUR);
    for (const h of hours.keys()) if (h < oldest) hours.delete(h);
    while (rows.length && rows[0].at < from) rows.shift();
    pruneAddrs(false);
  }

  onEvent?.((ev) => add(ev));

  // The last day from the log files, so a restart keeps the view. Only events from before this
  // process started (everything later arrives through onEvent), off the start path, and only
  // the lines that can matter are parsed (a day is ~100k lines).
  let ready = !backfill || !dataDir;
  if (!ready) {
    setTimeout(async () => {
      const dir = path.join(dataDir, 'requests');
      const from = new Date(Date.now() - DAY).toISOString().slice(0, 10);
      try {
        const files = fs.readdirSync(dir).filter((f) => LOG_FILE_RE.test(f) && f.slice(0, 10) >= from).sort();
        for (const f of files) {
          for await (const line of readLog(path.join(dir, f))) {
            if (!line || !(line.includes('"sphere.auth":"none"') || /"sphere\.outcome":"(rate_limited|refused|anubis_|wall|unknown_host)/.test(line))) continue;
            let ev; try { ev = JSON.parse(line); } catch { continue; }
            const at = Date.parse(ev.time);
            if (at < started) add(ev, at);
          }
        }
        rows.sort((a, b) => a.at - b.at);
        if (rows.length > KEEP) rows.splice(0, rows.length - KEEP);
      } catch (e) { if (e.code !== 'ENOENT') log(`attacks: backfill: ${e.message}`); }
      ready = true; dirty = true;
    }, 2e3).unref?.();
  }

  // ---------- the shared store ----------
  const peers = new Map();   // instance -> its snapshot
  let pulledAt = 0, pulling = null, lastOk = true;
  function snapshot() {
    const from = Date.now() - DAY;
    return {
      rows: rows.filter((r) => r.at >= from).slice(-SHARE_ROWS),
      hours: [...hours],
      addrs: [...addrs].filter(([, a]) => a.last >= from).sort((x, y) => y[1].n - x[1].n).slice(0, SHARE_ADDRS),
    };
  }
  async function push() {
    if (!shared || !ready || !dirty) return;
    dirty = false;
    try {
      await shared.set(`attacks:${instance}`, snapshot(), DAY);
      const listed = await shared.get('attacks:pods');
      const names = new Set(Array.isArray(listed) ? listed.map(String) : []);
      if (!names.has(instance)) { names.add(instance); await shared.set('attacks:pods', [...names].slice(-MAX_PEERS), DAY); }
    } catch (e) { dirty = true; throw e; }
  }
  async function pull(now = Date.now()) {
    if (!shared) return true;
    if (now - pulledAt < pullMs) return lastOk;
    if (pulling) return pulling;
    pulling = (async () => {
      try {
        const listed = await shared.get('attacks:pods');
        const names = (Array.isArray(listed) ? listed.map(String) : []).filter((n) => n !== instance).slice(0, MAX_PEERS);
        for (const n of [...peers.keys()]) if (!names.includes(n)) peers.delete(n);
        await Promise.all(names.map(async (n) => { const v = await shared.get(`attacks:${n}`); if (v) peers.set(n, v); else peers.delete(n); }));
        lastOk = true;
      } catch (e) {
        if (lastOk) log(`attacks: other instances unavailable (${e.message})`);
        lastOk = false;
      }
      pulledAt = Date.now();
      pulling = null;
      return lastOk;
    })();
    return pulling;
  }
  const timer = shared ? setInterval(() => push().catch((e) => log(`attacks: could not share (${e.message})`)), everyMs) : null;
  timer?.unref?.();

  // ---------- the view ----------
  // since: only rows newer than this (ms), for a page that already has the rest. extra: more
  // rows from elsewhere (failed sign-ins), already in row shape. hideAddresses: the API's form.
  async function view({ since = 0, limit = 200, extra = [], hideAddresses = false, now = Date.now() } = {}) {
    const complete = await pull(now);
    const from = now - DAY, oldest = Math.floor(from / HOUR);
    const parts = [snapshot(), ...peers.values()];
    // Rows: every instance's, the same request once (a backfill and a peer can both hold it).
    const seen = new Set(), all = [];
    for (const r of [...parts.flatMap((p) => (Array.isArray(p.rows) ? p.rows : [])), ...extra]) {
      if (!(r?.at >= from)) continue;
      const id = r.rid ? `${r.rid}` : `${r.at}|${r.kind}|${r.ip}|${r.path}`;
      if (seen.has(id)) continue;
      seen.add(id); all.push(r);
    }
    all.sort((a, b) => b.at - a.at);
    // Counts per hour and kind (24 hours, oldest first), from every instance's hours; the extra
    // rows (failed sign-ins) are counted from themselves.
    const perHour = new Map();
    for (let h = oldest; h <= Math.floor(now / HOUR); h++) perHour.set(h, {});
    for (const p of parts) for (const [h, kinds] of Array.isArray(p.hours) ? p.hours : []) {
      const slot = perHour.get(Number(h));
      if (slot) for (const [k, n] of Object.entries(kinds || {})) slot[k] = (slot[k] || 0) + (Number(n) || 0);
    }
    for (const r of extra) { const slot = perHour.get(Math.floor(r.at / HOUR)); if (slot && r.at >= from) slot[r.kind] = (slot[r.kind] || 0) + 1; }
    const kinds = {};
    for (const slot of perHour.values()) for (const [k, n] of Object.entries(slot)) kinds[k] = (kinds[k] || 0) + n;
    // Addresses: merged across instances (counts add up), then the failed sign-ins.
    const am = new Map();
    const addAddr = (ip, a) => {
      if (!ip || !(a.last >= from)) return;
      let m = am.get(ip);
      if (!m) am.set(ip, (m = { n: 0, last: 0, country: null, kinds: {} }));
      m.n += a.n; m.last = Math.max(m.last, a.last); m.country = m.country || a.country || null;
      for (const [k, n] of Object.entries(a.kinds || {})) m.kinds[k] = (m.kinds[k] || 0) + n;
    };
    for (const p of parts) for (const [ip, a] of Array.isArray(p.addrs) ? p.addrs : []) addAddr(ip, a);
    for (const r of extra) if (r.ip) addAddr(r.ip, { n: 1, last: r.at, country: r.country, kinds: { [r.kind]: 1 } });
    const countries = {}, sites = {};
    for (const a of am.values()) if (a.country) countries[a.country] = (countries[a.country] || 0) + a.n;
    for (const r of all) if (r.host) sites[r.host] = (sites[r.host] || 0) + 1;
    const serious = Object.entries(kinds).reduce((n, [k, c]) => n + (KINDS[k]?.[1] >= 2 ? c : 0), 0);
    const hide = (ip) => (hideAddresses ? undefined : ip);
    const top = [...am].sort((x, y) => y[1].n - x[1].n || y[1].last - x[1].last).slice(0, 20)
      .map(([ip, a]) => ({ ip: hide(ip), country: a.country, count: a.n, last_at: new Date(a.last).toISOString(),
        kinds: Object.entries(a.kinds).sort((x, y) => y[1] - x[1]).map(([k]) => k) }));
    const list = all.filter((r) => r.at > since).slice(0, Math.max(1, Math.min(500, limit)));
    return {
      now: new Date(now).toISOString(),
      instances: 1 + peers.size,
      complete: complete && ready,
      totals_24h: { events: Object.values(kinds).reduce((a, b) => a + b, 0), serious, addresses: am.size, countries: Object.keys(countries).length },
      kinds: Object.fromEntries(Object.entries(KINDS).map(([k, [label, severity]]) => [k, { label, severity, count_24h: kinds[k] || 0 }])),
      hours: [...perHour].map(([h, ks]) => ({ at: new Date(h * HOUR).toISOString(), ...ks })),
      countries: Object.entries(countries).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([country, count]) => ({ country, count })),
      sites: Object.entries(sites).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([host, count]) => ({ host, count })),
      addresses: top,
      events: list.map((r) => ({ at: new Date(r.at).toISOString(), at_ms: r.at, kind: r.kind, host: r.host, method: r.method, path: r.path,
        status: r.status, outcome: r.outcome, ip: hide(r.ip), country: r.country, request_id: r.rid, user: r.user })),
    };
  }

  return { add, view, push, pull, ready: () => ready, stop() { if (timer) clearInterval(timer); } };
}
