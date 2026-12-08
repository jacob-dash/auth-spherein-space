// Reads the gateway's request log (<data>/requests/*.jsonl, see src/telemetry.js).
//
//   npm run requests                      per-site summary for the last hour
//   npm run requests -- --since 6h        ... for another window (15m, 6h, 2d)
//   npm run requests -- --host flights.spherein.space --errors
//                                         the latest failing requests (5xx, upstream errors, aborts)
//   npm run requests -- --slow 20         the 20 slowest requests in the window
//   npm run requests -- --id <trace id>   one request, by the X-Request-Id its answer carried
//   add --json to any of these for machine-readable output (Nova reads it that way)
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { DATA_DIR } from '../src/store.js';

const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf(`--${name}`); return i < 0 ? fallback : (args[i + 1] ?? true); };
const has = (name) => args.includes(`--${name}`);

const UNITS = { m: 60e3, h: 3600e3, d: 86400e3 };
function window(s) {
  const m = /^(\d+)([mhd])$/.exec(String(s));
  if (!m) { console.error(`--since takes a number and m, h or d (got ${s})`); process.exit(2); }
  return Number(m[1]) * UNITS[m[2]];
}

const id = opt('id', null);
if (id !== null && !/^[0-9a-f]{32}$/.test(String(id))) { console.error('--id takes the 32-hex X-Request-Id'); process.exit(2); }
const since = Date.now() - window(opt('since', id ? '7d' : '1h'));
const host = opt('host', null);
const dir = path.join(DATA_DIR, 'requests');

async function* events() {
  if (!fs.existsSync(dir)) return;
  const first = new Date(since).toISOString().slice(0, 10);
  const files = fs.readdirSync(dir).filter((f) => /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(f) && f.slice(0, 10) >= first).sort();
  for (const f of files) {
    const rl = readline.createInterface({ input: fs.createReadStream(path.join(dir, f)), crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line || (id && !line.includes(id))) continue;
      let e; try { e = JSON.parse(line); } catch { continue; }
      if (Date.parse(e.time) < since || (host && e['server.address'] !== host)) continue;
      yield e;
    }
  }
}

const failed = (e) => e['http.response.status_code'] >= 500 || !!e['error.type'];
const pct = (sorted, p) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))] : 0);
const out = (v) => console.log(has('json') ? JSON.stringify(v, null, 2) : v);

function line(e) {
  return [e.time.slice(0, 19).replace('T', ' '), String(e['http.response.status_code']).padStart(3), `${e.duration_ms}ms`.padStart(9),
    e['http.request.method'], `${e['server.address']}${e['url.path']}`, e['error.type'] || '', e['sphere.outcome'] || '',
    e.trace_id].filter(Boolean).join('  ');
}

if (id) {
  const hits = [];
  for await (const e of events()) if (e.trace_id === id) hits.push(e);
  if (!hits.length) { console.error('No request with that id in the last 7 days.'); process.exit(1); }
  out(has('json') ? hits : hits.map((e) => JSON.stringify(e, null, 2)).join('\n'));
} else if (has('errors') || has('slow')) {
  const n = Math.max(1, Math.min(500, Number(opt(has('errors') ? 'errors' : 'slow', 20)) || 20));
  let list = [];
  for await (const e of events()) {
    if (has('errors') && !failed(e)) continue;
    list.push(e);
    if (has('slow') && list.length > n * 4) { list.sort((a, b) => b.duration_ms - a.duration_ms); list = list.slice(0, n); }
  }
  list = has('slow') ? list.sort((a, b) => b.duration_ms - a.duration_ms).slice(0, n) : list.slice(-n);
  out(has('json') ? list : list.map(line).join('\n') || 'Nothing in that window.');
} else {
  const by = new Map();
  for await (const e of events()) {
    const k = e['server.address'];
    const s = by.get(k) || { host: k, requests: 0, errors: 0, client4xx: 0, ms: [], errorTypes: {} };
    s.requests++;
    if (failed(e)) s.errors++;
    if (e['http.response.status_code'] >= 400 && e['http.response.status_code'] < 500) s.client4xx++;
    if (e['error.type']) s.errorTypes[e['error.type']] = (s.errorTypes[e['error.type']] || 0) + 1;
    if (!e['sphere.websocket']) s.ms.push(e.duration_ms);
    by.set(k, s);
  }
  const rows = [...by.values()].map(({ ms, ...s }) => {
    ms.sort((a, b) => a - b);
    return { ...s, p50_ms: pct(ms, 0.5), p95_ms: pct(ms, 0.95), max_ms: ms.at(-1) || 0 };
  }).sort((a, b) => b.errors - a.errors || b.requests - a.requests);
  if (has('json')) out(rows);
  else if (!rows.length) console.log('No requests in that window.');
  else {
    console.log(['site'.padEnd(32), 'reqs'.padStart(7), 'fail'.padStart(5), '4xx'.padStart(5), 'p50'.padStart(10), 'p95'.padStart(10), 'max'.padStart(10), '  errors'].join(''));
    for (const r of rows) {
      console.log([r.host.padEnd(32), String(r.requests).padStart(7), String(r.errors).padStart(5), String(r.client4xx).padStart(5),
        `${r.p50_ms}ms`.padStart(10), `${r.p95_ms}ms`.padStart(10), `${r.max_ms}ms`.padStart(10),
        '  ' + Object.entries(r.errorTypes).map(([k, v]) => `${k} x${v}`).join(', ')].join(''));
    }
  }
}
