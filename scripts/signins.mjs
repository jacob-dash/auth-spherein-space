// Prints the sign-in log (src/security.js): every sign-in attempt the gateway recorded.
// Run it with the gateway's own environment (SPHERE_AUTH_DATABASE_URL for the shared store,
// else state.db in the data folder). It only reads.
//
//   npm run signins                      the newest 50
//   npm run signins -- --failed          failed and blocked attempts only
//   npm run signins -- --since 7d        2h, 3d, 1w ...
//   npm run signins -- --user <name>     attempts that named this account
//   npm run signins -- --ip <address>    from this address
//   npm run signins -- -n 200 --json     more of them; one JSON object per line
import path from 'node:path';
import { DATA_DIR, openSqlite, secret } from '../src/store.js';
import { METHODS, REASONS } from '../src/security.js';

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const value = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const fail = (msg) => { console.error(msg); process.exit(1); };

const UNITS = { m: 60e3, h: 3600e3, d: 86400e3, w: 7 * 86400e3 };
let from = 0;
if (value('--since')) {
  const m = /^(\d+)([mhdw])$/.exec(value('--since'));
  if (!m) fail('--since takes a number and m, h, d or w: 30m, 2h, 7d');
  from = Date.now() - Number(m[1]) * UNITS[m[2]];
}
const limit = Math.max(1, Number(value('-n')) || 50);

const url = secret('SPHERE_AUTH_DATABASE_URL');
const store = url ? await (await import('../src/store-pg.js')).openPostgres(url, { log: (m) => console.error(m) })
  : await openSqlite(path.join(DATA_DIR, 'state.db'));
const rows = (await store.load()).filter((r) => r[0] === 'signins').sort((a, b) => (a[1] < b[1] ? 1 : -1)).map((r) => r[2]);
await store.close();

const user = value('--user')?.toLowerCase(), ip = value('--ip');
const shown = rows.filter((e) => e.at >= from
  && (!flag('--failed') || e.outcome === 'failure' || e.outcome === 'blocked')
  && (!user || String(e.user || '').toLowerCase() === user)
  && (!ip || e.ip === ip)).slice(0, limit);

if (flag('--json')) {
  for (const e of shown) console.log(JSON.stringify({ ...e, time: new Date(e.at).toISOString() }));
} else if (!shown.length) {
  console.log('No sign-ins match.');
} else {
  const pad = (s, n) => String(s ?? '').slice(0, n).padEnd(n);
  console.log(`${pad('time (UTC)', 20)} ${pad('outcome', 8)} ${pad('how', 22)} ${pad('account', 18)} ${pad('address', 26)} ${pad('site', 24)} detail`);
  for (const e of shown) {
    const detail = [e.reason && (REASONS[e.reason] || e.reason), (e.flags || []).join(', '), e.device, e.ua && `"${e.ua}"`].filter(Boolean).join('; ');
    console.log(`${pad(new Date(e.at).toISOString().slice(0, 19).replace('T', ' '), 20)} ${pad(e.outcome, 8)} ${pad(METHODS[e.method] || e.method, 22)} `
      + `${pad(e.user || '-', 18)} ${pad([e.ip, e.country].filter(Boolean).join(' ') || '-', 26)} ${pad(e.site || '-', 24)} ${detail}`);
  }
  console.log(`\n${shown.length} of ${rows.length} logged.`);
}
process.exit(0);
