// Looks at, exports and moves the gateway's records (security keys, sessions, guest links,
// people, API keys). Run it with the gateway's own environment.
//
//   npm run state -- counts                 how many records of each kind the store holds
//   npm run state -- export <file.json>     every record, as one JSON file (owner-only)
//   npm run state -- import <file> [--merge]
//        <file>: an export, an old state.json, or a state.db. Goes into the store this
//        environment names: PostgreSQL when SPHERE_AUTH_DATABASE_URL is set, else state.db in
//        the data folder. Refuses a store that already holds records unless --merge (the
//        file's records then win).
//
// Moving to the server: `export` on the PC, copy the file over, set SPHERE_AUTH_DATABASE_URL
// there, `import`, then delete the file. Stop the gateway first when the target is a state.db
// it has open (it reads the records once, at start).
//
// The file holds no raw tokens (only their hashes) and no private keys, but it is still the
// whole account: keep it off shared disks and out of chats.
import fs from 'node:fs';
import path from 'node:path';
import { DATA_DIR, KINDS, legacyRows, openSqlite, secret } from '../src/store.js';

const [cmd, target, ...flags] = process.argv.slice(2);
const fail = (msg) => { console.error(msg); process.exit(1); };

async function openStore() {
  const url = secret('SPHERE_AUTH_DATABASE_URL');
  if (url) return (await import('../src/store-pg.js')).openPostgres(url, { log: (m) => console.error(m) });
  return openSqlite(path.join(DATA_DIR, 'state.db'));
}
const valid = (rows) => Array.isArray(rows) && rows.every((r) => Array.isArray(r) && r.length === 3
  && KINDS.includes(r[0]) && typeof r[1] === 'string' && r[2] && typeof r[2] === 'object');

async function readRows(f) {
  if (!fs.existsSync(f)) fail(`No such file: ${f}`);
  const head = Buffer.alloc(16);
  const fd = fs.openSync(f, 'r'); fs.readSync(fd, head, 0, 16, 0); fs.closeSync(fd);
  if (head.toString('latin1').startsWith('SQLite format 3')) {
    const db = await openSqlite(f);
    try { return db.load(); } finally { db.close(); }
  }
  const j = JSON.parse(fs.readFileSync(f, 'utf8').replace(/^﻿/, ''));
  if (j && j.format === 'sphere-auth-state' && valid(j.records)) return j.records;
  const rows = legacyRows(f);
  if (!rows) fail('That file is not an export, a state.json or a state.db.');
  return rows;
}
const tally = (rows) => Object.fromEntries(KINDS.map((k) => [k, rows.filter((r) => r[0] === k).length]));

if (cmd === 'counts') {
  const store = await openStore();
  console.log(store.name, tally(await store.load()));
  await store.close();
} else if (cmd === 'export' && target) {
  const store = await openStore();
  const records = await store.load();
  await store.close();
  fs.writeFileSync(target, JSON.stringify({ format: 'sphere-auth-state', version: 1, exportedAt: new Date().toISOString(), records }), { mode: 0o600 });
  console.log(`Wrote ${records.length} records to ${target}`, tally(records));
} else if (cmd === 'import' && target) {
  const rows = await readRows(target);
  if (!valid(rows)) fail('That file holds records this gateway does not know.');
  const store = await openStore();
  const there = await store.load();
  if (there.length && !flags.includes('--merge')) {
    await store.close();
    fail(`The ${store.name} store already holds ${there.length} records. Add --merge to add these to it (the file's records win).`);
  }
  await store.batch(rows);
  await store.close();
  console.log(`Imported ${rows.length} records into ${store.name}`, tally(rows));
} else {
  fail('Usage: npm run state -- counts | export <file.json> | import <file> [--merge]');
}
process.exit(0);
