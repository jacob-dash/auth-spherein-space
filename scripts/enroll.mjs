// Prints a one-time link (15 minutes) that signs you in to the portal just long
// enough to register a security key: the way back in when every key is lost.
//
//   npm run enroll              make the link
//   npm run enroll -- --check   only say where a link would be stored (makes nothing)
//   npm run enroll -- --login <name>   the name to show, instead of asking GitHub for it
//
// Run it with the gateway's own environment, because the link's hash must land where the
// running gateway looks:
//   - SPHERE_AUTH_DATABASE_URL set (several instances share PostgreSQL): it is written there
//     as an `enrolls` record, every instance hears of it and the first one asked uses it up.
//     Easiest from inside a gateway container, which already has that environment:
//       kubectl -n sphere exec gateway-0 -c gateway -- node scripts/enroll.mjs
//   - otherwise: enroll.json in the data folder (SPHERE_AUTH_DATA), read by the one gateway
//     process that uses that folder.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DATA_DIR, secret } from '../src/store.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const cfg = JSON.parse(fs.readFileSync(process.env.SPHERE_AUTH_CONFIG || path.join(ROOT, 'sphere.config.json'), 'utf8'));
const check = process.argv.includes('--check');
const userId = String(cfg.allowedGithubIds[0]);
const url = secret('SPHERE_AUTH_DATABASE_URL');

const store = url ? await (await import('../src/store-pg.js')).openPostgres(url, { log: (m) => console.error(m) }) : null;
if (check) {
  if (store) {
    const rows = await store.load();
    console.log(`A link would be stored in PostgreSQL (${rows.length} records there now), for every gateway instance on it.`);
    await store.close();
  } else {
    console.log(`A link would be stored as enroll.json in ${DATA_DIR}, for the gateway process that uses that folder.`);
  }
  process.exit(0);
}

// The name is only for show (the sign-in page, the key list): never wait long for it.
const named = process.argv.indexOf('--login');
const login = (named > 0 && process.argv[named + 1]) || await fetch(`https://api.github.com/user/${userId}`, { headers: { 'user-agent': 'sphere-auth' }, signal: AbortSignal.timeout(5000) })
  .then((r) => r.json()).then((u) => (typeof u.login === 'string' ? u.login : null)).catch(() => null) || userId;
const t = crypto.randomBytes(32).toString('base64url');
const hash = crypto.createHash('sha256').update(t).digest('hex');
const exp = Date.now() + 15 * 60e3;
if (store) {
  await store.put('enrolls', hash, { userId, login, expiresAt: exp });
  await store.close();
} else {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(path.join(DATA_DIR, 'enroll.json'), JSON.stringify({ hash, userId, login, exp }), { mode: 0o600 });
}
console.log(`One-time link for ${login} (15 minutes):\nhttps://${cfg.authHost}/enroll?t=${t}`);
