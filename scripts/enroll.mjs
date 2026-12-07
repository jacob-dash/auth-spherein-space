// Prints a one-time link (15 minutes) that signs you in to the portal just long
// enough to register a security key. Run it on the PC: npm run enroll
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DATA_DIR } from '../src/store.js';

const cfg = JSON.parse(fs.readFileSync(new URL('../sphere.config.json', import.meta.url), 'utf8'));
const userId = String(cfg.allowedGithubIds[0]);
const login = await fetch(`https://api.github.com/user/${userId}`, { headers: { 'user-agent': 'sphere-auth' } })
  .then((r) => r.json()).then((u) => u.login).catch(() => null) || userId;
const t = crypto.randomBytes(32).toString('base64url');
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.writeFileSync(path.join(DATA_DIR, 'enroll.json'), JSON.stringify({
  hash: crypto.createHash('sha256').update(t).digest('hex'), userId, login, exp: Date.now() + 15 * 60e3 }));
console.log(`One-time link for ${login} (15 minutes):\nhttps://${cfg.authHost}/enroll?t=${t}`);
