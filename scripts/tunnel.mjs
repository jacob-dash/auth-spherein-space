// Points the Cloudflare tunnel's hostnames at the gateway, or puts them back.
//
//   node scripts/tunnel.mjs status     what each hostname points at, and what it answers
//   node scripts/tunnel.mjs cutover    back up the ingress, route the sites + auth host through 127.0.0.1:<port>
//   node scripts/tunnel.mjs rollback   restore the ingress from the last backup
//
// Credentials: CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_ZONE_ID /
// CLOUDFLARE_TUNNEL_ID, or a JSON file named by CLOUDFLARE_CONFIG with cloudflare_key_file
// (a file holding the token), cloudflare_account_id, cloudflare_zone_id, cloudflare_tunnel_id.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DATA_DIR } from '../src/store.js';

const cfg = JSON.parse(fs.readFileSync(process.env.SPHERE_AUTH_CONFIG || new URL('../sphere.config.json', import.meta.url), 'utf8'));
const CF_FILE = process.env.CLOUDFLARE_CONFIG;
const cfFile = CF_FILE && fs.existsSync(CF_FILE) ? JSON.parse(fs.readFileSync(CF_FILE, 'utf8').replace(/^﻿/, '')) : {};
const pick = (k) => process.env[k.toUpperCase()] || cfFile[k];
const token = process.env.CLOUDFLARE_API_TOKEN
  || (cfFile.cloudflare_key_file && fs.readFileSync(cfFile.cloudflare_key_file, 'utf8').replace(/^﻿/, '').trim());
if (!token) { console.error('Set CLOUDFLARE_API_TOKEN, or CLOUDFLARE_CONFIG to a JSON file with cloudflare_key_file.'); process.exit(2); }
const ACC = pick('cloudflare_account_id'), ZONE = pick('cloudflare_zone_id'), TUN = pick('cloudflare_tunnel_id');
const GATEWAY = `http://127.0.0.1:${cfg.port}`;
const BACKUP = path.join(DATA_DIR, 'ingress-backup.json');
const CONFIG_PATH = `/accounts/${ACC}/cfd_tunnel/${TUN}/configurations`;

async function cf(method, p, body) {
  const r = await fetch('https://api.cloudflare.com/client/v4' + p, { method,
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  const j = await r.json();
  if (!j.success) throw new Error(`${method} ${p}: ${JSON.stringify(j.errors)}`);
  return j.result;
}
const getConfig = async () => (await cf('GET', CONFIG_PATH)).config || {};
const putConfig = (config) => cf('PUT', CONFIG_PATH, { config });

async function probe(host) {
  try {
    const r = await fetch(`https://${host}/`, { redirect: 'manual', signal: AbortSignal.timeout(12000) });
    return r.status;
  } catch (e) { return e.cause?.code || e.name; }
}
async function probeAll(hosts) {
  return Object.fromEntries(await Promise.all(hosts.map(async (h) => [h, await probe(h)])));
}

async function status() {
  const c = await getConfig();
  const rules = (c.ingress || []).filter((r) => r.hostname);
  const codes = await probeAll(rules.map((r) => r.hostname));
  for (const r of rules) console.log(`${r.hostname.padEnd(28)} -> ${r.service.padEnd(26)} HTTP ${codes[r.hostname]}`);
  return c;
}

async function cutover() {
  const health = await new Promise((resolve) => http.get(`${GATEWAY}/healthz`, { headers: { host: cfg.authHost }, timeout: 3000 },
    (r) => { r.resume(); resolve(r.statusCode === 200); }).on('error', () => resolve(false)));
  if (!health) throw new Error(`The gateway is not answering on ${GATEWAY}; start it first.`);
  const c = await getConfig();
  const rules = (c.ingress || []).filter((r) => r.hostname);
  const sites = new Map(cfg.sites.map((s) => [s.host, s]));
  if (!rules.some((r) => r.service === GATEWAY)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(BACKUP, JSON.stringify(c, null, 2));
    fs.writeFileSync(path.join(DATA_DIR, `ingress-backup-${Date.now()}.json`), JSON.stringify(c, null, 2));
    console.log(`Backed up the current ingress to ${BACKUP}`);
  }
  for (const r of rules) {
    const s = sites.get(r.hostname);
    if (s && r.service !== GATEWAY && r.service !== s.upstream) {
      throw new Error(`${r.hostname} points at ${r.service} but sphere.config.json says ${s.upstream}; fix the config first.`);
    }
  }
  const before = await probeAll([...sites.keys()]);
  const next = rules.filter((r) => r.hostname !== cfg.authHost).map((r) => (sites.has(r.hostname) ? { ...r, service: GATEWAY } : r));
  next.push({ hostname: cfg.authHost, service: GATEWAY });
  const missing = [...sites.keys()].filter((h) => !rules.some((r) => r.hostname === h));
  if (missing.length) console.log(`In the config but not on the tunnel (left alone): ${missing.join(', ')}`);
  await putConfig({ ...c, ingress: [...next, { service: 'http_status:404' }] });

  const target = `${TUN}.cfargotunnel.com`;
  const recs = await cf('GET', `/zones/${ZONE}/dns_records?name=${cfg.authHost}`);
  if (!recs.length) {
    await cf('POST', `/zones/${ZONE}/dns_records`, { type: 'CNAME', name: cfg.authHost, content: target, proxied: true,
      comment: 'sphere-auth gateway (Cloudflare Tunnel)' });
    console.log(`Created DNS ${cfg.authHost} -> ${target}`);
  } else if (!recs.some((r) => r.type === 'CNAME' && r.content === target)) {
    throw new Error(`${cfg.authHost} already has a DNS record that is not the tunnel; left alone.`);
  }

  await new Promise((r) => setTimeout(r, 4000));
  const after = await probeAll([...sites.keys(), cfg.authHost]);
  let worse = false;
  for (const h of Object.keys(after)) {
    const b = before[h], a = after[h];
    const broke = h !== cfg.authHost && typeof a === 'number' && a >= 500 && !(typeof b === 'number' && b >= 500);
    worse ||= broke;
    console.log(`${h.padEnd(28)} before ${String(b ?? '-').padEnd(6)} after ${a}${broke ? '   <-- worse' : ''}`);
  }
  if (worse) {
    console.log('Something answers worse through the gateway: rolling back.');
    await rollback();
    process.exitCode = 1;
  }
}

async function rollback() {
  if (!fs.existsSync(BACKUP)) throw new Error(`No backup at ${BACKUP}`);
  const saved = JSON.parse(fs.readFileSync(BACKUP, 'utf8'));
  await putConfig(saved);
  console.log('Restored the ingress from the backup (the auth DNS record is left; it now answers 404).');
}

const cmd = process.argv[2];
const run = { status, cutover, rollback }[cmd];
if (!run) { console.log('usage: node scripts/tunnel.mjs status|cutover|rollback'); process.exit(2); }
run().catch((e) => { console.error(e.message); process.exit(1); });
