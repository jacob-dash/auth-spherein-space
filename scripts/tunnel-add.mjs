// Publishes one <name>.spherein.space hostname on the existing Cloudflare tunnel, touching nothing else.
// One copy for every site (it replaces the per-site scripts/tunnel-add.mjs copies).
//
//   node scripts/tunnel-add.mjs <host> [--dry-run]           add (the default)
//   node scripts/tunnel-add.mjs add <host> [--dry-run]       the same
//   node scripts/tunnel-add.mjs remove <host> [--dry-run]    take the rule and the DNS record out again
//
// <host> is a full hostname (music.spherein.space) or a bare name (music), which gets the zone's
// domain appended (cloudflare_domain in the credentials file, else spherein.space).
//
// add:    no-op when the rule already points at the gateway and the CNAME already points at the tunnel.
//         Otherwise: refuse if the name has a DNS record that is not this tunnel or a rule pointing
//         elsewhere; back up the ingress; add one rule (host -> gateway) before the catch-all; probe
//         every other hostname before and after and put the backup back if any got worse; then create
//         the proxied CNAME (if that fails, the ingress is put back too).
// remove: drops the rule, and deletes the DNS record only if one of these scripts made it (its
//         comment ends with "(Cloudflare Tunnel, via sphere-auth)").
// --dry-run does every read (ingress, DNS, probes of the other hostnames) and no write.
//
//   node scripts/tunnel-add.mjs origin <cluster|local|URL> [--dry-run]
// origin: points every rule that goes to the gateway (any of GATEWAY_ORIGINS) at one origin: `cluster` is the
//         gateway Service (the connectors run in k3s, so the hostlink HAProxy is no longer in the path), `local`
//         is the old 127.0.0.1:8700 (also the way back). Backs up the ingress, probes every hostname before
//         and after, and puts the backup back if any got worse. Rules for anything else are left alone.
//         add follows whichever gateway origin the tunnel already uses.
//
// Credentials: CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_ZONE_ID, CLOUDFLARE_TUNNEL_ID,
// or a JSON file with the same keys in lower case (cloudflare_key_file names a file holding the token):
// CLOUDFLARE_CONFIG, TUNNEL_CONFIG or NOVA_CONFIG, else Nova's config.json in Desktop/Infrastructure/waifu.
// Ingress backups go to TUNNEL_BACKUP_DIR (default %LOCALAPPDATA%/sphere-auth/tunnel-backups).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const GATEWAY = 'http://127.0.0.1:8700';
// Every origin that reaches the gateway: hostlink's HAProxy on the node's loopback (the Windows connector
// needed it) and the gateway Service, which the in-cluster connectors can reach without HAProxy.
export const GATEWAY_SERVICE = 'http://gateway.sphere.svc.cluster.local:8700';
export const GATEWAY_ORIGINS = [GATEWAY, GATEWAY_SERVICE];
const ORIGIN_NAMES = { local: GATEWAY, cluster: GATEWAY_SERVICE };
export const COMMENT_SUFFIX = '(Cloudflare Tunnel, via sphere-auth)';
const API = 'https://api.cloudflare.com/client/v4';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const readText = (f) => fs.readFileSync(f, 'utf8').replace(/^﻿/, '');

export function credentialsFile(env = process.env) {
  return env.CLOUDFLARE_CONFIG || env.TUNNEL_CONFIG || env.NOVA_CONFIG
    || path.join(os.homedir(), 'Desktop', 'Infrastructure', 'waifu', 'config.json');
}

export function loadCredentials(env = process.env) {
  const file = credentialsFile(env);
  const cfg = fs.existsSync(file) ? JSON.parse(readText(file)) : {};
  const pick = (k) => env[k.toUpperCase()] || cfg[k];
  const keyFile = cfg.cloudflare_key_file;
  const token = pick('cloudflare_api_token') || (keyFile && fs.existsSync(keyFile) ? readText(keyFile).trim() : '');
  const c = { token, account: pick('cloudflare_account_id'), zone: pick('cloudflare_zone_id'),
    tunnel: pick('cloudflare_tunnel_id'), domain: pick('cloudflare_domain') || 'spherein.space' };
  if (!c.token || !c.account || !c.zone || !c.tunnel) {
    throw new Error(`Cloudflare credentials incomplete: set CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_ZONE_ID and CLOUDFLARE_TUNNEL_ID, or point CLOUDFLARE_CONFIG at a JSON file with them (looked in ${file}).`);
  }
  return c;
}

export function normalizeHost(arg, domain = 'spherein.space') {
  const h = String(arg || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!h) throw new Error('No hostname given.');
  const full = h.includes('.') ? h : `${h}.${domain}`;
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(full)) throw new Error(`Not a hostname: ${arg}`);
  if (full !== domain && !full.endsWith('.' + domain)) throw new Error(`${full} is not in the zone ${domain}.`);
  return full;
}

export function defaultComment(host) {
  return `${host.split('.')[0]} ${COMMENT_SUFFIX}`;
}

// The ingress with one rule for host inserted before the catch-all (one is added if missing).
export function withRule(ingress, host, service = GATEWAY) {
  const next = [...(ingress || [])];
  const catchAll = next.findIndex((r) => !r.hostname);
  next.splice(catchAll < 0 ? next.length : catchAll, 0, { hostname: host, service, originRequest: {} });
  if (catchAll < 0) next.push({ service: 'http_status:404' });
  return next;
}

// The gateway origin the tunnel's rules use now (the most common one), so a new rule goes the same way.
export function gatewayOrigin(ingress) {
  const n = new Map();
  for (const r of ingress || []) if (r.hostname && GATEWAY_ORIGINS.includes(r.service)) n.set(r.service, (n.get(r.service) || 0) + 1);
  let best = GATEWAY, most = 0;
  for (const [s, c] of n) if (c > most) { best = s; most = c; }
  return best;
}

// `cluster`, `local` or one of GATEWAY_ORIGINS; anything else is refused (this only moves the gateway's rules).
export function resolveOrigin(arg) {
  const o = ORIGIN_NAMES[String(arg || '').toLowerCase()] || String(arg || '').replace(/\/+$/, '');
  if (!GATEWAY_ORIGINS.includes(o)) throw new Error(`Unknown origin "${arg}": use cluster, local, or one of ${GATEWAY_ORIGINS.join(', ')}`);
  return o;
}

// The ingress with every gateway rule pointed at `to`; other rules and the catch-all are kept as they are.
export function withOrigin(ingress, to) {
  const moved = [];
  const next = (ingress || []).map((r) => {
    if (!r.hostname || !GATEWAY_ORIGINS.includes(r.service) || r.service === to) return r;
    moved.push(r.hostname);
    return { ...r, service: to };
  });
  const others = (ingress || []).filter((r) => r.hostname && !GATEWAY_ORIGINS.includes(r.service)).map((r) => `${r.hostname} -> ${r.service}`);
  return { ingress: next, moved, others };
}

// What add would do, from the current ingress and the DNS records for host. Pure, for tests.
export function planAdd(ingress, records, host, tunnelId, service = GATEWAY) {
  const target = `${tunnelId}.cfargotunnel.com`;
  const rule = (ingress || []).find((r) => r.hostname === host);
  if (rule && rule.service !== service && !(GATEWAY_ORIGINS.includes(rule.service) && GATEWAY_ORIGINS.includes(service))) return { error: `${host} is on the tunnel already but points at ${rule.service}; left alone.` };
  const ours = (records || []).some((r) => r.type === 'CNAME' && r.content === target);
  if (records?.length && !ours) return { error: `${host} already has a DNS record that is not this tunnel; nothing changed.` };
  return { target, addRule: !rule, addDns: !ours, done: !!rule && ours };
}

export function makeClient(creds) {
  async function cf(method, p, body) {
    const r = await fetch(API + p, { method, signal: AbortSignal.timeout(30000),
      headers: { authorization: `Bearer ${creds.token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    const j = await r.json();
    if (!j.success) throw new Error(`${method} ${p}: ${JSON.stringify(j.errors)}`);
    return j.result;
  }
  const configPath = `/accounts/${creds.account}/cfd_tunnel/${creds.tunnel}/configurations`;
  return {
    cf,
    getConfig: async () => (await cf('GET', configPath)).config || {},
    putConfig: (config) => cf('PUT', configPath, { config }),
    dnsRecords: (host) => cf('GET', `/zones/${creds.zone}/dns_records?name=${encodeURIComponent(host)}`),
  };
}

export async function probe(host) {
  try { return (await fetch(`https://${host}/`, { redirect: 'manual', signal: AbortSignal.timeout(15000) })).status; } catch (e) { return e.cause?.code || e.name; }
}
const probeAll = async (hosts) => Object.fromEntries(await Promise.all(hosts.map(async (h) => [h, await probe(h)])));
export const bad = (c) => typeof c !== 'number' || c >= 500;

// Reads the current state only: { rule, dns, done, plan }. Used by add-site.mjs to decide whether step 4 is done.
export async function tunnelState(hostArg, { creds = loadCredentials(), client = makeClient(creds) } = {}) {
  const host = normalizeHost(hostArg, creds.domain);
  const c = await client.getConfig();
  const recs = await client.dnsRecords(host);
  const plan = planAdd(c.ingress, recs, host, creds.tunnel, gatewayOrigin(c.ingress));
  return { host, plan, done: !!plan.done };
}

export async function add(hostArg, { dryRun = false, comment, log = console.log, creds = loadCredentials(), client = makeClient(creds) } = {}) {
  const host = normalizeHost(hostArg, creds.domain);
  const c = await client.getConfig();
  const ingress = c.ingress || [];
  const recs = await client.dnsRecords(host);
  const origin = gatewayOrigin(ingress);
  const plan = planAdd(ingress, recs, host, creds.tunnel, origin);
  if (plan.error) throw new Error(plan.error);
  if (plan.done) { log(`${host} already present: ingress -> ${origin}, DNS CNAME -> ${plan.target}. Nothing to do.`); return { host, changed: false }; }
  const tag = dryRun ? '[dry-run] would ' : '';
  if (!plan.addRule) log(`${host} is already on the tunnel -> ${origin}`);
  else {
    const others = ingress.filter((r) => r.hostname).map((r) => r.hostname);
    const before = await probeAll(others);
    if (dryRun) {
      log(`[dry-run] would back up the ingress (${ingress.length} rules) to ${backupDir()}`);
      log(`[dry-run] would add ${host} -> ${origin} before the catch-all, then re-probe these and roll back if any got worse:`);
      for (const h of others) log(`  ${h.padEnd(28)} now ${before[h]}`);
    } else {
      const dir = backupDir();
      fs.mkdirSync(dir, { recursive: true });
      const backup = path.join(dir, `ingress-backup-${Date.now()}.json`);
      fs.writeFileSync(backup, JSON.stringify(c, null, 2));
      log(`Backed up the ingress to ${backup}`);
      await client.putConfig({ ...c, ingress: withRule(ingress, host, origin) });
      log(`Added ${host} -> ${origin}`);
      await sleep(5000);
      const after = await probeAll(others);
      // A single failed lookup or timeout is usually the local resolver, not the tunnel:
      // ask again before calling a hostname worse.
      for (let i = 0; i < 3; i++) {
        const suspects = others.filter((h) => bad(after[h]) && !bad(before[h]));
        if (!suspects.length) break;
        await sleep(3000);
        Object.assign(after, await probeAll(suspects));
      }
      let worse = false;
      for (const h of others) {
        const broke = bad(after[h]) && !bad(before[h]);
        worse ||= broke;
        log(`${h.padEnd(28)} before ${String(before[h]).padEnd(14)} after ${after[h]}${broke ? '   <-- worse' : ''}`);
      }
      if (worse) {
        await client.putConfig(c);
        throw new Error('Another hostname got worse: the ingress was put back exactly as it was.');
      }
    }
  }
  if (plan.addDns) {
    const body = { type: 'CNAME', name: host, content: plan.target, proxied: true, comment: comment || defaultComment(host) };
    if (dryRun) log(`${tag}create DNS ${host} -> ${plan.target} (proxied, comment "${body.comment}")`);
    else {
      try { await client.cf('POST', `/zones/${creds.zone}/dns_records`, body); }
      catch (e) {
        if (plan.addRule) { await client.putConfig(c); log('DNS create failed: the ingress was put back as it was.'); }
        throw e;
      }
      log(`Created DNS ${host} -> ${plan.target} (proxied)`);
    }
  }
  if (!dryRun) { await sleep(4000); log(`${host} answers ${await probe(host)}`); }
  return { host, changed: !dryRun };
}

export async function remove(hostArg, { dryRun = false, log = console.log, creds = loadCredentials(), client = makeClient(creds) } = {}) {
  const host = normalizeHost(hostArg, creds.domain);
  const c = await client.getConfig();
  const ingress = (c.ingress || []).filter((r) => r.hostname !== host);
  if (ingress.length !== (c.ingress || []).length) {
    if (dryRun) log(`[dry-run] would remove ${host} from the tunnel`);
    else { await client.putConfig({ ...c, ingress }); log(`Removed ${host} from the tunnel`); }
  } else log(`${host} has no tunnel rule`);
  for (const r of await client.dnsRecords(host)) {
    if (!String(r.comment || '').endsWith(COMMENT_SUFFIX)) { log(`Left DNS record ${r.id} (${r.type}) alone: not made by this script`); continue; }
    if (dryRun) log(`[dry-run] would delete DNS record ${r.id} (${r.type} -> ${r.content})`);
    else { await client.cf('DELETE', `/zones/${creds.zone}/dns_records/${r.id}`); log(`Deleted DNS record ${r.id}`); }
  }
}

// Moves every gateway rule to one origin (see the header). Throws, with the ingress put back, if any hostname got worse.
export async function setOrigin(arg, { dryRun = false, log = console.log, creds = loadCredentials(), client = makeClient(creds), wait = sleep, probeHosts = probeAll } = {}) {
  const to = resolveOrigin(arg);
  const c = await client.getConfig();
  const { ingress, moved, others } = withOrigin(c.ingress, to);
  for (const o of others) log(`Left alone (not the gateway): ${o}`);
  if (!moved.length) { log(`Every gateway rule already points at ${to}. Nothing to do.`); return { changed: false, moved }; }
  const hosts = (c.ingress || []).filter((r) => r.hostname).map((r) => r.hostname);
  const before = await probeHosts(hosts);
  if (dryRun) {
    log(`[dry-run] would back up the ingress (${(c.ingress || []).length} rules) to ${backupDir()}`);
    log(`[dry-run] would point ${moved.length} rule(s) at ${to}, then re-probe and roll back if any got worse:`);
    for (const h of hosts) log(`  ${h.padEnd(28)} ${moved.includes(h) ? 'moves' : 'stays'}   now ${before[h]}`);
    return { changed: false, moved };
  }
  const dir = backupDir();
  fs.mkdirSync(dir, { recursive: true });
  const backup = path.join(dir, `ingress-backup-${Date.now()}.json`);
  fs.writeFileSync(backup, JSON.stringify(c, null, 2));
  log(`Backed up the ingress to ${backup}`);
  await client.putConfig({ ...c, ingress });
  log(`Pointed ${moved.length} rule(s) at ${to}`);
  // The connectors pick the new ingress up within a few seconds.
  await wait(8000);
  const after = await probeHosts(hosts);
  for (let i = 0; i < 3; i++) {
    const suspects = hosts.filter((h) => bad(after[h]) && !bad(before[h]));
    if (!suspects.length) break;
    await wait(3000);
    Object.assign(after, await probeHosts(suspects));
  }
  let worse = false;
  for (const h of hosts) {
    const broke = bad(after[h]) && !bad(before[h]);
    worse ||= broke;
    log(`${h.padEnd(28)} before ${String(before[h]).padEnd(14)} after ${after[h]}${broke ? '   <-- worse' : ''}`);
  }
  if (worse) {
    await client.putConfig(c);
    throw new Error('A hostname got worse: the ingress was put back exactly as it was.');
  }
  return { changed: true, moved, backup };
}

function backupDir() {
  return process.env.TUNNEL_BACKUP_DIR || path.join(process.env.LOCALAPPDATA || os.homedir(), 'sphere-auth', 'tunnel-backups');
}

export function parseArgs(argv) {
  const flags = new Set(argv.filter((a) => a.startsWith('--')));
  const pos = argv.filter((a) => !a.startsWith('--'));
  let action = 'add';
  if (pos[0] === 'add' || pos[0] === 'remove' || pos[0] === 'origin') action = pos.shift();
  const unknown = [...flags].filter((f) => f !== '--dry-run' && !f.startsWith('--comment='));
  const comment = [...flags].find((f) => f.startsWith('--comment='))?.slice(10);
  return { action, host: pos[0], dryRun: flags.has('--dry-run'), comment, unknown, extra: pos.slice(1) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const a = parseArgs(process.argv.slice(2));
  if (!a.host || a.unknown.length || a.extra.length) {
    console.log('usage: node scripts/tunnel-add.mjs [add|remove] <host> [--dry-run] [--comment=TEXT]\n       node scripts/tunnel-add.mjs origin <cluster|local|URL> [--dry-run]');
    process.exit(2);
  }
  const run = a.action === 'origin' ? () => setOrigin(a.host, { dryRun: a.dryRun })
    : () => (a.action === 'remove' ? remove : add)(a.host, { dryRun: a.dryRun, comment: a.comment });
  run()
    .catch((e) => { console.error(e.message); process.exit(1); });
}
