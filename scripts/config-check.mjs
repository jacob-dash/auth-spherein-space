// Checks a gateway config file the way the gateway itself will, before it is saved where the
// gateway reads it. Reads files only: nothing running is asked or changed.
//
//   npm run config:check -- [file] [--against <file>] [--json]
//
// file       the config to check (default: SPHERE_AUTH_CONFIG, else sphere.config.json here)
// --against  the config the gateway runs now (a copy of it): also says what the change does, and
//            which fields would wait for a restart (port, domain, authHost, apiHost, requestLog)
// --json     one JSON object instead of text
//
// Exit 0: the gateway would load it. Exit 1: it would refuse it (and keep running the old one).
// Exit 2: the command itself was wrong.
//
// The same code as the gateway's reload (buildConfig in src/config.js) does the checking, plus the
// Anubis section and the openFile lists the reload also prepares. The API's game databases and app
// sources are only checked for shape: connecting to them is the gateway's job.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildConfig, describeDiff, diffConfig } from '../src/config.js';
import { createAnubis } from '../src/anubis.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

// { ok, rev, sites, error?, notes, warnings, diff?, needsRestart? }
export function checkConfig(text, { against = null } = {}) {
  const out = { ok: false, rev: null, sites: 0, notes: [], warnings: [] };
  let cfg;
  try {
    cfg = buildConfig(text);
    createAnubis(cfg.raw.anubis, () => {});
    for (const k of ['games', 'apiSources']) {
      const v = cfg.raw[k];
      if (v !== undefined && v !== null && (typeof v !== 'object' || Array.isArray(v))) throw new Error(`"${k}" must be an object`);
    }
  } catch (e) {
    out.error = e.message;
    return out;
  }
  Object.assign(out, { ok: true, rev: cfg.rev, sites: cfg.siteList.length, notes: cfg.notes });
  for (const s of cfg.siteList) {
    // The gateway keeps the old list when an openFile cannot be read, so this is only a warning
    // (and the path may be one that exists only where the gateway runs).
    if (s.openFile) {
      const f = s.openFile.replace(/%([A-Za-z0-9_]+)%/g, (_, k) => process.env[k] || '');
      if (!fs.existsSync(f)) out.warnings.push(`${s.host}: openFile ${s.openFile} is not here (fine if it exists where the gateway runs)`);
    }
    if (s.mode === 'enforce' && !s.name) out.warnings.push(`${s.host}: no "name" (the portal and the sign-in page show the host instead)`);
  }
  if (!cfg.allowed.size) out.warnings.push('allowedGithubIds is empty: nobody can sign in');
  if (against !== null) {
    let old;
    try { old = buildConfig(against); } catch (e) { out.warnings.push(`--against: that file does not load either (${e.message})`); return out; }
    const next = buildConfig(text, { pinned: old.raw });
    const d = diffConfig(old, next);
    out.diff = { ...d, text: describeDiff(d) };
    out.needsRestart = next.needsRestart;
  }
  return out;
}

function main(argv) {
  let file = null, against = null, asJson = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') asJson = true;
    else if (a === '--against') { against = argv[++i]; if (!against) { console.error('--against needs a file'); return 2; } }
    else if (a.startsWith('--')) { console.error(`unknown option ${a}`); return 2; }
    else if (!file) file = a;
    else { console.error('one config file at a time'); return 2; }
  }
  file = path.resolve(file || process.env.SPHERE_AUTH_CONFIG || path.join(ROOT, 'sphere.config.json'));
  let text, againstText = null;
  try { text = fs.readFileSync(file, 'utf8'); } catch (e) { console.error(`cannot read ${file} (${e.code || e.message})`); return 2; }
  if (against) {
    try { againstText = fs.readFileSync(against, 'utf8'); } catch (e) { console.error(`cannot read ${against} (${e.code || e.message})`); return 2; }
  }
  const r = checkConfig(text, { against: againstText });
  if (asJson) { console.log(JSON.stringify({ file, ...r }, null, 2)); return r.ok ? 0 : 1; }
  if (!r.ok) { console.log(`REFUSED ${file}\n  ${r.error}\nThe gateway would keep running its current config.`); return 1; }
  console.log(`OK ${file}: rev ${r.rev}, ${r.sites} sites`);
  for (const n of r.notes) console.log(`  note: ${n}`);
  for (const w of r.warnings) console.log(`  warning: ${w}`);
  if (r.diff) console.log(`  change: ${r.diff.text}`);
  if (r.needsRestart?.length) console.log(`  needs a restart to take effect: ${r.needsRestart.join(', ')}`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) process.exitCode = main(process.argv.slice(2));
