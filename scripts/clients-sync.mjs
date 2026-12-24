// Keeps every site's vendored copy of the verifiers in clients/ identical to the canonical file.
//   node scripts/clients-sync.mjs --check   exit 1 and list the copies that drifted (or are missing)
//   node scripts/clients-sync.mjs --write   copy each canonical file over its consumers
//                                           (a copy with uncommitted changes is left alone and listed: exit 1)
//   --only <text>   just the copies whose canonical file or destination contains the text (another repo is busy)
// clients/consumers.json lists the copies; their paths are relative to the folder that holds this
// repo (SPHERE_SITES_ROOT overrides). Each copy is the canonical file with a header line saying not
// to edit it in place. Line endings are compared as LF, so a checkout with autocrlf still passes.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const clients = path.join(repo, 'clients');
const root = path.resolve(process.env.SPHERE_SITES_ROOT || path.join(repo, '..'));
const mode = process.argv[2];
const only = process.argv[3] === '--only' ? process.argv[4] : '';
// Anything it does not understand stops it: a mistyped filter must not write every copy.
if ((mode !== '--check' && mode !== '--write') || (process.argv.length > 3 && !only) || process.argv.length > 5) {
  console.error('usage: node scripts/clients-sync.mjs --check | --write [--only <text>]');
  process.exit(2);
}

const COMMENT = { '.py': '#', '.mjs': '//', '.js': '//', '.cjs': '//', '.rs': '//', '.css': ['/*', ' */'] };
const lf = (s) => s.replace(/\r\n/g, '\n');

export function vendored(file, text = fs.readFileSync(path.join(clients, file), 'utf8')) {
  const c = COMMENT[path.extname(file)];
  if (!c) throw new Error(`no comment style for ${file}`);
  const [open, close = ''] = Array.isArray(c) ? c : [c];
  const header = `${open} Generated from auth-spherein-space/clients/${file}. Do not edit in place: change the canonical file and run npm run clients:sync there.${close}\n`;
  return header + lf(text);
}

const { consumers: every } = JSON.parse(fs.readFileSync(path.join(clients, 'consumers.json'), 'utf8'));
const consumers = every.filter((c) => !only || c.file.includes(only) || c.dest.includes(only));
// Someone is working on that copy, or an earlier sync there was never committed: not ours to write over. A folder
// that is not a git repository has nothing to ask.
const uncommitted = (file) => {
  const r = spawnSync('git', ['status', '--porcelain', '--', path.basename(file)], { cwd: path.dirname(file), encoding: 'utf8', windowsHide: true });
  return r.status === 0 && r.stdout.trim() !== '';
};
// What an earlier sync wrote (one of the canonical file's last versions), not yet committed there: nobody's work.
const git = (...args) => spawnSync('git', args, { cwd: repo, encoding: 'utf8', windowsHide: true, maxBuffer: 1 << 26 }).stdout || '';
const synced = (file, have) => git('log', '-n', '20', '--format=%H', '--', `clients/${file}`).split('\n').filter(Boolean)
  .some((c) => vendored(file, git('show', `${c}:clients/${file}`)) === have);
let drift = 0, busy = 0;
for (const { file, dest } of consumers) {
  const want = vendored(file);
  const target = path.join(root, dest);
  let have = null;
  try { have = lf(fs.readFileSync(target, 'utf8')); } catch { /* missing */ }
  if (have === want) continue;
  if (mode === '--write') {
    if (have !== null && uncommitted(target) && !synced(file, have)) { busy++; console.log(`left alone, it has uncommitted changes: ${dest}`); continue; }
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, want);
    console.log(`wrote ${dest}`);
  } else {
    drift++;
    console.log(`${have === null ? 'missing' : 'drifted'}: ${dest} (from clients/${file})`);
  }
}
if (busy) process.exitCode = 1;
if (mode === '--check') {
  if (drift) { console.log(`${drift} of ${consumers.length} copies differ; run npm run clients:sync`); process.exit(1); }
  console.log(`all ${consumers.length} copies match clients/`);
}
