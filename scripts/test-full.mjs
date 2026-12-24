// The whole test suite, the database tests included, on throwaway services (scripts/test-services.mjs).
//   npm run test:full                    what the pre-push hook runs
//   npm run test:full -- test/x.test.js  only these files
//   npm run test:full -- --keep-going    also run the second part when the first failed
//
// A test that is skipped is a failure here, unless SKIPS_OK names it: a two-instance test once stayed wrong for ten
// days because every run skipped it. Files that use the shared services run one at a time (they share one database).
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startServices } from './test-services.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
// Tests that read a file only the owner's PC, or only the live checkout, has. Name -> why it may be skipped.
const SKIPS_OK = new Map([
  ['takenPorts on the real notes includes known ports', 'reads the owner\'s private notes'],
  ['addSiteText works on the real config layout (a temp copy)', 'reads sphere.config.json, which is not in git'],
  ['addServiceText on a temp copy of the real Nova config', 'reads Nova\'s own config'],
]);
const SERVICES = /SPHERE_TEST_(DATABASE|GAMES|REDIS)_URL/;

const args = process.argv.slice(2), keepGoing = args.includes('--keep-going');
const named = args.filter((a) => !a.startsWith('--'));
const files = (named.length ? named : fs.readdirSync(path.join(ROOT, 'test')).filter((f) => f.endsWith('.test.js')).map((f) => `test/${f}`)).sort();
const shared = files.filter((f) => SERVICES.test(fs.readFileSync(path.resolve(ROOT, f), 'utf8')));
const plain = files.filter((f) => !shared.includes(f));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-test-full-'));
const skipped = [];
let child = null;
function run(list, concurrency, env = {}) {
  if (!list.length) return Promise.resolve(0);
  const out = path.join(tmp, `skips-${concurrency}.jsonl`);
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('SPHERE_TEST_') && !k.startsWith('SPHERE_AUTH_')));
  return new Promise((resolve) => {
    child = spawn(process.execPath, ['--experimental-sqlite', '--disable-warning=ExperimentalWarning', '--test', `--test-concurrency=${concurrency}`, '--test-timeout=600000',
      '--test-reporter=spec', '--test-reporter-destination=stdout',
      '--test-reporter=./scripts/skips-reporter.mjs', `--test-reporter-destination=${out}`, ...list],
    { cwd: ROOT, stdio: ['ignore', 'inherit', 'inherit'], env: { ...clean, ...env } });
    child.once('exit', (code) => {
      child = null;
      try { for (const l of fs.readFileSync(out, 'utf8').split('\n').filter(Boolean)) skipped.push(JSON.parse(l)); } catch { /* no skips written */ }
      resolve(code ?? 1);
    });
  });
}

let services = null, code = 1;
const end = async () => { child?.kill(); await services?.stop(); fs.rmSync(tmp, { recursive: true, force: true }); };
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => end().finally(() => process.exit(130)));
try {
  code = await run(plain, 4);
  if (shared.length && (code === 0 || keepGoing)) {
    services = await startServices();
    code = (await run(shared, 1, services.env)) || code;
  }
  const bad = skipped.filter((s) => !SKIPS_OK.has(s.name));
  for (const s of skipped) console.log(`${SKIPS_OK.has(s.name) ? 'skipped (allowed)' : 'SKIPPED'}: ${s.name} (${SKIPS_OK.get(s.name) || s.reason || 'no reason given'})`);
  if (bad.length) { console.log(`${bad.length} test${bad.length === 1 ? ' was' : 's were'} skipped that must run here`); code ||= 1; }
} catch (e) { console.error(`test:full: ${e.message}`); code = 1; } finally { await end(); }
process.exit(code);
