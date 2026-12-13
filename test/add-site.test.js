// Pure parts of scripts/add-site.mjs and scripts/tunnel-add.mjs: config edits, port checks, plans.
// Works on temp copies only; nothing here touches the live config, Nova, the tunnel or DNS.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  addServiceText, addSiteText, appendToArray, listeningPorts, parseArgs, portMapRow, portProblems,
  renderSite, serviceEntry, siteEntry, takenPorts, noteFiles, taskScript, wrapperVbs,
} from '../scripts/add-site.mjs';
import { normalizeHost, planAdd, withRule, parseArgs as tunnelArgs } from '../scripts/tunnel-add.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'add-site-test-'));

// A config in the live file's layout: one site per line, login/open on their own lines.
const SITES = `{
  "domain": "spherein.space",
  "port": 8700,
  "sites": [
    {"host": "spherein.space", "name": "Home", "upstream": "http://127.0.0.1:8710", "mode": "public"},
    {"host": "noo.spherein.space", "name": "Noosphere", "upstream": "http://localhost:8080", "mode": "enforce", "assertion": "v2",
      "openFile": "%USERPROFILE%\\\\Desktop\\\\Zenith\\\\panel\\\\data\\\\gateway-open.json",
      "login": ["/login"]},
    {"host": "music.spherein.space", "name": "Music", "upstream": "http://127.0.0.1:8860", "mode": "enforce", "guests": true, "assertion": "v2",
      "open": ["/icon.svg"]}
  ]
}
`;

const NOVA = JSON.stringify({
  cloudflare_key_file: 'C:\\keys\\cf.key',
  services: [
    { id: 'music', url: 'http://127.0.0.1:8860', project: 'C:\\Infra\\music', logs: ['C:\\Data\\a b\\server.log'] },
    { id: 'marketwall', project: 'Pepsi', process: ['market_wall.py'] },
  ],
  mcp_tasks: [{ services: ['not', 'this', 'one'] }],
}, null, 2) + '\n';

const MD = `# notes
## Port map (keep this up to date)
| Port | What | Started by |
|---|---|---|
| 3000/3001 | news | task |
| 8700 | auth | task |
| 5520-5539 (UDP) | instances | proxy |
Taken, don't reuse: 8791, 8792, 59713 (Orbi's relay; see 1234 elsewhere). Before picking a new port, check 9999.

## Next section
| 7777 | not the port map | x |
`;

const opts = (extra = []) => parseArgs(['demo', '8890', ...extra]);

test('parseArgs: defaults, flags and validation', () => {
  const o = opts();
  assert.equal(o.mode, 'enforce');
  assert.equal(o.apply, false);
  assert.equal(o.task, 'SphereDemo');
  assert.equal(o.title, 'Demo');
  const g = opts(['--guests', '--login', '/login', '--open', '/a.svg,/b.png', '--open', '/c', '--apply']);
  assert.deepEqual(g.open, ['/a.svg', '/b.png', '/c']);
  assert.equal(g.apply, true);
  assert.deepEqual(parseArgs(['my-app', '8890']).task, 'SphereMyApp');
  const e = parseArgs(['demo', '8890', '--exe', 'C:\\x\\demo.exe', '--args', '--port', '8890', '--quiet']);
  assert.deepEqual(e.args, ['--port', '8890', '--quiet']);
  assert.match(e.log, /sphere-demo[\\/]server\.log$/);
  assert.equal(parseArgs(['demo', '8890', '--exe', 'C:\\x\\demo.exe', '--log', 'none']).log, null);
  assert.throws(() => parseArgs(['demo']), /usage/);
  assert.throws(() => parseArgs(['Demo!', '8890']), /DNS label/);
  assert.throws(() => parseArgs(['demo', '80']), /1024-65535/);
  assert.throws(() => opts(['--mode', 'open']), /--mode/);
  assert.throws(() => opts(['--mode', 'public', '--guests']), /public/);
  assert.throws(() => opts(['--login', 'login']), /start with/);
  assert.throws(() => opts(['--args', 'x']), /need --exe/);
  assert.throws(() => opts(['--bogus']), /Unknown option/);
  // registry flags
  assert.equal(o.health, '/healthz');
  assert.equal(o.id, 'demo');
  assert.equal(opts(['--health', 'none']).health, null);
  assert.throws(() => opts(['--health', 'healthz']), /starting with/);
  assert.throws(() => opts(['--id', 'Bad Id']), /--id/);
  assert.throws(() => opts(['--status-order', 'x']), /--status-order/);
  assert.throws(() => opts(['--health', 'none', '--public']), /need a health path/);
  const r = opts(['--id', 'demo2', '--public', '--status-group', 'media', '--status-order', '5', '--status-name', 'Demo TV', '--repair']);
  assert.deepEqual([r.id, r.public, r.statusGroup, r.statusOrder, r.statusName, r.repair], ['demo2', true, 'media', 5, 'Demo TV', true]);
});

test('takenPorts reads the port map table and the taken line only', () => {
  const t = takenPorts(MD);
  for (const p of [3000, 3001, 8700, 5520, 5530, 5539, 8791, 8792, 59713]) assert.ok(t.has(p), `has ${p}`);
  for (const p of [7777, 5540, 1234, 9999]) assert.ok(!t.has(p), `not ${p}`);
});

test('takenPorts on the real notes includes known ports', { skip: !fs.existsSync(path.join(os.homedir(), '.claude', 'SPHERE.md')) }, () => {
  const t = takenPorts(noteFiles(path.join(os.homedir(), '.claude', 'SPHERE.md')).map((f) => fs.readFileSync(f, 'utf8')).join('\n'));
  for (const p of [3000, 8700, 8860, 8881, 8998, 59713, 5531]) assert.ok(t.has(p), `has ${p}`);
});

test('listeningPorts parses netstat -ano', () => {
  const out = `
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1724
  TCP    127.0.0.1:8700         0.0.0.0:0              LISTENING       99
  TCP    127.0.0.1:50000        127.0.0.1:8700         ESTABLISHED     5
  TCP    [::]:445               [::]:0                 LISTENING       4
  UDP    0.0.0.0:5520           *:*                                    7`;
  assert.deepEqual([...listeningPorts(out)].sort((a, b) => a - b), [135, 445, 8700]);
});

test('portProblems: refuses taken, listening and used ports, allows a resumed run', () => {
  const base = { listening: new Set([8890, 8860]), taken: new Set([8860, 8791]), host: 'demo.spherein.space', id: 'demo',
    sites: JSON.parse(SITES).sites, services: JSON.parse(NOVA).services };
  assert.deepEqual(portProblems(8895, base), []);
  assert.match(portProblems(8890, base).join(), /listening/);
  assert.deepEqual(portProblems(8890, { ...base, forcePort: true }), []);
  assert.match(portProblems(8791, base).join(), /SPHERE\.md/);
  const music = portProblems(8860, base).join();
  assert.match(music, /gateway site music/);
  assert.match(music, /Nova service music/);
  assert.match(portProblems(8700, base).join(), /gateway/);
  const ids = { ...base, sites: [...base.sites, { host: 'noo2.spherein.space', id: 'zenith', upstream: 'http://127.0.0.1:8081' }], id: 'zenith' };
  assert.match(portProblems(8895, ids).join(), /Nova id zenith is already site noo2/);
  // A re-run after step 2 put demo on 8890: the port being up (and later listed) is expected.
  const resumed = { ...base, taken: new Set([8890]), sites: [...base.sites, { host: 'demo.spherein.space', upstream: 'http://127.0.0.1:8890' }] };
  assert.deepEqual(portProblems(8890, resumed), []);
});

test('addSiteText appends one entry in the file layout and keeps every other byte', () => {
  const o = opts(['--guests', '--login', '/login', '--open', '/icon.svg', '--description', 'A demo', '--icon', '/icon.svg']);
  const e = siteEntry(o);
  assert.deepEqual(e, { host: 'demo.spherein.space', name: 'Demo', description: 'A demo', upstream: 'http://127.0.0.1:8890',
    mode: 'enforce', guests: true, assertion: 'v2', icon: '/icon.svg', health: '/healthz', login: ['/login'], open: ['/icon.svg'] });
  const file = path.join(tmp, 'sphere.config.json');
  fs.writeFileSync(file, SITES);
  const next = addSiteText(fs.readFileSync(file, 'utf8'), e);
  const lastOld = '      "open": ["/icon.svg"]}';
  assert.ok(next.startsWith(SITES.slice(0, SITES.indexOf(lastOld) + lastOld.length) + ',\n'));
  assert.ok(next.includes('\n    {"host": "demo.spherein.space", "name": "Demo", "description": "A demo", "upstream": "http://127.0.0.1:8890", "mode": "enforce", "guests": true, "assertion": "v2", "icon": "/icon.svg", "health": "/healthz",\n      "login": ["/login"],\n      "open": ["/icon.svg"]}\n  ]\n}\n'));
  const parsed = JSON.parse(next);
  assert.equal(parsed.sites.length, 4);
  assert.equal(parsed.sites[1].openFile, '%USERPROFILE%\\Desktop\\Zenith\\panel\\data\\gateway-open.json');
  // Idempotent: a second run finds the site and changes nothing; a different port is refused.
  assert.equal(addSiteText(next, e), null);
  assert.throws(() => addSiteText(next, { ...e, upstream: 'http://127.0.0.1:9000' }), /already in sphere\.config\.json/);
});

test('public sites get no assertion; plain entries stay on one line', () => {
  const e = siteEntry(opts(['--mode', 'public', '--health', 'none']));
  assert.equal(e.assertion, undefined);
  assert.equal(renderSite(e), '{"host": "demo.spherein.space", "name": "Demo", "description": "Demo", "upstream": "http://127.0.0.1:8890", "mode": "public"}');
  assert.equal(siteEntry(opts(['--mode', 'sso'])).assertion, 'v2');
});

test('addSiteText works on the real config layout (a temp copy)', { skip: !fs.existsSync(path.join(ROOT, 'sphere.config.json')) }, () => {
  const copy = path.join(tmp, 'real-copy.json');
  fs.copyFileSync(path.join(ROOT, 'sphere.config.json'), copy);
  const before = fs.readFileSync(copy, 'utf8');
  const next = addSiteText(before, siteEntry(opts(['--login', '/login'])));
  const lines = (s) => s.split('\n');
  const added = lines(next).filter((l) => !lines(before).includes(l));
  assert.ok(added.some((l) => l.includes('"host": "demo.spherein.space"')));
  assert.ok(added.length <= 3, added.join('\n'));
});

test('siteEntry carries the registry fields Nova reads (waifu/app/registry.py)', () => {
  const o = parseArgs(['demo', '8890', '--exe', 'C:\\Infra\\demo.exe', '--id', 'demotv', '--public', '--status-group', 'media',
    '--status-order', '5', '--status-name', 'Demo TV']);
  const e = siteEntry(o);
  assert.deepEqual(Object.fromEntries(['id', 'health', 'task', 'statusGroup', 'statusOrder', 'statusName', 'public'].map((k) => [k, e[k]])),
    { id: 'demotv', health: '/healthz', task: 'SphereDemo', statusGroup: 'media', statusOrder: 5, statusName: 'Demo TV', public: true });
  // No task unless --exe makes one or it exists; no id when it is the name; no Nova fields at all with --health none.
  const plain = siteEntry(opts());
  assert.equal(plain.task, undefined);
  assert.equal(plain.id, undefined);
  assert.equal(siteEntry({ ...opts(), taskExists: true }).task, 'SphereDemo');
  const none = siteEntry(opts(['--health', 'none', '--id', 'other']));
  for (const k of ['id', 'health', 'task', 'public']) assert.equal(none[k], undefined, k);
  // The one-line layout keeps them on the main line.
  assert.match(renderSite(e), /"mode": "enforce", "assertion": "v2", "id": "demotv", "health": "\/healthz", "task": "SphereDemo", "statusGroup": "media", "statusOrder": 5, "statusName": "Demo TV", "public": true\}$/);
});

test('Nova config.json: untouched without --repair/--project; extras only, keeping backslashes and layout', () => {
  assert.equal(serviceEntry(opts()), null);
  assert.equal(serviceEntry(parseArgs(['demo', '8890', '--exe', 'C:\\Infra\\demo.exe'])), null);
  const o = parseArgs(['demo', '8890', '--exe', 'C:\\Infra\\demo app\\dist\\demo.exe', '--project', 'C:\\Infra\\demo app', '--repair']);
  const svc = serviceEntry(o);
  for (const k of ['url', 'health_path', 'restart', 'task']) assert.equal(svc[k], undefined, k);
  assert.equal(svc.id, 'demo');
  assert.deepEqual(svc.process, ['demo.exe']);
  assert.deepEqual(svc.repair_on, ['down']);
  assert.equal(serviceEntry(opts(['--project', 'C:\\Infra\\x'])).repair_on, undefined);
  const next = addServiceText(NOVA, svc, 8890);
  assert.ok(next.startsWith(NOVA.slice(0, NOVA.indexOf('    }\n  ],'))));
  const parsed = JSON.parse(next);
  assert.equal(parsed.cloudflare_key_file, 'C:\\keys\\cf.key');
  assert.equal(parsed.services[0].logs[0], 'C:\\Data\\a b\\server.log');
  assert.equal(parsed.services[2].project, 'C:\\Infra\\demo app');
  assert.deepEqual(parsed.mcp_tasks, [{ services: ['not', 'this', 'one'] }]);
  // Same layout as JSON.stringify(..., 2), which is how Nova's file is written.
  assert.equal(next, JSON.stringify(parsed, null, 2) + '\n');
  assert.equal(addServiceText(next, svc, 8890), null);
  // An entry with that id at another address is some other service: refused.
  assert.throws(() => addServiceText(NOVA, { ...svc, id: 'music' }, 8890), /already has a service/);
  assert.equal(addServiceText(NOVA, { ...svc, id: 'music' }, 8860), null);
});

test('addServiceText on a temp copy of the real Nova config', { skip: !fs.existsSync(path.join(os.homedir(), 'Desktop', 'Infrastructure', 'waifu', 'config.json')) }, () => {
  const copy = path.join(tmp, 'nova-copy.json');
  fs.copyFileSync(path.join(os.homedir(), 'Desktop', 'Infrastructure', 'waifu', 'config.json'), copy);
  const before = fs.readFileSync(copy, 'utf8');
  const next = addServiceText(before, serviceEntry(opts(['--repair'])), 8890);
  const a = JSON.parse(before.replace(/^\uFEFF/, '')), b = JSON.parse(next.replace(/^\uFEFF/, ''));
  assert.equal(b.services.length, a.services.length + 1);
  assert.deepEqual(b.services.slice(0, -1), a.services);
  // Only added lines: every original line is still there, in order.
  const removed = before.split('\n').filter((l) => !next.split('\n').includes(l));
  assert.deepEqual(removed.filter((l) => l.trim() !== '}'), []);
});

test('appendToArray refuses an edit that would change more than one item', () => {
  assert.throws(() => appendToArray('{"a": [1, 2]}', 'a', '3', 4), /changed more than one/);
  assert.equal(appendToArray('{"a": []}', 'a', '1', 1).replace(/\s/g, ''), '{"a":[1]}');
  assert.throws(() => appendToArray('{"b": {"a": [1]}}', 'a', '2', 2), /No top-level/);
});

test('taskScript and wrapper: direct exe or hidden wrapper with a log, 1-minute IgnoreNew trigger', () => {
  const o = parseArgs(['demo', '8890', '--exe', "C:\\Infra\\o'brien\\demo.exe", '--log', 'C:\\Logs\\demo.log', '--args', '--port', '8890', 'a b']);
  const ps = taskScript(o);
  assert.match(ps, /-Execute 'wscript\.exe' -Argument '\/\/B \/\/Nologo "C:\\Logs\\SphereDemo-hidden\.vbs"'/);
  assert.match(ps, /-WorkingDirectory 'C:\\Infra\\o''brien'/);
  assert.match(ps, /-RepetitionInterval \(New-TimeSpan -Minutes 1\)/);
  assert.match(ps, /-MultipleInstances IgnoreNew/);
  assert.match(ps, /-TaskName 'SphereDemo'/);
  const vbs = wrapperVbs(o);
  assert.ok(vbs.includes('sh.Run("cmd /d /c """"C:\\Infra\\o\'brien\\demo.exe"" --port 8890 ""a b"" >> ""C:\\Logs\\demo.log"" 2>&1""", 0, True)'), vbs);
  const direct = taskScript(parseArgs(['demo', '8890', '--exe', 'C:\\Infra\\demo.exe', '--log', 'none', '--args', '--port', '8890']));
  assert.match(direct, /-Execute 'C:\\Infra\\demo\.exe' -Argument '--port 8890' -WorkingDirectory 'C:\\Infra'/);
});

test('portMapRow', () => {
  const o = parseArgs(['demo', '8890', '--exe', 'C:\\Infra\\demo\\demo.exe', '--project', 'C:\\Infra\\demo', '--title', 'Demo']);
  assert.equal(portMapRow(o), '| 8890 | demo: Demo (`C:/Infra/demo`) | task `SphereDemo` |');
});

test('tunnel-add: host names, rule placement and plans', () => {
  assert.equal(normalizeHost('music'), 'music.spherein.space');
  assert.equal(normalizeHost('https://Music.spherein.space/x'), 'music.spherein.space');
  assert.throws(() => normalizeHost('evil.example.com'), /not in the zone/);
  assert.throws(() => normalizeHost('bad_name'), /Not a hostname/);
  const ingress = [{ hostname: 'a.spherein.space', service: 'http://127.0.0.1:8700' }, { service: 'http_status:404' }];
  const next = withRule(ingress, 'b.spherein.space');
  assert.deepEqual(next.map((r) => r.hostname || '*'), ['a.spherein.space', 'b.spherein.space', '*']);
  assert.deepEqual(withRule([], 'b.spherein.space').map((r) => r.hostname || r.service), ['b.spherein.space', 'http_status:404']);
  const T = 'tun';
  const cname = { type: 'CNAME', content: 'tun.cfargotunnel.com' };
  assert.deepEqual(planAdd(ingress, [cname], 'a.spherein.space', T), { target: 'tun.cfargotunnel.com', addRule: false, addDns: false, done: true });
  assert.deepEqual(planAdd(ingress, [], 'b.spherein.space', T), { target: 'tun.cfargotunnel.com', addRule: true, addDns: true, done: false });
  assert.match(planAdd(ingress, [{ type: 'A', content: '1.2.3.4' }], 'b.spherein.space', T).error, /not this tunnel/);
  assert.match(planAdd([{ hostname: 'b.spherein.space', service: 'http://127.0.0.1:9' }], [], 'b.spherein.space', T).error, /points at/);
  assert.deepEqual(tunnelArgs(['remove', 'x', '--dry-run']).action, 'remove');
  assert.equal(tunnelArgs(['x']).action, 'add');
  assert.equal(tunnelArgs(['x', '--dry-run']).dryRun, true);
});
