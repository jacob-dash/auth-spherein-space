// Puts a new <name>.spherein.space app behind the gateway: the seven deploy steps in one command.
//
//   node scripts/add-site.mjs <name> <port> [options]            show what each step would do (default)
//   node scripts/add-site.mjs <name> <port> [options] --apply    do it
//
// Steps (each is skipped when it is already done, so a failed run can simply be repeated):
//   1. port check: refuse a port that is listening, used by another gateway site or Nova service,
//      or listed in ~/.claude/SPHERE.md (port map rows and the "Taken, don't reuse" line)
//   2. site entry in sphere.config.json (a targeted text insert; every other line stays as it was).
//      The entry is also Nova's service registry (waifu/app/registry.py): it carries "health" and,
//      when given, "id", "task", "public", "statusGroup", "statusOrder" and "statusName".
//   3. gateway restart through ~/.claude/sphere-restart.ps1 (skipped when the running gateway
//      started after sphere.config.json last changed)
//   4. tunnel rule + DNS through scripts/tunnel-add.mjs
//   5. only with --repair or --project: a services entry in Nova's config.json with the extras the
//      registry has no field for (project, process, logs, repair_on, repair_after_minutes, notes).
//      Without them Nova's config.json is not touched. Either way Nova only starts monitoring the
//      site after a restart, which is left to you.
//   6. with --exe: a scheduled task that starts the app from its folder, logs to a file, and has a
//      1-minute "start if not running" trigger with IgnoreNew
//   7. prints the port-map row for SPHERE.md
//
// Options:
//   --mode enforce|sso|public   gateway mode (default enforce; public sites get no assertion)
//   --guests                    allow guests and members ("guests": true)
//   --login /a,/b  --open /x    paths for the site entry (repeatable or comma separated)
//   --title Name --description "..." --icon /icon.svg
//   --health /healthz|none      registry "health": the path Nova's App Monitor fetches on the local port
//                               (default /healthz; none leaves the site unmonitored)
//   --id <id>                   registry "id": Nova's service id, when it is not <name>
//   --public                    registry "public": shown on status.spherein.space
//   --status-group <g>          registry "statusGroup" (home, newsmap, nova, flights, media, games)
//   --status-order <n> --status-name <Name>
//   --repair                    Nova extras: auto-repair when down 5 minutes (repair_on, project, process, logs)
//   --project <dir>             Nova extras: the project folder (default: the exe's folder, else Infrastructure/<name>)
//   --task Name                 scheduled task name (default Sphere<Name>); written as registry "task"
//                               when --exe creates it or it already exists
//   --exe <path> [--cwd <dir>] [--log <file>|none] [--args ...]
//                               create the task; --args takes the rest of the command line. The
//                               output goes to --log (default %LOCALAPPDATA%\sphere-<name>\server.log)
//                               through a one-shot hidden VBS wrapper next to the log (the SphereAuth
//                               pattern); --log none starts the exe directly, like SphereMusic and
//                               SphereVPN (best for apps that write their own log).
//   --force-port                allow a port that is already listening (the app is already running)
//   --skip-tunnel --skip-gateway-restart
//
// Files (overridable for tests): SPHERE_AUTH_CONFIG, NOVA_CONFIG, SPHERE_MD.
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const HOME = os.homedir();
const INFRA = path.join(HOME, 'Desktop', 'Infrastructure');
const GATEWAY_PORT = 8700;
const readText = (f) => fs.readFileSync(f, 'utf8').replace(/^﻿/, '');

// ---------- pure helpers (tested in test/add-site.test.js) ----------

export function parseArgs(argv) {
  const o = { mode: 'enforce', guests: false, login: [], open: [], health: '/healthz', apply: false, forcePort: false,
    skipTunnel: false, skipGatewayRestart: false, args: [], pos: [] };
  const list = (v) => String(v).split(',').map((s) => s.trim()).filter(Boolean);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    switch (a) {
      case '--apply': o.apply = true; break;
      case '--dry-run': o.apply = false; break;
      case '--guests': o.guests = true; break;
      case '--force-port': o.forcePort = true; break;
      case '--skip-tunnel': o.skipTunnel = true; break;
      case '--skip-gateway-restart': o.skipGatewayRestart = true; break;
      case '--mode': o.mode = val(); break;
      case '--login': o.login.push(...list(val())); break;
      case '--open': o.open.push(...list(val())); break;
      case '--title': o.title = val(); break;
      case '--description': o.description = val(); break;
      case '--icon': o.icon = val(); break;
      case '--health': o.health = val(); break;
      case '--id': o.id = val(); break;
      case '--public': o.public = true; break;
      case '--status-group': o.statusGroup = val(); break;
      case '--status-order': o.statusOrder = val(); break;
      case '--status-name': o.statusName = val(); break;
      case '--repair': o.repair = true; break;
      case '--project': o.project = val(); break;
      case '--task': o.task = val(); break;
      case '--exe': o.exe = val(); break;
      case '--cwd': o.cwd = val(); break;
      case '--log': o.log = val(); break;
      case '--args': o.args = argv.slice(i + 1); i = argv.length; break;
      default:
        if (a.startsWith('--')) throw new Error(`Unknown option ${a}`);
        o.pos.push(a);
    }
  }
  const [name, port] = o.pos;
  if (!name || !port || o.pos.length > 2) throw new Error('usage: add-site.mjs <name> <port> [options] [--apply]');
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(name)) throw new Error(`Name must be one DNS label (a-z, 0-9, -): ${name}`);
  o.name = name;
  o.port = Number(port);
  if (!Number.isInteger(o.port) || o.port < 1024 || o.port > 65535) throw new Error(`Port must be 1024-65535: ${port}`);
  if (!['enforce', 'sso', 'public'].includes(o.mode)) throw new Error(`--mode must be enforce, sso or public: ${o.mode}`);
  if (o.guests && o.mode === 'public') throw new Error('--guests makes no sense on a public site');
  for (const p of [...o.login, ...o.open]) if (!p.startsWith('/')) throw new Error(`Paths start with /: ${p}`);
  if ((o.cwd || o.log || o.args.length) && !o.exe) throw new Error('--cwd, --log and --args need --exe');
  if (o.health === 'none') o.health = null;
  else if (!o.health.startsWith('/')) throw new Error(`--health is a path starting with /: ${o.health}`);
  o.id ||= name;
  if (!/^[a-z][a-z0-9_-]{0,30}$/.test(o.id)) throw new Error(`--id must match Nova's service ids ([a-z][a-z0-9_-]{0,30}): ${o.id}`);
  if (o.statusOrder !== undefined) {
    o.statusOrder = Number(o.statusOrder);
    if (!Number.isFinite(o.statusOrder)) throw new Error('--status-order must be a number');
  }
  if (!o.health && (o.public || o.statusGroup || o.repair)) throw new Error('--public, --status-group and --repair need a health path');
  o.title ||= name[0].toUpperCase() + name.slice(1);
  o.task ||= 'Sphere' + name.split('-').map((s) => s[0].toUpperCase() + s.slice(1)).join('');
  if (o.exe) {
    o.exe = path.resolve(o.exe);
    o.cwd = path.resolve(o.cwd || path.dirname(o.exe));
    if (o.log === 'none') o.log = null;
    else o.log = path.resolve(o.log || path.join(process.env.LOCALAPPDATA || path.join(HOME, 'AppData', 'Local'), `sphere-${name}`, 'server.log'));
  }
  o.projectGiven = !!o.project;
  o.project = path.resolve(o.project || (o.exe ? projectOf(o.exe) : path.join(INFRA, name)));
  return o;
}

// The exe's project folder: the nearest parent with package.json, Cargo.toml or .git, else its folder.
function projectOf(exe) {
  for (let d = path.dirname(exe); d !== path.dirname(d); d = path.dirname(d)) {
    if (['package.json', 'Cargo.toml', '.git'].some((f) => fs.existsSync(path.join(d, f)))) return d;
  }
  const dir = path.dirname(exe);
  return /^(dist|bin|deploy|release|debug|build)$/i.test(path.basename(dir)) ? path.dirname(dir) : dir;
}

// Ports listed in the notes: the first column of the port table ("3000/3001", "5520-5539 (UDP)")
// and the "Taken, don't reuse:" line. The table sits under a "Port map" or "Ports" heading, in
// SPHERE.md or (since the notes were split into topic files) in sphere/ports.md: `noteFiles`.
export function takenPorts(md) {
  const out = new Set();
  const addSpec = (s) => {
    for (const m of s.matchAll(/(\d{2,5})(?:\s*-\s*(\d{2,5}))?/g)) {
      const a = Number(m[1]), b = m[2] ? Number(m[2]) : a;
      for (let p = a; p <= b && p - a < 1000; p++) out.add(p);
    }
  };
  const lines = md.split(/\r?\n/);
  const start = lines.findIndex((l) => /^#+\s*(Port map|Ports)\b/i.test(l));
  if (start >= 0) {
    for (let i = start + 1; i < lines.length && !/^#+\s/.test(lines[i]); i++) {
      const l = lines[i];
      const row = l.match(/^\|\s*([^|]+?)\s*\|/);
      if (row && !/^-+$/.test(row[1]) && !/^Port$/i.test(row[1])) addSpec(row[1]);
      const taken = l.match(/Taken, don't reuse:([^.]*)/i);
      if (taken) addSpec(taken[1].replace(/\([^)]*\)/g, ''));
    }
  }
  return out;
}

// The notes files that may hold the port table: SPHERE.md and its ports topic file.
export function noteFiles(sphereMd) {
  return [sphereMd, path.join(path.dirname(sphereMd), 'sphere', 'ports.md')].filter((x) => fs.existsSync(x));
}

export function listeningPorts(netstat) {
  const out = new Set();
  for (const l of netstat.split(/\r?\n/)) {
    const m = l.match(/^\s*TCP\s+\S*:(\d+)\s+\S+\s+LISTENING/i);
    if (m) out.add(Number(m[1]));
  }
  return out;
}

const portOf = (url) => { try { const u = new URL(url); return Number(u.port || (u.protocol === 'https:' ? 443 : 80)); } catch { return null; } };

// Why the port can't be used ([] = fine). site/service: the existing entries for this name, if any.
export function portProblems(port, { listening, taken, sites = [], services = [], host, id, forcePort = false }) {
  const p = [];
  const ownSite = sites.find((s) => s.host === host);
  const ownService = services.find((s) => s.id === id);
  const resumed = (ownSite && portOf(ownSite.upstream) === port) || (ownService && portOf(ownService.url) === port);
  for (const s of sites) if (s.host !== host && portOf(s.upstream) === port) p.push(`used by gateway site ${s.host}`);
  for (const s of services) if (s.id !== id && s.url && portOf(s.url) === port) p.push(`used by Nova service ${s.id}`);
  for (const s of sites) if (s.host !== host && id && s.id === id) p.push(`Nova id ${id} is already site ${s.host}`);
  if (taken.has(port) && !resumed) p.push('listed as taken in SPHERE.md');
  if (listening.has(port) && !resumed && !forcePort) p.push('something is listening on it (use --force-port if that is this app)');
  if (port === GATEWAY_PORT) p.push('that is the gateway');
  return p;
}

// Finds the [ that opens the array value of "key" at the top level of a JSON object text, and its ].
function arraySpan(text, key) {
  let depth = 0, inStr = false, open = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inStr) { if (ch === '\\') i++; else if (ch === '"') inStr = false; continue; }
    if (ch === '"') {
      if (depth === 1 && open < 0) {
        const end = text.indexOf('"', i + 1);
        if (text.slice(i + 1, end) === key) {
          const m = /^\s*:\s*\[/.exec(text.slice(end + 1));
          if (m) { open = end + m[0].length; depth++; i = open; continue; }
        }
      }
      inStr = true; continue;
    }
    if (ch === '{' || ch === '[') depth++;
    else if (ch === '}' || ch === ']') { depth--; if (open >= 0 && depth === 1) return { open, close: i }; }
  }
  throw new Error(`No top-level "${key}" array found`);
}

// Inserts rendered (already indented except its first line) as the last item of the "key" array.
// Throws unless the result parses to exactly the old document plus that one item.
export function appendToArray(text, key, rendered, item) {
  const { open, close } = arraySpan(text, key);
  let end = close;
  while (end > open + 1 && /\s/.test(text[end - 1])) end--;
  const hasItems = end > open + 1;
  const firstItem = text.slice(open + 1).match(/^\s*\n([ \t]*)\S/);
  const indent = firstItem ? firstItem[1] : '    ';
  const closeWs = hasItems ? text.slice(end, close) : '\n' + indent.slice(0, Math.max(0, indent.length - 2));
  const next = text.slice(0, end) + (hasItems ? ',' : '') + '\n' + indent + rendered.replace(/\n/g, '\n' + indent) + closeWs + text.slice(close);
  const before = JSON.parse(text.replace(/^﻿/, ''));
  const after = JSON.parse(next.replace(/^﻿/, ''));
  const expected = { ...before, [key]: [...before[key], item] };
  if (!isDeepStrictEqual(after, expected)) throw new Error(`Insert into "${key}" changed more than one item; nothing written.`);
  return next;
}

export function siteEntry(o) {
  const host = `${o.name}.spherein.space`;
  const e = { host, name: o.title, description: o.description || o.title, upstream: `http://127.0.0.1:${o.port}`, mode: o.mode };
  if (o.guests) e.guests = true;
  if (o.mode !== 'public') e.assertion = 'v2';
  if (o.icon) e.icon = o.icon;
  // Registry fields (waifu/app/registry.py): a site with none of them is not one of Nova's services.
  if (o.health) {
    if (o.id && o.id !== o.name) e.id = o.id;
    e.health = o.health;
    if (o.exe || o.taskExists) e.task = o.task;
    if (o.statusGroup) e.statusGroup = o.statusGroup;
    if (o.statusOrder !== undefined) e.statusOrder = o.statusOrder;
    if (o.statusName) e.statusName = o.statusName;
    if (o.public) e.public = true;
  }
  if (o.login?.length) e.login = o.login;
  if (o.open?.length) e.open = o.open;
  return e;
}

// One line like the existing entries, with login/open on their own lines.
export function renderSite(e) {
  const kv = (k, v) => `${JSON.stringify(k)}: ${Array.isArray(v) ? '[' + v.map((x) => JSON.stringify(x)).join(', ') + ']' : JSON.stringify(v)}`;
  const main = Object.entries(e).filter(([k]) => k !== 'login' && k !== 'open').map(([k, v]) => kv(k, v));
  const tail = ['login', 'open'].filter((k) => e[k]).map((k) => '  ' + kv(k, e[k]));
  return '{' + main.join(', ') + (tail.length ? ',\n' + tail.join(',\n') : '') + '}';
}

export function addSiteText(text, entry) {
  const cfg = JSON.parse(text.replace(/^﻿/, ''));
  const have = (cfg.sites || []).find((s) => s.host === entry.host);
  if (have) {
    if (have.upstream !== entry.upstream) throw new Error(`${entry.host} is already in sphere.config.json with upstream ${have.upstream}; not changed.`);
    return null;
  }
  return appendToArray(text, 'sites', renderSite(entry), entry);
}

// Nova's config.json entry: only what the registry has no field for (url, health, task and the status
// fields come from the site entry). null when no flag asks for one.
export function serviceEntry(o) {
  if (!o.repair && !o.projectGiven) return null;
  const host = `${o.name}.spherein.space`;
  const s = { id: o.id, project: o.project };
  if (o.exe) s.process = [path.basename(o.exe)];
  if (o.log) s.logs = [o.log];
  if (o.repair) {
    s.repair_on = ['down'];
    s.repair_after_minutes = 5;
  }
  s.notes = `${o.title} at ${host} (behind sphere-auth, ${o.mode}), 127.0.0.1:${o.port}.`
    + (o.exe || o.taskExists ? ` The scheduled task ${o.task} starts it and starts it again within a minute if it stops; restart it with powershell -ExecutionPolicy Bypass -File ~/.claude/sphere-restart.ps1 -Task ${o.task} -Port ${o.port}.` : '');
  return s;
}

// port: the site's; an entry with that id at another address is a different service.
export function addServiceText(text, svc, port) {
  const cfg = JSON.parse(text.replace(/^﻿/, ''));
  const have = (cfg.services || []).find((s) => s.id === svc.id);
  if (have) {
    if (have.url && portOf(have.url) !== port) throw new Error(`Nova already has a service "${svc.id}" at ${have.url}; not changed.`);
    return null;
  }
  return appendToArray(text, 'services', JSON.stringify(svc, null, 2), svc);
}

const psq = (s) => `'${String(s).replace(/'/g, "''")}'`;
const cmdArg = (a) => (/[\s"&|<>^]/.test(a) ? `"${a.replace(/"/g, '""')}"` : a);

// Where the one-shot wrapper lives when the task captures the app's output: next to the log.
export const wrapperPath = (o) => path.join(path.dirname(o.log), `${o.task}-hidden.vbs`);

// One-shot hidden wrapper (the SphereAuth pattern): cmd adds the file redirect, wscript hides the
// window, waits for the app and passes its exit code back so restart-on-failure works.
export function wrapperVbs(o) {
  const cmd = `cmd /d /c ""${o.exe}"${o.args.length ? ' ' + o.args.map(cmdArg).join(' ') : ''} >> "${o.log}" 2>&1"`;
  const vbs = (s) => `"${s.replace(/"/g, '""')}"`;
  return [
    `' Starts ${o.name}.spherein.space (port ${o.port}) with no console window, output to the log below.`,
    `' Written by auth-spherein-space/scripts/add-site.mjs for the ${o.task} scheduled task.`,
    'Set sh = CreateObject("WScript.Shell")',
    `sh.CurrentDirectory = ${vbs(o.cwd)}`,
    `WScript.Quit sh.Run(${vbs(cmd)}, 0, True)`,
    '',
  ].join('\r\n');
}

// PowerShell that registers (and starts) the task, in the pattern of vpn's install-task.ps1.
export function taskScript(o) {
  const lines = ['$ErrorActionPreference = \'Stop\''];
  if (o.log) {
    lines.push(`$action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ${psq(`//B //Nologo "${wrapperPath(o)}"`)} -WorkingDirectory ${psq(o.cwd)}`);
  } else {
    const argStr = o.args.map((a) => (/[\s"]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a)).join(' ');
    lines.push(`$action = New-ScheduledTaskAction -Execute ${psq(o.exe)}${argStr ? ` -Argument ${psq(argStr)}` : ''} -WorkingDirectory ${psq(o.cwd)}`);
  }
  lines.push(
    '$atLogon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\\$env:USERNAME"',
    '# "Start if not running": fires every minute; IgnoreNew drops it while the app is up.',
    '$everyMinute = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)',
    '$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries',
    `Register-ScheduledTask -TaskName ${psq(o.task)} -Action $action -Trigger $atLogon, $everyMinute -Settings $settings -Description ${psq(`${o.name}.spherein.space (127.0.0.1:${o.port})`)} -Force | Out-Null`,
    `Start-ScheduledTask -TaskName ${psq(o.task)}`,
  );
  return lines.join('\n');
}

export function portMapRow(o) {
  const by = o.exe || o.taskExists ? `task \`${o.task}\`` : 'TODO: how it is started';
  return `| ${o.port} | ${o.name}: ${o.title}${o.description ? ` (${o.description})` : ''} (\`${o.project.replace(HOME, '~').replace(/\\/g, '/')}\`) | ${by} |`;
}

// ---------- side effects ----------

function powershell(script) {
  const enc = Buffer.from(script, 'utf16le').toString('base64');
  return spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', enc], { encoding: 'utf8' });
}

function taskExists(name) {
  return powershell(`if (Get-ScheduledTask -TaskName ${psq(name)} -ErrorAction SilentlyContinue) { 'yes' }`).stdout.trim() === 'yes';
}

// When the process listening on the gateway port started (ms), or null when nothing listens.
function gatewayStart() {
  const r = powershell(`$c = Get-NetTCPConnection -LocalPort ${GATEWAY_PORT} -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { [DateTimeOffset]::new((Get-Process -Id $c.OwningProcess).StartTime).ToUnixTimeMilliseconds() }`);
  const n = Number(r.stdout.trim());
  return r.stdout.trim() && Number.isFinite(n) ? n : null;
}

function backupDir() {
  return path.join(process.env.LOCALAPPDATA || path.join(HOME, 'AppData', 'Local'), 'sphere-auth', 'add-site-backups');
}

function writeWithBackup(file, text, label) {
  const dir = backupDir();
  fs.mkdirSync(dir, { recursive: true });
  const backup = path.join(dir, `${path.basename(file)}.${label}.${Date.now()}`);
  fs.copyFileSync(file, backup);
  const tmp = file + '.add-site-tmp';
  fs.writeFileSync(tmp, text);
  JSON.parse(readText(tmp));
  fs.renameSync(tmp, file);
  return backup;
}

async function main(argv) {
  const o = parseArgs(argv);
  const host = `${o.name}.spherein.space`;
  const SITE_CFG = process.env.SPHERE_AUTH_CONFIG || path.join(ROOT, 'sphere.config.json');
  const NOVA_CFG = process.env.NOVA_CONFIG || path.join(INFRA, 'waifu', 'config.json');
  const SPHERE_MD = process.env.SPHERE_MD || path.join(HOME, '.claude', 'SPHERE.md');
  const dry = !o.apply;
  const say = (step, msg) => console.log(`[${step}] ${msg}`);
  console.log(dry ? `Dry run for ${host} on port ${o.port} (nothing is changed; add --apply to do it)\n` : `Adding ${host} on port ${o.port}\n`);
  o.taskExists = taskExists(o.task);

  // 1. port
  const siteText = readText(SITE_CFG);
  const novaText = readText(NOVA_CFG);
  const sites = JSON.parse(siteText).sites || [];
  const services = JSON.parse(novaText).services || [];
  const existing = services.find((s) => s.id === o.id);
  if (existing?.project && !o.projectGiven && !o.exe) o.project = existing.project;
  const netstat = execFileSync('netstat', ['-ano', '-p', 'TCP'], { encoding: 'utf8' });
  const problems = portProblems(o.port, { listening: listeningPorts(netstat), taken: takenPorts(noteFiles(SPHERE_MD).map(readText).join('\n')),
    sites, services, host, id: o.id, forcePort: o.forcePort });
  if (problems.length) { say(1, `port ${o.port} refused: ${problems.join('; ')}`); process.exitCode = 1; return; }
  say(1, `port ${o.port} is free`);

  // 2. site entry
  const entry = siteEntry(o);
  const newSite = addSiteText(siteText, entry);
  if (!newSite) say(2, `${host} is already in sphere.config.json: skipped`);
  else if (dry) say(2, `would add to sphere.config.json:\n    ${renderSite(entry).replace(/\n/g, '\n    ')}`);
  else say(2, `added ${host} to sphere.config.json (backup ${writeWithBackup(SITE_CFG, newSite, `before-${o.name}`)})`);

  // 3. gateway restart
  const restartCmd = ['-ExecutionPolicy', 'Bypass', '-File', path.join(HOME, '.claude', 'sphere-restart.ps1'), '-Task', 'SphereAuth', '-Port', String(GATEWAY_PORT)];
  const started = gatewayStart();
  const loaded = started && started > fs.statSync(SITE_CFG).mtimeMs && !(dry && newSite);
  if (o.skipGatewayRestart) say(3, 'gateway restart skipped (--skip-gateway-restart)');
  else if (loaded) say(3, 'the running gateway already has the current sphere.config.json: skipped');
  else if (dry) say(3, `would restart the gateway: powershell ${restartCmd.join(' ')}`);
  else {
    say(3, 'restarting the gateway');
    const r = spawnSync('powershell.exe', restartCmd, { stdio: 'inherit' });
    if (r.status !== 0) throw new Error(`sphere-restart.ps1 exited with ${r.status}; re-run with --apply once the gateway is up.`);
  }

  // 4. tunnel + DNS
  if (o.skipTunnel) say(4, 'tunnel skipped (--skip-tunnel)');
  else {
    const tunnel = await import('./tunnel-add.mjs');
    say(4, dry ? 'tunnel-add.mjs --dry-run:' : 'tunnel-add.mjs:');
    await tunnel.add(host, { dryRun: dry, log: (m) => console.log('    ' + m) });
  }

  // 5. Nova: the site entry above is her registry; config.json only for extras a flag asked for
  const restartNova = 'powershell -File ~/Desktop/Infrastructure/NewsMap/scripts/stop-nova.ps1';
  const svc = serviceEntry(o);
  const newNova = svc && addServiceText(novaText, svc, o.port);
  if (!o.health) say(5, 'no health path (--health none): Nova does not monitor this site');
  else if (!svc) say(5, `Nova monitors it from the site entry (GET 127.0.0.1:${o.port}${o.health}); her config.json is not touched. Restart Nova to start: ${restartNova}`);
  else if (!newNova) say(5, `Nova already has a services entry "${o.id}": skipped`);
  else if (dry) say(5, `would add to Nova's config.json services:\n    ${JSON.stringify(svc, null, 2).replace(/\n/g, '\n    ')}`);
  else say(5, `added extras for "${o.id}" to Nova's config.json (backup ${writeWithBackup(NOVA_CFG, newNova, `before-${o.name}`)}). Restart Nova to start monitoring it: ${restartNova}`);
  if (o.public) say(5, `status.spherein.space shows it with an icon copy at waifu/web/status/icons/${o.id}.svg (or .png): add one`);

  // 6. scheduled task
  if (!o.exe) say(6, o.taskExists ? `task ${o.task} exists` : 'no --exe: no scheduled task created');
  else if (o.taskExists) say(6, `task ${o.task} already exists: skipped`);
  else if (!fs.existsSync(o.exe) && !dry) throw new Error(`${o.exe} does not exist`);
  else if (dry) {
    say(6, `would register task ${o.task}${fs.existsSync(o.exe) ? '' : ` (note: ${o.exe} does not exist yet)`}:`);
    if (o.log) console.log(`    write ${wrapperPath(o)}:\n      ${wrapperVbs(o).trim().replace(/\r\n/g, '\n      ')}`);
    console.log(`    ${taskScript(o).replace(/\n/g, '\n    ')}`);
  } else {
    if (o.log) { fs.mkdirSync(path.dirname(o.log), { recursive: true }); fs.writeFileSync(wrapperPath(o), wrapperVbs(o)); }
    const r = powershell(taskScript(o));
    if (r.status !== 0) throw new Error(`Registering ${o.task} failed:\n${r.stderr || r.stdout}`);
    say(6, `registered and started task ${o.task}`);
  }

  // 7. port map row
  say(7, `add this row to the port map in ~/.claude/SPHERE.md:\n    ${portMapRow(o)}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch((e) => { console.error(e.message); process.exit(1); });
}
