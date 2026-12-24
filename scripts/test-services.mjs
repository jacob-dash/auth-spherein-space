// Throwaway PostgreSQL and Redis for the database tests: own temp folder, free ports, nothing kept, never the
// live cluster's.
//   const s = await startServices(); try { ...s.env... } finally { await s.stop(); }
//
// PostgreSQL comes from npm (embedded-postgres, a dev dependency: real server binaries, nothing installed).
// Redis: SPHERE_TEST_REDIS_BIN, else redis-server or valkey-server on PATH, else on Windows the redis-server inside a
// WSL distro (SPHERE_TEST_WSL_DISTRO, default "linuxport"; never the distro the cluster runs in).
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});
// One inline Redis command; its first answer line, or null when nothing answers.
function redisSays(port, command) {
  return new Promise((resolve) => {
    let got = '';
    const c = net.connect(port, '127.0.0.1', () => c.write(`${command}\r\n`));
    const done = () => { clearTimeout(t); c.destroy(); resolve(got.split('\r\n')[0] || null); };
    const t = setTimeout(done, 1000);
    c.on('data', (d) => { got += d; if (got.includes('\r\n')) done(); });
    c.on('error', done); c.on('close', done);
  });
}

function redisCommand() {
  const named = process.env.SPHERE_TEST_REDIS_BIN;
  if (named) return [named];
  for (const bin of ['redis-server', 'valkey-server']) if (spawnSync(bin, ['--version'], { windowsHide: true }).status === 0) return [bin];
  if (process.platform === 'win32') {
    const distro = process.env.SPHERE_TEST_WSL_DISTRO || 'linuxport';
    if (distro === 'sphere') throw new Error('the cluster\'s own distro is not a place for test servers');
    // timeout: should this process be killed outright, the server still goes away.
    if (spawnSync('wsl.exe', ['-d', distro, '-e', 'redis-server', '--version'], { windowsHide: true, timeout: 60e3 }).status === 0) {
      return ['wsl.exe', '-d', distro, '-e', 'timeout', '3600', 'redis-server'];
    }
  }
  throw new Error('no Redis for the tests: put redis-server or valkey-server on PATH, or name one in SPHERE_TEST_REDIS_BIN');
}

async function startRedis() {
  const [bin, ...pre] = redisCommand();
  const port = await freePort();
  let output = '';
  const proc = spawn(bin, [...pre, '--port', String(port), '--bind', '127.0.0.1', '--save', '', '--appendonly', 'no'], { windowsHide: true, cwd: os.tmpdir() });
  proc.stdout.on('data', (d) => { output += d; });
  proc.stderr.on('data', (d) => { output += d; });
  proc.on('error', (e) => { output += e.message; });
  const stop = async () => { await redisSays(port, 'SHUTDOWN NOSAVE'); proc.kill(); };
  for (let i = 0; i < 150; i++) {
    if (await redisSays(port, 'PING') === '+PONG') return { url: `redis://127.0.0.1:${port}/0`, stop };
    if (proc.exitCode !== null) break;
    await sleep(100);
  }
  await stop();
  throw new Error(`the test Redis did not start: ${output.slice(-600)}`);
}

async function startPostgres() {
  const { default: EmbeddedPostgres } = await import('embedded-postgres');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-test-pg-'));
  const password = crypto.randomBytes(12).toString('hex'), port = await freePort();
  let output = '';
  const note = (m) => { output += `${m}\n`; };
  const pg = new EmbeddedPostgres({ databaseDir: path.join(dir, 'data'), port, user: 'postgres', password, persistent: false,
    initdbFlags: ['--encoding=UTF8', '--locale=C'], postgresFlags: ['-c', 'listen_addresses=127.0.0.1', '-c', 'fsync=off'], onLog: note, onError: note });
  const stop = async () => {
    // Asked to stop, not killed: on Windows killing it leaves worker processes behind that hold the folder.
    const { pg_ctl } = await import(`@embedded-postgres/${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch}`).catch(() => ({}));
    const asked = pg_ctl && await new Promise((resolve) => {
      spawn(pg_ctl, ['stop', '-D', path.join(dir, 'data'), '-m', 'fast', '-w', '-t', '20'], { windowsHide: true, stdio: 'ignore' })
        .once('error', () => resolve(false)).once('exit', (code) => resolve(code === 0));
    });
    if (asked) pg.process = undefined; else await pg.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  };
  try {
    await pg.initialise();
    await pg.start();
    for (const name of ['gateway_test', 'games_test']) await pg.createDatabase(name);
  } catch (e) { await stop(); throw new Error(`the test PostgreSQL did not start: ${e?.message || e}\n${output.slice(-600)}`); }
  const url = (db) => `postgres://postgres:${password}@127.0.0.1:${port}/${db}`;
  return { url, stop };
}

export async function startServices() {
  const pg = await startPostgres();
  let redis;
  try { redis = await startRedis(); } catch (e) { await pg.stop(); throw e; }
  let stopping = null;
  return {
    env: { SPHERE_TEST_DATABASE_URL: pg.url('gateway_test'), SPHERE_TEST_GAMES_URL: pg.url('games_test'), SPHERE_TEST_REDIS_URL: redis.url },
    stop: () => (stopping ||= Promise.allSettled([redis.stop(), pg.stop()])),
  };
}
