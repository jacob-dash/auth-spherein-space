// scripts/tunnel-add.mjs origin: moving the gateway's tunnel rules between hostlink's HAProxy (127.0.0.1:8700)
// and the gateway Service. A fake Cloudflare client and fake probes only: nothing here reaches Cloudflare or a site.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  GATEWAY, GATEWAY_SERVICE, gatewayOrigin, parseArgs, planAdd, resolveOrigin, setOrigin, withOrigin, withRule,
} from '../scripts/tunnel-add.mjs';

const ingress = () => [
  { hostname: 'a.spherein.space', service: GATEWAY, originRequest: {} },
  { hostname: 'b.spherein.space', service: GATEWAY, originRequest: { noTLSVerify: false } },
  { hostname: 'ssh.spherein.space', service: 'ssh://127.0.0.1:22' },
  { service: 'http_status:404' },
];

function fakeClient(start) {
  const puts = [];
  let current = { ingress: start, 'warp-routing': { enabled: false } };
  return {
    puts,
    get current() { return current; },
    getConfig: async () => structuredClone(current),
    putConfig: async (c) => { puts.push(structuredClone(c)); current = structuredClone(c); },
  };
}
const creds = { token: 't', account: 'a', zone: 'z', tunnel: 'tun', domain: 'spherein.space' };
const quiet = () => {};
const noWait = async () => {};

test('resolveOrigin: names and URLs of the gateway only', () => {
  assert.equal(resolveOrigin('cluster'), GATEWAY_SERVICE);
  assert.equal(resolveOrigin('LOCAL'), GATEWAY);
  assert.equal(resolveOrigin(GATEWAY_SERVICE + '/'), GATEWAY_SERVICE);
  assert.throws(() => resolveOrigin('http://10.0.0.9:8700'), /Unknown origin/);
  assert.throws(() => resolveOrigin(''), /Unknown origin/);
});

test('withOrigin moves only gateway rules and keeps everything else as it was', () => {
  const src = ingress();
  const { ingress: next, moved, others } = withOrigin(src, GATEWAY_SERVICE);
  assert.deepEqual(moved, ['a.spherein.space', 'b.spherein.space']);
  assert.deepEqual(others, ['ssh.spherein.space -> ssh://127.0.0.1:22']);
  assert.deepEqual(next.map((r) => r.service), [GATEWAY_SERVICE, GATEWAY_SERVICE, 'ssh://127.0.0.1:22', 'http_status:404']);
  assert.deepEqual(next[1].originRequest, { noTLSVerify: false });
  assert.equal(src[0].service, GATEWAY, 'input not mutated');
  assert.deepEqual(withOrigin(next, GATEWAY_SERVICE).moved, []);
  assert.deepEqual(withOrigin(next, GATEWAY).ingress, src, 'local puts it back exactly');
});

test('add follows the origin the tunnel already uses', () => {
  const moved = withOrigin(ingress(), GATEWAY_SERVICE).ingress;
  assert.equal(gatewayOrigin(ingress()), GATEWAY);
  assert.equal(gatewayOrigin(moved), GATEWAY_SERVICE);
  assert.equal(gatewayOrigin([]), GATEWAY);
  assert.equal(withRule(moved, 'c.spherein.space', gatewayOrigin(moved)).at(-2).service, GATEWAY_SERVICE);
  // A rule left on the other gateway origin (a half-moved tunnel) still counts as present, not "points elsewhere".
  const cname = [{ type: 'CNAME', content: 'tun.cfargotunnel.com' }];
  assert.equal(planAdd(ingress(), cname, 'a.spherein.space', 'tun', GATEWAY_SERVICE).done, true);
  assert.match(planAdd(ingress(), cname, 'ssh.spherein.space', 'tun', GATEWAY_SERVICE).error, /points at/);
});

test('parseArgs knows the origin action', () => {
  const a = parseArgs(['origin', 'cluster', '--dry-run']);
  assert.deepEqual([a.action, a.host, a.dryRun], ['origin', 'cluster', true]);
});

test('setOrigin: dry run writes nothing', async () => {
  const client = fakeClient(ingress());
  const r = await setOrigin('cluster', { dryRun: true, log: quiet, creds, client, wait: noWait, probeHosts: async (hs) => Object.fromEntries(hs.map((h) => [h, 200])) });
  assert.equal(r.changed, false);
  assert.equal(client.puts.length, 0);
});

test('setOrigin: moves, backs up, keeps other config keys', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tunnel-origin-'));
  process.env.TUNNEL_BACKUP_DIR = dir;
  try {
    const client = fakeClient(ingress());
    const r = await setOrigin('cluster', { log: quiet, creds, client, wait: noWait, probeHosts: async (hs) => Object.fromEntries(hs.map((h) => [h, 302])) });
    assert.equal(r.changed, true);
    assert.equal(client.puts.length, 1);
    assert.deepEqual(client.current['warp-routing'], { enabled: false });
    assert.equal(client.current.ingress[0].service, GATEWAY_SERVICE);
    assert.deepEqual(JSON.parse(fs.readFileSync(r.backup, 'utf8')).ingress, ingress());
    const again = await setOrigin('cluster', { log: quiet, creds, client, wait: noWait, probeHosts: async () => ({}) });
    assert.equal(again.changed, false);
  } finally {
    delete process.env.TUNNEL_BACKUP_DIR;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('setOrigin: a hostname that gets worse puts the ingress back exactly', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tunnel-origin-'));
  process.env.TUNNEL_BACKUP_DIR = dir;
  try {
    const client = fakeClient(ingress());
    let round = 0;
    const probeHosts = async (hs) => { round++; return Object.fromEntries(hs.map((h) => [h, round > 1 && h === 'b.spherein.space' ? 502 : 200])); };
    await assert.rejects(setOrigin('cluster', { log: quiet, creds, client, wait: noWait, probeHosts }), /put back/);
    assert.equal(client.puts.length, 2);
    assert.deepEqual(client.current.ingress, ingress());
  } finally {
    delete process.env.TUNNEL_BACKUP_DIR;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
