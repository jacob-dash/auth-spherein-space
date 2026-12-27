// /mcp on api.<domain> for old and new clients: the 2026-07-28 revision (no handshake, the version in
// every request, headers that repeat the body) next to `initialize` for 2025-11-25 and before.
// A throwaway api built in-process; no site, database or live key is touched.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import { createApi, mcpTools, SCOPES } from '../src/api.js';
import { mismatch, outputSchema } from '../src/mcp.js';
import { spec } from '../src/openapi.js';

const NEW = '2026-07-28', META = 'io.modelcontextprotocol/';
const KEYS = {
  sph_health: { id: 'k1', name: 'health', owner: '1', scopes: ['health'] },
  sph_all: { id: 'k3', name: 'all', owner: '1', scopes: Object.keys(SCOPES) },
  sph_two: { id: 'k2', name: 'two', owner: '1', scopes: ['health', 'media'] },
};
const counters = new Map(), logged = [];
const limits = {
  hit: async (k) => { const n = (counters.get(k) || 0) + 1; counters.set(k, n); return n; },
  count: async (k) => counters.get(k) || 0,
};
let server, port, dataDir;

before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'api-mcp-'));
  const api = createApi({ host: 'api.test', authOrigin: 'https://auth.test', limits, log: (...a) => logged.push(a.join(' ')),
    sites: [{ host: 'one.sites.test', name: 'One', upstream: 'http://127.0.0.1:1', mode: 'enforce' }],
    state: { apiKey: (t) => KEYS[t] || null, touchApiKey: () => {}, signins: () => [], membersOf: () => [] }, allowed: { has: (id) => id === '1' }, addrKey: () => 'addr',
    probe: async () => ({ up: true, ms: 1, at: Date.now() }), dataDir, root: dataDir, onEvent: () => {}, assertFor: () => 'x',
    // an answer that breaks its own published schema (`playlists` is a list)
    appRoutes: () => ({ '/v1/music/playlists': { scope: 'media', run: async () => ({ playlists: 'none', total: 1 }) } }) });
  server = http.createServer((req, res) => api.handle(req, res, new URL(req.url, 'https://api.test'), {}).catch((e) => { res.writeHead(500); res.end(String(e.message)); }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => { server?.close(); if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true }); });
beforeEach(() => counters.clear());

function send(body, headers = {}, { method = 'POST', key = 'sph_health' } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? Buffer.alloc(0) : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const r = http.request({ host: '127.0.0.1', port, path: '/mcp', method,
      headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'content-length': data.length, ...headers } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => { const text = Buffer.concat(chunks).toString('utf8'); let json = null; try { json = JSON.parse(text); } catch { /* empty */ } resolve({ status: res.statusCode, headers: res.headers, text, json }); });
    });
    r.on('error', reject);
    r.end(data);
  });
}
const meta = (version = NEW) => ({ [`${META}protocolVersion`]: version, [`${META}clientInfo`]: { name: 't', version: '1' }, [`${META}clientCapabilities`]: {} });
// A request the way a 2026-07-28 client sends it. `headers` with a null value takes that header away.
function modern(method, params = {}, { headers = {}, id = 1, version = NEW, _meta = meta(version), ...opt } = {}) {
  const h = { 'mcp-protocol-version': version, 'mcp-method': method, ...(typeof params.name === 'string' ? { 'mcp-name': params.name } : {}), ...headers };
  for (const k of Object.keys(h)) if (h[k] === null) delete h[k];
  return send({ jsonrpc: '2.0', id, method, params: { ...params, ...(_meta ? { _meta } : {}) } }, h, opt);
}
const refused = (r, status, code, text) => {
  assert.equal(r.status, status, r.text);
  assert.equal(r.json.error.code, code, r.text);
  if (text) assert.match(r.json.error.message, text);
};

// ---------- a new client ----------
test('new client: server/discover names versions, tools and the server, and may be cached', async () => {
  const r = await modern('server/discover');
  assert.equal(r.status, 200, r.text);
  const d = r.json.result;
  assert.equal(d.resultType, 'complete');
  assert.equal(d.supportedVersions[0], NEW);
  assert.ok(d.supportedVersions.includes('2025-06-18'));
  assert.ok(d.capabilities.tools);
  assert.equal(d._meta[`${META}serverInfo`].name, 'sphere-api');
  assert.ok(d._meta[`${META}serverInfo`].version);
  assert.ok(Number.isInteger(d.ttlMs) && d.ttlMs > 0);
  assert.equal(d.cacheScope, 'public');
  assert.ok(d.instructions);
});

test('new client: tools/list follows the scopes, so only that key may cache it', async () => {
  const a = (await modern('tools/list')).json.result, b = (await modern('tools/list', {}, { key: 'sph_two' })).json.result;
  assert.equal(a.resultType, 'complete');
  assert.equal(a.cacheScope, 'private');
  assert.ok(Number.isInteger(a.ttlMs) && a.ttlMs > 0);
  assert.equal(a._meta[`${META}serverInfo`].name, 'sphere-api');
  assert.ok(a.tools.some((t) => t.name === 'getStatus') && !a.tools.some((t) => t.name === 'getMusic'));
  assert.ok(b.tools.some((t) => t.name === 'getMusic'));
  assert.deepEqual((await modern('tools/list')).json.result.tools, a.tools, 'the same order every time');
  refused(await modern('tools/list', { cursor: 'x' }), 200, -32602);
});

test('new client: a tool call works without any handshake', async () => {
  const r = await modern('tools/call', { name: 'getStatus', arguments: {} }, { id: 'abc' });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.id, 'abc');
  assert.equal(r.json.result.resultType, 'complete');
  assert.equal(r.json.result.structuredContent.total, 1);
  assert.equal(JSON.parse(r.json.result.content[0].text).total, 1);
  assert.equal(r.json.result._meta[`${META}serverInfo`].name, 'sphere-api');
  assert.ok(r.headers['ratelimit-remaining']);
});

test('new client: a header that is missing or says something else than the body is 400 / -32020', async () => {
  const call = (headers) => modern('tools/call', { name: 'getStatus' }, { headers });
  refused(await call({ 'mcp-protocol-version': null }), 400, -32020, /MCP-Protocol-Version/);
  refused(await call({ 'mcp-protocol-version': '2025-06-18' }), 400, -32020, /MCP-Protocol-Version/);
  refused(await call({ 'mcp-method': null }), 400, -32020, /Mcp-Method/);
  refused(await call({ 'mcp-method': 'tools/list' }), 400, -32020, /Mcp-Method/);
  refused(await call({ 'mcp-method': 'Tools/Call' }), 400, -32020, /Mcp-Method/);
  refused(await call({ 'mcp-name': null }), 400, -32020, /Mcp-Name/);
  refused(await call({ 'mcp-name': 'getServices' }), 400, -32020, /Mcp-Name/);
  refused(await call({ 'mcp-name': '=?base64?bm9wZQ==?=' }), 400, -32020, /Mcp-Name/);
  refused(await call({ 'mcp-name': '=?base64?***?=' }), 400, -32020, /Mcp-Name/);
  const wrapped = await call({ 'mcp-name': `=?base64?${Buffer.from('getStatus').toString('base64')}?=` });
  assert.equal(wrapped.status, 200, wrapped.text);
  assert.ok(wrapped.json.result.structuredContent);
  // Raw bytes past ASCII are not allowed in the header, even when they would compare equal.
  refused(await modern('tools/call', { name: 'caf\u00e9' }), 400, -32020, /Mcp-Name/);
  refused(await modern('tools/call', { name: 'caf\u00e9' }, { headers: { 'mcp-name': `=?base64?${Buffer.from('caf\u00e9').toString('base64')}?=` } }), 200, -32602, /No tool/);
});

test('new client: an unknown version is 400 / -32022 with the versions there are', async () => {
  for (const o of [{ version: '2099-01-01' }, { version: '2099-01-01', _meta: null }, { version: '2099-01-01', headers: { 'mcp-method': null } }]) {
    const r = await modern('tools/list', {}, o);
    refused(r, 400, -32022);
    assert.equal(r.json.error.data.requested, '2099-01-01');
    assert.equal(r.json.error.data.supported[0], NEW);
    assert.equal(r.json.id, 1);
  }
});

test('new client: a request without the required _meta fields is 400 / -32602', async () => {
  refused(await modern('tools/list', {}, { _meta: null }), 400, -32602, /protocolVersion/);
  const noCaps = meta(); delete noCaps[`${META}clientCapabilities`];
  refused(await modern('tools/list', {}, { _meta: noCaps }), 400, -32602, /clientCapabilities/);
  refused(await modern('tools/list', {}, { _meta: { ...meta(), [`${META}clientCapabilities`]: [] } }), 400, -32602, /clientCapabilities/);
  refused(await modern('tools/list', {}, { _meta: { ...meta(), [`${META}protocolVersion`]: 7 } }), 400, -32602, /protocolVersion/);
  refused(await modern('tools/call', {}, {}), 400, -32602, /name/);
  const noInfo = meta(); delete noInfo[`${META}clientInfo`];
  assert.equal((await modern('tools/list', {}, { _meta: noInfo })).status, 200, 'clientInfo is optional');
  for (const id of [null, 1.5, {}, true]) refused(await modern('tools/list', {}, { id }), 400, -32600);
});

test('new client: a method that is not there is 404 / -32601, the removed ones too', async () => {
  for (const m of ['nope', 'ping', 'initialize', 'resources/list', 'subscriptions/listen', 'prompts/get', 'resources/read']) refused(await modern(m), 404, -32601);
});

// ---------- an old client ----------
test('old client: initialize, initialized, ping, list and call as before', async () => {
  for (const v of ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']) {
    const r = await send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: v, capabilities: {}, clientInfo: { name: 't', version: '1' } } });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.result.protocolVersion, v);
    assert.equal(r.json.result.serverInfo.name, 'sphere-api');
    assert.ok(r.json.result.capabilities.tools);
    assert.equal(r.headers['mcp-session-id'], undefined);
    const h = v >= '2025-06-18' ? { 'mcp-protocol-version': v } : {};
    const n = await send({ jsonrpc: '2.0', method: 'notifications/initialized' }, h);
    assert.equal(n.status, 202);
    assert.equal(n.text, '');
    assert.deepEqual((await send({ jsonrpc: '2.0', id: 2, method: 'ping' }, h)).json.result, {});
    const list = (await send({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }, h)).json.result;
    assert.deepEqual(Object.keys(list), ['tools'], 'nothing of the new revision in an old answer');
    const call = (await send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'getStatus', arguments: {} } }, h)).json.result;
    assert.deepEqual(Object.keys(call).sort(), ['content', 'structuredContent']);
    const unknown = await send({ jsonrpc: '2.0', id: 5, method: 'nope' }, h);
    assert.equal(unknown.status, 200);
    assert.equal(unknown.json.error.code, -32601);
  }
});

test('old client: initialize with a version we do not know is offered the newest old one', async () => {
  for (const v of [undefined, '2020-01-01', NEW]) {
    const r = await send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: v } }, v === NEW ? { 'mcp-protocol-version': NEW } : {});
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.result.protocolVersion, '2025-11-25');
  }
});

test('old client: its version in _meta as well is fine, two different ones are not', async () => {
  const body = { jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: meta('2025-06-18') } };
  assert.equal((await send(body, { 'mcp-protocol-version': '2025-06-18' })).status, 200);
  refused(await send(body, { 'mcp-protocol-version': '2025-03-26' }), 400, -32020);
});

// ---------- Origin, key and limits: the same for both ----------
test('Origin: none and our own pass, any other is 403 before the key is looked at', async () => {
  const body = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  assert.equal((await send(body)).status, 200);
  assert.equal((await send(body, { origin: 'https://api.test' })).status, 200);
  for (const origin of ['https://evil.example', 'null', 'http://api.test', 'https://api.test.evil.example', 'https://one.sites.test', 'https://api.test:8443', '']) {
    const r = await send(body, { origin });
    assert.equal(r.status, 403, origin);
    assert.equal(r.json.error.code, 'bad_origin');
    assert.equal((await modern('server/discover', {}, { headers: { origin } })).status, 403, origin);
    assert.equal((await send(undefined, { origin }, { method: 'OPTIONS' })).status, 403, `preflight ${origin}`);
  }
  assert.equal((await send(body, { origin: 'https://evil.example' }, { key: 'sph_wrong' })).status, 403);
  assert.equal(counters.get('badkey:addr'), undefined, 'a page of another site cannot use up the visitor\'s wrong keys');
  assert.equal((await send(undefined, {}, { method: 'OPTIONS' })).status, 204);
});

test('every method needs a key, server/discover and initialize too; GET and DELETE are 405', async () => {
  assert.equal((await modern('server/discover', {}, { key: null })).status, 401);
  assert.equal((await modern('server/discover', {}, { key: 'sph_wrong' })).status, 401);
  assert.equal((await modern('tools/list', { }, { key: null })).status, 401);
  assert.equal((await send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, {}, { key: null })).status, 401);
  for (const method of ['GET', 'DELETE']) assert.equal((await send(undefined, {}, { method })).status, 405);
});

test('refused requests count toward the key\'s limit, and over it is a 429', async () => {
  await modern('tools/list', {}, { version: '2099-01-01' });
  const key = [...counters.keys()].find((k) => k.startsWith('api:k1:all:'));
  assert.equal(counters.get(key), 1);
  // the whole of this and the next minute, so the turn of a minute cannot let a request through
  const slot = Number(key.split(':').pop());
  for (const s of [slot, slot + 1]) counters.set(`api:k1:all:${s}`, 100000);
  const r = await modern('tools/list');
  assert.equal(r.status, 429);
  assert.ok(r.headers['retry-after']);
  assert.ok(r.json.error.code > -32000, 'not a code the new revision keeps for others');
  assert.equal((await send({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).json.error.code, -32000);
});

// ---------- arguments ----------
test('bad arguments are tool errors the model can read; a malformed call is a protocol error', async () => {
  const calls = [(p) => modern('tools/call', p), (p) => send({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: p })];
  for (const call of calls) {
    for (const [args, text] of [[{}, /id is required/], [undefined, /id is required/], [null, /id is required/], [{ id: '' }, /id is required/], [{ id: null }, /id is required/],
      [{ id: { a: 1 } }, /id/], [{ id: '..' }, /id/], [{ id: '.' }, /id/],
      [{ id: '\ud800' }, /id/], [{ id: [{ toString: 1, valueOf: 1 }] }, /id/], [{ id: [['a']] }, /id/], ...(call === calls[0] ? [[{ id: 'one', nope: 1 }, /nope/], [{ constructor: 1 }, /constructor/]] : [])]) {
      const r = await call({ name: 'getService', arguments: args });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.json.result?.isError, true, r.text);
      const e = JSON.parse(r.json.result.content[0].text).error;
      assert.equal(e.code, 'bad_param');
      assert.match(e.message, text);
    }
    if (call === calls[0]) for (const args of [['a'], 'x', 5]) refused(await call({ name: 'getService', arguments: args }), 200, -32602, /arguments/);
    refused(await call({ name: 'nope', arguments: {} }), 200, -32602, /No tool/);
    refused(await call({ name: 'getMusic', arguments: {} }), 200, -32602, /No tool/);
    for (const name of [{ toString: 1, valueOf: 1 }, null, 7]) assert.equal((await call({ name, arguments: {} })).json.error.code, -32602);
    const ok = await call({ name: 'getService', arguments: { id: 'one' } });
    assert.equal(ok.json.result.structuredContent.id, 'one');
  }
});

test('old client: an empty list as arguments means none; a new client may not', async () => {
  const r = await send({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'getStatus', arguments: [] } });
  assert.equal(r.json.result.structuredContent.total, 1, r.text);
  refused(await modern('tools/call', { name: 'getStatus', arguments: [] }), 200, -32602, /arguments/);
});

test('an id that is no id is refused and not sent back; a version header sent twice is one', async () => {
  for (const id of [{ a: 1 }, [[[]]], true]) {
    const r = await send({ jsonrpc: '2.0', id, method: 'ping' });
    refused(r, 400, -32600);
    assert.ok(!('id' in r.json));
  }
  assert.ok(!('id' in (await send('{bad')).json));
  assert.equal((await send({ jsonrpc: '2.0', id: 1, method: 'ping' }, { 'mcp-protocol-version': ['2025-06-18', '2025-06-18'] })).status, 200);
});

test('a tool call counts once', async () => {
  await modern('tools/call', { name: 'getStatus' });
  await send({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'getStatus' } });
  assert.equal([...counters].filter(([k]) => k.startsWith('api:k1:all:')).reduce((n, [, v]) => n + v, 0), 2);
});

test('old client: an argument no tool has is ignored as before; a new client is told', async () => {
  for (const args of [{ random_string: 'x' }, '', 0, false, '{}', 'x', 5, true, ['a']]) {
    const r = await send({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'getStatus', arguments: args } });
    assert.ok(r.json.result && !r.json.result.isError, JSON.stringify(r.json));
  }
  assert.equal((await modern('tools/call', { name: 'getStatus', arguments: { random_string: 'x' } })).json.result.isError, true);
});

test('an id that is not finite and a version header with odd whitespace are refused', async () => {
  const r = await send('{"jsonrpc":"2.0","id":1e999,"method":"ping"}');
  refused(r, 400, -32600);
  assert.ok(!('id' in r.json));
  refused(await modern('tools/list', {}, { headers: { 'mcp-protocol-version': `${NEW}\u00a0` } }), 400, -32020, /MCP-Protocol-Version/);
});

test('every tool reaches its own endpoint, and no other through its arguments', async () => {
  // Values that are refused before anything goes out to the internet.
  const SAMPLE = { game: 'minecraft', id: '1', url: 'http://127.0.0.1/', name: 'x', type: 'NOPE' };
  const tools = (await modern('tools/list', {}, { key: 'sph_all' })).json.result.tools;
  assert.ok(tools.length >= 80);
  for (const t of tools) {
    counters.clear();
    const args = Object.fromEntries(Object.keys(t.inputSchema.properties).filter((p) => (t.inputSchema.required || []).includes(p) || p === 'type').map((p) => [p, SAMPLE[p] || 'x']));
    const r = await modern('tools/call', { name: t.name, arguments: args }, { key: 'sph_all' });
    assert.equal(r.status, 200, `${t.name}: ${r.text}`);
    assert.doesNotMatch(r.json.result.content[0].text, /No such endpoint/, t.name);
  }
  const other = await modern('tools/call', { name: 'getGame', arguments: { game: 'status' } }, { key: 'sph_all' });
  assert.equal(other.json.result.isError, true);
  assert.match(other.json.result.content[0].text, /No such endpoint/);
});

// ---------- output schemas ----------
const DOC = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20, subdomains: 20 }, dnsTypes: ['A'], games: { minecraft: {}, hytale: {} }, boards: ['playtime'] });

test('every tool publishes an outputSchema an old client can read too', () => {
  const tools = mcpTools(DOC);
  assert.ok(tools.length >= 80);
  const walk = (s, at) => {
    for (const k of ['$ref', 'allOf', 'enum', 'format', 'pattern', 'example']) assert.ok(!(k in s), `${at}: ${k}`);
    for (const [k, v] of Object.entries(s.properties || {})) walk(v, `${at}.${k}`);
    if (s.items) walk(s.items, `${at}[]`);
    if (s.additionalProperties && typeof s.additionalProperties === 'object') walk(s.additionalProperties, `${at}{}`);
  };
  for (const { def } of tools) {
    assert.equal(def.outputSchema.type, 'object', def.name);
    assert.ok(Object.keys(def.outputSchema.properties).length, def.name);
    walk(def.outputSchema, def.name);
  }
  const player = tools.find((t) => t.def.name === 'getPlayer').def.outputSchema.properties;
  assert.ok(player.uuid && player.first_seen && player.stats && player.names, 'allOf parts are merged');
});

test('outputSchema: unknown values may be null, a list of values becomes text', () => {
  const doc = { components: { schemas: { A: { type: 'object', properties: { kind: { type: 'string', enum: ['x', 'y'], description: 'Kind' }, n: { type: ['number', 'null'] } } },
    B: { allOf: [{ $ref: '#/components/schemas/A' }, { type: 'object', properties: { list: { type: 'array', items: { $ref: '#/components/schemas/A' } } } }] } } } };
  const s = outputSchema(doc, { $ref: '#/components/schemas/B' });
  assert.deepEqual(s.properties.kind, { type: ['string', 'null'], description: 'Kind. One of: x, y.' });
  assert.deepEqual(s.properties.n.type, ['number', 'null']);
  assert.deepEqual(s.properties.list.items.type, ['object', 'null']);
  assert.equal(mismatch(s, { kind: null, n: 1, list: [{ kind: 'z' }], more: true }), null);
  assert.equal(mismatch(s, { list: [{ kind: 'x' }, { n: '1' }] }), 'list[1].n');
  assert.equal(mismatch(s, { list: {} }), 'list');
  assert.equal(mismatch(s, null), '(all)');
});

test('a field of the wrong type is null for a strict client, kept in the text, and logged once by name only', async () => {
  const call = () => modern('tools/call', { name: 'listPlaylists' }, { key: 'sph_two' });
  for (let i = 0; i < 2; i++) {
    const { result } = (await call()).json;
    assert.deepEqual(result.structuredContent, { playlists: null, total: 1 });
    assert.equal(JSON.parse(result.content[0].text).playlists, 'none');
  }
  const lines = logged.filter((l) => l.includes('listPlaylists'));
  assert.equal(lines.length, 1);
  assert.match(lines[0], /playlists/);
  assert.ok(!lines[0].includes('none'));
});
