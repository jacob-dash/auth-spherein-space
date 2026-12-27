// A check the endpoint tests share: an answer must match the outputSchema its MCP tool publishes, or a
// strict client refuses the whole call. fits(path, answer) waits for the answer and gives it back.
import assert from 'node:assert/strict';
import { mcpTools, SCOPES } from '../src/api.js';
import { mismatch } from '../src/mcp.js';
import { spec } from '../src/openapi.js';

const doc = spec({ host: 'api.test', scopes: SCOPES, limits: { all: 120, web: 30, stays: 12, translate: 30, captcha: 20, subdomains: 20 }, dnsTypes: ['A'],
  games: { minecraft: {}, hytale: {} }, boards: ['playtime'] });
// Fixed paths first: /v1/{game} would match /v1/status too.
const tools = mcpTools(doc).map((t) => ({ name: t.def.name, schema: t.def.outputSchema, params: t.path.length,
  re: new RegExp(`^${t.tpl.replace('{game}', '(minecraft|hytale)').replace(/\{[^}]+\}/g, '[^/]+')}$`) })).sort((a, b) => a.params - b.params);

export async function fits(path, answer) {
  const body = await answer, pathname = path.split('?')[0], t = tools.find((x) => x.re.test(pathname));
  assert.ok(t, `no tool for ${pathname}`);
  const off = mismatch(t.schema, JSON.parse(JSON.stringify(body)));
  assert.equal(off, null, `${t.name}: the answer does not match its schema in src/openapi.js at ${off}`);
  if (process.env.FITS_LOG) process.stderr.write(`fits ${t.name}\n`);
  return body;
}
