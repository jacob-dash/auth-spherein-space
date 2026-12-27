// The protocol part of api.<domain>/mcp (src/api.js runs the tools): which revision of the Model
// Context Protocol a request speaks, whether it is well formed for it, and the tools' schemas.
//
// Two kinds of client share the endpoint, told apart per request (nothing is remembered):
//   modern  2026-07-28: no handshake. Every request carries its version and the client's capabilities in
//           params._meta, and headers that repeat the body (MCP-Protocol-Version, Mcp-Method, Mcp-Name).
//   legacy  2025-11-25 and before: `initialize` first, then requests with at most a version header.
// https://modelcontextprotocol.io/specification/2026-07-28
export const MODERN = ['2026-07-28'];
export const LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
export const VERSIONS = [...MODERN, ...LEGACY];
const META = 'io.modelcontextprotocol/';
export const SERVER_INFO = `${META}serverInfo`;

// An id an answer may carry back. The new revision asks for a whole number.
export const isId = (v) => typeof v === 'string' || Number.isFinite(v);
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

// Mcp-Name as text: plain ASCII, or =?base64?...?= around UTF-8. null: not a valid value.
function headerText(v) {
  if (!/^[\t\x20-\x7e]*$/.test(v)) return null;
  const m = /^=\?base64\?(.*)\?=$/.exec(v);
  if (!m) return v;
  const bytes = Buffer.from(m[1], 'base64');
  return bytes.toString('base64') === m[1] ? bytes.toString('utf8') : null;
}

// Reads one JSON-RPC request (it has an id): { modern: true | false }, or { status, code, message, data }
// for one that must be refused.
export function readRequest(headers, msg) {
  const meta = isObject(msg.params) && isObject(msg.params._meta) ? msg.params._meta : {};
  const asked = meta[`${META}protocolVersion`];
  // Sent twice (a proxy's doing), Node joins the values with a comma.
  const header = [...new Set(String(headers['mcp-protocol-version'] ?? '').split(',').map((v) => v.replace(/^[ \t]+|[ \t]+$/g, '')))].join(', ') || undefined;
  const mismatched = (message) => ({ status: 400, code: -32020, message });
  const invalid = (message) => ({ status: 400, code: -32602, message });
  const unsupported = (requested) => ({ status: 400, code: -32022, message: 'Unsupported protocol version.', data: { supported: VERSIONS, requested } });

  if (asked === undefined) {
    // `initialize` is how a legacy client opens, whatever version header it sends along.
    if (header === undefined || LEGACY.includes(header) || msg.method === 'initialize') return { modern: false };
    return MODERN.includes(header) ? invalid(`params._meta["${META}protocolVersion"] is required.`) : unsupported(header);
  }
  if (typeof asked !== 'string') return invalid(`params._meta["${META}protocolVersion"] must be a string.`);
  if (LEGACY.includes(asked) && (header === undefined || header === asked)) return { modern: false };

  if (header === undefined) return mismatched('The MCP-Protocol-Version header is required.');
  if (header !== asked) return mismatched('The MCP-Protocol-Version header does not match the version in params._meta.');
  if (!MODERN.includes(asked)) return unsupported(asked);
  if (typeof msg.id !== 'string' && !Number.isInteger(msg.id)) return { status: 400, code: -32600, message: 'The id must be a string or an integer.' };
  if (headers['mcp-method'] === undefined) return mismatched('The Mcp-Method header is required.');
  if (headers['mcp-method'] !== msg.method) return mismatched('The Mcp-Method header does not match the method in the body.');
  // Mcp-Name goes with two more methods (prompts/get, resources/read), which are not here: a 404 either way.
  if (msg.method === 'tools/call') {
    const { name } = msg.params, sent = headers['mcp-name'];
    if (typeof name !== 'string') return invalid('params.name is required.');
    if (sent === undefined) return mismatched('The Mcp-Name header is required.');
    if (headerText(sent) !== name) return mismatched('The Mcp-Name header does not match params.name.');
  }
  if (!isObject(meta[`${META}clientCapabilities`])) return invalid(`params._meta["${META}clientCapabilities"] is required.`);
  return { modern: true };
}

// What is wrong with a tool call's arguments, in words the model can act on, or null. The endpoint
// itself checks the values; this is what would otherwise be dropped or end up at another endpoint.
export function badArguments(tool, args) {
  // Half a surrogate pair cannot be written in a URL.
  const plain = (v) => typeof v === 'number' || typeof v === 'boolean' || (typeof v === 'string' && v.isWellFormed());
  const known = tool.def.inputSchema.properties;
  for (const [name, v] of Object.entries(args)) {
    if (!Object.hasOwn(known, name)) return `There is no parameter ${name.slice(0, 60)}. Parameters: ${Object.keys(known).join(', ') || 'none'}.`;
    if (v !== undefined && v !== null && !(Array.isArray(v) ? v : [v]).every(plain)) return `${name} must be a plain value.`;
  }
  for (const name of tool.def.inputSchema.required || []) {
    if (args[name] === undefined || args[name] === null || args[name] === '') return `${name} is required.`;
  }
  // "." and ".." would be taken as steps in the path.
  for (const name of tool.path) if (/^\.{1,2}$/.test(String(args[name]))) return `${name} is not valid.`;
  return null;
}

// The outputSchema of a tool, from an OpenAPI answer schema. A client may refuse an answer that does not
// match it, so it says what the answers keep to: names, types and descriptions, where any value may be
// null (the API's rule for "unknown"). Lists of allowed values go into the description, formats are
// left out. $ref and allOf are folded in: before 2026-07-28 the top had to be a plain object schema.
export function outputSchema(doc, schema) {
  const fold = (s, seen = []) => {
    if (s.$ref) {
      const name = s.$ref.split('/').pop();
      if (seen.includes(name)) return {};
      return fold(doc.components.schemas[name], [...seen, name]);
    }
    const out = {};
    if (s.type) out.type = [...new Set([].concat(s.type, 'null'))];
    if (s.description) out.description = s.description;
    if (s.enum) out.description = `${out.description ? `${out.description}. ` : ''}One of: ${s.enum.filter((x) => x !== null).join(', ')}.`;
    if (s.properties) out.properties = Object.fromEntries(Object.entries(s.properties).map(([k, v]) => [k, fold(v, seen)]));
    if (s.items) out.items = fold(s.items, seen);
    if (isObject(s.additionalProperties)) out.additionalProperties = fold(s.additionalProperties, seen);
    for (const part of s.allOf || []) {
      const p = fold(part, seen);
      Object.assign(out, { ...p, ...out, properties: { ...out.properties, ...p.properties } });
    }
    return out;
  };
  return { ...fold(schema), type: 'object' };
}

// Where a value does not match an outputSchema ("deals[2].price"), or null when it does. Knows the
// keywords outputSchema() writes, nothing else, so a field no schema names passes.
export function mismatch(schema, value, at = '') {
  const type = value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
  if (schema.type) {
    const types = [].concat(schema.type);
    if (!types.includes(type) && !(types.includes('integer') && Number.isInteger(value))) return at || '(all)';
  }
  if (type === 'array' && schema.items) {
    for (let i = 0; i < value.length; i++) {
      const m = mismatch(schema.items, value[i], `${at}[${i}]`);
      if (m) return m;
    }
  }
  if (type === 'object') {
    for (const [k, v] of Object.entries(value)) {
      const s = schema.properties && Object.hasOwn(schema.properties, k) ? schema.properties[k] : schema.additionalProperties;
      const m = s && v !== undefined ? mismatch(s, v, at ? `${at}.${k}` : k) : null;
      if (m) return m;
    }
  }
  return null;
}

// The value with null wherever it does not match: what a strict client can still read.
export function conform(schema, value) {
  if (mismatch(schema, value) === null) return value;
  if (Array.isArray(value) && [].concat(schema.type).includes('array')) return value.map((v) => conform(schema.items, v));
  if (isObject(value) && [].concat(schema.type).includes('object')) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => {
      const s = schema.properties && Object.hasOwn(schema.properties, k) ? schema.properties[k] : schema.additionalProperties;
      return [k, s ? conform(s, v) : v];
    }));
  }
  return null;
}
