// The OpenAPI 3.1 description of api.<domain>, served at /openapi.json and rendered by the
// reference page (public/reference.js). Written in general terms: it names no sites.
export function spec({ host, scopes, limits, dnsTypes }) {
  const ref = (n) => ({ $ref: `#/components/schemas/${n}` });
  const err = (description) => ({ description, content: { 'application/json': { schema: ref('Error') } } });
  const ok = (schema, description = 'OK') => ({ description, content: { 'application/json': { schema: ref(schema) } } });
  const common = { 401: err('No key, or the key is not valid, expired or revoked.'), 403: err('The key lacks the scope this needs.'),
    429: err('Rate limit reached (see the RateLimit-* headers).') };
  const op = (tag, summary, description, scope, schema, extra = {}) => ({
    tags: [tag], summary, description: `${description}\n\nScope: \`${scope || 'any'}\`.`,
    'x-scope': scope, responses: { 200: ok(schema), ...common, ...(extra.responses || {}) },
    ...(extra.parameters ? { parameters: extra.parameters } : {}), operationId: extra.id,
  });
  const q = (name, description, schema, required = false, example) => ({ name, in: 'query', required, description, schema, ...(example ? { example } : {}) });
  const num = (description, extra = {}) => ({ type: ['number', 'null'], description, ...extra });
  const str = (description, extra = {}) => ({ type: 'string', description, ...extra });
  const time = (description) => ({ type: ['string', 'null'], format: 'date-time', description });
  const duration = { type: 'string', pattern: '^\\d{1,4}(m|h)$' };
  const traffic = { type: 'object', properties: {
    requests: num('Requests answered'), ok: num('2xx answers'), redirects: num('3xx answers'), client_errors: num('4xx answers'),
    server_errors: num('5xx answers'), upstream_errors: num('Requests the site behind the gateway failed to answer'),
    failed: num('Requests that failed: a 5xx or an upstream error, counted once'),
    aborted: num('Requests the visitor gave up on'), websockets: num('Websocket connections'), kilobytes: num('Kilobytes sent'),
    error_rate: num('Failed requests, percent of all requests'),
    p50_ms: num('Median time to answer, ms (estimated from a histogram)'), p95_ms: num('95th percentile, ms'), p99_ms: num('99th percentile, ms') } };

  return {
    openapi: '3.1.0',
    info: {
      title: 'Sphere API', version: '1.0.0',
      description: 'Read-only stats and web tools for the self-hosted sites behind the gateway.\n\n'
        + '**Authentication.** Every `/v1` endpoint needs an API key, made in the portal under *API keys*. '
        + 'Send it as `Authorization: Bearer <key>` (or `X-API-Key: <key>`), never in the URL.\n\n'
        + `**Scopes.** ${Object.entries(scopes).map(([k, v]) => `\`${k}\`: ${v}.`).join(' ')}\n\n`
        + `**Limits.** ${limits.all} requests a minute per key, ${limits.web} of them for web tools. `
        + 'Every answer carries `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` and an `X-Request-Id`.\n\n'
        + '**Errors** are JSON: `{ "error": { "code": "...", "message": "..." } }`.',
    },
    servers: [{ url: `https://${host}` }],
    security: [{ bearer: [] }, { apiKeyHeader: [] }],
    tags: [
      { name: 'Account', description: 'The key you are using.' },
      { name: 'Health', description: 'Whether each service answers, how fast, and its uptime. Checked by the gateway every minute.' },
      { name: 'Traffic', description: 'What the gateway saw: request counts, error rates and latency, in 5-minute buckets for the last 24 hours. No paths, visitors or addresses.' },
      { name: 'Web', description: 'Fetch and read public pages. Private, loopback and reserved addresses are refused at every redirect.' },
    ],
    paths: {
      '/v1/me': { get: op('Account', 'Current key', 'The key\'s name, scopes, dates and remaining rate limit.', null, 'Me', { id: 'getMe' }) },
      '/v1/status': { get: op('Health', 'Overall status', '`up` when every service answers, `degraded` when some do, `down` when none do.', 'health', 'Status', { id: 'getStatus' }) },
      '/v1/overview': { get: op('Health', 'Overview', 'Status, average uptime and, when the key also has `traffic`, the last 24 hours of traffic in one call.', 'health', 'Overview', { id: 'getOverview' }) },
      '/v1/services': { get: op('Health', 'List services', 'Every service with its current status, response time and uptime.', 'health', 'ServiceList', { id: 'listServices' }) },
      '/v1/services/{id}': { get: op('Health', 'Get a service', 'One service with an hourly uptime history and its traffic for the last 24 hours.', 'health', 'ServiceDetail', {
        id: 'getService', parameters: [{ name: 'id', in: 'path', required: true, description: 'Service id from `/v1/services`.', schema: { type: 'string' } }],
        responses: { 404: err('No service with that id.') } }) },
      '/v1/traffic': { get: op('Traffic', 'Traffic', 'Totals, a per-service breakdown and a time series.', 'traffic', 'Traffic', {
        id: 'getTraffic', parameters: [
          q('since', 'How far back, 5m to 24h.', { ...duration, default: '1h' }, false, '1h'),
          q('step', 'Series bucket size, 5m to 24h. Defaults to 5m, 15m or 1h depending on `since`.', duration),
          q('service', 'Only this service id (also `auth`, `api`, `other`).', { type: 'string' })],
        responses: { 400: err('A parameter is not valid.') } }) },
      '/v1/web/read': { get: op('Web', 'Read a page', 'Fetches a public URL and returns its title, description, headings, readable text and links. Non-HTML text comes back as text; other types only as type and size.', 'web', 'WebRead', {
        id: 'readPage', parameters: [
          q('url', 'Full http(s) URL. Ports 80, 443, 8080, 8443.', { type: 'string', format: 'uri' }, true, 'https://example.com/'),
          q('max_chars', 'Most characters of text to return (500 to 100000).', { type: 'integer', default: 20000, minimum: 500, maximum: 100000 }),
          q('links', 'Include links.', { type: 'boolean', default: true })],
        responses: { 400: err('Not a usable URL.'), 403: err('The URL points at a private or reserved address, or the key lacks the scope.'), 502: err('The site could not be reached.'), 504: err('The site took longer than 10 seconds.') } }) },
      '/v1/web/check': { get: op('Web', 'Check a URL', 'Status, time to answer, redirect chain, TLS certificate and which security headers are set. A site that cannot be reached is `ok: false` with the reason, not an error.', 'web', 'WebCheck', {
        id: 'checkUrl', parameters: [q('url', 'Full http(s) URL.', { type: 'string', format: 'uri' }, true, 'https://example.com/')],
        responses: { 400: err('Not a usable URL.') } }) },
      '/v1/web/dns': { get: op('Web', 'DNS lookup', 'Asks public resolvers (never the local network).', 'web', 'Dns', {
        id: 'dnsLookup', parameters: [q('name', 'Domain name.', { type: 'string' }, true, 'example.com'),
          q('type', 'Record type.', { type: 'string', enum: dnsTypes, default: 'A' })],
        responses: { 400: err('Not a usable name or type.') } }) },
    },
    components: {
      securitySchemes: {
        bearer: { type: 'http', scheme: 'bearer', description: 'An API key from the portal: `sph_...`' },
        apiKeyHeader: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
      },
      schemas: {
        Error: { type: 'object', properties: { error: { type: 'object', properties: { code: str('Machine-readable code', { example: 'missing_scope' }), message: str('What went wrong') } } } },
        Me: { type: 'object', properties: {
          key: { type: 'object', properties: { id: str('Key id'), name: str('Name given in the portal'), scopes: { type: 'array', items: { type: 'string', enum: Object.keys(scopes) } },
            created_at: time('Made'), expires_at: time('Stops working (null: never)'), last_used_at: time('Last used') } },
          rate_limit: { type: 'object', properties: { limit: num('Requests a minute'), remaining: num('Left this minute'), reset_seconds: num('Seconds until the minute resets'), web_limit: num('Web tool requests a minute') } } } },
        Status: { type: 'object', properties: { status: str('Overall', { enum: ['up', 'degraded', 'down'] }), up: num('Services answering'), down: num('Services not answering'),
          total: num('Services checked'), time: time('Now'), gateway: { type: 'object', properties: { uptime_seconds: num('Seconds since the gateway started'), history_since: time('Uptime history starts here') } } } },
        Overview: { type: 'object', properties: { status: str('Overall', { enum: ['up', 'degraded', 'down'] }), up: num(''), down: num(''), total: num(''), time: time('Now'),
          uptime_24h: num('Average uptime across services, percent'), down_now: { type: 'array', items: { type: 'string' }, description: 'Ids of services not answering' },
          traffic_24h: { type: 'object', description: 'Only with the `traffic` scope', properties: { requests: num(''), error_rate: num(''), p95_ms: num(''), kilobytes: num('') } } } },
        Service: { type: 'object', properties: {
          id: str('Stable id', { example: 'home' }), name: str('Display name'), description: { type: ['string', 'null'] }, url: str('Public URL', { format: 'uri' }),
          access: str('Who can open it', { enum: ['public', 'open', 'private'] }), status: str('Now', { enum: ['up', 'down', 'unknown'] }),
          latency_ms: num('Last check, ms'), checked_at: time('Last check'), uptime_1h: num('Percent of checks answered, last hour'),
          uptime_24h: num('Percent of checks answered, last 24 hours'), avg_ms_24h: num('Average response time, last 24 hours') } },
        ServiceList: { type: 'object', properties: { services: { type: 'array', items: ref('Service') } } },
        ServiceDetail: { allOf: [ref('Service'), { type: 'object', properties: {
          history: { type: 'array', items: { type: 'object', properties: { time: time('Hour start'), checks: num(''), uptime: num('Percent'), avg_ms: num('') } } },
          traffic_24h: traffic } }] },
        TrafficTotals: traffic,
        Traffic: { type: 'object', properties: { since: time('Window start'), until: time('Window end'), complete: { type: 'boolean', description: 'False for a few seconds after a gateway restart while the log is read back' },
          totals: ref('TrafficTotals'), services: { type: 'array', items: { allOf: [{ type: 'object', properties: { id: str('Service id') } }, ref('TrafficTotals')] } },
          series: { type: 'array', items: { type: 'object', properties: { time: time('Bucket start'), requests: num(''), failed: num(''), p50_ms: num(''), p95_ms: num('') } } } } },
        Redirect: { type: 'object', properties: { url: str(''), status: num(''), ms: num('') } },
        WebRead: { type: 'object', properties: {
          url: str('Final URL after redirects'), status: num('HTTP status'), content_type: { type: ['string', 'null'] }, bytes: num('Body size read'), body_truncated: { type: 'boolean' },
          ms: num('Time to first byte of the final hop'), redirects: { type: 'array', items: ref('Redirect') }, title: { type: ['string', 'null'] }, lang: { type: ['string', 'null'] },
          description: { type: ['string', 'null'] }, canonical: { type: ['string', 'null'] }, meta: { type: 'object' }, open_graph: { type: 'object' },
          feeds: { type: 'array', items: { type: 'object', properties: { url: str(''), type: str(''), title: { type: ['string', 'null'] } } } },
          headings: { type: 'array', items: { type: 'object', properties: { level: num(''), text: str('') } } }, words: num('Words of text'),
          text: str('Readable text, one block per line'), text_truncated: { type: 'boolean' },
          links: { type: 'array', items: { type: 'object', properties: { url: str(''), text: str(''), external: { type: 'boolean' } } } } } },
        WebCheck: { type: 'object', properties: {
          url: str('Final URL'), ok: { type: 'boolean', description: 'Reached, and status below 400' }, status: num(''), ms: num(''), redirects: { type: 'array', items: ref('Redirect') },
          title: { type: ['string', 'null'] }, server: { type: ['string', 'null'] }, content_type: { type: ['string', 'null'] }, cache_control: { type: ['string', 'null'] },
          tls: { type: ['object', 'null'], properties: { protocol: str(''), issuer: str(''), subject: str(''), valid_from: time(''), valid_to: time(''), days_left: num(''), alt_names: { type: 'array', items: { type: 'string' } } } },
          security_headers: { type: 'object', properties: Object.fromEntries(['hsts', 'csp', 'x_frame_options', 'x_content_type_options', 'referrer_policy', 'permissions_policy'].map((k) => [k, { type: 'boolean' }])) },
          error: { type: 'object', description: 'Only when ok is false because the site could not be reached', properties: { code: str(''), message: str('') } } } },
        Dns: { type: 'object', properties: { name: str(''), type: str(''), answers: { type: 'array', items: {} }, ms: num(''), note: str('Why there are no answers') } },
      },
    },
  };
}
