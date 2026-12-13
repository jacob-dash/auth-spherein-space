// The OpenAPI 3.1 description of api.<domain>, served at /openapi.json and rendered by the
// reference page (public/reference.js). Written in general terms: it names no sites.
export function spec({ host, scopes, limits, dnsTypes, games = {}, boards = [] }) {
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

  // The same endpoints under each game's prefix.
  function gamePaths() {
    const game = { name: 'game', in: 'path', required: true, description: 'Which game.', schema: { type: 'string', enum: Object.keys(games) } };
    const who = { name: 'player', in: 'path', required: true, description: 'Name (current or past) or UUID.', schema: { type: 'string' }, example: 'Notch' };
    const notFound = { 404: err('No proxy has seen that player.'), 400: err('Not a name or UUID.') };
    const P = (summary, description, schema, id, extra = []) => ({ get: op('Games', summary, description, 'games', schema, { id, parameters: [game, who, ...extra], responses: notFound }) });
    return {
      '/v1/{game}': { get: op('Games', 'Game summary', 'How many players the proxies have recorded, how many chat messages, since when, and how many are online now.', 'games', 'GameSummary', { id: 'getGame', parameters: [game] }) },
      '/v1/{game}/players/{player}': P('Player', 'Everything in one call: seen, join date, online, stats and past names.', 'Player', 'getPlayer'),
      '/v1/{game}/players/{player}/seen': P('Seen', 'Whether they are online now, when a proxy first saw them (join date) and when last.', 'Seen', 'getSeen'),
      '/v1/{game}/players/{player}/stats': P('Stats', 'Playtime, joins, leaves, chat messages, deaths, kills and player kills.', 'Stats', 'getStats'),
      '/v1/{game}/players/{player}/names': P('Names', 'Every name the player has been seen with, oldest first.', 'Names', 'getNames'),
      '/v1/{game}/players/{player}/chats': P('Chats', 'Their public chat messages, newest first. Page back with `before` = the last answer\'s `next_before`.', 'Chats', 'getChats',
        [q('before', 'Only messages older than this (ISO 8601 or Unix seconds).', { type: 'string' }), q('limit', 'How many (1 to 200).', { type: 'integer', default: 50, minimum: 1, maximum: 200 })]),
      '/v1/{game}/players/{player}/deaths': P('Deaths', 'Recent death messages that start with one of their names, newest first.', 'Deaths', 'getDeaths',
        [q('limit', 'How many (1 to 100).', { type: 'integer', default: 25, minimum: 1, maximum: 100 })]),
      '/v1/{game}/uuid/{name}': { get: op('Games', 'UUID of a name', 'The UUID of whoever was last seen with this name (current names win over past ones).', 'games', 'PlayerRef', {
        id: 'getUuid', parameters: [game, { ...who, name: 'name', description: 'Player name.' }], responses: notFound }) },
      '/v1/{game}/search': { get: op('Games', 'Search names', 'Players whose current name starts with `q`, most recently seen first.', 'games', 'Search', {
        id: 'searchPlayers', parameters: [game, q('q', 'Start of a name.', { type: 'string' }, true, 'Not'), q('limit', 'How many (1 to 50).', { type: 'integer', default: 10, minimum: 1, maximum: 50 })],
        responses: { 400: err('q is not the start of a name.') } }) },
      '/v1/{game}/leaderboard': { get: op('Games', 'Leaderboard', 'Top players by one stat (playtime in seconds).', 'games', 'Leaderboard', {
        id: 'getLeaderboard', parameters: [game, q('by', 'Which stat.', { type: 'string', enum: boards, default: 'playtime' }), q('limit', 'How many (1 to 100).', { type: 'integer', default: 25, minimum: 1, maximum: 100 })],
        responses: { 400: err('A parameter is not valid.') } }) },
      '/v1/{game}/online': { get: op('Games', 'Bots online', "How each of the owner's proxy bots is doing right now: connected, in a queue (position and wait), TPS, health, and whether the owner is playing through it. Never its name, server, account, position or links.", 'games', 'GameOnline', {
        id: 'getGameOnline', parameters: [game], responses: { 503: err('The game panel is not running.'), 404: err('That game has no panel here.') } }) },
    };
  }

  // The app connectors (src/apps.js): fixed read-only views of the apps behind the gateway.
  function appPaths() {
    const limit = (def, max) => q('limit', `How many (1 to ${max}).`, { type: 'integer', default: def, minimum: 1, maximum: max });
    const search = q('q', 'Search text, 2 to 100 characters.', { type: 'string', minLength: 2, maxLength: 100 }, true);
    const down = { 503: err('The app is not running or is busy.'), 504: err('The app took too long.'), 502: err('The app could not answer.') };
    const A = (tag, summary, description, scope, schema, id, parameters, responses = {}) => ({ get: op(tag, summary, description, scope, schema,
      { id, ...(parameters ? { parameters } : {}), responses: { ...down, ...responses } }) });
    const bad = { 400: err('A parameter is not valid.') };
    return {
      '/v1/flights': A('Flights', 'Fare watch', 'The watched trip, the best verified round trip, one way and one way home (with each ticket of the itinerary), and whether the collector and its fare sources are healthy.', 'flights', 'FlightsSummary', 'getFlights'),
      '/v1/flights/deals': A('Flights', 'Deals', 'The cheapest itineraries found for one mode, plus unverified estimates.', 'flights', 'FlightDeals', 'getFlightDeals',
        [q('mode', '`rt` round trip, `ow` one way, `back` one way home.', { type: 'string', enum: ['rt', 'ow', 'back'], default: 'rt' }), limit(10, 40)], bad),
      '/v1/music': A('Media', 'Music library', 'Track, playlist and like counts, library size, and the five tracks most recently added and played.', 'media', 'MusicSummary', 'getMusic'),
      '/v1/music/tracks': A('Media', 'Tracks', 'The library, filtered and sorted.', 'media', 'MusicTracks', 'listTracks', [
        q('q', 'Only tracks whose title, artist or album contains this.', { type: 'string', maxLength: 100 }),
        q('liked', 'Only liked tracks.', { type: 'boolean', default: false }),
        q('sort', 'Order.', { type: 'string', enum: ['added', 'plays', 'played', 'title', 'artist'], default: 'added' }),
        limit(50, 500), q('offset', 'Skip this many.', { type: 'integer', default: 0, minimum: 0 })], bad),
      '/v1/music/playlists': A('Media', 'Playlists', 'Every playlist with its track count and length.', 'media', 'MusicPlaylists', 'listPlaylists'),
      '/v1/music/playlists/{id}': A('Media', 'Playlist', 'One playlist and its tracks in order.', 'media', 'MusicPlaylist', 'getPlaylist',
        [{ name: 'id', in: 'path', required: true, description: 'Playlist id.', schema: { type: 'integer' } }], { 404: err('No such playlist.') }),
      '/v1/manga/reading': A('Media', 'Reading', 'Manga being read, with progress, the newest chapter out and how many are unread.', 'media', 'MangaReading', 'getReading'),
      '/v1/manga/updates': A('Media', 'New chapters', 'Recently released chapters, newest first.', 'media', 'MangaUpdates', 'getMangaUpdates', [limit(30, 100)]),
      '/v1/manga/search': A('Media', 'Find manga', 'Search AniList. Counts toward the web limit.', 'media', 'MangaSearch', 'searchManga', [search], bad),
      '/v1/anime/watching': A('Media', 'Watching', 'Anime on the AniList list, with progress, episodes aired, how many behind and when the next one airs.', 'media', 'AnimeWatching', 'getAnimeWatching'),
      '/v1/anime/schedule': A('Media', 'Airing schedule', 'Episodes airing from 24 hours ago to `days` ahead, soonest first; `on_list` marks shows being watched.', 'media', 'AnimeSchedule', 'getAnimeSchedule', [
        q('days', 'Days ahead (1 to 7).', { type: 'integer', default: 7, minimum: 1, maximum: 7 }), q('watching', 'Only shows on the watching list.', { type: 'boolean', default: false })], bad),
      '/v1/anime/stats': A('Media', 'Watch stats', 'Totals, the last weeks and the most recent list changes.', 'media', 'AnimeStats', 'getAnimeStats'),
      '/v1/west/continue': A('Media', 'Continue watching', 'Shows and films in progress, with the next episode and how many new ones are out.', 'media', 'WestContinue', 'getContinue'),
      '/v1/west/library': A('Media', 'Watch list and history', 'The watch list and what has been watched.', 'media', 'WestLibrary', 'getWestLibrary'),
      '/v1/west/calendar': A('Media', 'Episode calendar', 'Upcoming and recent episodes of followed shows.', 'media', 'WestCalendar', 'getCalendar'),
      '/v1/west/search': A('Media', 'Find films and shows', 'Search the catalog. Counts toward the web limit.', 'media', 'WestSearch', 'searchWest', [search], bad),
      '/v1/stays/hotels': A('Stays', 'Hotel prices', "Google Hotels' first page for a place and dates (about 20 places), cheapest stay first; totals include taxes and fees. Takes a few seconds and is limited to " + limits.stays + ' hotel and car searches an hour per key. The same search within 20 minutes comes back at once from the app.', 'stays', 'Hotels', 'searchHotels', [
        q('place', 'City, neighbourhood, address or airport code.', { type: 'string', minLength: 2, maxLength: 80 }, true, 'Lisbon'),
        q('checkin', 'YYYY-MM-DD, today or later.', { type: 'string', format: 'date' }, true), q('checkout', 'YYYY-MM-DD, 1 to 30 nights later.', { type: 'string', format: 'date' }, true),
        q('adults', 'Guests (1 to 6).', { type: 'integer', default: 2, minimum: 1, maximum: 6 })], { ...bad, 502: err('Google Hotels gave no results this time.') }),
      '/v1/stays/cars': A('Stays', 'Rental car prices', "Kayak's car search at the place's main airport, cheapest total first, before insurance and extras. Takes up to a minute (a browser runs the search) and is limited to " + limits.stays + ' hotel and car searches an hour per key.', 'stays', 'Cars', 'searchCars', [
        q('place', 'Airport code or city.', { type: 'string', minLength: 2, maxLength: 80 }, true, 'LIS'),
        q('pickup', 'YYYY-MM-DD, today or later.', { type: 'string', format: 'date' }, true), q('dropoff', 'YYYY-MM-DD, up to 60 days later.', { type: 'string', format: 'date' }, true),
        q('pickup_hour', 'Whole hour, 0 to 23 (default 12).', { type: 'integer', minimum: 0, maximum: 23 }), q('dropoff_hour', 'Whole hour, 0 to 23 (default: the pick-up hour).', { type: 'integer', minimum: 0, maximum: 23 })],
        { ...bad, 502: err('Kayak gave no results this time.') }),
      '/v1/news/events': A('News', 'Live events', 'Events on the news map, filtered and sorted. Each has a severity (1 to 5), a place and a link to the event on the map.', 'news', 'NewsEvents', 'listNewsEvents', [
        q('hours', 'Updated within this many hours (1 to 720; the map keeps a few days live).', { type: 'integer', default: 24, minimum: 1, maximum: 720 }),
        q('category', 'Only this category (see `categories` in the answer).', { type: 'string' }, false, 'conflict'),
        q('country', 'Only this two-letter country code.', { type: 'string', pattern: '^[A-Za-z]{2}$' }, false, 'US'),
        q('min_severity', 'At least this severity (1 to 5).', { type: 'integer', default: 1, minimum: 1, maximum: 5 }),
        q('q', 'Only events whose headline, summary or place contains this.', { type: 'string', maxLength: 100 }),
        q('sort', 'Order.', { type: 'string', enum: ['recent', 'severity'], default: 'recent' }), limit(50, 200), q('offset', 'Skip this many.', { type: 'integer', default: 0, minimum: 0 })], bad),
      '/v1/news/events/{id}': A('News', 'One event', 'An event in full: every source (with English titles where translated) and every update. Looked up in the archive when it is no longer live (`archived`).', 'news', 'NewsEventDetail', 'getNewsEvent',
        [{ name: 'id', in: 'path', required: true, description: 'Event id from a list.', schema: { type: 'string' }, example: 'ev_26f409b75710' }], { 404: err('No event with that id.') }),
      '/v1/news/archive': A('News', 'Archive', 'Past events (older than the live window). Give words, a date range, or both.', 'news', 'NewsArchive', 'searchNewsArchive', [
        q('q', 'Words to find (up to 200 characters).', { type: 'string', maxLength: 200 }), q('from', 'First day, YYYY-MM-DD.', { type: 'string', format: 'date' }),
        q('to', 'Last day, YYYY-MM-DD.', { type: 'string', format: 'date' }), limit(50, 200)], bad),
      '/v1/news/brief': A('News', 'Morning brief', "The day's brief: one opening sentence, then one bullet per story (Markdown, no links).", 'news', 'NewsBrief', 'getNewsBrief'),
      '/v1/news/status': A('News', 'News pipeline', "Sources polled and failing, triage, today's model calls and spend against the daily caps.", 'news', 'NewsStatus', 'getNewsStatus'),
      '/v1/threads': A('Threads', 'Tracked threads', 'Forum threads being relayed to Discord, with their state and how many posts were relayed.', 'threads', 'Threads', 'listThreads'),
      '/v1/threads/find': A('Threads', 'Find threads', 'Live threads on a board matching some words. Counts toward the web limit.', 'threads', 'ThreadFind', 'findThreads', [
        q('board', 'Board name.', { type: 'string', pattern: '^/?[a-z0-9]{1,6}/?$' }, true, 'a'), search], bad),
      '/v1/vpn': A('VPN', 'VPN status', 'Health, the current default exit, each exit\'s last test (country, latency, speed), processes and traffic totals. Never connection links, keys or addresses.', 'vpn', 'Vpn', 'getVpn'),
      '/v1/status/apps': A('Health', 'Status page', 'The status page\'s view: groups of apps, each with its worst member\'s status, and every app\'s status, response time and detail.', 'health', 'StatusApps', 'getStatusApps'),
      '/v1/status/history': A('Health', 'Status history', 'The last 24 hours of the status page\'s checks in 5-minute buckets.', 'health', 'StatusHistory', 'getStatusHistory',
        [q('id', 'Only this app id (from /v1/status/apps).', { type: 'string' })], { 404: err('No app with that id.') }),
      '/v1/metrics/now': A('Metrics', 'Resources now', 'CPU (percent of the whole PC) and memory of every app, and the PC as a whole.', 'metrics', 'MetricsNow', 'getMetricsNow'),
      '/v1/metrics/history': A('Metrics', 'Resource history', 'CPU and memory over time. 1-minute rows are kept 48 hours, 15-minute rows 90 days.', 'metrics', 'MetricsHistory', 'getMetricsHistory', [
        q('since', 'How far back, 5m to 7d.', { type: 'string', pattern: '^\\d{1,3}(m|h|d)$', default: '24h' }, false, '24h'),
        q('step_minutes', 'Row size in minutes; never finer than 1 (up to 6h), 5 (up to 48h) or 60.', { type: 'integer', minimum: 1, maximum: 1440 }),
        q('ids', 'Comma list of app ids (default: all).', { type: 'string' }, false, 'manga,music')], bad),
    };
  }

  return {
    openapi: '3.1.0',
    info: {
      title: 'Sphere API', version: '1.2.0',
      description: 'Read-only stats, web tools, game player data and app views (fares, hotel and car prices, news, media, VPN, resources, game bots, tracked threads) for the self-hosted sites behind the gateway.\n\n'
        + '**Authentication.** Every `/v1` endpoint needs an API key, made in the portal under *API keys*. '
        + 'Send it as `Authorization: Bearer <key>` (or `X-API-Key: <key>`), never in the URL.\n\n'
        + `**Scopes.** ${Object.entries(scopes).map(([k, v]) => `\`${k}\`: ${v}.`).join(' ')}\n\n`
        + `**Limits.** ${limits.all} requests a minute per key, ${limits.web} of them for web tools, and ${limits.stays} hotel and car searches an hour. `
        + 'Every answer carries `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` and an `X-Request-Id`.\n\n'
        + '**Errors** are JSON: `{ "error": { "code": "...", "message": "..." } }`.\n\n'
        + '**Format.** Compact JSON (add `?pretty=1` to indent). Names are snake_case; times are ISO 8601 UTC ending in `_at` (or `time` for "as of"); units are in the name (`_seconds`, `_ms`, `_mb`, `_bytes`, `_kbps`, `_percent`); unknown values are `null`; lists that can be cut carry `total`.\n\n'
        + '**Freshness.** Answers are read from the apps on each call. Calls that arrive within 5 seconds of each other share one read; searches are kept a minute, service health checks 30 seconds and game leaderboards a minute. An app that cannot answer is an error, never an older answer. Every answer has an `ETag`: send it back as `If-None-Match` and an unchanged answer comes back as an empty `304` (it still counts toward the limit).\n\n'
        + '**MCP.** `POST /mcp` with the same key is a Model Context Protocol server (Streamable HTTP, JSON answers): every endpoint here is a read-only tool named by its operationId, and a key sees only the tools its scopes allow.',
    },
    servers: [{ url: `https://${host}` }],
    security: [{ bearer: [] }, { apiKeyHeader: [] }],
    tags: [
      { name: 'Account', description: 'The key you are using, and one answer with the headline of everything it may read.' },
      { name: 'Health', description: 'Whether each service answers, how fast, and its uptime. Checked by the gateway every minute.' },
      { name: 'Traffic', description: 'What the gateway saw: request counts, error rates and latency, in 5-minute buckets for the last 24 hours. No paths, visitors or addresses.' },
      { name: 'Web', description: 'Fetch and read public pages. Private, loopback and reserved addresses are refused at every redirect.' },
      { name: 'Games', description: `Player data recorded by the game proxies, per game (${Object.keys(games).map((g) => `\`${g}\``).join(', ')}). `
        + 'A player is a name (current or past) or a UUID, with or without dashes. A player seen on several servers is one player here: counts are summed, `first_seen` (their join date) is the earliest sighting, `last_seen` the latest. '
        + 'Answers never say which server or proxy saw a player, and nothing here controls a proxy or a server.' },
      { name: 'Flights', description: 'The fare watcher: what it watches and the best fares it has verified.' },
      { name: 'Stays', description: 'Hotel and rental car prices, searched when asked. Slow, and limited per hour.' },
      { name: 'News', description: 'The live news map: events, the archive, the morning brief and how the pipeline is doing.' },
      { name: 'Threads', description: 'Forum threads relayed to Discord. Read only: nothing here starts or stops a relay.' },
      { name: 'Media', description: 'The music library, manga and anime lists, and the film and TV watch list. Read only: nothing here plays, downloads or marks anything.' },
      { name: 'VPN', description: 'Health and totals only. Nothing here changes an exit or reveals how to connect.' },
      { name: 'Metrics', description: 'CPU and memory per app, sampled every 15 seconds.' },
      { name: 'Security', description: 'Sign-in activity at the gateway: your own attempts, those of the people you added, and those that named no account. No addresses, account names or ids.' },
    ],
    paths: {
      ...gamePaths(),
      ...appPaths(),
      '/v1/me': { get: op('Account', 'Current key', 'The key\'s name, scopes, dates, call counts per endpoint and remaining rate limit.', null, 'Me', { id: 'getMe' }) },
      '/v1/summary': { get: op('Account', 'Summary', 'The headline of every part this key may read, asked at once: status, best fares, music, unread manga, anime behind and next airing, West, news, VPN, resources, game bots and tracked threads. A part that fails or takes over 8 seconds is `null` and listed under `unavailable`; the rest still answer.', null, 'Summary', {
        id: 'getSummary', parameters: [q('only', 'Comma list of parts (status, flights, music, manga, anime, west, news, vpn, metrics, games, threads, security).', { type: 'string' }, false, 'status,flights')],
        responses: { 400: err('only names an unknown part.') } }) },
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
      '/v1/traffic/errors': { get: op('Traffic', 'Failed requests', "The latest failed requests (a 5xx, or the site behind the gateway did not answer), newest first. Each has its request id, to look it up in the gateway's log. No paths, visitors or addresses.", 'traffic', 'RecentRequests', {
        id: 'getTrafficErrors', parameters: [q('since', 'How far back, 5m to 24h.', { ...duration, default: '24h' }), q('service', 'Only this service id (also `auth`, `api`, `other`).', { type: 'string' }),
          q('limit', 'How many (1 to 200).', { type: 'integer', default: 50, minimum: 1, maximum: 200 })], responses: { 400: err('A parameter is not valid.') } }) },
      '/v1/traffic/slow': { get: op('Traffic', 'Slow requests', 'The slowest requests (at least a second; websockets left out), slowest first.', 'traffic', 'RecentRequests', {
        id: 'getTrafficSlow', parameters: [q('since', 'How far back, 5m to 24h.', { ...duration, default: '24h' }), q('service', 'Only this service id.', { type: 'string' }),
          q('min_ms', 'At least this slow, ms (1000 to 600000).', { type: 'integer', default: 1000, minimum: 1000, maximum: 600000 }),
          q('limit', 'How many (1 to 200).', { type: 'integer', default: 50, minimum: 1, maximum: 200 })], responses: { 400: err('A parameter is not valid.') } }) },
      '/v1/web/read': { get: op('Web', 'Read a page', 'Fetches a public URL and returns its title, description, headings, readable text and links. Non-HTML text comes back as text; other types only as type and size.', 'web', 'WebRead', {
        id: 'readPage', parameters: [
          q('url', 'Full http(s) URL. Ports 80, 443, 8080, 8443.', { type: 'string', format: 'uri' }, true, 'https://example.com/'),
          q('max_chars', 'Most characters of text to return (500 to 100000).', { type: 'integer', default: 20000, minimum: 500, maximum: 100000 }),
          q('links', 'Include links.', { type: 'boolean', default: true })],
        responses: { 400: err('Not a usable URL.'), 403: err('The URL points at a private or reserved address, or the key lacks the scope.'), 502: err('The site could not be reached.'), 504: err('The site took longer than 10 seconds.') } }) },
      '/v1/web/check': { get: op('Web', 'Check a URL', 'Status, time to answer, redirect chain, TLS certificate and which security headers are set. A site that cannot be reached is `ok: false` with the reason, not an error.', 'web', 'WebCheck', {
        id: 'checkUrl', parameters: [q('url', 'Full http(s) URL.', { type: 'string', format: 'uri' }, true, 'https://example.com/')],
        responses: { 400: err('Not a usable URL.') } }) },
      '/v1/security/signins': { get: op('Security', 'Sign-in activity', 'Sign-in attempts at the gateway, newest first, with counts for the whole window. `account` is `owner`, `member` or null (no known account was named).', 'security', 'SignIns', {
        id: 'getSignIns', parameters: [q('since', 'How far back, 5m to 90d.', { type: 'string', pattern: '^\\d{1,4}(m|h|d)$', default: '24h' }, false, '7d'),
          q('outcome', 'Only these.', { type: 'string', enum: ['success', 'failure', 'blocked', 'pending'] }),
          q('limit', 'How many (1 to 200).', { type: 'integer', default: 50, minimum: 1, maximum: 200 })], responses: { 400: err('A parameter is not valid.') } }) },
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
            created_at: time('Made'), expires_at: time('Stops working (null: never)'), last_used_at: time('Last used'),
            calls: num('Calls made with this key'), calls_by_endpoint: { type: 'object', additionalProperties: { type: 'integer' }, description: 'Calls per endpoint template' } } },
          rate_limit: { type: 'object', properties: { limit: num('Requests a minute'), remaining: num('Left this minute'), reset_seconds: num('Seconds until the minute resets'), web_limit: num('Web tool requests a minute'), stays_limit_per_hour: num('Hotel and car searches an hour') } } } },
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
        PlayerRef: { type: 'object', properties: { uuid: str('UUID', { example: '069a79f4-44e9-4726-a5be-fca90e38aaf5' }), name: str('Current name', { example: 'Notch' }) } },
        Seen: { allOf: [ref('PlayerRef'), { type: 'object', properties: { online: { type: 'boolean', description: 'On a server a proxy is watching right now' },
          first_seen: time('Join date: when a proxy first saw them'), last_seen: time('When a proxy last saw them (now, while online)') } }] },
        StatCounts: { type: 'object', properties: { playtime_seconds: num('Time online, seconds'), joins: num(''), leaves: num(''), chats: num('Chat messages'),
          deaths: num(''), kills: num('Kills of any kind'), player_kills: num('Kills of players') } },
        Stats: { allOf: [ref('PlayerRef'), { type: 'object', properties: { first_seen: time('Join date'), last_seen: time('') } }, ref('StatCounts')] },
        NameEntry: { type: 'object', properties: { name: str(''), first_seen: time('First seen with this name'), last_seen: time('Last seen with this name') } },
        Names: { allOf: [ref('PlayerRef'), { type: 'object', properties: { names: { type: 'array', items: ref('NameEntry') } } }] },
        Player: { allOf: [ref('Seen'), { type: 'object', properties: { stats: ref('StatCounts'), names: { type: 'array', items: ref('NameEntry') } } }] },
        Chats: { allOf: [ref('PlayerRef'), { type: 'object', properties: { chats: { type: 'array', items: { type: 'object', properties: { time: time(''), text: str('') } } },
          next_before: time('Pass as before for the next page (null: no more)') } }] },
        Deaths: { allOf: [ref('PlayerRef'), { type: 'object', properties: { deaths: { type: 'array', items: { type: 'object', properties: { time: time(''), message: str('', { example: 'Notch was slain by a Zombie' }) } } } } }] },
        Search: { type: 'object', properties: { query: str(''), players: { type: 'array', items: { allOf: [ref('PlayerRef'), { type: 'object', properties: { last_seen: time('') } }] } } } },
        Leaderboard: { type: 'object', properties: { by: str('', { enum: boards }), players: { type: 'array', items: { type: 'object', properties: {
          rank: num(''), uuid: str(''), name: str(''), value: num('The stat (seconds for playtime)'), last_seen: time('') } } } } },
        GameSummary: { type: 'object', properties: { game: str('', { enum: Object.keys(games) }), name: str(''), players: num('Players recorded'), chat_messages: num('Chat messages kept'),
          tracking_since: time('Earliest record'), last_activity: time('Latest record'), online_now: num('Players online now') } },
        Fare: { type: ['object', 'null'], properties: { price: num('Total'), single_ticket_price: num('Cheapest single-ticket alternative'), route: str('Airports in order'),
          tickets: num('Separate tickets'), leave: str('Local departure'), arrive: str('Local arrival'), come_back: { type: ['string', 'null'] }, home: { type: ['string', 'null'] },
          stay_days: num(''), verified_at: time('Last confirmed'), separate_journeys: { type: 'boolean' },
          legs: { type: 'array', items: { type: 'object', properties: { from: str(''), to: str(''), price: num(''), kind: str('ow, rt or road'), source: str(''),
            link: { type: ['string', 'null'], description: 'Google Flights search, when there is one' } } } } } },
        FlightWatch: { type: ['object', 'null'], properties: { origin: str('IATA'), destination: str('IATA'), start: str('First date'), end: str('Last date'), stay_min_days: num(''), stay_max_days: num('') } },
        FlightsSummary: { type: 'object', properties: { watch: ref('FlightWatch'), updated_at: time(''),
          best: { type: 'object', properties: { round_trip: ref('Fare'), one_way: ref('Fare'), one_way_home: ref('Fare') } },
          collector: { type: 'object', properties: { ok: { type: 'boolean' }, phase: str(''), queued: num(''), last_answer_at: time(''), last_verify_at: time(''), running_since: time(''), fetched: num(''), healthy: { type: 'boolean' } } },
          sources: { type: 'object', additionalProperties: { type: 'object', properties: { enabled: { type: 'boolean' }, requests: num(''), errors: num(''), last_ok_at: time(''), failing: { type: 'boolean' } } } } } },
        FlightDeals: { type: 'object', properties: { mode: str('', { enum: ['round_trip', 'one_way', 'one_way_home'] }), watch: ref('FlightWatch'), updated_at: time(''),
          total: num('Deals found'), deals: { type: 'array', items: ref('Fare') }, estimates_total: num('Estimates found'),
          estimates: { type: 'array', items: { type: 'object', properties: { route: str(''), depart: str(''), return: { type: ['string', 'null'] }, estimate: num('Estimated price'),
            price: num('Verified price, if any'), verdict: { type: ['string', 'null'] } } } } } },
        Track: { type: 'object', properties: { id: num(''), title: str(''), artist: str(''), album: { type: ['string', 'null'] }, album_artist: { type: ['string', 'null'] }, track_no: num(''), year: num(''),
          duration_seconds: num(''), codec: { type: ['string', 'null'] }, bitrate_kbps: num(''), liked: { type: 'boolean' }, plays: num(''), last_played_at: time(''), added_at: time('') } },
        Playlist: { type: 'object', properties: { id: num(''), name: str(''), description: { type: ['string', 'null'] }, track_count: num(''), duration_seconds: num(''), created_at: time(''), updated_at: time('') } },
        MusicSummary: { type: 'object', properties: { track_count: num(''), playlist_count: num(''), liked_count: num(''), total_seconds: num(''), library_mb: num(''), downloads_running: num(''),
          recently_added: { type: 'array', items: ref('Track') }, recently_played: { type: 'array', items: ref('Track') } } },
        MusicTracks: { type: 'object', properties: { total: num('Matching tracks'), offset: num(''), tracks: { type: 'array', items: ref('Track') } } },
        MusicPlaylists: { type: 'object', properties: { playlists: { type: 'array', items: ref('Playlist') } } },
        MusicPlaylist: { allOf: [ref('Playlist'), { type: 'object', properties: { tracks: { type: 'array', items: ref('Track') } } }] },
        Media: { type: 'object', properties: { id: num('AniList id'), title: str(''), english: { type: ['string', 'null'] }, format: { type: ['string', 'null'] },
          status: { type: ['string', 'null'], description: 'RELEASING, FINISHED, ...' }, year: num(''), score: num('0 to 100'), genres: { type: 'array', items: { type: 'string' } },
          adult: { type: 'boolean' }, cover: { type: ['string', 'null'] }, url: { type: ['string', 'null'] } } },
        Manga: { allOf: [ref('Media'), { type: 'object', properties: { chapters: num('') } }] },
        Anime: { allOf: [ref('Media'), { type: 'object', properties: { episodes: num(''), episode_minutes: num('') } }] },
        AnimeWatching: { type: 'object', properties: { connected: { type: 'boolean', description: 'The AniList account is linked' }, behind_total: num('Aired episodes not yet watched'),
          entries: { type: 'array', items: { allOf: [ref('Anime'), { type: 'object', properties: { progress: num('Episodes watched'), list_status: { type: ['string', 'null'] },
            aired_episodes: num(''), behind: num(''), next_episode: num(''), next_airs_at: time(''), updated_at: time('') } }] } } } },
        AnimeSchedule: { type: 'object', properties: { time: time('Schedule fetched'), total: num(''), items: { type: 'array', items: { allOf: [ref('Anime'),
          { type: 'object', properties: { episode: num(''), airs_at: time(''), on_list: { type: 'boolean' } } }] } } } },
        AnimeStats: { type: 'object', properties: { time: time(''), totals: { type: 'object', properties: { titles: num(''), episodes: num(''), minutes: num(''), mean_score: num('') } },
          weeks: { type: 'array', items: { type: 'object', properties: { start_at: time(''), episodes: num(''), minutes: num('') } } },
          recent: { type: 'array', items: { type: 'object', properties: { at: time(''), id: num(''), title: str(''), action: { type: ['string', 'null'] }, progress: { type: ['string', 'null'] }, episodes: num('') } } } } },
        Summary: { type: 'object', description: 'Only the parts the key may read appear.', properties: { time: time('Now'),
          status: { type: ['object', 'null'] }, flights: { type: ['object', 'null'] }, music: { type: ['object', 'null'] }, manga: { type: ['object', 'null'] }, anime: { type: ['object', 'null'] },
          west: { type: ['object', 'null'] }, news: { type: ['object', 'null'] }, vpn: { type: ['object', 'null'] }, metrics: { type: ['object', 'null'] },
          games: { type: ['object', 'null'] }, threads: { type: ['object', 'null'] },
          security: { type: ['object', 'null'], description: 'failed_24h, blocked_24h, new_addresses_24h, last_sign_in_at, last_failure_at' },
          unavailable: { type: 'object', additionalProperties: { type: 'object', properties: { code: str(''), message: str('') } }, description: 'Parts that could not answer, with why' } } },
        MangaReading: { type: 'object', properties: { connected: { type: 'boolean', description: 'The AniList account is linked' }, unread_total: num(''),
          entries: { type: 'array', items: { allOf: [ref('Manga'), { type: 'object', properties: { progress: num('Chapters read'), list_status: { type: ['string', 'null'] },
            latest_chapter: num(''), latest_at: time(''), unread: num(''), updated_at: time('') } }] } } } },
        MangaUpdates: { type: 'object', properties: { total: num(''), items: { type: 'array', items: { allOf: [ref('Manga'), { type: 'object', properties: { chapter: num(''), released_at: time('') } }] } } } },
        MangaSearch: { type: 'object', properties: { query: str(''), results: { type: 'array', items: ref('Manga') } } },
        WestCard: { type: 'object', properties: { id: str('IMDb id'), type: str('', { enum: ['movie', 'series'] }), name: str(''), year: num('First year'), rating: num(''),
          genres: { type: 'array', items: { type: 'string' } }, poster: { type: ['string', 'null'] }, description: { type: ['string', 'null'] } } },
        WestContinue: { type: 'object', properties: { items: { type: 'array', items: { type: 'object', properties: { id: str(''), type: str(''), name: str(''), poster: { type: ['string', 'null'] },
          season: num(''), episode: num(''), episode_name: { type: ['string', 'null'] }, new_episodes: num(''), fresh: { type: 'boolean' }, watched_at: time('') } } } } },
        WestLibrary: { type: 'object', properties: { watch_list: { type: 'array', items: { type: 'object' } }, history: { type: 'array', items: { type: 'object' } } } },
        WestCalendar: { type: 'object', properties: { items: { type: 'array', items: { type: 'object', properties: { id: str(''), name: str(''), poster: { type: ['string', 'null'] },
          season: num(''), episode: num(''), episode_name: { type: ['string', 'null'] }, airs_at: time(''), seen: { type: 'boolean' } } } } } },
        WestSearch: { type: 'object', properties: { query: str(''), movies: { type: 'array', items: ref('WestCard') }, series: { type: 'array', items: ref('WestCard') } } },
        VpnExit: { type: ['object', 'null'], properties: { ok: { type: 'boolean' }, tested_at: time(''), country: { type: ['string', 'null'] }, colo: { type: ['string', 'null'] },
          warp: { type: ['boolean', 'null'] }, tor: { type: ['boolean', 'null'] }, latency_ms: num(''), mbps: num(''), grade: { type: ['string', 'null'] } } },
        Vpn: { type: 'object', properties: { time: time(''), exit: { type: ['string', 'null'], description: 'Default exit: warp, tor or direct' }, testing: { type: 'boolean' }, tor_over_warp: { type: ['boolean', 'null'] },
          health: { type: 'object', properties: { ok: { type: 'boolean' }, sing_box: { type: 'boolean' }, tor: { type: 'boolean' }, tor_bootstrap_percent: num(''), warp: { type: ['boolean', 'null'] }, remote: { type: ['boolean', 'null'] } } },
          processes: { type: 'object', additionalProperties: { type: 'object', properties: { running: { type: 'boolean' }, running_since: time(''), restarts: num(''), last_exit_code: num('') } } },
          exits: { type: 'object', properties: { warp: ref('VpnExit'), tor: ref('VpnExit'), remote: ref('VpnExit'), direct: { type: ['object', 'null'] } } },
          traffic: { type: 'object', properties: { up_bytes: num('Since sing-box started'), down_bytes: num(''), open_connections: num(''), connections_by_exit: { type: ['object', 'null'] }, remote_profiles_in_use: num('') } } } },
        StatusApp: { type: 'object', properties: { id: str(''), name: str(''), status: str('', { enum: ['up', 'degraded', 'down', 'unknown'] }), latency_ms: num(''), detail: { type: ['string', 'null'] } } },
        StatusApps: { type: 'object', properties: { time: time(''), check_seconds: num(''), groups: { type: 'array', items: { type: 'object', properties: { id: str(''), name: str(''),
          status: str('Worst member'), apps: { type: 'array', items: ref('StatusApp') } } } } } },
        StatusHistory: { type: 'object', properties: { bucket_seconds: num(''), window_seconds: num(''), apps: { type: 'object', additionalProperties: { type: 'array', items: { type: 'object', properties: {
          time: time('Bucket start'), up: num('Checks up'), degraded: num(''), down: num(''), avg_ms: num(''), max_ms: num('') } } } } } },
        MetricsNow: { type: 'object', properties: { time: time(''), cpus: num('Logical CPUs'), pc: { type: ['object', 'null'], properties: { cpu_percent: num(''), memory_used_mb: num(''), memory_total_mb: num('') } },
          apps: { type: 'array', items: { type: 'object', properties: { id: str(''), cpu_percent: num('Percent of the whole PC'), private_mb: num(''), working_set_mb: num(''), processes: num('') } } } } },
        MetricsHistory: { type: 'object', properties: { since: time(''), step_minutes: num(''), cpus: num(''), pc: { type: 'array', items: { type: 'object' } },
          apps: { type: 'object', additionalProperties: { type: 'array', items: { type: 'object', properties: { time: time(''), cpu_percent: num(''), cpu_max_percent: num(''), private_mb: num(''), working_set_mb: num('') } } } } } },
        GameBot: { type: 'object', properties: { id: str('Opaque id, stable while the bot exists'), process: { type: ['string', 'null'], description: 'running, stopped, crashed, ...' },
          reachable: { type: 'boolean' }, state: { type: ['string', 'null'], description: 'online, queue, connecting, reconnecting, disconnected' },
          connected_since: time(''), status_at: time('Last status from the bot'), restarts: num(''), tps: num('Server ticks a second'), health: num(''),
          controlled: { type: 'boolean', description: 'The owner is playing through it' }, ping_ms: num('Minecraft'), spectators: num('Minecraft'),
          queue: { type: ['object', 'null'], description: 'Minecraft, while queued', properties: { position: num(''), eta_seconds: num(''), priority: { type: 'boolean' } } },
          players_online: num('Hytale: players on its server') } },
        GameOnline: { type: 'object', properties: { game: str(''), time: time('Now'), total: num('Bots'), online: num(''), queued: num(''), bots: { type: 'array', items: ref('GameBot') } } },
        Hotel: { type: 'object', properties: { name: str(''), kind: { type: ['string', 'null'] }, stars: num(''), rating: num('Out of 5'), reviews: num(''), nightly: num(''), total: num('Whole stay with taxes and fees'),
          before_tax: num(''), deal: { type: ['string', 'null'] }, address: { type: ['string', 'null'] }, lat: num(''), lon: num(''), link: { type: ['string', 'null'] } } },
        Hotels: { type: 'object', properties: { place: str(''), checkin: str(''), checkout: str(''), nights: num(''), adults: num(''), currency: str(''), source: str(''),
          searched_at: time('When the app searched (the same search is kept 20 minutes)'), link: { type: ['string', 'null'] }, total: num(''), hotels: { type: 'array', items: ref('Hotel') } } },
        Car: { type: 'object', properties: { car: { type: ['string', 'null'] }, class: { type: ['string', 'null'] }, seats: num(''), bags: num(''), automatic: { type: ['boolean', 'null'] },
          agency: { type: ['string', 'null'] }, site: { type: ['string', 'null'] }, total: num('Whole rental'), per_day: num(''), free_cancellation: { type: 'boolean' }, pay_at_pickup: { type: 'boolean' },
          mileage: { type: ['string', 'null'] }, pickup_location: { type: ['string', 'null'], description: 'Desk location' }, score: num('') } },
        Cars: { type: 'object', properties: { place: str(''), airport: str('IATA'), pickup: str(''), dropoff: str(''), pickup_hour: num(''), dropoff_hour: num(''), days: num(''), currency: str(''), source: str(''),
          searched_at: time(''), complete: { type: 'boolean', description: 'The source finished searching' }, link: { type: ['string', 'null'] }, offers_total: num('Offers the source found'),
          classes: { type: 'array', items: { type: 'object', properties: { class: str(''), from: num('Cheapest'), count: num('') } } }, total: num(''), cars: { type: 'array', items: ref('Car') } } },
        NewsEvent: { type: 'object', properties: { id: str(''), headline: str(''), summary: { type: ['string', 'null'] }, category: { type: ['string', 'null'] }, severity: num('1 to 5'), score: num('0 to 100'),
          status: { type: ['string', 'null'] }, place: { type: ['string', 'null'] }, country: { type: ['string', 'null'], description: 'Two-letter code' }, precision: { type: ['string', 'null'] },
          lat: num(''), lon: num(''), source_count: num(''), trust: num('Best source trust'), first_seen_at: time(''), last_update_at: time(''), url: { type: ['string', 'null'], description: 'The event on the map' } } },
        NewsEvents: { type: 'object', properties: { time: time(''), hours: num(''), categories: { type: 'array', items: { type: 'string' } }, total: num('Matching events'), offset: num(''), events: { type: 'array', items: ref('NewsEvent') } } },
        NewsEventDetail: { allOf: [ref('NewsEvent'), { type: 'object', properties: { archived: { type: 'boolean' },
          sources: { type: 'array', items: { type: 'object', properties: { name: str(''), title: str(''), title_en: { type: ['string', 'null'] }, url: str(''), at: time(''), country: { type: ['string', 'null'] }, lang: { type: ['string', 'null'] }, trust: num('') } } },
          updates: { type: 'array', items: { type: 'object', properties: { at: time(''), headline: str(''), summary: { type: ['string', 'null'] }, source: { type: ['string', 'null'] }, url: { type: ['string', 'null'] } } } } } }] },
        NewsArchive: { type: 'object', properties: { query: { type: ['string', 'null'] }, from: { type: ['string', 'null'] }, to: { type: ['string', 'null'] }, more: { type: 'boolean', description: 'More matches than limit' }, events: { type: 'array', items: ref('NewsEvent') } } },
        NewsBrief: { type: 'object', properties: { enabled: { type: 'boolean' }, hour: num('Hour it is written'), day: { type: ['string', 'null'] }, written_at: time(''), text: { type: ['string', 'null'] }, failing: { type: 'boolean', description: 'The last attempt failed' } } },
        NewsStatus: { type: 'object', properties: { time: time(''), events: num('Live events'), queued: num('Headlines waiting for triage'),
          triage: { type: 'object', properties: { mode: { type: ['string', 'null'] }, model: { type: ['string', 'null'] }, last_run_at: time('') } },
          sources: { type: 'object', properties: { total: num(''), enabled: num(''), ok: num(''), failing: num(''), dead: num(''), quiet: num(''), pending: num(''), last_poll_at: time('') } },
          pipeline: { type: 'object', properties: { since: time('Counts since'), ingested: num(''), triaged: num(''), shown: num(''), dropped: num('') } },
          claude: { type: 'object', properties: { mode: { type: ['string', 'null'] }, ready: { type: ['boolean', 'null'] }, paused_until: time('') } },
          spend: { type: 'object', properties: { today_usd: num('Today (UTC) at API prices'), caps_usd: { type: ['object', 'null'], additionalProperties: { type: ['number', 'null'] } }, calls_today: num(''),
            by_stage: { type: 'array', items: { type: 'object', properties: { stage: str(''), model: str(''), calls: num(''), items: num(''), input_tokens: num(''), output_tokens: num(''), cost_usd: num('Null for models without a price') } } } } } } },
        Thread: { type: 'object', properties: { id: str(''), name: { type: ['string', 'null'] }, board: str(''), query: { type: ['string', 'null'] }, thread: num('Thread number'), subject: { type: ['string', 'null'] },
          url: { type: ['string', 'null'] }, state: { type: ['string', 'null'] }, replies: num(''), relayed: num('Posts relayed'), skipped: num(''), failing: { type: 'boolean' }, last_post_at: time(''), created_at: time('') } },
        Threads: { type: 'object', properties: { total: num(''), live: num(''), threads: { type: 'array', items: ref('Thread') } } },
        ThreadFind: { type: 'object', properties: { board: str(''), query: str(''), threads: { type: 'array', items: { type: 'object', properties: { thread: num(''), subject: { type: ['string', 'null'] },
          teaser: { type: ['string', 'null'] }, replies: num(''), images: num(''), bump_limit: { type: 'boolean' }, url: { type: ['string', 'null'] } } } } } },
        RecentRequests: { type: 'object', properties: { since: time(''), until: time(''), complete: { type: 'boolean' }, min_ms: num('Slow only'), total: num('Matching requests kept (the last 500 of each kind)'),
          requests: { type: 'array', items: { type: 'object', properties: { time: time(''), service: str(''), method: { type: ['string', 'null'] }, status: num(''), error: { type: ['string', 'null'] },
            duration_ms: num(''), outcome: { type: ['string', 'null'] }, auth: { type: ['string', 'null'] }, websocket: { type: 'boolean' }, request_id: { type: ['string', 'null'], description: "Same as the answer's X-Request-Id" } } } } } },
        SignIns: { type: 'object', properties: { since: time(''), until: time(''), total: num('Matching attempts'), succeeded: num('In the window'), failed: num('In the window'), blocked: num('Refused while locked out, in the window'),
          signins: { type: 'array', items: { type: 'object', properties: { time: time(''), outcome: str('success, failure, blocked or pending (a first step passed, the key not yet shown)'),
            method: { type: ['string', 'null'], description: 'key, github_key, discord_key, passkey, device, device_code, enroll, guest_link, invite, key_check, github, discord' },
            reason: { type: ['string', 'null'], description: 'Why it failed' }, account: { type: ['string', 'null'], enum: ['owner', 'member', null] },
            country: { type: ['string', 'null'] }, device: { type: ['string', 'null'], description: 'Browser and system, e.g. Chrome on Windows' },
            service: { type: ['string', 'null'], description: 'The service the sign-in was on its way to' }, flags: { type: 'array', items: { type: 'string' }, description: 'new_address, cross_site, locked_address, locked_account' } } } } } },
        Dns: { type: 'object', properties: { name: str(''), type: str(''), answers: { type: 'array', items: {} }, ms: num(''), note: str('Why there are no answers') } },
      },
    },
  };
}
