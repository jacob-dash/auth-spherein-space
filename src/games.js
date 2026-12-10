// Player data for api.<domain>: /v1/minecraft/... and /v1/hytale/..., in the spirit of 2b2t.vc.
//
// The game proxies keep per-player stats in PostgreSQL (since 2026-12-09; before that one SQLite
// file per proxy instance): noo's Zenith instances write to the `noo` database, Orbi's Hytale
// proxies to `orbi`, each row keyed by (instance, server, uuid); the panels' feeds
// (`feed_events`) add death messages and join/leave events. Schema: clients/rust/sphere_gamedb.rs.
// The gateway reads only the narrow views in schema `api` (granted to its role): they carry no
// server, instance or account column at all.
//
// What answers never contain: which server or proxy instance saw a player, instance ids or
// accounts, or anything that starts, stops or commands a proxy. A player seen on several servers
// is one player here: counts are summed, first_seen is the earliest, last_seen the latest, names
// are merged. A database that cannot be reached is a 503.
//
// Config (sphere.config.json): "games": { "minecraft": { "database": "noo" }, "hytale": { "database": "orbi" } }.
// The connection is the gateway's own (SPHERE_AUTH_DATABASE_URL) with the database name swapped;
// "url" instead names one outright (`%NAME%` expands from the environment).
import { WebError } from './web.js';

export const GAMES = { minecraft: 'Minecraft', hytale: 'Hytale' };
export const BOARDS = { playtime: 'playtime_seconds', joins: 'join_count', leaves: 'leave_count', chats: 'chat_count',
  deaths: 'death_count', kills: 'kill_count', player_kills: 'player_kill_count' };
const STAT_COLS = Object.values(BOARDS);
const DEFAULT_DB = { minecraft: 'noo', hytale: 'orbi' };
const ONLINE_WITHIN = 90;      // s: the proxies write last_seen every 30 s while a player is on
const BOARD_TTL = 60e3;        // how long an aggregated leaderboard is reused
const RECENT_EVENTS = 2000;

const iso = (sec) => (sec ? new Date(sec * 1000).toISOString() : null);

/** A player name as both games' proxies take it: 1 to 16 letters, digits and underscores. */
export const validName = (s) => /^[A-Za-z0-9_]{1,16}$/.test(s);
/** A UUID, with or without dashes, in the dashed lowercase form the proxies store; else null. */
export function parseUuid(s) {
  s = String(s);
  const hex = s.replace(/-/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  if (s.includes('-') && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return null;
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

const expand = (p) => String(p).replace(/%([A-Za-z0-9_]+)%/g, (_, k) => process.env[k] || '');
/** The connection string for one game's database, or null. */
export function gameUrl(g, id, base = process.env.SPHERE_AUTH_DATABASE_URL) {
  if (g.url) return expand(g.url);
  const db = g.database || DEFAULT_DB[id];
  if (!base || !db || !/^[A-Za-z0-9_]+$/.test(db)) return null;
  try {
    const u = new URL(base);
    u.pathname = `/${db}`;
    return u.toString();
  } catch { return null; }
}

export function createGames(cfg = {}, { log = () => {}, baseUrl } = {}) {
  const games = {};
  for (const [id, g] of Object.entries(cfg || {})) {
    if (!GAMES[id] || !g) continue;
    const url = gameUrl(g, id, baseUrl ?? process.env.SPHERE_AUTH_DATABASE_URL);
    if (url) games[id] = { url, pool: null, board: null };
    else log(`api: games: ${id}: no database (SPHERE_AUTH_DATABASE_URL unset)`);
  }

  let pgMod = null;
  async function pool(g) {
    if (g.pool) return g.pool;
    if (!pgMod) {
      try { ({ default: pgMod } = await import('pg')); } catch {
        throw new WebError('unavailable', 'Player data is not available on this server.', 503);
      }
    }
    // bigint and counts as numbers (every value here fits easily).
    const types = { getTypeParser: (oid, fmt) => (oid === 20 || oid === 1700 ? (v) => (v === null ? null : Number(v)) : pgMod.types.getTypeParser(oid, fmt)) };
    g.pool = new pgMod.Pool({ connectionString: g.url, max: 3, idleTimeoutMillis: 30e3, connectionTimeoutMillis: 4000,
      statement_timeout: 8000, application_name: 'sphere-auth-games', types });
    g.pool.on('error', (e) => log(`api: games: ${e.message}`));
    return g.pool;
  }
  async function q(g, sql, params = []) {
    const p = await pool(g);
    try { return (await p.query(sql, params)).rows; } catch (e) {
      log(`api: games: ${e.message}`);
      throw new WebError('unavailable', 'Player data is not reachable right now.', 503);
    }
  }

  // Every per-server row of one player. No server or instance column reaches this module.
  const ROW = `uuid, name, first_seen, last_seen, ${STAT_COLS.join(', ')}`;
  const rowsOf = (g, uuid) => q(g, `SELECT ${ROW} FROM api.player_rows WHERE uuid = $1 ORDER BY last_seen`, [uuid]);

  // The UUID behind a name: the most recently seen player who has it now, else who had it last.
  async function resolve(g, query) {
    const u = parseUuid(query);
    if (u) return u;
    if (!validName(query)) throw new WebError('bad_player', 'A player is a name (1 to 16 letters, digits and underscores) or a UUID.', 400);
    const rows = await q(g, `SELECT uuid FROM (
        SELECT uuid, last_seen AS t, 1 AS cur FROM api.player_rows WHERE lower(name) = lower($1)
        UNION ALL SELECT uuid, last_seen AS t, 0 AS cur FROM api.names WHERE lower(name) = lower($1)) x
      ORDER BY cur DESC, t DESC LIMIT 1`, [query]);
    return rows[0]?.uuid || null;
  }

  async function player(g, query) {
    const uuid = await resolve(g, query);
    const rows = uuid ? await rowsOf(g, uuid) : [];
    if (!rows.length) throw new WebError('not_found', 'No proxy has seen that player.', 404);
    const latest = rows.reduce((a, b) => (b.last_seen > a.last_seen ? b : a));
    const sum = (c) => rows.reduce((n, r) => n + (Number(r[c]) || 0), 0);
    return { uuid, rows, name: latest.name, first_seen: Math.min(...rows.map((r) => r.first_seen)), last_seen: latest.last_seen,
      stats: { playtime_seconds: sum('playtime_seconds'), joins: sum('join_count'), leaves: sum('leave_count'), chats: sum('chat_count'),
        deaths: sum('death_count'), kills: sum('kill_count'), player_kills: sum('player_kill_count') } };
  }

  // The player's latest join or leave among the feed's most recent events (by uuid, or by name
  // where the feed has no uuid). Only called while last_seen is fresh, so all it has to catch is
  // a leave in the last minute or two.
  async function lastConn(g, uuid, names) {
    const rows = await q(g, `SELECT kind FROM (SELECT id, kind, player, uuid FROM api.events ORDER BY id DESC LIMIT ${RECENT_EVENTS}) e
      WHERE kind IN ('join', 'leave') AND CASE WHEN coalesce(uuid, '') <> '' THEN uuid = $1 ELSE lower(coalesce(player, '')) = ANY($2) END
      ORDER BY id DESC LIMIT 1`, [uuid, names.map((n) => n.toLowerCase())]);
    return rows[0] || null;
  }
  async function online(g, p, names) {
    if (Date.now() / 1000 - p.last_seen > ONLINE_WITHIN) return false;
    const c = await lastConn(g, p.uuid, names);
    return !c || c.kind === 'join';
  }

  async function names(g, p) {
    const m = new Map();
    for (const n of await q(g, 'SELECT name, first_seen, last_seen FROM api.names WHERE uuid = $1 ORDER BY first_seen', [p.uuid])) {
      const k = n.name.toLowerCase(), had = m.get(k);
      m.set(k, had ? { name: n.last_seen > had.last_seen ? n.name : had.name, first_seen: Math.min(had.first_seen, n.first_seen),
        last_seen: Math.max(had.last_seen, n.last_seen) } : { ...n });
    }
    if (!m.has(p.name.toLowerCase())) m.set(p.name.toLowerCase(), { name: p.name, first_seen: p.first_seen, last_seen: p.last_seen });
    return [...m.values()].sort((a, b) => a.first_seen - b.first_seen).map((n) => ({ name: n.name, first_seen: iso(n.first_seen), last_seen: iso(n.last_seen) }));
  }

  const intParam = (u, name, def, min, max) => {
    const v = u.searchParams.get(name);
    if (v === null || v === '') return def;
    const n = Number(v);
    if (!Number.isInteger(n) || n < min || n > max) throw new WebError(`bad_${name}`, `${name} is a whole number from ${min} to ${max}.`, 400);
    return n;
  };
  // A time as ISO 8601 or Unix seconds.
  function timeParam(u, name) {
    const v = u.searchParams.get(name);
    if (v === null || v === '') return null;
    const t = /^\d{9,11}$/.test(v) ? Number(v) : Math.floor(Date.parse(v) / 1000);
    if (!Number.isFinite(t)) throw new WebError(`bad_${name}`, `${name} is a time: ISO 8601 or Unix seconds.`, 400);
    return t;
  }

  async function chats(g, p, u) {
    const limit = intParam(u, 'limit', 50, 1, 200), before = timeParam(u, 'before') ?? Number.MAX_SAFE_INTEGER;
    const all = await q(g, 'SELECT text, at FROM api.messages WHERE uuid = $1 AND at < $2 ORDER BY at DESC, id DESC LIMIT $3', [p.uuid, before, limit + 1]);
    const page = all.slice(0, limit), more = all.length > limit;
    return { uuid: p.uuid, name: p.name, chats: page.map((m) => ({ time: iso(m.at), text: m.text })),
      next_before: more && page.length ? iso(page[page.length - 1].at) : null };
  }

  async function deaths(g, p, u) {
    const limit = intParam(u, 'limit', 25, 1, 100);
    const known = (await names(g, p)).map((n) => n.name);
    const like = (n) => `${n.replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_')} %`;
    const rows = await q(g, "SELECT msg, ts FROM api.events WHERE kind = 'death' AND msg ILIKE ANY($1) ORDER BY id DESC LIMIT $2", [known.map(like), limit]);
    return { uuid: p.uuid, name: p.name, deaths: rows.map((r) => ({ time: new Date(r.ts).toISOString(), message: r.msg })) };
  }

  // Every player, summed per UUID. Small (a few thousand rows), kept a minute.
  async function everyone(g) {
    if (g.board && Date.now() - g.board.at < BOARD_TTL) return g.board.players;
    const players = await q(g, `SELECT uuid, (array_agg(name ORDER BY last_seen DESC))[1] AS name, min(first_seen) AS first_seen,
        max(last_seen) AS last_seen, ${STAT_COLS.map((c) => `sum(${c})::bigint AS ${c}`).join(', ')}
      FROM api.player_rows GROUP BY uuid`);
    g.board = { at: Date.now(), players };
    return players;
  }

  async function summary(id, g) {
    const all = await everyone(g);
    const [{ n: messages }] = await q(g, 'SELECT count(*)::bigint AS n FROM api.messages');
    return { game: id, name: GAMES[id], players: all.length, chat_messages: messages,
      // No players yet (a new or emptied database): null, not a date made from Infinity (which throws).
      tracking_since: iso(all.length ? all.reduce((t, p) => Math.min(t, p.first_seen), Infinity) : null),
      last_activity: iso(all.reduce((t, p) => Math.max(t, p.last_seen), 0) || null),
      online_now: all.filter((p) => Date.now() / 1000 - p.last_seen <= ONLINE_WITHIN).length };
  }

  const head = (p) => ({ uuid: p.uuid, name: p.name });
  const seenView = async (g, p, known) => ({ ...head(p), online: await online(g, p, known), first_seen: iso(p.first_seen), last_seen: iso(p.last_seen) });

  /** Answers GET /v1/<game><rest>. rest is "" or starts with "/". */
  async function run(id, rest, u) {
    const g = games[id];
    if (!g) throw new WebError('not_found', `No ${GAMES[id] || 'such game'} data on this server.`, 404);
    if (rest === '' || rest === '/') return summary(id, g);
    if (rest === '/leaderboard') {
      const by = u.searchParams.get('by') || 'playtime';
      if (!BOARDS[by]) throw new WebError('bad_by', `by is one of: ${Object.keys(BOARDS).join(', ')}.`, 400);
      const limit = intParam(u, 'limit', 25, 1, 100), col = BOARDS[by];
      const top = [...await everyone(g)].filter((p) => p[col] > 0).sort((a, b) => b[col] - a[col] || b.last_seen - a.last_seen).slice(0, limit);
      return { by, players: top.map((p, i) => ({ rank: i + 1, uuid: p.uuid, name: p.name, value: p[col], last_seen: iso(p.last_seen) })) };
    }
    if (rest === '/search') {
      const qs = u.searchParams.get('q') || '';
      if (!validName(qs)) throw new WebError('bad_q', 'q is the start of a name: 1 to 16 letters, digits and underscores.', 400);
      const limit = intParam(u, 'limit', 10, 1, 50), low = qs.toLowerCase();
      const hits = (await everyone(g)).filter((p) => p.name.toLowerCase().startsWith(low)).sort((a, b) => b.last_seen - a.last_seen).slice(0, limit);
      return { query: qs, players: hits.map((p) => ({ uuid: p.uuid, name: p.name, last_seen: iso(p.last_seen) })) };
    }
    const uu = /^\/uuid\/([^/]{1,36})$/.exec(rest);
    if (uu) {
      if (!validName(uu[1])) throw new WebError('bad_player', 'A name is 1 to 16 letters, digits and underscores.', 400);
      return head(await player(g, uu[1]));
    }
    const m = /^\/players\/([^/]{1,36})(?:\/(seen|stats|names|chats|deaths))?$/.exec(rest);
    if (!m) throw new WebError('not_found', 'No such endpoint. See /openapi.json.', 404);
    const p = await player(g, m[1]);
    switch (m[2]) {
      case 'seen': return seenView(g, p, [p.name]);
      case 'stats': return { ...head(p), first_seen: iso(p.first_seen), last_seen: iso(p.last_seen), ...p.stats };
      case 'names': return { ...head(p), names: await names(g, p) };
      case 'chats': return chats(g, p, u);
      case 'deaths': return deaths(g, p, u);
      default: {
        const known = await names(g, p);
        return { ...await seenView(g, p, known.map((n) => n.name)), stats: p.stats, names: known };
      }
    }
  }

  async function close() {
    await Promise.all(Object.values(games).map((g) => g.pool?.end().catch(() => {})));
  }

  return { run, close, configured: Object.keys(games) };
}
