// /v1/<game>/... answers from a throwaway PostgreSQL database shaped like the proxies' own
// (schema taken from clients/rust/sphere_gamedb.rs, the one the panels and proxies apply).
// Needs SPHERE_TEST_GAMES_URL naming a throwaway database (its tables are emptied); without it
// only the tests that need no database run.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { after, before, test } from 'node:test';
import { createGames, gameUrl, parseUuid } from '../src/games.js';
import { fits } from './fits.mjs';

const URL_ = process.env.SPHERE_TEST_GAMES_URL || '';
const U1 = '069a79f4-44e9-4726-a5be-fca90e38aaf5', U2 = '61699b2e-d327-4a01-9f1e-0ea8c3f06bc6';
const now = Math.floor(Date.now() / 1000);
let games, client;
const url = (q = '') => new URL(`https://api.test/x${q}`);
const run = (rest, q) => fits(`/v1/minecraft${rest}`, games.run('minecraft', rest, url(q)));
const dbTest = (name, fn) => test(name, { skip: !URL_ && 'SPHERE_TEST_GAMES_URL not set' }, fn);

async function seed(instance, server, players, names, messages) {
  for (const p of players) {
    await client.query(`INSERT INTO stats_players (instance, server, uuid, name, first_seen, last_seen, join_count, leave_count, chat_count, death_count,
      kill_count, player_kill_count, playtime_seconds) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`, [instance, server, ...p]);
  }
  for (const n of names) await client.query('INSERT INTO stats_names VALUES ($1, $2, $3, $4, $5, $6)', [instance, server, ...n]);
  for (const m of messages) await client.query('INSERT INTO stats_messages (instance, server, uuid, text, at) VALUES ($1, $2, $3, $4, $5)', [instance, server, ...m]);
}

before(async () => {
  if (!URL_) return;
  const { default: pg } = await import('pg');
  client = new pg.Client({ connectionString: URL_ });
  await client.connect();
  const rs = fs.readFileSync(new URL('../clients/rust/sphere_gamedb.rs', import.meta.url), 'utf8');
  await client.query(/sql: r#"([\s\S]*?)"#/.exec(rs)[1]);
  await client.query('TRUNCATE stats_players, stats_names, stats_messages, feed_events');
  // uuid, name, first, last, joins, leaves, chats, deaths, kills, pkills, playtime
  await seed('a1', 'secret-one.example:25565',
    [[U1, 'Steve', now - 9000, now - 20, 3, 2, 2, 1, 4, 1, 600], [U2, 'Alex', now - 500, now - 400, 1, 1, 0, 0, 0, 0, 100]],
    [[U1, 'OldSteve', now - 9000, now - 5000], [U1, 'Steve', now - 4000, now - 20], [U2, 'Alex', now - 500, now - 400]],
    [[U1, 'hello', now - 300], [U1, 'second', now - 200]]);
  await seed('b2', 'secret-two.example',
    [[U1, 'OldSteve', now - 20000, now - 8000, 1, 1, 1, 0, 0, 0, 50]],
    [[U1, 'OldSteve', now - 20000, now - 8000]],
    [[U1, 'way back', now - 8500]]);
  const ev = (ts, kind, player, uuid, msg) => client.query(
    "INSERT INTO feed_events (ts, server, instance, kind, player, uuid, msg) VALUES ($1, 'secret-one.example', 'bot', $2, $3, $4, $5)", [ts, kind, player, uuid, msg]);
  await ev((now - 9000) * 1000, 'death', null, null, 'OldSteve fell from a high place');
  await ev((now - 100) * 1000, 'join', 'Steve', U1, null);
  await ev((now - 90) * 1000, 'death', null, null, 'Steve was slain by Zombie');
  await ev((now - 80) * 1000, 'death', null, null, 'Steve_two was slain by Zombie');
  games = createGames({ minecraft: { url: URL_ } });
});
after(async () => {
  await games?.close();
  await client?.end();
});

const noServer = (o) => assert.doesNotMatch(JSON.stringify(o), /secret-|example|instances|bot/);

dbTest('a player is one player across servers and instances', async () => {
  const p = await run('/players/steve');
  noServer(p);
  assert.equal(p.uuid, U1);
  assert.equal(p.name, 'Steve');
  assert.equal(p.online, true);
  assert.equal(p.first_seen, new Date((now - 20000) * 1000).toISOString());
  assert.deepEqual(p.stats, { playtime_seconds: 650, joins: 4, leaves: 3, chats: 3, deaths: 1, kills: 4, player_kills: 1 });
  assert.deepEqual(p.names.map((n) => n.name), ['OldSteve', 'Steve']);
  // by a past name, and by UUID with or without dashes
  assert.equal((await run('/players/OldSteve/seen')).uuid, U1);
  assert.equal((await run(`/players/${U1.replace(/-/g, '').toUpperCase()}/stats`)).joins, 4);
  assert.deepEqual(await run('/uuid/STEVE'), { uuid: U1, name: 'Steve' });
});

dbTest('seen, chats paging and deaths', async () => {
  const alex = await run('/players/Alex/seen');
  assert.equal(alex.online, false);
  const c1 = await run('/players/Steve/chats', '?limit=2');
  noServer(c1);
  assert.deepEqual(c1.chats.map((m) => m.text), ['second', 'hello']);
  const c2 = await run('/players/Steve/chats', `?limit=2&before=${encodeURIComponent(c1.next_before)}`);
  assert.deepEqual(c2.chats.map((m) => m.text), ['way back']);
  assert.equal(c2.next_before, null);
  const d = await run('/players/Steve/deaths');
  noServer(d);
  assert.deepEqual(d.deaths.map((x) => x.message), ['Steve was slain by Zombie', 'OldSteve fell from a high place']);
});

dbTest('summary, leaderboard and search', async () => {
  const s = await run('');
  noServer(s);
  assert.equal(s.players, 2);
  assert.equal(s.chat_messages, 3);
  assert.equal(s.online_now, 1);
  const lb = await run('/leaderboard', '?by=playtime');
  assert.deepEqual(lb.players.map((p) => [p.rank, p.name, p.value]), [[1, 'Steve', 650], [2, 'Alex', 100]]);
  assert.deepEqual((await run('/leaderboard', '?by=kills')).players.map((p) => p.name), ['Steve']);
  assert.deepEqual((await run('/search', '?q=al')).players.map((p) => p.name), ['Alex']);
});

dbTest('bad input and unknown players', async () => {
  const code = (p) => p.then(() => null, (e) => [e.status, e.code]);
  assert.deepEqual(await code(run('/players/no%20way')), [400, 'bad_player']);
  assert.deepEqual(await code(run('/players/Nobody')), [404, 'not_found']);
  assert.deepEqual(await code(run('/leaderboard', '?by=money')), [400, 'bad_by']);
  assert.deepEqual(await code(run('/leaderboard', '?limit=1000')), [400, 'bad_limit']);
  assert.deepEqual(await code(run('/players/Steve/commands')), [404, 'not_found']);
  assert.deepEqual(await code(run('/players/Steve/chats', '?before=soon')), [400, 'bad_before']);
  assert.deepEqual(await code(games.run('hytale', '', url())), [404, 'not_found']);
});

test('database URLs and names without a database', async () => {
  const base = 'postgresql://gateway:pw@pg-rw.sphere-data.svc.cluster.local:5432/gateway?sslmode=verify-full&sslrootcert=/etc/pg-ca/ca.crt';
  assert.equal(gameUrl({}, 'minecraft', base), 'postgresql://gateway:pw@pg-rw.sphere-data.svc.cluster.local:5432/noo?sslmode=verify-full&sslrootcert=/etc/pg-ca/ca.crt');
  assert.match(gameUrl({ database: 'orbi' }, 'hytale', base), /:5432\/orbi\?sslmode=verify-full/);
  assert.equal(gameUrl({ database: 'x;drop' }, 'hytale', base), null);
  assert.equal(gameUrl({}, 'minecraft', ''), null);
  const none = createGames({ minecraft: {} }, { baseUrl: '' });
  assert.deepEqual(await none.run('minecraft', '', url()).then(() => null, (e) => [e.status, e.code]), [404, 'not_found']);
  assert.equal(parseUuid('069a79f4-44e9-4726a5be-fca90e38aaf5'), null);
});

// Last: it empties the tables. A new or wiped database must answer, not throw on a date made from Infinity.
dbTest('an empty database still has a summary', async () => {
  await client.query('TRUNCATE stats_players, stats_names, stats_messages, feed_events');
  const empty = createGames({ minecraft: { url: URL_ } });
  try {
    const s = await empty.run('minecraft', '', url());
    assert.equal(s.players, 0);
    assert.equal(s.tracking_since, null);
    assert.equal(s.last_activity, null);
    assert.equal(s.online_now, 0);
  } finally { await empty.close(); }
});
