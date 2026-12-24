// What the gateway remembers only for minutes: sign-in flows, device codes, and the counters
// behind every rate limit. One instance keeps them in its own memory. Several instances
// must share them (a sign-in that starts on one may finish on another, and a limit counted
// per instance is N times the limit), so SPHERE_AUTH_REDIS_URL moves them to Redis.
//
//   get / set / del / take   short-lived values (JSON) with a time to live; `take` reads and
//                            removes in one step, so a one-time value is used once whoever asks
//   hit / count              a counter that starts a window on its first hit and is gone
//                            when the window ends; left() is how long that still is (ms),
//                            reset() ends it early
//
// Values fail closed: when Redis cannot be reached, get/set/take throw and the sign-in step
// answers 503. Counters fail over: `limits` counts in this instance's memory until Redis is
// back, so a limit is never simply off.
//
// Needs the `ioredis` package for Redis (an optional dependency: `npm install` brings it).
import { secret } from './store.js';

const MAX_VALUES = 50000, MAX_COUNTERS = 100000;

export function memoryShared() {
  const values = new Map();     // key -> { v (JSON text), exp }
  const counters = new Map();   // key -> { n, exp }
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [k, e] of values) if (e.exp <= now) values.delete(k);
    for (const [k, e] of counters) if (e.exp <= now) counters.delete(k);
  }, 60e3);
  sweep.unref();
  const live = (m, key) => {
    const e = m.get(key);
    if (e && e.exp <= Date.now()) { m.delete(key); return undefined; }
    return e;
  };
  return {
    remote: false,
    async get(key) { const e = live(values, key); return e ? JSON.parse(e.v) : null; },
    async set(key, value, ttlMs) {
      if (!(ttlMs > 0)) { values.delete(key); return; }
      values.delete(key);
      if (values.size >= MAX_VALUES) values.delete(values.keys().next().value);
      values.set(key, { v: JSON.stringify(value), exp: Date.now() + ttlMs });
    },
    async del(key) { values.delete(key); },
    async take(key) { const e = live(values, key); values.delete(key); return e ? JSON.parse(e.v) : null; },
    async hit(key, windowMs) {
      let e = live(counters, key);
      if (!e) {
        if (counters.size >= MAX_COUNTERS) counters.delete(counters.keys().next().value);
        counters.set(key, (e = { n: 0, exp: Date.now() + windowMs }));
      }
      return ++e.n;
    },
    async count(key) { return live(counters, key)?.n || 0; },
    async left(key) { const e = live(counters, key); return e ? Math.max(0, e.exp - Date.now()) : 0; },
    async reset(key) { counters.delete(key); },
    async close() { clearInterval(sweep); },
  };
}

const HIT = `local n = redis.call('INCR', KEYS[1])
if n == 1 or redis.call('PTTL', KEYS[1]) < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return n`;

export async function redisShared(url, { log = () => {}, prefix = 'sphere:' } = {}) {
  const { default: Redis } = await import('ioredis');
  // Fail fast: a request must not hang on a Redis that is away.
  const r = new Redis(url, { keyPrefix: prefix, maxRetriesPerRequest: 1, enableOfflineQueue: false, connectTimeout: 5000,
    commandTimeout: 2000, retryStrategy: (n) => Math.min(5000, 100 * 2 ** Math.min(n, 6)) });
  let lastLog = 0;
  r.on('error', (e) => { if (Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`redis: ${e.message}`); } });
  r.defineCommand('sphereHit', { numberOfKeys: 1, lua: HIT });
  await new Promise((resolve) => { r.once('ready', resolve); setTimeout(resolve, 5000); });
  return {
    remote: true,
    async get(key) { const v = await r.get(key); return v == null ? null : JSON.parse(v); },
    async set(key, value, ttlMs) {
      if (!(ttlMs > 0)) { await r.del(key); return; }
      await r.set(key, JSON.stringify(value), 'PX', Math.ceil(ttlMs));
    },
    async del(key) { await r.del(key); },
    async take(key) { const v = await r.getdel(key); return v == null ? null : JSON.parse(v); },
    async hit(key, windowMs) { return Number(await r.sphereHit(key, Math.ceil(windowMs))); },
    // A map of small texts under one key (src/access-share.js).
    async mapSet(key, field, text) { await r.hset(key, field, text); },
    async mapDel(key, field) { await r.hdel(key, field); },
    async mapAll(key) { return await r.hgetall(key); },
    async count(key) { return Number(await r.get(key)) || 0; },
    async left(key) { return Math.max(0, Number(await r.pttl(key)) || 0); },
    async reset(key) { await r.del(key); },
    async close() { try { await r.quit(); } catch { r.disconnect(); } },
  };
}

// Counters that keep counting (in this instance's memory) while the shared store is away.
export function failover(shared, { log = () => {} } = {}) {
  if (!shared.remote) return shared;
  const local = memoryShared();
  let lastLog = 0;
  const over = (op) => async (...a) => {
    try { return await shared[op](...a); } catch (e) {
      if (Date.now() - lastLog > 30e3) { lastLog = Date.now(); log(`rate limits counted locally (shared store: ${e.message})`); }
      return local[op](...a);
    }
  };
  return { remote: true, hit: over('hit'), count: over('count'), left: over('left'), reset: over('reset'), close: () => local.close() };
}

export async function openShared({ log = () => {} } = {}) {
  const url = secret('SPHERE_AUTH_REDIS_URL');
  const shared = url ? await redisShared(url, { log, prefix: process.env.SPHERE_AUTH_REDIS_PREFIX || 'sphere:' }) : memoryShared();
  return { shared, limits: failover(shared, { log }) };
}
