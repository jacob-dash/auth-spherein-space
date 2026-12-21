// Board card "Review 09": one stuck statement must not hold every gateway write (and with it every sign-in)
// for ever. A row locked by another session makes the write at the head of the queue wait; lock_timeout ends
// that wait, the write is retried, the queue reports itself failing (so last-seen touches are dropped instead
// of piling up), and the write lands once the lock is gone.
// Needs a throwaway PostgreSQL (SPHERE_TEST_DATABASE_URL); never the live cluster's database.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openPostgres } from '../src/store-pg.js';

const PG = process.env.SPHERE_TEST_DATABASE_URL;
const skip = !PG && 'SPHERE_TEST_DATABASE_URL not set';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, fn, ms = 20e3) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return; await sleep(100); }
  assert.fail(`timed out waiting for ${what}`);
}

test('a write stuck behind a lock times out, is retried, and lands; touches are dropped meanwhile', { skip, timeout: 60e3 }, async () => {
  const { default: pg } = await import('pg');
  const b = await openPostgres(PG, {});
  const holder = new pg.Client({ connectionString: PG });
  await holder.connect();
  const key = `r09-${Date.now()}`;
  try {
    await b.put('users', key, { n: 0 });
    await holder.query('BEGIN');
    await holder.query('SELECT 1 FROM sphere_state WHERE kind = $1 AND key = $2 FOR UPDATE', ['users', key]);

    const stuck = b.put('users', key, { n: 1 });
    await until('the stuck write to be reported as failing', () => b.queue().failing, 15e3);
    // Degraded: a last-seen touch of another record is dropped at once instead of waiting behind it...
    const t0 = Date.now();
    assert.equal(await b.update('sessions', 'nobody', { seenAt: 1 }, { low: true }), true);
    assert.ok(Date.now() - t0 < 1000, 'answered at once');
    assert.equal(b.queue().dropped, 1);
    // ...and a write that matters waits its turn, merged with the next one of the same record.
    const kept = b.put('users', `${key}-b`, { n: 1 });
    const kept2 = b.put('users', `${key}-b`, { n: 2 });
    assert.equal(b.queue().merged, 1);

    await holder.query('COMMIT');
    await Promise.all([stuck, kept, kept2]);
    const rows = Object.fromEntries((await b.load()).filter(([k, kk]) => k === 'users' && kk.startsWith(key)).map(([, kk, v]) => [kk, v.n]));
    assert.deepEqual(rows, { [key]: 1, [`${key}-b`]: 2 });
    assert.equal(b.queue().failing, false);
  } finally {
    await holder.query('ROLLBACK').catch(() => {});
    await holder.end().catch(() => {});
    await b.del('users', key).catch(() => {});
    await b.del('users', `${key}-b`).catch(() => {});
    await b.close();
  }
});
