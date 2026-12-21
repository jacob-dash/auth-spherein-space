// Board card "Review 02": /healthz (readiness) must not take every gateway instance out for a PostgreSQL restart,
// and /livez (liveness) must never depend on anything but the process. No database needed.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { portalReadiness, STALE_MS } from '../src/readiness.js';

test('ready while hearing the others', () => {
  assert.deepEqual(portalReadiness({ staleMs: 0 }), { status: 200, ok: true });
  assert.deepEqual(portalReadiness({ staleMs: STALE_MS }), { status: 200, ok: true });
});

test('an instance that alone lost the feed is taken out', () => {
  const r = portalReadiness({ staleMs: STALE_MS + 1, dbReachable: true });
  assert.equal(r.status, 503);
  assert.equal(r.ok, false);
});

test('the database away: every instance stays in, marked degraded (the old answer was 503 on all of them)', () => {
  const r = portalReadiness({ staleMs: 120e3, dbReachable: false });
  assert.equal(r.status, 200);
  assert.equal(r.ok, false);
  assert.match(r.degraded, /database unreachable/);
});

test('a stopping instance is always taken out', () => {
  assert.equal(portalReadiness({ draining: true }).status, 503);
  assert.equal(portalReadiness({ draining: true, staleMs: 120e3, dbReachable: false }).status, 503);
});
