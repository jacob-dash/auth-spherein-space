// What the portal's /healthz (the cluster's readiness probe) answers. Liveness is /livez: the process answers,
// nothing more, so no dependency can get a pod restarted.
//
// An instance that has not heard the others' changes for a minute could still honour a session that was ended
// elsewhere, so it used to answer 503 then. But when the database itself is away, every instance stops hearing at
// the same moment, and a 503 then takes all of them out together: every site, public ones too, goes down for a
// PostgreSQL restart although each instance still holds every record in memory (and no instance can end a session
// elsewhere meanwhile: its write waits for the database too). So:
//   - stopping (src/drain.js):                      503, so the balancer stops sending before it closes;
//   - deaf for a minute while the database answers: 503 (this instance alone lost the feed: take it out);
//   - deaf because the database is away:            200 with ok: false and `degraded` (serving from memory; the
//                                                   monitor shows the site degraded, the balancer keeps it).
export const STALE_MS = 60e3;

export function portalReadiness({ draining = false, staleMs = 0, dbReachable = true } = {}) {
  if (draining) return { status: 503, ok: false, draining: true };
  if (staleMs <= STALE_MS) return { status: 200, ok: true };
  if (dbReachable) return { status: 503, ok: false, stale_ms: staleMs };
  return { status: 200, ok: false, stale_ms: staleMs, degraded: 'database unreachable: serving from memory' };
}
