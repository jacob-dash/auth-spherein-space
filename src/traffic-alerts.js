// Alerts on what the gateway's traffic numbers say about each site (src/api.js keeps them in
// 5-minute buckets): a high share of failed requests (a 5xx, or the site did not answer) or a slow
// p95, over the last `windowMinutes`. Each instance judges the requests it saw itself; shares and
// percentiles hold for a half as well as for the whole. A page's event stream counts by its time to the
// first answer (answerMs in src/telemetry.js); every other request by its whole time, so one that starts
// fast and then hangs still counts as slow. The alert goes out like a sign-in alert
// (security.alert: the log, and the owner's DM through Nova's outbox), once an hour per site and
// kind across instances. It names the service and the figures only: no paths, visitors or addresses.
//
// "trafficAlerts" in the config, all optional (hot-reloaded):
//   enabled        false switches it off (true)
//   windowMinutes  how far back each check looks, 5 to 60 in steps of 5 (15)
//   minRequests    fewer requests than this in the window: nothing is judged (30)
//   failedPercent  failed share that alerts, percent (15)
//   p95Ms          p95 that alerts, ms (10000) ...
//   p95Ratio       ... when it is also this many times the site's own p95 over 24 h (3), so a site
//                  that is always slow (long model calls, streams) does not alert on its normal
//   skip           service ids never alerted on ([])
// Measured 2026-12-19..21 on both pods: no 15-minute window with 30+ requests reached a 15% failed
// share; the only p95 over 10 s was a site whose usual p95 is about 25 s.

export const TRAFFIC_ALERT_DEFAULTS = { enabled: true, windowMinutes: 15, minRequests: 30, failedPercent: 15,
  p95Ms: 10000, p95Ratio: 3, skip: [] };

export function trafficAlertSettings(given) {
  if (given === undefined || given === null) return { ...TRAFFIC_ALERT_DEFAULTS, skip: [] };
  if (typeof given !== 'object' || Array.isArray(given)) throw new Error('"trafficAlerts" must be an object');
  for (const k of Object.keys(given)) if (!(k in TRAFFIC_ALERT_DEFAULTS)) throw new Error(`trafficAlerts.${k} is not a setting`);
  const s = { ...TRAFFIC_ALERT_DEFAULTS, ...given };
  if (typeof s.enabled !== 'boolean') throw new Error('trafficAlerts.enabled must be true or false');
  if (!Number.isInteger(s.windowMinutes) || s.windowMinutes < 5 || s.windowMinutes > 60 || s.windowMinutes % 5) {
    throw new Error('trafficAlerts.windowMinutes must be 5 to 60, in steps of 5');
  }
  if (!Number.isInteger(s.minRequests) || s.minRequests < 1 || s.minRequests > 1e6) throw new Error('trafficAlerts.minRequests must be a whole number of 1 or more');
  if (!Number.isFinite(s.failedPercent) || s.failedPercent <= 0 || s.failedPercent > 100) throw new Error('trafficAlerts.failedPercent must be above 0 and at most 100');
  if (!Number.isInteger(s.p95Ms) || s.p95Ms < 100 || s.p95Ms > 60000) throw new Error('trafficAlerts.p95Ms must be 100 to 60000');
  if (!Number.isFinite(s.p95Ratio) || s.p95Ratio < 1 || s.p95Ratio > 100) throw new Error('trafficAlerts.p95Ratio must be 1 to 100');
  if (!Array.isArray(s.skip) || !s.skip.every((x) => typeof x === 'string')) throw new Error('trafficAlerts.skip must be a list of service ids');
  return { ...s, skip: [...s.skip] };
}

// rows: [{ id, requests, failed, timed, p95_ms, usual_p95_ms }] for the window (usual_p95_ms: the
// site's last 24 h). Returns [{ key, text }] for security.alert.
export function trafficFindings(rows, s) {
  if (!s?.enabled) return [];
  const out = [], mins = `${s.windowMinutes} minutes`;
  for (const r of rows) {
    if (r.id === 'other' || s.skip.includes(r.id) || !(r.requests >= s.minRequests)) continue;
    const share = (r.failed / r.requests) * 100;
    if (share >= s.failedPercent) {
      out.push({ key: `traffic:failed:${r.id}`,
        text: `**Site errors**: ${r.id} failed ${Math.round(share)}% of ${r.requests} requests in the last ${mins} (an error answer or no answer).` });
    }
    if (r.timed >= s.minRequests && r.p95_ms != null && r.p95_ms >= s.p95Ms
        && !(r.usual_p95_ms > 0 && r.p95_ms < r.usual_p95_ms * s.p95Ratio)) {
      const sec = (ms) => `${(ms / 1000).toFixed(1)} s`;
      out.push({ key: `traffic:slow:${r.id}`,
        text: `**Site slow**: ${r.id} took ${sec(r.p95_ms)} or more for 5% of requests in the last ${mins}${r.usual_p95_ms ? ` (usually ${sec(r.usual_p95_ms)})` : ''}.` });
    }
  }
  return out;
}
