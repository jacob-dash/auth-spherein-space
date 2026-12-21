// Whether each site answers, asked locally (the same request the tunnel would make), kept 30 s.
// A HEAD of / first; a site whose server does not do HEAD (405, or 501 as Python's http.server
// answers it) is asked again with a GET, whose body is dropped unread. Any answer below 500 is up.
import http from 'node:http';

const KEEP_MS = 30e3;
const TIMEOUT_MS = 2500;

export function createProbe({ keepMs = KEEP_MS, timeoutMs = TIMEOUT_MS } = {}) {
  const health = new Map();   // host -> { at, up, ms }

  function ask(u, host, method) {
    return new Promise((resolve) => {
      const rq = http.request({ hostname: u.hostname === 'localhost' ? '127.0.0.1' : u.hostname, port: u.port || 80,
        path: '/', method, headers: { host }, timeout: timeoutMs }, (r) => {
        resolve(r.statusCode);
        if (method === 'GET') r.destroy(); else r.resume();
      });
      rq.on('timeout', () => rq.destroy());
      rq.on('error', () => resolve(0));
      rq.end();
    });
  }

  async function probe(site) {
    const hit = health.get(site.host);
    if (hit && Date.now() - hit.at < keepMs) return hit;
    const u = new URL(site.upstream), t0 = Date.now();
    let code = await ask(u, site.host, 'HEAD');
    if (code === 405 || code === 501) code = await ask(u, site.host, 'GET');
    const r = { at: Date.now(), up: code > 0 && code < 500, ms: Date.now() - t0 };
    health.set(site.host, r);
    return r;
  }
  probe.forget = (host) => health.delete(host);
  return probe;
}
