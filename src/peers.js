// Do the gateway's instances run the same config?
//
// Each instance hot-reloads sphere.config.json on its own (src/config.js), so one can be left on
// an older rev: its copy of the file did not change, or it refused the new one. Every `everyMs`
// each instance writes the rev it runs to the shared store (src/shared.js) under its own name,
// adds that name to a small list, and reads the others back. When they disagree on two checks in
// a row (a reload settles within seconds, a check is a minute apart), it raises an alert, once
// an hour for the same set of revs (the alert is shared, so one instance sends it).
//
// Needs a shared store: with one instance there is nobody to disagree with.
const LIST = 'cfg:peers';

export function createPeerCheck({ shared, instance, current, alert, everyMs = 60e3, log = () => {} }) {
  const ttl = Math.max(3 * everyMs, 10e3);
  let since = null, timer = null;

  // One check. Returns { peers: [[name, rev]], split: bool, alerted: bool }.
  async function check(now = Date.now()) {
    const me = current();
    await shared.set(`cfg:rev:${instance}`, { rev: me.rev, error: me.error || null, at: now }, ttl);
    const listed = await shared.get(LIST);
    const names = new Set(Array.isArray(listed) ? listed : []);
    names.add(instance);
    const peers = [];
    for (const name of [...names].slice(0, 32)) {
      const v = name === instance ? me : await shared.get(`cfg:rev:${name}`);
      if (v && typeof v.rev === 'string') peers.push([String(name), v.rev, v.error || null]);
    }
    // Names whose entry ran out (an instance that went away) drop off the list here.
    await shared.set(LIST, peers.map(([n]) => n), ttl);
    const revs = [...new Set(peers.map(([, r]) => r))].sort();
    if (revs.length <= 1) { since = null; return { peers, split: false, alerted: false }; }
    if (since === null) { since = now; return { peers, split: true, alerted: false }; }
    const who = peers.map(([n, r, e]) => `${n} on ${r}${e ? ' (its last change was refused)' : ''}`).join(', ');
    const alerted = await alert(`config:split:${revs.join(',')}`, 3600e3,
      `**Config differs between instances**: ${who}. Compare config.rev in /healthz and look at the gateway logs.`);
    return { peers, split: true, alerted: !!alerted };
  }

  function start() {
    if (timer) return;
    timer = setInterval(() => check().catch((e) => log(`config: instance check failed (${e.message})`)), everyMs);
    timer.unref?.();
  }
  function stop() { clearInterval(timer); timer = null; }
  return { check, start, stop };
}
