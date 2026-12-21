// Stopping without dropping what is in flight (SIGTERM from the cluster on every rollout).
//
//   1. At once: `draining` is true, so /healthz answers 503 and the balancer stops sending new
//      visitors; every answer from now on says `connection: close`.
//   2. For `delayMs` the server still takes new connections (the balancer may need a moment to
//      notice; in the cluster a preStop sleep covers most of it).
//   3. It stops listening and closes idle connections as they become idle, and waits up to
//      `waitMs` for requests still running and websocket tunnels to end.
//   4. Whatever is left is cut, `finish()` runs (close the stores: last, so requests that were
//      still running could use them), then `exit()`.
// A second signal changes nothing; `exit()` also runs if `finish()` hangs past `finishMs`.
export function createDrain({ server, delayMs = 0, waitMs = 15e3, finishMs = 3e3, tunnels = () => 0, closeTunnels = () => {},
  finish = async () => {}, exit = () => process.exit(0), log = () => {} }) {
  let draining = false;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function start(reason) {
    if (draining) return;
    draining = true;
    log(`${reason}: draining (not ready now; stops listening in ${delayMs} ms, waits up to ${waitMs} ms for open requests)`);
    const hard = setTimeout(exit, delayMs + waitMs + finishMs + 1000);
    hard.unref?.();
    if (delayMs > 0) await sleep(delayMs);
    let closed = false;
    server.close(() => { closed = true; });
    server.closeIdleConnections?.();
    const deadline = Date.now() + waitMs;
    while (!(closed && tunnels() === 0) && Date.now() < deadline) {
      server.closeIdleConnections?.();   // a kept-alive connection whose request just ended
      await sleep(100);
    }
    const left = tunnels();
    if (!closed || left) {
      log(`drain: cutting what is still open after ${waitMs} ms (${left} websocket${left === 1 ? '' : 's'})`);
      server.closeAllConnections?.();
      closeTunnels();
    }
    await Promise.race([Promise.resolve().then(finish).catch((e) => log(`drain: closing stores failed (${e.message})`)), sleep(finishMs)]);
    clearTimeout(hard);
    exit();
  }
  // Called at the start of every request while draining: the connection closes after this answer.
  function mark(res) { if (draining && !res.headersSent) res.setHeader('connection', 'close'); }
  return { start, mark, get draining() { return draining; } };
}
