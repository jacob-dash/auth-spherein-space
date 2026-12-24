// Connections that stay open (websockets, event streams, long downloads) and the access they were opened with.
//
// A request is checked when it arrives; a websocket is checked once and may then stay open for days. So every
// connection made for someone (a session, a member, a guest link, an API key) is kept here with a question, "may they
// still?", asked again from the records in memory:
//   - after every change to who may do what, made here or heard from another instance, and after a config reload (kick);
//   - every `everyMs`, for what ends by itself (a session, a link or a member past their date).
// No: the connection is cut, both ends. A browser's page then connects again and is answered like anyone signed out.
// The question reads memory only, so PostgreSQL or Redis being away never cuts a connection by itself.
// Connections made for nobody (public sites, a site's open paths) are not kept here: there is nothing to take away.
export function createLive({ log = () => {}, everyMs = 2000 } = {}) {
  const open = new Set();   // { still, cut }
  let queued = false;
  function sweep() {
    let n = 0;
    for (const c of [...open]) {
      let ok = false;
      try { ok = !!c.still(); } catch (e) { log(`open connections: check failed (${e.message}), cutting it`); }
      if (ok) continue;
      open.delete(c); n++;
      try { c.cut(); } catch (e) { log(`open connections: could not cut one (${e.message})`); }
    }
    if (n) log(`cut ${n} open connection${n === 1 ? '' : 's'}: the access behind ${n === 1 ? 'it' : 'them'} ended`);
  }
  const timer = setInterval(sweep, everyMs);
  timer.unref();
  // Keeps an answer (or an upgraded socket) only as long as still() says so. onCut() may return true: it has ended the
  // stream itself, with an answer that says why (nothing had been sent yet).
  function holdStream(stream, still, onCut = () => {}) {
    // The visitor may have left while a check was awaited: 'close' has been and will not come again.
    if (stream.destroyed || stream.closed) return;
    stream.once('close', hold(still, () => {
      let answered = false;
      try { answered = onCut() === true; } finally { if (!answered) stream.destroy(); }
    }));
  }
  function hold(still, cut) { const c = { still, cut }; open.add(c); return () => { open.delete(c); }; }
  return {
    holdStream,
    // Returns the function that forgets it (call it when the connection closes).
    hold,
    // Soon, once however often it is asked in one go: a removed member is several changes.
    kick() { if (!queued) { queued = true; setImmediate(() => { queued = false; sweep(); }); } },
    sweep,
    size: () => open.size,
    stop() { clearInterval(timer); },
  };
}
