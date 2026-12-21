// The live attack view (/attacks): polls /api/attacks every few seconds and shows the feed, the
// last day's counts per hour and kind, and the top addresses, countries and sites. Read-only.
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const EVERY = 3000, FEED_MAX = 300;
  const SEV = { 3: 'bad', 2: 'warn', 1: 'quiet' };
  let kinds = {}, feed = [], newest = 0, paused = false, showQuiet = false, timer = null, failures = 0;

  const ago = (t) => {
    const s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    return `${Math.round(s / 3600)}h ago`;
  };
  const sevOf = (k) => kinds[k]?.severity || 1;
  const labelOf = (k) => kinds[k]?.label || k;
  const short = (h) => String(h || '').replace(/\.spherein\.space$/, '') || 'spherein.space';

  function live(state, text) {
    $('live').className = `live-dot ${state}`;
    $('live-text').textContent = text;
  }

  function renderStats(d) {
    const t = d.totals_24h;
    const cells = [
      ['Events', t.events], ['Attacks and probes', t.serious], ['Addresses', t.addresses], ['Countries', t.countries],
    ];
    $('att-stats').innerHTML = cells.map(([k, v]) => `<div class="att-stat"><b>${esc(v.toLocaleString())}</b><span>${esc(k)}</span></div>`).join('');
    $('att-sub').textContent = `Last 24 hours, every site, ${d.instances} gateway instance${d.instances === 1 ? '' : 's'}${d.complete ? '' : ' (incomplete: the others could not be read)'}`;
  }

  // Stacked bars, one per hour; built with the DOM (the portal's CSP allows no inline style attributes).
  function renderChart(d) {
    const box = $('att-chart');
    box.textContent = '';
    const order = Object.keys(kinds).sort((a, b) => sevOf(b) - sevOf(a));
    const max = Math.max(1, ...d.hours.map((h) => order.reduce((n, k) => n + (h[k] || 0), 0)));
    for (const h of d.hours) {
      const col = document.createElement('div');
      col.className = 'att-bar';
      const total = order.reduce((n, k) => n + (h[k] || 0), 0);
      const when = new Date(h.at);
      col.title = `${when.toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' })}: ${total}`
        + order.filter((k) => h[k]).map((k) => `\n${labelOf(k)}: ${h[k]}`).join('');
      for (const sev of [1, 2, 3]) {
        const n = order.filter((k) => sevOf(k) === sev).reduce((a, k) => a + (h[k] || 0), 0);
        if (!n) continue;
        const seg = document.createElement('i');
        seg.className = SEV[sev];
        seg.style.height = `${(n / max) * 100}%`;
        col.appendChild(seg);
      }
      box.appendChild(col);
    }
    $('att-legend').innerHTML = [[3, 'Attacks'], [2, 'Probes and blocks'], [1, 'Bot checks and walls']]
      .map(([s, t]) => `<span><i class="${SEV[s]}"></i>${esc(t)}</span>`).join('');
  }

  function list(id, rows, empty) {
    $(id).innerHTML = rows.length ? rows.join('') : `<li class="empty">${esc(empty)}</li>`;
  }
  function renderSides(d) {
    list('att-kinds', Object.entries(d.kinds).filter(([, k]) => k.count_24h).sort((a, b) => b[1].severity - a[1].severity || b[1].count_24h - a[1].count_24h)
      .map(([, k]) => `<li><span class="att-sev ${SEV[k.severity]}"></span><span class="row-text"><b>${esc(k.label)}</b></span><span class="att-n">${k.count_24h}</span></li>`),
    'Nothing in the last 24 hours.');
    list('att-addrs', d.addresses.map((a) => `<li><span class="att-sev ${SEV[Math.max(...a.kinds.map(sevOf))]}"></span>
      <span class="row-text"><b class="mono">${esc(a.ip)}</b><span>${esc([a.country, a.kinds.map(labelOf).join(', '), ago(Date.parse(a.last_at))].filter(Boolean).join(' · '))}</span></span>
      <span class="att-n">${a.count}</span></li>`), 'None.');
    list('att-countries', d.countries.map((c) => `<li><span class="row-text"><b>${esc(c.country)}</b></span><span class="att-n">${c.count}</span></li>`), 'None.');
    list('att-sites', d.sites.map((s) => `<li><span class="row-text"><b>${esc(short(s.host))}</b></span><span class="att-n">${s.count}</span></li>`), 'None.');
  }

  function rowHtml(e, fresh) {
    const sev = sevOf(e.kind);
    const what = e.kind === 'signin_failed'
      ? [e.method, e.user && `as ${e.user}`, e.path].filter(Boolean).join(' ')
      : [e.method, e.path, e.status && `→ ${e.status}`].filter(Boolean).join(' ');
    const from = [e.ip, e.country].filter(Boolean).join(' ');
    return `<li class="${fresh ? 'fresh' : ''}" data-sev="${sev}"><span class="att-sev ${SEV[sev]}"></span>
      <span class="row-text"><b>${esc(labelOf(e.kind))} <span class="muted">on ${esc(short(e.host))}</span></b>
        <span class="mono">${esc(what)}</span>
        <span>${esc([from, ago(e.at_ms), e.request_id && `request ${e.request_id.slice(0, 12)}`].filter(Boolean).join(' · '))}</span></span></li>`;
  }
  function renderFeed(freshIds = new Set()) {
    const rows = feed.filter((e) => showQuiet || sevOf(e.kind) > 1);
    list('att-feed', rows.slice(0, FEED_MAX).map((e) => rowHtml(e, freshIds.has(e))),
      showQuiet ? 'Nothing in the last 24 hours.' : 'No attacks or probes in the last 24 hours. Tick "Bot checks and walls" to see the rest.');
  }

  async function tick() {
    timer = null;
    if (paused || document.hidden) { schedule(); return; }
    try {
      const r = await fetch(`/api/attacks${newest ? `?since=${newest}` : ''}`, { headers: { accept: 'application/json' } });
      if (r.status === 401) { location.replace(`/login?rd=${encodeURIComponent(location.href)}`); return; }
      if (!r.ok) throw new Error(String(r.status));
      const d = await r.json();
      kinds = d.kinds;
      const fresh = new Set();
      const known = new Set(feed.map((e) => `${e.request_id}|${e.at_ms}|${e.kind}`));
      for (const e of d.events.slice().reverse()) {
        const id = `${e.request_id}|${e.at_ms}|${e.kind}`;
        if (known.has(id)) continue;
        feed.unshift(e);
        if (newest) fresh.add(e);
        newest = Math.max(newest, e.at_ms);
      }
      feed.sort((a, b) => b.at_ms - a.at_ms);
      feed.length = Math.min(feed.length, FEED_MAX * 2);
      renderStats(d); renderChart(d); renderSides(d); renderFeed(fresh);
      failures = 0;
      live('on', 'Live');
    } catch {
      failures++;
      live('off', failures > 2 ? 'Not updating' : 'Retrying');
    }
    schedule();
  }
  function schedule() { if (!timer) timer = setTimeout(tick, EVERY * (failures > 2 ? 3 : 1)); }

  $('att-pause').onclick = () => {
    paused = !paused;
    $('att-pause').textContent = paused ? 'Resume' : 'Pause';
    live(paused ? 'off' : 'on', paused ? 'Paused' : 'Live');
    if (!paused) { clearTimeout(timer); timer = null; tick(); }
  };
  $('att-quiet').onchange = (e) => { showQuiet = e.target.checked; renderFeed(); };
  document.addEventListener('visibilitychange', () => { if (!document.hidden && !paused) { clearTimeout(timer); timer = null; tick(); } });
  tick();
})();
