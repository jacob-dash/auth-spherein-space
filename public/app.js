(() => {
  const { startAuthentication, startRegistration, browserSupportsWebAuthn } = SimpleWebAuthnBrowser;
  const $ = (id) => document.getElementById(id);
  const rd = new URLSearchParams(location.search).get('rd') || '';
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const send = (url, body) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body || {}) })
    .then(async (r) => ({ ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) }));
  // A sensitive change may need the security key shown again first (the gateway answers 403 with
  // keyCheck): ask for it once, then try the change again.
  async function keyCheck() {
    const opts = await send('/webauthn/check/options');
    if (!opts.ok) return opts;
    let response;
    try { response = await startAuthentication({ optionsJSON: opts.data }); } catch {
      return { ok: false, status: 400, data: { error: 'The security key check was cancelled.' } };
    }
    return send('/webauthn/check/verify', response);
  }
  const post = async (url, body) => {
    const r = await send(url, body);
    if (r.status !== 403 || !r.data.keyCheck) return r;
    const k = await keyCheck();
    return k.ok ? send(url, body) : k;
  };

  const I = {
    key: '<svg viewBox="0 0 24 24"><path d="M2.6 17.4A2 2 0 0 0 2 18.8V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.2a2 2 0 0 0 1.4-.6l.8-.8a6.5 6.5 0 1 0-4-4Z"/><circle cx="16.5" cy="7.5" r="1.2" class="dotfill"/></svg>',
    check: '<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
    laptop: '<svg viewBox="0 0 24 24"><rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/></svg>',
    phone: '<svg viewBox="0 0 24 24"><rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/></svg>',
    pencil: '<svg viewBox="0 0 24 24"><path d="M4 20h4L19 9a2.8 2.8 0 0 0-4-4L4 16v4Z"/><path d="m13.5 6.5 4 4"/></svg>',
    trash: '<svg viewBox="0 0 24 24"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3"/></svg>',
    chev: '<svg class="chev" viewBox="0 0 24 24"><path d="m9 6 6 6-6 6"/></svg>',
    plus: '<svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>',
    person: '<svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>',
    code: '<svg viewBox="0 0 24 24"><path d="m8 7-5 5 5 5M16 7l5 5-5 5"/></svg>',
    cross: '<svg viewBox="0 0 24 24"><path d="m6 6 12 12M18 6 6 18"/></svg>',
    clock: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></svg>',
    lock: '<svg viewBox="0 0 24 24"><rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/></svg>',
    link: '<svg viewBox="0 0 24 24"><path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/></svg>',
  };

  // ---------- small UI pieces ----------
  // TV mode (public/tv.js): put the remote's focus somewhere sensible after the view changes.
  const tvFocus = () => { if (window.TV && TV.on) setTimeout(() => TV.focusFirst(), 50); };
  let toastTimer;
  function toast(text, bad) {
    const t = $('toast');
    // An open modal dialog covers the page (and its backdrop blurs it): show the toast inside it.
    const host = document.querySelector('dialog[open]') || document.body;
    if (t.parentElement !== host) host.appendChild(t);
    t.textContent = text; t.className = 'toast' + (bad ? ' bad' : ''); t.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 3200);
  }
  function busy(btn, on, label) {
    if (!btn) return;
    const span = btn.querySelector('span');
    if (on) { btn.dataset.label = span?.textContent || ''; if (span && label) span.textContent = label; }
    else if (span && btn.dataset.label) span.textContent = btn.dataset.label;
    btn.classList.toggle('busy', on); btn.disabled = on;
  }
  function ago(t) {
    if (!t) return 'never';
    const s = (Date.now() - t) / 1000;
    if (s < 60) return 'just now';
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    if (s < 172800) return 'yesterday';
    return new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: s > 300 * 86400 ? 'numeric' : undefined });
  }
  const method = (amr = []) => amr.includes('enroll') ? 'Enrolment link'
    : amr.includes('device') ? 'Approved from another device'
    : amr.includes('github') && amr.includes('hwk') ? 'GitHub + security key'
    : amr.includes('discord') && amr.includes('hwk') ? 'Discord + security key'
      : amr.includes('hwk') ? 'Security key' : 'GitHub only';
  const keyError = (e) => e?.name === 'NotAllowedError' ? 'Cancelled, or the key took too long. Try again.'
    : e?.name === 'InvalidStateError' ? 'That key is already registered.'
      : e?.name === 'SecurityError' ? 'This page can only use security keys over https://auth.spherein.space.'
        // TV browsers claim WebAuthn but answer "Not implemented" / NotSupportedError.
        : e?.name === 'NotSupportedError' || /not (implemented|supported)/i.test(e?.message || '')
          ? 'This browser can’t use security keys. Choose “Sign in with another device” instead.'
          : (e?.message || 'Something went wrong.');
  const getJson = (url) => fetch(url, { credentials: 'same-origin', cache: 'no-store' })
    .then(async (r) => ({ ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) }));

  // ---------- dialog ----------
  // ask({ title, text, ok, danger, input, run }) -> resolves true when confirmed (and run() succeeded)
  function ask({ title, text, ok = 'OK', danger = false, input = null, run = null }) {
    const d = $('dialog'), okb = $('dialog-ok'), cancel = $('dialog-cancel'), field = $('dialog-field'), inp = $('dialog-input');
    $('dialog-title').textContent = title;
    $('dialog-text').textContent = text || ''; $('dialog-text').hidden = !text;
    $('dialog-msg').hidden = true; $('dialog-touch').hidden = true;
    field.hidden = input === null; if (input !== null) inp.value = input;
    okb.innerHTML = `<span>${esc(ok)}</span>`; okb.className = 'btn ' + (danger ? 'danger' : 'primary'); okb.disabled = false; cancel.disabled = false;
    d.showModal();
    if (input !== null) setTimeout(() => { inp.focus(); inp.select(); }, 30);
    return new Promise((resolve) => {
      const finish = (v) => { $('dialog-form').onsubmit = null; d.onclose = null; if (d.open) d.close(); resolve(v); };
      d.onclose = () => finish(false);
      cancel.onclick = (e) => { e.preventDefault(); finish(false); };
      $('dialog-form').onsubmit = async (e) => {
        e.preventDefault();
        if (!run) return finish(input === null ? true : inp.value.trim());
        cancel.disabled = true; busy(okb, true);
        const err = await run(input === null ? null : inp.value.trim()).catch((x) => keyError(x));
        busy(okb, false); cancel.disabled = false;
        if (err) { $('dialog-msg').textContent = err; $('dialog-msg').hidden = false; $('dialog-touch').hidden = true; return; }
        finish(true);
      };
    });
  }

  // A click on the backdrop closes a dialog, as Escape does. Not while it is working (waiting for a key, saving),
  // and not while a new API key is on screen: it is shown once, so only its own buttons close it.
  document.querySelectorAll('dialog.dialog').forEach((d) => {
    const outside = (e) => {
      const r = d.getBoundingClientRect();
      return e.target === d && (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom);
    };
    let pressedOutside = false;   // a drag that starts in a field and ends on the backdrop is not a click outside
    d.addEventListener('pointerdown', (e) => { pressedOutside = outside(e); });
    d.addEventListener('click', (e) => {
      if (!pressedOutside || !outside(e)) return;
      pressedOutside = false;
      if (d.querySelector('.btn.busy, .btn:disabled[id$="-cancel"]')) return;
      if (d.id === 'apikey-dialog' && !$('apikey-done').hidden) return;
      d.close();
    });
  });

  // ---------- sign-in page ----------
  async function keyLogin() {
    const btn = $('key-login'), msg = $('msg');
    msg.hidden = true;
    busy(btn, true, 'Touch your key…');
    try {
      const opts = await post('/webauthn/login/options', { rd });
      if (!opts.ok) throw new Error(opts.data.error || 'Could not start signing in.');
      const resp = await startAuthentication({ optionsJSON: opts.data });
      const v = await post('/webauthn/login/verify', resp);
      if (!v.ok) throw new Error(v.data.error || 'That did not work.');
      busy(btn, true, 'Signed in');
      location.href = v.data.next || '/';
    } catch (e) {
      busy(btn, false);
      msg.textContent = keyError(e); msg.hidden = false;
    }
  }

  // ---------- sign in with another device ----------
  // Ask for a code, show it, and check every few seconds until a signed-in browser approves it.
  let deviceTimer = null, deviceRun = 0;
  function stopDevice() { clearTimeout(deviceTimer); deviceTimer = null; deviceRun++; }
  async function deviceLogin() {
    const run = ++deviceRun;
    $('msg').hidden = true;
    $('choices-wrap').hidden = true; $('device').hidden = false; tvFocus();
    $('device-code').textContent = '····-····';
    $('device-status').textContent = 'Getting a code…';
    const where = rd;   // empty after GitHub: the server takes it from the sign-in flow
    const r = await getJson('/device/start' + (where ? '?rd=' + encodeURIComponent(where) : '')).catch(() => null);
    if (run !== deviceRun) return;
    if (!r?.ok) { $('device-status').textContent = r?.data?.error || 'Could not get a code. Check the connection and try again.'; return; }
    $('device-code').textContent = r.data.code;
    $('device-status').textContent = 'Waiting for approval…';
    const until = Date.now() + r.data.expiresIn * 1000;
    const tick = async () => {
      if (run !== deviceRun) return;
      if (Date.now() > until) return expired();
      const p = await getJson('/device/poll').catch(() => null);
      if (run !== deviceRun) return;
      if (p?.ok && p.data.ok) { $('device-status').textContent = 'Approved. Signing in…'; location.href = p.data.next || '/'; return; }
      if (p?.status === 410) return expired();
      deviceTimer = setTimeout(tick, 3000);
    };
    const expired = () => {
      $('device-code').textContent = '····-····';
      $('device-status').textContent = 'That code expired. Getting a new one…';
      deviceTimer = setTimeout(deviceLogin, 1500);
    };
    deviceTimer = setTimeout(tick, 3000);
  }

  function loginPage() {
    const btn = $('key-login');
    const gh = $('github-login');
    if (gh && rd) gh.href = '/auth/github?rd=' + encodeURIComponent(rd);
    $('device-login')?.addEventListener('click', deviceLogin);
    $('device-back')?.addEventListener('click', () => { stopDevice(); $('device').hidden = true; $('choices-wrap').hidden = false; tvFocus(); });
    // the remote's Back key leaves the code view rather than the page
    window.addEventListener('tv-back', (e) => { if (!$('device').hidden) { e.preventDefault(); $('device-back').click(); } });
    if (!browserSupportsWebAuthn()) {
      if (btn) btn.disabled = true;
      $('msg').textContent = 'This browser can’t use security keys. Sign in with another device instead.';
      $('msg').hidden = false;
      return;
    }
    btn?.addEventListener('click', keyLogin);
    if (btn?.dataset.second && !(window.TV && TV.on)) setTimeout(keyLogin, 250);
  }

  // ---------- approving a device (/link) ----------
  function linkPage() {
    const form = $('link-form'), input = $('link-code'), msg = $('msg');
    if (!form || form.hidden) return;
    let code = '';
    const fail = (text) => { msg.textContent = text; msg.hidden = false; };
    const tidy = (v) => { const c = v.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8); return c.length > 4 ? c.slice(0, 4) + '-' + c.slice(4) : c; };
    input.addEventListener('input', () => { input.value = tidy(input.value); });
    // No ?code= pre-fill: the code must be read off a screen in front of you, never arrive in a link.
    input.focus();
    form.onsubmit = async (e) => {
      e.preventDefault();
      msg.hidden = true;
      const b = $('link-check'); busy(b, true);
      const r = await post('/api/device/check', { code: input.value });
      busy(b, false);
      if (!r.ok) return fail(r.data.error || 'That code did not work.');
      code = r.data.code;
      $('link-device').textContent = r.data.device + ' · ' + r.data.code;
      $('link-where').textContent = [r.data.ip, r.data.country, r.data.site && 'for ' + r.data.site].filter(Boolean).join(' · ');
      form.hidden = true; $('link-confirm').hidden = false;
    };
    $('link-cancel').onclick = () => { $('link-confirm').hidden = true; form.hidden = false; input.value = ''; input.focus(); };
    $('link-approve').onclick = async () => {
      const b = $('link-approve'); busy(b, true);
      const r = await post('/api/device/approve', { code });
      busy(b, false);
      if (!r.ok) { $('link-confirm').hidden = true; form.hidden = false; return fail(r.data.error || 'Could not approve it.'); }
      $('link-confirm').hidden = true; $('link-done').hidden = false;
    };
  }

  // ---------- portal ----------
  let me = null, loaded = false;

  function addKey(suggest) {
    if (!browserSupportsWebAuthn()) return toast('This browser can’t use security keys.', true);
    return ask({
      title: 'Add a security key', ok: 'Continue', input: suggest || (me.keys.length ? 'Backup key' : 'YubiKey'),
      text: 'Name it so you can tell your keys apart, e.g. “YubiKey 5C” or “Phone”.',
      run: async (name) => {
        const opts = await post('/webauthn/register/options');
        if (!opts.ok) return opts.data.error || 'Could not start.';
        $('dialog-text').textContent = 'Insert your key and touch it when it blinks. You may be asked to set or enter its PIN.';
        $('dialog-text').hidden = false; $('dialog-touch').hidden = false; $('dialog-field').hidden = true;
        const response = await startRegistration({ optionsJSON: opts.data });
        const v = await post('/webauthn/register/verify', { response, name });
        $('dialog-field').hidden = false;
        return v.ok ? null : (v.data.error || 'The key could not be registered.');
      },
    }).then((ok) => { if (ok) { toast('Security key added'); load(); } });
  }

  function renderSetup() {
    const n = me.keys.length;
    let snoozed = false;
    try { snoozed = localStorage.getItem('sphere.backup-later') === '1'; } catch { /* storage unavailable */ }
    const show = n === 0 || (n === 1 && !snoozed);
    $('setup').hidden = !show;
    if (!show) return;
    const done = 1 + Math.min(n, 2);
    $('setup-bar').style.width = `${(done / 3) * 100}%`;
    $('setup-count').textContent = `${done} of 3`;
    $('setup-sub').textContent = n === 0
      ? 'Right now GitHub alone signs you in. Register your YubiKey to require it.'
      : 'Your YubiKey is set. A second key keeps you from being locked out if you lose it.';
    const steps = [
      { done: true, title: 'Signed in', text: method(me.amr) },
      { done: n >= 1, now: n === 0, title: 'Register your YubiKey', text: 'Afterwards GitHub sign-in asks for the key too.', action: n === 0 ? 'Add YubiKey' : null },
      { done: n >= 2, now: n === 1, title: 'Add a backup key', text: 'A second YubiKey or your phone’s passkey.', action: n === 1 ? 'Add backup' : null, later: n === 1 },
    ];
    $('steps').innerHTML = steps.map((s, i) => `<li class="${s.done ? 'done' : s.now ? 'now' : ''}">
      <span class="step-dot">${s.done ? I.check : i + 1}</span>
      <span class="step-body"><b>${esc(s.title)}</b><span>${esc(s.text)}</span></span>
      ${s.later ? '<button class="btn sm ghost" data-later>Later</button>' : ''}
      ${s.action ? `<button class="btn sm primary" data-add>${I.key}<span>${esc(s.action)}</span></button>` : ''}</li>`).join('');
    $('steps').querySelector('[data-add]')?.addEventListener('click', () => addKey());
    $('steps').querySelector('[data-later]')?.addEventListener('click', () => {
      try { localStorage.setItem('sphere.backup-later', '1'); } catch { /* fine */ }
      renderSetup();
    });
  }

  // ---------- the two views: Apps and Account (#account) ----------
  function showView() {
    const account = location.hash === '#account';
    $('view-apps').hidden = account; $('view-account').hidden = !account;
    for (const [id, on] of [['tab-apps', !account], ['tab-account', account]]) {
      if (on) $(id).setAttribute('aria-current', 'page'); else $(id).removeAttribute('aria-current');
    }
    window.scrollTo(0, 0);
  }

  // The apps by kind: the site's "group" in the config, else its statusGroup; anything not named here is Main.
  const KINDS = [['main', 'Main'], ['media', 'Media'], ['games', 'Games'], ['tools', 'Tools'], ['system', 'System']];
  // A logo without its own tile (see-through in the middle of an edge) gets some air around it.
  function bare(img) {
    try {
      const c = document.createElement('canvas'); c.width = c.height = 24;
      const x = c.getContext('2d'); x.drawImage(img, 0, 0, 24, 24);
      return [[12, 1], [12, 22], [1, 12], [22, 12]].some(([px, py]) => x.getImageData(px, py, 1, 1).data[3] < 128);
    } catch { return false; }
  }
  function renderSites() {
    const down = me.sites.filter((s) => !s.up);
    $('apps-down').hidden = !down.length;
    $('apps-down').textContent = `${down.map((s) => s.name).join(', ')} not answering`;
    const kindOf = (s) => (KINDS.some(([k]) => k === s.group) ? s.group : 'main');
    const access = (s) => (s.mode === 'public' ? 'Open to anyone' : s.mode === 'sso' ? 'Anyone who signs in can open it' : '');
    const tile = (s) => `<a class="app${s.up ? '' : ' is-down'}" href="${esc(s.url)}" data-host="${esc(s.host)}" title="${esc([s.name, s.description, s.host, access(s)].filter(Boolean).join('\n'))}">
      <span class="app-icon">${s.icon ? `<img src="${esc(s.icon)}" alt="" loading="lazy" data-letter="${esc(s.name[0])}">` : esc(s.name[0])}</span>
      <span class="app-text"><b>${esc(s.name)}</b><span>${esc(s.description || '')}</span></span>
      ${s.up ? '' : '<span class="dot down" role="img" aria-label="Not answering"></span>'}</a>`;
    $('sites').innerHTML = KINDS.map(([kind, title]) => {
      const list = me.sites.filter((s) => kindOf(s) === kind);
      return list.length ? `<div class="app-group"><h2 id="kind-${kind}">${title}</h2><div class="app-list" role="group" aria-labelledby="kind-${kind}">${list.map(tile).join('')}</div></div>` : '';
    }).join('');
    $('sites').querySelector('.app')?.setAttribute('data-tv-autofocus', '');
    // A site whose icon won't load gets its initial instead.
    $('sites').querySelectorAll('img[data-letter]').forEach((img) => {
      img.onload = () => { if (bare(img)) img.classList.add('bare'); };
      img.onerror = () => { img.parentElement.textContent = img.dataset.letter; };
    });
    // Right-click (or long-press, where the browser turns that into a context menu) an app
    // to give someone a link to just that app.
    $('sites').querySelectorAll('.app[data-host]').forEach((a) => {
      const site = me.sites.find((x) => x.host === a.dataset.host);
      if (!me.manage || !site?.share) return;
      a.title += '\nRight-click to make a guest link';
      a.addEventListener('contextmenu', (e) => { e.preventDefault(); passDialog(site.host); });
    });
  }

  // ---------- who used a link or an account ----------
  // The browser's full user agent, one line until it is pressed.
  const uaLine = (ua) => (ua ? `<button type="button" class="ua" title="${esc(ua)}">${esc(ua)}</button>` : '');
  document.addEventListener('click', (e) => { const b = e.target.closest?.('.ua'); if (b) b.classList.toggle('open'); });
  let seenRun = 0;
  async function seenDialog(title, query) {
    const ul = $('seen'), run = ++seenRun;
    $('seen-title').textContent = title;
    ul.innerHTML = '<li class="empty">Loading…</li>';
    $('seen-dialog').showModal();
    const r = await getJson('/api/visitors?' + new URLSearchParams(query)).catch(() => null);
    if (run !== seenRun) return;   // another list was opened meanwhile
    const empty = (text) => { ul.innerHTML = `<li class="empty">${esc(text)}</li>`; };
    if (!r?.ok) return empty(r?.data.error || 'Could not load this. Try again.');
    const when = (t) => new Date(t).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    if (r.data.visitors) {
      if (!r.data.visitors.length) return empty('Nobody recorded yet.');
      ul.innerHTML = r.data.visitors.map((v) => `<li><span class="row-text"><b>${esc([v.ip || 'Unknown address', v.country].filter(Boolean).join(' '))}</b>
        <span>${[v.device, 'first ' + when(v.firstAt), 'active ' + ago(v.at)].filter(Boolean).map(esc).join(' · ')}</span>${uaLine(v.ua)}</span></li>`).join('');
    } else {
      if (!r.data.signins.length) return empty('No sign-ins in the last 90 days.');
      ul.innerHTML = r.data.signins.map((e) => `<li><span class="row-text"><b>${esc([e.ip || 'Unknown address', e.country].filter(Boolean).join(' '))}${e.outcome === 'success' ? '' : ` <span class="chip bad">${esc(e.what)}</span>`}</b>
        <span>${[e.method, e.device, when(e.at)].filter(Boolean).map(esc).join(' · ')}</span>${uaLine(e.ua)}</span></li>`).join('');
    }
  }

  // ---------- guest links ----------
  function extendDialog(p) {
    const d = $('extend-dialog'), okb = $('extend-ok'), msg = $('extend-msg');
    $('extend-text').textContent = `${p.site}${p.label ? ` (${p.label})` : ''}: ${left(p.expiresAt)}. The link stays the same.`;
    msg.hidden = true;
    $('extend-cancel').onclick = () => d.close();
    $('extend-form').onsubmit = async (e) => {
      e.preventDefault();
      msg.hidden = true; busy(okb, true);
      const r = await post('/api/passes/extend', { id: p.id, from: p.expiresAt, hours: Number($('extend-hours').value) });
      busy(okb, false);
      if (!r.ok) { msg.textContent = r.data.error || 'Could not extend the link.'; msg.hidden = false; return; }
      d.close(); toast(`Link extended: ${left(r.data.pass.expiresAt)}`); load();
    };
    d.showModal();
  }
  function left(t) {
    const s = (t - Date.now()) / 1000;
    if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min left`;
    if (s < 86400 * 2) return `${Math.round(s / 3600)} h left`;
    return `${Math.round(s / 86400)} days left`;
  }

  function renderPasses() {
    $('passes-section').hidden = !me.manage;
    if (!me.manage) return;
    const ul = $('passes');
    if (!me.passes.length) {
      ul.innerHTML = '<li class="empty">Right-click an app, or use New link, to let someone use just that app for a while.</li>';
      return;
    }
    ul.innerHTML = me.passes.map((p) => `<li>
      <span class="row-icon">${I.link}</span>
      <span class="row-text"><b>${esc(p.site)}${p.label ? ` <span class="chip">${esc(p.label)}</span>` : ''}</b>
        <span>${esc(left(p.expiresAt))} · ${p.uses ? `opened ${p.uses}×, active ${esc(ago(p.seenAt))}` : 'not opened yet'}</span></span>
      <span class="row-actions">
        <button class="btn ghost icon" data-seen="${esc(p.id)}" title="Who used it (${p.visitors})" aria-label="Who used the link for ${esc(p.label || p.site)}">${I.person}</button>
        <button class="btn sm ghost" data-extend="${esc(p.id)}">Extend</button>
        <button class="btn sm ghost quiet" data-pass="${esc(p.id)}">Turn off</button></span></li>`).join('');
    const passOf = (id) => me.passes.find((p) => p.id === id);
    ul.querySelectorAll('[data-seen]').forEach((b) => { b.onclick = () => { const p = passOf(b.dataset.seen); seenDialog(`Who used ${p.label || p.site}`, { pass: p.id }); }; });
    ul.querySelectorAll('[data-extend]').forEach((b) => { b.onclick = () => extendDialog(passOf(b.dataset.extend)); });
    ul.querySelectorAll('[data-pass]').forEach((b) => {
      b.onclick = async () => {
        busy(b, true);
        const r = await post('/api/passes/end', { id: b.dataset.pass });
        r.ok ? (toast('Link turned off'), load()) : (busy(b, false), toast(r.data.error, true));
      };
    });
  }

  function passDialog(host) {
    const d = $('pass-dialog'), okb = $('pass-ok'), msg = $('pass-msg');
    const shareable = me.sites.filter((s) => s.share);
    checks($('pass-sites'), shareable.map((s) => ({ value: s.host, label: s.name, hint: s.description })), host ? [host] : []);
    $('pass-label').value = '';
    $('pass-make').hidden = false; $('pass-done').hidden = true; msg.hidden = true;
    okb.innerHTML = '<span>Create link</span>'; okb.className = 'btn primary'; okb.disabled = false;
    $('pass-cancel').textContent = 'Cancel';
    let url = null;
    d.showModal();
    setTimeout(() => $('pass-label').focus(), 30);
    $('pass-cancel').onclick = (e) => { e.preventDefault(); d.close(); };
    d.onclose = () => { if (url) load(); };
    $('pass-form').onsubmit = async (e) => {
      e.preventDefault();
      if (url) return copy(url, 'pass-url');
      const hosts = picked($('pass-sites'));
      if (!hosts.length) { msg.textContent = 'Pick at least one app.'; msg.hidden = false; return; }
      msg.hidden = true; busy(okb, true);
      const r = await post('/api/passes/create', { hosts, label: $('pass-label').value, hours: Number($('pass-hours').value) });
      busy(okb, false);
      if (!r.ok) { msg.textContent = r.data.error || 'Could not make the link.'; msg.hidden = false; return; }
      url = r.data.url;
      $('pass-url').value = url;
      $('pass-make').hidden = true; $('pass-done').hidden = false;
      okb.innerHTML = `${I.link}<span>Copy link</span>`; okb.className = 'btn'; $('pass-cancel').textContent = 'Done';
      copy(url, 'pass-url');
    };
    $('pass-url').onfocus = () => $('pass-url').select();
  }
  async function copy(text, field, what = 'Link') {
    try { await navigator.clipboard.writeText(text); toast(`${what} copied`); }
    catch { $(field).focus(); $(field).select(); toast(`Select the ${what.toLowerCase()} and copy it`, true); }
  }
  // A list of checkboxes (apps, scopes) and what is ticked in it.
  function checks(el, items, on = []) {
    el.innerHTML = items.length ? items.map((i) => `<label class="check"><input type="checkbox" value="${esc(i.value)}"${on.includes(i.value) ? ' checked' : ''}>
      <span><b>${esc(i.label)}</b>${i.hint ? `<small>${esc(i.hint)}</small>` : ''}</span></label>`).join('')
      : '<p class="muted small">No apps can be shared yet.</p>';
  }
  const picked = (el) => [...el.querySelectorAll('input:checked')].map((i) => i.value);
  const until = (t) => new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

  // ---------- people ----------
  function renderPeople() {
    $('people-section').hidden = !me.manage;
    if (!me.manage) return;
    const ul = $('people');
    if (!me.members.length) {
      ul.innerHTML = '<li class="empty">Add someone to give them their own sign-in for chosen apps, for good or until a date.</li>';
      return;
    }
    ul.innerHTML = me.members.map((m) => {
      const state = !m.active ? '<span class="chip bad">Ended</span>' : !m.passkeys ? '<span class="chip">Invited</span>' : '';
      const when = !m.active ? `ended ${esc(until(m.expiresAt))}` : m.expiresAt ? `until ${esc(until(m.expiresAt))}` : 'no end date';
      return `<li data-id="${esc(m.id)}">
        <span class="row-icon">${I.person}</span>
        <span class="row-text"><b>${esc(m.name)} ${state}</b>
          <span>${esc(m.sites.join(', ') || 'No apps')} · ${when} · ${m.seenAt ? 'active ' + esc(ago(m.seenAt)) : 'not signed in yet'}</span></span>
        <span class="row-actions">
          <button class="btn ghost icon" data-seen title="Sign-ins" aria-label="Sign-ins of ${esc(m.name)}">${I.clock}</button>
          <button class="btn ghost icon" data-invite title="New invite link" aria-label="New invite link for ${esc(m.name)}">${I.link}</button>
          <button class="btn ghost icon" data-edit title="Edit" aria-label="Edit ${esc(m.name)}">${I.pencil}</button>
          <button class="btn ghost icon quiet" data-remove title="Remove" aria-label="Remove ${esc(m.name)}">${I.trash}</button>
        </span></li>`;
    }).join('');
    ul.querySelectorAll('li[data-id]').forEach((li) => {
      const m = me.members.find((x) => x.id === li.dataset.id);
      li.querySelector('[data-seen]').onclick = () => seenDialog(`Sign-ins of ${m.name}`, { member: m.id });
      li.querySelector('[data-edit]').onclick = () => personDialog(m);
      li.querySelector('[data-invite]').onclick = () => ask({
        title: `New invite for ${m.name}?`, ok: 'Make link',
        text: m.invitePending ? 'The last invite link stops working.' : 'Use it to add a passkey on another device. Their current passkeys keep working.',
        run: async () => {
          const r = await post('/api/members/invite', { id: m.id });
          if (!r.ok) return r.data.error;
          personDialog(m, r.data.invite);
          return null;
        },
      });
      li.querySelector('[data-remove]').onclick = () => ask({
        title: `Remove ${m.name}?`, ok: 'Remove', danger: true,
        text: 'Their passkeys and sign-ins stop working at once.',
        run: async () => { const r = await post('/api/members/remove', { id: m.id }); return r.ok ? null : r.data.error; },
      }).then((ok) => { if (ok) { toast('Removed'); load(); } });
    });
  }

  // Add (no member), edit (member), or show a fresh invite link (member + invite).
  function personDialog(m, invite) {
    const d = $('person-dialog'), okb = $('person-ok'), msg = $('person-msg');
    const shareable = me.sites.filter((s) => s.share);
    $('person-title').textContent = m ? m.name : 'Add a person';
    $('person-text').hidden = !!m;
    $('person-name').value = m ? m.name : '';
    checks($('person-sites'), shareable.map((s) => ({ value: s.host, label: s.name, hint: s.description })), m ? m.hosts : []);
    $('person-days').value = m && !m.expiresAt ? '0' : m ? '' : '0';
    if (m && m.expiresAt) $('person-days').insertAdjacentHTML('afterbegin', '<option value="" selected data-keep>Keep the current end date</option>');
    let url = invite || null;
    const done = (link) => {
      url = link; $('person-url').value = link;
      $('person-make').hidden = true; $('person-done').hidden = false; $('person-text').hidden = true;
      okb.innerHTML = `${I.link}<span>Copy link</span>`; okb.className = 'btn'; $('person-cancel').textContent = 'Done';
    };
    $('person-make').hidden = false; $('person-done').hidden = true; msg.hidden = true;
    okb.innerHTML = `<span>${m ? 'Save' : 'Add and get invite'}</span>`; okb.className = 'btn primary'; okb.disabled = false;
    $('person-cancel').textContent = 'Cancel';
    if (url) done(url);
    d.showModal();
    if (!url) setTimeout(() => $('person-name').focus(), 30);
    $('person-cancel').onclick = (e) => { e.preventDefault(); d.close(); };
    d.onclose = () => { d.querySelectorAll('[data-keep]').forEach((o) => o.remove()); load(); };
    $('person-form').onsubmit = async (e) => {
      e.preventDefault();
      if (url) return copy(url, 'person-url');
      const hosts = picked($('person-sites')), name = $('person-name').value.trim(), days = $('person-days').value;
      if (!name) { msg.textContent = 'Give them a name.'; msg.hidden = false; return; }
      if (!hosts.length) { msg.textContent = 'Pick at least one app.'; msg.hidden = false; return; }
      msg.hidden = true; busy(okb, true);
      const body = { name, hosts, ...(days === '' ? {} : { days: Number(days) }) };
      const r = await post(m ? '/api/members/update' : '/api/members/create', m ? { id: m.id, ...body } : body);
      busy(okb, false);
      if (!r.ok) { msg.textContent = r.data.error || 'That did not work.'; msg.hidden = false; return; }
      if (m) { toast('Saved'); d.close(); return; }
      done(r.data.invite);
      copy(r.data.invite, 'person-url');
    };
    $('person-url').onfocus = () => $('person-url').select();
  }

  // ---------- API keys ----------
  // The three endpoints a key calls most, so unneeded scopes are easy to spot.
  const topUsage = (u = {}) => {
    const top = Object.entries(u).sort((a, b) => b[1] - a[1]).slice(0, 3);
    return top.length ? `<span class="mono muted">${top.map(([p, n]) => `${esc(p.slice(3))} ${n}`).join(' · ')}</span>` : '';
  };
  function renderApiKeys() {
    $('api-keys').hidden = !me.manage || !me.api;
    if (!me.manage || !me.api) return;
    $('api-docs').href = me.api + '/';
    const ul = $('apikeys');
    if (!me.apikeys.length) {
      ul.innerHTML = `<li class="empty">Make a key to read stats, app data (fares, media, VPN, resources), connect an MCP client or use the web tools at ${esc(me.api.replace('https://', ''))}.</li>`;
      return;
    }
    ul.innerHTML = me.apikeys.map((k) => `<li>
      <span class="row-icon">${I.code}</span>
      <span class="row-text"><b>${esc(k.name)} <span class="chip mono">…${esc(k.hint)}</span>${k.ending ? ' <span class="chip accent" title="Make a new key if something still uses this one">ends soon</span>' : ''}${k.idle ? ' <span class="chip accent" title="Not used for 30 days: revoke it if nothing needs it">unused 30 days</span>' : ''}</b>
        <span>${k.scopes.map(esc).join(', ')} · ${k.expiresAt ? 'until ' + esc(until(k.expiresAt)) : 'no end date'} · ${k.lastUsedAt ? `used ${esc(ago(k.lastUsedAt))}, ${k.uses} call${k.uses === 1 ? '' : 's'}` : 'never used'}</span>
        ${topUsage(k.usage)}</span>
      <span class="row-actions">
        <button class="btn ghost icon" data-edit="${esc(k.id)}" title="Edit" aria-label="Edit ${esc(k.name)}">${I.pencil}</button>
        <button class="btn ghost icon quiet" data-revoke="${esc(k.id)}" title="Revoke" aria-label="Revoke ${esc(k.name)}">${I.trash}</button>
      </span></li>`).join('');
    ul.querySelectorAll('[data-edit]').forEach((b) => { b.onclick = () => apikeyDialog(me.apikeys.find((x) => x.id === b.dataset.edit)); });
    ul.querySelectorAll('[data-revoke]').forEach((b) => {
      const k = me.apikeys.find((x) => x.id === b.dataset.revoke);
      b.onclick = () => ask({
        title: `Revoke “${k.name}”?`, ok: 'Revoke', danger: true, text: 'Anything using it stops working at once.',
        run: async () => { const r = await post('/api/apikeys/revoke', { id: k.id }); return r.ok ? null : r.data.error; },
      }).then((ok) => { if (ok) { toast('Key revoked'); load(); } });
    });
  }

  // With `edit` (a key from the list): change its name and scopes; the key itself stays the same.
  function apikeyDialog(edit) {
    const d = $('apikey-dialog'), okb = $('apikey-ok'), msg = $('apikey-msg');
    checks($('apikey-scopes'), Object.entries(me.scopes).map(([k, v]) => ({ value: k, label: k, hint: v })), edit ? edit.scopes : ['health']);
    $('apikey-name').value = edit ? edit.name : '';
    $('apikey-title').textContent = edit ? 'Edit API key' : 'New API key';
    $('apikey-days-field').hidden = !!edit;
    $('apikey-make').hidden = false; $('apikey-done').hidden = true; $('apikey-text').hidden = false; msg.hidden = true;
    okb.innerHTML = `<span>${edit ? 'Save' : 'Create key'}</span>`; okb.className = 'btn primary'; okb.disabled = false;
    $('apikey-cancel').textContent = 'Cancel';
    let key = null;
    d.showModal();
    setTimeout(() => $('apikey-name').focus(), 30);
    $('apikey-cancel').onclick = (e) => { e.preventDefault(); d.close(); };
    d.onclose = () => { $('apikey-value').value = ''; key = null; load(); };
    $('apikey-form').onsubmit = async (e) => {
      e.preventDefault();
      if (key) return copy(key, 'apikey-value', 'Key');
      const scopes = picked($('apikey-scopes')), name = $('apikey-name').value.trim();
      if (!name) { msg.textContent = 'Name the key.'; msg.hidden = false; return; }
      if (!scopes.length) { msg.textContent = 'Pick at least one scope.'; msg.hidden = false; return; }
      msg.hidden = true; busy(okb, true);
      if (edit) {
        const r = await post('/api/apikeys/edit', { id: edit.id, name, scopes });
        busy(okb, false);
        if (!r.ok) { msg.textContent = r.data.error || 'Could not save the key.'; msg.hidden = false; return; }
        toast('Key saved'); d.close(); return;
      }
      const r = await post('/api/apikeys/create', { name, scopes, days: Number($('apikey-days').value) });
      busy(okb, false);
      if (!r.ok) { msg.textContent = r.data.error || 'Could not make the key.'; msg.hidden = false; return; }
      key = r.data.key;
      $('apikey-value').value = key;
      $('apikey-make').hidden = true; $('apikey-done').hidden = false; $('apikey-text').hidden = true;
      okb.innerHTML = `${I.key}<span>Copy key</span>`; okb.className = 'btn'; $('apikey-cancel').textContent = 'Done';
      copy(key, 'apikey-value', 'Key');
    };
    $('apikey-value').onfocus = () => $('apikey-value').select();
  }

  function renderKeys() {
    const ul = $('keys');
    if (!me.keys.length) {
      ul.innerHTML = '<li class="empty">No security keys yet. Add your YubiKey to protect every app with it.</li>';
      return;
    }
    const transports = { usb: 'USB', nfc: 'NFC', ble: 'Bluetooth', internal: 'Built-in', hybrid: 'Phone' };
    ul.innerHTML = me.keys.map((k) => {
      const via = (k.transports || []).map((t) => transports[t]).filter(Boolean).join(', ');
      return `<li data-id="${esc(k.id)}">
        <span class="row-icon accent">${I.key}</span>
        <span class="row-text"><b>${esc(k.name)}</b>
          <span>Added ${esc(ago(k.createdAt))} · last used ${esc(ago(k.lastUsedAt))}${via ? ' · ' + esc(via) : ''}</span></span>
        <span class="row-actions">
          ${me.manage ? `<button class="btn ghost icon" data-rename title="Rename" aria-label="Rename ${esc(k.name)}">${I.pencil}</button>` : ''}
          ${me.removeKeys ? `<button class="btn ghost icon quiet" data-remove title="Remove" aria-label="Remove ${esc(k.name)}">${I.trash}</button>` : ''}
        </span></li>`;
    }).join('');
    ul.querySelectorAll('li[data-id]').forEach((li) => {
      const k = me.keys.find((x) => x.id === li.dataset.id);
      const rename = li.querySelector('[data-rename]'), remove = li.querySelector('[data-remove]');
      if (rename) rename.onclick = () => ask({
        title: 'Rename key', ok: 'Save', input: k.name,
        run: async (name) => { const r = await post('/api/keys/rename', { id: k.id, name }); return r.ok ? null : r.data.error; },
      }).then((ok) => ok && load());
      // The last key can't go: that would quietly let GitHub alone sign in again.
      if (remove) remove.onclick = () => (me.keys.length === 1
        ? toast('This is your only key. Add another one before removing it.', true)
        : ask({
          title: `Remove “${k.name}”?`, ok: 'Remove', danger: true,
          text: 'It will no longer sign you in. You can add it again later.',
          run: async () => { const r = await post('/api/keys/delete', { id: k.id }); return r.ok ? null : r.data.error; },
        }).then((ok) => { if (ok) { toast('Key removed'); load(); } }));
    });
  }

  // Long lists show their first rows and a button for the rest.
  const SHORT = 4;
  function more(id, all, total) {
    $(id).hidden = total <= SHORT;
    $(id).textContent = all ? 'Show fewer' : `Show all ${total}`;
    $(id).setAttribute('aria-expanded', String(all));
  }

  let sessionsAll = false;
  function renderSessions() {
    more('sessions-more', sessionsAll, me.sessions.length);
    $('sessions').innerHTML = (sessionsAll ? me.sessions : me.sessions.slice(0, SHORT)).map((s) => `<li>
      <span class="row-icon">${/iOS|Android/.test(s.device) ? I.phone : I.laptop}</span>
      <span class="row-text"><b>${esc(s.device)}${s.current ? ' <span class="chip accent">This device</span>' : ''}</b>
        <span>${esc(method(s.amr))} · active ${esc(ago(s.seenAt))}</span></span>
      ${s.current || !me.manage ? '' : `<button class="btn sm ghost quiet" data-key="${esc(s.key)}">Sign out</button>`}</li>`).join('');
    $('sessions').querySelectorAll('[data-key]').forEach((b) => {
      b.onclick = async () => {
        busy(b, true);
        const r = await post('/api/sessions/end', { key: b.dataset.key });
        r.ok ? (toast('Signed out that device'), load()) : (busy(b, false), toast(r.data.error, true));
      };
    });
    $('logout-all').hidden = me.sessions.length < 2 || !me.manage;
  }

  // ---------- sign-in activity ----------
  // Every sign-in attempt the gateway logged for this account (and those that named none):
  // the newest few, or all the portal was given.
  let signinsAll = false;
  function renderSignins() {
    $('signins-section').hidden = !me.manage;
    if (!me.manage) return;
    const list = me.signins || [], ul = $('signins');
    const failed = me.signinsFailed || 0;
    $('account-count').hidden = !failed; $('account-count').textContent = failed; $('account-count').title = `${failed} failed sign-ins in the last 24 h`;
    $('signins-sub').textContent = failed ? `${failed} failed in the last 24 h` : '';
    $('signins-sub').classList.toggle('bad', failed > 0);
    more('signins-more', signinsAll, list.length);
    ul.classList.toggle('scroll', signinsAll);
    if (!list.length) { ul.innerHTML = '<li class="empty">No sign-ins logged yet. Every attempt from now on shows here, failed ones too.</li>'; return; }
    const names = Object.fromEntries(me.sites.map((s) => [s.host, s.name]));
    const flags = { new_address: 'New address', locked_address: 'Address locked out', locked_account: 'Account locked out', cross_site: 'Loaded by another site' };
    ul.innerHTML = (signinsAll ? list : list.slice(0, SHORT)).map((e) => {
      const bad = e.outcome === 'failure' || e.outcome === 'blocked';
      const icon = e.outcome === 'success' ? I.check : e.outcome === 'pending' ? I.clock : e.outcome === 'blocked' ? I.lock : I.cross;
      const chips = (e.flags || []).map((f) => `<span class="chip${f === 'new_address' ? ' accent' : f === 'cross_site' ? '' : ' bad'}">${esc(flags[f] || f)}</span>`).join(' ');
      const where = [e.ip, e.country].filter(Boolean).join(' ');
      const detail = [e.method, e.user, e.device, where, e.site && 'for ' + (names[e.site] || e.site), ago(e.at)].filter(Boolean);
      return `<li><span class="row-icon${bad ? ' bad' : ''}">${icon}</span>
        <span class="row-text"><b>${esc(e.what)}${bad && e.reason ? ': ' + esc(e.reason) : ''} ${chips}</b>
          <span>${detail.map(esc).join(' · ')}</span>${uaLine(e.ua)}</span></li>`;
    }).join('');
  }

  async function load() {
    const r = await fetch('/api/me');
    if (r.status === 401) return location.replace('/login');
    me = await r.json();
    $('who').textContent = me.login;
    $('avatar').src = me.avatar;
    $('me').hidden = false;
    renderSetup(); renderSites(); renderPasses(); renderPeople(); renderApiKeys(); renderKeys(); renderSessions(); renderSignins();
    document.querySelector('main').removeAttribute('aria-busy');
    if (!loaded) { loaded = true; tvFocus(); }
  }

  function portalPage() {
    showView();
    window.addEventListener('hashchange', showView);
    load().catch(() => toast('Could not load your account. Reload to try again.', true));
    $('key-add').onclick = () => addKey();
    $('pass-add').onclick = () => passDialog();
    $('person-add').onclick = () => personDialog();
    $('apikey-add').onclick = () => apikeyDialog();
    $('sessions-more').onclick = () => { sessionsAll = !sessionsAll; renderSessions(); };
    $('signins-more').onclick = () => { signinsAll = !signinsAll; renderSignins(); };
    $('logout').onclick = () => post('/logout').then(() => location.replace('/login'));
    $('logout-all').onclick = () => ask({
      title: 'Sign out everywhere?', ok: 'Sign out all', danger: true,
      text: 'Every browser signed in to spherein.space, including this one, will need to sign in again.',
      run: async () => { const r = await post('/logout-all'); return r.ok ? null : r.data.error; },
    }).then((ok) => ok && location.replace('/login'));
    // Coming back to the tab: refresh status and "last active".
    document.addEventListener('visibilitychange', () => { if (!document.hidden && me) load().catch(() => {}); });
  }

  // ---------- an invite: make a passkey ----------
  function invitePage() {
    const btn = $('invite-create'), msg = $('msg');
    if (!btn) return;
    if (!browserSupportsWebAuthn()) {
      btn.disabled = true; msg.textContent = 'This browser can’t make passkeys. Open the link in a current browser on your phone or computer.'; msg.hidden = false;
      return;
    }
    btn.onclick = async () => {
      msg.hidden = true; busy(btn, true, 'Follow your device…');
      try {
        const opts = await post('/invite/options');
        if (!opts.ok) throw new Error(opts.data.error || 'Could not start.');
        const response = await startRegistration({ optionsJSON: opts.data });
        const v = await post('/invite/verify', { response });
        if (!v.ok) throw new Error(v.data.error || 'The passkey could not be saved.');
        busy(btn, true, 'Done');
        location.href = v.data.next || '/';
      } catch (e) {
        busy(btn, false);
        msg.textContent = e?.name === 'NotAllowedError' ? 'Cancelled, or it took too long. Try again.'
          : e?.name === 'InvalidStateError' ? 'This device already has your passkey. Sign in with it instead.' : keyError(e);
        msg.hidden = false;
      }
    };
  }

  // ---------- a member's page ----------
  function memberPage() {
    $('logout').onclick = () => post('/logout').then(() => location.replace('/login'));
    document.querySelectorAll('img[data-letter]').forEach((img) => { img.onerror = () => { img.parentElement.textContent = img.dataset.letter; }; });
    tvFocus();
  }

  const page = document.querySelector('main')?.dataset.page;
  if (page === 'login') loginPage();
  else if (page === 'link') linkPage();
  else if (page === 'portal') portalPage();
  else if (page === 'invite') invitePage();
  else if (page === 'member') memberPage();
})();
