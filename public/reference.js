// The api.spherein.space reference: renders /openapi.json as a three-part page (navigation,
// docs, code samples) with a request client. The key you paste stays in this page's memory,
// or this tab's sessionStorage if you tick "Remember in this tab"; it is only ever sent to
// this API, in the Authorization header.
(() => {
  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const KEYS_URL = document.body.dataset.keys || '/';
  const STORE = 'sphere.api.key';
  const I = {
    search: '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    menu: '<svg viewBox="0 0 24 24"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
    play: '<svg viewBox="0 0 24 24"><path d="M7 5v14l11-7z"/></svg>',
    copy: '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/></svg>',
    chev: '<svg viewBox="0 0 24 24"><path d="m9 6 6 6-6 6"/></svg>',
    x: '<svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg>',
    ext: '<svg viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
    doc: '<svg viewBox="0 0 24 24"><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/></svg>',
  };

  let key = '', remember = false;
  try { key = sessionStorage.getItem(STORE) || ''; remember = !!key; } catch { /* storage off: memory only */ }
  function setKey(v, keep = remember) {
    key = String(v || '').trim(); remember = keep;
    try { if (remember && key) sessionStorage.setItem(STORE, key); else sessionStorage.removeItem(STORE); } catch { /* fine */ }
    $$('[data-key-input]').forEach((el) => { if (el.value !== key) el.value = key; });
    $$('[data-remember]').forEach((el) => { el.checked = remember; });
    const dot = $('#key-dot'), label = $('#key-label');
    if (dot) { dot.classList.toggle('on', !!key); label.textContent = key ? 'Key set' : 'Add key'; }
  }

  let toastTimer;
  function toast(text) {
    let t = $('.toast');
    if (!t) { t = document.createElement('div'); t.className = 'toast'; t.setAttribute('role', 'status'); }
    (document.querySelector('dialog[open]') || document.body).appendChild(t);
    t.textContent = text; t.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 2200);
  }
  async function copy(text, what = 'Copied') {
    try { await navigator.clipboard.writeText(text); toast(what); } catch { toast('Copy failed: select it by hand'); }
  }

  // A small Markdown subset: paragraphs, **bold**, *em*, `code`.
  const inline = (s) => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/\*([^*]+)\*/g, '<em>$1</em>');
  const md = (text) => String(text || '').split(/\n{2,}/).map((p) => `<p>${inline(p)}</p>`).join('');

  // JSON with colours.
  function hl(text) {
    return esc(text).replace(/(&quot;(?:\\.|[^\\&]|&(?!quot;))*?&quot;)(\s*:)?|\b(true|false|null)\b|-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/g,
      (m, str, colon, lit) => (str ? `<span class="${colon ? 'j-k' : 'j-s'}">${str}</span>${colon || ''}` : lit ? `<span class="j-l">${m}</span>` : `<span class="j-n">${m}</span>`));
  }

  let spec, server, ops = [];
  const schemas = () => spec.components?.schemas || {};
  const refName = (s) => (s?.$ref ? s.$ref.split('/').pop() : null);
  const resolve = (s, seen = 0) => (s?.$ref && seen < 10 ? resolve(schemas()[refName(s)], seen + 1) : s || {});
  function merged(s) {
    s = resolve(s);
    if (!s.allOf) return s;
    const out = { type: 'object', properties: {} };
    for (const part of s.allOf) { const r = merged(part); Object.assign(out.properties, r.properties || {}); if (r.description && !out.description) out.description = r.description; }
    return out;
  }
  function typeOf(s) {
    const name = refName(s);
    s = merged(s);
    let t = Array.isArray(s.type) ? s.type.filter((x) => x !== 'null') : [s.type];
    const nullable = Array.isArray(s.type) && s.type.includes('null');
    let out = t[0] || (s.properties ? 'object' : 'any');
    if (out === 'array') { const iname = refName(s.items); out = `array<${iname || typeOf(s.items)}>`; }
    else if (name && out === 'object') out = name;
    if (s.format) out += ` · ${s.format}`;
    return nullable ? `${out} | null` : out;
  }
  function example(s, depth = 0) {
    s = merged(s);
    if (depth > 6) return null;
    if (s.example !== undefined) return s.example;
    if (s.default !== undefined) return s.default;
    if (s.enum) return s.enum[0];
    const t = Array.isArray(s.type) ? s.type.find((x) => x !== 'null') : s.type || (s.properties ? 'object' : null);
    if (t === 'object') {
      const o = {};
      for (const [k, v] of Object.entries(s.properties || {})) o[k] = example(v, depth + 1);
      return o;
    }
    if (t === 'array') return s.items && Object.keys(s.items).length ? [example(s.items, depth + 1)] : [];
    if (t === 'string') return s.format === 'date-time' ? new Date(Math.floor(Date.now() / 60e3) * 60e3).toISOString() : s.format === 'uri' ? 'https://example.com/' : 'string';
    if (t === 'number' || t === 'integer') return 0;
    if (t === 'boolean') return true;
    return null;
  }
  function props(s, depth = 0) {
    s = merged(s);
    const items = s.type === 'array' || (Array.isArray(s.type) && s.type.includes('array')) ? merged(s.items) : null;
    const target = items && items.properties ? items : s;
    const entries = Object.entries(target.properties || {});
    if (!entries.length || depth > 4) return '';
    return entries.map(([k, v]) => {
      const r = merged(v);
      const inner = (r.properties || (r.items && merged(r.items).properties)) ? props(v, depth + 1) : '';
      return `<div class="prop"><div class="param-top"><b>${esc(k)}</b><i>${esc(typeOf(v))}</i></div>
        ${r.description ? `<p>${inline(r.description)}</p>` : ''}
        ${r.enum ? `<p class="enum">One of ${r.enum.map((e) => `<code>${esc(e)}</code>`).join(' ')}</p>` : ''}
        ${inner ? `<div class="nested">${inner}</div>` : ''}</div>`;
    }).join('');
  }

  // ---------- code samples ----------
  const LANGS = ['cURL', 'JavaScript', 'Python', 'PowerShell'];
  let lang = 'cURL';
  try { lang = localStorage.getItem('sphere.api.lang') || 'cURL'; } catch { /* fine */ }
  if (!LANGS.includes(lang)) lang = 'cURL';
  function sampleValues(op) {
    const v = {};
    for (const p of op.parameters || []) {
      if (p.in === 'path') v[p.name] = p.example ?? (p.name === 'id' ? 'home' : p.name);
      else if (p.required || p.example !== undefined) v[p.name] = p.example ?? p.schema?.default ?? '';
    }
    return v;
  }
  function buildUrl(op, values) {
    let path = op.path;
    const q = new URLSearchParams();
    for (const p of op.parameters || []) {
      const val = values[p.name];
      if (p.in === 'path') path = path.replace(`{${p.name}}`, encodeURIComponent(val || `{${p.name}}`));
      else if (val !== undefined && val !== '') q.set(p.name, val);
    }
    const qs = q.toString();
    return { path, query: qs, full: server + path + (qs ? `?${qs}` : '') };
  }
  function sample(op, which) {
    const values = sampleValues(op), u = buildUrl(op, values);
    const query = (op.parameters || []).filter((p) => p.in === 'query' && values[p.name] !== undefined && values[p.name] !== '');
    // A write (x-write): POST with a body of the first type it takes, from a file. No "Test request".
    if (op['x-write']) {
      const type = Object.keys(op.requestBody?.content || {})[0] || 'application/json', file = type === 'application/json' ? 'body.json' : `image.${type.split('/')[1] || 'bin'}`;
      if (which === 'cURL') return `curl -X POST '${u.full}' \\\n  -H "Authorization: Bearer $SPHERE_API_KEY" \\\n  -H 'Content-Type: ${type}' \\\n  --data-binary @${file}`;
      if (which === 'JavaScript') return `import fs from 'node:fs';\n\nconst res = await fetch('${u.full}', {\n  method: 'POST',\n  headers: { Authorization: \`Bearer \${process.env.SPHERE_API_KEY}\`, 'Content-Type': '${type}' },\n  body: fs.readFileSync('${file}'),\n});\nconst data = await res.json();`;
      if (which === 'Python') return `import os, requests\n\nr = requests.post(\n    '${u.full}',\n    data=open('${file}', 'rb').read(),\n    headers={'Authorization': f"Bearer {os.environ['SPHERE_API_KEY']}", 'Content-Type': '${type}'},\n    timeout=120,\n)\nprint(r.json())`;
      return `$headers = @{ Authorization = "Bearer $env:SPHERE_API_KEY" }\nInvoke-RestMethod -Method Post -Uri '${u.full}' -Headers $headers -ContentType '${type}' -InFile '${file}'`;
    }
    if (which === 'cURL') return `curl '${u.full}' \\\n  -H "Authorization: Bearer $SPHERE_API_KEY"`;
    if (which === 'JavaScript') return `const res = await fetch('${u.full}', {\n  headers: { Authorization: \`Bearer \${process.env.SPHERE_API_KEY}\` },\n});\nconst data = await res.json();`;
    if (which === 'Python') {
      const params = query.length ? `\n    params={${query.map((p) => `'${p.name}': ${JSON.stringify(values[p.name])}`).join(', ')}},` : '';
      return `import os, requests\n\nr = requests.get(\n    '${server}${u.path}',${params}\n    headers={'Authorization': f"Bearer {os.environ['SPHERE_API_KEY']}"},\n    timeout=30,\n)\nprint(r.json())`;
    }
    return `$headers = @{ Authorization = "Bearer $env:SPHERE_API_KEY" }\nInvoke-RestMethod -Uri '${u.full}' -Headers $headers`;
  }

  // ---------- page ----------
  function render() {
    const info = spec.info || {};
    server = (spec.servers?.[0]?.url || location.origin).replace(/\/$/, '');
    // Same origin in practice; if the spec names another host, still send requests here.
    if (new URL(server).host !== location.host) server = location.origin;
    for (const [path, item] of Object.entries(spec.paths || {})) {
      for (const [method, op] of Object.entries(item)) ops.push({ ...op, method, path, id: op.operationId || `${method}-${path}` });
    }
    const tags = (spec.tags || []).map((t) => ({ ...t, ops: ops.filter((o) => (o.tags || [])[0] === t.name) })).filter((t) => t.ops.length);
    const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-');
    const paras = String(info.description || '').split(/\n{2,}/);

    document.body.innerHTML = `
    <header class="bar">
      <button class="icon-btn" id="menu" aria-label="Menu">${I.menu}</button>
      <a class="brand" href="#introduction"><img src="/static/favicon-64.png" alt="" width="24" height="24"><span>${esc(info.title || 'API')}</span></a>
      <span class="ver">v${esc(info.version || '1')}</span>
      <span class="grow"></span>
      <button class="ghost-btn" id="key-btn" title="API key"><span class="keydot" id="key-dot"></span><span id="key-label">Add key</span></button>
      <a class="ghost-btn" href="${esc(KEYS_URL)}" target="_blank" rel="noopener">${I.ext}<span class="label">Get a key</span></a>
      <a class="icon-btn" href="/openapi.json" target="_blank" rel="noopener" title="OpenAPI document" aria-label="OpenAPI document">${I.doc}</a>
    </header>
    <div class="layout">
      <nav class="side" id="side" aria-label="Endpoints">
        <label class="search">${I.search}<input id="q" type="search" placeholder="Search" autocomplete="off" aria-label="Search endpoints"></label>
        <div class="nav">
          <a href="#introduction" data-nav="introduction"><span>Introduction</span></a>
          <a href="#authentication" data-nav="authentication"><span>Authentication</span></a>
        </div>
        ${tags.map((t) => `<div class="nav-group" data-group>
          <div class="nav-title">${esc(t.name)}</div>
          <div class="nav">${t.ops.map((o) => `<a href="#${esc(o.id)}" data-nav="${esc(o.id)}" data-text="${esc(`${o.summary} ${o.path} ${t.name}`.toLowerCase())}">
            <span class="m">${esc(o.method)}</span><span>${esc(o.summary)}</span></a>`).join('')}</div></div>`).join('')}
        <div class="nav-group"><div class="nav-title">Reference</div><div class="nav"><a href="#models" data-nav="models"><span>Models</span></a></div></div>
      </nav>
      <main class="content">
        <section class="sec intro" id="introduction">
          <h1>${esc(info.title || 'API')}</h1>
          <p class="lead">${inline(paras[0] || '')}</p>
          <div class="server"><span>Base URL</span><code>${esc(server)}</code><span class="grow"></span>
            <button class="icon-btn" data-copy="${esc(server)}" aria-label="Copy base URL">${I.copy}</button></div>
          <div class="md">${md(paras.slice(1).filter((p) => !/^\*\*Authentication/.test(p)).join('\n\n'))}</div>
        </section>
        <section class="sec" id="authentication">
          <div class="tag-head"><h2>Authentication</h2>
            <p>Every <code>/v1</code> endpoint needs an API key. Make one in the portal under <b>API keys</b>, pick its scopes, and send it as <code>Authorization: Bearer &lt;key&gt;</code>. Keys never go in the URL.</p></div>
          <div class="card auth-card">
            <label class="field">API key for the request client
              <input class="input" type="password" data-key-input placeholder="sph_…" autocomplete="off" spellcheck="false"></label>
            <div class="row">
              <label class="check"><input type="checkbox" data-remember>Remember in this tab</label>
              <span class="grow"></span>
              <button class="ghost-btn" id="key-clear">Clear</button>
              <a class="ghost-btn" href="${esc(KEYS_URL)}" target="_blank" rel="noopener">${I.ext}<span>Get a key</span></a>
            </div>
            <p class="note">The key stays in this page (or this tab, if remembered) and is only sent to ${esc(location.host)}.</p>
          </div>
        </section>
        ${tags.map((t) => `<section class="sec" id="tag-${esc(slug(t.name))}">
          <div class="tag-head"><h2>${esc(t.name)}</h2>${t.description ? `<p>${inline(t.description)}</p>` : ''}</div>
          ${t.ops.map(opHtml).join('')}
        </section>`).join('')}
        <section class="sec" id="models">
          <div class="tag-head"><h2>Models</h2><p>The shapes the endpoints answer with.</p></div>
          <div class="resp models">${Object.keys(schemas()).map((name) => `<details id="model-${esc(name)}"><summary><b>${esc(name)}</b>${I.chev}</summary>
            <div class="schema">${props({ $ref: `#/components/schemas/${name}` }) || `<p class="sub">${esc(typeOf({ $ref: `#/components/schemas/${name}` }))}</p>`}</div></details>`).join('')}</div>
        </section>
      </main>
    </div>
    ${clientHtml()}`;
    wire();
  }

  function opHtml(o) {
    const params = o.parameters || [];
    const ex = example(resolve(o.responses?.[200]?.content?.['application/json']?.schema));
    return `<article class="op cols" id="${esc(o.id)}">
      <div>
        <h3>${esc(o.summary)}</h3>
        <div class="path"><span class="m">${esc(o.method)}</span><span>${esc(o.path)}</span>${o['x-scope'] ? `<span class="scope">scope: ${esc(o['x-scope'])}</span>` : ''}</div>
        <div class="desc">${md(String(o.description || '').replace(/\n\nScope: `[^`]*`\.$/, ''))}</div>
        ${params.length ? `<div class="block-title">Parameters</div><div class="params">${params.map((p) => `<div class="param">
          <div class="param-top"><b>${esc(p.name)}</b><i>${esc(p.in)} · ${esc(typeOf(p.schema))}</i>${p.required ? '<span class="req">required</span>' : ''}
            ${p.schema?.default !== undefined ? `<i>default ${esc(p.schema.default)}</i>` : ''}</div>
          ${p.description ? `<p>${inline(p.description)}</p>` : ''}
          ${p.schema?.enum ? `<p class="enum">One of ${p.schema.enum.map((e) => `<code>${esc(e)}</code>`).join(' ')}</p>` : ''}</div>`).join('')}</div>` : ''}
        <div class="block-title">Responses</div>
        <div class="resp">${Object.entries(o.responses || {}).map(([code, r], i) => {
          const schema = r.content?.['application/json']?.schema;
          return `<details${i === 0 ? ' open' : ''}><summary><span class="code c${String(code)[0]}">${esc(code)}</span><span>${esc(r.description || '')}</span>${I.chev}</summary>
            ${schema ? `<div class="schema">${props(schema) || `<p class="sub">${esc(typeOf(schema))}</p>`}</div>` : ''}</details>`;
        }).join('')}</div>
      </div>
      <div class="samples">
        <div class="card">
          <div class="card-head"><span class="t">Request</span><div class="tabs" role="tablist">${LANGS.map((l) => `<button data-lang="${l}" class="${l === lang ? 'on' : ''}">${l}</button>`).join('')}</div></div>
          <pre data-sample="${esc(o.id)}">${esc(sample(o, lang))}</pre>
          <div class="card-foot">${o['x-write'] ? '' : `<button class="btn go" data-try="${esc(o.id)}">${I.play}<span>Test request</span></button>`}<span class="grow"></span>
            <button class="icon-btn" data-copy-sample="${esc(o.id)}" aria-label="Copy request">${I.copy}</button></div>
        </div>
        <div class="card">
          <div class="card-head"><span class="t">Example answer</span><span class="grow"></span><span class="code c2">200</span></div>
          <pre>${hl(JSON.stringify(ex, null, 2))}</pre>
        </div>
      </div>
    </article>`;
  }

  // ---------- the request client ----------
  function clientHtml() {
    return `<dialog class="client" id="client" aria-label="Request client">
      <div class="client-bar">
        <div class="urlbar"><span class="m" id="c-method">GET</span><span class="u" id="c-url"></span>
          <button class="icon-btn" id="c-copy" aria-label="Copy URL">${I.copy}</button></div>
        <button class="btn go" id="c-send">${I.play}<span>Send</span></button>
        <button class="icon-btn" id="c-close" aria-label="Close">${I.x}</button>
      </div>
      <div class="client-body">
        <section class="pane"><div class="pane-head"><h4 id="c-title">Request</h4></div><div class="pane-scroll" id="c-req"></div></section>
        <section class="pane"><div class="pane-head"><h4>Response</h4>
          <div class="tabs" id="c-tabs"><button data-t="body" class="on">Body</button><button data-t="headers">Headers</button></div>
          <div class="meta" id="c-meta"></div></div>
          <div class="resp-body" id="c-resp"><div class="empty-pane"><span>Send the request to see the answer.</span><span><kbd>Ctrl</kbd> + <kbd>Enter</kbd></span></div></div></section>
      </div>
    </dialog>`;
  }

  let current = null, values = {}, last = null, tab = 'body';
  function openClient(op) {
    current = op; values = sampleValues(op); last = null;
    $('#c-method').textContent = op.method.toUpperCase();
    $('#c-title').textContent = op.summary;
    const params = op.parameters || [];
    const row = (p) => {
      const sch = p.schema || {}, id = `cp-${p.name}`;
      const input = sch.enum || sch.type === 'boolean'
        ? `<select id="${id}" data-param="${esc(p.name)}"><option value="">${p.required ? 'choose' : '(not set)'}</option>${(sch.enum || ['true', 'false']).map((e) => `<option${String(values[p.name] ?? '') === String(e) ? ' selected' : ''}>${esc(e)}</option>`).join('')}</select>`
        : `<input id="${id}" data-param="${esc(p.name)}" value="${esc(values[p.name] ?? '')}" placeholder="${esc(sch.default ?? p.example ?? '')}" autocomplete="off" spellcheck="false">`;
      return `<div class="kv-row"><label for="${id}" class="${p.required ? 'req' : ''}" title="${esc(p.description || '')}">${esc(p.name)}</label>${input}</div>`;
    };
    const path = params.filter((p) => p.in === 'path'), query = params.filter((p) => p.in === 'query');
    $('#c-req').innerHTML = `
      <div><div class="block-title">Authentication</div><div class="kv"><div class="kv-row"><label for="c-key">Bearer</label>
        <input id="c-key" type="password" data-key-input placeholder="sph_… (paste a key)" autocomplete="off" spellcheck="false"></div></div>
        <div class="row"><label class="check"><input type="checkbox" data-remember>Remember in this tab</label></div></div>
      ${path.length ? `<div><div class="block-title">Path</div><div class="kv">${path.map(row).join('')}</div></div>` : ''}
      ${query.length ? `<div><div class="block-title">Query</div><div class="kv">${query.map(row).join('')}</div></div>` : ''}
      <div><div class="block-title">Headers</div><div class="kv">
        <div class="kv-row"><span class="k">Authorization</span><span class="v" id="c-auth"></span></div>
        <div class="kv-row"><span class="k">Accept</span><span class="v">application/json</span></div></div></div>`;
    setKey(key);
    $$('#c-req [data-param]').forEach((el) => { el.oninput = el.onchange = () => { values[el.dataset.param] = el.value; urlbar(); }; });
    $$('#c-req [data-key-input]').forEach((el) => { el.oninput = () => { setKey(el.value); urlbar(); }; });
    $$('#c-req [data-remember]').forEach((el) => { el.onchange = () => setKey(key, el.checked); });
    $('#c-resp').innerHTML = '<div class="empty-pane"><span>Send the request to see the answer.</span><span><kbd>Ctrl</kbd> + <kbd>Enter</kbd></span></div>';
    $('#c-meta').innerHTML = '';
    urlbar();
    const d = $('#client');
    if (!d.open) d.showModal();
    setTimeout(() => (key ? $('#c-send') : $('#c-key')).focus(), 30);
  }
  function urlbar() {
    const u = buildUrl(current, values);
    $('#c-url').innerHTML = `${esc(server)}<b>${esc(u.path)}</b>${u.query ? esc('?' + u.query) : ''}`;
    $('#c-url').title = u.full;
    $('#c-auth').textContent = key ? `Bearer ${key.slice(0, 7)}…${key.slice(-4)}` : '(no key)';
  }
  async function send() {
    if (!current) return;
    const missing = (current.parameters || []).filter((p) => p.required && !String(values[p.name] ?? '').trim());
    if (missing.length) { toast(`Fill in ${missing.map((p) => p.name).join(', ')}`); return; }
    const u = buildUrl(current, values);
    const btn = $('#c-send');
    btn.disabled = true;
    $('#c-resp').innerHTML = '<div class="empty-pane"><span class="spin"></span></div>';
    $('#c-meta').innerHTML = '';
    const t0 = performance.now();
    try {
      const r = await fetch(u.full, { headers: { accept: 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) }, cache: 'no-store' });
      const text = await r.text();
      last = { status: r.status, statusText: r.statusText, ms: Math.round(performance.now() - t0), size: new Blob([text]).size, text, headers: [...r.headers] };
    } catch (e) {
      last = { status: 0, statusText: 'Network error', ms: Math.round(performance.now() - t0), size: 0, text: String(e?.message || e), headers: [] };
    }
    btn.disabled = false;
    showResponse();
  }
  function showResponse() {
    if (!last) return;
    const cls = last.status >= 500 || last.status === 0 ? 'c5' : last.status >= 400 ? 'c4' : 'c2';
    const size = last.size > 1024 ? `${(last.size / 1024).toFixed(1)} KB` : `${last.size} B`;
    $('#c-meta').innerHTML = `<span class="status-pill ${cls}">${esc(last.status || 'ERR')} ${esc(last.statusText || '')}</span><span>${last.ms} ms</span><span>${size}</span>`;
    if (tab === 'headers') {
      $('#c-resp').innerHTML = `<div class="pane-scroll"><div class="kv">${last.headers.map(([k, v]) => `<div class="kv-row"><span class="k" title="${esc(k)}">${esc(k)}</span><span class="v" title="${esc(v)}">${esc(v)}</span></div>`).join('') || '<p class="note">No headers.</p>'}</div></div>`;
      return;
    }
    let body = last.text, pretty = false;
    try { body = JSON.stringify(JSON.parse(last.text), null, 2); pretty = true; } catch { /* not JSON */ }
    const cut = body.length > 400000;
    if (cut) body = body.slice(0, 400000);
    $('#c-resp').innerHTML = `<pre>${pretty ? hl(body) : esc(body)}${cut ? '\n\n… cut here (too long to show)' : ''}</pre>
      <div class="card-foot"><span class="note">${pretty ? 'JSON' : 'Text'}</span><span class="grow"></span><button class="icon-btn" id="c-copy-body" aria-label="Copy body">${I.copy}</button></div>`;
    $('#c-copy-body').onclick = () => copy(last.text, 'Body copied');
  }

  // ---------- behaviour ----------
  function wire() {
    setKey(key);
    $$('[data-key-input]').forEach((el) => { el.oninput = () => setKey(el.value); });
    $$('[data-remember]').forEach((el) => { el.onchange = () => setKey(key, el.checked); });
    $('#key-clear').onclick = () => { setKey('', false); toast('Key cleared'); };
    $('#key-btn').onclick = () => { location.hash = '#authentication'; setTimeout(() => $('#authentication [data-key-input]').focus(), 50); };
    $$('[data-copy]').forEach((b) => { b.onclick = () => copy(b.dataset.copy, 'Copied'); });
    $$('[data-try]').forEach((b) => { b.onclick = () => openClient(ops.find((o) => o.id === b.dataset.try)); });
    $$('[data-copy-sample]').forEach((b) => { b.onclick = () => copy(sample(ops.find((o) => o.id === b.dataset.copySample), lang), 'Request copied'); });
    document.addEventListener('click', (e) => {
      const b = e.target.closest('[data-lang]');
      if (!b) return;
      lang = b.dataset.lang;
      try { localStorage.setItem('sphere.api.lang', lang); } catch { /* fine */ }
      $$('[data-lang]').forEach((x) => x.classList.toggle('on', x.dataset.lang === lang));
      $$('[data-sample]').forEach((pre) => { pre.textContent = sample(ops.find((o) => o.id === pre.dataset.sample), lang); });
    });

    const d = $('#client');
    $('#c-close').onclick = () => d.close();
    $('#c-send').onclick = send;
    $('#c-copy').onclick = () => copy(buildUrl(current, values).full, 'URL copied');
    d.addEventListener('click', (e) => { if (e.target === d) d.close(); });
    d.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(); } });
    $$('#c-tabs button').forEach((b) => { b.onclick = () => { tab = b.dataset.t; $$('#c-tabs button').forEach((x) => x.classList.toggle('on', x === b)); showResponse(); }; });

    $('#menu').onclick = () => document.body.classList.toggle('nav-open');
    $('#side').addEventListener('click', (e) => { if (e.target.closest('a')) document.body.classList.remove('nav-open'); });
    document.addEventListener('click', (e) => {
      if (document.body.classList.contains('nav-open') && !e.target.closest('#side') && !e.target.closest('#menu')) document.body.classList.remove('nav-open');
    });

    $('#q').oninput = () => {
      const q = $('#q').value.trim().toLowerCase();
      $$('#side [data-text]').forEach((a) => { a.hidden = !!q && !a.dataset.text.includes(q); });
      $$('#side [data-group]').forEach((g) => { g.hidden = !$$('[data-text]', g).some((a) => !a.hidden); });
    };
    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement?.tagName || '') && !d.open) { e.preventDefault(); $('#q').focus(); }
    });

    // Highlight where you are in the navigation.
    const links = new Map($$('#side [data-nav]').map((a) => [a.dataset.nav, a]));
    const seen = new Map();
    const io = new IntersectionObserver((entries) => {
      for (const en of entries) seen.set(en.target.id, en.isIntersecting ? en.boundingClientRect.top : null);
      const top = [...seen].filter(([, v]) => v !== null).sort((a, b) => a[1] - b[1])[0];
      if (!top) return;
      links.forEach((a, id) => a.classList.toggle('on', id === top[0]));
    }, { rootMargin: '-56px 0px -55% 0px' });
    $$('#introduction, #authentication, .op, #models').forEach((el) => io.observe(el));

    if (location.hash) {
      const target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
      if (target) setTimeout(() => target.scrollIntoView(), 0);
    }
  }

  fetch('/openapi.json', { cache: 'no-cache' }).then((r) => r.json()).then((s) => { spec = s; render(); })
    .catch(() => { document.body.innerHTML = '<p class="noscript">Could not load the API description. Reload to try again.</p>'; });
})();
