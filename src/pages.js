// Server-rendered shells; public/app.js runs the WebAuthn ceremonies and fills the portal.
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// The mark: her portrait (assets/logo-192.png, cropped from the source art).
export const MARK = '<img class="mark" src="/static/logo-192.png" alt="" width="192" height="192">';

export const ICON = {
  key: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.6 17.4A2 2 0 0 0 2 18.8V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.2a2 2 0 0 0 1.4-.6l.8-.8a6.5 6.5 0 1 0-4-4Z"/><circle cx="16.5" cy="7.5" r="1.2" class="dotfill"/></svg>',
  discord: '<svg class="fill" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.32 4.37a19.8 19.8 0 0 0-4.89-1.52.07.07 0 0 0-.08.04c-.21.38-.44.87-.61 1.25a18.3 18.3 0 0 0-5.49 0 12.6 12.6 0 0 0-.62-1.25.08.08 0 0 0-.08-.04 19.7 19.7 0 0 0-4.89 1.52.07.07 0 0 0-.03.03C.53 9.05-.32 13.58.1 18.06c0 .02.01.04.03.06a19.9 19.9 0 0 0 5.99 3.03.08.08 0 0 0 .08-.03c.46-.63.87-1.3 1.23-1.99a.08.08 0 0 0-.04-.1 13.1 13.1 0 0 1-1.87-.9.08.08 0 0 1-.01-.13l.37-.29a.07.07 0 0 1 .08-.01c3.93 1.79 8.18 1.79 12.06 0a.07.07 0 0 1 .08 0l.37.3a.08.08 0 0 1 0 .13c-.6.35-1.22.65-1.87.89a.08.08 0 0 0-.04.11c.36.7.77 1.36 1.22 1.99a.08.08 0 0 0 .09.03 19.8 19.8 0 0 0 6-3.03.08.08 0 0 0 .03-.06c.5-5.18-.84-9.67-3.55-13.66a.06.06 0 0 0-.03-.03ZM8.02 15.33c-1.18 0-2.16-1.09-2.16-2.42 0-1.33.96-2.42 2.16-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.33-.96 2.42-2.16 2.42Zm7.97 0c-1.18 0-2.15-1.09-2.15-2.42 0-1.33.95-2.42 2.15-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.33-.95 2.42-2.16 2.42Z"/></svg>',
  github: '<svg class="fill" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>',
  out: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l-5-5 5-5M5 12h11"/></svg>',
  tv: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="12" rx="1.5"/><path d="M8 20h8"/></svg>',
  plus: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>',
  share: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/></svg>',
  person: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>',
  code: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m8 7-5 5 5 5M16 7l5 5-5 5"/></svg>',
  chev: '<svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>',
};

// Shown on a site's own host when a guest link does not work. No scripts; styles come from
// the portal (the CSP sent with it allows exactly that).
export function passPage({ error, origin, title = 'Link not working', back = null }) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark light">
<title>${esc(title)} · spherein.space</title>
<link rel="icon" href="${esc(origin)}/static/favicon-32.png" type="image/png">
<link rel="stylesheet" href="${esc(origin)}/static/sphere-ui.css">
<link rel="stylesheet" href="${esc(origin)}/static/style.css"></head>
<body class="login"><div class="login-wrap">
  <main class="login-card">
    <header class="login-head">
      <span class="login-mark"><img class="mark" src="${esc(origin)}/static/logo-192.png" alt="" width="192" height="192"></span>
      <h1>${esc(title)}</h1>
    </header>
    <p class="lede">${esc(error)}</p>
    ${back ? `<a class="link" href="${esc(back)}">Back to your apps</a>` : ''}
  </main>
</div></body></html>`;
}

// Shown on a site's own host when the gateway cannot reach the site (down, restarting, too
// slow). No scripts: "Try again" is a plain link to the same address, and styles come from the
// portal (the CSP sent with it allows exactly that). `rid` is the request id, for the logs.
export function downPage({ site, origin, status, rid }) {
  const slow = status === 504;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark light">
<title>${esc(site)} is not answering · spherein.space</title>
<link rel="icon" href="${esc(origin)}/static/favicon-32.png" type="image/png">
<link rel="stylesheet" href="${esc(origin)}/static/sphere-ui.css">
<link rel="stylesheet" href="${esc(origin)}/static/style.css"></head>
<body class="login"><div class="login-wrap">
  <main class="login-card">
    <header class="login-head">
      <span class="login-mark"><img class="mark" src="${esc(origin)}/static/logo-192.png" alt="" width="192" height="192"></span>
      <h1>${esc(site)} is not answering</h1>
    </header>
    <p class="lede">${slow ? 'It took too long to answer.' : 'It may be restarting.'} Try again in a moment.</p>
    <div class="stack">
      <a class="btn primary wide" href="">Try again</a>
      <a class="btn ghost wide" href="${esc(origin)}/">Your apps</a>
    </div>
    ${rid ? `<p class="muted small mono">Request ${esc(rid)}</p>` : ''}
  </main>
</div></body></html>`;
}

const shell = (title, body, cls = '') => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#1b1a18" media="(prefers-color-scheme: dark)">
<meta name="theme-color" content="#f7f4ee" media="(prefers-color-scheme: light)">
<meta name="apple-mobile-web-app-title" content="spherein.space">
<title>${esc(title)}</title>
<link rel="icon" href="/static/favicon-32.png" type="image/png" sizes="32x32">
<link rel="icon" href="/static/favicon-64.png" type="image/png" sizes="64x64">
<link rel="apple-touch-icon" href="/static/apple-touch-icon.png">
<script src="/static/tv.js"></script>
<link rel="stylesheet" href="/static/sphere-ui.css">
<link rel="stylesheet" href="/static/style.css"></head>
<body class="${cls}">${body}
<div class="toast" id="toast" role="status" aria-live="polite" hidden></div>
<script src="/static/webauthn.js"></script><script src="/static/app.js"></script></body></html>`;

export function loginPage({ step = 'start', github = true, discord = false, login, id, via, error, site } = {}) {
  const inner = step === 'key'
    ? `<div class="who-card">
         ${id ? `<img class="avatar" src="https://avatars.githubusercontent.com/u/${encodeURIComponent(id)}?s=96" alt="">` : ''}
         <div><b>${esc(login)}</b><span>Signed in with ${via === 'discord' ? 'Discord' : 'GitHub'}</span></div>
       </div>
       <div class="touch" aria-hidden="true">${ICON.key}</div>
       <p class="lede">Touch your security key to finish.</p>
       <div class="choices">
         <button class="btn choice primary" id="key-login" data-second="1">${ICON.key}<span>Use security key</span></button>
       </div>
       <button class="btn choice" id="device-login" data-tv-autofocus>${ICON.tv}<span>Use another device instead</span></button>
       <a class="link" href="/login">Use a different account</a>`
    : `<div class="choices">
         <button class="btn choice primary" id="key-login">${ICON.key}<span>Sign in with passkey or key</span></button>
         ${github ? `<a class="btn choice" id="github-login" href="/auth/github">${ICON.github}<span>Sign in with GitHub</span></a>` : ''}
         ${discord ? `<a class="btn choice" id="discord-login" href="/auth/discord">${ICON.discord}<span>Sign in with Discord</span></a>` : ''}
         <button class="btn choice" id="device-login" data-tv-autofocus>${ICON.tv}<span>Sign in with another device</span></button>
       </div>`;
  // Shown instead of the choices once the device has a code (public/app.js).
  const device = `<section class="device" id="device" hidden>
       <p class="lede">On a signed-in device, open <b class="device-url">auth.spherein.space/link</b> and enter:</p>
       <p class="device-code" id="device-code" aria-live="polite">····-····</p>
       <p class="lede small" id="device-status">Waiting for approval…</p>
       <button class="btn choice" id="device-back"><span>Back</span></button>
     </section>`;
  return shell('Sign in · spherein.space', `<div class="login-wrap">
  <main class="login-card" data-page="login">
    <header class="login-head">
      <a class="login-mark" href="/" aria-label="spherein.space" data-tv-skip>${MARK}</a>
      <h1>Sign in</h1>
      <p>${site ? `to continue to <b>${esc(site)}</b>` : 'to <b>spherein.space</b>'}</p>
    </header>
    ${error ? `<p class="alert" role="alert">${esc(error)}</p>` : ''}
    <p class="alert" id="msg" role="alert" hidden></p>
    <div id="choices-wrap">${inner}</div>
    ${device}
  </main>
  </div>`, 'login');
}

// Approving a device that shows a code (sign in with another device).
export function linkPage({ allowed = true } = {}) {
  return shell('Sign in a device · spherein.space', `<div class="login-wrap">
  <main class="login-card" data-page="link">
    <header class="login-head">
      <a class="login-mark" href="/" aria-label="spherein.space" data-tv-skip>${MARK}</a>
      <h1>Sign in a device</h1>
      <p>Enter the code shown on your TV or phone.</p>
    </header>
    <p class="alert" id="msg" role="alert" ${allowed ? 'hidden' : ''}>${allowed ? '' : 'This browser was itself signed in by another device. Approve from a browser signed in with your security key.'}</p>
    <form class="choices" id="link-form" ${allowed ? '' : 'hidden'}>
      <label class="field"><span>Code</span>
        <input id="link-code" class="code-input" maxlength="9" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ABCD-EFGH" required></label>
      <button class="btn primary choice" id="link-check"><span>Continue</span></button>
    </form>
    <section class="choices" id="link-confirm" hidden>
      <div class="who-card"><span class="row-icon">${ICON.tv}</span><div><b id="link-device"></b><span id="link-where"></span></div></div>
      <p class="lede small">Only approve a code you can see on a device in front of you. Anyone you approve gets full access to your apps.</p>
      <button class="btn primary choice" id="link-approve"><span>Approve and sign in</span></button>
      <button class="btn choice" id="link-cancel"><span>Cancel</span></button>
    </section>
    <section class="choices" id="link-done" hidden>
      <p class="lede">Done. The device signs in within a few seconds.</p>
      <a class="btn choice" href="/"><span>Back to spherein.space</span></a>
    </section>
    <a class="link" href="/">Back</a>
  </main>
  </div>`, 'login');
}

// The live attack view (public/attacks.js fills it from /api/attacks). Its own script, not app.js:
// nothing here signs in or changes anything.
export function attacksPage({ allowed = true } = {}) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#1b1a18" media="(prefers-color-scheme: dark)">
<title>Live attacks · spherein.space</title>
<link rel="icon" href="/static/favicon-32.png" type="image/png" sizes="32x32">
<link rel="stylesheet" href="/static/sphere-ui.css">
<link rel="stylesheet" href="/static/style.css"></head>
<body>
  <header class="top">
    <div class="top-inner">
      <a class="brand" href="/">${MARK}<span>spherein.space</span></a>
      <span class="live-dot" id="live" title="Updates every few seconds"><i></i><span id="live-text">Connecting</span></span>
    </div>
  </header>
  <main class="page attacks" data-page="attacks">
    ${allowed ? `
    <section>
      <div class="sec-head"><h2>Live attacks</h2><span class="muted" id="att-sub">Last 24 hours, every site</span></div>
      <div class="att-stats" id="att-stats"></div>
    </section>
    <section>
      <div class="sec-head"><h2>Per hour</h2><span class="att-legend" id="att-legend"></span></div>
      <div class="panel att-chart" id="att-chart" role="img" aria-label="Events per hour, last 24 hours"></div>
    </section>
    <div class="cols">
      <div class="col">
        <section>
          <div class="sec-head"><h2>Feed</h2>
            <span class="sec-actions"><label class="att-filter"><input type="checkbox" id="att-quiet"> Bot checks and walls</label>
            <button class="btn sm ghost" id="att-pause">Pause</button></span></div>
          <div class="panel"><ul class="rows att-feed" id="att-feed"><li class="empty">Loading…</li></ul></div>
        </section>
      </div>
      <div class="col">
        <section>
          <div class="sec-head"><h2>Kinds</h2></div>
          <div class="panel"><ul class="rows att-list" id="att-kinds"></ul></div>
        </section>
        <section>
          <div class="sec-head"><h2>Top addresses</h2></div>
          <div class="panel"><ul class="rows att-list" id="att-addrs"></ul></div>
        </section>
        <section>
          <div class="sec-head"><h2>Countries</h2></div>
          <div class="panel"><ul class="rows att-list" id="att-countries"></ul></div>
        </section>
        <section>
          <div class="sec-head"><h2>Sites</h2></div>
          <div class="panel"><ul class="rows att-list" id="att-sites"></ul></div>
        </section>
      </div>
    </div>` : `<p class="alert">Open this from a browser signed in with your security key.</p>`}
  </main>
  ${allowed ? '<script src="/static/attacks.js"></script>' : ''}
</body></html>`;
}

const until = (t) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });

// A guest link for several apps: one button per app (each leaves that app's own cookie).
export function passLandingPage({ apps = [], expiresAt, error } = {}) {
  return shell('Shared with you · spherein.space', `<div class="login-wrap">
  <main class="login-card" data-page="pass">
    <header class="login-head">
      <span class="login-mark">${MARK}</span>
      <h1>${error ? 'Link not working' : 'Shared with you'}</h1>
      ${error ? '' : `<p>Open any of these until <b>${esc(until(expiresAt))}</b>.</p>`}
    </header>
    ${error ? `<p class="lede">${esc(error)}</p>` : `<div class="choices">${apps.map((a) => `<a class="btn choice app-choice" href="${esc(a.url)}">
      <span class="app-choice-text"><b>${esc(a.name)}</b>${a.description ? `<small>${esc(a.description)}</small>` : ''}</span>${ICON.chev}</a>`).join('')}</div>
    <p class="lede small">Each app opens in this browser only. Keep this page to open the others.</p>`}
  </main>
  </div>`, 'login');
}

// Opening an invite: make a passkey, then you're in.
export function invitePage({ name, apps = [], error } = {}) {
  return shell('Invite · spherein.space', `<div class="login-wrap">
  <main class="login-card" data-page="invite">
    <header class="login-head">
      <span class="login-mark">${MARK}</span>
      <h1>${error ? 'Invite not working' : `Welcome, ${esc(name)}`}</h1>
      ${error ? '' : `<p>You've been given access to <b>${esc(apps.join(', ') || 'nothing yet')}</b>.</p>`}
    </header>
    ${error ? `<p class="lede">${esc(error)}</p>` : `<p class="alert" id="msg" role="alert" hidden></p>
    <p class="lede small">Save a passkey on this device, your phone or your password manager. It signs you in with your fingerprint, face or PIN: no password to remember.</p>
    <div class="choices"><button class="btn choice primary" id="invite-create">${ICON.key}<span>Create passkey</span></button></div>
    <p class="lede small">Next time, open <b class="device-url">auth.spherein.space</b> and choose “Sign in with passkey or key”.</p>`}
  </main>
  </div>`, 'login');
}

// A member's own page: their apps and a sign-out button, nothing else.
export function memberPage({ name, apps = [], expiresAt } = {}) {
  return shell('spherein.space', `
  <header class="top">
    <div class="top-inner">
      <a class="brand" href="/">${MARK}<span>spherein.space</span></a>
      <div class="me"><span class="row-icon sm">${ICON.person}</span><span>${esc(name)}</span></div>
      <button class="btn ghost icon-btn" id="logout" title="Sign out">${ICON.out}<span class="label">Sign out</span></button>
    </div>
  </header>
  <main class="page" data-page="member">
    <section class="apps-section">
      <div class="sec-head"><h2>Your apps</h2><span class="muted">${expiresAt ? `Access until ${esc(until(expiresAt))}` : ''}</span></div>
      <div class="apps">${apps.length ? apps.map((a, i) => `<a class="app" href="https://${esc(a.host)}/"${i === 0 ? ' data-tv-autofocus' : ''}>
        <span class="app-icon">${a.icon ? `<img src="/site-icon/${esc(a.host)}" alt="" loading="lazy" data-letter="${esc(a.name[0])}">` : esc(a.name[0])}</span>
        <span class="app-text"><b>${esc(a.name)}</b><span>${esc(a.description || '')}</span><small>${esc(a.host)}</small></span>
        <span class="dot${a.up ? '' : ' down'}" title="${a.up ? 'Online' : 'Not answering'}"></span>${ICON.chev}</a>`).join('')
        : '<p class="muted">No apps are shared with you right now.</p>'}</div>
    </section>
  </main>`, 'portal');
}

export function portalPage() {
  return shell('spherein.space', `
  <header class="top">
    <div class="top-inner">
      <a class="brand" href="/">${MARK}<span>spherein.space</span></a>
      <nav class="tabs" aria-label="Portal"><a href="#apps" id="tab-apps" aria-current="page">Apps</a><a href="#account" id="tab-account">Account<span class="count" id="account-count" hidden></span></a></nav>
      <div class="me" id="me" hidden><img class="avatar sm" id="avatar" alt=""><span id="who"></span></div>
      <button class="btn ghost icon-btn" id="logout" title="Sign out">${ICON.out}<span class="label">Sign out</span></button>
    </div>
  </header>
  <main class="page" data-page="portal" aria-busy="true">
    <div id="view-apps">
    <section class="setup" id="setup" hidden>
      <div class="setup-head"><div><h2>Finish setting up</h2><p class="muted" id="setup-sub"></p></div>
        <div class="progress-wrap"><span id="setup-count"></span><div class="progress" aria-hidden="true"><i id="setup-bar"></i></div></div></div>
      <ol class="steps" id="steps"></ol>
    </section>

    <section class="apps-section" aria-label="Apps">
      <p class="alert" id="apps-down" role="status" hidden></p>
      <div id="sites" class="app-groups">${'<div class="skeleton"></div>'.repeat(5)}</div>
    </section>
    </div>

    <div class="cols" id="view-account" hidden>
    <div class="col">
    <section>
      <div class="sec-head"><h2>Security keys</h2>
        <button class="btn sm" id="key-add">${ICON.plus}<span>Add key</span></button></div>
      <div class="panel"><ul class="rows" id="keys"></ul></div>
    </section>

    <section id="passes-section" hidden>
      <div class="sec-head"><h2>Guest links</h2>
        <button class="btn sm" id="pass-add">${ICON.share}<span>New link</span></button></div>
      <div class="panel"><ul class="rows" id="passes"></ul></div>
    </section>

    <section id="people-section" hidden>
      <div class="sec-head"><h2>People</h2>
        <button class="btn sm" id="person-add">${ICON.plus}<span>Add person</span></button></div>
      <div class="panel"><ul class="rows" id="people"></ul></div>
    </section>

    <section id="api-keys" hidden>
      <div class="sec-head"><h2>API keys</h2>
        <span class="sec-actions"><a class="btn sm ghost" id="api-docs" href="#" target="_blank" rel="noopener">${ICON.code}<span>Reference</span></a>
        <button class="btn sm" id="apikey-add">${ICON.plus}<span>New key</span></button></span></div>
      <div class="panel"><ul class="rows" id="apikeys"></ul></div>
    </section>

    </div>
    <div class="col">
    <section>
      <div class="sec-head"><h2>Signed-in devices</h2>
        <span class="sec-actions"><a class="btn sm" href="/link">${ICON.tv}<span>Sign in a device</span></a>
        <button class="btn sm ghost danger" id="logout-all">Sign out everywhere</button></span></div>
      <div class="panel"><ul class="rows" id="sessions"></ul><button class="more" id="sessions-more" hidden></button></div>
    </section>

    <section id="signins-section" hidden>
      <div class="sec-head"><h2>Sign-in activity</h2>
        <span class="sec-actions"><span class="muted" id="signins-sub"></span>
        <a class="btn sm ghost" href="/attacks">Live attacks</a></span></div>
      <div class="panel"><ul class="rows" id="signins"></ul><button class="more" id="signins-more" hidden></button></div>
    </section>
    </div>
    </div>

  </main>

  <dialog id="dialog" class="dialog">
    <form method="dialog" id="dialog-form">
      <h3 id="dialog-title"></h3>
      <p class="muted" id="dialog-text"></p>
      <label class="field" id="dialog-field" hidden><span>Name</span><input id="dialog-input" maxlength="40" autocomplete="off"></label>
      <div class="touch small" id="dialog-touch" hidden aria-hidden="true">${ICON.key}</div>
      <p class="alert" id="dialog-msg" role="alert" hidden></p>
      <div class="dialog-actions">
        <button class="btn ghost" value="cancel" id="dialog-cancel" data-tv-close>Cancel</button>
        <button class="btn primary" value="ok" id="dialog-ok">OK</button>
      </div>
    </form>
  </dialog>

  <dialog id="pass-dialog" class="dialog">
    <form method="dialog" id="pass-form">
      <h3>Guest link</h3>
      <p class="muted" id="pass-text">Anyone with the link can use the apps you pick until it expires. Nothing else on spherein.space.</p>
      <div id="pass-make">
        <fieldset class="field"><legend>Apps</legend><div class="checks" id="pass-sites"></div></fieldset>
        <label class="field"><span>Who it’s for <i class="opt">(optional)</i></span><input id="pass-label" maxlength="40" autocomplete="off" placeholder="e.g. Sam"></label>
        <label class="field"><span>Works for</span><select id="pass-hours">
          <option value="1">1 hour</option><option value="24" selected>1 day</option>
          <option value="168">1 week</option><option value="720">30 days</option></select></label>
      </div>
      <div id="pass-done" hidden>
        <label class="field"><span>Link</span><input id="pass-url" readonly spellcheck="false"></label>
        <p class="muted small">Copy it now: it can’t be shown again. Turn it off any time under Guest links.</p>
      </div>
      <p class="alert" id="pass-msg" role="alert" hidden></p>
      <div class="dialog-actions">
        <button class="btn ghost" value="cancel" id="pass-cancel" data-tv-close>Cancel</button>
        <button class="btn primary" id="pass-ok"><span>Create link</span></button>
      </div>
    </form>
  </dialog>

  <dialog id="extend-dialog" class="dialog">
    <form method="dialog" id="extend-form">
      <h3>Extend guest link</h3>
      <p class="muted" id="extend-text"></p>
      <label class="field"><span>Add</span><select id="extend-hours">
        <option value="1">1 hour</option><option value="24" selected>1 day</option>
        <option value="168">1 week</option><option value="720">30 days</option></select></label>
      <p class="alert" id="extend-msg" role="alert" hidden></p>
      <div class="dialog-actions">
        <button class="btn ghost" type="button" id="extend-cancel" data-tv-close>Cancel</button>
        <button class="btn primary" id="extend-ok"><span>Extend</span></button>
      </div>
    </form>
  </dialog>

  <dialog id="seen-dialog" class="dialog">
    <form method="dialog">
      <h3 id="seen-title"></h3>
      <ul class="rows scroll" id="seen"></ul>
      <div class="dialog-actions"><button class="btn" data-tv-close>Close</button></div>
    </form>
  </dialog>

  <dialog id="person-dialog" class="dialog">
    <form method="dialog" id="person-form">
      <h3 id="person-title">Add a person</h3>
      <p class="muted" id="person-text">They get their own passkey and see only the apps you pick, as a guest. You can change this or remove them any time.</p>
      <div id="person-make" class="stack">
        <label class="field"><span>Name</span><input id="person-name" maxlength="40" autocomplete="off" placeholder="e.g. Sam"></label>
        <fieldset class="field"><legend>Apps</legend><div class="checks" id="person-sites"></div></fieldset>
        <label class="field"><span>Access lasts</span><select id="person-days">
          <option value="0" selected>Until removed</option><option value="7">1 week</option><option value="30">30 days</option>
          <option value="90">90 days</option><option value="365">1 year</option></select></label>
      </div>
      <div id="person-done" class="stack" hidden>
        <label class="field"><span>Invite link</span><input id="person-url" readonly spellcheck="false" class="mono"></label>
        <p class="muted small">Send it to them. It works once, for 7 days, and makes their passkey.</p>
      </div>
      <p class="alert" id="person-msg" role="alert" hidden></p>
      <div class="dialog-actions">
        <button class="btn ghost" value="cancel" id="person-cancel" data-tv-close>Cancel</button>
        <button class="btn primary" id="person-ok"><span>Add and get invite</span></button>
      </div>
    </form>
  </dialog>

  <dialog id="apikey-dialog" class="dialog">
    <form method="dialog" id="apikey-form">
      <h3 id="apikey-title">New API key</h3>
      <p class="muted" id="apikey-text">For scripts and tools that read api.spherein.space. Pick only the scopes it needs.</p>
      <div id="apikey-make" class="stack">
        <label class="field"><span>Name</span><input id="apikey-name" maxlength="40" autocomplete="off" placeholder="e.g. Home dashboard"></label>
        <fieldset class="field"><legend>Scopes</legend><div class="checks" id="apikey-scopes"></div></fieldset>
        <label class="field" id="apikey-days-field"><span>Works for</span><select id="apikey-days">
          <option value="30">30 days</option><option value="90" selected>90 days</option>
          <option value="365">1 year</option><option value="0">No end date</option></select></label>
      </div>
      <div id="apikey-done" class="stack" hidden>
        <label class="field"><span>Key</span><input id="apikey-value" readonly spellcheck="false" class="mono"></label>
        <p class="muted small">Copy it now: it can’t be shown again. Send it as <code>Authorization: Bearer &lt;key&gt;</code>.</p>
      </div>
      <p class="alert" id="apikey-msg" role="alert" hidden></p>
      <div class="dialog-actions">
        <button class="btn ghost" value="cancel" id="apikey-cancel" data-tv-close>Cancel</button>
        <button class="btn primary" id="apikey-ok"><span>Create key</span></button>
      </div>
    </form>
  </dialog>`, 'portal');
}
