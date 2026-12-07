// Server-rendered shells; public/app.js runs the WebAuthn ceremonies and fills the portal.
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// The mark: her portrait (assets/logo-192.png, cropped from the source art).
export const MARK = '<img class="mark" src="/static/logo-192.png" alt="" width="192" height="192">';

export const ICON = {
  key: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.6 17.4A2 2 0 0 0 2 18.8V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.2a2 2 0 0 0 1.4-.6l.8-.8a6.5 6.5 0 1 0-4-4Z"/><circle cx="16.5" cy="7.5" r="1.2" class="dotfill"/></svg>',
  github: '<svg class="fill" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>',
  out: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l-5-5 5-5M5 12h11"/></svg>',
  tv: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="12" rx="1.5"/><path d="M8 20h8"/></svg>',
  plus: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>',
  share: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/></svg>',
};

// Shown on a site's own host when a guest link does not work. No scripts; styles come from
// the portal (the CSP sent with it allows exactly that).
export function passPage({ error, origin }) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark light">
<title>Link not working · spherein.space</title>
<link rel="icon" href="${esc(origin)}/static/favicon-32.png" type="image/png">
<link rel="stylesheet" href="${esc(origin)}/static/style.css"></head>
<body class="login"><div class="login-wrap">
  <main class="login-card">
    <header class="login-head">
      <span class="login-mark"><img class="mark" src="${esc(origin)}/static/logo-192.png" alt="" width="192" height="192"></span>
      <h1>Link not working</h1>
    </header>
    <p class="lede">${esc(error)}</p>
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
<link rel="stylesheet" href="/static/style.css"></head>
<body class="${cls}">${body}
<div class="toast" id="toast" role="status" aria-live="polite" hidden></div>
<script src="/static/webauthn.js"></script><script src="/static/app.js"></script></body></html>`;

export function loginPage({ step = 'start', github = true, login, id, error, site } = {}) {
  const inner = step === 'key'
    ? `<div class="who-card">
         ${id ? `<img class="avatar" src="https://avatars.githubusercontent.com/u/${encodeURIComponent(id)}?s=96" alt="">` : ''}
         <div><b>${esc(login)}</b><span>Signed in with GitHub</span></div>
       </div>
       <div class="touch" aria-hidden="true">${ICON.key}</div>
       <p class="lede">Touch your security key to finish.</p>
       <div class="choices">
         <button class="btn choice" id="key-login" data-second="1">${ICON.key}<span>Use security key</span></button>
       </div>
       <button class="btn choice" id="device-login" data-tv-autofocus>${ICON.tv}<span>Use another device instead</span></button>
       <a class="link" href="/login">Use a different account</a>`
    : `<div class="choices">
         <button class="btn choice" id="key-login">${ICON.key}<span>Sign in with security key</span></button>
         ${github ? `<a class="btn choice" id="github-login" href="/auth/github">${ICON.github}<span>Sign in with GitHub</span></a>` : ''}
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

export function portalPage() {
  return shell('spherein.space', `
  <header class="top">
    <div class="top-inner">
      <a class="brand" href="/">${MARK}<span>spherein.space</span></a>
      <div class="me" id="me" hidden><img class="avatar sm" id="avatar" alt=""><span id="who"></span></div>
      <button class="btn ghost icon-btn" id="logout" title="Sign out">${ICON.out}<span class="label">Sign out</span></button>
    </div>
  </header>
  <main class="page" data-page="portal" aria-busy="true">
    <section class="setup" id="setup" hidden>
      <div class="setup-head"><div><h2>Finish setting up</h2><p class="muted" id="setup-sub"></p></div>
        <div class="progress-wrap"><span id="setup-count"></span><div class="progress" aria-hidden="true"><i id="setup-bar"></i></div></div></div>
      <ol class="steps" id="steps"></ol>
    </section>

    <section class="apps-section">
      <div class="sec-head"><h2>Apps</h2><span class="muted" id="apps-sub"></span></div>
      <div class="apps" id="sites"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>
    </section>

    <section id="passes-section" hidden>
      <div class="sec-head"><h2>Guest links</h2>
        <button class="btn sm" id="pass-add">${ICON.share}<span>New link</span></button></div>
      <div class="panel"><ul class="rows" id="passes"></ul></div>
    </section>

    <section>
      <div class="sec-head"><h2>Security keys</h2>
        <button class="btn sm" id="key-add">${ICON.plus}<span>Add key</span></button></div>
      <div class="panel"><ul class="rows" id="keys"></ul></div>
    </section>

    <section>
      <div class="sec-head"><h2>Signed-in devices</h2>
        <span class="sec-actions"><a class="btn sm" href="/link">${ICON.tv}<span>Sign in a device</span></a>
        <button class="btn sm ghost danger" id="logout-all">Sign out everywhere</button></span></div>
      <div class="panel"><ul class="rows" id="sessions"></ul></div>
    </section>

    <footer class="foot">
      <p>Each app's own “Sign in with GitHub” keeps working too.</p>
    </footer>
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
      <p class="muted" id="pass-text">Anyone with the link can use this one app until it expires. Nothing else on spherein.space.</p>
      <div id="pass-make">
        <label class="field"><span>App</span><select id="pass-site"></select></label>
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
  </dialog>`, 'portal');
}
