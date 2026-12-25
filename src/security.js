// Sign-in security: the log of every sign-in attempt, the slow-down and lockout that follow
// failed ones, and the alerts raised about them.
//
// The log: one record per attempt in the gateway's store (kind "signins", src/store.js), so it
// outlives restarts, is shared by every instance and is copied with the store's backups. Each
// holds the time, the outcome, how the sign-in was made, the account name when one is known,
// the visitor's address, country and browser, and the site they were on their way to. The
// portal lists it (Sign-in activity) and `npm run signins` prints it. Never written: tokens,
// codes, cookies, key ids.
//
// Failures are counted per address and, where the attempt named one, per account, over
// `windowMinutes`. From `slowAfter` failures on, every further try waits first (slowMs,
// doubling, 8 s at most). At `lockAfter` the address or the account is locked out for
// lockMinutes[0]; a second lockout within a day lasts lockMinutes[1], and so on. A sign-in
// that works clears the counts, not a lock.
//
// Not every failure is the same, so an address has three counts (`classOf`): sign-in attempts
// (a key or passkey, a device code, a first step passed with an account that is not allowed),
// which lock; links opened with a wrong or dead token (guest links, invites, an OAuth callback
// nothing here started), which only slow down and alert, because their tokens cannot be guessed
// and a lock there would mostly hit whoever shares the address (one public address is often many
// people: mobile carriers, offices, VPN exits), and must never keep anyone from signing in; and
// the enrolment link, its own count, slowed only, so the recovery path stays open whatever else
// the address did. An account can only collect failures from someone who already passed its
// first step (GitHub or Discord) or holds one of its key ids, so a stranger cannot lock the
// owner out; and an account lock holds back only sign-ins that start with GitHub or Discord,
// the path of someone who has the account's password and not the key: a key-only sign-in
// needs the key itself and is never held by it. The enrolment link made on the PC is not held
// back by any lock. A request a browser made because a page on another site pointed at it (an
// image, a frame, a script, a fetch) is logged but never counted: otherwise any page could lock
// whoever visits it out of signing in, by loading five junk guest links as images.
//
// Alerts: `alertAfter` failures from one address or against one account, a lockout, a sign-in
// from an address new to that owner or member, an enrolment link used, and a first step that
// passed without the key following. Each goes to the log and, when SPHERE_AUTH_ALERT_OUTBOX
// names Nova's Discord outbox folder, to the owner's DM as one small file there (the format of
// Nova's app/discord_outbox.py). The same alert is sent once an hour at most, across instances.
import fs from 'node:fs';
import path from 'node:path';

const sleep = (ms) => new Promise((r) => { setTimeout(r, ms).unref?.(); });
const SLOW_MAX = 8000;
const DAY = 86400e3;
// What one address may add to the log in ten minutes, and all addresses together: a flood must
// not fill the store or hold up the writes a real sign-in waits for. Owner and member sign-ins
// that worked are always written.
const LOG_PER_ADDRESS = 30, LOG_IN_ALL = 600, LOG_WINDOW = 600e3;

export const METHODS = { github: 'GitHub', discord: 'Discord', key: 'Security key', github_key: 'GitHub + security key',
  discord_key: 'Discord + security key', passkey: 'Passkey', device: 'Another device', device_code: 'Device code',
  enroll: 'Enrolment link', guest_link: 'Guest link', invite: 'Invite', key_check: 'Security key check' };
export const REASONS = {
  bad_state: 'the sign-in expired or was not started here', not_allowed: 'that account is not allowed here',
  no_key: 'no security key is registered yet', provider_error: 'the provider did not complete it',
  unknown_key: 'that key is not registered here', key_check_failed: 'the key check did not pass',
  wrong_code: 'no device was waiting with that code', bad_link: 'the link has expired or was turned off',
  passkey_rejected: 'the passkey could not be saved', locked_out: 'locked out after failed attempts',
};
const OUTCOMES = { success: 'Signed in', failure: 'Failed', pending: 'First step passed', blocked: 'Blocked' };

// Text from outside (an account name, a label) on its way into a Discord message or the log:
// letters, digits and a little punctuation only, so it cannot mention anyone, add markup or
// become a link.
export const plain = (v, max = 64) => String(v ?? '').replace(/[^\p{L}\p{N} .\-()+,]/gu, '').replace(/\s+/g, ' ').trim().slice(0, max);
const minutes = (ms) => {
  const m = Math.round(ms / 60e3);
  return m < 1 ? 'under a minute' : m < 90 ? `${m} minute${m === 1 ? '' : 's'}` : `${Math.round(m / 60)} hours`;
};

// True for a request the visitor's browser made on behalf of a page on another site (or another
// site of ours): an image, a frame, a script, a fetch. Sec-Fetch-Dest says what it was for and
// Sec-Fetch-Site where from; browsers never let a page set or forge either. A top-level
// navigation (a link clicked, a popup) and a client without fetch metadata (a script, a TV
// browser) are the visitor's own doing and are not this.
// Only for a GET or HEAD: that is all another site's page can make a browser send here that reaches
// a sign-in check. Every POST has shown the portal's own Origin first (portal() in server.js), so
// "cross-site" on one was written by the client itself, and believing it would let a script try
// keys and codes without ever being counted, slowed, locked out or alerted about.
const PAGE_LOADS = new Set(['GET', 'HEAD']);
export function crossSiteFetch(req) {
  if (!PAGE_LOADS.has(req?.method)) return false;
  const h = req?.headers || {};
  const site = h['sec-fetch-site'], dest = h['sec-fetch-dest'];
  return (site === 'cross-site' || site === 'same-site') && typeof dest === 'string' && dest !== 'document';
}

// Which of an address's counts a failure belongs to: 'a' a sign-in attempt, 'l' a link opened
// with a wrong or dead token, 'e' the enrolment link. Only 'a' and the account's 'u' lock.
export function classOf(method, reason = null) {
  if (method === 'enroll') return 'e';
  if (method === 'guest_link' || method === 'invite' || reason === 'bad_state') return 'l';
  return 'a';
}
const lockable = (key) => key.startsWith('a:') || key.startsWith('u:');
// The attempts an account lock holds back: those that began with the account's first step.
const ACCOUNT_HELD = new Set(['github_key', 'discord_key']);

// `who(req)` -> { ip, addr (the rate-limit key of that address), country, ua, device, rid }.
// `settings()` -> the live "security" config. `outbox`: a folder, or empty.
export function createSecurity({ state, limits, who, settings, log = () => {}, outbox = '', pendingWaitMs = 605e3 }) {
  let seq = 0, dropped = 0, lastDropLog = 0, lastOutboxError = 0;

  // ---------- alerts ----------
  async function alert(key, ttlMs, text) {
    try { if (await limits.hit(`alert:${key}`, ttlMs) !== 1) return false; } catch { /* better twice than never */ }
    log(`ALERT ${text.replace(/\*\*/g, '')}`);
    if (!outbox) return true;
    const name = `msg-${Date.now()}${String(seq++ % 1000).padStart(3, '0')}`;
    const tmp = path.join(outbox, `${name}.tmp`);
    try {
      await fs.promises.writeFile(tmp, JSON.stringify({ text, kind: 'security', at: Date.now() / 1000 }), { mode: 0o644 });
      await fs.promises.rename(tmp, path.join(outbox, `${name}.json`));
    } catch (e) {
      fs.promises.rm(tmp, { force: true }).catch(() => {});
      if (Date.now() - lastOutboxError > 60e3) { lastOutboxError = Date.now(); log(`alert not delivered to the outbox (${e.code || e.message})`); }
    }
    return true;
  }
  const where = (w) => `${w.ip || 'an unknown address'}${w.country ? ` (${w.country})` : ''}`;
  const whom = (ev) => (ev.user ? plain(ev.user) : 'no account named');
  const toSite = (ev) => (ev.site ? `, on the way to ${plain(ev.site)}` : '');

  // ---------- the log ----------
  async function record(req, ev, flags = [], always = false) {
    const w = who(req);
    if (!always) {
      let over = false;
      try {
        over = await limits.hit(`siglog:${w.addr}`, LOG_WINDOW) > LOG_PER_ADDRESS || await limits.hit('siglog', LOG_WINDOW) > LOG_IN_ALL;
      } catch { /* count nothing rather than lose the entry */ }
      if (over) {
        dropped++;
        if (Date.now() - lastDropLog > 60e3) { lastDropLog = Date.now(); log(`sign-in log: ${dropped} entries not written so far (too many from one place at once)`); }
        return null;
      }
    }
    const entry = { at: Date.now(), outcome: ev.outcome, method: ev.method, reason: ev.reason || undefined,
      user: ev.user ? plain(ev.user) : undefined, userId: ev.userId ? String(ev.userId) : undefined,
      ip: w.ip || undefined, country: w.country || undefined, ua: w.ua || undefined, device: w.device || undefined,
      site: ev.site ? plain(ev.site) : undefined, rid: w.rid || undefined, flags: flags.length ? flags : undefined };
    for (const k of Object.keys(entry)) if (entry[k] === undefined) delete entry[k];
    try { state.addSignin(entry); } catch (e) { log(`sign-in log: not written (${e.message})`); }
    return entry;
  }

  // ---------- slow-down and lockout ----------
  // The counters an attempt is checked against and a failure adds to: the address's count for
  // its class, and the account's when the attempt is about one (`held`: only when its lock
  // applies to this kind of attempt).
  const keysOf = (w, method, reason, account, held = true) => {
    const keys = [`${classOf(method, reason)}:${w.addr}`];
    if (account && held) keys.push(`u:${account}`);
    return keys;
  };

  // Before an attempt is looked at. 0: go on (after waiting, when there were failures). Otherwise
  // the seconds this address, or the account it names, is still locked out for.
  async function check(req, { account = null, method = 'key', site = null, user, userId } = {}) {
    const s = settings(), w = who(req);
    let left = 0, n = 0;
    for (const k of keysOf(w, method, null, account, ACCOUNT_HELD.has(method))) {
      if (lockable(k)) left = Math.max(left, await limits.left(`lock:${k}`));
      n = Math.max(n, await limits.count(`fail:${k}`));
    }
    if (left > 0) {
      // One entry a minute per address says it is still trying, not one per request.
      if (await limits.hit(`blocked:${w.addr}`, 60e3) === 1) await record(req, { outcome: 'blocked', method, reason: 'locked_out', site, user, userId });
      return Math.max(1, Math.ceil(left / 1000));
    }
    if (n >= s.slowAfter && s.slowMs > 0) await sleep(Math.min(SLOW_MAX, s.slowMs * 2 ** Math.min(n - s.slowAfter, 10)));
    return 0;
  }

  // A failed attempt: { method, reason, user?, userId?, site?, account?, uncounted? } (`account`:
  // the id the failure counts against, when the attempt really was about that account;
  // `uncounted`: written to the log only, for failures that are nobody's doing).
  async function failure(req, ev) {
    const s = settings(), w = who(req), flags = [], alerts = [];
    if (ev.uncounted) { await record(req, { ...ev, outcome: 'failure' }); return; }
    if (crossSiteFetch(req)) { await record(req, { ...ev, outcome: 'failure' }, ['cross_site']); return; }
    const last = `${METHODS[ev.method] || ev.method}: ${REASONS[ev.reason] || ev.reason} (${whom(ev)}${toSite(ev)})`;
    for (const k of keysOf(w, ev.method, ev.reason, ev.account)) {
      const address = !k.startsWith('u:');
      const subject = address ? where(w) : `the account ${whom(ev)}`;
      const n = await limits.hit(`fail:${k}`, s.windowMinutes * 60e3);
      if (lockable(k) && n >= s.lockAfter) {
        const level = await limits.hit(`locks:${k}`, DAY);
        const ms = s.lockMinutes[Math.min(level, s.lockMinutes.length) - 1] * 60e3;
        await limits.reset(`lock:${k}`);
        await limits.hit(`lock:${k}`, ms);
        await limits.reset(`fail:${k}`);
        flags.push(address ? 'locked_address' : 'locked_account');
        const what = address ? 'signing in' : 'signing in with GitHub or Discord';
        log(`sign-in locked for ${subject}: ${n} failed attempts, ${minutes(ms)}`);
        alerts.push([`lock:${k}`, ms, `**Sign-in locked**: ${subject} is locked out of ${what} for ${minutes(ms)} after ${n} failed attempts${address ? '' : ` (last from ${where(w)}; the security key still signs in)`}. Last: ${last}.`]);
      } else if (n === s.alertAfter) {
        alerts.push([`fails:${k}`, 3600e3, `**Failed sign-ins**: ${n} in ${minutes(s.windowMinutes * 60e3)} ${address ? `from ${subject}` : `against ${subject} (last from ${where(w)})`}. Last: ${last}.`]);
      }
    }
    await record(req, { ...ev, outcome: 'failure' }, flags);
    // One message when the address and the account crossed a line on the same attempt.
    let sent = false;
    for (const [key, ttl, text] of alerts) { if (!sent) sent = await alert(key, ttl, text); else await limits.hit(`alert:${key}`, ttl).catch(() => {}); }
  }

  // A sign-in that worked: { method, user, userId, site?, kind?, id?, note? }. `kind`/`id`: the
  // record ("users" or "members") whose known addresses it is checked against; without them
  // (a guest link) nothing is cleared or compared. `note`: an alert to send whatever the address.
  async function success(req, ev) {
    const s = settings(), w = who(req), flags = [];
    if (ev.kind) {
      for (const k of [`a:${w.addr}`, `u:${ev.userId}`]) await limits.reset(`fail:${k}`).catch(() => {});
      if (state.signedInFrom(ev.kind, ev.id, w.addr)) flags.push('new_address');
    }
    await record(req, { ...ev, outcome: 'success' }, flags, !!ev.kind);
    const how = `${METHODS[ev.method] || ev.method}${w.device ? `, ${w.device}` : ''}${toSite(ev)}`;
    if (ev.note) await alert(`note:${ev.userId}:${ev.method}`, 60e3, `**${ev.note}**: ${whom(ev)} from ${where(w)} (${how}).`);
    else if (flags.length && s.alertNewAddress) {
      await alert(`new:${ev.userId}:${w.addr}`, 3600e3, `**New address**: ${whom(ev)} signed in from ${where(w)}, where they have not signed in before (${how}). If that was not you, sign out everywhere in the portal.`);
    }
  }

  // The first step (GitHub, Discord) passed and the key is asked for. If no sign-in from that
  // address follows while the flow lasts, someone has the account but not the key.
  async function pending(req, ev) {
    const w = who(req), at = Date.now();
    await record(req, { ...ev, outcome: 'pending' });
    const t = setTimeout(() => {
      if (state.lastSignInFrom('users', ev.userId, w.addr) >= at) return;
      alert(`unfinished:${ev.userId}`, 3600e3, `**Sign-in not finished**: ${METHODS[ev.method] || ev.method} accepted ${whom(ev)} from ${where(w)}, but no security key followed. If that was not you, change that account's password.`).catch(() => {});
    }, pendingWaitMs);
    t.unref?.();
  }

  // ---------- reading it ----------
  // What the portal shows an owner: their own attempts, their members', and those that named
  // no known account. The request id stays out of the list (the CLI prints it). `about`: only
  // the attempts of this user id.
  function list(ownerId, { limit = 50, about = null } = {}) {
    const id = String(ownerId), mine = new Set(state.membersOf(id).map((m) => `m:${m.id}`));
    const out = [];
    for (const e of state.signins()) {
      if (e.userId && e.userId !== id && !mine.has(e.userId)) continue;
      if (about && e.userId !== about) continue;
      out.push({ at: e.at, outcome: e.outcome, what: OUTCOMES[e.outcome] || e.outcome, method: METHODS[e.method] || e.method,
        reason: e.reason ? (REASONS[e.reason] || e.reason) : null, user: e.user || null, ip: e.ip || null, country: e.country || null,
        device: e.device || null, ua: e.ua || null, site: e.site || null, flags: e.flags || [] });
      if (out.length >= limit) break;
    }
    return out;
  }
  // Failed and blocked attempts the owner can see, in the last `ms`.
  function failedSince(ownerId, ms = DAY) {
    const id = String(ownerId), mine = new Set(state.membersOf(id).map((m) => `m:${m.id}`)), from = Date.now() - ms;
    let n = 0;
    for (const e of state.signins()) {
      if (e.at < from) break;
      if ((e.outcome === 'failure' || e.outcome === 'blocked') && (!e.userId || e.userId === id || mine.has(e.userId))) n++;
    }
    return n;
  }

  return { check, failure, success, pending, alert, list, failedSince };
}
