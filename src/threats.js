// What an attack looks like in the request log: the kinds the live attack view (src/attacks.js)
// shows, and the patterns. No imports from the gateway: telemetry.finish calls classifyUrl.
import net from 'node:net';

// kind -> [label, severity]. Severity: 3 an attack, 2 a probe or a block, 1 background noise.
export const KINDS = {
  traversal: ['Path traversal', 3],
  injection: ['Injection attempt', 3],
  secrets: ['Secret file probe', 3],
  exploit: ['Exploit probe', 3],
  bot_denied: ['Bot denied', 3],
  signin_failed: ['Failed sign-in', 3],
  wordpress: ['WordPress probe', 2],
  php: ['PHP probe', 2],
  admin: ['Admin panel probe', 2],
  rate_limited: ['Rate limited', 2],
  // Seen on 2026-12-19: GETs to app APIs that carried a body. Odd clients more often than attacks.
  refused: ['Malformed request refused', 2],
  bot_challenged: ['Bot check', 1],
  wall: ['Private site, signed out', 1],
  unknown_host: ['Unknown host', 1],
};

// ---------- classifying ----------
// Decoded twice (scanners double-encode), lower case. A bad escape keeps the raw text.
function decoded(s) {
  let out = s;
  for (let i = 0; i < 2; i++) { try { const d = decodeURIComponent(out.replace(/\+/g, ' ')); if (d === out) break; out = d; } catch { break; } }
  return out.toLowerCase();
}
const TRAVERSAL = /(^|[/\\])\.\.([/\\]|$)|\/etc\/(passwd|shadow|hosts)\b|\bwin\.ini\b|\bboot\.ini\b|\/proc\/self\//;
// Every pattern here must take time that grows with the URL's length and no faster: classifyUrl
// runs for each signed-out request on the thread that serves every site. SQL comments (the /**/ that
// stands for a space in "union/**/select") are therefore taken out by hand, not matched by a pattern:
// one tried splitting a run of them in 2^n ways, the next read to the end of the URL once for
// every "union/*" (test/attacks.test.js "no URL makes the classifier slow").
function withoutComments(s) {
  let out = '', at = 0;
  for (;;) {
    const from = s.indexOf('/*', at);
    if (from < 0) return out + s.slice(at);
    let to = from + 2;
    if (s[to] === '!') { do to++; while (s[to] >= '0' && s[to] <= '9'); }   // MySQL runs what is in /*!50000 ... */
    else if ((to = s.indexOf('*/', to) + 2) < 2) return out + s.slice(at);   // one that never ends is left as it is
    out += s.slice(at, from) + ' ';
    at = to;
  }
}
const UNION = /\bunion\s+(?:all\s+)?select\b/;
const INJECTION = /<\s*script\b|javascript:|\bon(error|load)\s*=|\$\{jndi:|\bsleep\s*\(\s*\d|\bwaitfor\s+delay\b|\bbenchmark\s*\(|'\s*or\s*'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|;\s*(wget|curl|cat|bash|sh)\s|\|\s*(wget|curl|sh|bash)\b|\/bin\/(ba)?sh\b|\bcmd\.exe\b|\bxp_cmdshell\b/;
const SECRETS = /(^|\/)\.(env|git|svn|hg|aws|ssh|docker|npmrc|pypirc|htpasswd|htaccess|ds_store|bash_history|vscode|idea)([/._-]|$)|(^|\/)(id_rsa|id_ed25519|credentials|secrets?)(\.\w+)?$|\/wp-config\.php|\.(sql|bak|old|swp|backup)$|\/(backup|dump|db)\.(zip|tar|tar\.gz|tgz|gz|sql)$|\/actuator(\/|$)|\/server-status\b|\/phpinfo|\/debug\.log$|\/\.well-known\/\.\w/;
const WORDPRESS = /\/wp-(admin|content|includes|login|json|cron)\b|\/xmlrpc\.php|\/wlwmanifest\.xml/;
const EXPLOIT = /\/cgi-bin\/|\/boaform\/|\/hnap1\b|\/gponform\/|\/setup\.cgi|\/vendor\/phpunit\/|\/solr\/admin|\/manager\/html|\/remote\/fgt_lang|\/owa\/auth|\/\+cscoe\+\/|\/autodiscover\/|\/ecp\/|\/vpn\/index\.html|\/dana-na\/|\/goform\/|\/shell(\.\w+)?$|\.(asp|aspx|jsp|cgi|do|action)$/;
const ADMIN = /\/(phpmyadmin|pma|myadmin|adminer|dbadmin|mysqladmin|sqladmin|webdav|jenkins|druid)(\/|\.php|$)/;
const PHP = /\.php\d?(\/|$)/;

// The pattern a raw request URL (path and query) matches, or undefined. Order: the worst first.
export function classifyUrl(rawUrl) {
  const raw = String(rawUrl || '');
  // Anubis's own paths (its honeypot link has a literal <script> in it).
  if (raw.length < 2 || raw.startsWith('/.within.website/')) return undefined;
  const q = raw.indexOf('?');
  const p = decoded(q < 0 ? raw : raw.slice(0, q)), all = q < 0 ? p : `${p}?${decoded(raw.slice(q + 1))}`;
  if (TRAVERSAL.test(all)) return 'traversal';
  if (INJECTION.test(all) || UNION.test(withoutComments(all).replaceAll('*/', ' '))) return 'injection';
  if (SECRETS.test(p)) return 'secrets';
  if (WORDPRESS.test(p)) return 'wordpress';
  if (EXPLOIT.test(p)) return 'exploit';
  if (ADMIN.test(p)) return 'admin';
  if (PHP.test(p)) return 'php';
  return undefined;
}

// Pods, monitors, this PC and the tunnel's own hops: never a visitor.
const PRIVATE = new net.BlockList();
for (const [a, b] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8], ['169.254.0.0', 16], ['100.64.0.0', 10], ['0.0.0.0', 8]]) PRIVATE.addSubnet(a, b, 'ipv4');
const PRIVATE6 = new net.BlockList();
for (const [a, b] of [['::1', 128], ['fc00::', 7], ['fe80::', 10], ['::', 128]]) PRIVATE6.addSubnet(a, b, 'ipv6');
export function isPrivate(addr) {
  const a = String(addr || '').replace(/^::ffff:(?=\d+\.)/i, '');
  const fam = net.isIP(a);
  if (!fam) return true;   // no usable address: not something to show as an attacker
  return fam === 4 ? PRIVATE.check(a, 'ipv4') : PRIVATE6.check(a, 'ipv6');
}

const BY_OUTCOME = { rate_limited: 'rate_limited', refused: 'refused', anubis_deny: 'bot_denied', anubis_challenge: 'bot_challenged', wall: 'wall', unknown_host: 'unknown_host' };

// A request log event -> its kind, or null when it is not one to show.
export function classify(ev) {
  if (!ev || isPrivate(ev['client.address'])) return null;
  const byOutcome = BY_OUTCOME[ev['sphere.outcome']];
  const signedOut = !ev['sphere.auth'] || ev['sphere.auth'] === 'none';
  // The pattern seen in the full URL when it finished; older log lines only have the clean path.
  const probe = signedOut ? (ev['sphere.threat'] && KINDS[ev['sphere.threat']] ? ev['sphere.threat'] : classifyUrl(ev['url.path'])) : undefined;
  if (!byOutcome) return probe || null;
  // A probe that was also blocked is shown as the probe (the more telling of the two) unless
  // the block itself is the worse news.
  if (probe && KINDS[probe][1] >= KINDS[byOutcome][1]) return probe;
  return byOutcome;
}
