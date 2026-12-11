// The identity assertion the gateway hands each site: X-Sphere-Auth.
//
//   v2.<base64url(JSON payload)>.<base64url(Ed25519 signature over "v2." + payload)>
//
// payload: { sub: "<github id>", login, host, iat, exp, amr: ["github"|"discord"|"hwk"|"device"|"guest", ...] }
// It is minted fresh for every proxied request, lives 60 seconds and names the
// host it was minted for, so a site can't replay it against another site.
//
// Sites only hold the public key (signing.pub), so a site that leaks everything it has still
// cannot mint an assertion for another site. The private key lives in the gateway's memory:
// made fresh on each start, or loaded from SPHERE_AUTH_SIGNING_KEY_FILE when several
// instances must sign with one key (src/store.js signingKeys).
//
// There was a v1 (HMAC with one key shared by every site). It was retired on 2026-12-07 and
// its code is gone: nothing here can mint or check one.
import crypto from 'node:crypto';

export const HEADER = 'x-sphere-auth';
const TTL = 60;

const b64 = (buf) => Buffer.from(buf).toString('base64url');
const payload = ({ sub, login, host, amr }, now) => b64(JSON.stringify({ sub: String(sub), login, host, amr, iat: now, exp: now + TTL }));

function claims(body, host, now) {
  let p;
  try { p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  if (!p || p.host !== String(host || '').toLowerCase() || !(p.exp >= now) || p.iat > now + 30) return null;
  return p;
}

export function signV2(privateKey, who, now = Math.floor(Date.now() / 1000)) {
  const body = payload(who, now);
  return `v2.${body}.${b64(crypto.sign(null, Buffer.from('v2.' + body), privateKey))}`;
}

export function verifyV2(publicKey, token, host, now = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const [v, body, sig] = token.split('.');
  if (v !== 'v2' || !body || !sig) return null;
  let ok = false;
  try { ok = crypto.verify(null, Buffer.from('v2.' + body), publicKey, Buffer.from(sig, 'base64url')); } catch { return null; }
  return ok ? claims(body, host, now) : null;
}
