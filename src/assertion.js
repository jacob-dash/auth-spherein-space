// The identity assertion the gateway hands each site: X-Sphere-Auth.
//
//   v1.<base64url(JSON payload)>.<base64url(HMAC-SHA256(shared key, "v1." + payload))>
//   v2.<base64url(JSON payload)>.<base64url(Ed25519 signature over "v2." + payload)>
//
// payload: { sub: "<github id>", login, host, iat, exp, amr: ["github"|"hwk"|"device"|"guest", ...] }
// It is minted fresh for every proxied request, lives 60 seconds and names the
// host it was minted for, so a site can't replay it against another site.
//
// v1 needs every site to hold the same secret, so any site that leaks shared.key lets
// someone mint assertions for every other site. v2 sites only hold the public key
// (signing.pub); the private key lives in the gateway's memory and changes on each start.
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

export function sign(key, who, now = Math.floor(Date.now() / 1000)) {
  const body = payload(who, now);
  const mac = crypto.createHmac('sha256', key).update('v1.' + body).digest();
  return `v1.${body}.${b64(mac)}`;
}

export function verify(key, token, host, now = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const [v, body, mac] = token.split('.');
  if (v !== 'v1' || !body || !mac) return null;
  const want = crypto.createHmac('sha256', key).update('v1.' + body).digest();
  const got = Buffer.from(mac, 'base64url');
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  return claims(body, host, now);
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
