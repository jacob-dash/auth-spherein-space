// The gateway's seal on a device approval.
//
// A waiting device code lives in the shared store ("dev:<code>", src/shared.js), and with several
// instances that store is a Redis other things can reach too (whatever else holds its password).
// "approved: { userId, login }" on such a record is what turns a code into a session, so the record
// alone must not be believed: anything able to write to the store could approve its own code and
// collect a session for the owner without a key ever being touched.
//
// So an approval carries a MAC made with a key only the gateway instances have (derived from the
// signing key they already share), over the code, the device's secret (its hash), who approved, and
// when the approval ends. The instance that hands out the session checks it. A record changed or
// made by anything else has no valid seal, and a seal copied onto another code, device or account
// does not fit.
import crypto from 'node:crypto';

const LABEL = 'sphere-auth device approval v1';

// `privateKey`: the Ed25519 signing key (a KeyObject), the same on every instance.
export function createApprovals(privateKey) {
  // Never the signing key itself: a key of its own, made from it.
  const key = crypto.createHmac('sha256', privateKey.export({ type: 'pkcs8', format: 'der' })).update(LABEL).digest();
  const mac = (code, d) => crypto.createHmac('sha256', key)
    .update(JSON.stringify([String(code), String(d?.poll), String(d?.approved?.userId), String(d?.approved?.login), Number(d?.exp)])).digest();
  return {
    // The seal for an approved record (set `approved` and `exp` first).
    seal: (code, d) => mac(code, d).toString('base64url'),
    // True only for an approval one of the gateway instances made, unchanged since.
    sealed(code, d) {
      if (!d?.approved || typeof d.seal !== 'string') return false;
      const given = Buffer.from(d.seal, 'base64url'), want = mac(code, d);
      return given.length === want.length && crypto.timingSafeEqual(given, want);
    },
  };
}
