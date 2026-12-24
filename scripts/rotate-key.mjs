// Replacing the gateway's signing key (the Ed25519 key behind every X-Sphere-Auth assertion)
// without a moment where the sites refuse sign-ins. Makes and inspects key files; it changes
// nothing that is running, and never prints a private key.
//
//   node scripts/rotate-key.mjs new <folder>        a new key: <folder>/signing-<kid>.pem (private,
//                                                   owner-only) and signing-<kid>.pub
//   node scripts/rotate-key.mjs show <file>...      the key id (kid) of every key in PEM files
//   node scripts/rotate-key.mjs bundle <file>...    the public keys of the files as one PEM text
//                                                   (each once), for a signing.pub or an accept file
//
// The steps (each one is safe on its own; wait for each to be live before the next):
//   0. Every site must run a verifier from clients/ that reads several keys (all of them since this
//      script was added). An older Rust copy refuses a file with two keys outright: rebuild first.
//   1. `new` makes the key. Keep the .pem where only the gateway can read it.
//   2. Sites accept both: write `bundle <old.pub> <new.pub>` wherever the sites read signing.pub.
//   3. The gateway signs with the new key: SPHERE_AUTH_SIGNING_KEY_FILE = the new .pem and
//      SPHERE_AUTH_ACCEPT_PUBLIC_KEYS_FILE = the old .pub (so the signing.pub it writes lists both),
//      then restart it. /healthz `signing_key.kid` shows the new id on every instance.
//      Until every instance has the new key they ignore each other's sealed notes in Redis (src/access-share.js; what is
//      taken away still travels through PostgreSQL) and refuse a device approval the other made, with an alert.
//   4. A few minutes later (assertions live 60 s), drop the old key: unset the accept file, restart,
//      and write only the new .pub where the sites read signing.pub.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const PEM = /-----BEGIN ([A-Z ]+)-----[\s\S]*?-----END \1-----/g;
const kidOf = (pub) => crypto.createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);

// The public half of every key in a file (private keys give their public half), with its kind.
export function keysIn(text) {
  const out = [];
  for (const m of String(text).matchAll(PEM)) {
    let pub, kind;
    try {
      if (/PRIVATE KEY/.test(m[1])) { pub = crypto.createPublicKey(crypto.createPrivateKey(m[0])); kind = 'private'; }
      else { pub = crypto.createPublicKey(m[0]); kind = 'public'; }
    } catch { continue; }
    out.push({ kid: kidOf(pub), type: pub.asymmetricKeyType, kind, pub });
  }
  return out;
}

export function bundle(texts) {
  const seen = new Set(), out = [];
  for (const t of texts) {
    for (const k of keysIn(t)) {
      if (k.type !== 'ed25519') throw new Error(`key ${k.kid} is not Ed25519`);
      if (seen.has(k.kid)) continue;
      seen.add(k.kid);
      out.push(k.pub.export({ type: 'spki', format: 'pem' }));
    }
  }
  if (out.length > 8) throw new Error('the verifiers read at most 8 keys');
  return out.join('');
}

export function newKey(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const kid = kidOf(publicKey);
  const pem = path.join(dir, `signing-${kid}.pem`), pub = path.join(dir, `signing-${kid}.pub`);
  // 'wx': never over an existing file.
  fs.writeFileSync(pem, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(pub, publicKey.export({ type: 'spki', format: 'pem' }), { flag: 'wx' });
  return { kid, pem, pub };
}

function main(argv) {
  const [cmd, ...args] = argv;
  if (cmd === 'new' && args.length === 1) {
    const k = newKey(args[0]);
    console.log(`new key ${k.kid}\n  private: ${k.pem} (keep it where only the gateway can read it)\n  public:  ${k.pub}`);
    return 0;
  }
  if (cmd === 'show' && args.length) {
    for (const f of args) {
      const keys = keysIn(fs.readFileSync(f, 'utf8'));
      if (!keys.length) console.log(`${f}: no keys`);
      for (const k of keys) console.log(`${f}: ${k.kid} ${k.type} ${k.kind}`);
    }
    return 0;
  }
  if (cmd === 'bundle' && args.length) {
    process.stdout.write(bundle(args.map((f) => fs.readFileSync(f, 'utf8'))));
    return 0;
  }
  const lines = fs.readFileSync(new URL(import.meta.url), 'utf8').split(/\r?\n/);
  console.error(lines.slice(0, lines.findIndex((l) => !l.startsWith('//'))).map((l) => l.slice(3)).join('\n'));
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) process.exitCode = main(process.argv.slice(2));
