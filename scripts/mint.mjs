// For testing a site's v1 integration: prints a valid X-Sphere-Auth header for a host.
//   node scripts/mint.mjs app.example.com [login]
//   curl -H "Host: app.example.com" -H "X-Sphere-Auth: $(node scripts/mint.mjs app.example.com)" http://127.0.0.1:8720/
// (v2 assertions can only come from the running gateway: its signing key is never on disk.)
import fs from 'node:fs';
import { sign } from '../src/assertion.js';
import { sharedKey } from '../src/store.js';

const cfg = JSON.parse(fs.readFileSync(process.env.SPHERE_AUTH_CONFIG || new URL('../sphere.config.json', import.meta.url), 'utf8'));
const host = (process.argv[2] || '').toLowerCase();
if (!host) { console.error('usage: node scripts/mint.mjs <host> [login]'); process.exit(2); }
process.stdout.write(sign(sharedKey(), { sub: cfg.allowedGithubIds[0], login: process.argv[3] || 'owner', host, amr: ['hwk'] }));
