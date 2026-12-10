// The request log's day files: finished days are gzipped, readLog streams both forms, retention removes both.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import * as telemetry from '../src/telemetry.js';

const day = (offset) => new Date(Date.now() + offset * 86400e3).toISOString().slice(0, 10);

test('finished days are gzipped, today stays plain, old days are pruned, readLog reads both', async () => {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'sphere-reqlog-'));
  const dir = path.join(data, 'requests');
  fs.mkdirSync(dir);
  const line = (n) => JSON.stringify({ time: new Date().toISOString(), n });
  fs.writeFileSync(path.join(dir, `${day(0)}.jsonl`), line(1) + '\n');
  fs.writeFileSync(path.join(dir, `${day(-1)}.jsonl`), line(2) + '\n' + line(3) + '\n');
  // A late write recreated a plain file next to an existing .gz: both parts must survive.
  fs.writeFileSync(path.join(dir, `${day(-2)}.jsonl.gz`), zlib.gzipSync(line(4) + '\n'));
  fs.writeFileSync(path.join(dir, `${day(-2)}.jsonl`), line(5) + '\n');
  fs.writeFileSync(path.join(dir, `${day(-30)}.jsonl.gz`), zlib.gzipSync(line(6) + '\n'));

  telemetry.setup({ dataDir: data, days: 7 });
  assert.equal(await telemetry.compressOld(), 2);

  const names = fs.readdirSync(dir).sort();
  assert.deepEqual(names, [`${day(-2)}.jsonl.gz`, `${day(-1)}.jsonl.gz`, `${day(0)}.jsonl`].sort());
  const read = async (f) => { const out = []; for await (const l of telemetry.readLog(path.join(dir, f))) if (l) out.push(JSON.parse(l).n); return out; };
  assert.deepEqual(await read(`${day(0)}.jsonl`), [1]);
  assert.deepEqual(await read(`${day(-1)}.jsonl.gz`), [2, 3]);
  assert.deepEqual(await read(`${day(-2)}.jsonl.gz`), [4, 5]);
  assert.ok(names.every((f) => telemetry.LOG_FILE_RE.test(f)));
  fs.rmSync(data, { recursive: true, force: true });
});
