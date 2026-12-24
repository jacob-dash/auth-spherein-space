// A node:test reporter that writes one JSON line per skipped or todo test (scripts/test-full.mjs reads it).
export default async function* skips(source) {
  for await (const { type, data } of source) {
    if (type !== 'test:pass' && type !== 'test:fail') continue;
    if (data.skip === undefined && data.todo === undefined) continue;
    yield `${JSON.stringify({ name: data.name, reason: String(data.skip ?? data.todo ?? '') })}\n`;
  }
}
