import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Capture } from '../src/capture.js';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';

const parsed = (text) => text.split('\n').flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });

test('a line cut off by a crash does not take the next one with it', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-')), file = join(dir, 'events.jsonl');
  const open = async () => { const t = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() }); await t.load(); return t; };
  const ev = (path) => ({ ts: Date.now(), sid: '0a0b0c0d', ip: '10.0.0.1', ua: 'curl/8', method: 'GET', host: 'api', path, status: 200, bytes: 1, auth: false });
  await writeFile(file, `${JSON.stringify(ev('/before'))}\n{"rid":"cut o`);
  const t = await open(); t.record(ev('/after')); await t.writing;
  assert.deepEqual(parsed(await readFile(file, 'utf8')).map((e) => e.path), ['/before', '/after']);
  assert.equal((await open()).sessions.get('0a0b0c0d').requests, 2);
  // A log that ends well stays as it is.
  const whole = await readFile(file, 'utf8'); await open(); assert.equal(await readFile(file, 'utf8'), whole);
});

test('nor does one in the full capture', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-')), file = join(dir, `${new Date().toISOString().slice(0, 10)}.jsonl`);
  await writeFile(file, '{"ts":1}\n{"ts":2,"ta');
  const c = new Capture({ dir, maxBytes: 1e6 }); await c.load({ version: 'x' }); await c.writing;
  assert.deepEqual(parsed(await readFile(file, 'utf8')).map((e) => e.start?.version ?? e.ts), [1, 'x']);
});
