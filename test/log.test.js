import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Capture } from '../src/capture.js';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';

const parsed = (text) => text.split('\n').flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });

test('the event log limit counts UTF-8 bytes', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'trapman-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'events.jsonl');
  const event = { ts: Date.now(), sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'api', path: '/caf\u00e9', status: 200, bytes: 1, auth: false };
  const line = `${JSON.stringify(event)}\n`;
  const maxLogBytes = Buffer.byteLength(line) * 2 - 1;
  const log = new Telemetry({ dir, maxLogBytes, origins: new Origins() });
  await log.load();
  log.record(event);
  log.record(event);
  await log.writing;
  assert.equal(await readFile(file, 'utf8'), line);
  assert.equal(log.logFull, true);
  assert.equal(log.sessions.get(event.sid).requests, 2);
});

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
