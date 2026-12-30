import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';

test('the tokens are turned into money, and pauses do not count as time', () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 1e6, origins: new Origins() }), MIN = 60000;
  const ev = (sid, ts, more = {}) => t.record({ ts, sid: sid.repeat(8), ip: `10.0.2.${sid}`, ua: 'curl/8', method: 'GET', host: 'www', path: '/', status: 200, bytes: 399400, auth: false, ...more });
  assert.deepEqual([t.overview().totals.cost, t.overview().totals.busy], [[0, 0], 0]);
  // 100,000 tokens a page: 399,400 bytes at 4 a token and 150 for the request.
  for (const ts of [0, 2 * MIN, 12 * MIN, 60 * MIN, 61 * MIN]) ev('1', ts);
  ev('1', 60.5 * MIN); // written late
  ev('2', 0); ev('2', 10 * MIN + 1); ev('2', 11 * MIN, { status: 404 });
  const { totals, sessions } = t.overview();
  assert.equal(totals.tokens, 800000); assert.deepEqual(totals.cost, [0.8, 4]);
  assert.equal(sessions.find((s) => s.sid === '11111111').busy, 13 * MIN);
  assert.equal(totals.busy, 14 * MIN - 1);
});
