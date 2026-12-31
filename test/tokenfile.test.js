import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, renameSync, rmSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { request } from '../scripts/client.js';

test('a token file that cannot be read stops the dashboard and not the maze', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'trapman-')), file = join(dir, 'dashboard-token'), log = console.error, said = [];
  const app = await startApp(loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_DATA_DIR: dir }), 'test-secret-test-secret-test-secret');
  try {
    const cookie = app.access.login(app.access.issue()).split(';')[0], dash = (path, more = {}) => request(`http://localhost:${app.dashPort}${path}`, { port: app.dashPort, headers: { cookie }, ...more });
    assert.equal((await dash('/api/overview')).status, 200);
    console.error = (...a) => said.push(a.join(' '));
    // A folder in its place cannot be read by anybody, not even by root.
    renameSync(file, `${file}.kept`); mkdirSync(file);
    for (const path of ['/', '/api/overview', '/client.js']) { const r = await dash(path); assert.equal(r.status, 500); assert.doesNotMatch(r.text, /EISDIR|token/); }
    const origin = `http://localhost:${app.dashPort}`, sign = { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: '{"token":"x"}' };
    assert.ok([401, 500].includes((await dash('/login', sign)).status));
    assert.ok(said.length && said.every((s) => s.startsWith('dashboard failed: ')));
    assert.equal((await request('http://www.tarnwick.localhost/', { port: app.port })).status, 200);
    rmdirSync(file); renameSync(`${file}.kept`, file);
    assert.equal((await dash('/api/overview')).status, 200, 'it is back as soon as the file is');
  } finally { console.error = log; await app.close(); rmSync(dir, { recursive: true }); }
});
