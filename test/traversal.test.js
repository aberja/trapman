import { test } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';

const SECRET = 'test-secret-test-secret-test-secret';
const start = (env = {}) => startApp(loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', ...env }), SECRET, { persist: false });
// Sends the bytes as they are and waits until the server hangs up.
const raw = (port, text) => new Promise((resolve, reject) => { let out = ''; const s = connect(port, '127.0.0.1', () => s.write(text)); s.setTimeout(3000, () => s.destroy()).on('data', (c) => { out += c; }).on('close', () => resolve(out)).on('error', reject); });

test('a climb out of the folder is recognised, although the path is tidied up', async () => {
  const app = await start(), send = (path) => raw(app.port, `GET ${path} HTTP/1.1\r\nHost: www.tarnwick.localhost\r\nConnection: close\r\n\r\n`);
  const kinds = () => [...app.telemetry.sessions.values()][0]?.techniques.get('Path traversal') ?? 0;
  try {
    for (const path of ['/news', '/a..b/c', '/news?next=..', '/...', '/news/./2']) await send(path);
    assert.equal(kinds(), 0);
    let n = 0;
    for (const path of ['/a/../../windows/win.ini', '/static/%2e%2e/%2E%2E/boot.ini', '/..%2f..%2fboot.ini', '/x/..']) { await send(path); assert.equal(kinds(), ++n, path); }
  } finally { await app.close(); }
});
