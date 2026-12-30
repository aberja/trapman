import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';

test('a switch is 1 or off, and anything else is refused instead of ignored', () => {
  const names = { TRAP_TRUST_PROXY: 'trustProxy', TRAP_CAPTURE: 'capture', TRAP_ADAPT: 'adapt', TRAP_COMPACT: 'compact', TRAP_FIREWALL: 'firewall' };
  for (const [name, key] of Object.entries(names)) {
    assert.equal(loadConfig({ [name]: '1' })[key], true, name);
    for (const off of [undefined, '', '0', 'false', 'no', 'off', 'False']) assert.equal(loadConfig({ [name]: off })[key], false, `${name}=${off}`);
    for (const wrong of ['true', 'yes', 'on', '2', ' 1']) assert.throws(() => loadConfig({ [name]: wrong }), new RegExp(`${name} must be 1`), `${name}=${wrong}`);
  }
});
