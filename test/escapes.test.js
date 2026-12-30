import { test } from 'node:test';
import assert from 'node:assert/strict';
import { techniquesOf } from '../src/learn.js';
import { tracesOf } from '../src/traces.js';

const tried = (o) => techniquesOf({ method: 'POST', path: '/', query: '', body: '', ua: '', ...o });
const hosts = (query) => tracesOf({ raw: [], headers: {}, httpVersion: '1.1', query, body: '', base: 'tarnwick.localhost' }).trace?.hosts;

test('one bad escape does not hide the rest', () => {
  for (const tail of ['', '&d=100%', '&d=%zz', '&d=%ff', '%ff']) {
    assert.deepEqual(tried({ query: `?q=%27%20or%201%3D1${tail}` }), ['SQL injection'], `query ${tail}`);
    assert.deepEqual(tried({ body: `q=%27+or+1%3D1${tail}` }), ['SQL injection'], `body ${tail}`);
    assert.deepEqual(hosts(`?u=http%3A%2F%2Fabc.oast.fun%2Fx${tail}`), ['abc.oast.fun'], `callback ${tail}`);
  }
  // Escaped twice, and letters outside of ASCII.
  assert.deepEqual(hosts('?u=http%253A%252F%252Fabc.oast.fun%252Fx&d=%'), ['abc.oast.fun']);
  assert.deepEqual(tried({ query: '?q=Malm%C3%B6&d=100%' }), []);
});
