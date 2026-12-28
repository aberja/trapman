import { appendFile, mkdir, readdir, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { makeCookie } from './cookie.js';

// The full record of each request, for analysis later. One file a day, joined
// with events.jsonl by `rid`. The answers are not in it: they can be computed
// again from the secret. Nothing is ever deleted; at the size limit it stops.
export class Capture {
  constructor({ dir, maxBytes }) {
    this.dir = dir; this.maxBytes = maxBytes;
    this.bytes = 0; this.full = false; this.error = null; this.queue = []; this.waiting = 0; this.dropped = 0; this.writing = null;
  }
  async load(about) {
    if (!this.dir) return;
    try {
      await mkdir(this.dir, { recursive: true, mode: 0o700 });
      for (const f of await readdir(this.dir)) if (f.endsWith('.jsonl')) this.bytes += (await stat(join(this.dir, f))).size;
    } catch (e) { this.error = e.code || String(e); }
    this.record({ ts: Date.now(), start: about });
  }
  state() { return this.dir ? { bytes: this.bytes, max: this.maxBytes, full: this.full, dropped: this.dropped, error: this.error } : null; }
  record(entry) {
    if (!this.dir) return;
    const line = `${JSON.stringify(entry)}\n`, size = Buffer.byteLength(line);
    if (this.bytes + size > this.maxBytes) { this.full = true; return; }
    // What the disk cannot take in time is counted and let go.
    if (this.waiting + size > PENDING) { this.dropped++; return; }
    this.bytes += size; this.waiting += size;
    this.queue.push([new Date(entry.ts).toISOString().slice(0, 10), line]);
    this.writing ??= this.drain();
  }
  async drain() {
    await null;
    while (this.queue.length) {
      const days = new Map();
      const batch = this.queue.splice(0), taken = batch.reduce((n, [, line]) => n + Buffer.byteLength(line), 0);
      for (const [day, line] of batch) days.set(day, (days.get(day) || '') + line);
      for (const [day, lines] of days) {
        try { await appendFile(join(this.dir, `${day}.jsonl`), lines, { mode: 0o600 }); this.error = null; } catch (e) { this.error = e.code || String(e); }
      }
      this.waiting -= taken;
    }
    this.writing = null;
  }
}

const KEEP = 8192, PENDING = 16 * 1024 * 1024;
const SECRET = '(?:pass|pwd|secret|cvv|cvc|card|iban|ssn)';
const FORM = new RegExp(`((?:^|[?&;\\s])[^=&\\s]{0,60}${SECRET}[^=&\\s]{0,60}=)([^&\\s]+)`, 'gi');
const JSONISH = new RegExp(`("[^"\\n]{0,60}${SECRET}[^"\\n]{0,60}"\\s{0,5}:\\s{0,5})("(?:[^"\\\\]|\\\\.)*"|[\\d.]+)`, 'gi');
const PART = new RegExp(`(name="[^"\\n]{0,60}${SECRET}[^"\\n]{0,60}"[^\\n]{0,200}\\n(?:[^\\r\\n]{1,200}\\r?\\n){0,4}\\r?\\n)([^\\r\\n]+)`, 'gi');

function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) { let d = Number(digits[digits.length - 1 - i]); if (i % 2 && (d *= 2) > 9) d -= 9; sum += d; }
  return sum % 10 === 0;
}

// Attackers try passwords, cards and mailboxes stolen from other people. Such a
// value is replaced by a keyed mark: the same value gives the same mark, so that
// reuse shows, and it cannot be turned back without the secret.
export function makeCensor(world) {
  const mark = (v) => `[hidden:${world.hex(10, 'censor', v)}]`;
  const own = { test: world.isToken }, cookie = makeCookie(world);
  const text = (s, login = false) => {
    let out = String(s).replace(FORM, (_, k, v) => k + mark(v)).replace(JSONISH, (_, k, v) => `${k}"${mark(v.replace(/^"|"$/g, ''))}"`).replace(PART, (_, k, v) => k + mark(v))
      .replace(/(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])/g, (n) => (luhn(n.replace(/\D/g, '')) ? mark(n.replace(/\D/g, '')) : n));
    if (login) out = out.replace(/[\w.+-]{1,64}(?=(?:@|%40)[\w-])/gi, (v) => mark(v.toLowerCase()));
    return out;
  };
  const header = (name, value) => {
    if (/^(proxy-)?authorization$/.test(name)) {
      const [scheme, ...rest] = value.split(/\s+/), v = rest.join(' ');
      return rest.length ? `${scheme} ${own.test(v) ? v : mark(v)}` : mark(value);
    }
    if (name === 'cookie') return value.split(/;\s*/).map((c) => { const i = c.indexOf('='); return i < 0 ? mark(c) : cookie.mine(c) ? c : `${c.slice(0, i)}=${mark(c.slice(i + 1))}`; }).join('; ');
    if (/token|api-key|secret|password/.test(name)) return own.test(value) ? value : mark(value);
    return text(value);
  };
  return {
    text, header,
    body(raw, login) {
      // Control characters would take six times their place in the file.
      const clean = text(Buffer.from(raw, 'latin1').toString('utf8'), login).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '?');
      return { size: raw.length, sha256: createHash('sha256').update(raw, 'latin1').digest('hex'), text: clean.slice(0, KEEP), ...(clean.length > KEEP ? { cut: true } : {}) };
    },
  };
}
