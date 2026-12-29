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

// Account numbers of all countries that have them, by their length. What stands around
// one in a text is left alone.
const LENGTHS = Object.fromEntries('AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DK18 DO28 EE20 EG29 ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 SC31 SD18 SE24 SI19 SK24 SM27 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20'.split(' ').map((x) => [x.slice(0, 2), Number(x.slice(2))]));
function hideAccounts(s, mark) {
  const start = /(?<![A-Za-z0-9])(?:IBAN)?(?=[A-Z]{2}\d{2})|(?<=%[0-9A-F]{2})(?=[A-Z]{2}\d{2})/gi, one = /(?:[ .+\u00a0\u202f-]|%20|%C2%A0){0,2}([A-Za-z0-9])/y;
  let out = '', done = 0;
  for (let m; (m = start.exec(s));) {
    let at = m.index + m[0].length, v = ''; const from = at, size = LENGTHS[s.slice(at, at + 2).toUpperCase()];
    while (size && v.length < size) { one.lastIndex = at; const c = one.exec(s); if (!c) break; v += c[1].toUpperCase(); at = one.lastIndex; }
    if (v.length === size && !/[A-Za-z0-9]/.test(s[at] ?? '')) {
      let rest = 0; for (const c of v.slice(4) + v.slice(0, 4)) for (const d of String(parseInt(c, 36))) rest = (rest * 10 + Number(d)) % 97;
      if (rest === 1) { out += s.slice(done, from) + mark(v); done = start.lastIndex = at; continue; }
    }
    start.lastIndex = from + 1;
  }
  return out + s.slice(done);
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
    out = hideAccounts(out, mark);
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
