import { describe, expect, it, vi } from 'vitest';
import { CIRCULAR, MAX_DEPTH, createRedactor, errorAdapter, normalizeKey } from '../src/index.js';
import { pinoLogFormatter, winstonTransform, wrapLogger } from '../src/adapters.js';

const redact = createRedactor();

describe('key rules', () => {
  it('redacts nested secrets in objects and arrays, preserving other fields and types', () => {
    const input = { user: { id: 7, name: 'Ada', password: 'hunter2', profile: { apiKey: 'k1' } }, items: [{ token: 't', qty: 2 }, { ok: true }], at: null, n: 1.5 };
    expect(redact(input)).toEqual({ user: { id: 7, name: 'Ada', password: '[REDACTED]', profile: { apiKey: '[REDACTED]' } }, items: [{ token: '[REDACTED]', qty: 2 }, { ok: true }], at: null, n: 1.5 });
  });

  it('matches key casing and separators, but not substrings (false-positive boundary)', () => {
    expect(normalizeKey('X-API-Key')).toBe('xapikey');
    const out = redact({ API_KEY: 1, 'api-key': 2, ApiKey: 3, Authorization: 'x', SET_COOKIE: 'c', passwordHint: 'h', tokenizer: 'bpe', tokens: 5 });
    expect(out).toEqual({ API_KEY: '[REDACTED]', 'api-key': '[REDACTED]', ApiKey: '[REDACTED]', Authorization: '[REDACTED]', SET_COOKIE: '[REDACTED]', passwordHint: 'h', tokenizer: 'bpe', tokens: 5 });
  });

  it('custom keys, RegExp keys and defaults: false', () => {
    const r = createRedactor({ defaults: false, keys: ['iban', /^x-internal-/i] });
    expect(r({ password: 'p', IBAN: 'DE00', 'X-Internal-Trace': 'z' })).toEqual({ password: 'p', IBAN: '[REDACTED]', 'X-Internal-Trace': '[REDACTED]' });
  });
});

describe('path rules', () => {
  it('supports exact, wildcard, array and deep paths', () => {
    const r = createRedactor({ defaults: false, paths: ['user.email', 'headers.*', 'orders[].card.number', '**.ssn'] });
    const out = r({ user: { email: 'a@example.com', name: 'n' }, headers: { a: '1', b: '2' }, orders: [{ card: { number: '4111', brand: 'v' } }], deep: { x: { ssn: '1' } }, ssn: '2' });
    expect(out).toEqual({ user: { email: '[REDACTED]', name: 'n' }, headers: { a: '[REDACTED]', b: '[REDACTED]' }, orders: [{ card: { number: '[REDACTED]', brand: 'v' } }], deep: { x: { ssn: '[REDACTED]' } }, ssn: '[REDACTED]' });
  });
});

describe('actions', () => {
  it('remove drops properties; arrays keep positions', () => {
    const r = createRedactor({ action: 'remove', paths: ['list[]'] });
    expect(r({ password: 'x', keep: 1, list: ['a'] })).toEqual({ keep: 1, list: ['[REDACTED]'] });
  });

  it('hash requires an explicit secret and is deterministic', () => {
    expect(() => createRedactor({ action: { hash: { secret: '' } } })).toThrow(/secret/);
    const r = createRedactor({ action: { hash: { secret: 'pepper', length: 12 } } });
    const a = r({ token: 'abc' }) as { token: string };
    expect(a.token).toMatch(/^hmac:[0-9a-f]{12}$/);
    expect(r({ token: 'abc' })).toEqual(a);
    expect(r({ token: 'abd' })).not.toEqual(a);
  });

  it('custom redactors receive context; per-rule actions', () => {
    const fn = vi.fn((v: unknown, _ctx?: unknown) => `${String(v).slice(-4).padStart(String(v).length, '*')}`);
    const r = createRedactor({ defaults: false, rules: [{ paths: ['card'], action: fn }, { keys: ['email'], action: 'remove' }] });
    expect(r({ card: '4111111111111111', email: 'e' })).toEqual({ card: '************1111' });
    expect(fn.mock.calls[0]![1]).toEqual({ path: ['card'], key: 'card', rule: 'path' });
  });

  it('custom mask string', () => {
    expect(createRedactor({ mask: '***' })({ secret: 1 })).toEqual({ secret: '***' });
  });
});

describe('value rules', () => {
  it('scrubs bearer tokens, JWTs and URL credentials inside strings', () => {
    const jwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0In0', 'c2lnbmF0dXJlLXZhbHVl'].join('.');
    const out = redact({ msg: `auth Bearer abcdefghijkl123 and ${jwt}`, url: 'postgres://app:s3cret@db/x' });
    expect(out).toEqual({ msg: 'auth Bearer [REDACTED] and [REDACTED]', url: 'postgres://app:[REDACTED]@db/x' });
  });

  it('custom value rules', () => {
    const r = createRedactor({ defaults: false, values: [{ id: 'email', pattern: /[\w.+-]+@[\w-]+\.[\w.]+/, replacement: '<email>' }] });
    expect(r(['mail a@b.co and c@d.io'])).toEqual(['mail <email> and <email>']);
  });
});

describe('safety', () => {
  it('does not mutate input', () => {
    const input = { password: 'p', nested: { token: 't', list: [{ secret: 's' }] } };
    const copy = structuredClone(input);
    const out = redact(input);
    expect(input).toEqual(copy);
    expect(out.nested).not.toBe(input.nested);
  });

  it('handles cycles and excessive depth without throwing', () => {
    const a: Record<string, unknown> = { name: 'a' };
    a.self = a;
    a.list = [a];
    expect(redact(a)).toEqual({ name: 'a', self: CIRCULAR, list: [CIRCULAR] });
    let deep: Record<string, unknown> = { v: 1 };
    for (let i = 0; i < 10_000; i++) deep = { d: deep };
    const out = createRedactor({ maxDepth: 3 })(deep) as Record<string, Record<string, Record<string, unknown>>>;
    expect(out.d!.d!.d).toBe(MAX_DEPTH);
    expect(() => redact(deep)).not.toThrow();
  });

  it('repeated (non-circular) references are both redacted', () => {
    const shared = { token: 't' };
    expect(redact({ a: shared, b: shared })).toEqual({ a: { token: '[REDACTED]' }, b: { token: '[REDACTED]' } });
  });

  it('truncates huge arrays', () => {
    expect(createRedactor({ maxArrayLength: 2 })([1, 2, 3, 4])).toEqual([1, 2, '[2 more items]']);
  });

  it('does not inspect class instances unless adapted', () => {
    class Creds {
      password = 'inside';
    }
    const c = new Creds();
    const date = new Date(0);
    const out = redact({ c, date, map: new Map([['password', 'x']]) });
    expect(out.c).toBe(c);
    expect(out.date).toBe(date);
    const err = Object.assign(new Error('failed for Bearer abcdefghijk'), { password: 'p' });
    const r = createRedactor({ adapters: [errorAdapter] });
    const e = r({ err }).err as unknown as Record<string, unknown>;
    expect(e.message).toBe('failed for Bearer [REDACTED]');
    expect(e.password).toBe('[REDACTED]');
    expect(e.name).toBe('Error');
  });

  it('preserves symbol keys (winston LEVEL/MESSAGE) and null-prototype objects', () => {
    const LEVEL = Symbol.for('level');
    const out = redact({ [LEVEL]: 'info', level: 'info', token: 't' }) as Record<string | symbol, unknown>;
    expect(out[LEVEL]).toBe('info');
    const np = Object.assign(Object.create(null), { secret: 's', ok: 1 });
    expect({ ...redact(np) }).toEqual({ secret: '[REDACTED]', ok: 1 });
  });

  it('does not create __proto__ pollution', () => {
    const out = redact(JSON.parse('{"__proto__":{"polluted":1},"a":1}')) as Record<string, unknown>;
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
  });
});

describe('adapters', () => {
  it('pino, winston and wrapped logger', () => {
    expect(pinoLogFormatter(redact)({ password: 'x' })).toEqual({ password: '[REDACTED]' });
    expect(winstonTransform(redact)({ message: 'm', token: 't' })).toEqual({ message: 'm', token: '[REDACTED]' });
    const sink: unknown[][] = [];
    const logger = wrapLogger({ info: (...a: unknown[]) => void sink.push(a), level: 'info' }, redact);
    logger.info({ secret: 's' }, 'Bearer abcdefghijkl');
    expect(sink).toEqual([[{ secret: '[REDACTED]' }, 'Bearer [REDACTED]']]);
    expect(logger.level).toBe('info');
  });
});
