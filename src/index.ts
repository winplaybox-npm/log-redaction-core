import { createHmac } from 'node:crypto';

export interface RedactContext {
  /** Path segments from the root, e.g. ['user', 'cards', 0, 'number']. */
  path: readonly (string | number)[];
  key: string | number | undefined;
  rule: string;
}

/** remove: drop the property (array items become the mask). mask: replace with the mask string. */
export type Action = 'remove' | 'mask' | { hash: { secret: string | Uint8Array; length?: number } } | ((value: unknown, ctx: RedactContext) => unknown);

export interface KeyRule {
  /** Exact key names (compared after normalization: lower-case, `_-. ` removed) or RegExps tested on the raw key. */
  keys: readonly (string | RegExp)[];
  action?: Action;
}
export interface PathRule {
  /** Dot paths: `user.password`, `headers.*`, `items[].card.number`, `*.token`. `**` matches any depth. */
  paths: readonly string[];
  action?: Action;
}
export interface ValueRule {
  /** Applied to string values (not keys). Matches are replaced, the rest of the string is kept. */
  id: string;
  pattern: RegExp;
  replacement?: string;
}
export type Adapter = { test: (value: object) => boolean; toPlain: (value: object) => unknown };

export interface RedactionPolicy {
  /** Include DEFAULT_SENSITIVE_KEYS and DEFAULT_VALUE_RULES. Default true. */
  defaults?: boolean;
  keys?: readonly (string | RegExp)[];
  paths?: readonly string[];
  rules?: readonly (KeyRule | PathRule)[];
  values?: readonly ValueRule[];
  /** Action for `keys`/`paths` and defaults. Default 'mask'. */
  action?: Action;
  mask?: string;
  maxDepth?: number;
  maxArrayLength?: number;
  /**
   * Non-plain objects (class instances, Map, Buffer...) are kept by reference and not inspected.
   * Add adapters (e.g. errorAdapter) to convert specific types to plain data first.
   */
  adapters?: readonly Adapter[];
}

export const DEFAULT_SENSITIVE_KEYS: readonly string[] = [
  'password', 'passwd', 'pwd', 'pass', 'secret', 'clientsecret', 'token', 'accesstoken', 'refreshtoken', 'idtoken', 'authtoken',
  'apikey', 'xapikey', 'apisecret', 'authorization', 'proxyauthorization', 'cookie', 'setcookie', 'session', 'sessionid', 'privatekey',
  'creditcard', 'cardnumber', 'cvv', 'cvc', 'pin', 'ssn', 'otp', 'mfacode', 'connectionstring', 'dsn',
];

export const DEFAULT_VALUE_RULES: readonly ValueRule[] = [
  { id: 'bearer', pattern: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, replacement: '$1 [REDACTED]' },
  { id: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g },
  { id: 'url-credentials', pattern: /(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)[^\s/@]+@/gi, replacement: '$1[REDACTED]@' },
];

export const CIRCULAR = '[Circular]';
export const MAX_DEPTH = '[MaxDepth]';

export const normalizeKey = (k: string) => k.toLowerCase().replace(/[_\-.\s]/g, '');

type Seg = string | number;
type Matcher = { test: (path: readonly Seg[], key: Seg | undefined) => boolean; action: Action; id: string };

function compilePath(p: string): (path: readonly Seg[]) => boolean {
  const pat = p.replace(/\[\]/g, '.[]').split('.').filter(Boolean);
  const m = (pi: number, si: number, path: readonly Seg[]): boolean => {
    if (pi === pat.length) return si === path.length;
    const t = pat[pi] as string;
    if (t === '**') {
      for (let k = si; k <= path.length; k++) if (m(pi + 1, k, path)) return true;
      return false;
    }
    if (si >= path.length) return false;
    const s = path[si] as Seg;
    const ok = t === '[]' ? typeof s === 'number' : t === '*' ? typeof s === 'string' : typeof s === 'string' && s === t;
    return ok && m(pi + 1, si + 1, path);
  };
  return (path) => m(0, 0, path);
}

function keyMatcher(keys: readonly (string | RegExp)[], action: Action, id: string): Matcher {
  const names = new Set(keys.filter((k): k is string => typeof k === 'string').map(normalizeKey));
  const res = keys.filter((k): k is RegExp => k instanceof RegExp).map((r) => new RegExp(r.source, r.flags.replace('g', '')));
  return { id, action, test: (_p, key) => typeof key === 'string' && (names.has(normalizeKey(key)) || res.some((r) => r.test(key))) };
}

function applyAction(action: Action, value: unknown, ctx: RedactContext, mask: string): { remove: true } | { value: unknown } {
  if (action === 'remove') return { remove: true };
  if (action === 'mask') return { value: mask };
  if (typeof action === 'function') return { value: action(value, ctx) };
  const data = typeof value === 'string' ? value : JSON.stringify(value) ?? String(value);
  const digest = createHmac('sha256', action.hash.secret).update(data).digest('hex');
  return { value: `hmac:${digest.slice(0, action.hash.length ?? 16)}` };
}

const isPlain = (v: object) => {
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

export type Redactor = <T>(record: T) => T;

/** Create a deterministic redactor. The returned function never mutates its input. */
export function createRedactor(policy: RedactionPolicy = {}): Redactor {
  const action = policy.action ?? 'mask';
  if (typeof action === 'object' && !(action.hash?.secret && action.hash.secret.length > 0)) throw new TypeError('hash action requires a non-empty secret');
  const mask = policy.mask ?? '[REDACTED]';
  const maxDepth = policy.maxDepth ?? 10;
  const maxArray = policy.maxArrayLength ?? 1000;
  const defaults = policy.defaults !== false;
  const matchers: Matcher[] = [];
  for (const r of policy.rules ?? []) {
    const a = r.action ?? action;
    if ('keys' in r) matchers.push(keyMatcher(r.keys, a, 'key'));
    else {
      const ps = r.paths.map(compilePath);
      matchers.push({ id: 'path', action: a, test: (p) => ps.some((f) => f(p)) });
    }
  }
  if (policy.paths?.length) {
    const ps = policy.paths.map(compilePath);
    matchers.push({ id: 'path', action, test: (p) => ps.some((f) => f(p)) });
  }
  const keys = [...(defaults ? DEFAULT_SENSITIVE_KEYS : []), ...(policy.keys ?? [])];
  if (keys.length) matchers.push(keyMatcher(keys, action, 'key'));
  const values = [...(defaults ? DEFAULT_VALUE_RULES : []), ...(policy.values ?? [])].map((v) => ({ ...v, pattern: new RegExp(v.pattern.source, v.pattern.flags.includes('g') ? v.pattern.flags : v.pattern.flags + 'g') }));
  const adapters = policy.adapters ?? [];

  const scrubString = (s: string) => values.reduce((acc, v) => acc.replace(v.pattern, v.replacement ?? mask), s);

  const walk = (value: unknown, path: Seg[], stack: object[]): unknown => {
    if (typeof value === 'string') return scrubString(value);
    if (typeof value !== 'object' || value === null) return value;
    let obj: object = value;
    const adapter = adapters.find((a) => a.test(obj));
    if (adapter) {
      const plain = adapter.toPlain(obj);
      if (typeof plain !== 'object' || plain === null) return walk(plain, path, stack);
      obj = plain;
    } else if (!Array.isArray(obj) && !isPlain(obj)) return obj;
    if (stack.includes(value as object) || stack.includes(obj)) return CIRCULAR;
    if (stack.length >= maxDepth) return MAX_DEPTH;
    stack.push(value as object);
    try {
      if (Array.isArray(obj)) {
        const out: unknown[] = [];
        const n = Math.min(obj.length, maxArray);
        for (let i = 0; i < n; i++) {
          path.push(i);
          const r = visit(obj[i], path, i, stack);
          out.push('remove' in r ? mask : r.value);
          path.pop();
        }
        if (obj.length > maxArray) out.push(`[${obj.length - maxArray} more items]`);
        return out;
      }
      const out: Record<string | symbol, unknown> = Object.getPrototypeOf(obj) === null ? Object.create(null) : {};
      for (const k of Object.keys(obj)) {
        path.push(k);
        const r = visit((obj as Record<string, unknown>)[k], path, k, stack);
        if (!('remove' in r)) Object.defineProperty(out, k, { value: r.value, enumerable: true, writable: true, configurable: true });
        path.pop();
      }
      for (const s of Object.getOwnPropertySymbols(obj)) {
        const d = Object.getOwnPropertyDescriptor(obj, s);
        if (d?.enumerable) out[s] = (obj as Record<symbol, unknown>)[s];
      }
      return out;
    } finally {
      stack.pop();
    }
  };

  const visit = (value: unknown, path: Seg[], key: Seg | undefined, stack: object[]): { remove: true } | { value: unknown } => {
    for (const m of matchers) {
      if (m.test(path, key)) return applyAction(m.action, value, { path: [...path], key, rule: m.id }, mask);
    }
    return { value: walk(value, path, stack) };
  };

  return <T>(record: T): T => {
    const r = visit(record, [], undefined, []);
    return ('remove' in r ? mask : r.value) as T;
  };
}

/** Converts Error instances (including `cause`) to plain objects so their fields can be redacted. */
export const errorAdapter: Adapter = {
  test: (v) => v instanceof Error,
  toPlain: (v) => {
    const e = v as Error & { code?: unknown; cause?: unknown };
    return { name: e.name, message: e.message, ...(e.code !== undefined ? { code: e.code } : {}), ...(e.stack ? { stack: e.stack } : {}), ...(e.cause !== undefined ? { cause: e.cause } : {}), ...Object.fromEntries(Object.entries(e)) };
  },
};
