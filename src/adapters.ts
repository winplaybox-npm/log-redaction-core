import type { Redactor } from './index.js';

/** Example integrations. They only use structural types, so no logger is a dependency. */

/** pino: `pino({ formatters: { log: pinoLogFormatter(redact) } })`. */
export const pinoLogFormatter = (redact: Redactor) => (object: Record<string, unknown>) => redact(object);

/**
 * winston: `winston.format(winstonTransform(redact))()`. Symbol keys (LEVEL, MESSAGE, SPLAT) are preserved.
 * Place it before `format.json()` / `format.printf()`.
 */
export const winstonTransform = (redact: Redactor) => (info: Record<string | symbol, unknown>) => redact(info);

/** Wrap any `{ info, warn, error, debug, log }` style logger; each object argument is redacted. */
export function wrapLogger<L extends object>(logger: L, redact: Redactor): L {
  return new Proxy(logger, {
    get(target, prop, receiver) {
      const fn = Reflect.get(target, prop, receiver) as unknown;
      if (typeof fn !== 'function' || !['trace', 'debug', 'info', 'warn', 'error', 'fatal', 'log'].includes(String(prop))) return fn;
      return (...args: unknown[]) => (fn as (...a: unknown[]) => unknown).apply(target, args.map((a) => redact(a)));
    },
  });
}
