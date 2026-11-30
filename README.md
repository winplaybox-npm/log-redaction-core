# log-redaction-core

[![CI](https://github.com/winplaybox-npm/log-redaction-core/actions/workflows/ci.yml/badge.svg)](https://github.com/winplaybox-npm/log-redaction-core/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/log-redaction-core.svg)](https://www.npmjs.com/package/log-redaction-core)

Structured log redaction engine. It removes or masks sensitive fields before logs reach sinks or observability platforms. Rules can match key names, paths or string values, or use your own redactors. It is deterministic, never mutates input, and is safe with cycles and very deep nesting. It has no dependencies and works with any logger.

## Install

```sh
npm install log-redaction-core
```

## Usage

```ts
import { createRedactor } from 'log-redaction-core';

const redact = createRedactor({
  keys: ['iban', /^x-internal-/i],                  // extra key names (case/separator-insensitive) or RegExps
  paths: ['user.email', 'headers.*', 'orders[].card.number', '**.ssn'],
  rules: [{ paths: ['card'], action: (v) => `****${String(v).slice(-4)}` }],
});

logger.info(redact({ user: { email: 'a@example.com', password: 'hunter2' }, headers: { cookie: 'x' } }));
// { user: { email: '[REDACTED]', password: '[REDACTED]' }, headers: { cookie: '[REDACTED]' } }
```

### Defaults

When `defaults` is not `false`:

- **Keys** are compared after lower-casing and removing `_ - .` and spaces, so `API_KEY`, `api-key` and `ApiKey` all match. Default keys: password, passwd, pwd, pass, secret, client_secret, token, access/refresh/id/auth token, api key, x-api-key, api_secret, authorization, proxy-authorization, cookie, set-cookie, session(id), private_key, credit_card, card_number, cvv/cvc, pin, ssn, otp, mfa_code, connection_string, dsn.
- **Values**: `Bearer`/`Basic` credentials, JWTs and `scheme://user:password@` URLs are masked inside any string.
- Keys must match exactly after normalization. `passwordHint`, `tokenizer` and `tokens` are not redacted, which keeps false positives down. Add a RegExp key if you want substring matching.

### Actions

| Action | Effect |
| --- | --- |
| `'mask'` (default) | value replaced by `mask` (default `[REDACTED]`) |
| `'remove'` | property dropped (array items are masked to keep positions) |
| `{ hash: { secret, length? } }` | `hmac:<hex>` HMAC-SHA256, explicit opt-in |
| `(value, ctx) => unknown` | custom redactor with `{ path, key, rule }` |

**Hashing caveat:** hashes let you correlate equal values, so they are pseudonymization, not anonymization. Low-entropy values such as emails, phone numbers and IDs can be brute-forced if the secret leaks. Keep the secret out of logs and rotate it.

### Safety limits

- Input is never mutated; a new structure is returned.
- Cycles become `[Circular]`; nesting deeper than `maxDepth` (default 10) becomes `[MaxDepth]`; arrays longer than `maxArrayLength` (default 1000) are truncated.
- Class instances, `Map`, `Set`, `Buffer` and similar objects are **not inspected**. They are kept by reference, but a sensitive key that holds one is still masked. Opt in per type with adapters, e.g. `adapters: [errorAdapter]` to redact `Error` messages, causes and custom fields.
- Symbol keys (e.g. winston's `LEVEL`/`MESSAGE`) are preserved; `__proto__` keys are copied safely without pollution.

## Logger integrations

Example adapters in `log-redaction-core/adapters` use structural types only, so no logger is a dependency.

```ts
import pino from 'pino';
import winston from 'winston';
import { pinoLogFormatter, winstonTransform, wrapLogger } from 'log-redaction-core/adapters';

const p = pino({ formatters: { log: pinoLogFormatter(redact) } });
const w = winston.createLogger({ format: winston.format.combine(winston.format(winstonTransform(redact))(), winston.format.json()) });
const c = wrapLogger(console, redact); // redacts every argument of info/warn/error/debug/log
```

## Privacy limitations

Redaction is **defense in depth**. It cannot detect every secret or piece of personal data: free-text messages, unusual field names, encoded or split values and data inside non-adapted objects can still get through. Log less in the first place, review your policies with tests, restrict who can access log storage, and set retention limits. Redacting logs does not by itself make a system compliant with GDPR, HIPAA, PCI DSS or similar rules.

## License

MIT
