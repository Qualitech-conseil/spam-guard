# @qualitech/spam-guard

One anti-signup-fraud shield for the whole fleet. A single source of truth so we
stop copy-pasting (and drifting) a spam guard into every backend.

Signals: curated disposable-email hard-block + community list (captcha tier),
IP blacklist + /24 ranges, honeypot, Gmail dot-stuffing / auto-generated,
suspicious user-agent, per-IP rate-limit, optional AbuseIPDB + hCaptcha.
Scoring 0-100 → `allow | captcha | flag | block`. **Fail-open by design.**

## Install (git dependency — no npm registry, nothing secret)

```jsonc
// package.json
"dependencies": {
  "@qualitech/spam-guard": "github:Qualitech-conseil/spam-guard#v1.0.0"
}
```
`dist/` is committed and there is **no `prepare` script**, so `npm ci --omit=dev`
in a Docker build works with no TypeScript and no build step on the consumer.

## Express usage

```ts
import { spamGuard, configure, getSpamCheck } from '@qualitech/spam-guard';

configure({
  allowedDomains: ['monclient.fr'],   // never flagged
  infraIps: ['92.222.203.239'],       // public LB IP — never blacklisted
  logger,                             // your winston/pino
});

router.post('/register', spamGuard({ logger }), registerHandler);

// in the handler, for the 'flag' action:
const check = getSpamCheck(req); // SpamCheckResult | undefined
```

### ⚠️ REQUIRED: correct client IP behind the LB
Behind HAProxy, `req.ip` is the LB unless you set trust-proxy. The IP signals
(blacklist, rate-limit) are otherwise inert. Set **exactly one hop**:

```ts
app.set('trust proxy', 1);
```
and ensure HAProxy **overwrites** `X-Forwarded-For` (not append), so a client
cannot spoof it. The core already **refuses to blacklist/rate-limit** any
private/mesh/loopback/allowlisted IP, so a misconfigured proxy degrades to
"no IP signal" — never to banning the LB (the 2026-07-12 auto-DoS).

## Next.js / client forms

```ts
import { runFormSpamChecks } from '@qualitech/spam-guard';
const { isSpam } = runFormSpamChecks({ honeypot, formLoadedAt, email });
// on isSpam: show a FAKE success, never reveal the reason.
```

## Config knobs (`configure(partial)`)
`allowedDomains`, `infraIps`, `maxRegistrationsPerIp` (3), `registrationWindowMs`
(1h), `gmailMaxDots` (4), `abuseIpdbTimeoutMs` (2500), `logger`.

Env: `ABUSEIPDB_API_KEY` (optional reputation), `HCAPTCHA_SECRET` (optional captcha).

## Known follow-ups (deferred, YAGNI until needed)
- Server-authoritative HMAC time token (harden the `_t` time-trap).
- Redis-backed rate-limit (current Map is per-process = defense in depth only).

## Publishing a new version
Bump `version`, `npm run build`, commit `dist/`, tag `vX.Y.Z`, push. Consumers
bump the `#vX.Y.Z` ref. A `disposable-email-domains` bump = a security review.
