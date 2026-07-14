// ============================================================================
// SPAM GUARD — Express middleware wrapper
// Blocks bots before they reach the register handler. Fail-OPEN by design:
// any INTERNAL error lets the request through (never lock out real users).
// ============================================================================

import type { Request, Response, NextFunction } from 'express';
import { checkRegistrationSpam, SpamCheckResult, MIN_SUBMIT_DELAY_MS } from './core';

const HCAPTCHA_TIMEOUT_MS = 3000;

export interface SpamGuardMiddlewareOptions {
  /**
   * How to read the *real* client IP. Behind HAProxy/nginx `req.ip` is the
   * proxy IP unless the app sets `app.set('trust proxy', 1)` (exactly 1 hop =
   * the LB). If you cannot enable trust-proxy globally, override here. The core
   * already refuses to blacklist/rate-limit infra/private IPs, so a
   * misconfigured proxy degrades to "no IP signal", never to banning the LB.
   */
  getIp?: (req: Request) => string | undefined;
  logger?: { warn: (msg: string, meta?: unknown) => void };
}

async function verifyHCaptcha(token: string): Promise<boolean> {
  const secret = process.env.HCAPTCHA_SECRET;
  if (!secret) return true; // not configured → don't block
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), HCAPTCHA_TIMEOUT_MS);
  try {
    const res = await fetch('https://api.hcaptcha.com/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret, response: token }),
      signal: ctrl.signal,
    });
    const data = (await res.json()) as { success: boolean };
    return data.success === true;
  } catch {
    return true; // verification service down/slow → don't block legit users
  } finally {
    clearTimeout(timer);
  }
}

const asString = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);

export function spamGuard(options: SpamGuardMiddlewareOptions = {}) {
  const getIp = options.getIp ?? ((req: Request) => req.ip);
  const log = options.logger?.warn ?? ((m: string, meta?: unknown) => console.warn(`[spam-guard] ${m}`, meta ?? ''));

  return async function spamGuardMiddleware(req: Request, res: Response, next: NextFunction) {
    // Validate at the trust boundary FIRST (outside the fail-open try): a
    // malformed body must not throw into the catch and silently bypass.
    const body = (req.body ?? {}) as Record<string, unknown>;
    const email = asString(body.email);
    const honeypot = asString(body._website);
    const t = asString(body._t) ?? (typeof body._t === 'number' ? String(body._t) : undefined);
    if (!email) return next(); // let Zod handle missing/invalid email

    try {
      // Time-trap: reject only a genuinely TOO-FAST submit. A future/invalid
      // `_t` (client clock skew) is ignored, not punished. Absence = no signal
      // (defense in depth; the real lines are IP + disposable + captcha).
      if (t) {
        const rendered = new Date(t).getTime();
        if (!isNaN(rendered)) {
          const delta = Date.now() - rendered;
          if (delta >= 0 && delta < MIN_SUBMIT_DELAY_MS) {
            return res.status(429).json({ error: { message: 'Too many attempts, please try again later' } });
          }
        }
      }

      const ip = getIp(req);
      const userAgent = req.get('user-agent');
      const result: SpamCheckResult = await checkRegistrationSpam({ email, ipAddress: ip, userAgent, honeypot });

      if (result.action === 'block') {
        log('Spam registration blocked', { email, ip, score: result.score, reasons: result.reasons });
        return res.status(429).json({ error: { message: 'Too many attempts, please try again later' } });
      }

      if (result.action === 'captcha') {
        const token = asString(body._captcha);
        if (!token) {
          return res.status(400).json({ error: { message: 'Captcha required', code: 'CAPTCHA_REQUIRED' } });
        }
        if (!(await verifyHCaptcha(token))) {
          log('Captcha failed', { email, ip });
          return res.status(400).json({ error: { message: 'Captcha verification failed', code: 'CAPTCHA_FAILED' } });
        }
      }

      (req as unknown as { spamCheck?: SpamCheckResult }).spamCheck = result;
      next();
    } catch (err) {
      // FAIL-OPEN on internal error only — but log it: a spike here = a bypass
      // probe (OWASP A09). Input was already type-validated above.
      log('spam-guard internal error (failing open)', { err: (err as Error)?.message });
      next();
    }
  };
}

/** Typed accessor for the downstream handler (avoids re-inventing the cast). */
export function getSpamCheck(req: unknown): SpamCheckResult | undefined {
  return (req as { spamCheck?: SpamCheckResult }).spamCheck;
}
