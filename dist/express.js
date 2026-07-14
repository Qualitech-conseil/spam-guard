"use strict";
// ============================================================================
// SPAM GUARD — Express middleware wrapper
// Blocks bots before they reach the register handler. Fail-OPEN by design:
// any INTERNAL error lets the request through (never lock out real users).
// ============================================================================
Object.defineProperty(exports, "__esModule", { value: true });
exports.spamGuard = spamGuard;
exports.getSpamCheck = getSpamCheck;
const core_1 = require("./core");
const HCAPTCHA_TIMEOUT_MS = 3000;
async function verifyHCaptcha(token) {
    const secret = process.env.HCAPTCHA_SECRET;
    if (!secret)
        return true; // not configured → don't block
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), HCAPTCHA_TIMEOUT_MS);
    try {
        const res = await fetch('https://api.hcaptcha.com/siteverify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ secret, response: token }),
            signal: ctrl.signal,
        });
        const data = (await res.json());
        return data.success === true;
    }
    catch {
        return true; // verification service down/slow → don't block legit users
    }
    finally {
        clearTimeout(timer);
    }
}
const asString = (v) => (typeof v === 'string' ? v : undefined);
function spamGuard(options = {}) {
    const getIp = options.getIp ?? ((req) => req.ip);
    const log = options.logger?.warn ?? ((m, meta) => console.warn(`[spam-guard] ${m}`, meta ?? ''));
    return async function spamGuardMiddleware(req, res, next) {
        // Validate at the trust boundary FIRST (outside the fail-open try): a
        // malformed body must not throw into the catch and silently bypass.
        const body = (req.body ?? {});
        const email = asString(body.email);
        const honeypot = asString(body._website);
        const t = asString(body._t) ?? (typeof body._t === 'number' ? String(body._t) : undefined);
        if (!email)
            return next(); // let Zod handle missing/invalid email
        try {
            // Time-trap: reject only a genuinely TOO-FAST submit. A future/invalid
            // `_t` (client clock skew) is ignored, not punished. Absence = no signal
            // (defense in depth; the real lines are IP + disposable + captcha).
            if (t) {
                const rendered = new Date(t).getTime();
                if (!isNaN(rendered)) {
                    const delta = Date.now() - rendered;
                    if (delta >= 0 && delta < core_1.MIN_SUBMIT_DELAY_MS) {
                        return res.status(429).json({ error: { message: 'Too many attempts, please try again later' } });
                    }
                }
            }
            const ip = getIp(req);
            const userAgent = req.get('user-agent');
            const result = await (0, core_1.checkRegistrationSpam)({ email, ipAddress: ip, userAgent, honeypot });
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
            req.spamCheck = result;
            next();
        }
        catch (err) {
            // FAIL-OPEN on internal error only — but log it: a spike here = a bypass
            // probe (OWASP A09). Input was already type-validated above.
            log('spam-guard internal error (failing open)', { err: err?.message });
            next();
        }
    };
}
/** Typed accessor for the downstream handler (avoids re-inventing the cast). */
function getSpamCheck(req) {
    return req.spamCheck;
}
