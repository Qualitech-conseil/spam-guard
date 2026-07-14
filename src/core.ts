// ============================================================================
// SPAM GUARD — core detection (framework-agnostic, DB-agnostic)
// One shield for the whole fleet. No Express, no Prisma, no logger coupling.
// Wrappers (express.ts / the Next helpers) sit on top of this.
// ============================================================================

// Two-tier disposable strategy (see SCORE weights below):
//  - HARD tier  = curated high-confidence temp-mail providers → block.
//  - COMMUNITY  = the big `disposable-email-domains` list (~120k, uncurated) →
//                 captcha only, NOT a hard block. Avoids blocking a real client
//                 whose legit domain got wrongly listed upstream.
let COMMUNITY_DOMAINS: string[] = [];
try {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  COMMUNITY_DOMAINS = require('disposable-email-domains') as string[];
} catch {
  COMMUNITY_DOMAINS = [];
}

// Curated hard-block set — the well-known temp-mail providers we refuse outright.
const HARD_DISPOSABLE = new Set<string>([
  'yopmail.com', 'yopmail.fr', 'yopmail.net', 'jetable.org', 'jetable.fr.nf',
  'mailinator.com', 'mailinator.net', 'guerrillamail.com', 'guerrillamail.net',
  'guerrillamail.org', 'guerrillamail.biz', 'guerrillamail.de', 'guerrillamail.info',
  'guerrillamailblock.com', 'sharklasers.com', 'grr.la', 'spam4.me', 'pokemail.net',
  '10minutemail.com', '10minutemail.net', '10minemail.com', 'temp-mail.org',
  'temp-mail.io', 'tempmail.com', 'tempmailo.com', 'tempail.com', 'trashmail.com',
  'trashmail.net', 'trashmail.me', 'maildrop.cc', 'mailnesia.com', 'getnada.com',
  'nada.email', 'mohmal.com', 'emailondeck.com', 'throwawaymail.com', 'dispostable.com',
  'fakeinbox.com', 'tempinbox.com', 'mytemp.email', 'moakt.com', 'moakt.ws',
  'mailsac.com', 'inboxkitten.com', 'discard.email', 'harakirimail.com',
  '1secmail.com', '1secmail.net', '1secmail.org', 'esiix.com', 'wwjmp.com',
  'spamgourmet.com', 'mailcatch.com', 'burnermail.io', 'tempr.email',
]);

const COMMUNITY_DISPOSABLE = new Set<string>(COMMUNITY_DOMAINS.map((d) => d.toLowerCase()));

// ─── SCORE weights (single source of truth, exported for forms) ──────
export const SCORE = {
  HONEYPOT: 100,
  IP_BLACKLIST: 100,
  DISPOSABLE_HARD: 80,     // curated provider → block
  DISPOSABLE_COMMUNITY: 45, // long-tail list → captcha, not a wall
  GMAIL_DOT_STUFFING: 40,
  GMAIL_AUTOGEN: 30,
  SUSPICIOUS_UA: 50,
  MISSING_UA: 30,
  RATE_LIMIT: 60,
  TOO_FAST_AFTER_PREV: 40,
  EMAIL_NOISE: 20,
} as const;

export const THRESHOLD = { BLOCK: 80, FLAG: 50, CAPTCHA: 30, SPAM: 40 } as const;
export const MIN_SUBMIT_DELAY_MS = 3000;

// ─── IP blacklists (curated known offenders + /24 ranges) ────────────
const IP_BLACKLIST = new Set<string>([
  '192.108.48.150', '45.148.10.174', '45.148.10.162',
  '185.224.128.17', '185.224.128.18', '193.32.162.174', '193.32.162.159',
  '80.82.77.33', '80.82.77.139', '71.6.135.131', '71.6.146.185', '71.6.146.186',
  '162.142.125.0', '167.94.138.0', '198.235.24.0', '89.248.167.131',
  '89.248.165.0', '94.102.49.193', '112.85.42.0', '116.31.116.0', '103.251.167.0',
]);

const IP_RANGE_BLACKLIST = new Set<string>([
  '45.148.10', '185.224.128', '193.32.162', '162.142.125',
  '167.94.138', '89.248.167', '89.248.165',
]);

// Extra infra IPs the consumer knows are its own (public LB IPs, etc.).
// Private/loopback/mesh ranges are ALWAYS treated as infra (see isInfraIp).
const INFRA_ALLOWLIST = new Set<string>();

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** Strip IPv4-mapped IPv6 prefix so `::ffff:45.148.10.5` matches IPv4 rules. */
function normalizeIp(ip: string): string {
  return ip.replace(/^::ffff:/i, '');
}

/**
 * True when the IP is our own infrastructure (loopback, private RFC1918, mesh,
 * or explicitly allowlisted). We must NEVER blacklist or rate-limit these:
 * behind a misconfigured proxy `req.ip` can be the LB/docker gateway, and
 * banning it would cut signups for the whole fleet (the 2026-07-12 auto-DoS).
 */
function isInfraIp(ip: string): boolean {
  const n = normalizeIp(ip);
  if (n === '127.0.0.1' || n === '::1' || n === 'localhost') return true;
  if (INFRA_ALLOWLIST.has(n)) return true;
  const m = IPV4_RE.exec(n);
  if (!m) {
    // IPv6: treat unique-local (fc00::/7) as infra; otherwise not.
    return /^f[cd]/i.test(n);
  }
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 10) return true;                       // 10.0.0.0/8 (incl. mesh 10.0.0.0/24)
  if (a === 192 && b === 168) return true;         // 192.168.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  return false;
}

function isIpInRangeBlacklist(ip: string): boolean {
  const n = normalizeIp(ip);
  if (!IPV4_RE.test(n)) return false; // ranges are IPv4-only; don't mis-split IPv6
  const prefix = n.split('.').slice(0, 3).join('.');
  return IP_RANGE_BLACKLIST.has(prefix);
}

// ─── Config (overridable via configure()) ────────────────────────────
export interface SpamGuardConfig {
  maxRegistrationsPerIp: number;
  registrationWindowMs: number;
  gmailMaxDots: number;
  minTimeBetweenRegistrations: number;
  abuseIpdbTimeoutMs: number;
  /** Domains that must always pass (known legit client domains). */
  allowedDomains: string[];
  /** Extra infra IPs (public LB IPs) to never blacklist/rate-limit. */
  infraIps: string[];
  logger: { warn: (msg: string, meta?: unknown) => void; debug: (msg: string, meta?: unknown) => void };
}

const CONFIG: SpamGuardConfig = {
  maxRegistrationsPerIp: 3,
  registrationWindowMs: 60 * 60 * 1000,
  gmailMaxDots: 4,
  minTimeBetweenRegistrations: 30_000,
  abuseIpdbTimeoutMs: 2500,
  allowedDomains: [],
  infraIps: [],
  logger: {
    warn: (m, meta) => console.warn(`[spam-guard] ${m}`, meta ?? ''),
    debug: () => {},
  },
};

const ALLOWED_DOMAINS = new Set<string>();

export function configure(partial: Partial<SpamGuardConfig>): void {
  Object.assign(CONFIG, partial);
  if (partial.allowedDomains) {
    ALLOWED_DOMAINS.clear();
    partial.allowedDomains.forEach((d) => ALLOWED_DOMAINS.add(d.toLowerCase()));
  }
  if (partial.infraIps) partial.infraIps.forEach((ip) => INFRA_ALLOWLIST.add(normalizeIp(ip)));
}

const SUSPICIOUS_AGENTS = [
  /python-requests/i, /curl\//i, /wget\//i, /scrapy/i, /phantomjs/i,
  /headlesschrome/i, /bot\b/i, /spider/i, /crawl/i,
];

// ─── In-memory per-IP registration tracker ───────────────────────────
// NOTE: per-process. Behind multiple replicas each process keeps its own
// counter — defense in depth, NOT the only line (pair with an upstream/Redis
// limiter for a hard guarantee). Documented for the security review.
const recentRegistrations = new Map<string, number[]>();

function cleanupOldEntries(): void {
  const cutoff = Date.now() - CONFIG.registrationWindowMs;
  for (const [ip, ts] of recentRegistrations.entries()) {
    const kept = ts.filter((t) => t > cutoff);
    if (kept.length === 0) recentRegistrations.delete(ip);
    else recentRegistrations.set(ip, kept);
  }
}
const cleanupTimer = setInterval(cleanupOldEntries, 10 * 60 * 1000);
if (typeof cleanupTimer.unref === 'function') cleanupTimer.unref(); // don't hold the event loop open

// ─── Result ──────────────────────────────────────────────────────────
export interface SpamCheckResult {
  isSpam: boolean;
  reasons: string[];
  score: number; // 0-100
  action: 'allow' | 'block' | 'flag' | 'captcha';
}

/** Hard-block tier only (curated providers). Used by form helpers too. */
export function isHardDisposable(email: string): boolean {
  const domain = email.split('@')[1]?.toLowerCase().trim();
  return !!domain && HARD_DISPOSABLE.has(domain);
}

/** Any disposable (curated OR community list). */
export function isDisposableEmail(email: string): boolean {
  const domain = email.split('@')[1]?.toLowerCase().trim();
  if (!domain) return false;
  return HARD_DISPOSABLE.has(domain) || COMMUNITY_DISPOSABLE.has(domain);
}

// ─── Main detection ──────────────────────────────────────────────────
export async function checkRegistrationSpam(input: {
  email: string;
  ipAddress?: string;
  userAgent?: string;
  honeypot?: string;
}): Promise<SpamCheckResult> {
  const reasons: string[] = [];
  let score = 0;

  const email = typeof input.email === 'string' ? input.email : '';
  const emailDomain = email.split('@')[1]?.toLowerCase();

  // Allowlisted client domains always pass, whatever else.
  if (emailDomain && ALLOWED_DOMAINS.has(emailDomain)) {
    return { isSpam: false, reasons: [], score: 0, action: 'allow' };
  }

  // 1. Honeypot → instant block
  if (input.honeypot && input.honeypot.trim().length > 0) {
    return { isSpam: true, reasons: ['Honeypot field filled'], score: 100, action: 'block' };
  }

  // 2. IP blacklist → instant block (but never act on our own infra IP)
  const ip = input.ipAddress;
  const ipUsable = !!ip && !isInfraIp(ip);
  if (ipUsable) {
    const n = normalizeIp(ip!);
    if (IP_BLACKLIST.has(n) || isIpInRangeBlacklist(n)) {
      return { isSpam: true, reasons: [`IP ${n} is blacklisted`], score: 100, action: 'block' };
    }
  }

  // 3. Disposable domain — two tiers
  if (emailDomain && HARD_DISPOSABLE.has(emailDomain)) {
    reasons.push(`Disposable (hard) email domain: ${emailDomain}`);
    score += SCORE.DISPOSABLE_HARD;
  } else if (emailDomain && COMMUNITY_DISPOSABLE.has(emailDomain)) {
    reasons.push(`Disposable (community) email domain: ${emailDomain}`);
    score += SCORE.DISPOSABLE_COMMUNITY;
  }

  // 4. Gmail dot-stuffing / auto-generated
  if (emailDomain === 'gmail.com' || emailDomain === 'googlemail.com') {
    const local = email.split('@')[0];
    const dots = (local.match(/\./g) || []).length;
    if (dots >= CONFIG.gmailMaxDots) {
      reasons.push(`Gmail dot-stuffing: ${dots} dots`);
      score += SCORE.GMAIL_DOT_STUFFING;
    }
    const clean = local.replace(/\./g, '');
    if (clean.length > 15 && /\d{3,}/.test(clean)) {
      reasons.push('Gmail address looks auto-generated');
      score += SCORE.GMAIL_AUTOGEN;
    }
  }

  // 5. Suspicious / missing user-agent
  const ua = input.userAgent;
  if (ua) {
    if (SUSPICIOUS_AGENTS.some((p) => p.test(ua))) {
      reasons.push(`Suspicious user-agent: ${ua.substring(0, 80)}`);
      score += SCORE.SUSPICIOUS_UA;
    }
  } else {
    reasons.push('Missing user-agent header');
    score += SCORE.MISSING_UA;
  }

  // 6. Per-IP rate limiting (only on a usable, non-infra IP)
  if (ipUsable) {
    const key = normalizeIp(ip!);
    const now = Date.now();
    const cutoff = now - CONFIG.registrationWindowMs;
    const ts = recentRegistrations.get(key) || [];
    const recent = ts.filter((t) => t > cutoff).length;
    if (recent >= CONFIG.maxRegistrationsPerIp) {
      reasons.push(`Too many registrations from IP: ${recent} in last hour`);
      score += SCORE.RATE_LIMIT;
    }
    if (ts.length > 0 && now - ts[ts.length - 1] < CONFIG.minTimeBetweenRegistrations) {
      reasons.push('Registration too fast after previous one');
      score += SCORE.TOO_FAST_AFTER_PREV;
    }
  }

  // 7. Email pattern noise
  const localPart = email.split('@')[0] || '';
  const special = (localPart.match(/[^a-zA-Z0-9]/g) || []).length;
  if (special > 5) {
    reasons.push(`Excessive special characters: ${special}`);
    score += SCORE.EMAIL_NOISE;
  }

  let action: SpamCheckResult['action'] = 'allow';
  if (score >= THRESHOLD.BLOCK) action = 'block';
  else if (score >= THRESHOLD.FLAG) action = 'flag';
  else if (score >= THRESHOLD.CAPTCHA) action = 'captcha';

  return { isSpam: score >= THRESHOLD.SPAM, reasons, score, action };
}

export function trackRegistration(ipAddress: string): void {
  if (!ipAddress || isInfraIp(ipAddress)) return; // never track infra IPs
  const key = normalizeIp(ipAddress);
  const ts = recentRegistrations.get(key) || [];
  ts.push(Date.now());
  recentRegistrations.set(key, ts);
}

// ─── Runtime blocklist management ────────────────────────────────────
export function blacklistIp(ip: string): void {
  if (isInfraIp(ip)) {
    CONFIG.logger.warn(`Refused to blacklist infra IP: ${ip}`); // guard the auto-DoS
    return;
  }
  IP_BLACKLIST.add(normalizeIp(ip));
  CONFIG.logger.warn(`IP blacklisted at runtime: ${ip}`);
}
export function unblacklistIp(ip: string): void { IP_BLACKLIST.delete(normalizeIp(ip)); }
export function getBlacklistedIps(): string[] { return Array.from(IP_BLACKLIST); }

// ─── AbuseIPDB reputation (optional; needs ABUSEIPDB_API_KEY) ─────────
export async function checkIpReputation(ip: string): Promise<{ abuseScore: number; isWhitelisted: boolean } | null> {
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  if (!apiKey || isInfraIp(ip)) return null;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), CONFIG.abuseIpdbTimeoutMs);
  try {
    const res = await fetch(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(normalizeIp(ip))}&maxAgeInDays=90`,
      { headers: { Key: apiKey, Accept: 'application/json' }, signal: ctrl.signal },
    );
    if (!res.ok) return null;
    const data = (await res.json()) as { data: { abuseConfidenceScore: number; isWhitelisted: boolean } };
    const abuseScore = data.data.abuseConfidenceScore;
    const isWhitelisted = data.data.isWhitelisted;
    if (abuseScore >= 90 && !isWhitelisted) blacklistIp(ip); // blacklistIp already guards infra
    return { abuseScore, isWhitelisted };
  } catch (error) {
    CONFIG.logger.debug(`AbuseIPDB check failed for ${ip}`, { error });
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Counts currently loaded (hard curated + community list). */
export function disposableDomainCount(): { hard: number; community: number } {
  return { hard: HARD_DISPOSABLE.size, community: COMMUNITY_DISPOSABLE.size };
}
