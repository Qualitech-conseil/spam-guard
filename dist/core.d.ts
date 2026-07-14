export declare const SCORE: {
    readonly HONEYPOT: 100;
    readonly IP_BLACKLIST: 100;
    readonly DISPOSABLE_HARD: 80;
    readonly DISPOSABLE_COMMUNITY: 45;
    readonly GMAIL_DOT_STUFFING: 40;
    readonly GMAIL_AUTOGEN: 30;
    readonly SUSPICIOUS_UA: 50;
    readonly MISSING_UA: 30;
    readonly RATE_LIMIT: 60;
    readonly TOO_FAST_AFTER_PREV: 40;
    readonly EMAIL_NOISE: 20;
};
export declare const THRESHOLD: {
    readonly BLOCK: 80;
    readonly FLAG: 50;
    readonly CAPTCHA: 30;
    readonly SPAM: 40;
};
export declare const MIN_SUBMIT_DELAY_MS = 3000;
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
    logger: {
        warn: (msg: string, meta?: unknown) => void;
        debug: (msg: string, meta?: unknown) => void;
    };
}
export declare function configure(partial: Partial<SpamGuardConfig>): void;
export interface SpamCheckResult {
    isSpam: boolean;
    reasons: string[];
    score: number;
    action: 'allow' | 'block' | 'flag' | 'captcha';
}
/** Hard-block tier only (curated providers). Used by form helpers too. */
export declare function isHardDisposable(email: string): boolean;
/** Any disposable (curated OR community list). */
export declare function isDisposableEmail(email: string): boolean;
export declare function checkRegistrationSpam(input: {
    email: string;
    ipAddress?: string;
    userAgent?: string;
    honeypot?: string;
}): Promise<SpamCheckResult>;
export declare function trackRegistration(ipAddress: string): void;
export declare function blacklistIp(ip: string): void;
export declare function unblacklistIp(ip: string): void;
export declare function getBlacklistedIps(): string[];
export declare function checkIpReputation(ip: string): Promise<{
    abuseScore: number;
    isWhitelisted: boolean;
} | null>;
/** Counts currently loaded (hard curated + community list). */
export declare function disposableDomainCount(): {
    hard: number;
    community: number;
};
