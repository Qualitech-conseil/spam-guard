export interface FormSpamCheckParams {
    honeypot: string;
    formLoadedAt: number;
    email: string;
}
export interface FormSpamCheckResult {
    isSpam: boolean;
    reason?: 'honeypot' | 'too_fast' | 'disposable_email' | 'gmail_dot_stuffed';
}
/** Minimal HTML entity escaping (belt-and-suspenders against stored XSS). */
export declare function escapeHtml(str: string): string;
/**
 * Run synchronous form spam checks. Caller should NOT reveal the reason to the
 * user (show a fake success instead).
 */
export declare function runFormSpamChecks({ honeypot, formLoadedAt, email }: FormSpamCheckParams): FormSpamCheckResult;
