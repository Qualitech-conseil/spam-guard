// ============================================================================
// SPAM GUARD — synchronous form helpers (Next.js / client-side forms)
// Same disposable list + thresholds as the backend core → one shield, no drift.
// ============================================================================

import { isDisposableEmail, MIN_SUBMIT_DELAY_MS } from './core';

const GMAIL_MAX_DOTS = 4; // kept in sync with core CONFIG.gmailMaxDots default

export interface FormSpamCheckParams {
  honeypot: string;
  formLoadedAt: number;
  email: string;
}
export interface FormSpamCheckResult {
  isSpam: boolean;
  reason?: 'honeypot' | 'too_fast' | 'disposable_email' | 'gmail_dot_stuffed';
}

function isGmailDotStuffed(email: string): boolean {
  const [local, domain] = email.split('@');
  if (!local || !domain) return false;
  const d = domain.toLowerCase().trim();
  if (d !== 'gmail.com' && d !== 'googlemail.com') return false;
  return (local.match(/\./g) || []).length >= GMAIL_MAX_DOTS;
}

/** Minimal HTML entity escaping (belt-and-suspenders against stored XSS). */
export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

/**
 * Run synchronous form spam checks. Caller should NOT reveal the reason to the
 * user (show a fake success instead).
 */
export function runFormSpamChecks({ honeypot, formLoadedAt, email }: FormSpamCheckParams): FormSpamCheckResult {
  if (honeypot.trim().length > 0) return { isSpam: true, reason: 'honeypot' };
  if (Date.now() - formLoadedAt < MIN_SUBMIT_DELAY_MS) return { isSpam: true, reason: 'too_fast' };
  if (isDisposableEmail(email)) return { isSpam: true, reason: 'disposable_email' };
  if (isGmailDotStuffed(email)) return { isSpam: true, reason: 'gmail_dot_stuffed' };
  return { isSpam: false };
}
