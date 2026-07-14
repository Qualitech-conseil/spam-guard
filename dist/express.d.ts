import type { Request, Response, NextFunction } from 'express';
import { SpamCheckResult } from './core';
export interface SpamGuardMiddlewareOptions {
    /**
     * How to read the *real* client IP. Behind HAProxy/nginx `req.ip` is the
     * proxy IP unless the app sets `app.set('trust proxy', 1)` (exactly 1 hop =
     * the LB). If you cannot enable trust-proxy globally, override here. The core
     * already refuses to blacklist/rate-limit infra/private IPs, so a
     * misconfigured proxy degrades to "no IP signal", never to banning the LB.
     */
    getIp?: (req: Request) => string | undefined;
    logger?: {
        warn: (msg: string, meta?: unknown) => void;
    };
}
export declare function spamGuard(options?: SpamGuardMiddlewareOptions): (req: Request, res: Response, next: NextFunction) => Promise<void | Response<any, Record<string, any>>>;
/** Typed accessor for the downstream handler (avoids re-inventing the cast). */
export declare function getSpamCheck(req: unknown): SpamCheckResult | undefined;
