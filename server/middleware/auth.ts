import type { NextFunction, Response } from 'express';
import { verifySessionToken, type AuthedRequest } from '../authRoutes.ts';

export function createRequireWorkspaceAuth(hmacSecret: string) {
  return function requireWorkspaceAuth(
    req: AuthedRequest,
    res: Response,
    next: NextFunction
  ): void {
    const claims = verifySessionToken(hmacSecret, req.headers.authorization);
    if (!claims) {
      res.status(401).json({ error: 'Authentication required. Please sign in.' });
      return;
    }
    req.authUid = claims.uid;
    next();
  };
}
