import crypto from 'crypto';
import type { Express, NextFunction, Request, Response } from 'express';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import fs from 'fs';
import path from 'path';
import {
  createPasswordAccount,
  getProfileByEmail,
  getProfileByUid,
  toSafeProfile,
  updateProfileFields,
  upsertOAuthProfile,
  verifyPassword,
} from './profiles.ts';

interface SessionClaims {
  uid: string;
  role: 'user';
  exp: number;
  nonce: string;
}

let cachedProjectId: string | null | undefined;
let cachedAdminAuth: ReturnType<typeof getAuth> | null = null;

function loadFirebaseProjectId(): string | null {
  if (cachedProjectId !== undefined) return cachedProjectId;
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) {
      cachedProjectId = null;
      return null;
    }
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf8')) as { projectId?: string };
    if (!raw.projectId || raw.projectId === 'remixed-project-id') {
      cachedProjectId = null;
      return null;
    }
    cachedProjectId = raw.projectId;
    return cachedProjectId;
  } catch {
    return null;
  }
}

function getFirebaseAdminAuth() {
  if (cachedAdminAuth) return cachedAdminAuth;
  const projectId = loadFirebaseProjectId();
  if (!projectId) return null;
  const app = getApps().length ? getApp() : initializeApp({ projectId });
  cachedAdminAuth = getAuth(app);
  return cachedAdminAuth;
}

function signHmac(secret: string, data: string): string {
  return crypto.createHmac('sha256', secret).update(data).digest('hex');
}

function safeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

export function issueSessionToken(secret: string, uid: string): { token: string; expiresAt: string } {
  const exp = Date.now() + 24 * 60 * 60 * 1000;
  const nonce = crypto.randomBytes(12).toString('hex');
  const payload = Buffer.from(
    JSON.stringify({ uid, role: 'user', exp, nonce } satisfies SessionClaims)
  ).toString('base64url');
  const sig = signHmac(secret, `auth:${payload}`);
  return {
    token: `${payload}.${sig}`,
    expiresAt: new Date(exp).toISOString(),
  };
}

export function verifySessionToken(secret: string, authHeader: string | undefined): SessionClaims | null {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const payload = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  const expected = signHmac(secret, `auth:${payload}`);
  if (!safeEqualHex(sig, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as SessionClaims;
    if (
      parsed &&
      typeof parsed.uid === 'string' &&
      parsed.uid.length > 0 &&
      parsed.role === 'user' &&
      typeof parsed.exp === 'number' &&
      parsed.exp > Date.now()
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

export interface AuthedRequest extends Request {
  authUid?: string;
}

export function registerAuthRoutes(
  app: Express,
  secret: string,
  requireAuthMiddleware: (req: AuthedRequest, res: Response, next: NextFunction) => void
): void {
  app.use('/api/auth', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 1. Exchange verified Firebase ID Token (Google or Firebase Email/Password) for workspace session
  app.post('/api/auth/firebase-session', async (req, res) => {
    const body = (req.body || {}) as { idToken?: unknown };
    const idToken = typeof body.idToken === 'string' ? body.idToken.trim() : '';
    if (!idToken) {
      res.status(400).json({ error: 'Missing Firebase ID token.' });
      return;
    }

    const adminAuth = getFirebaseAdminAuth();
    if (!adminAuth) {
      res.status(503).json({ error: 'Firebase project is not configured.' });
      return;
    }

    const verifyWithRetry = async () => {
      try {
        return await adminAuth.verifyIdToken(idToken);
      } catch (firstErr) {
        const msg = firstErr instanceof Error ? firstErr.message.toLowerCase() : '';
        const isTransient =
          msg.includes('network') ||
          msg.includes('timeout') ||
          msg.includes('fetch') ||
          msg.includes('econnreset') ||
          msg.includes('internal');
        if (!isTransient) throw firstErr;
        await new Promise((r) => setTimeout(r, 200));
        return adminAuth.verifyIdToken(idToken);
      }
    };

    try {
      const decoded = await verifyWithRetry();
      const signInProvider = decoded.firebase?.sign_in_provider;
      const provider = signInProvider === 'password' ? 'password' : 'google';

      const record = upsertOAuthProfile({
        uid: decoded.uid,
        displayName:
          (typeof decoded.name === 'string' && decoded.name.trim()) ||
          (typeof decoded.email === 'string' ? decoded.email.split('@')[0] : 'Keystone User'),
        email: typeof decoded.email === 'string' ? decoded.email : '',
        emailVerified: Boolean(decoded.email_verified),
        provider,
        photoURL: typeof decoded.picture === 'string' ? decoded.picture : '',
      });

      const session = issueSessionToken(secret, record.uid);
      res.json({
        token: session.token,
        expiresAt: session.expiresAt,
        profile: toSafeProfile(record),
      });
    } catch (err) {
      res.status(401).json({
        error: err instanceof Error ? `Invalid Firebase token: ${err.message}` : 'Invalid Firebase token',
      });
    }
  });

  // 2. Email + Profile Password Login (works for any profile with a configured password)
  app.post('/api/auth/password-login', (req, res) => {
    const body = (req.body || {}) as { email?: unknown; password?: unknown };
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const record = getProfileByEmail(email);
    if (!record || !verifyPassword(password, record.passwordHash)) {
      res.status(401).json({ error: 'Invalid email or profile password.' });
      return;
    }

    const session = issueSessionToken(secret, record.uid);
    res.json({
      token: session.token,
      expiresAt: session.expiresAt,
      profile: toSafeProfile(record),
    });
  });

  // 6. Local Password Account Registration fallback (if Firebase Email/Password is not toggled in Console)
  app.post('/api/auth/password-register', (req, res) => {
    const body = (req.body || {}) as {
      displayName?: unknown;
      email?: unknown;
      password?: unknown;
    };
    const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (!displayName || displayName.length > 80) {
      res.status(400).json({ error: 'Display name is required (max 80 characters).' });
      return;
    }
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'A valid email address is required.' });
      return;
    }
    if (password.length < 8 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
      return;
    }

    try {
      const record = createPasswordAccount({ displayName, email, password });
      const session = issueSessionToken(secret, record.uid);
      res.status(201).json({
        token: session.token,
        expiresAt: session.expiresAt,
        profile: toSafeProfile(record),
      });
    } catch (err) {
      res.status(409).json({
        error: err instanceof Error ? err.message : 'Unable to create account.',
      });
    }
  });

  // 7. Authenticated User Profile Get & Update (Display Name, Email, Profile Password)
  app.get('/api/profile', requireAuthMiddleware, (req: AuthedRequest, res) => {
    const uid = req.authUid;
    if (!uid) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const record = getProfileByUid(uid);
    if (!record) {
      res.status(404).json({ error: 'Profile not found' });
      return;
    }
    res.json({ profile: toSafeProfile(record) });
  });

  app.patch('/api/profile', requireAuthMiddleware, (req: AuthedRequest, res) => {
    const uid = req.authUid;
    if (!uid) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const record = getProfileByUid(uid);
    if (!record) {
      res.status(404).json({ error: 'Profile not found' });
      return;
    }

    const body = (req.body || {}) as {
      displayName?: unknown;
      email?: unknown;
      emailVerified?: unknown;
      currentPassword?: unknown;
      newPassword?: unknown;
    };

    const updates: {
      displayName?: string;
      email?: string;
      emailVerified?: boolean;
      newPassword?: string;
    } = {};

    if (typeof body.displayName === 'string') {
      const trimmed = body.displayName.trim();
      if (!trimmed || trimmed.length > 80) {
        res.status(400).json({ error: 'Display name must be 1–80 characters.' });
        return;
      }
      updates.displayName = trimmed;
    }

    if (typeof body.email === 'string') {
      const trimmedEmail = body.email.trim().toLowerCase();
      if (trimmedEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
        res.status(400).json({ error: 'Invalid email format.' });
        return;
      }
      if (trimmedEmail !== record.email) {
        const collision = getProfileByEmail(trimmedEmail);
        if (collision && collision.uid !== record.uid) {
          res.status(409).json({ error: 'That email is already linked to another profile.' });
          return;
        }
        updates.email = trimmedEmail;
        updates.emailVerified = false;
      }
    }

    if (typeof body.newPassword === 'string' && body.newPassword.length > 0) {
      if (body.newPassword.length < 8 || body.newPassword.length > 128) {
        res.status(400).json({ error: 'New password must be between 8 and 128 characters.' });
        return;
      }
      if (record.passwordHash) {
        const currentPw = typeof body.currentPassword === 'string' ? body.currentPassword : '';
        if (!verifyPassword(currentPw, record.passwordHash)) {
          res.status(403).json({ error: 'Current password is incorrect.' });
          return;
        }
      }
      updates.newPassword = body.newPassword;
    }

    const updated = updateProfileFields(uid, updates);
    if (!updated) {
      res.status(404).json({ error: 'Profile not found' });
      return;
    }
    res.json({ profile: toSafeProfile(updated) });
  });
}
