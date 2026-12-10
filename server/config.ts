import crypto from 'crypto';
import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';

dotenv.config();

export const PORT = Number(process.env.PORT) || 3000;
export const IS_PROD = process.env.NODE_ENV === 'production';
export const DATA_DIR = path.resolve(process.cwd(), 'data');
const SERVER_SECRET_PATH = path.resolve(DATA_DIR, '.server-secret');

/**
 * Loads a persistent 32-byte server HMAC secret from env or data/.server-secret.
 * Persisting the secret prevents active user sessions from invalidating on server restarts.
 */
export function loadOrCreateServerSecret(): string {
  const envSecret = process.env.LUA_HMAC_SECRET?.trim();
  if (envSecret && envSecret.length >= 16) {
    return envSecret;
  }

  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (fs.existsSync(SERVER_SECRET_PATH)) {
      const existing = fs.readFileSync(SERVER_SECRET_PATH, 'utf8').trim();
      if (existing.length >= 32) {
        return existing;
      }
    }
    const generated = crypto.randomBytes(32).toString('hex');
    const tmpPath = `${SERVER_SECRET_PATH}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, generated, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, SERVER_SECRET_PATH);
    return generated;
  } catch {
    return crypto.randomBytes(32).toString('hex');
  }
}

export const SERVER_HMAC_SECRET = loadOrCreateServerSecret();
