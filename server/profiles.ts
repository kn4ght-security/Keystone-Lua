import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export type AuthProviderType = 'google' | 'password';

export interface UserProfileRecord {
  uid: string;
  displayName: string;
  email: string;
  emailVerified: boolean;
  provider: AuthProviderType;
  photoURL: string;
  passwordHash: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SafeUserProfile {
  uid: string;
  displayName: string;
  email: string;
  emailVerified: boolean;
  provider: AuthProviderType;
  photoURL: string;
  hasProfilePassword: boolean;
  createdAt: string;
  updatedAt: string;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const PROFILES_PATH = path.resolve(DATA_DIR, 'profiles.json');

function ensureDataDir(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function readProfiles(): UserProfileRecord[] {
  ensureDataDir();
  if (!fs.existsSync(PROFILES_PATH)) return [];
  try {
    return JSON.parse(fs.readFileSync(PROFILES_PATH, 'utf8')) as UserProfileRecord[];
  } catch {
    return [];
  }
}

function writeProfiles(list: UserProfileRecord[]): void {
  ensureDataDir();
  const tmp = `${PROFILES_PATH}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2), 'utf8');
  fs.renameSync(tmp, PROFILES_PATH);
}

export function toSafeProfile(record: UserProfileRecord): SafeUserProfile {
  return {
    uid: record.uid,
    displayName: record.displayName,
    email: record.email,
    emailVerified: record.emailVerified,
    provider: record.provider,
    photoURL: record.photoURL,
    hasProfilePassword: Boolean(record.passwordHash),
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string | null): boolean {
  if (!storedHash) return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, hashHex] = parts;
  if (!salt || !hashHex) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(hashHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function getProfileByUid(uid: string): UserProfileRecord | undefined {
  return readProfiles().find((p) => p.uid === uid);
}

export function getProfileByEmail(email: string): UserProfileRecord | undefined {
  const normalized = email.trim().toLowerCase();
  if (!normalized) return undefined;
  return readProfiles().find((p) => p.email.trim().toLowerCase() === normalized);
}

export function upsertOAuthProfile(input: {
  uid: string;
  displayName: string;
  email: string;
  emailVerified: boolean;
  provider: AuthProviderType;
  photoURL: string;
}): UserProfileRecord {
  const profiles = readProfiles();
  const now = new Date().toISOString();
  const idx = profiles.findIndex((p) => p.uid === input.uid);

  if (idx !== -1) {
    const existing = profiles[idx];
    const updated: UserProfileRecord = {
      ...existing,
      displayName: input.displayName || existing.displayName,
      email: input.email || existing.email,
      emailVerified: input.emailVerified || existing.emailVerified,
      photoURL: input.photoURL || existing.photoURL,
      updatedAt: now,
    };
    profiles[idx] = updated;
    writeProfiles(profiles);
    return updated;
  }

  const created: UserProfileRecord = {
    uid: input.uid,
    displayName: input.displayName || 'Keystone User',
    email: input.email || '',
    emailVerified: input.emailVerified,
    provider: input.provider,
    photoURL: input.photoURL || '',
    passwordHash: null,
    createdAt: now,
    updatedAt: now,
  };
  profiles.push(created);
  writeProfiles(profiles);
  return created;
}

export function createPasswordAccount(input: {
  displayName: string;
  email: string;
  password: string;
}): UserProfileRecord {
  const profiles = readProfiles();
  const normalizedEmail = input.email.trim().toLowerCase();
  if (profiles.some((p) => p.email.trim().toLowerCase() === normalizedEmail)) {
    throw new Error('An account with this email already exists.');
  }
  const now = new Date().toISOString();
  const created: UserProfileRecord = {
    uid: `local_${crypto.randomBytes(10).toString('hex')}`,
    displayName: input.displayName.trim().slice(0, 80),
    email: normalizedEmail,
    emailVerified: false,
    provider: 'password',
    photoURL: '',
    passwordHash: hashPassword(input.password),
    createdAt: now,
    updatedAt: now,
  };
  profiles.push(created);
  writeProfiles(profiles);
  return created;
}

export function updateProfileFields(
  uid: string,
  updates: {
    displayName?: string;
    email?: string;
    emailVerified?: boolean;
    newPassword?: string;
  }
): UserProfileRecord | null {
  const profiles = readProfiles();
  const idx = profiles.findIndex((p) => p.uid === uid);
  if (idx === -1) return null;

  const current = profiles[idx];
  const next: UserProfileRecord = {
    ...current,
    displayName:
      updates.displayName !== undefined
        ? updates.displayName.trim().slice(0, 80) || current.displayName
        : current.displayName,
    email:
      updates.email !== undefined
        ? updates.email.trim().toLowerCase().slice(0, 254)
        : current.email,
    emailVerified:
      updates.emailVerified !== undefined ? updates.emailVerified : current.emailVerified,
    passwordHash:
      updates.newPassword !== undefined ? hashPassword(updates.newPassword) : current.passwordHash,
    updatedAt: new Date().toISOString(),
  };

  profiles[idx] = next;
  writeProfiles(profiles);
  return next;
}
