import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { DATA_DIR } from './config.ts';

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

const PROFILES_PATH = path.resolve(DATA_DIR, 'profiles.json');

let initialized = false;
let profilesList: UserProfileRecord[] = [];
const profileByUidMap = new Map<string, UserProfileRecord>();
const profileByEmailMap = new Map<string, UserProfileRecord>();

function ensureDataDir(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function rebuildProfileIndexes(): void {
  profileByUidMap.clear();
  profileByEmailMap.clear();
  for (const p of profilesList) {
    profileByUidMap.set(p.uid, p);
    const normalized = p.email.trim().toLowerCase();
    if (normalized) {
      profileByEmailMap.set(normalized, p);
    }
  }
}

function ensureInitialized(): void {
  if (initialized) return;
  initialized = true;
  ensureDataDir();
  if (fs.existsSync(PROFILES_PATH)) {
    try {
      profilesList = JSON.parse(fs.readFileSync(PROFILES_PATH, 'utf8')) as UserProfileRecord[];
    } catch {
      profilesList = [];
    }
  }
  rebuildProfileIndexes();
}

function writeProfilesAtomic(list: UserProfileRecord[]): void {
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
  ensureInitialized();
  return profileByUidMap.get(uid);
}

export function getProfileByEmail(email: string): UserProfileRecord | undefined {
  const normalized = email.trim().toLowerCase();
  if (!normalized) return undefined;
  ensureInitialized();
  return profileByEmailMap.get(normalized);
}

export function upsertOAuthProfile(input: {
  uid: string;
  displayName: string;
  email: string;
  emailVerified: boolean;
  provider: AuthProviderType;
  photoURL: string;
}): UserProfileRecord {
  ensureInitialized();
  const now = new Date().toISOString();
  const existing = profileByUidMap.get(input.uid);

  if (existing) {
    const updated: UserProfileRecord = {
      ...existing,
      displayName: input.displayName || existing.displayName,
      email: input.email || existing.email,
      emailVerified: input.emailVerified || existing.emailVerified,
      photoURL: input.photoURL || existing.photoURL,
      updatedAt: now,
    };
    const idx = profilesList.findIndex((p) => p.uid === input.uid);
    if (idx !== -1) {
      profilesList[idx] = updated;
    } else {
      profilesList.push(updated);
    }
    rebuildProfileIndexes();
    writeProfilesAtomic(profilesList);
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
  profilesList.push(created);
  rebuildProfileIndexes();
  writeProfilesAtomic(profilesList);
  return created;
}

export function createPasswordAccount(input: {
  displayName: string;
  email: string;
  password: string;
}): UserProfileRecord {
  ensureInitialized();
  const normalizedEmail = input.email.trim().toLowerCase();
  if (profileByEmailMap.has(normalizedEmail)) {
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
  profilesList.push(created);
  rebuildProfileIndexes();
  writeProfilesAtomic(profilesList);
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
  ensureInitialized();
  const idx = profilesList.findIndex((p) => p.uid === uid);
  if (idx === -1) return null;

  const current = profilesList[idx];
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

  profilesList[idx] = next;
  rebuildProfileIndexes();
  writeProfilesAtomic(profilesList);
  return next;
}
