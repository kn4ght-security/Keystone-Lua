import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export type HostedObfuscatorEngine = 'azt' | 'catph';

export interface ScriptRecord {
  id: string;
  name: string;
  description: string;
  requireAuth: boolean;
  obfuscatorEngine: HostedObfuscatorEngine;
  sizeBytes: number;
  sourceType: 'pasted' | 'uploaded';
  originalFilename: string | null;
  sha256: string;
  createdAt: string;
  updatedAt: string;
  execCount: number;
  blockedCount: number;
}

export interface AuthKeyRecord {
  id: string;
  key: string;
  label: string;
  scriptId: string | 'ALL';
  hwid: string | null;
  active: boolean;
  expiresAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  uses: number;
}

export interface AccessLogEntry {
  id: string;
  scriptId: string;
  layer: 'layer1_403' | 'protected_payload' | 'auth_denied';
  clientType: string;
  outcome: string;
  timestamp: string;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const FILES_DIR = path.resolve(DATA_DIR, 'files');
const SCRIPTS_META_PATH = path.resolve(DATA_DIR, 'scripts.json');
const KEYS_PATH = path.resolve(DATA_DIR, 'keys.json');
const LOGS_PATH = path.resolve(DATA_DIR, 'logs.json');

export const SCRIPT_ID_REGEX = /^[A-Za-z0-9]{12,32}$/;
export const MAX_UPLOAD_BYTES = 40 * 1024 * 1024; // 40 MB exact limit

function ensureDirs(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(FILES_DIR, { recursive: true });
}

function readJsonFile<T>(filePath: string, fallback: T): T {
  ensureDirs();
  if (!fs.existsSync(filePath)) {
    return fallback;
  }
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJsonFile(filePath: string, data: unknown): void {
  ensureDirs();
  const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, filePath);
}

export function generateRandomScriptId(length = 20): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export function generateAuthKeyString(): string {
  const seg = () => crypto.randomBytes(3).toString('hex').toUpperCase();
  return `KSL-${seg()}-${seg()}-${seg()}`;
}

export function resolveScriptFilePath(scriptId: string): string {
  if (!SCRIPT_ID_REGEX.test(scriptId)) {
    throw new Error('Invalid script ID format');
  }
  const candidate = path.resolve(FILES_DIR, `${scriptId}.lua`);
  if (!candidate.startsWith(FILES_DIR + path.sep)) {
    throw new Error('Path traversal rejected');
  }
  return candidate;
}

export function listScripts(): ScriptRecord[] {
  return readJsonFile<ScriptRecord[]>(SCRIPTS_META_PATH, []).map((item) => ({
    ...item,
    obfuscatorEngine: item.obfuscatorEngine === 'catph' ? 'catph' : 'azt',
  }));
}

export function getScriptById(scriptId: string): ScriptRecord | undefined {
  if (!SCRIPT_ID_REGEX.test(scriptId)) {
    return undefined;
  }
  return listScripts().find((item) => item.id === scriptId);
}

export function getScriptSource(scriptId: string): string | null {
  const filePath = resolveScriptFilePath(scriptId);
  if (!fs.existsSync(filePath)) {
    return null;
  }
  return fs.readFileSync(filePath, 'utf8');
}

export function createScriptRecord(input: {
  name: string;
  description: string;
  codeBuffer: Buffer;
  requireAuth: boolean;
  obfuscatorEngine?: HostedObfuscatorEngine;
  sourceType: 'pasted' | 'uploaded';
  originalFilename: string | null;
}): ScriptRecord {
  if (input.codeBuffer.byteLength === 0) {
    throw new Error('Script source cannot be empty');
  }
  if (input.codeBuffer.byteLength > MAX_UPLOAD_BYTES) {
    throw new Error('Script exceeds 40 MB maximum limit');
  }

  ensureDirs();
  let scriptId = generateRandomScriptId(20);
  const existing = listScripts();
  while (existing.some((s) => s.id === scriptId)) {
    scriptId = generateRandomScriptId(20);
  }

  const filePath = resolveScriptFilePath(scriptId);
  fs.writeFileSync(filePath, input.codeBuffer);

  const sha256 = crypto.createHash('sha256').update(input.codeBuffer).digest('hex');
  const now = new Date().toISOString();
  const record: ScriptRecord = {
    id: scriptId,
    name: input.name,
    description: input.description,
    requireAuth: input.requireAuth,
    obfuscatorEngine: input.obfuscatorEngine === 'catph' ? 'catph' : 'azt',
    sizeBytes: input.codeBuffer.byteLength,
    sourceType: input.sourceType,
    originalFilename: input.originalFilename,
    sha256,
    createdAt: now,
    updatedAt: now,
    execCount: 0,
    blockedCount: 0,
  };

  const updated = [record, ...existing];
  writeJsonFile(SCRIPTS_META_PATH, updated);
  return record;
}

export function updateScriptAuthMode(scriptId: string, requireAuth: boolean): ScriptRecord | null {
  const scripts = listScripts();
  const idx = scripts.findIndex((s) => s.id === scriptId);
  if (idx === -1) return null;
  scripts[idx] = {
    ...scripts[idx],
    requireAuth,
    updatedAt: new Date().toISOString(),
  };
  writeJsonFile(SCRIPTS_META_PATH, scripts);
  return scripts[idx];
}

export function updateScriptSettings(
  scriptId: string,
  updates: { requireAuth?: boolean; obfuscatorEngine?: HostedObfuscatorEngine }
): ScriptRecord | null {
  const scripts = listScripts();
  const idx = scripts.findIndex((s) => s.id === scriptId);
  if (idx === -1) return null;
  scripts[idx] = {
    ...scripts[idx],
    ...(typeof updates.requireAuth === 'boolean' ? { requireAuth: updates.requireAuth } : {}),
    ...(updates.obfuscatorEngine === 'azt' || updates.obfuscatorEngine === 'catph'
      ? { obfuscatorEngine: updates.obfuscatorEngine }
      : {}),
    updatedAt: new Date().toISOString(),
  };
  writeJsonFile(SCRIPTS_META_PATH, scripts);
  return scripts[idx];
}

export function incrementScriptCounter(scriptId: string, field: 'execCount' | 'blockedCount'): void {
  const scripts = listScripts();
  const idx = scripts.findIndex((s) => s.id === scriptId);
  if (idx === -1) return;
  scripts[idx] = {
    ...scripts[idx],
    [field]: scripts[idx][field] + 1,
  };
  writeJsonFile(SCRIPTS_META_PATH, scripts);
}

export function deleteScriptRecord(scriptId: string): boolean {
  if (!SCRIPT_ID_REGEX.test(scriptId)) {
    return false;
  }
  const scripts = listScripts();
  const next = scripts.filter((s) => s.id !== scriptId);
  if (next.length === scripts.length) {
    return false;
  }
  writeJsonFile(SCRIPTS_META_PATH, next);

  try {
    const filePath = resolveScriptFilePath(scriptId);
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch {
    // Ignore missing file on disk
  }
  return true;
}

export function restoreScriptRecord(input: {
  id: string;
  name: string;
  description: string;
  requireAuth: boolean;
  obfuscatorEngine?: HostedObfuscatorEngine;
  sizeBytes: number;
  sourceType: 'pasted' | 'uploaded';
  originalFilename: string | null;
  sha256: string;
  createdAt: string;
  updatedAt: string;
  sourceCode: string;
}): ScriptRecord | null {
  if (!SCRIPT_ID_REGEX.test(input.id) || !input.sourceCode) {
    return null;
  }
  const codeBuffer = Buffer.from(input.sourceCode, 'utf8');
  if (codeBuffer.byteLength === 0 || codeBuffer.byteLength > MAX_UPLOAD_BYTES) {
    return null;
  }

  ensureDirs();
  const filePath = resolveScriptFilePath(input.id);
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, codeBuffer);
  }

  const existing = listScripts();
  const found = existing.find((s) => s.id === input.id);
  if (found) {
    return found;
  }

  const record: ScriptRecord = {
    id: input.id,
    name: input.name.slice(0, 100),
    description: input.description.slice(0, 1000),
    requireAuth: Boolean(input.requireAuth),
    obfuscatorEngine: input.obfuscatorEngine === 'catph' ? 'catph' : 'azt',
    sizeBytes: codeBuffer.byteLength,
    sourceType: input.sourceType === 'uploaded' ? 'uploaded' : 'pasted',
    originalFilename: input.originalFilename ? input.originalFilename.slice(0, 120) : null,
    sha256:
      input.sha256 || crypto.createHash('sha256').update(codeBuffer).digest('hex'),
    createdAt: input.createdAt || new Date().toISOString(),
    updatedAt: input.updatedAt || new Date().toISOString(),
    execCount: 0,
    blockedCount: 0,
  };

  writeJsonFile(SCRIPTS_META_PATH, [record, ...existing]);
  return record;
}

export function listKeys(): AuthKeyRecord[] {
  return readJsonFile<AuthKeyRecord[]>(KEYS_PATH, []);
}

export function createAuthKey(input: {
  label: string;
  scriptId: string | 'ALL';
  expiresInDays: number | null;
}): AuthKeyRecord {
  const keys = listKeys();
  const now = new Date();
  const expiresAt =
    input.expiresInDays && input.expiresInDays > 0
      ? new Date(now.getTime() + input.expiresInDays * 24 * 60 * 60 * 1000).toISOString()
      : null;

  const record: AuthKeyRecord = {
    id: crypto.randomBytes(8).toString('hex'),
    key: generateAuthKeyString(),
    label: input.label,
    scriptId: input.scriptId,
    hwid: null,
    active: true,
    expiresAt,
    createdAt: now.toISOString(),
    lastUsedAt: null,
    uses: 0,
  };

  writeJsonFile(KEYS_PATH, [record, ...keys]);
  return record;
}

export function toggleKeyActive(keyId: string, active: boolean): AuthKeyRecord | null {
  const keys = listKeys();
  const idx = keys.findIndex((k) => k.id === keyId);
  if (idx === -1) return null;
  keys[idx] = { ...keys[idx], active };
  writeJsonFile(KEYS_PATH, keys);
  return keys[idx];
}

export function resetKeyHwid(keyId: string): AuthKeyRecord | null {
  const keys = listKeys();
  const idx = keys.findIndex((k) => k.id === keyId);
  if (idx === -1) return null;
  keys[idx] = { ...keys[idx], hwid: null };
  writeJsonFile(KEYS_PATH, keys);
  return keys[idx];
}

export function deleteKeyRecord(keyId: string): boolean {
  const keys = listKeys();
  const next = keys.filter((k) => k.id !== keyId);
  if (next.length === keys.length) return false;
  writeJsonFile(KEYS_PATH, next);
  return true;
}

export function restoreAuthKeyRecord(input: {
  id: string;
  key: string;
  label: string;
  scriptId: string | 'ALL';
  hwid: string | null;
  active: boolean;
  expiresAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  uses: number;
}): AuthKeyRecord | null {
  if (!input.id || !input.key || !input.label) {
    return null;
  }
  const keys = listKeys();
  const found = keys.find((k) => k.id === input.id || k.key === input.key);
  if (found) {
    return found;
  }
  const record: AuthKeyRecord = {
    id: input.id.slice(0, 64),
    key: input.key.slice(0, 64),
    label: input.label.slice(0, 80),
    scriptId: input.scriptId || 'ALL',
    hwid: input.hwid ? input.hwid.slice(0, 128) : null,
    active: Boolean(input.active),
    expiresAt: input.expiresAt || null,
    createdAt: input.createdAt || new Date().toISOString(),
    lastUsedAt: input.lastUsedAt || null,
    uses: typeof input.uses === 'number' && input.uses >= 0 ? Math.floor(input.uses) : 0,
  };
  writeJsonFile(KEYS_PATH, [record, ...keys]);
  return record;
}

export function verifyLuaAuthKey(
  providedKey: string | undefined,
  scriptId: string,
  hwid: string | undefined
): { valid: boolean; reason: string; keyRecord?: AuthKeyRecord } {
  if (!providedKey || typeof providedKey !== 'string' || !providedKey.trim()) {
    return { valid: false, reason: 'Missing authentication key (script_key)' };
  }

  const normalizedKey = providedKey.trim();
  const keys = listKeys();
  const idx = keys.findIndex((k) => k.key === normalizedKey);
  if (idx === -1) {
    return { valid: false, reason: 'Invalid or unrecognized script_key' };
  }

  const record = keys[idx];
  if (!record.active) {
    return { valid: false, reason: 'Authentication key has been revoked' };
  }

  if (record.scriptId !== 'ALL' && record.scriptId !== scriptId) {
    return { valid: false, reason: 'Key is not authorized for this script ID' };
  }

  if (record.expiresAt && new Date(record.expiresAt).getTime() < Date.now()) {
    return { valid: false, reason: 'Authentication key has expired' };
  }

  const cleanHwid = hwid && typeof hwid === 'string' ? hwid.trim().slice(0, 128) : '';
  if (record.hwid && cleanHwid && record.hwid !== cleanHwid) {
    return { valid: false, reason: 'HWID mismatch — key is bound to another device' };
  }

  // Bind HWID on first authenticated execution if provided
  const updatedHwid = record.hwid || (cleanHwid ? cleanHwid : null);
  keys[idx] = {
    ...record,
    hwid: updatedHwid,
    lastUsedAt: new Date().toISOString(),
    uses: record.uses + 1,
  };
  writeJsonFile(KEYS_PATH, keys);
  return { valid: true, reason: 'Authenticated', keyRecord: keys[idx] };
}

export function appendAccessLog(entry: Omit<AccessLogEntry, 'id' | 'timestamp'>): void {
  const logs = readJsonFile<AccessLogEntry[]>(LOGS_PATH, []);
  const next: AccessLogEntry[] = [
    {
      id: crypto.randomBytes(6).toString('hex'),
      timestamp: new Date().toISOString(),
      ...entry,
    },
    ...logs,
  ].slice(0, 150);
  writeJsonFile(LOGS_PATH, next);
}

export function listAccessLogs(): AccessLogEntry[] {
  return readJsonFile<AccessLogEntry[]>(LOGS_PATH, []);
}
