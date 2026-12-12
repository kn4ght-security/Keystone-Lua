import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { DATA_DIR } from './config.ts';

export type HostedObfuscatorEngine =
  | 'azt'
  | 'catph'
  | 'mercury'
  | 'oxyfuscator'
  | 'cirus'
  | 'boronide'
  | 'ironbrew';

export function normalizeHostedEngine(raw: unknown): HostedObfuscatorEngine {
  if (
    raw === 'catph' ||
    raw === 'mercury' ||
    raw === 'azt' ||
    raw === 'oxyfuscator' ||
    raw === 'cirus' ||
    raw === 'boronide' ||
    raw === 'ironbrew'
  ) {
    return raw;
  }
  return 'azt';
}

export interface ScriptRecord {
  id: string;
  name: string;
  description: string;
  requireAuth: boolean;
  obfuscatorEngine: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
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
  layer:
    | 'layer1_403'
    | 'layer2_bootstrap'
    | 'layer3_wrapper'
    | 'protected_payload'
    | 'auth_denied';
  clientType: string;
  outcome: string;
  timestamp: string;
}

const FILES_DIR = path.resolve(DATA_DIR, 'files');
const SCRIPTS_META_PATH = path.resolve(DATA_DIR, 'scripts.json');
const KEYS_PATH = path.resolve(DATA_DIR, 'keys.json');
const LOGS_PATH = path.resolve(DATA_DIR, 'logs.json');

export const SCRIPT_ID_REGEX = /^[A-Za-z0-9]{12,32}$/;
export const MAX_UPLOAD_BYTES = 40 * 1024 * 1024; // 40 MB exact limit
const MAX_SOURCE_CACHE_BYTES = 32 * 1024 * 1024;
const FLUSH_DEBOUNCE_MS = 500;

let initialized = false;
let scriptsList: ScriptRecord[] = [];
const scriptByIdMap = new Map<string, ScriptRecord>();

let keysList: AuthKeyRecord[] = [];
const keyByTokenMap = new Map<string, AuthKeyRecord>();
const keyByIdMap = new Map<string, AuthKeyRecord>();

let logsList: AccessLogEntry[] = [];

const sourceCache = new Map<string, { text: string; bytes: number }>();
let sourceCacheBytes = 0;

let scriptsDirty = false;
let keysDirty = false;
let logsDirty = false;
let flushTimer: ReturnType<typeof setTimeout> | null = null;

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

function writeJsonAtomicSync(filePath: string, data: unknown): void {
  ensureDirs();
  const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, filePath);
}

async function writeJsonAtomicAsync(filePath: string, data: unknown): Promise<void> {
  ensureDirs();
  const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  await fs.promises.writeFile(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  await fs.promises.rename(tmpPath, filePath);
}

function rebuildScriptIndex(): void {
  scriptByIdMap.clear();
  for (const s of scriptsList) {
    scriptByIdMap.set(s.id, s);
  }
}

function rebuildKeyIndex(): void {
  keyByTokenMap.clear();
  keyByIdMap.clear();
  for (const k of keysList) {
    keyByTokenMap.set(k.key, k);
    keyByIdMap.set(k.id, k);
  }
}

function ensureInitialized(): void {
  if (initialized) return;
  initialized = true;
  ensureDirs();

  scriptsList = readJsonFile<ScriptRecord[]>(SCRIPTS_META_PATH, []).map((item) => ({
    ...item,
    obfuscatorEngine: normalizeHostedEngine(item.obfuscatorEngine),
    enableAntiEnvlog: item.enableAntiEnvlog !== false,
  }));
  rebuildScriptIndex();

  keysList = readJsonFile<AuthKeyRecord[]>(KEYS_PATH, []);
  rebuildKeyIndex();

  logsList = readJsonFile<AccessLogEntry[]>(LOGS_PATH, []).slice(0, 150);
}

function scheduleFlush(): void {
  if (flushTimer) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    void flushDirtyAsync();
  }, FLUSH_DEBOUNCE_MS);
  flushTimer.unref();
}

async function flushDirtyAsync(): Promise<void> {
  if (scriptsDirty) {
    scriptsDirty = false;
    const snap = [...scriptsList];
    await writeJsonAtomicAsync(SCRIPTS_META_PATH, snap).catch(() => {
      scriptsDirty = true;
    });
  }
  if (keysDirty) {
    keysDirty = false;
    const snap = [...keysList];
    await writeJsonAtomicAsync(KEYS_PATH, snap).catch(() => {
      keysDirty = true;
    });
  }
  if (logsDirty) {
    logsDirty = false;
    const snap = [...logsList];
    await writeJsonAtomicAsync(LOGS_PATH, snap).catch(() => {
      logsDirty = true;
    });
  }
}

export function flushStorageSync(): void {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  if (!initialized) return;
  if (scriptsDirty) {
    scriptsDirty = false;
    writeJsonAtomicSync(SCRIPTS_META_PATH, scriptsList);
  }
  if (keysDirty) {
    keysDirty = false;
    writeJsonAtomicSync(KEYS_PATH, keysList);
  }
  if (logsDirty) {
    logsDirty = false;
    writeJsonAtomicSync(LOGS_PATH, logsList);
  }
}

function cacheScriptSource(scriptId: string, text: string): void {
  const bytes = Buffer.byteLength(text, 'utf8');
  const existing = sourceCache.get(scriptId);
  if (existing) {
    sourceCacheBytes -= existing.bytes;
    sourceCache.delete(scriptId);
  }
  if (bytes > MAX_SOURCE_CACHE_BYTES) return;
  while (sourceCacheBytes + bytes > MAX_SOURCE_CACHE_BYTES && sourceCache.size > 0) {
    const oldestKey = sourceCache.keys().next().value;
    if (!oldestKey) break;
    const oldest = sourceCache.get(oldestKey);
    sourceCache.delete(oldestKey);
    if (oldest) sourceCacheBytes -= oldest.bytes;
  }
  sourceCache.set(scriptId, { text, bytes });
  sourceCacheBytes += bytes;
}

function evictScriptSource(scriptId: string): void {
  const existing = sourceCache.get(scriptId);
  if (existing) {
    sourceCacheBytes = Math.max(0, sourceCacheBytes - existing.bytes);
    sourceCache.delete(scriptId);
  }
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
  ensureInitialized();
  return scriptsList.map((item) => ({ ...item }));
}

export function getScriptById(scriptId: string): ScriptRecord | undefined {
  if (!SCRIPT_ID_REGEX.test(scriptId)) {
    return undefined;
  }
  ensureInitialized();
  return scriptByIdMap.get(scriptId);
}

export function getScriptSource(scriptId: string): string | null {
  ensureInitialized();
  const cached = sourceCache.get(scriptId);
  if (cached) {
    // Refresh LRU order
    sourceCache.delete(scriptId);
    sourceCache.set(scriptId, cached);
    return cached.text;
  }

  const filePath = resolveScriptFilePath(scriptId);
  if (!fs.existsSync(filePath)) {
    return null;
  }
  const text = fs.readFileSync(filePath, 'utf8');
  cacheScriptSource(scriptId, text);
  return text;
}

export function createScriptRecord(input: {
  name: string;
  description: string;
  codeBuffer: Buffer;
  requireAuth: boolean;
  obfuscatorEngine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
  sourceType: 'pasted' | 'uploaded';
  originalFilename: string | null;
}): ScriptRecord {
  if (input.codeBuffer.byteLength === 0) {
    throw new Error('Script source cannot be empty');
  }
  if (input.codeBuffer.byteLength > MAX_UPLOAD_BYTES) {
    throw new Error('Script exceeds 40 MB maximum limit');
  }

  ensureInitialized();
  let scriptId = generateRandomScriptId(20);
  while (scriptByIdMap.has(scriptId)) {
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
    obfuscatorEngine: normalizeHostedEngine(input.obfuscatorEngine),
    enableAntiEnvlog: input.enableAntiEnvlog !== false,
    sizeBytes: input.codeBuffer.byteLength,
    sourceType: input.sourceType,
    originalFilename: input.originalFilename,
    sha256,
    createdAt: now,
    updatedAt: now,
    execCount: 0,
    blockedCount: 0,
  };

  scriptsList = [record, ...scriptsList];
  scriptByIdMap.set(record.id, record);
  cacheScriptSource(record.id, input.codeBuffer.toString('utf8'));
  scriptsDirty = false;
  writeJsonAtomicSync(SCRIPTS_META_PATH, scriptsList);
  return record;
}

export function updateScriptAuthMode(scriptId: string, requireAuth: boolean): ScriptRecord | null {
  return updateScriptSettings(scriptId, { requireAuth });
}

export function updateScriptSettings(
  scriptId: string,
  updates: {
    requireAuth?: boolean;
    obfuscatorEngine?: HostedObfuscatorEngine;
    enableAntiEnvlog?: boolean;
  }
): ScriptRecord | null {
  ensureInitialized();
  const idx = scriptsList.findIndex((s) => s.id === scriptId);
  if (idx === -1) return null;
  const next: ScriptRecord = {
    ...scriptsList[idx],
    ...(typeof updates.requireAuth === 'boolean' ? { requireAuth: updates.requireAuth } : {}),
    ...(typeof updates.enableAntiEnvlog === 'boolean'
      ? { enableAntiEnvlog: updates.enableAntiEnvlog }
      : {}),
    ...(updates.obfuscatorEngine === 'azt' ||
    updates.obfuscatorEngine === 'catph' ||
    updates.obfuscatorEngine === 'mercury' ||
    updates.obfuscatorEngine === 'oxyfuscator' ||
    updates.obfuscatorEngine === 'cirus' ||
    updates.obfuscatorEngine === 'boronide' ||
    updates.obfuscatorEngine === 'ironbrew'
      ? { obfuscatorEngine: updates.obfuscatorEngine }
      : {}),
    updatedAt: new Date().toISOString(),
  };
  scriptsList[idx] = next;
  scriptByIdMap.set(next.id, next);
  scriptsDirty = false;
  writeJsonAtomicSync(SCRIPTS_META_PATH, scriptsList);
  return next;
}

/**
 * Updates hot-path counters in memory in O(1) and batches disk writes asynchronously
 * so loader delivery never stalls waiting on disk I/O.
 */
export function incrementScriptCounter(
  scriptId: string,
  field: 'execCount' | 'blockedCount'
): void {
  ensureInitialized();
  const record = scriptByIdMap.get(scriptId);
  if (!record) return;
  record[field] += 1;
  scriptsDirty = true;
  scheduleFlush();
}

export function deleteScriptRecord(scriptId: string): boolean {
  if (!SCRIPT_ID_REGEX.test(scriptId)) {
    return false;
  }
  ensureInitialized();
  if (!scriptByIdMap.has(scriptId)) {
    return false;
  }
  scriptsList = scriptsList.filter((s) => s.id !== scriptId);
  scriptByIdMap.delete(scriptId);
  evictScriptSource(scriptId);
  scriptsDirty = false;
  writeJsonAtomicSync(SCRIPTS_META_PATH, scriptsList);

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
  enableAntiEnvlog?: boolean;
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

  ensureInitialized();
  const filePath = resolveScriptFilePath(input.id);
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, codeBuffer);
  }
  cacheScriptSource(input.id, input.sourceCode);

  const existing = scriptByIdMap.get(input.id);
  if (existing) {
    return existing;
  }

  const record: ScriptRecord = {
    id: input.id,
    name: input.name.slice(0, 100),
    description: input.description.slice(0, 1000),
    requireAuth: Boolean(input.requireAuth),
    obfuscatorEngine: normalizeHostedEngine(input.obfuscatorEngine),
    enableAntiEnvlog: input.enableAntiEnvlog !== false,
    sizeBytes: codeBuffer.byteLength,
    sourceType: input.sourceType === 'uploaded' ? 'uploaded' : 'pasted',
    originalFilename: input.originalFilename ? input.originalFilename.slice(0, 120) : null,
    sha256: input.sha256 || crypto.createHash('sha256').update(codeBuffer).digest('hex'),
    createdAt: input.createdAt || new Date().toISOString(),
    updatedAt: input.updatedAt || new Date().toISOString(),
    execCount: 0,
    blockedCount: 0,
  };

  scriptsList = [record, ...scriptsList];
  scriptByIdMap.set(record.id, record);
  scriptsDirty = false;
  writeJsonAtomicSync(SCRIPTS_META_PATH, scriptsList);
  return record;
}

export function listKeys(): AuthKeyRecord[] {
  ensureInitialized();
  return keysList.map((k) => ({ ...k }));
}

export function createAuthKey(input: {
  label: string;
  scriptId: string | 'ALL';
  expiresInDays: number | null;
}): AuthKeyRecord {
  ensureInitialized();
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

  keysList = [record, ...keysList];
  keyByIdMap.set(record.id, record);
  keyByTokenMap.set(record.key, record);
  keysDirty = false;
  writeJsonAtomicSync(KEYS_PATH, keysList);
  return record;
}

export function toggleKeyActive(keyId: string, active: boolean): AuthKeyRecord | null {
  ensureInitialized();
  const existing = keyByIdMap.get(keyId);
  if (!existing) return null;
  existing.active = active;
  keysDirty = false;
  writeJsonAtomicSync(KEYS_PATH, keysList);
  return { ...existing };
}

export function resetKeyHwid(keyId: string): AuthKeyRecord | null {
  ensureInitialized();
  const existing = keyByIdMap.get(keyId);
  if (!existing) return null;
  existing.hwid = null;
  keysDirty = false;
  writeJsonAtomicSync(KEYS_PATH, keysList);
  return { ...existing };
}

export function deleteKeyRecord(keyId: string): boolean {
  ensureInitialized();
  const existing = keyByIdMap.get(keyId);
  if (!existing) return false;
  keysList = keysList.filter((k) => k.id !== keyId);
  keyByIdMap.delete(keyId);
  keyByTokenMap.delete(existing.key);
  keysDirty = false;
  writeJsonAtomicSync(KEYS_PATH, keysList);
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
  ensureInitialized();
  const existing = keyByIdMap.get(input.id) || keyByTokenMap.get(input.key);
  if (existing) {
    return existing;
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
  keysList = [record, ...keysList];
  keyByIdMap.set(record.id, record);
  keyByTokenMap.set(record.key, record);
  keysDirty = false;
  writeJsonAtomicSync(KEYS_PATH, keysList);
  return record;
}

export function verifyLuaAuthKey(
  providedKey: string | undefined,
  scriptId: string,
  hwid: string | undefined,
  recordUsage = true
): { valid: boolean; reason: string; keyRecord?: AuthKeyRecord } {
  if (!providedKey || typeof providedKey !== 'string' || !providedKey.trim()) {
    return { valid: false, reason: 'Missing authentication key (script_key)' };
  }

  ensureInitialized();
  const normalizedKey = providedKey.trim();
  const record = keyByTokenMap.get(normalizedKey);
  if (!record) {
    return { valid: false, reason: 'Invalid or unrecognized script_key' };
  }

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

  if (recordUsage) {
    const isFirstHwidBind = !record.hwid && Boolean(cleanHwid);
    record.hwid = record.hwid || (cleanHwid ? cleanHwid : null);
    record.lastUsedAt = new Date().toISOString();
    record.uses += 1;

    if (isFirstHwidBind) {
      keysDirty = false;
      writeJsonAtomicSync(KEYS_PATH, keysList);
    } else {
      keysDirty = true;
      scheduleFlush();
    }
  }

  return { valid: true, reason: 'Authenticated', keyRecord: { ...record } };
}

export function appendAccessLog(entry: Omit<AccessLogEntry, 'id' | 'timestamp'>): void {
  ensureInitialized();
  logsList = [
    {
      id: crypto.randomBytes(6).toString('hex'),
      timestamp: new Date().toISOString(),
      ...entry,
    },
    ...logsList,
  ].slice(0, 150);
  logsDirty = true;
  scheduleFlush();
}

export function listAccessLogs(): AccessLogEntry[] {
  ensureInitialized();
  return [...logsList];
}
