import type {
  AccessLogItem,
  AuthKeyItem,
  BoronidePreset,
  CirusTier,
  HostedObfuscatorEngine,
  IronBrewPreset,
  LayerSimulationResult,
  MercuryPreset,
  MercuryTarget,
  ObfuscateResult,
  ObfuscatorEngine,
  OxyPreset,
  ScriptItem,
  UserProfile,
} from './types';

export const MAX_UPLOAD_BYTES = 40 * 1024 * 1024; // 40 MB
const CHUNK_SIZE_BYTES = 4 * 1024 * 1024; // 4 MB chunks to stay well under proxy caps

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const snapshottedFiles = new WeakSet<File>();

function isFilePermissionOrReadError(err: unknown): boolean {
  const name = err instanceof Error ? err.name.toLowerCase() : '';
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return (
    name.includes('notreadable') ||
    name.includes('security') ||
    msg.includes('could not be read') ||
    msg.includes('permission') ||
    msg.includes('notreadable') ||
    msg.includes('not found') ||
    msg.includes('err_access_denied') ||
    msg.includes('err_upload_file_changed')
  );
}

function readViaFileReaderArrayBuffer(file: File): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    if (typeof FileReader === 'undefined') {
      reject(new Error('FileReader unavailable'));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(new Uint8Array(reader.result));
      } else {
        reject(new Error('FileReader did not return an ArrayBuffer'));
      }
    };
    reader.onerror = () => reject(reader.error || new Error('FileReader arrayBuffer failed'));
    reader.onabort = () => reject(new Error('FileReader aborted'));
    try {
      reader.readAsArrayBuffer(file);
    } catch (err) {
      reject(err);
    }
  });
}

function readViaFileReaderText(file: File): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    if (typeof FileReader === 'undefined') {
      reject(new Error('FileReader unavailable'));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        resolve(new TextEncoder().encode(reader.result));
      } else {
        reject(new Error('FileReader did not return text'));
      }
    };
    reader.onerror = () => reject(reader.error || new Error('FileReader text failed'));
    reader.onabort = () => reject(new Error('FileReader aborted'));
    try {
      reader.readAsText(file, 'utf-8');
    } catch (err) {
      reject(err);
    }
  });
}

async function readViaBlobObjectUrl(file: File): Promise<Uint8Array> {
  if (typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
    throw new Error('Object URL unavailable');
  }
  const url = URL.createObjectURL(file);
  try {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Object URL fetch failed (${res.status})`);
    return new Uint8Array(await res.arrayBuffer());
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

async function readViaReadableStream(file: File): Promise<Uint8Array> {
  if (typeof file.stream !== 'function') {
    throw new Error('Blob.stream unavailable');
  }
  const reader = file.stream().getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  return combined;
}

async function attemptReadBytesOnce(file: File, includeAllFallbacks: boolean): Promise<Uint8Array> {
  const strategies: Array<() => Promise<Uint8Array>> = [
    async () => new Uint8Array(await file.arrayBuffer()),
    () => readViaFileReaderArrayBuffer(file),
    async () => new Uint8Array(await new Response(file).arrayBuffer()),
  ];

  if (includeAllFallbacks) {
    strategies.push(
      () => readViaBlobObjectUrl(file),
      () => readViaReadableStream(file)
    );
    if (file.size <= 10 * 1024 * 1024) {
      strategies.push(() => readViaFileReaderText(file));
    }
  }

  let lastErr: unknown = null;
  for (const run of strategies) {
    try {
      const bytes = await run();
      if (bytes.byteLength > 0 || file.size === 0) {
        return bytes;
      }
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr || 'Failed to read file'));
}

async function readFileBytesSafe(file: File): Promise<Uint8Array> {
  const retryDelaysMs = [0, 250, 600];
  let lastErr: unknown = null;

  for (let pass = 0; pass < retryDelaysMs.length; pass++) {
    const delay = retryDelaysMs[pass];
    if (delay > 0) {
      await new Promise((r) => setTimeout(r, delay));
    }
    try {
      return await attemptReadBytesOnce(file, pass === 0 || pass === retryDelaysMs.length - 1);
    } catch (err) {
      lastErr = err;
      if (!isFilePermissionOrReadError(err) && pass === 0) {
        break;
      }
    }
  }

  if (isFilePermissionOrReadError(lastErr)) {
    throw new Error(
      'Your browser could not read this file from its current folder (common with Google Drive, cloud folders, or some Android file managers). Save or copy it to your local Downloads folder and pick it from Files, or paste the Lua code below.'
    );
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr || 'Failed to read selected file.'));
}

export async function snapshotPickedFile(file: File): Promise<File> {
  if (snapshottedFiles.has(file)) {
    return file;
  }
  const bytes = await readFileBytesSafe(file);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const buffered = new File([copy.buffer], file.name, {
    type: file.type || 'text/plain',
    lastModified: file.lastModified || Date.now(),
  });
  snapshottedFiles.add(buffered);
  return buffered;
}

export async function copyTextSafe(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback (handles iframe/mobile WebView restrictions)
    }
  }
  if (typeof document === 'undefined') return false;
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.left = '-9999px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    textarea.remove();
  }
}

async function readJsonSafe<T>(res: Response): Promise<T> {
  const raw = await res.text();
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`Empty response from server (HTTP ${res.status})`);
  }
  if (trimmed.startsWith('<')) {
    throw new Error(
      `Server returned an HTML page (HTTP ${res.status}) instead of JSON. Please refresh and try again.`
    );
  }
  try {
    return JSON.parse(trimmed) as T;
  } catch {
    throw new Error(`Invalid JSON response from server (HTTP ${res.status})`);
  }
}

const AUTH_SESSION_STORAGE_KEY = 'ks_auth_session_v1';

export interface AuthSessionResponse {
  token: string;
  expiresAt: string;
  profile: UserProfile;
}

export function savePersistedAuthSession(session: AuthSessionResponse): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.setItem(AUTH_SESSION_STORAGE_KEY, JSON.stringify(session));
  } catch {
    // Ignore storage quota or sandbox restriction errors
  }
}

export function loadPersistedAuthSession(): AuthSessionResponse | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.sessionStorage.getItem(AUTH_SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AuthSessionResponse;
    if (!parsed?.token || !parsed?.profile?.uid || !parsed?.expiresAt) {
      return null;
    }
    const expMs = new Date(parsed.expiresAt).getTime();
    if (!Number.isFinite(expMs) || expMs - Date.now() < 60_000) {
      window.sessionStorage.removeItem(AUTH_SESSION_STORAGE_KEY);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function clearPersistedAuthSession(): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.removeItem(AUTH_SESSION_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

function isTransientHttpStatus(status: number): boolean {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

async function fetchJsonWithRetry<T>(
  input: RequestInfo | URL,
  init?: RequestInit,
  maxRetries = 2
): Promise<{ res: Response; data: T }> {
  let lastError: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      const res = await fetch(input, init);
      if (isTransientHttpStatus(res.status) && attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
        continue;
      }
      const data = await readJsonSafe<T>(res);
      return { res, data };
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : '';
      const retryable =
        err instanceof TypeError ||
        msg.includes('HTML page') ||
        msg.includes('Empty response');
      if (retryable && attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
        continue;
      }
      throw err;
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Request failed');
}

export async function exchangeFirebaseIdToken(idToken: string): Promise<AuthSessionResponse> {
  const { res, data } = await fetchJsonWithRetry<AuthSessionResponse & { error?: string }>(
    '/api/auth/firebase-session',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
    }
  );
  if (!res.ok || !data.token || !data.profile) {
    throw new Error(data.error || 'Failed to verify Google/Firebase session');
  }
  const session = { token: data.token, expiresAt: data.expiresAt, profile: data.profile };
  savePersistedAuthSession(session);
  return session;
}

export async function loginWithPassword(
  email: string,
  password: string
): Promise<AuthSessionResponse> {
  const { res, data } = await fetchJsonWithRetry<AuthSessionResponse & { error?: string }>(
    '/api/auth/password-login',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    }
  );
  if (!res.ok || !data.token || !data.profile) {
    throw new Error(data.error || 'Invalid email or password');
  }
  const session = { token: data.token, expiresAt: data.expiresAt, profile: data.profile };
  savePersistedAuthSession(session);
  return session;
}

export async function registerWithPassword(
  displayName: string,
  email: string,
  password: string
): Promise<AuthSessionResponse> {
  const { res, data } = await fetchJsonWithRetry<AuthSessionResponse & { error?: string }>(
    '/api/auth/password-register',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ displayName, email, password }),
    }
  );
  if (!res.ok || !data.token || !data.profile) {
    throw new Error(data.error || 'Failed to register account');
  }
  const session = { token: data.token, expiresAt: data.expiresAt, profile: data.profile };
  savePersistedAuthSession(session);
  return session;
}

export async function fetchProfile(token: string): Promise<UserProfile> {
  const { res, data } = await fetchJsonWithRetry<{ profile?: UserProfile; error?: string }>(
    '/api/profile',
    { headers: authHeaders(token) }
  );
  if (!res.ok || !data.profile) throw new Error(data.error || 'Failed to load profile');
  return data.profile;
}

export async function updateProfile(
  token: string,
  updates: {
    displayName?: string;
    email?: string;
    currentPassword?: string;
    newPassword?: string;
  }
): Promise<UserProfile> {
  const { res, data } = await fetchJsonWithRetry<{ profile?: UserProfile; error?: string }>(
    '/api/profile',
    {
      method: 'PATCH',
      headers: authHeaders(token, { 'Content-Type': 'application/json' }),
      body: JSON.stringify(updates),
    }
  );
  if (!res.ok || !data.profile) throw new Error(data.error || 'Failed to update profile');
  return data.profile;
}

function authHeaders(token: string, extra?: Record<string, string>): HeadersInit {
  return {
    Authorization: `Bearer ${token}`,
    ...(extra || {}),
  };
}

export async function fetchScripts(token: string): Promise<ScriptItem[]> {
  const { res, data } = await fetchJsonWithRetry<{ scripts?: ScriptItem[]; error?: string }>(
    '/api/scripts',
    { headers: authHeaders(token) }
  );
  if (!res.ok || !data.scripts) throw new Error(data.error || 'Failed to load scripts');
  return data.scripts;
}

export async function restoreWorkspaceRecords(
  token: string,
  payload: {
    scripts: Array<{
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
    }>;
    keys: Array<{
      id: string;
      key: string;
      label: string;
      scriptId: string;
      hwid: string | null;
      active: boolean;
      expiresAt: string | null;
      createdAt: string;
      lastUsedAt: string | null;
      uses: number;
    }>;
  }
): Promise<{ scripts: ScriptItem[]; keys: AuthKeyItem[] }> {
  const res = await fetch('/api/workspace/restore', {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  const data = await readJsonSafe<{
    scripts?: ScriptItem[];
    keys?: AuthKeyItem[];
    error?: string;
  }>(res);
  if (!res.ok || !data.scripts || !data.keys) {
    throw new Error(data.error || 'Failed to restore workspace records');
  }
  return { scripts: data.scripts, keys: data.keys };
}

function createRandomUploadId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function uploadInChunks(
  token: string,
  payloadBytes: Uint8Array,
  meta: {
    name: string;
    description: string;
    requireAuth: boolean;
    obfuscatorEngine: HostedObfuscatorEngine;
    enableAntiEnvlog: boolean;
    sourceType: 'uploaded' | 'pasted';
    originalFilename: string | null;
  }
): Promise<ScriptItem> {
  const uploadId = createRandomUploadId();
  const totalChunks = Math.ceil(payloadBytes.byteLength / CHUNK_SIZE_BYTES);

  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE_BYTES;
    const end = Math.min(payloadBytes.byteLength, start + CHUNK_SIZE_BYTES);
    const slice = payloadBytes.slice(start, end);

    const { res: chunkRes, data: chunkData } = await fetchJsonWithRetry<{ error?: string }>(
      '/api/scripts/upload-chunk',
      {
        method: 'POST',
        headers: authHeaders(token, {
          'Content-Type': 'application/octet-stream',
          'X-Upload-Id': uploadId,
          'X-Chunk-Index': String(i),
          'X-Total-Chunks': String(totalChunks),
        }),
        body: slice,
      }
    );
    if (!chunkRes.ok) {
      throw new Error(chunkData.error || `Failed uploading chunk ${i + 1}`);
    }
  }

  const completeRes = await fetch('/api/scripts/upload-complete', {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      uploadId,
      name: meta.name,
      description: meta.description,
      requireAuth: meta.requireAuth,
      obfuscatorEngine: meta.obfuscatorEngine,
      enableAntiEnvlog: meta.enableAntiEnvlog,
      sourceType: meta.sourceType,
      originalFilename: meta.originalFilename,
    }),
  });
  const completeData = await readJsonSafe<{ script?: ScriptItem; error?: string }>(completeRes);
  if (!completeRes.ok || !completeData.script) {
    throw new Error(completeData.error || 'Failed to finalize uploaded script');
  }
  return completeData.script;
}

export async function createLoadstringScript(
  token: string,
  payload: {
    name: string;
    description: string;
    requireAuth: boolean;
    obfuscatorEngine: HostedObfuscatorEngine;
    enableAntiEnvlog: boolean;
    file: File | null;
    code: string;
  }
): Promise<ScriptItem> {
  if (payload.file) {
    if (payload.file.size > MAX_UPLOAD_BYTES) {
      throw new Error('File exceeds the 40 MB maximum limit.');
    }
    const safeFile = await snapshotPickedFile(payload.file);
    if (safeFile.size > CHUNK_SIZE_BYTES) {
      const buf = await readFileBytesSafe(safeFile);
      return uploadInChunks(token, buf, {
        name: payload.name,
        description: payload.description,
        requireAuth: payload.requireAuth,
        obfuscatorEngine: payload.obfuscatorEngine,
        enableAntiEnvlog: payload.enableAntiEnvlog,
        sourceType: 'uploaded',
        originalFilename: safeFile.name,
      });
    }

    const form = new FormData();
    form.append('name', payload.name);
    form.append('description', payload.description);
    form.append('requireAuth', String(payload.requireAuth));
    form.append('obfuscatorEngine', payload.obfuscatorEngine);
    form.append('enableAntiEnvlog', String(payload.enableAntiEnvlog));
    form.append('file', safeFile);
    const res = await fetch('/api/scripts', {
      method: 'POST',
      headers: authHeaders(token),
      body: form,
    });
    const data = await readJsonSafe<{ script?: ScriptItem; error?: string }>(res);
    if (!res.ok || !data.script) {
      throw new Error(data.error || 'Failed to create loadstring');
    }
    return data.script;
  }

  const encoded = new TextEncoder().encode(payload.code);
  if (encoded.byteLength > MAX_UPLOAD_BYTES) {
    throw new Error('Pasted code exceeds the 40 MB maximum limit.');
  }
  if (encoded.byteLength > CHUNK_SIZE_BYTES) {
    return uploadInChunks(token, encoded, {
      name: payload.name,
      description: payload.description,
      requireAuth: payload.requireAuth,
      obfuscatorEngine: payload.obfuscatorEngine,
      enableAntiEnvlog: payload.enableAntiEnvlog,
      sourceType: 'pasted',
      originalFilename: null,
    });
  }

  const res = await fetch('/api/scripts', {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      name: payload.name,
      description: payload.description,
      requireAuth: payload.requireAuth,
      obfuscatorEngine: payload.obfuscatorEngine,
      enableAntiEnvlog: payload.enableAntiEnvlog,
      code: payload.code,
    }),
  });
  const data = await readJsonSafe<{ script?: ScriptItem; error?: string }>(res);
  if (!res.ok || !data.script) {
    throw new Error(data.error || 'Failed to create loadstring');
  }
  return data.script;
}

export async function toggleScriptAuth(
  token: string,
  scriptId: string,
  requireAuth: boolean
): Promise<ScriptItem> {
  const res = await fetch(`/api/scripts/${encodeURIComponent(scriptId)}`, {
    method: 'PATCH',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({ requireAuth }),
  });
  const data = await readJsonSafe<{ script?: ScriptItem; error?: string }>(res);
  if (!res.ok || !data.script) {
    throw new Error(data.error || 'Failed to update script auth setting');
  }
  return data.script;
}

export async function deleteScript(token: string, scriptId: string): Promise<void> {
  const res = await fetch(`/api/scripts/${encodeURIComponent(scriptId)}`, {
    method: 'DELETE',
    headers: authHeaders(token),
  });
  const data = await readJsonSafe<{ error?: string }>(res);
  if (!res.ok) throw new Error(data.error || 'Failed to delete script');
}

export async function fetchKeys(token: string): Promise<AuthKeyItem[]> {
  const res = await fetch('/api/keys', { headers: authHeaders(token) });
  const data = await readJsonSafe<{ keys?: AuthKeyItem[]; error?: string }>(res);
  if (!res.ok || !data.keys) throw new Error(data.error || 'Failed to load auth keys');
  return data.keys;
}

export async function createKey(
  token: string,
  payload: { label: string; scriptId: string | 'ALL'; expiresInDays: number | null }
): Promise<AuthKeyItem> {
  const res = await fetch('/api/keys', {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  const data = await readJsonSafe<{ key?: AuthKeyItem; error?: string }>(res);
  if (!res.ok || !data.key) throw new Error(data.error || 'Failed to create key');
  return data.key;
}

export async function updateKey(
  token: string,
  keyId: string,
  payload: { active?: boolean; resetHwid?: boolean }
): Promise<AuthKeyItem> {
  const res = await fetch(`/api/keys/${encodeURIComponent(keyId)}`, {
    method: 'PATCH',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  const data = await readJsonSafe<{ key?: AuthKeyItem; error?: string }>(res);
  if (!res.ok || !data.key) throw new Error(data.error || 'Failed to update key');
  return data.key;
}

export async function deleteKey(token: string, keyId: string): Promise<void> {
  const res = await fetch(`/api/keys/${encodeURIComponent(keyId)}`, {
    method: 'DELETE',
    headers: authHeaders(token),
  });
  const data = await readJsonSafe<{ error?: string }>(res);
  if (!res.ok) throw new Error(data.error || 'Failed to delete key');
}

export async function fetchAccessLogs(token: string): Promise<AccessLogItem[]> {
  const res = await fetch('/api/logs', { headers: authHeaders(token) });
  const data = await readJsonSafe<{ logs?: AccessLogItem[]; error?: string }>(res);
  if (!res.ok || !data.logs) throw new Error(data.error || 'Failed to fetch logs');
  return data.logs;
}

export async function simulateLayer(
  token: string,
  scriptId: string,
  payload: { layer: 'layer1' | 'payload'; scriptKey?: string; hwid?: string }
): Promise<LayerSimulationResult> {
  const res = await fetch(`/api/inspector/${encodeURIComponent(scriptId)}/simulate`, {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  return readJsonSafe<LayerSimulationResult>(res);
}

async function uploadRawChunks(
  token: string,
  payloadBytes: Uint8Array,
  onProgress?: (percent: number, stage: string) => void
): Promise<string> {
  const uploadId = createRandomUploadId();
  const totalChunks = Math.ceil(payloadBytes.byteLength / CHUNK_SIZE_BYTES);

  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE_BYTES;
    const end = Math.min(payloadBytes.byteLength, start + CHUNK_SIZE_BYTES);
    const slice = payloadBytes.slice(start, end);

    onProgress?.(
      Math.round(((i + 0.5) / totalChunks) * 80),
      `Uploading chunk ${i + 1} of ${totalChunks}...`
    );

    const { res: chunkRes, data: chunkData } = await fetchJsonWithRetry<{ error?: string }>(
      '/api/scripts/upload-chunk',
      {
        method: 'POST',
        headers: authHeaders(token, {
          'Content-Type': 'application/octet-stream',
          'X-Upload-Id': uploadId,
          'X-Chunk-Index': String(i),
          'X-Total-Chunks': String(totalChunks),
        }),
        body: slice,
      }
    );
    if (!chunkRes.ok) {
      throw new Error(chunkData.error || `Failed uploading chunk ${i + 1}`);
    }
  }

  return uploadId;
}

export async function obfuscateLuaCode(
  token: string,
  payload: {
    code?: string;
    file?: File | null;
    engine: ObfuscatorEngine;
    seed?: string;
    enableAntiTamper: boolean;
    enableAntiHook: boolean;
    enableAntiDump: boolean;
    enableAntiEnvlog: boolean;
    preset?: MercuryPreset | OxyPreset | CirusTier | BoronidePreset | IronBrewPreset;
    target?: MercuryTarget;
  },
  onProgress?: (percent: number, stage: string) => void
): Promise<ObfuscateResult> {
  if (payload.file) {
    if (payload.file.size > MAX_UPLOAD_BYTES) {
      throw new Error('Uploaded file exceeds the 40 MB maximum limit.');
    }
    if (payload.file.size === 0) {
      throw new Error('Selected Lua file is empty.');
    }

    const safeFile = await snapshotPickedFile(payload.file);
    if (safeFile.size > CHUNK_SIZE_BYTES) {
      const buf = await readFileBytesSafe(safeFile);
      const uploadId = await uploadRawChunks(token, buf, onProgress);
      onProgress?.(90, 'Obfuscating uploaded script...');

      const completeRes = await fetch('/api/obfuscate/upload-complete', {
        method: 'POST',
        headers: authHeaders(token, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          uploadId,
          engine: payload.engine,
          seed: payload.seed,
          enableAntiTamper: payload.enableAntiTamper,
          enableAntiHook: payload.enableAntiHook,
          enableAntiDump: payload.enableAntiDump,
          enableAntiEnvlog: payload.enableAntiEnvlog,
          preset: payload.preset,
          target: payload.target,
        }),
      });
      const completeData = await readJsonSafe<ObfuscateResult & { error?: string }>(completeRes);
      if (!completeRes.ok || !completeData.code) {
        throw new Error(completeData.error || 'Failed to obfuscate uploaded Lua file');
      }
      onProgress?.(100, 'Complete');
      return completeData;
    }

    onProgress?.(50, 'Uploading & obfuscating file...');
    const form = new FormData();
    form.append('file', safeFile);
    form.append('engine', payload.engine);
    if (payload.seed) form.append('seed', payload.seed);
    if (payload.preset) form.append('preset', payload.preset);
    if (payload.target) form.append('target', payload.target);
    form.append('enableAntiTamper', String(payload.enableAntiTamper));
    form.append('enableAntiHook', String(payload.enableAntiHook));
    form.append('enableAntiDump', String(payload.enableAntiDump));
    form.append('enableAntiEnvlog', String(payload.enableAntiEnvlog));

    const res = await fetch('/api/obfuscate', {
      method: 'POST',
      headers: authHeaders(token),
      body: form,
    });
    const data = await readJsonSafe<ObfuscateResult & { error?: string }>(res);
    if (!res.ok || !data.code) {
      throw new Error(data.error || 'Failed to obfuscate Lua file');
    }
    onProgress?.(100, 'Complete');
    return data;
  }

  const code = payload.code || '';
  const encoded = new TextEncoder().encode(code);
  if (encoded.byteLength > MAX_UPLOAD_BYTES) {
    throw new Error('Input script exceeds the 40 MB maximum limit.');
  }

  if (encoded.byteLength > CHUNK_SIZE_BYTES) {
    const uploadId = await uploadRawChunks(token, encoded, onProgress);
    onProgress?.(90, 'Obfuscating script...');
    const completeRes = await fetch('/api/obfuscate/upload-complete', {
      method: 'POST',
      headers: authHeaders(token, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        uploadId,
        engine: payload.engine,
        seed: payload.seed,
        enableAntiTamper: payload.enableAntiTamper,
        enableAntiHook: payload.enableAntiHook,
        enableAntiDump: payload.enableAntiDump,
        enableAntiEnvlog: payload.enableAntiEnvlog,
        preset: payload.preset,
        target: payload.target,
      }),
    });
    const completeData = await readJsonSafe<ObfuscateResult & { error?: string }>(completeRes);
    if (!completeRes.ok || !completeData.code) {
      throw new Error(completeData.error || 'Failed to obfuscate Lua code');
    }
    onProgress?.(100, 'Complete');
    return completeData;
  }

  onProgress?.(50, 'Compiling & obfuscating...');
  const res = await fetch('/api/obfuscate', {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      code,
      engine: payload.engine,
      seed: payload.seed,
      enableAntiTamper: payload.enableAntiTamper,
      enableAntiHook: payload.enableAntiHook,
      enableAntiDump: payload.enableAntiDump,
      enableAntiEnvlog: payload.enableAntiEnvlog,
      preset: payload.preset,
      target: payload.target,
    }),
  });
  const data = await readJsonSafe<ObfuscateResult & { error?: string }>(res);
  if (!res.ok || !data.code) {
    throw new Error(data.error || 'Failed to obfuscate Lua code');
  }
  onProgress?.(100, 'Complete');
  return data;
}

const DOWNLOAD_SLICE_BYTES = 8 * 1024 * 1024;

async function fetchObfuscatedBufferChunks(
  token: string,
  downloadToken: string,
  expectedBytes: number
): Promise<ArrayBuffer[]> {
  const parts: ArrayBuffer[] = [];
  let offset = 0;
  let totalBytes = expectedBytes > 0 ? expectedBytes : DOWNLOAD_SLICE_BYTES;

  while (offset < totalBytes || parts.length === 0) {
    const res = await fetch(
      `/api/obfuscate/download/${encodeURIComponent(downloadToken)}?offset=${offset}&length=${DOWNLOAD_SLICE_BYTES}`,
      { headers: authHeaders(token) }
    );
    if (!res.ok) {
      const errData = await readJsonSafe<{ error?: string }>(res).catch(() => ({
        error: `Download failed (HTTP ${res.status})`,
      }));
      throw new Error(errData.error || `Failed to download obfuscated payload (HTTP ${res.status})`);
    }
    const headerTotal = Number(res.headers.get('X-Total-Bytes'));
    if (Number.isFinite(headerTotal) && headerTotal > 0) {
      totalBytes = headerTotal;
    }
    const chunk = await res.arrayBuffer();
    if (chunk.byteLength === 0) break;
    parts.push(chunk);
    offset += chunk.byteLength;
    if (offset >= totalBytes) break;
  }

  return parts;
}

export async function fetchFullObfuscatedBlob(
  token: string,
  result: ObfuscateResult
): Promise<Blob> {
  if (!result.downloadToken) {
    return new Blob([result.code], { type: 'text/plain;charset=utf-8' });
  }
  const parts = await fetchObfuscatedBufferChunks(token, result.downloadToken, result.outputBytes);
  return new Blob(parts, { type: 'text/plain;charset=utf-8' });
}

export async function fetchFullObfuscatedCode(
  token: string,
  result: ObfuscateResult
): Promise<string> {
  if (!result.downloadToken) {
    return result.code;
  }
  const blob = await fetchFullObfuscatedBlob(token, result);
  return blob.text();
}
