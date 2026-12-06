import type {
  AccessLogItem,
  AuthKeyItem,
  LayerSimulationResult,
  ObfuscateResult,
  ObfuscatorEngine,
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

export interface AuthSessionResponse {
  token: string;
  expiresAt: string;
  profile: UserProfile;
}

export async function exchangeFirebaseIdToken(idToken: string): Promise<AuthSessionResponse> {
  const res = await fetch('/api/auth/firebase-session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ idToken }),
  });
  const data = await readJsonSafe<AuthSessionResponse & { error?: string }>(res);
  if (!res.ok || !data.token || !data.profile) {
    throw new Error(data.error || 'Failed to verify Google/Firebase session');
  }
  return { token: data.token, expiresAt: data.expiresAt, profile: data.profile };
}

export async function loginWithPassword(
  email: string,
  password: string
): Promise<AuthSessionResponse> {
  const res = await fetch('/api/auth/password-login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const data = await readJsonSafe<AuthSessionResponse & { error?: string }>(res);
  if (!res.ok || !data.token || !data.profile) {
    throw new Error(data.error || 'Invalid email or password');
  }
  return { token: data.token, expiresAt: data.expiresAt, profile: data.profile };
}

export async function registerWithPassword(
  displayName: string,
  email: string,
  password: string
): Promise<AuthSessionResponse> {
  const res = await fetch('/api/auth/password-register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ displayName, email, password }),
  });
  const data = await readJsonSafe<AuthSessionResponse & { error?: string }>(res);
  if (!res.ok || !data.token || !data.profile) {
    throw new Error(data.error || 'Failed to register account');
  }
  return { token: data.token, expiresAt: data.expiresAt, profile: data.profile };
}

export async function fetchProfile(token: string): Promise<UserProfile> {
  const res = await fetch('/api/profile', { headers: authHeaders(token) });
  const data = await readJsonSafe<{ profile?: UserProfile; error?: string }>(res);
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
  const res = await fetch('/api/profile', {
    method: 'PATCH',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(updates),
  });
  const data = await readJsonSafe<{ profile?: UserProfile; error?: string }>(res);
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
  const res = await fetch('/api/scripts', { headers: authHeaders(token) });
  const data = await readJsonSafe<{ scripts?: ScriptItem[]; error?: string }>(res);
  if (!res.ok || !data.scripts) throw new Error(data.error || 'Failed to load scripts');
  return data.scripts;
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

    const chunkRes = await fetch('/api/scripts/upload-chunk', {
      method: 'POST',
      headers: authHeaders(token, {
        'Content-Type': 'application/octet-stream',
        'X-Upload-Id': uploadId,
        'X-Chunk-Index': String(i),
        'X-Total-Chunks': String(totalChunks),
      }),
      body: slice,
    });
    const chunkData = await readJsonSafe<{ error?: string }>(chunkRes);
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
    file: File | null;
    code: string;
  }
): Promise<ScriptItem> {
  if (payload.file) {
    if (payload.file.size > MAX_UPLOAD_BYTES) {
      throw new Error('File exceeds the 40 MB maximum limit.');
    }
    if (payload.file.size > CHUNK_SIZE_BYTES) {
      const buf = new Uint8Array(await payload.file.arrayBuffer());
      return uploadInChunks(token, buf, {
        name: payload.name,
        description: payload.description,
        requireAuth: payload.requireAuth,
        sourceType: 'uploaded',
        originalFilename: payload.file.name,
      });
    }

    const form = new FormData();
    form.append('name', payload.name);
    form.append('description', payload.description);
    form.append('requireAuth', String(payload.requireAuth));
    form.append('file', payload.file);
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
  payload: { layer: 'layer1' | 'layer2' | 'layer3'; scriptKey?: string; hwid?: string }
): Promise<LayerSimulationResult> {
  const res = await fetch(`/api/inspector/${encodeURIComponent(scriptId)}/simulate`, {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  return readJsonSafe<LayerSimulationResult>(res);
}

export async function obfuscateLuaCode(
  token: string,
  payload: {
    code: string;
    engine: ObfuscatorEngine;
    seed?: string;
    enableAntiTamper: boolean;
    enableAntiHook: boolean;
    enableAntiDump: boolean;
  }
): Promise<ObfuscateResult> {
  const res = await fetch('/api/obfuscate', {
    method: 'POST',
    headers: authHeaders(token, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  const data = await readJsonSafe<ObfuscateResult & { error?: string }>(res);
  if (!res.ok || !data.code) {
    throw new Error(data.error || 'Failed to obfuscate Lua code');
  }
  return data;
}
