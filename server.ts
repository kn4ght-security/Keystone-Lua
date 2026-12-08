import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import multer from 'multer';
import path from 'path';
import {
  registerAuthRoutes,
  verifySessionToken,
  type AuthedRequest,
} from './server/authRoutes.ts';
import {
  buildFullObfuscatedScriptForEngine,
  buildLoadstringCode,
  buildProtectedAuthBridgeForEngine,
  obfuscateLuaStandaloneAsync,
  render403UnauthorizedHtml,
  type StandaloneObfuscatorEngine,
} from './server/luaObfuscator.ts';
import {
  MAX_UPLOAD_BYTES,
  SCRIPT_ID_REGEX,
  appendAccessLog,
  createAuthKey,
  createScriptRecord,
  deleteKeyRecord,
  deleteScriptRecord,
  getScriptById,
  getScriptSource,
  incrementScriptCounter,
  listAccessLogs,
  listKeys,
  listScripts,
  resetKeyHwid,
  restoreAuthKeyRecord,
  restoreScriptRecord,
  toggleKeyActive,
  updateScriptSettings,
  verifyLuaAuthKey,
  type HostedObfuscatorEngine,
} from './server/storage.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Server-side HMAC secret (read from env or ephemeral CSPRNG fallback in memory)
const SERVER_HMAC_SECRET =
  process.env.LUA_HMAC_SECRET && process.env.LUA_HMAC_SECRET.trim().length >= 16
    ? process.env.LUA_HMAC_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

// Temporary chunked upload sessions for large scripts up to 40 MB (avoids 32 MB proxy cap)
interface PendingUpload {
  uid: string;
  chunks: Map<number, Buffer>;
  totalChunks: number;
  totalBytes: number;
  expiresAt: number;
}
const pendingUploads = new Map<string, PendingUpload>();

// Temporary download buffers for oversized obfuscated outputs (> 12 MB)
interface PendingObfuscatedDownload {
  uid: string;
  content: Buffer;
  expiresAt: number;
}
const pendingObfuscatedDownloads = new Map<string, PendingObfuscatedDownload>();
const INLINE_OBFUSCATE_RESPONSE_BYTES = 12 * 1024 * 1024;
const OBFUSCATE_DOWNLOAD_SLICE_MAX = 12 * 1024 * 1024;

function cleanupExpiredState(): void {
  const now = Date.now();
  for (const [uploadId, entry] of pendingUploads.entries()) {
    if (entry.expiresAt < now) {
      pendingUploads.delete(uploadId);
    }
  }
  for (const [downloadToken, entry] of pendingObfuscatedDownloads.entries()) {
    if (entry.expiresAt < now) {
      pendingObfuscatedDownloads.delete(downloadToken);
    }
  }
}
setInterval(cleanupExpiredState, 60_000).unref();

function requireWorkspaceAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const claims = verifySessionToken(SERVER_HMAC_SECRET, req.headers.authorization);
  if (!claims) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  req.authUid = claims.uid;
  next();
}

function getRequestOrigin(req: Request): string {
  const protoHeader = (req.headers['x-forwarded-proto'] as string | undefined) || req.protocol || 'http';
  const proto = protoHeader.split(',')[0].trim();
  const hostHeader =
    (req.headers['x-forwarded-host'] as string | undefined) || req.headers.host || `localhost:${PORT}`;
  const host = hostHeader.split(',')[0].trim();
  return `${proto}://${host}`;
}

function isBrowserRequest(req: Request): boolean {
  if (req.query.simulate === 'lua') return false;
  if (req.query.protected_loop !== undefined || req.query.browser === '1') {
    return true;
  }

  // Explicit Roblox / Lua executor headers always bypass Layer 1 browser block
  if (
    req.headers['x-lua-bootstrap'] ||
    req.headers['roblox-id'] ||
    req.headers['syn-fingerprint'] ||
    req.headers['exploit-guid'] ||
    req.headers['krnl-hwid'] ||
    req.headers['delta-fingerprint'] ||
    req.headers['wave-fingerprint'] ||
    req.headers['codex-fingerprint']
  ) {
    return false;
  }

  const accept = String(req.headers.accept || '').toLowerCase();
  const ua = String(req.headers['user-agent'] || '').toLowerCase();
  const secFetchDest = String(req.headers['sec-fetch-dest'] || '').toLowerCase();
  const secFetchMode = String(req.headers['sec-fetch-mode'] || '').toLowerCase();

  // Real browser document/iframe navigations send Sec-Fetch navigation headers
  if (
    secFetchDest === 'document' ||
    secFetchDest === 'iframe' ||
    secFetchMode === 'navigate'
  ) {
    return true;
  }

  // Roblox / executor User-Agents always bypass Layer 1 even if WinInet/OkHttp includes text/html in Accept
  if (
    ua.includes('roblox') ||
    ua.includes('wininet') ||
    ua.includes('synapse') ||
    ua.includes('krnl') ||
    ua.includes('fluxus') ||
    ua.includes('solara') ||
    ua.includes('wave') ||
    ua.includes('delta') ||
    ua.includes('codex') ||
    ua.includes('hydrogen') ||
    ua.includes('arceus') ||
    ua.includes('xeno') ||
    ua.includes('swift') ||
    ua.includes('awp') ||
    ua.includes('zenith') ||
    ua.includes('velocity') ||
    ua.includes('valex') ||
    ua.includes('ronix') ||
    ua.includes('bunni') ||
    ua.includes('argon') ||
    ua.includes('celery') ||
    ua.includes('nezur') ||
    ua.includes('zorara') ||
    ua.includes('okhttp') ||
    ua.includes('keystone-lua')
  ) {
    return false;
  }

  // Standard browsers without Sec-Fetch headers still send Accept: text/html
  if (accept.includes('text/html') || accept.includes('application/xhtml+xml')) {
    return true;
  }

  return false;
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);

  // Support up to 40MB pasted scripts + JSON metadata
  app.use(express.json({ limit: '42mb' }));

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_UPLOAD_BYTES,
      files: 1,
    },
  });

  // Authentication & User Profile routes (Google/Firebase, Email/Password)
  registerAuthRoutes(app, SERVER_HMAC_SECRET, requireWorkspaceAuth);

  // List hosted scripts in Script Vault
  app.get('/api/scripts', requireWorkspaceAuth, (req, res) => {
    const origin = getRequestOrigin(req);
    const scripts = listScripts().map((record) => ({
      ...record,
      endpointUrl: `${origin}/loader/V1/public/${record.id}.lua`,
      protectedUrl: `${origin}/loader/V1/protected/${record.id}.lua`,
      loadstring: buildLoadstringCode(origin, record.id, record.requireAuth),
    }));
    res.json({ scripts, maxUploadBytes: MAX_UPLOAD_BYTES });
  });

  // Rehydrate missing scripts & keys from client Firestore backup after container restarts
  app.post('/api/workspace/restore', requireWorkspaceAuth, (req, res) => {
    const body = (req.body || {}) as {
      scripts?: Array<{
        id?: unknown;
        name?: unknown;
        description?: unknown;
        requireAuth?: unknown;
        obfuscatorEngine?: unknown;
        sizeBytes?: unknown;
        sourceType?: unknown;
        originalFilename?: unknown;
        sha256?: unknown;
        createdAt?: unknown;
        updatedAt?: unknown;
        sourceCode?: unknown;
      }>;
      keys?: Array<{
        id?: unknown;
        key?: unknown;
        label?: unknown;
        scriptId?: unknown;
        hwid?: unknown;
        active?: unknown;
        expiresAt?: unknown;
        createdAt?: unknown;
        lastUsedAt?: unknown;
        uses?: unknown;
      }>;
    };

    if (Array.isArray(body.scripts)) {
      for (const item of body.scripts) {
        if (
          typeof item?.id === 'string' &&
          typeof item?.name === 'string' &&
          typeof item?.sourceCode === 'string' &&
          item.sourceCode.length > 0
        ) {
          restoreScriptRecord({
            id: item.id,
            name: item.name,
            description: typeof item.description === 'string' ? item.description : '',
            requireAuth: Boolean(item.requireAuth),
            obfuscatorEngine: item.obfuscatorEngine === 'catph' ? 'catph' : 'azt',
            sizeBytes: typeof item.sizeBytes === 'number' ? item.sizeBytes : item.sourceCode.length,
            sourceType: item.sourceType === 'uploaded' ? 'uploaded' : 'pasted',
            originalFilename:
              typeof item.originalFilename === 'string' && item.originalFilename.trim()
                ? item.originalFilename.trim()
                : null,
            sha256: typeof item.sha256 === 'string' ? item.sha256 : '',
            createdAt:
              typeof item.createdAt === 'string' ? item.createdAt : new Date().toISOString(),
            updatedAt:
              typeof item.updatedAt === 'string' ? item.updatedAt : new Date().toISOString(),
            sourceCode: item.sourceCode,
          });
        }
      }
    }

    if (Array.isArray(body.keys)) {
      for (const k of body.keys) {
        if (
          typeof k?.id === 'string' &&
          typeof k?.key === 'string' &&
          typeof k?.label === 'string'
        ) {
          restoreAuthKeyRecord({
            id: k.id,
            key: k.key,
            label: k.label,
            scriptId: typeof k.scriptId === 'string' ? k.scriptId : 'ALL',
            hwid: typeof k.hwid === 'string' && k.hwid.trim() ? k.hwid.trim() : null,
            active: typeof k.active === 'boolean' ? k.active : true,
            expiresAt: typeof k.expiresAt === 'string' && k.expiresAt.trim() ? k.expiresAt : null,
            createdAt: typeof k.createdAt === 'string' ? k.createdAt : new Date().toISOString(),
            lastUsedAt:
              typeof k.lastUsedAt === 'string' && k.lastUsedAt.trim() ? k.lastUsedAt : null,
            uses: typeof k.uses === 'number' ? k.uses : 0,
          });
        }
      }
    }

    const origin = getRequestOrigin(req);
    const scripts = listScripts().map((record) => ({
      ...record,
      endpointUrl: `${origin}/loader/V1/public/${record.id}.lua`,
      protectedUrl: `${origin}/loader/V1/protected/${record.id}.lua`,
      loadstring: buildLoadstringCode(origin, record.id, record.requireAuth),
    }));
    res.json({ scripts, keys: listKeys() });
  });

  // Create script via JSON (pasted code) or multipart upload (file up to 40 MB)
  app.post(
    '/api/scripts',
    requireWorkspaceAuth,
    (req, res, next) => {
      const contentType = req.headers['content-type'] || '';
      if (contentType.includes('multipart/form-data')) {
        upload.single('file')(req, res, (err: unknown) => {
          if (err) {
            if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
              res.status(413).json({
                error: 'Uploaded file exceeds the 40 MB maximum size limit.',
              });
              return;
            }
            res.status(400).json({
              error: err instanceof Error ? err.message : 'File upload failed',
            });
            return;
          }
          next();
        });
      } else {
        next();
      }
    },
    (req, res) => {
      const body = (req.body || {}) as Record<string, unknown>;
      const rawName = typeof body.name === 'string' ? body.name.trim() : '';
      const rawDescription = typeof body.description === 'string' ? body.description.trim() : '';
      const requireAuth =
        body.requireAuth === true || body.requireAuth === 'true' || body.requireAuth === '1';
      const obfuscatorEngine: HostedObfuscatorEngine =
        body.obfuscatorEngine === 'catph' ? 'catph' : 'azt';

      if (!rawName || rawName.length > 100) {
        res.status(400).json({ error: 'Script name is required (max 100 characters).' });
        return;
      }
      if (rawDescription.length > 1000) {
        res.status(400).json({ error: 'Description cannot exceed 1000 characters.' });
        return;
      }

      let codeBuffer: Buffer | null = null;
      let sourceType: 'pasted' | 'uploaded' = 'pasted';
      let originalFilename: string | null = null;

      if (req.file) {
        codeBuffer = req.file.buffer;
        sourceType = 'uploaded';
        originalFilename = path.basename(req.file.originalname).slice(0, 120);
      } else if (typeof body.code === 'string' && body.code.trim().length > 0) {
        codeBuffer = Buffer.from(body.code, 'utf8');
        sourceType = 'pasted';
      }

      if (!codeBuffer || codeBuffer.byteLength === 0) {
        res.status(400).json({
          error: 'Please paste Lua code or upload a Lua script file.',
        });
        return;
      }

      if (codeBuffer.byteLength > MAX_UPLOAD_BYTES) {
        res.status(413).json({
          error: 'Script exceeds the 40 MB maximum limit.',
        });
        return;
      }

      try {
        const record = createScriptRecord({
          name: rawName,
          description: rawDescription,
          codeBuffer,
          requireAuth,
          obfuscatorEngine,
          sourceType,
          originalFilename,
        });
        const origin = getRequestOrigin(req);
        res.status(201).json({
          script: {
            ...record,
            endpointUrl: `${origin}/loader/V1/public/${record.id}.lua`,
            protectedUrl: `${origin}/loader/V1/protected/${record.id}.lua`,
            loadstring: buildLoadstringCode(origin, record.id, record.requireAuth),
          },
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to create loadstring',
        });
      }
    }
  );

  // Chunked upload endpoints (supports full 40 MB files across 32 MB proxy limits)
  app.post(
    '/api/scripts/upload-chunk',
    requireWorkspaceAuth,
    express.raw({ type: 'application/octet-stream', limit: '6mb' }),
    (req: AuthedRequest, res) => {
      const uploadId = String(req.headers['x-upload-id'] || '').trim();
      const chunkIndex = Number(req.headers['x-chunk-index']);
      const totalChunks = Number(req.headers['x-total-chunks']);

      if (!/^[a-f0-9]{16,64}$/.test(uploadId)) {
        res.status(400).json({ error: 'Invalid upload ID' });
        return;
      }
      if (
        !Number.isInteger(chunkIndex) ||
        !Number.isInteger(totalChunks) ||
        chunkIndex < 0 ||
        totalChunks <= 0 ||
        totalChunks > 20 ||
        chunkIndex >= totalChunks
      ) {
        res.status(400).json({ error: 'Invalid chunk index or count' });
        return;
      }

      const chunkBuf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (chunkBuf.byteLength === 0) {
        res.status(400).json({ error: 'Empty chunk payload' });
        return;
      }

      let session = pendingUploads.get(uploadId);
      if (!session) {
        session = {
          uid: req.authUid || 'anonymous',
          chunks: new Map<number, Buffer>(),
          totalChunks,
          totalBytes: 0,
          expiresAt: Date.now() + 10 * 60_000,
        };
        pendingUploads.set(uploadId, session);
      } else if (session.uid !== (req.authUid || 'anonymous')) {
        res.status(403).json({ error: 'Upload session belongs to another user.' });
        return;
      }

      const prevChunk = session.chunks.get(chunkIndex);
      const nextTotalBytes =
        session.totalBytes - (prevChunk ? prevChunk.byteLength : 0) + chunkBuf.byteLength;
      if (nextTotalBytes > MAX_UPLOAD_BYTES) {
        pendingUploads.delete(uploadId);
        res.status(413).json({ error: 'Uploaded file exceeds the 40 MB maximum limit.' });
        return;
      }

      session.chunks.set(chunkIndex, chunkBuf);
      session.totalBytes = nextTotalBytes;
      session.expiresAt = Date.now() + 10 * 60_000;

      res.json({ received: chunkIndex, totalBytes: session.totalBytes });
    }
  );

  app.post('/api/scripts/upload-complete', requireWorkspaceAuth, (req: AuthedRequest, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const uploadId = typeof body.uploadId === 'string' ? body.uploadId.trim() : '';
    const rawName = typeof body.name === 'string' ? body.name.trim() : '';
    const rawDescription = typeof body.description === 'string' ? body.description.trim() : '';
    const requireAuth =
      body.requireAuth === true || body.requireAuth === 'true' || body.requireAuth === '1';
    const obfuscatorEngine: HostedObfuscatorEngine =
      body.obfuscatorEngine === 'catph' ? 'catph' : 'azt';
    const sourceType = body.sourceType === 'uploaded' ? 'uploaded' : 'pasted';
    const originalFilename =
      typeof body.originalFilename === 'string' && body.originalFilename.trim()
        ? path.basename(body.originalFilename.trim()).slice(0, 120)
        : null;

    if (!rawName || rawName.length > 100) {
      res.status(400).json({ error: 'Script name is required (max 100 characters).' });
      return;
    }

    const session = pendingUploads.get(uploadId);
    if (!session) {
      res.status(400).json({ error: 'Upload session not found or expired.' });
      return;
    }
    if (session.uid !== (req.authUid || 'anonymous')) {
      res.status(403).json({ error: 'Upload session belongs to another user.' });
      return;
    }

    const ordered: Buffer[] = [];
    for (let i = 0; i < session.totalChunks; i++) {
      const part = session.chunks.get(i);
      if (!part) {
        res.status(400).json({ error: `Missing upload chunk ${i + 1} of ${session.totalChunks}` });
        return;
      }
      ordered.push(part);
    }

    pendingUploads.delete(uploadId);
    const fullBuffer = Buffer.concat(ordered);

    if (fullBuffer.byteLength === 0) {
      res.status(400).json({ error: 'Uploaded payload is empty.' });
      return;
    }
    if (fullBuffer.byteLength > MAX_UPLOAD_BYTES) {
      res.status(413).json({ error: 'Script exceeds the 40 MB maximum limit.' });
      return;
    }

    try {
      const record = createScriptRecord({
        name: rawName,
        description: rawDescription,
        codeBuffer: fullBuffer,
        requireAuth,
        obfuscatorEngine,
        sourceType,
        originalFilename,
      });
      const origin = getRequestOrigin(req);
      res.status(201).json({
        script: {
          ...record,
          endpointUrl: `${origin}/loader/V1/public/${record.id}.lua`,
          protectedUrl: `${origin}/loader/V1/protected/${record.id}.lua`,
          loadstring: buildLoadstringCode(origin, record.id, record.requireAuth),
        },
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to finalize uploaded script',
      });
    }
  });

  app.patch('/api/scripts/:scriptId', requireWorkspaceAuth, (req, res) => {
    const { scriptId } = req.params;
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(400).json({ error: 'Invalid script ID' });
      return;
    }
    const body = req.body as { requireAuth?: unknown; obfuscatorEngine?: unknown };
    const updates: { requireAuth?: boolean; obfuscatorEngine?: HostedObfuscatorEngine } = {};
    if (typeof body.requireAuth === 'boolean') {
      updates.requireAuth = body.requireAuth;
    }
    if (body.obfuscatorEngine === 'azt' || body.obfuscatorEngine === 'catph') {
      updates.obfuscatorEngine = body.obfuscatorEngine;
    }
    if (updates.requireAuth === undefined && updates.obfuscatorEngine === undefined) {
      res.status(400).json({ error: 'requireAuth or obfuscatorEngine is required' });
      return;
    }
    const updated = updateScriptSettings(scriptId, updates);
    if (!updated) {
      res.status(404).json({ error: 'Script not found' });
      return;
    }
    const origin = getRequestOrigin(req);
    res.json({
      script: {
        ...updated,
        endpointUrl: `${origin}/loader/V1/public/${updated.id}.lua`,
        protectedUrl: `${origin}/loader/V1/protected/${updated.id}.lua`,
        loadstring: buildLoadstringCode(origin, updated.id, updated.requireAuth),
      },
    });
  });

  app.delete('/api/scripts/:scriptId', requireWorkspaceAuth, (req, res) => {
    const { scriptId } = req.params;
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(400).json({ error: 'Invalid script ID' });
      return;
    }
    const ok = deleteScriptRecord(scriptId);
    if (!ok) {
      res.status(404).json({ error: 'Script not found' });
      return;
    }
    res.json({ deleted: true });
  });

  // Auth Keys CRUD
  app.get('/api/keys', requireWorkspaceAuth, (_req, res) => {
    res.json({ keys: listKeys() });
  });

  app.post('/api/keys', requireWorkspaceAuth, (req, res) => {
    const body = req.body as {
      label?: unknown;
      scriptId?: unknown;
      expiresInDays?: unknown;
    };
    const label = typeof body.label === 'string' ? body.label.trim().slice(0, 80) : '';
    const scriptId = typeof body.scriptId === 'string' ? body.scriptId.trim() : 'ALL';
    if (!label) {
      res.status(400).json({ error: 'Key label is required' });
      return;
    }
    if (scriptId !== 'ALL' && !SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(400).json({ error: 'Invalid script target' });
      return;
    }
    if (scriptId !== 'ALL' && !getScriptById(scriptId)) {
      res.status(404).json({ error: 'Target script not found' });
      return;
    }
    const expiresInDays =
      typeof body.expiresInDays === 'number' && body.expiresInDays > 0
        ? Math.min(3650, Math.floor(body.expiresInDays))
        : null;

    const created = createAuthKey({ label, scriptId, expiresInDays });
    res.status(201).json({ key: created });
  });

  app.patch('/api/keys/:keyId', requireWorkspaceAuth, (req, res) => {
    const { keyId } = req.params;
    const body = req.body as { active?: unknown; resetHwid?: unknown };
    if (body.resetHwid === true) {
      const updated = resetKeyHwid(keyId);
      if (!updated) {
        res.status(404).json({ error: 'Key not found' });
        return;
      }
      res.json({ key: updated });
      return;
    }
    if (typeof body.active === 'boolean') {
      const updated = toggleKeyActive(keyId, body.active);
      if (!updated) {
        res.status(404).json({ error: 'Key not found' });
        return;
      }
      res.json({ key: updated });
      return;
    }
    res.status(400).json({ error: 'No valid update field provided' });
  });

  app.delete('/api/keys/:keyId', requireWorkspaceAuth, (req, res) => {
    const { keyId } = req.params;
    const ok = deleteKeyRecord(keyId);
    if (!ok) {
      res.status(404).json({ error: 'Key not found' });
      return;
    }
    res.json({ deleted: true });
  });

  function parseBoolOption(val: unknown, fallback: boolean): boolean {
    if (typeof val === 'boolean') return val;
    if (val === 'true' || val === '1') return true;
    if (val === 'false' || val === '0') return false;
    return fallback;
  }

  async function executeStandaloneObfuscation(
    res: Response,
    uid: string,
    source: string,
    body: Record<string, unknown>
  ): Promise<void> {
    const rawEngine = typeof body.engine === 'string' ? body.engine.trim() : 'catph';
    const engine: StandaloneObfuscatorEngine =
      rawEngine === 'catph' || rawEngine === 'azt' || rawEngine === 'streaming'
        ? rawEngine
        : 'catph';

    let seed: number | undefined;
    if (typeof body.seed === 'number' && Number.isFinite(body.seed)) {
      seed = body.seed;
    } else if (typeof body.seed === 'string' && body.seed.trim()) {
      const parsedSeed = Number(body.seed.trim());
      if (Number.isFinite(parsedSeed)) {
        seed = parsedSeed;
      }
    }

    try {
      const result = await obfuscateLuaStandaloneAsync({
        source,
        engine,
        seed,
        enableAntiTamper: parseBoolOption(body.enableAntiTamper, true),
        enableAntiHook: parseBoolOption(body.enableAntiHook, true),
        enableAntiDump: parseBoolOption(body.enableAntiDump, true),
      });

      const outputBuf = Buffer.from(result.code, 'utf8');
      if (outputBuf.byteLength > INLINE_OBFUSCATE_RESPONSE_BYTES) {
        const downloadToken = crypto.randomBytes(16).toString('hex');
        pendingObfuscatedDownloads.set(downloadToken, {
          uid,
          content: outputBuf,
          expiresAt: Date.now() + 15 * 60_000,
        });
        res.json({
          ...result,
          code: result.code.slice(0, 240_000),
          truncatedPreview: true,
          downloadToken,
        });
        return;
      }

      res.json(result);
    } catch (err) {
      res.status(400).json({
        error:
          err instanceof Error
            ? `Obfuscation failed: ${err.message}`
            : 'Failed to obfuscate Lua code.',
      });
    }
  }

  // Standalone Lua Obfuscator endpoint (supports JSON or multipart/form-data up to 40 MB)
  app.post(
    '/api/obfuscate',
    requireWorkspaceAuth,
    (req, res, next) => {
      const contentType = req.headers['content-type'] || '';
      if (contentType.includes('multipart/form-data')) {
        upload.single('file')(req, res, (err: unknown) => {
          if (err) {
            if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
              res.status(413).json({
                error: 'Uploaded file exceeds the 40 MB maximum size limit.',
              });
              return;
            }
            res.status(400).json({
              error: err instanceof Error ? err.message : 'File upload failed',
            });
            return;
          }
          next();
        });
      } else {
        next();
      }
    },
    async (req: AuthedRequest, res) => {
      const body = (req.body || {}) as Record<string, unknown>;
      let code = '';
      if (req.file) {
        if (req.file.buffer.byteLength > MAX_UPLOAD_BYTES) {
          res.status(413).json({ error: 'Input script exceeds the 40 MB maximum limit.' });
          return;
        }
        code = req.file.buffer.toString('utf8');
      } else if (typeof body.code === 'string') {
        code = body.code;
      }

      if (!code.trim()) {
        res.status(400).json({ error: 'Please paste or upload Lua source code to obfuscate.' });
        return;
      }

      const byteLen = Buffer.byteLength(code, 'utf8');
      if (byteLen > MAX_UPLOAD_BYTES) {
        res.status(413).json({ error: 'Input script exceeds the 40 MB maximum limit.' });
        return;
      }

      await executeStandaloneObfuscation(res, req.authUid || 'anonymous', code, body);
    }
  );

  // Finalize chunked upload for Standalone Obfuscator (up to 40 MB)
  app.post(
    '/api/obfuscate/upload-complete',
    requireWorkspaceAuth,
    async (req: AuthedRequest, res) => {
      const body = (req.body || {}) as Record<string, unknown>;
      const uploadId = typeof body.uploadId === 'string' ? body.uploadId.trim() : '';

      if (!/^[a-f0-9]{16,64}$/.test(uploadId)) {
        res.status(400).json({ error: 'Invalid upload ID.' });
        return;
      }

      const session = pendingUploads.get(uploadId);
      if (!session) {
        res.status(400).json({ error: 'Upload session not found or expired.' });
        return;
      }
      if (session.uid !== (req.authUid || 'anonymous')) {
        res.status(403).json({ error: 'Upload session belongs to another user.' });
        return;
      }

      const ordered: Buffer[] = [];
      for (let i = 0; i < session.totalChunks; i++) {
        const part = session.chunks.get(i);
        if (!part) {
          res
            .status(400)
            .json({ error: `Missing upload chunk ${i + 1} of ${session.totalChunks}` });
          return;
        }
        ordered.push(part);
      }

      pendingUploads.delete(uploadId);
      const fullBuffer = Buffer.concat(ordered);
      if (fullBuffer.byteLength === 0) {
        res.status(400).json({ error: 'Uploaded payload is empty.' });
        return;
      }
      if (fullBuffer.byteLength > MAX_UPLOAD_BYTES) {
        res.status(413).json({ error: 'Input script exceeds the 40 MB maximum limit.' });
        return;
      }

      const code = fullBuffer.toString('utf8');
      if (!code.trim()) {
        res.status(400).json({ error: 'Uploaded Lua file is empty.' });
        return;
      }

      await executeStandaloneObfuscation(res, req.authUid || 'anonymous', code, body);
    }
  );

  // Chunked download endpoint for oversized obfuscated outputs (> 12 MB)
  app.get(
    '/api/obfuscate/download/:downloadToken',
    requireWorkspaceAuth,
    (req: AuthedRequest, res) => {
      const downloadToken = String(req.params.downloadToken || '').trim();
      if (!/^[a-f0-9]{32}$/.test(downloadToken)) {
        res.status(400).json({ error: 'Invalid download token.' });
        return;
      }

      const entry = pendingObfuscatedDownloads.get(downloadToken);
      if (!entry || entry.expiresAt < Date.now()) {
        pendingObfuscatedDownloads.delete(downloadToken);
        res.status(404).json({ error: 'Obfuscated output expired. Please re-run obfuscation.' });
        return;
      }
      if (entry.uid !== (req.authUid || 'anonymous')) {
        res.status(403).json({ error: 'Download token belongs to another user.' });
        return;
      }

      const totalBytes = entry.content.byteLength;
      const rawOffset = Number(req.query.offset ?? 0);
      const rawLength = Number(req.query.length ?? 8 * 1024 * 1024);

      if (!Number.isInteger(rawOffset) || rawOffset < 0 || rawOffset > totalBytes) {
        res.status(400).json({ error: 'Invalid byte offset.' });
        return;
      }
      if (!Number.isInteger(rawLength) || rawLength <= 0) {
        res.status(400).json({ error: 'Invalid slice length.' });
        return;
      }

      const boundedLength = Math.min(rawLength, OBFUSCATE_DOWNLOAD_SLICE_MAX);
      const end = Math.min(totalBytes, rawOffset + boundedLength);
      const slice = entry.content.subarray(rawOffset, end);

      res
        .status(200)
        .setHeader('Cache-Control', 'no-store')
        .setHeader('Content-Type', 'application/octet-stream')
        .setHeader('X-Total-Bytes', String(totalBytes))
        .send(slice);
    }
  );

  // Access Audit Log listing
  app.get('/api/logs', requireWorkspaceAuth, (_req, res) => {
    res.json({ logs: listAccessLogs() });
  });

  // Protection Inspector simulator (403 Endpoint & Full Obfuscated Script)
  app.post('/api/inspector/:scriptId/simulate', requireWorkspaceAuth, async (req, res) => {
    const { scriptId } = req.params;
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(400).json({ error: 'Invalid script ID' });
      return;
    }

    const script = getScriptById(scriptId);
    if (!script) {
      res.status(404).json({ error: 'Script not found' });
      return;
    }

    const body = (req.body || {}) as {
      layer?: unknown;
      scriptKey?: unknown;
      hwid?: unknown;
    };
    const layer = body.layer === 'layer1' || body.layer === 'payload' ? body.layer : 'payload';
    const origin = getRequestOrigin(req);

    if (layer === 'layer1') {
      const html = render403UnauthorizedHtml({
        origin,
        scriptId: script.id,
        scriptName: script.name,
        requireAuth: script.requireAuth,
        loopedFromProtected: false,
      });
      res.json({
        layer: 'layer1',
        httpStatus: 403,
        contentType: 'text/html; charset=utf-8',
        preview: html,
        loadstring: buildLoadstringCode(origin, script.id, script.requireAuth),
      });
      return;
    }

    let keyLabel = 'Public Access';
    if (script.requireAuth) {
      const providedKey = typeof body.scriptKey === 'string' ? body.scriptKey : undefined;
      const hwid = typeof body.hwid === 'string' ? body.hwid : undefined;
      const authCheck = verifyLuaAuthKey(providedKey, script.id, hwid);
      if (!authCheck.valid) {
        res.json({
          layer: 'payload',
          httpStatus: 403,
          contentType: 'text/plain; charset=utf-8',
          preview: `-- [403_PROTECTED_LOADER]\nreturn (function() return error("[Keystone Auth] ${authCheck.reason}", 0) end)()`,
          error: authCheck.reason,
        });
        return;
      }
      keyLabel = authCheck.keyRecord?.label || 'Verified Key';
    }

    const source = getScriptSource(script.id);
    if (source === null) {
      res.status(404).json({
        layer: 'payload',
        httpStatus: 404,
        preview: '-- [404] Script payload missing',
        error: 'Script payload missing',
      });
      return;
    }

    const preview = await buildFullObfuscatedScriptForEngine({
      scriptId: script.id,
      scriptName: script.name,
      source,
      keyLabel,
      engine: script.obfuscatorEngine,
    });
    res.json({
      layer: 'payload',
      httpStatus: 200,
      contentType: 'text/plain; charset=utf-8',
      preview,
    });
  });

  // =========================================================================
  // REAL PUBLIC & PROTECTED LUA LOADER ENDPOINTS
  // Protected Link = 403 Endpoint = Full Obfuscated Script
  // =========================================================================

  // Browser -> 403 Unauthorized Endpoint HTML
  // Lua Client -> Direct Full Obfuscated Script (or Auth Bridge when script_key is required and not yet sent)
  app.get('/loader/V1/public/:fileParam', async (req, res) => {
    const rawParam = req.params.fileParam || '';
    if (!rawParam.endsWith('.lua')) {
      res.status(404).type('text/plain').send('-- [404] Endpoint requires .lua extension');
      return;
    }
    const scriptId = rawParam.slice(0, -4);
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(404).type('text/plain').send('-- [404] Invalid script identifier');
      return;
    }

    const script = getScriptById(scriptId);
    const origin = getRequestOrigin(req);

    if (!script) {
      if (isBrowserRequest(req)) {
        res
          .status(403)
          .type('text/html; charset=utf-8')
          .send(
            render403UnauthorizedHtml({
              origin,
              scriptId,
              scriptName: 'Protected Script',
              requireAuth: true,
              loopedFromProtected: req.query.protected_loop !== undefined,
            })
          );
        return;
      }
      res.status(404).type('text/plain').send('-- [404] Script not found');
      return;
    }

    // Browser or protected_loop -> 403 Unauthorized Endpoint HTML Page
    if (isBrowserRequest(req)) {
      incrementScriptCounter(script.id, 'blockedCount');
      appendAccessLog({
        scriptId: script.id,
        layer: 'layer1_403',
        clientType: String(req.headers['user-agent'] || 'Browser').slice(0, 60),
        outcome: req.query.protected_loop
          ? 'Protected loader loop returned to 403 endpoint'
          : '403 Unauthorized Endpoint served',
      });

      res
        .status(403)
        .setHeader('Cache-Control', 'no-store')
        .type('text/html; charset=utf-8')
        .send(
          render403UnauthorizedHtml({
            origin,
            scriptId: script.id,
            scriptName: script.name,
            requireAuth: script.requireAuth,
            loopedFromProtected: req.query.protected_loop !== undefined,
          })
        );
      return;
    }

    const providedKey =
      (req.headers['x-script-key'] as string | undefined) ||
      (typeof req.query.key === 'string' ? req.query.key : undefined);
    const hwid =
      (req.headers['x-lua-hwid'] as string | undefined) ||
      (typeof req.query.hwid === 'string' ? req.query.hwid : undefined);

    let keyLabel = 'Public Access';
    if (script.requireAuth) {
      // Standard Roblox loadstring runs `script_key = "..."\nloadstring(game:HttpGet(url))()`
      // without key in query/headers yet -> return compact obfuscated auth-key forwarder to /protected/:id.lua
      if (!providedKey) {
        const authBridgeLua = await buildProtectedAuthBridgeForEngine({
          origin,
          scriptId: script.id,
          engine: script.obfuscatorEngine,
        });
        res
          .status(200)
          .setHeader('Cache-Control', 'no-store')
          .type('text/plain; charset=utf-8')
          .send(authBridgeLua);
        return;
      }

      const authCheck = verifyLuaAuthKey(providedKey, script.id, hwid);
      if (!authCheck.valid) {
        incrementScriptCounter(script.id, 'blockedCount');
        appendAccessLog({
          scriptId: script.id,
          layer: 'auth_denied',
          clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
          outcome: `Key rejected: ${authCheck.reason}`,
        });
        res
          .status(403)
          .type('text/plain; charset=utf-8')
          .send(
            `-- [403_PROTECTED_LOADER]\nreturn (function() return error("[Keystone Auth] ${authCheck.reason}", 0) end)()`
          );
        return;
      }
      keyLabel = authCheck.keyRecord?.label || 'Verified Key';
    }

    const source = getScriptSource(script.id);
    if (source === null) {
      res.status(404).type('text/plain').send('-- [404] Script payload missing');
      return;
    }

    const fullObfuscatedScript = await buildFullObfuscatedScriptForEngine({
      scriptId: script.id,
      scriptName: script.name,
      source,
      keyLabel,
      engine: script.obfuscatorEngine,
    });

    incrementScriptCounter(script.id, 'execCount');
    appendAccessLog({
      scriptId: script.id,
      layer: 'protected_payload',
      clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
      outcome: `Full Obfuscated Script delivered (${keyLabel}, ${
        script.obfuscatorEngine === 'catph' ? 'Catph' : 'AZT'
      })`,
    });

    res
      .status(200)
      .setHeader('Cache-Control', 'no-store')
      .type('text/plain; charset=utf-8')
      .send(fullObfuscatedScript);
  });

  // Protected Loader Endpoint:
  // - Browser or ?trap=1 -> loops back to 403 Unauthorized Endpoint page
  // - Non-browser Lua -> verifies script_key (when requireAuth is true) and directly serves the Full Obfuscated Script
  app.get('/loader/V1/protected/:fileParam', async (req, res) => {
    const rawParam = req.params.fileParam || '';
    const scriptId = rawParam.endsWith('.lua') ? rawParam.slice(0, -4) : rawParam;
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(403).type('text/plain').send('-- [403_PROTECTED_LOADER] Unauthorized Endpoint');
      return;
    }

    const script = getScriptById(scriptId);
    const publicLoopTarget = `/loader/V1/public/${scriptId}.lua?protected_loop=1`;

    // Browser infinite loop back to the exact same 403 Unauthorized Endpoint page
    if (isBrowserRequest(req) || req.query.trap === '1') {
      if (script) {
        incrementScriptCounter(script.id, 'blockedCount');
        appendAccessLog({
          scriptId: script.id,
          layer: 'layer1_403',
          clientType: String(req.headers['user-agent'] || 'Browser').slice(0, 60),
          outcome: 'Protected loader access bounced back to 403 page',
        });
      }
      if (isBrowserRequest(req)) {
        res.redirect(302, publicLoopTarget);
        return;
      }
      res
        .status(403)
        .setHeader('Cache-Control', 'no-store')
        .type('text/plain; charset=utf-8')
        .send(
          `-- [403_PROTECTED_LOADER]\nreturn (function()\n  local msg = "[403] Unauthorized Endpoint: Protected Loader loop active."\n  if warn then warn(msg) end\n  return error(msg, 0)\nend)()`
        );
      return;
    }

    if (!script) {
      res.status(404).type('text/plain').send('-- [404] Script not found');
      return;
    }

    let keyLabel = 'Public Access';
    if (script.requireAuth) {
      const providedKey =
        (req.headers['x-script-key'] as string | undefined) ||
        (typeof req.query.key === 'string' ? req.query.key : undefined);
      const hwid =
        (req.headers['x-lua-hwid'] as string | undefined) ||
        (typeof req.query.hwid === 'string' ? req.query.hwid : undefined);

      const authCheck = verifyLuaAuthKey(providedKey, script.id, hwid);
      if (!authCheck.valid) {
        incrementScriptCounter(script.id, 'blockedCount');
        appendAccessLog({
          scriptId: script.id,
          layer: 'auth_denied',
          clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
          outcome: `Key rejected: ${authCheck.reason}`,
        });
        res
          .status(403)
          .type('text/plain; charset=utf-8')
          .send(
            `-- [403_PROTECTED_LOADER]\nreturn (function() return error("[Keystone Auth] ${authCheck.reason}", 0) end)()`
          );
        return;
      }
      keyLabel = authCheck.keyRecord?.label || 'Verified Key';
    }

    const source = getScriptSource(script.id);
    if (source === null) {
      res.status(404).type('text/plain').send('-- [404] Script payload missing');
      return;
    }

    const fullObfuscatedScript = await buildFullObfuscatedScriptForEngine({
      scriptId: script.id,
      scriptName: script.name,
      source,
      keyLabel,
      engine: script.obfuscatorEngine,
    });

    incrementScriptCounter(script.id, 'execCount');
    appendAccessLog({
      scriptId: script.id,
      layer: 'protected_payload',
      clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
      outcome: `Full Obfuscated Script delivered (${keyLabel}, ${
        script.obfuscatorEngine === 'catph' ? 'Catph' : 'AZT'
      })`,
    });

    res
      .status(200)
      .setHeader('Cache-Control', 'no-store')
      .type('text/plain; charset=utf-8')
      .send(fullObfuscatedScript);
  });

  // Ensure unmatched /api/* and Express errors ALWAYS return JSON (never Vite/Express HTML)
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  app.use('/api', (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const errObj = err as { status?: number; type?: string; message?: string };
    const status = typeof errObj?.status === 'number' ? errObj.status : 500;
    if (errObj?.type === 'entity.too.large') {
      res.status(413).json({ error: 'Request payload too large. Use chunked upload up to 40 MB.' });
      return;
    }
    res.status(status).json({
      error: errObj?.message || 'Internal server error',
    });
  });

  // Frontend middleware / static serving
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/') || req.path.startsWith('/loader/')) {
        next();
        return;
      }
      const indexFile = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Keystone Lua server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
