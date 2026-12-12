import express, { type Express, type NextFunction, type RequestHandler } from 'express';
import multer from 'multer';
import path from 'path';
import type { AuthedRequest } from '../authRoutes.ts';
import { pendingUploads } from '../cache/pendingState.ts';
import {
  buildLoadstringCode,
  invalidateCompiledScriptCache,
  prewarmHostedScript,
} from '../luaObfuscator.ts';
import { getRequestOrigin } from '../middleware/httpOptimization.ts';
import { MAX_MERCURY_BYTES, isMercuryConfigured } from '../mercuryRunner.ts';
import {
  MAX_UPLOAD_BYTES,
  SCRIPT_ID_REGEX,
  createScriptRecord,
  deleteScriptRecord,
  getScriptSource,
  listKeys,
  listScripts,
  normalizeHostedEngine,
  restoreScriptRecord,
  restoreAuthKeyRecord,
  updateScriptSettings,
  type HostedObfuscatorEngine,
} from '../storage.ts';

function parseBoolFlag(val: unknown, fallback: boolean): boolean {
  if (typeof val === 'boolean') return val;
  if (val === 'true' || val === '1') return true;
  if (val === 'false' || val === '0') return false;
  return fallback;
}

export function registerScriptsRoutes(
  app: Express,
  requireWorkspaceAuth: NextFunction | RequestHandler,
  upload: multer.Multer
): void {
  const authGuard = requireWorkspaceAuth as RequestHandler;

  app.get('/api/scripts', authGuard, (req, res) => {
    const origin = getRequestOrigin(req);
    const scripts = listScripts().map((record) => ({
      ...record,
      endpointUrl: `${origin}/loader/V1/public/${record.id}.lua`,
      wrapperUrl: `${origin}/loader/V1/wrapper/${record.id}.lua`,
      protectedUrl: `${origin}/loader/V1/protected/${record.id}.lua`,
      loadstring: buildLoadstringCode(origin, record.id, record.requireAuth),
    }));
    res.json({ scripts, maxUploadBytes: MAX_UPLOAD_BYTES });
  });

  app.post('/api/workspace/restore', authGuard, (req, res) => {
    const body = (req.body || {}) as {
      scripts?: Array<{
        id?: unknown;
        name?: unknown;
        description?: unknown;
        requireAuth?: unknown;
        obfuscatorEngine?: unknown;
        enableAntiEnvlog?: unknown;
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
          const restoredScript = restoreScriptRecord({
            id: item.id,
            name: item.name,
            description: typeof item.description === 'string' ? item.description : '',
            requireAuth: Boolean(item.requireAuth),
            obfuscatorEngine: normalizeHostedEngine(item.obfuscatorEngine),
            enableAntiEnvlog: parseBoolFlag(item.enableAntiEnvlog, true),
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
          if (restoredScript) {
            prewarmHostedScript({
              scriptId: restoredScript.id,
              scriptName: restoredScript.name,
              source: item.sourceCode,
              sha256: restoredScript.sha256,
              engine: restoredScript.obfuscatorEngine,
              enableAntiEnvlog: restoredScript.enableAntiEnvlog !== false,
            });
          }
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
      wrapperUrl: `${origin}/loader/V1/wrapper/${record.id}.lua`,
      protectedUrl: `${origin}/loader/V1/protected/${record.id}.lua`,
      loadstring: buildLoadstringCode(origin, record.id, record.requireAuth),
    }));
    res.json({ scripts, keys: listKeys() });
  });

  app.post(
    '/api/scripts',
    authGuard,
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
      const obfuscatorEngine: HostedObfuscatorEngine = normalizeHostedEngine(body.obfuscatorEngine);
      const enableAntiEnvlog = parseBoolFlag(body.enableAntiEnvlog, true);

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

      if (
        obfuscatorEngine === 'mercury' &&
        codeBuffer.byteLength <= MAX_MERCURY_BYTES &&
        !isMercuryConfigured()
      ) {
        res.status(503).json({
          error:
            'Mercury API key is not configured on the server. Set MERCURY_API_KEY in Secrets to enable Mercury obfuscation.',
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
          enableAntiEnvlog,
          sourceType,
          originalFilename,
        });
        prewarmHostedScript({
          scriptId: record.id,
          scriptName: record.name,
          source: codeBuffer.toString('utf8'),
          sha256: record.sha256,
          engine: record.obfuscatorEngine,
          enableAntiEnvlog: record.enableAntiEnvlog !== false,
        });
        const origin = getRequestOrigin(req);
        res.status(201).json({
          script: {
            ...record,
            endpointUrl: `${origin}/loader/V1/public/${record.id}.lua`,
            wrapperUrl: `${origin}/loader/V1/wrapper/${record.id}.lua`,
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

  app.post(
    '/api/scripts/upload-chunk',
    authGuard,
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

  app.post('/api/scripts/upload-complete', authGuard, (req: AuthedRequest, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const uploadId = typeof body.uploadId === 'string' ? body.uploadId.trim() : '';
    const rawName = typeof body.name === 'string' ? body.name.trim() : '';
    const rawDescription = typeof body.description === 'string' ? body.description.trim() : '';
    const requireAuth =
      body.requireAuth === true || body.requireAuth === 'true' || body.requireAuth === '1';
    const obfuscatorEngine: HostedObfuscatorEngine = normalizeHostedEngine(body.obfuscatorEngine);
    const enableAntiEnvlog = parseBoolFlag(body.enableAntiEnvlog, true);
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

    if (
      obfuscatorEngine === 'mercury' &&
      fullBuffer.byteLength <= MAX_MERCURY_BYTES &&
      !isMercuryConfigured()
    ) {
      res.status(503).json({
        error:
          'Mercury API key is not configured on the server. Set MERCURY_API_KEY in Secrets to enable Mercury obfuscation.',
      });
      return;
    }

    try {
      const record = createScriptRecord({
        name: rawName,
        description: rawDescription,
        codeBuffer: fullBuffer,
        requireAuth,
        obfuscatorEngine,
        enableAntiEnvlog,
        sourceType,
        originalFilename,
      });
      prewarmHostedScript({
        scriptId: record.id,
        scriptName: record.name,
        source: fullBuffer.toString('utf8'),
        sha256: record.sha256,
        engine: record.obfuscatorEngine,
        enableAntiEnvlog: record.enableAntiEnvlog !== false,
      });
      const origin = getRequestOrigin(req);
      res.status(201).json({
        script: {
          ...record,
          endpointUrl: `${origin}/loader/V1/public/${record.id}.lua`,
          wrapperUrl: `${origin}/loader/V1/wrapper/${record.id}.lua`,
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

  app.patch('/api/scripts/:scriptId', authGuard, (req, res) => {
    const { scriptId } = req.params;
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(400).json({ error: 'Invalid script ID' });
      return;
    }
    const body = req.body as {
      requireAuth?: unknown;
      obfuscatorEngine?: unknown;
      enableAntiEnvlog?: unknown;
    };
    const updates: {
      requireAuth?: boolean;
      obfuscatorEngine?: HostedObfuscatorEngine;
      enableAntiEnvlog?: boolean;
    } = {};
    if (typeof body.requireAuth === 'boolean') {
      updates.requireAuth = body.requireAuth;
    }
    if (typeof body.enableAntiEnvlog === 'boolean') {
      updates.enableAntiEnvlog = body.enableAntiEnvlog;
    }
    if (
      body.obfuscatorEngine === 'azt' ||
      body.obfuscatorEngine === 'catph' ||
      body.obfuscatorEngine === 'mercury' ||
      body.obfuscatorEngine === 'oxyfuscator' ||
      body.obfuscatorEngine === 'cirus' ||
      body.obfuscatorEngine === 'boronide' ||
      body.obfuscatorEngine === 'ironbrew'
    ) {
      updates.obfuscatorEngine = body.obfuscatorEngine;
    }
    if (
      updates.requireAuth === undefined &&
      updates.obfuscatorEngine === undefined &&
      updates.enableAntiEnvlog === undefined
    ) {
      res.status(400).json({ error: 'requireAuth, obfuscatorEngine, or enableAntiEnvlog is required' });
      return;
    }
    const updated = updateScriptSettings(scriptId, updates);
    if (!updated) {
      res.status(404).json({ error: 'Script not found' });
      return;
    }
    invalidateCompiledScriptCache(scriptId);
    if (updates.obfuscatorEngine || updates.enableAntiEnvlog !== undefined) {
      const source = getScriptSource(updated.id);
      if (source) {
        prewarmHostedScript({
          scriptId: updated.id,
          scriptName: updated.name,
          source,
          sha256: updated.sha256,
          engine: updated.obfuscatorEngine,
          enableAntiEnvlog: updated.enableAntiEnvlog !== false,
        });
      }
    }
    const origin = getRequestOrigin(req);
    res.json({
      script: {
        ...updated,
        endpointUrl: `${origin}/loader/V1/public/${updated.id}.lua`,
        wrapperUrl: `${origin}/loader/V1/wrapper/${updated.id}.lua`,
        protectedUrl: `${origin}/loader/V1/protected/${updated.id}.lua`,
        loadstring: buildLoadstringCode(origin, updated.id, updated.requireAuth),
      },
    });
  });

  app.delete('/api/scripts/:scriptId', authGuard, (req, res) => {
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
    invalidateCompiledScriptCache(scriptId);
    res.json({ deleted: true });
  });
}
