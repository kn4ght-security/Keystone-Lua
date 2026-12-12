import crypto from 'crypto';
import type { Express, RequestHandler, Response } from 'express';
import multer from 'multer';
import type { AuthedRequest } from '../authRoutes.ts';
import {
  INLINE_OBFUSCATE_RESPONSE_BYTES,
  OBFUSCATE_DOWNLOAD_SLICE_MAX,
  pendingObfuscatedDownloads,
  pendingUploads,
} from '../cache/pendingState.ts';
import { normalizeBoronidePreset } from '../boronide/index.ts';
import { normalizeCirusTier } from '../cirus/index.ts';
import { normalizeIronBrewPreset } from '../ironbrew/index.ts';
import {
  obfuscateLuaStandaloneAsync,
  type StandaloneObfuscatorEngine,
} from '../luaObfuscator.ts';
import {
  MercuryApiError,
  normalizeMercuryPreset,
  normalizeMercuryTarget,
} from '../mercuryRunner.ts';
import { normalizeOxyPreset } from '../oxyfuscator/index.ts';
import { MAX_UPLOAD_BYTES } from '../storage.ts';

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
    rawEngine === 'catph' ||
    rawEngine === 'azt' ||
    rawEngine === 'mercury' ||
    rawEngine === 'oxyfuscator' ||
    rawEngine === 'cirus' ||
    rawEngine === 'boronide' ||
    rawEngine === 'ironbrew' ||
    rawEngine === 'streaming'
      ? rawEngine
      : 'catph';
  const mercuryPreset = normalizeMercuryPreset(body.preset);
  const mercuryTarget = normalizeMercuryTarget(body.target);
  const oxyPreset = normalizeOxyPreset(body.preset);
  const cirusTier = normalizeCirusTier(body.preset);
  const boronidePreset = normalizeBoronidePreset(body.preset);
  const ironBrewPreset = normalizeIronBrewPreset(body.preset);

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
      enableAntiEnvlog: parseBoolOption(body.enableAntiEnvlog, true),
      mercuryPreset,
      mercuryTarget,
      oxyPreset,
      cirusTier,
      boronidePreset,
      ironBrewPreset,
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
    if (err instanceof MercuryApiError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    res.status(400).json({
      error:
        err instanceof Error
          ? `Obfuscation failed: ${err.message}`
          : 'Failed to obfuscate Lua code.',
    });
  }
}

export function registerObfuscateRoutes(
  app: Express,
  requireWorkspaceAuth: RequestHandler,
  upload: multer.Multer
): void {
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
}
