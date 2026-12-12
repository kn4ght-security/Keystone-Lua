import type { Express, RequestHandler } from 'express';
import {
  buildFullObfuscatedScriptForEngine,
  buildLoadstringCode,
  getBootstrapPayload,
  getLoaderWrapperPayload,
  render403UnauthorizedHtml,
} from '../luaObfuscator.ts';
import { MercuryApiError } from '../mercuryRunner.ts';
import { getRequestOrigin } from '../middleware/httpOptimization.ts';
import {
  SCRIPT_ID_REGEX,
  createAuthKey,
  deleteKeyRecord,
  getScriptById,
  getScriptSource,
  listAccessLogs,
  listKeys,
  resetKeyHwid,
  toggleKeyActive,
  verifyLuaAuthKey,
} from '../storage.ts';

export function registerKeysAndLogsRoutes(
  app: Express,
  requireWorkspaceAuth: RequestHandler
): void {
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

  app.get('/api/logs', requireWorkspaceAuth, (_req, res) => {
    res.json({ logs: listAccessLogs() });
  });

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
    const layer =
      body.layer === 'layer1' ||
      body.layer === 'bootstrap' ||
      body.layer === 'wrapper' ||
      body.layer === 'payload'
        ? body.layer
        : 'payload';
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

    if (layer === 'bootstrap') {
      const bootstrap = await getBootstrapPayload({
        origin,
        scriptId: script.id,
        requireAuth: script.requireAuth,
        engine: script.obfuscatorEngine,
        enableAntiEnvlog: script.enableAntiEnvlog !== false,
      });
      res.json({
        layer: 'bootstrap',
        httpStatus: 200,
        contentType: 'text/plain; charset=utf-8',
        preview: bootstrap.code,
      });
      return;
    }

    let keyLabel = 'Public Access';
    if (script.requireAuth) {
      const providedKey = typeof body.scriptKey === 'string' ? body.scriptKey : undefined;
      const hwid = typeof body.hwid === 'string' ? body.hwid : undefined;
      const authCheck = verifyLuaAuthKey(providedKey, script.id, hwid, false);
      if (!authCheck.valid) {
        res.json({
          layer,
          httpStatus: 403,
          contentType: 'text/plain; charset=utf-8',
          preview: `-- [403_PROTECTED_LOADER]\nreturn (function() return error("[Keystone Auth] ${authCheck.reason}", 0) end)()`,
          error: authCheck.reason,
        });
        return;
      }
      keyLabel = authCheck.keyRecord?.label || 'Verified Key';
    }

    if (layer === 'wrapper') {
      const wrapper = await getLoaderWrapperPayload({
        origin,
        scriptId: script.id,
        requireAuth: script.requireAuth,
        engine: script.obfuscatorEngine,
        enableAntiEnvlog: script.enableAntiEnvlog !== false,
      });
      res.json({
        layer: 'wrapper',
        httpStatus: 200,
        contentType: 'text/plain; charset=utf-8',
        preview: wrapper.code,
      });
      return;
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

    try {
      const preview = await buildFullObfuscatedScriptForEngine({
        scriptId: script.id,
        scriptName: script.name,
        source,
        sha256: script.sha256,
        keyLabel,
        engine: script.obfuscatorEngine,
        enableAntiEnvlog: script.enableAntiEnvlog !== false,
      });
      res.json({
        layer: 'payload',
        httpStatus: 200,
        contentType: 'text/plain; charset=utf-8',
        preview,
      });
    } catch (err) {
      const statusCode = err instanceof MercuryApiError ? err.statusCode : 500;
      const errMsg = err instanceof Error ? err.message : 'Failed to compile obfuscated script';
      res.status(statusCode).json({
        layer: 'payload',
        httpStatus: statusCode,
        contentType: 'text/plain; charset=utf-8',
        preview: `-- [${statusCode}] ${errMsg}`,
        error: errMsg,
      });
    }
  });
}
