import type { Express } from 'express';
import {
  getBootstrapPayload,
  getLoaderWrapperPayload,
  getOrCompileHostedScript,
  render403UnauthorizedHtml,
} from '../luaObfuscator.ts';
import { MercuryApiError } from '../mercuryRunner.ts';
import {
  getRequestOrigin,
  isBrowserRequest,
  sendLuaDeliveryResponse,
} from '../middleware/httpOptimization.ts';
import {
  SCRIPT_ID_REGEX,
  appendAccessLog,
  getScriptById,
  getScriptSource,
  incrementScriptCounter,
  verifyLuaAuthKey,
  type HostedObfuscatorEngine,
} from '../storage.ts';

function formatEngineLabel(engine: HostedObfuscatorEngine): string {
  if (engine === 'mercury') return 'Mercury';
  if (engine === 'catph') return 'Catph';
  if (engine === 'oxyfuscator') return 'Oxyfuscator';
  if (engine === 'cirus') return 'Cirus Obfuscator';
  if (engine === 'boronide') return 'Boronide';
  if (engine === 'ironbrew') return 'IronBrew 2';
  return 'AZT';
}

export function registerLoaderRoutes(app: Express): void {
  app.get('/health', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ ok: true, uptimeSeconds: Math.round(process.uptime()) });
  });

  // Stage 1 — Public loader endpoint:
  // - Browser -> 403 Unauthorized Endpoint HTML
  // - Lua Client -> Obfuscated Bootstrap (links to /loader/V1/wrapper/:id.lua)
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

    const bootstrapPayload = await getBootstrapPayload({
      origin,
      scriptId: script.id,
      requireAuth: script.requireAuth,
      engine: script.obfuscatorEngine,
      enableAntiEnvlog: script.enableAntiEnvlog !== false,
    });

    appendAccessLog({
      scriptId: script.id,
      layer: 'layer2_bootstrap',
      clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
      outcome: `Bootstrap delivered (${formatEngineLabel(script.obfuscatorEngine)})`,
    });

    sendLuaDeliveryResponse(req, res, bootstrapPayload);
  });

  // Stage 2 — Loader Wrapper endpoint:
  // - Browser or ?trap=1 -> loops back to 403 Unauthorized Endpoint page
  // - Lua Client -> verifies script_key non-destructively (when requireAuth) & serves Obfuscated Loader Wrapper (links to /loader/V1/protected/:id.lua)
  app.get('/loader/V1/wrapper/:fileParam', async (req, res) => {
    const rawParam = req.params.fileParam || '';
    const scriptId = rawParam.endsWith('.lua') ? rawParam.slice(0, -4) : rawParam;
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(403).type('text/plain').send('-- [403_PROTECTED_LOADER] Unauthorized Endpoint');
      return;
    }

    const script = getScriptById(scriptId);
    const origin = getRequestOrigin(req);
    const publicLoopTarget = `/loader/V1/public/${scriptId}.lua?protected_loop=1`;

    if (isBrowserRequest(req) || req.query.trap === '1') {
      if (script) {
        incrementScriptCounter(script.id, 'blockedCount');
        appendAccessLog({
          scriptId: script.id,
          layer: 'layer1_403',
          clientType: String(req.headers['user-agent'] || 'Browser').slice(0, 60),
          outcome: 'Loader wrapper access bounced back to 403 page',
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

      const authCheck = verifyLuaAuthKey(providedKey, script.id, hwid, false);
      if (!authCheck.valid) {
        incrementScriptCounter(script.id, 'blockedCount');
        appendAccessLog({
          scriptId: script.id,
          layer: 'auth_denied',
          clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
          outcome: `Key rejected at wrapper: ${authCheck.reason}`,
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

    const wrapperPayload = await getLoaderWrapperPayload({
      origin,
      scriptId: script.id,
      requireAuth: script.requireAuth,
      engine: script.obfuscatorEngine,
      enableAntiEnvlog: script.enableAntiEnvlog !== false,
    });

    appendAccessLog({
      scriptId: script.id,
      layer: 'layer3_wrapper',
      clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
      outcome: `Loader Wrapper delivered (${keyLabel}, ${formatEngineLabel(script.obfuscatorEngine)})`,
    });

    sendLuaDeliveryResponse(req, res, wrapperPayload);
  });

  // Stage 3 — Protected Loader Endpoint:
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

    let compiledPayload;
    try {
      compiledPayload = await getOrCompileHostedScript({
        scriptId: script.id,
        scriptName: script.name,
        source,
        sha256: script.sha256,
        keyLabel,
        engine: script.obfuscatorEngine,
        enableAntiEnvlog: script.enableAntiEnvlog !== false,
      });
    } catch (err) {
      const statusCode = err instanceof MercuryApiError ? err.statusCode : 500;
      const errMsg = err instanceof Error ? err.message : 'Failed to compile hosted script';
      res
        .status(statusCode)
        .type('text/plain; charset=utf-8')
        .send(`-- [${statusCode}] ${errMsg}`);
      return;
    }

    incrementScriptCounter(script.id, 'execCount');
    appendAccessLog({
      scriptId: script.id,
      layer: 'protected_payload',
      clientType: String(req.headers['user-agent'] || 'Lua Client').slice(0, 60),
      outcome: `Full Obfuscated Script delivered (${keyLabel}, ${formatEngineLabel(script.obfuscatorEngine)})`,
    });

    sendLuaDeliveryResponse(req, res, compiledPayload);
  });
}
