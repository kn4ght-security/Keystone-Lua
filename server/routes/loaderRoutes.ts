import type { Express } from 'express';
import {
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

  // 403 Endpoint = Full Obfuscated Script:
  // - Browser -> 403 Unauthorized Endpoint HTML (with infinite 403 loop)
  // - Lua Client -> verifies script_key (when requireAuth is true) & serves Full Obfuscated Script directly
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

    if (isBrowserRequest(req) || req.query.trap === '1') {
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

  // Any legacy /loader/V1/wrapper or /loader/V1/protected visits bounce back to the 403 Endpoint
  app.get(['/loader/V1/wrapper/:fileParam', '/loader/V1/protected/:fileParam'], (req, res) => {
    const rawParam = req.params.fileParam || '';
    const scriptId = rawParam.endsWith('.lua') ? rawParam.slice(0, -4) : rawParam;
    if (!SCRIPT_ID_REGEX.test(scriptId)) {
      res.status(403).type('text/plain').send('-- [403_PROTECTED_LOADER] Unauthorized Endpoint');
      return;
    }
    const script = getScriptById(scriptId);
    if (script) {
      incrementScriptCounter(script.id, 'blockedCount');
      appendAccessLog({
        scriptId: script.id,
        layer: 'layer1_403',
        clientType: String(req.headers['user-agent'] || 'Client').slice(0, 60),
        outcome: 'Direct legacy sub-route bounced back to 403 endpoint',
      });
    }
    if (isBrowserRequest(req)) {
      res.redirect(302, `/loader/V1/public/${scriptId}.lua?protected_loop=1`);
      return;
    }
    res
      .status(403)
      .setHeader('Cache-Control', 'no-store')
      .type('text/plain; charset=utf-8')
      .send(
        `-- [403_PROTECTED_LOADER]\nreturn (function() return error("[403] Use /loader/V1/public/${scriptId}.lua", 0) end)()`
      );
  });
}
