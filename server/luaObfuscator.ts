import crypto from 'crypto';
import { AZTObfuscator } from './azt/index.ts';
import { MAX_CATPH_AST_BYTES, runCatphObfuscate } from './catphRunner.ts';
import type { HostedObfuscatorEngine } from './storage.ts';

const MAX_AZT_AST_BYTES = 2 * 1024 * 1024; // 2 MB threshold for full AST/IR VM compilation

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function buildLoadstringCode(
  origin: string,
  scriptId: string,
  requireAuth: boolean,
  sampleKey?: string
): string {
  const cleanOrigin = origin.replace(/\/+$/, '');
  const endpointUrl = `${cleanOrigin}/loader/V1/public/${scriptId}.lua`;
  if (requireAuth) {
    const keyVal = sampleKey && sampleKey.trim() ? sampleKey.trim() : 'YOUR_KEYSTONE_AUTH_KEY';
    return `script_key = "${keyVal}"\nloadstring(game:HttpGet("${endpointUrl}"))()`;
  }
  return `loadstring(game:HttpGet("${endpointUrl}"))()`;
}

function randomSeed32(): number {
  return crypto.randomBytes(4).readUInt32BE(0) || 0x415a5435;
}

function randomLuaIdent(prefixSeed?: string): string {
  const hex = crypto.randomBytes(4).toString('hex');
  return prefixSeed ? `_${prefixSeed}_${hex}` : `_0x${hex}`;
}

function buildShuffledBase64Alphabet(seedHex: string): string {
  const std = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const chars = std.split('');
  const hash = crypto.createHash('sha256').update(seedHex).digest();
  for (let i = chars.length - 1; i > 0; i--) {
    const j = hash[i % hash.length] % (i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

function encodeCustomBase64(buf: Buffer, alphabet: string): string {
  const std = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const b64 = buf.toString('base64');
  const map = new Map<string, string>();
  for (let i = 0; i < std.length; i++) {
    map.set(std[i], alphabet[i]);
  }
  let out = '';
  for (let i = 0; i < b64.length; i++) {
    const ch = b64[i];
    out += ch === '=' ? '=' : map.get(ch) ?? ch;
  }
  return out;
}

function buildStreamingFallbackWrapper(params: {
  scriptId: string;
  scriptName: string;
  source: string;
  keyLabel?: string;
  reasonNote: string;
  watermarkComment?: string;
}): string {
  const saltHex = crypto.randomBytes(16).toString('hex');
  const rawBuf = Buffer.from(params.source, 'utf8');
  const keyBuf = crypto.createHash('sha256').update(`${params.scriptId}:${saltHex}`).digest();
  const xorKey = Array.from(keyBuf.subarray(0, 24));
  const encrypted = Buffer.allocUnsafe(rawBuf.length);

  for (let i = 0; i < rawBuf.length; i++) {
    encrypted[i] = rawBuf[i] ^ xorKey[i % xorKey.length] ^ ((i * 13 + 0x5a) & 0xff);
  }

  const alphabet = buildShuffledBase64Alphabet(saltHex);
  const encodedPayload = encodeCustomBase64(encrypted, alphabet);

  const vAlpha = randomLuaIdent();
  const vKey = randomLuaIdent();
  const vBlob = randomLuaIdent();
  const vMap = randomLuaIdent();
  const vOut = randomLuaIdent();
  const vDec = randomLuaIdent();
  const vRun = randomLuaIdent();
  const vEnv = randomLuaIdent();
  const vGuard = randomLuaIdent();
  const vArgs = randomLuaIdent();

  const headerLine = params.watermarkComment ?? '-- protected by keystone Lua';

  return `${headerLine}
return (function(...)
  local ${vArgs} = { n = select("#", ...), ... }
  local function ${vGuard}()
    if type(loadstring) ~= "function" and type(load) ~= "function" then
      return error("[403] Environment check failed", 0)
    end
  end
  ${vGuard}()

  local ${vAlpha} = "${alphabet}"
  local ${vKey} = {${xorKey.join(',')}}
  local ${vBlob} = [[${encodedPayload}]]

  local ${vMap} = {}
  for i = 1, #${vAlpha} do
    ${vMap}[string.byte(${vAlpha}, i)] = i - 1
  end

  local function bxor(a, b)
    if bit32 and bit32.bxor then
      return bit32.bxor(a, b)
    end
    local res, bit = 0, 1
    while a > 0 or b > 0 do
      local aa, bb = a % 2, b % 2
      if aa ~= bb then res = res + bit end
      a = math.floor(a / 2)
      b = math.floor(b / 2)
      bit = bit * 2
    end
    return res
  end

  local function ${vDec}(data)
    local buf = {}
    local idx = 1
    local len = #data
    local i = 1
    while i <= len do
      local c1 = ${vMap}[string.byte(data, i)] or 0
      local c2 = ${vMap}[string.byte(data, i + 1)] or 0
      local b3 = string.byte(data, i + 2)
      local b4 = string.byte(data, i + 3)
      local c3 = (b3 == 61 or not b3) and -1 or (${vMap}[b3] or 0)
      local c4 = (b4 == 61 or not b4) and -1 or (${vMap}[b4] or 0)
      local n = c1 * 262144 + c2 * 4096 + (c3 >= 0 and c3 * 64 or 0) + (c4 >= 0 and c4 or 0)
      buf[idx] = math.floor(n / 65536) % 256
      idx = idx + 1
      if c3 >= 0 then
        buf[idx] = math.floor(n / 256) % 256
        idx = idx + 1
      end
      if c4 >= 0 then
        buf[idx] = n % 256
        idx = idx + 1
      end
      i = i + 4
    end

    local chars = {}
    local keyLen = #${vKey}
    for j = 1, #buf do
      local k = ${vKey}[((j - 1) % keyLen) + 1]
      local salt = ((j - 1) * 13 + 90) % 256
      chars[j] = string.char(bxor(bxor(buf[j], k), salt))
    end
    return table.concat(chars)
  end

  local ${vOut} = ${vDec}(${vBlob})
  ${vBlob} = ""
  if #${vOut} == 0 then
    return error("[403] Empty payload", 0)
  end

  local ${vEnv} = setmetatable({}, { __index = (getfenv and getfenv(0)) or _ENV })
  local ${vRun} = loadstring or load
  local fn, err = ${vRun}(${vOut}, "@chunk")
  ${vOut} = ""
  if not fn then
    return error("[0x1] Compilation error: " .. tostring(err), 0)
  end
  if setfenv then
    pcall(setfenv, fn, ${vEnv})
  end
  local ok, result
  if type(${vArgs}) == "table" and (${vArgs}.n or 0) > 0 then
    local unp = table.unpack or unpack
    ok, result = xpcall(fn, function(e) return tostring(e) end, unp(${vArgs}, 1, ${vArgs}.n))
  else
    ok, result = xpcall(fn, function(e) return tostring(e) end)
  end
  if not ok then
    return error("[0x2] Execution fault: " .. tostring(result), 0)
  end
  return result
end)(...)`;
}

function buildProtectedAuthBridgeLuaSource(params: {
  origin: string;
  scriptId: string;
}): string {
  const cleanOrigin = params.origin.replace(/\/+$/, '');
  const protectedUrl = `${cleanOrigin}/loader/V1/protected/${params.scriptId}.lua`;
  const trapLoopUrl = `${cleanOrigin}/loader/V1/protected/${params.scriptId}.lua?trap=1`;

  return `
local protectedEndpoint = ${JSON.stringify(protectedUrl)}
local trapEndpoint = ${JSON.stringify(trapLoopUrl)}
local execFn = (getgenv and pcall(getgenv) and getgenv().loadstring) or loadstring or load

local function triggerProtectedTrap(customReason)
  local msg = customReason or "[403] Access denied."
  if warn then
    warn(msg)
  else
    print(msg)
  end
  if game then
    pcall(function()
      return game:HttpGet(trapEndpoint)
    end)
  end
  return error(msg, 0)
end

if type(execFn) ~= "function" then
  return triggerProtectedTrap("[403] Unsupported environment.")
end

local function urlEncode(str)
  local s = tostring(str or "")
  return string.gsub(s, "([^%w%-_%.~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end)
end

local keyVal = ""
if type(script_key) == "string" and script_key ~= "" then
  keyVal = script_key
elseif getgenv then
  local okG, g = pcall(getgenv)
  if okG and type(g) == "table" then
    if type(g["script_key"]) == "string" and g["script_key"] ~= "" then
      keyVal = g["script_key"]
    elseif type(g["Key"]) == "string" and g["Key"] ~= "" then
      keyVal = g["Key"]
    end
  end
end
if keyVal == "" and type(_G) == "table" then
  if type(_G["script_key"]) == "string" and _G["script_key"] ~= "" then
    keyVal = _G["script_key"]
  elseif type(_G["Key"]) == "string" and _G["Key"] ~= "" then
    keyVal = _G["Key"]
  end
end
if keyVal == "" and getfenv then
  local okE, env0 = pcall(getfenv, 0)
  if okE and type(env0) == "table" then
    if type(env0["script_key"]) == "string" and env0["script_key"] ~= "" then
      keyVal = env0["script_key"]
    elseif type(env0["Key"]) == "string" and env0["Key"] ~= "" then
      keyVal = env0["Key"]
    end
  end
end

if keyVal == "" then
  return triggerProtectedTrap("[Auth] Missing script_key. Set script_key before loadstring.")
end

local clientHwid = "UNKNOWN-CLIENT"
pcall(function()
  if gethwid then
    clientHwid = tostring(gethwid())
  elseif game then
    local analytics = game:GetService("RbxAnalyticsService")
    if analytics and analytics.GetClientId then
      clientHwid = tostring(analytics:GetClientId())
    end
  end
end)

local fullUrl = protectedEndpoint .. "?key=" .. urlEncode(keyVal) .. "&hwid=" .. urlEncode(clientHwid)
local reqFn = request or http_request or (http and http.request) or (syn and syn.request)
local payloadBody = nil
local rejectedByServer = false

if type(reqFn) == "function" then
  local ok, resp = pcall(reqFn, {
    Url = fullUrl,
    Method = "GET",
    Headers = {
      ["Accept"] = "*/*",
      ["User-Agent"] = "Roblox/WinInet",
      ["X-Script-Key"] = keyVal,
      ["X-Lua-HWID"] = clientHwid
    }
  })
  if ok and type(resp) == "table" then
    local code = resp.StatusCode or resp.statusCode or resp.status_code or resp.status
    local body = resp.Body or resp.body
    if (code == 200 or resp.Success == true) and type(body) == "string" and #body > 0 then
      payloadBody = body
    elseif type(body) == "string" and string.find(body, "-- [403_PROTECTED_LOADER]", 1, true) then
      rejectedByServer = true
    end
  end
end

if not payloadBody and not rejectedByServer and game then
  local ok, body = pcall(function()
    return game:HttpGet(fullUrl)
  end)
  if ok and type(body) == "string" and #body > 0 then
    if string.find(body, "-- [403_PROTECTED_LOADER]", 1, true) then
      rejectedByServer = true
    else
      payloadBody = body
    end
  end
end

if not payloadBody then
  return triggerProtectedTrap(rejectedByServer and "[403] Authorization failed." or nil)
end

local okCompile, compiledFn, compileErr = pcall(execFn, payloadBody)
payloadBody = nil
if not okCompile or type(compiledFn) ~= "function" then
  return triggerProtectedTrap("[0x1] Compilation error: " .. tostring(compileErr or compiledFn))
end
return compiledFn(...)
`;
}

export async function buildProtectedAuthBridgeForEngine(params: {
  origin: string;
  scriptId: string;
  engine?: HostedObfuscatorEngine;
}): Promise<string> {
  const bridgeSource = buildProtectedAuthBridgeLuaSource(params);
  if (params.engine === 'catph') {
    try {
      const catphRes = await runCatphObfuscate({
        source: bridgeSource,
        seed: randomSeed32(),
        enableAntiTamper: true,
        enableAntiHook: true,
        enableAntiDump: true,
      });
      return catphRes.code;
    } catch {
      // Fall back to AZT VM if WASM Lua compiler encounters an unexpected error
    }
  }

  const aztResult = AZTObfuscator.obfuscate(bridgeSource, {
    seed: randomSeed32(),
    enableAntiTamper: true,
    enableAntiHook: true,
    enableAntiDump: true,
  });
  return aztResult.code;
}

export async function buildFullObfuscatedScriptForEngine(params: {
  scriptId: string;
  scriptName: string;
  source: string;
  keyLabel?: string;
  engine?: HostedObfuscatorEngine;
}): Promise<string> {
  if (params.engine === 'catph') {
    if (Buffer.byteLength(params.source, 'utf8') <= MAX_CATPH_AST_BYTES) {
      try {
        const catphResult = await runCatphObfuscate({
          source: params.source,
          seed: randomSeed32(),
          enableAntiTamper: true,
          enableAntiHook: true,
          enableAntiDump: true,
        });
        return catphResult.code;
      } catch {
        return buildStreamingFallbackWrapper({
          scriptId: params.scriptId,
          scriptName: params.scriptName,
          source: params.source,
          keyLabel: params.keyLabel,
          reasonNote: 'Streaming Fallback Payload for Extended Syntax',
        });
      }
    }

    return buildStreamingFallbackWrapper({
      scriptId: params.scriptId,
      scriptName: params.scriptName,
      source: params.source,
      keyLabel: params.keyLabel,
      reasonNote: 'Large Payload Streaming Output (>1.5 MB)',
    });
  }

  if (Buffer.byteLength(params.source, 'utf8') <= MAX_AZT_AST_BYTES) {
    try {
      const aztResult = AZTObfuscator.obfuscate(params.source, {
        seed: randomSeed32(),
        enableAntiTamper: true,
        enableAntiHook: true,
        enableAntiDump: true,
      });
      return aztResult.code;
    } catch {
      return buildStreamingFallbackWrapper({
        scriptId: params.scriptId,
        scriptName: params.scriptName,
        source: params.source,
        keyLabel: params.keyLabel,
        reasonNote: 'Streaming Fallback Payload for Extended Syntax',
      });
    }
  }

  return buildStreamingFallbackWrapper({
    scriptId: params.scriptId,
    scriptName: params.scriptName,
    source: params.source,
    keyLabel: params.keyLabel,
    reasonNote: 'Large Payload Streaming Output (>2 MB)',
  });
}

export type StandaloneObfuscatorEngine = 'catph' | 'azt' | 'streaming';

export interface StandaloneObfuscateResult {
  engine: StandaloneObfuscatorEngine;
  engineLabel: string;
  code: string;
  elapsedMs: number;
  inputBytes: number;
  outputBytes: number;
  stats: {
    tokenCount: number;
    statementCount: number;
    constantPoolSize: number;
    irInstructionCount: number;
    payloadLength: number;
  };
}

export async function obfuscateLuaStandaloneAsync(params: {
  source: string;
  engine?: StandaloneObfuscatorEngine;
  seed?: number;
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
}): Promise<StandaloneObfuscateResult> {
  const startMs = Date.now();
  const inputBytes = Buffer.byteLength(params.source, 'utf8');
  const requestedEngine: StandaloneObfuscatorEngine = params.engine || 'catph';
  const seedValue =
    typeof params.seed === 'number' && Number.isFinite(params.seed) && params.seed !== 0
      ? (params.seed >>> 0)
      : randomSeed32();
  const enableAntiTamper = params.enableAntiTamper ?? true;
  const enableAntiHook = params.enableAntiHook ?? true;
  const enableAntiDump = params.enableAntiDump ?? true;

  if (requestedEngine === 'catph') {
    if (inputBytes > MAX_CATPH_AST_BYTES) {
      const wrapped = buildStreamingFallbackWrapper({
        scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
        scriptName: 'Obfuscated Script',
        source: params.source,
        reasonNote: 'Large Payload Streaming Wrapper (>1.5 MB)',
        watermarkComment: '-- protected by keystone Lua',
      });
      return {
        engine: 'streaming',
        engineLabel: 'Streaming XOR + Shuffled Base64',
        code: wrapped,
        elapsedMs: Math.max(1, Date.now() - startMs),
        inputBytes,
        outputBytes: Buffer.byteLength(wrapped, 'utf8'),
        stats: {
          tokenCount: 0,
          statementCount: 0,
          constantPoolSize: 0,
          irInstructionCount: 0,
          payloadLength: inputBytes,
        },
      };
    }

    const catphRes = await runCatphObfuscate({
      source: params.source,
      seed: seedValue,
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
    });
    return {
      engine: 'catph',
      engineLabel: 'Catph Obfuscator (CustomVM + StringXOR)',
      code: catphRes.code,
      elapsedMs: Math.max(1, Date.now() - startMs),
      inputBytes,
      outputBytes: catphRes.outputBytes,
      stats: {
        tokenCount: 0,
        statementCount: 0,
        constantPoolSize: 0,
        irInstructionCount: 0,
        payloadLength: inputBytes,
      },
    };
  }

  return obfuscateLuaStandaloneSync({
    source: params.source,
    engine: requestedEngine,
    seed: seedValue,
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
    inputBytes,
    startMs,
  });
}

function obfuscateLuaStandaloneSync(params: {
  source: string;
  engine: 'azt' | 'streaming';
  seed: number;
  enableAntiTamper: boolean;
  enableAntiHook: boolean;
  enableAntiDump: boolean;
  inputBytes: number;
  startMs: number;
}): StandaloneObfuscateResult {
  const { inputBytes, startMs, seed: seedValue, enableAntiTamper, enableAntiHook, enableAntiDump } =
    params;
  const requestedEngine = params.engine;

  if (requestedEngine === 'streaming' || inputBytes > MAX_AZT_AST_BYTES) {
    const wrapped = buildStreamingFallbackWrapper({
      scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
      scriptName: 'Obfuscated Script',
      source: params.source,
      reasonNote:
        inputBytes > MAX_AZT_AST_BYTES
          ? 'Large Payload Streaming Wrapper (>2 MB)'
          : 'Streaming XOR + Shuffled Base64',
      watermarkComment: '-- protected by keystone Lua',
    });
    return {
      engine: 'streaming',
      engineLabel: 'Streaming XOR + Shuffled Base64',
      code: wrapped,
      elapsedMs: Math.max(1, Date.now() - startMs),
      inputBytes,
      outputBytes: Buffer.byteLength(wrapped, 'utf8'),
      stats: {
        tokenCount: 0,
        statementCount: 0,
        constantPoolSize: 0,
        irInstructionCount: 0,
        payloadLength: inputBytes,
      },
    };
  }

  const aztResult = AZTObfuscator.obfuscate(params.source, {
    seed: seedValue,
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
  });

  return {
    engine: 'azt',
    engineLabel: 'AZT Obfuscator',
    code: aztResult.code,
    elapsedMs: Math.round(aztResult.elapsedMs * 100) / 100,
    inputBytes,
    outputBytes: Buffer.byteLength(aztResult.code, 'utf8'),
    stats: {
      tokenCount: aztResult.stats.tokenCount,
      statementCount: aztResult.stats.statementCount,
      constantPoolSize: aztResult.stats.constantPoolSize,
      irInstructionCount: aztResult.stats.irInstructionCount,
      payloadLength: aztResult.stats.payloadLength,
    },
  };
}

export function render403UnauthorizedHtml(params: {
  origin: string;
  scriptId: string;
  scriptName: string;
  requireAuth: boolean;
  loopedFromProtected: boolean;
}): string {
  const safeId = escapeHtml(params.scriptId);
  const safeName = escapeHtml(params.scriptName);
  const cleanOrigin = params.origin.replace(/\/+$/, '');
  const publicPath = `/loader/V1/public/${params.scriptId}.lua`;
  const protectedPath = `/loader/V1/protected/${params.scriptId}.lua`;
  const loadstringCode = buildLoadstringCode(cleanOrigin, params.scriptId, params.requireAuth);
  const safeLoadstring = escapeHtml(loadstringCode);
  const safePublicUrl = escapeHtml(`${cleanOrigin}${publicPath}`);
  const safeProtectedHref = escapeHtml(protectedPath);

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
    <title>403 Unauthorized Endpoint — Keystone Lua</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link
      href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@600;700&family=JetBrains+Mono:wght@400;500&family=Plus+Jakarta+Sans:wght@400;500;600&display=swap"
      rel="stylesheet"
    />
    <style>
      :root {
        --bg: #0b0e14;
        --surface: #121722;
        --surface-elevated: #171d2b;
        --border: #252e42;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #38bdf8;
        --danger: #ef4444;
        --danger-bg: rgba(239, 68, 68, 0.1);
        --danger-border: rgba(239, 68, 68, 0.35);
      }
      * {
        box-sizing: border-box;
      }
      html, body {
        margin: 0;
        padding: 0;
        min-height: 100%;
        background: var(--bg);
        color: var(--text);
        font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
        -webkit-font-smoothing: antialiased;
      }
      .shell {
        min-height: 100dvh;
        display: flex;
        flex-direction: column;
        justify-content: center;
        align-items: center;
        padding: 20px 16px;
      }
      .panel {
        width: 100%;
        max-width: 720px;
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 14px;
        overflow: hidden;
      }
      .topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        padding: 16px 24px;
        border-bottom: 1px solid var(--border);
        background: var(--surface-elevated);
      }
      .brand {
        font-family: 'Bricolage Grotesque', sans-serif;
        font-weight: 700;
        font-size: 16px;
        letter-spacing: -0.01em;
        color: var(--text);
        white-space: nowrap;
      }
      .status-text {
        font-family: 'JetBrains Mono', monospace;
        font-size: 12px;
        color: var(--danger);
        font-weight: 500;
        white-space: nowrap;
      }
      .body {
        padding: 28px 24px;
      }
      .kicker {
        font-family: 'JetBrains Mono', monospace;
        font-size: 13px;
        color: var(--danger);
        margin: 0 0 10px 0;
      }
      h1 {
        font-family: 'Bricolage Grotesque', sans-serif;
        font-size: clamp(1.75rem, 4vw, 2.35rem);
        line-height: 1.15;
        margin: 0 0 12px 0;
        font-weight: 700;
        letter-spacing: -0.02em;
      }
      .lead {
        margin: 0 0 24px 0;
        color: var(--muted);
        font-size: 15px;
        line-height: 1.6;
      }
      .meta-row {
        display: flex;
        flex-wrap: wrap;
        gap: 8px 14px;
        font-size: 13px;
        color: var(--muted);
        padding-bottom: 20px;
        margin-bottom: 20px;
        border-bottom: 1px solid var(--border);
      }
      .meta-row code {
        font-family: 'JetBrains Mono', monospace;
        color: var(--text);
        word-break: break-all;
      }
      .label-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        margin-bottom: 10px;
      }
      .label {
        font-size: 13px;
        font-weight: 600;
        color: var(--text);
      }
      .code-box {
        background: #080b10;
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 16px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 13px;
        line-height: 1.6;
        color: #e2e8f0;
        overflow-x: auto;
        white-space: pre-wrap;
        word-break: break-all;
        margin: 0 0 18px 0;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: 12px;
      }
      .btn {
        appearance: none;
        border: 1px solid transparent;
        border-radius: 8px;
        min-height: 44px;
        padding: 10px 18px;
        font-family: inherit;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        text-decoration: none;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        transition: background-color 150ms ease, border-color 150ms ease, transform 150ms ease;
        white-space: nowrap;
      }
      .btn-primary {
        background: var(--accent);
        color: #081018;
      }
      .btn-primary:hover {
        background: #7dd3fc;
      }
      .btn-secondary {
        background: var(--surface-elevated);
        color: var(--text);
        border-color: var(--border);
      }
      .btn-secondary:hover {
        border-color: #3b4968;
        background: #1d2536;
      }
      .trap-notice {
        margin-top: 20px;
        padding: 14px 16px;
        background: var(--danger-bg);
        border: 1px solid var(--danger-border);
        border-radius: 10px;
        font-size: 13px;
        line-height: 1.55;
        color: #fecaca;
      }
      .footer {
        padding: 14px 24px;
        border-top: 1px solid var(--border);
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        gap: 10px;
        font-size: 12px;
        color: var(--muted);
      }
      @media (max-width: 600px) {
        .topbar, .body, .footer {
          padding-left: 16px;
          padding-right: 16px;
        }
        .actions {
          flex-direction: column;
        }
        .btn {
          width: 100%;
        }
      }
    </style>
  </head>
  <body>
    <main class="shell">
      <section class="panel" aria-labelledby="err-heading">
        <header class="topbar">
          <span class="brand">Keystone Lua</span>
          <span class="status-text">HTTP 403 Forbidden</span>
        </header>

        <div class="body">
          <p class="kicker">403 · Unauthorized Endpoint</p>
          <h1 id="err-heading">Direct browser access to this loader is blocked.</h1>
          <p class="lead">
            This endpoint is protected for authorized Lua runtime execution only. Copy the loadstring below into your Lua client instead of opening the raw endpoint in a browser.
          </p>

          <div class="meta-row">
            <span>Script: <strong>${safeName}</strong></span>
            <span>·</span>
            <span>ID: <code>${safeId}</code></span>
            <span>·</span>
            <span>Endpoint: <code>${safePublicUrl}</code></span>
          </div>

          <div class="label-row">
            <span class="label">Authorized Loadstring</span>
          </div>
          <pre class="code-box" id="loadstring-text">${safeLoadstring}</pre>

          <div class="actions">
            <button type="button" class="btn btn-primary" id="copy-btn">
              Copy Loadstring
            </button>
            <a
              href="${safeProtectedHref}"
              class="btn btn-secondary"
              id="protected-loader-link"
            >
              Protected Loader
            </a>
          </div>

          <div class="trap-notice" id="trap-notice" ${
            params.loopedFromProtected ? '' : 'hidden'
          }>
            Protected Loader access is restricted. Requests to the protected loader endpoint loop back to this 403 Unauthorized Endpoint page.
            <span id="loop-counter">${
              params.loopedFromProtected ? ' (Returned to 403 endpoint)' : ''
            }</span>
          </div>
        </div>

        <footer class="footer">
          <span>Protected Endpoint Active</span>
          <span>PC &amp; Mobile Protected Endpoint</span>
        </footer>
      </section>
    </main>

    <script>
      (function () {
        var publicUrl = ${JSON.stringify(publicPath)};
        var copyBtn = document.getElementById('copy-btn');
        var codeEl = document.getElementById('loadstring-text');
        var protectedLink = document.getElementById('protected-loader-link');
        var trapNotice = document.getElementById('trap-notice');
        var loopCounter = document.getElementById('loop-counter');
        var loopCount = ${params.loopedFromProtected ? 1 : 0};

        if (window.location.pathname !== publicUrl) {
          try {
            window.history.replaceState({ trapped: true }, '', publicUrl);
          } catch (e) {}
        }

        function triggerInfiniteReturn() {
          loopCount += 1;
          try {
            window.history.pushState({ trapped: loopCount }, '', publicUrl);
          } catch (e) {}
          if (trapNotice) {
            trapNotice.hidden = false;
          }
          if (loopCounter) {
            loopCounter.textContent = ' (Loop redirect #' + loopCount + ' returned to this 403 page)';
          }
        }

        if (protectedLink) {
          protectedLink.addEventListener('click', function (ev) {
            ev.preventDefault();
            triggerInfiniteReturn();
            window.location.replace(publicUrl + '?protected_loop=' + loopCount);
          });
        }

        window.addEventListener('popstate', function () {
          triggerInfiniteReturn();
        });

        if (copyBtn && codeEl) {
          copyBtn.addEventListener('click', function () {
            var text = codeEl.textContent || '';
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(text).then(function () {
                copyBtn.textContent = 'Copied Loadstring';
                setTimeout(function () {
                  copyBtn.textContent = 'Copy Loadstring';
                }, 1600);
              });
            }
          });
        }
      })();
    </script>
  </body>
</html>`;
}
