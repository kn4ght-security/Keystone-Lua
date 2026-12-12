import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { AZTObfuscator } from './azt/index.ts';
import { MAX_CATPH_AST_BYTES, runCatphObfuscate } from './catphRunner.ts';
import {
  MAX_MERCURY_BYTES,
  normalizeMercuryPreset,
  normalizeMercuryTarget,
  runMercuryObfuscate,
  type MercuryPreset,
  type MercuryTarget,
} from './mercuryRunner.ts';
import {
  MAX_CIRUS_BYTES,
  normalizeCirusTier,
  obfuscateCirus,
  type CirusTier,
} from './cirus/index.ts';
import {
  MAX_BORONIDE_BYTES,
  normalizeBoronidePreset,
  obfuscateBoronide,
  type BoronidePreset,
} from './boronide/index.ts';
import {
  MAX_IRONBREW_BYTES,
  normalizeIronBrewPreset,
  obfuscateIronBrew,
  type IronBrewPreset,
} from './ironbrew/index.ts';
import {
  normalizeOxyPreset,
  obfuscateOxy,
  type OxyPresetName,
} from './oxyfuscator/index.ts';
import {
  buildLuaChecksumHelper,
  buildPreCompileHookCheck,
  buildRuntimeGuardLua,
  computeLuaChecksumBytes,
  computeLuaChecksumString,
} from './runtimeGuards.ts';
import { normalizeHostedEngine, type HostedObfuscatorEngine } from './storage.ts';

const MAX_AZT_AST_BYTES = 350 * 1024; // 350 KB threshold for AZT bytecode VM; larger scripts route to Native-Speed Streaming
const MAX_OXY_AST_BYTES = 350 * 1024; // 350 KB threshold for Oxyfuscator layered VM; larger scripts route to Native-Speed Streaming
const COMPILED_CACHE_DIR = path.resolve(process.cwd(), 'data', 'compiled');
const MAX_MEM_CACHE_BYTES = 96 * 1024 * 1024; // 96 MB bounded in-memory compiled script LRU cache
const MAX_STAGE_CACHE_ENTRIES = 256;

interface CompiledMemoryEntry {
  code: string;
  etag: string;
  brotli: Buffer | null;
  gzip: Buffer | null;
  byteLength: number;
}

interface StagePayloadEntry {
  code: string;
  etag: string;
  brotli: Buffer | null;
  gzip: Buffer | null;
}

const compiledMemoryCache = new Map<string, CompiledMemoryEntry>();
let compiledMemoryBytes = 0;
const inFlightCompiles = new Map<string, Promise<string>>();
const stagePayloadCache = new Map<string, StagePayloadEntry>();
const inFlightStagePayloads = new Map<string, Promise<StagePayloadEntry>>();

function computePayloadEtag(tagSeed: string, code: string): string {
  const hash = crypto.createHash('sha1').update(tagSeed).update(':').update(code).digest('hex').slice(0, 16);
  return `ksl-${hash}`;
}

function compressBrotliFast(text: string): Buffer {
  return zlib.brotliCompressSync(text, {
    params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 },
  });
}

function compressGzipFast(text: string): Buffer {
  return zlib.gzipSync(text, { level: 6 });
}

function setMemoryCacheEntry(
  cacheKey: string,
  code: string,
  etagSeed: string
): CompiledMemoryEntry {
  const existing = compiledMemoryCache.get(cacheKey);
  if (existing) {
    compiledMemoryBytes -= existing.byteLength;
    compiledMemoryCache.delete(cacheKey);
  }
  const byteLength = Buffer.byteLength(code, 'utf8');
  const entry: CompiledMemoryEntry = {
    code,
    etag: computePayloadEtag(etagSeed, code),
    brotli: null,
    gzip: null,
    byteLength,
  };
  if (byteLength <= MAX_MEM_CACHE_BYTES) {
    while (compiledMemoryBytes + byteLength > MAX_MEM_CACHE_BYTES && compiledMemoryCache.size > 0) {
      const oldestKey = compiledMemoryCache.keys().next().value;
      if (!oldestKey) break;
      const oldest = compiledMemoryCache.get(oldestKey);
      compiledMemoryCache.delete(oldestKey);
      if (oldest) compiledMemoryBytes = Math.max(0, compiledMemoryBytes - oldest.byteLength);
    }
    compiledMemoryCache.set(cacheKey, entry);
    compiledMemoryBytes += byteLength;
  }
  return entry;
}

function attachLazyCompressedSize(entry: CompiledMemoryEntry, addedBytes: number): void {
  entry.byteLength += addedBytes;
  compiledMemoryBytes += addedBytes;
  while (compiledMemoryBytes > MAX_MEM_CACHE_BYTES && compiledMemoryCache.size > 1) {
    const oldestKey = compiledMemoryCache.keys().next().value;
    if (!oldestKey || compiledMemoryCache.get(oldestKey) === entry) break;
    const oldest = compiledMemoryCache.get(oldestKey);
    compiledMemoryCache.delete(oldestKey);
    if (oldest) compiledMemoryBytes = Math.max(0, compiledMemoryBytes - oldest.byteLength);
  }
}

function getCompiledDiskPath(
  scriptId: string,
  engine: HostedObfuscatorEngine,
  sha256: string
): string {
  const safeSha = sha256.replace(/[^a-f0-9]/gi, '').slice(0, 16) || 'nosha';
  return path.resolve(COMPILED_CACHE_DIR, `${scriptId}.${engine}.${safeSha}.clean.lua`);
}

export function invalidateCompiledScriptCache(scriptId: string): void {
  for (const key of Array.from(compiledMemoryCache.keys())) {
    if (key.startsWith(`${scriptId}:`)) {
      const entry = compiledMemoryCache.get(key);
      compiledMemoryCache.delete(key);
      if (entry) compiledMemoryBytes = Math.max(0, compiledMemoryBytes - entry.byteLength);
    }
  }
  for (const key of Array.from(stagePayloadCache.keys())) {
    if (key.includes(`::${scriptId}::`)) {
      stagePayloadCache.delete(key);
    }
  }
  try {
    if (fs.existsSync(COMPILED_CACHE_DIR)) {
      for (const file of fs.readdirSync(COMPILED_CACHE_DIR)) {
        if (file.startsWith(`${scriptId}.`)) {
          fs.unlinkSync(path.join(COMPILED_CACHE_DIR, file));
        }
      }
    }
  } catch {
    // Ignore cache cleanup errors
  }
}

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
  // Fast 256-entry ASCII lookup array instead of Map.get per char
  const table = new Array<string>(128);
  for (let i = 0; i < 128; i++) {
    table[i] = String.fromCharCode(i);
  }
  for (let i = 0; i < std.length; i++) {
    table[std.charCodeAt(i)] = alphabet[i];
  }
  const len = b64.length;
  const parts: string[] = [];
  const CHUNK = 65536;
  for (let start = 0; start < len; start += CHUNK) {
    const end = Math.min(len, start + CHUNK);
    let seg = '';
    for (let i = start; i < end; i++) {
      seg += table[b64.charCodeAt(i)];
    }
    parts.push(seg);
  }
  return parts.join('');
}

function derive256ByteXorKey(scriptId: string, saltHex: string): number[] {
  const blocks: Buffer[] = [];
  for (let blockIdx = 0; blockIdx < 8; blockIdx++) {
    blocks.push(
      crypto
        .createHash('sha256')
        .update(`${scriptId}:${saltHex}:${blockIdx}`)
        .digest()
    );
  }
  const fullKey = Buffer.concat(blocks);
  return Array.from(fullKey);
}

function buildStreamingFallbackWrapper(params: {
  scriptId: string;
  scriptName: string;
  source: string;
  keyLabel?: string;
  reasonNote: string;
  watermarkComment?: string;
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
}): string {
  const enableAntiTamper = params.enableAntiTamper !== false;
  const enableAntiHook = params.enableAntiHook !== false;
  const enableAntiDump = params.enableAntiDump !== false;
  const enableAntiEnvlog = params.enableAntiEnvlog !== false;
  const antiEnvlogMode = params.antiEnvlogMode === 'fast' ? 'fast' : 'full';
  const saltHex = crypto.randomBytes(16).toString('hex');
  const rawBuf = Buffer.from(params.source, 'utf8');
  const rawLen = rawBuf.length;
  const xorKey = derive256ByteXorKey(params.scriptId, saltHex);
  const encrypted = Buffer.allocUnsafe(rawLen);

  for (let i = 0; i < rawLen; i++) {
    encrypted[i] = rawBuf[i] ^ xorKey[i & 255];
  }

  const alphabet = buildShuffledBase64Alphabet(saltHex);
  const encodedPayload = encodeCustomBase64(encrypted, alphabet);
  const blobChecksum = computeLuaChecksumString(encodedPayload);
  const decodedChecksum = computeLuaChecksumBytes(rawBuf);

  // Build 0-indexed Lua table literal {[0]=k0, k1, ..., k255}
  const luaKeyLiteral = `{[0]=${xorKey[0]},${xorKey.slice(1).join(',')}}`;
  const headerLine = params.watermarkComment ?? '-- protected by keystone Lua';
  const runtimeGuards = buildRuntimeGuardLua({
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
    enableAntiEnvlog,
    antiEnvlogMode,
  });
  const checksumHelper = enableAntiTamper ? buildLuaChecksumHelper('_ksh') : '';
  const preCompileHook = buildPreCompileHookCheck(
    enableAntiHook,
    '_ld',
    'return error("[403] Hook detected", 0)'
  );

  return `${headerLine}
return (function(...)
  local _args = { n = select("#", ...), ... }
  ${runtimeGuards}
  ${checksumHelper}
  local _ld = loadstring or load
  if type(_ld) ~= "function" then
    return error("[403] Environment check failed", 0)
  end

  local _alpha = "${alphabet}"
  local _key = ${luaKeyLiteral}
  local _rawLen = ${rawLen}
  local _blob = [=[${encodedPayload}]=]
  ${
    enableAntiTamper
      ? `if _ksh(_blob) ~= ${blobChecksum} then return error("[403] Payload integrity mismatch", 0) end`
      : ''
  }

  local _sbyte = string.byte
  local _map = {}
  for i = 1, #_alpha do
    _map[_sbyte(_alpha, i)] = i - 1
  end

  local _bxor = bit32 and bit32.bxor
  if not _bxor then
    local _nx = {}
    for a = 0, 15 do
      local row = {}
      for b = 0, 15 do
        local r, p, x, y = 0, 1, a, b
        for _ = 1, 4 do
          local ax, by = x % 2, y % 2
          if ax ~= by then r = r + p end
          x = (x - ax) * 0.5
          y = (y - by) * 0.5
          p = p * 2
        end
        row[b] = r
      end
      _nx[a] = row
    end
    _bxor = function(a, b)
      local al, bl = a % 16, b % 16
      return _nx[(a - al) / 16][(b - bl) / 16] * 16 + _nx[al][bl]
    end
  end

  local function _decodePayload(data)
    if _rawLen == 0 then return "" end
    local len = #data
    if type(buffer) == "table" and type(buffer.create) == "function" and type(buffer.writeu8) == "function" and type(buffer.tostring) == "function" then
      local _buf = buffer.create(_rawLen)
      local _w8 = buffer.writeu8
      local pos = 0
      for i = 1, len, 4 do
        local a, b, c, d = _sbyte(data, i, i + 3)
        local c1 = _map[a] or 0
        local c2 = _map[b] or 0
        local r2 = c2 % 16
        if c ~= 61 and c ~= nil and d ~= 61 and d ~= nil then
          local c3 = _map[c] or 0
          local c4 = _map[d] or 0
          local r3 = c3 % 4
          _w8(_buf, pos, _bxor(c1 * 4 + (c2 - r2) / 16, _key[pos % 256]))
          pos = pos + 1
          _w8(_buf, pos, _bxor(r2 * 16 + (c3 - r3) / 4, _key[pos % 256]))
          pos = pos + 1
          _w8(_buf, pos, _bxor(r3 * 64 + c4, _key[pos % 256]))
          pos = pos + 1
        elseif c ~= 61 and c ~= nil then
          local c3 = _map[c] or 0
          local r3 = c3 % 4
          _w8(_buf, pos, _bxor(c1 * 4 + (c2 - r2) / 16, _key[pos % 256]))
          pos = pos + 1
          _w8(_buf, pos, _bxor(r2 * 16 + (c3 - r3) / 4, _key[pos % 256]))
          pos = pos + 1
        else
          _w8(_buf, pos, _bxor(c1 * 4 + (c2 - r2) / 16, _key[pos % 256]))
          pos = pos + 1
        end
      end
      local outStr = buffer.tostring(_buf)
      _buf = nil
      return outStr
    end

    local _chr = {}
    local _schar = string.char
    for idx = 0, 255 do
      _chr[idx] = _schar(idx)
    end
    local _tconcat = table.concat
    local _chunks = {}
    local _chunk = {}
    local _ci = 0
    local _pos = 0
    for i = 1, len, 4 do
      local a, b, c, d = _sbyte(data, i, i + 3)
      local c1 = _map[a] or 0
      local c2 = _map[b] or 0
      local r2 = c2 % 16
      if c ~= 61 and c ~= nil and d ~= 61 and d ~= nil then
        local c3 = _map[c] or 0
        local c4 = _map[d] or 0
        local r3 = c3 % 4
        _chunk[_ci + 1] = _chr[_bxor(c1 * 4 + (c2 - r2) / 16, _key[_pos % 256])]
        _chunk[_ci + 2] = _chr[_bxor(r2 * 16 + (c3 - r3) / 4, _key[(_pos + 1) % 256])]
        _chunk[_ci + 3] = _chr[_bxor(r3 * 64 + c4, _key[(_pos + 2) % 256])]
        _ci = _ci + 3
        _pos = _pos + 3
      elseif c ~= 61 and c ~= nil then
        local c3 = _map[c] or 0
        local r3 = c3 % 4
        _chunk[_ci + 1] = _chr[_bxor(c1 * 4 + (c2 - r2) / 16, _key[_pos % 256])]
        _chunk[_ci + 2] = _chr[_bxor(r2 * 16 + (c3 - r3) / 4, _key[(_pos + 1) % 256])]
        _ci = _ci + 2
        _pos = _pos + 2
      else
        _chunk[_ci + 1] = _chr[_bxor(c1 * 4 + (c2 - r2) / 16, _key[_pos % 256])]
        _ci = _ci + 1
        _pos = _pos + 1
      end
      if _ci >= 4095 then
        _chunks[#_chunks + 1] = _tconcat(_chunk, "", 1, _ci)
        _ci = 0
      end
    end
    if _ci > 0 then
      _chunks[#_chunks + 1] = _tconcat(_chunk, "", 1, _ci)
    end
    return _tconcat(_chunks)
  end

  local _rawSrc = _decodePayload(_blob)
  _blob = ""
  _alpha = ""
  _map = nil
  _key = nil
  if _rawLen > 0 and #_rawSrc == 0 then
    return error("[403] Empty payload", 0)
  end
  ${
    enableAntiTamper
      ? `if _ksh(_rawSrc) ~= ${decodedChecksum} then _rawSrc = "" return error("[403] Decoded integrity mismatch", 0) end`
      : ''
  }

  local _env = (getfenv and (getfenv(1) or getfenv(0))) or _ENV or _G
  ${preCompileHook}
  local fn, err
  if loadstring and setfenv then
    fn, err = loadstring(_rawSrc, "@chunk")
    if fn and type(_env) == "table" then
      pcall(setfenv, fn, _env)
    end
  elseif load then
    fn, err = load(_rawSrc, "@chunk", "t", _env)
  else
    fn, err = _ld(_rawSrc, "@chunk")
  end
  _rawSrc = ""
  _env = nil
  if not fn then
    return error("[0x1] Compilation error: " .. tostring(err), 0)
  end
  if type(_args) == "table" and (_args.n or 0) > 0 then
    local unp = table.unpack or unpack
    return fn(unp(_args, 1, _args.n))
  end
  return fn()
end)(...)`;
}

export type LoaderStageType = 'bootstrap' | 'wrapper';

function buildLoaderStageLuaSource(params: {
  stage: LoaderStageType;
  origin: string;
  scriptId: string;
  requireAuth: boolean;
}): string {
  const cleanOrigin = params.origin.replace(/\/+$/, '');
  const nextEndpoint =
    params.stage === 'bootstrap'
      ? `${cleanOrigin}/loader/V1/wrapper/${params.scriptId}.lua`
      : `${cleanOrigin}/loader/V1/protected/${params.scriptId}.lua`;
  const trapLoopUrl = `${nextEndpoint}?trap=1`;
  const stageHeader = params.stage === 'bootstrap' ? 'X-Lua-Bootstrap' : 'X-Lua-Wrapper';
  const chunkLabel =
    params.stage === 'bootstrap' ? '@keystone_wrapper' : '@keystone_protected';

  return `
local nextEndpoint = ${JSON.stringify(nextEndpoint)}
local trapEndpoint = ${JSON.stringify(trapLoopUrl)}
local requireAuth = ${params.requireAuth ? 'true' : 'false'}
local _callerEnv = (getfenv and (getfenv(1) or getfenv(0))) or _ENV or _G

local function resolveExecFn()
  if getgenv then
    local okG, g = pcall(getgenv)
    if okG and type(g) == "table" and type(g["loadstring"]) == "function" then
      return g["loadstring"]
    end
  end
  return loadstring or load
end

local execFn = resolveExecFn()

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

local function extractAuthError(body)
  if type(body) ~= "string" then return nil end
  local authMsg = string.match(body, '(%[Keystone Auth%][^"\\r\\n]+)')
  if authMsg then return authMsg end
  return nil
end

local keyVal = ""
local clientHwid = "UNKNOWN-CLIENT"

if requireAuth then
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
  if keyVal == "" and type(_callerEnv) == "table" then
    if type(_callerEnv["script_key"]) == "string" and _callerEnv["script_key"] ~= "" then
      keyVal = _callerEnv["script_key"]
    elseif type(_callerEnv["Key"]) == "string" and _callerEnv["Key"] ~= "" then
      keyVal = _callerEnv["Key"]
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
end

local fullUrl = requireAuth
  and (nextEndpoint .. "?key=" .. urlEncode(keyVal) .. "&hwid=" .. urlEncode(clientHwid))
  or nextEndpoint
local reqFn = request or http_request or (http and http.request) or (syn and syn.request)
local payloadBody = nil
local rejectedByServer = false
local serverRejectionReason = nil

if type(reqFn) == "function" then
  local reqHeaders = {
    ["Accept"] = "*/*",
    ["User-Agent"] = "Roblox/WinInet",
    [${JSON.stringify(stageHeader)}] = "1"
  }
  if requireAuth then
    reqHeaders["X-Script-Key"] = keyVal
    reqHeaders["X-Lua-HWID"] = clientHwid
  end
  local ok, resp = pcall(reqFn, {
    Url = fullUrl,
    Method = "GET",
    Headers = reqHeaders
  })
  if ok and (type(resp) == "table" or type(resp) == "userdata") then
    local okFields, code, body, success = pcall(function()
      return (resp.StatusCode or resp.statusCode or resp.status_code or resp.status),
        (resp.Body or resp.body),
        resp.Success
    end)
    if okFields then
      if (code == 200 or success == true) and type(body) == "string" and #body > 0 then
        if string.find(body, "-- [403_PROTECTED_LOADER]", 1, true) then
          rejectedByServer = true
          serverRejectionReason = extractAuthError(body)
        else
          payloadBody = body
        end
      elseif type(body) == "string" and string.find(body, "-- [403_PROTECTED_LOADER]", 1, true) then
        rejectedByServer = true
        serverRejectionReason = extractAuthError(body)
      end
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
      serverRejectionReason = extractAuthError(body)
    else
      payloadBody = body
    end
  end
end

if not payloadBody then
  return triggerProtectedTrap(
    rejectedByServer and (serverRejectionReason or "[403] Authorization failed.") or "[403] Failed to reach protected loader endpoint."
  )
end

local compiledFn, compileErr
if type(setfenv) == "function" then
  local okC, fnOrErr, err2 = pcall(execFn, payloadBody, ${JSON.stringify(chunkLabel)})
  if not okC then
    okC, fnOrErr, err2 = pcall(execFn, payloadBody)
  end
  if okC and type(fnOrErr) == "function" then
    compiledFn = fnOrErr
    if type(_callerEnv) == "table" then
      pcall(setfenv, compiledFn, _callerEnv)
    end
  else
    compileErr = err2 or fnOrErr
  end
elseif type(load) == "function" then
  if type(_callerEnv) == "table" then
    compiledFn, compileErr = load(payloadBody, ${JSON.stringify(chunkLabel)}, "t", _callerEnv)
  else
    compiledFn, compileErr = load(payloadBody, ${JSON.stringify(chunkLabel)})
  end
else
  local okC, fnOrErr, err2 = pcall(execFn, payloadBody, ${JSON.stringify(chunkLabel)})
  if okC and type(fnOrErr) == "function" then
    compiledFn = fnOrErr
  else
    compileErr = err2 or fnOrErr
  end
end
payloadBody = nil
if type(compiledFn) ~= "function" then
  return triggerProtectedTrap("[0x1] Compilation error: " .. tostring(compileErr))
end
return compiledFn(...)
`;
}

async function obfuscateLoaderStageCode(
  stageSource: string,
  stageEngine: 'catph' | 'azt' | 'oxyfuscator' | 'cirus' | 'boronide' | 'ironbrew',
  enableAntiEnvlog = true
): Promise<string> {
  if (stageEngine === 'catph') {
    try {
      const catphRes = await runCatphObfuscate({
        source: stageSource,
        seed: randomSeed32(),
        enableAntiTamper: true,
        enableAntiHook: true,
        enableAntiDump: true,
        enableAntiEnvlog,
        antiEnvlogMode: 'fast',
      });
      return catphRes.code;
    } catch {
      // Fall back to AZT VM if WASM Lua compiler encounters an unexpected error
    }
  } else if (stageEngine === 'oxyfuscator') {
    try {
      const oxyRes = obfuscateOxy(stageSource, {
        preset: 'maximum',
        seed: randomSeed32(),
        enableAntiTamper: true,
        enableAntiHook: true,
        enableAntiDump: true,
        enableAntiEnvlog,
        antiEnvlogMode: 'fast',
      });
      return oxyRes.code;
    } catch {
      // Fall back to AZT VM if unexpected error occurs
    }
  } else if (stageEngine === 'cirus') {
    try {
      const cirusRes = obfuscateCirus(stageSource, {
        tier: 'cat',
        seed: randomSeed32(),
        enableAntiTamper: true,
        enableAntiHook: true,
        enableAntiDump: true,
        enableAntiEnvlog,
        antiEnvlogMode: 'fast',
      });
      return cirusRes.code;
    } catch {
      // Fall back to AZT VM if unexpected error occurs
    }
  } else if (stageEngine === 'boronide') {
    try {
      const boronideRes = obfuscateBoronide(stageSource, {
        preset: 'standard',
        seed: randomSeed32(),
        enableAntiTamper: true,
        enableAntiHook: true,
        enableAntiDump: true,
        enableAntiEnvlog,
        antiEnvlogMode: 'fast',
      });
      return boronideRes.code;
    } catch {
      // Fall back to AZT VM if unexpected error occurs
    }
  } else if (stageEngine === 'ironbrew') {
    try {
      const ibRes = obfuscateIronBrew(stageSource, {
        preset: 'standard',
        seed: randomSeed32(),
        enableAntiTamper: true,
        enableAntiHook: true,
        enableAntiDump: true,
        enableAntiEnvlog,
        antiEnvlogMode: 'fast',
      });
      return ibRes.code;
    } catch {
      // Fall back to AZT VM if unexpected error occurs
    }
  }

  const aztResult = AZTObfuscator.obfuscate(stageSource, {
    seed: randomSeed32(),
    enableAntiTamper: true,
    enableAntiHook: true,
    enableAntiDump: true,
    enableAntiEnvlog,
    antiEnvlogMode: 'fast',
  });
  return aztResult.code;
}

export async function getLoaderStagePayload(params: {
  stage: LoaderStageType;
  origin: string;
  scriptId: string;
  requireAuth: boolean;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): Promise<{ code: string; etag: string; getBrotli: () => Buffer; getGzip: () => Buffer }> {
  const stageEngine: 'catph' | 'azt' | 'oxyfuscator' | 'cirus' | 'boronide' | 'ironbrew' =
    params.engine === 'catph'
      ? 'catph'
      : params.engine === 'oxyfuscator'
        ? 'oxyfuscator'
        : params.engine === 'cirus'
          ? 'cirus'
          : params.engine === 'boronide'
            ? 'boronide'
            : params.engine === 'ironbrew'
              ? 'ironbrew'
              : 'azt';
  const enableAntiEnvlog = params.enableAntiEnvlog !== false;
  const cleanOrigin = params.origin.replace(/\/+$/, '');
  const cacheKey = `${params.stage}::${cleanOrigin}::${params.scriptId}::${
    params.requireAuth ? 'auth' : 'pub'
  }::${stageEngine}::${enableAntiEnvlog ? 'envlog1' : 'envlog0'}`;
  let entry = stagePayloadCache.get(cacheKey);

  if (!entry) {
    let pending = inFlightStagePayloads.get(cacheKey);
    if (!pending) {
      pending = (async () => {
        const stageSource = buildLoaderStageLuaSource({
          stage: params.stage,
          origin: cleanOrigin,
          scriptId: params.scriptId,
          requireAuth: params.requireAuth,
        });
        const output = await obfuscateLoaderStageCode(stageSource, stageEngine, enableAntiEnvlog);

        const built: StagePayloadEntry = {
          code: output,
          etag: computePayloadEtag(`stage:${cacheKey}`, output),
          brotli: null,
          gzip: null,
        };
        if (stagePayloadCache.size >= MAX_STAGE_CACHE_ENTRIES) {
          const firstKey = stagePayloadCache.keys().next().value;
          if (firstKey) stagePayloadCache.delete(firstKey);
        }
        stagePayloadCache.set(cacheKey, built);
        return built;
      })();
      inFlightStagePayloads.set(cacheKey, pending);
    }

    try {
      entry = await pending;
    } finally {
      inFlightStagePayloads.delete(cacheKey);
    }
  }

  const cachedEntry = entry;
  return {
    code: cachedEntry.code,
    etag: cachedEntry.etag,
    getBrotli: () => {
      if (!cachedEntry.brotli) {
        cachedEntry.brotli = compressBrotliFast(cachedEntry.code);
      }
      return cachedEntry.brotli;
    },
    getGzip: () => {
      if (!cachedEntry.gzip) {
        cachedEntry.gzip = compressGzipFast(cachedEntry.code);
      }
      return cachedEntry.gzip;
    },
  };
}

export async function getBootstrapPayload(params: {
  origin: string;
  scriptId: string;
  requireAuth: boolean;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): Promise<{ code: string; etag: string; getBrotli: () => Buffer; getGzip: () => Buffer }> {
  return getLoaderStagePayload({ ...params, stage: 'bootstrap' });
}

export async function getLoaderWrapperPayload(params: {
  origin: string;
  scriptId: string;
  requireAuth: boolean;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): Promise<{ code: string; etag: string; getBrotli: () => Buffer; getGzip: () => Buffer }> {
  return getLoaderStagePayload({ ...params, stage: 'wrapper' });
}

export async function getProtectedAuthBridgePayload(params: {
  origin: string;
  scriptId: string;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): Promise<{ code: string; etag: string; getBrotli: () => Buffer; getGzip: () => Buffer }> {
  return getBootstrapPayload({ ...params, requireAuth: true });
}

export async function buildProtectedAuthBridgeForEngine(params: {
  origin: string;
  scriptId: string;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): Promise<string> {
  const payload = await getBootstrapPayload({ ...params, requireAuth: true });
  return payload.code;
}

async function compileHostedScriptUncached(params: {
  scriptId: string;
  scriptName: string;
  source: string;
  keyLabel?: string;
  engine: HostedObfuscatorEngine;
}): Promise<string> {
  const inputBytes = Buffer.byteLength(params.source, 'utf8');
  const noLayerFlags = {
    enableAntiTamper: false,
    enableAntiHook: false,
    enableAntiDump: false,
    enableAntiEnvlog: false,
  } as const;

  if (params.engine === 'ironbrew') {
    if (inputBytes <= MAX_IRONBREW_BYTES) {
      try {
        const ibResult = obfuscateIronBrew(params.source, {
          preset: 'maximum',
          seed: randomSeed32(),
          ...noLayerFlags,
        });
        return ibResult.code;
      } catch {
        return buildStreamingFallbackWrapper({
          scriptId: params.scriptId,
          scriptName: params.scriptName,
          source: params.source,
          keyLabel: params.keyLabel,
          reasonNote: 'Streaming Fallback Payload',
          watermarkComment: '-- protected by IronBrew 2',
          ...noLayerFlags,
        });
      }
    }

    return buildStreamingFallbackWrapper({
      scriptId: params.scriptId,
      scriptName: params.scriptName,
      source: params.source,
      keyLabel: params.keyLabel,
      reasonNote: 'High-Speed Streaming Output (>1 MB)',
      watermarkComment: '-- protected by IronBrew 2',
      ...noLayerFlags,
    });
  }

  if (params.engine === 'boronide') {
    if (inputBytes <= MAX_BORONIDE_BYTES) {
      try {
        const boronideResult = obfuscateBoronide(params.source, {
          preset: 'maximum',
          seed: randomSeed32(),
          ...noLayerFlags,
        });
        return boronideResult.code;
      } catch {
        return buildStreamingFallbackWrapper({
          scriptId: params.scriptId,
          scriptName: params.scriptName,
          source: params.source,
          keyLabel: params.keyLabel,
          reasonNote: 'Streaming Fallback Payload',
          watermarkComment: '-- protected by Boronide Obfuscator',
          ...noLayerFlags,
        });
      }
    }

    return buildStreamingFallbackWrapper({
      scriptId: params.scriptId,
      scriptName: params.scriptName,
      source: params.source,
      keyLabel: params.keyLabel,
      reasonNote: 'High-Speed Streaming Output (>1 MB)',
      watermarkComment: '-- protected by Boronide Obfuscator',
      ...noLayerFlags,
    });
  }

  if (params.engine === 'cirus') {
    if (inputBytes <= MAX_CIRUS_BYTES) {
      try {
        const cirusResult = obfuscateCirus(params.source, {
          tier: 'tiger',
          seed: randomSeed32(),
          ...noLayerFlags,
        });
        return cirusResult.code;
      } catch {
        return buildStreamingFallbackWrapper({
          scriptId: params.scriptId,
          scriptName: params.scriptName,
          source: params.source,
          keyLabel: params.keyLabel,
          reasonNote: 'Streaming Fallback Payload',
          watermarkComment: '-- protected by Cirus Obfuscator',
          ...noLayerFlags,
        });
      }
    }

    return buildStreamingFallbackWrapper({
      scriptId: params.scriptId,
      scriptName: params.scriptName,
      source: params.source,
      keyLabel: params.keyLabel,
      reasonNote: 'High-Speed Streaming Output (>1 MB)',
      watermarkComment: '-- protected by Cirus Obfuscator',
      ...noLayerFlags,
    });
  }

  if (params.engine === 'oxyfuscator') {
    if (inputBytes <= MAX_OXY_AST_BYTES) {
      try {
        const oxyResult = obfuscateOxy(params.source, {
          preset: 'maximum',
          seed: randomSeed32(),
          ...noLayerFlags,
        });
        return oxyResult.code;
      } catch {
        return buildStreamingFallbackWrapper({
          scriptId: params.scriptId,
          scriptName: params.scriptName,
          source: params.source,
          keyLabel: params.keyLabel,
          reasonNote: 'Streaming Fallback Payload for Extended Syntax',
          ...noLayerFlags,
        });
      }
    }

    return buildStreamingFallbackWrapper({
      scriptId: params.scriptId,
      scriptName: params.scriptName,
      source: params.source,
      keyLabel: params.keyLabel,
      reasonNote: 'High-Speed Streaming Output (>350 KB)',
      ...noLayerFlags,
    });
  }

  if (params.engine === 'mercury') {
    if (inputBytes <= MAX_MERCURY_BYTES) {
      const mercuryResult = await runMercuryObfuscate({
        source: params.source,
        preset: 'maximum',
        target: 'roblox',
      });
      return mercuryResult.code;
    }

    return buildStreamingFallbackWrapper({
      scriptId: params.scriptId,
      scriptName: params.scriptName,
      source: params.source,
      keyLabel: params.keyLabel,
      reasonNote: 'High-Speed Streaming Output (>450 KB)',
      ...noLayerFlags,
    });
  }

  if (params.engine === 'catph') {
    if (inputBytes <= MAX_CATPH_AST_BYTES) {
      try {
        const catphResult = await runCatphObfuscate({
          source: params.source,
          seed: randomSeed32(),
          ...noLayerFlags,
        });
        return catphResult.code;
      } catch {
        return buildStreamingFallbackWrapper({
          scriptId: params.scriptId,
          scriptName: params.scriptName,
          source: params.source,
          keyLabel: params.keyLabel,
          reasonNote: 'Streaming Fallback Payload for Extended Syntax',
          ...noLayerFlags,
        });
      }
    }

    return buildStreamingFallbackWrapper({
      scriptId: params.scriptId,
      scriptName: params.scriptName,
      source: params.source,
      keyLabel: params.keyLabel,
      reasonNote: 'High-Speed Streaming Output (>250 KB)',
      ...noLayerFlags,
    });
  }

  if (inputBytes <= MAX_AZT_AST_BYTES) {
    try {
      const aztResult = AZTObfuscator.obfuscate(params.source, {
        seed: randomSeed32(),
        ...noLayerFlags,
      });
      return aztResult.code;
    } catch {
      return buildStreamingFallbackWrapper({
        scriptId: params.scriptId,
        scriptName: params.scriptName,
        source: params.source,
        keyLabel: params.keyLabel,
        reasonNote: 'Streaming Fallback Payload for Extended Syntax',
        ...noLayerFlags,
      });
    }
  }

  return buildStreamingFallbackWrapper({
    scriptId: params.scriptId,
    scriptName: params.scriptName,
    source: params.source,
    keyLabel: params.keyLabel,
    reasonNote: 'High-Speed Streaming Output (>350 KB)',
    ...noLayerFlags,
  });
}

function createCompiledDeliveryResult(
  cacheKey: string,
  entry: CompiledMemoryEntry
): { code: string; etag: string; getBrotli: () => Buffer; getGzip: () => Buffer } {
  return {
    code: entry.code,
    etag: entry.etag,
    getBrotli: () => {
      if (!entry.brotli) {
        const compressed = compressBrotliFast(entry.code);
        entry.brotli = compressed;
        if (compiledMemoryCache.has(cacheKey)) {
          attachLazyCompressedSize(entry, compressed.byteLength);
        }
      }
      return entry.brotli;
    },
    getGzip: () => {
      if (!entry.gzip) {
        const compressed = compressGzipFast(entry.code);
        entry.gzip = compressed;
        if (compiledMemoryCache.has(cacheKey)) {
          attachLazyCompressedSize(entry, compressed.byteLength);
        }
      }
      return entry.gzip;
    },
  };
}

export async function getOrCompileHostedScript(params: {
  scriptId: string;
  scriptName: string;
  source: string;
  sha256?: string;
  keyLabel?: string;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): Promise<{ code: string; etag: string; getBrotli: () => Buffer; getGzip: () => Buffer }> {
  const engine: HostedObfuscatorEngine = normalizeHostedEngine(params.engine);
  const sha =
    params.sha256 || crypto.createHash('sha256').update(params.source, 'utf8').digest('hex');
  const cacheKey = `${params.scriptId}:${engine}:${sha.slice(0, 16)}:clean`;

  const memHit = compiledMemoryCache.get(cacheKey);
  if (memHit) {
    // Refresh LRU position
    compiledMemoryCache.delete(cacheKey);
    compiledMemoryCache.set(cacheKey, memHit);
    return createCompiledDeliveryResult(cacheKey, memHit);
  }

  const diskPath = getCompiledDiskPath(params.scriptId, engine, sha);
  try {
    const diskCode = await fs.promises.readFile(diskPath, 'utf8');
    if (diskCode.length > 0) {
      const entry = setMemoryCacheEntry(cacheKey, diskCode, cacheKey);
      return createCompiledDeliveryResult(cacheKey, entry);
    }
  } catch {
    // Not on disk or unreadable — compile below
  }

  let pending = inFlightCompiles.get(cacheKey);
  if (!pending) {
    pending = (async () => {
      const compiled = await compileHostedScriptUncached({
        scriptId: params.scriptId,
        scriptName: params.scriptName,
        source: params.source,
        keyLabel: params.keyLabel,
        engine,
      });
      setMemoryCacheEntry(cacheKey, compiled, cacheKey);
      // Persist compiled payload to disk asynchronously without blocking Lua delivery
      void (async () => {
        try {
          await fs.promises.mkdir(COMPILED_CACHE_DIR, { recursive: true });
          const tmpPath = `${diskPath}.${crypto.randomBytes(4).toString('hex')}.tmp`;
          await fs.promises.writeFile(tmpPath, compiled, 'utf8');
          await fs.promises.rename(tmpPath, diskPath);
        } catch {
          // Non-fatal if cache write fails
        }
      })();
      return compiled;
    })();
    inFlightCompiles.set(cacheKey, pending);
  }

  let code: string;
  try {
    code = await pending;
  } finally {
    inFlightCompiles.delete(cacheKey);
  }

  const hit = compiledMemoryCache.get(cacheKey);
  if (hit) {
    return createCompiledDeliveryResult(cacheKey, hit);
  }

  const fallbackEtag = computePayloadEtag(cacheKey, code);
  return {
    code,
    etag: fallbackEtag,
    getBrotli: () => compressBrotliFast(code),
    getGzip: () => compressGzipFast(code),
  };
}

export function prewarmHostedScript(params: {
  scriptId: string;
  scriptName: string;
  source: string;
  sha256?: string;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): void {
  setImmediate(() => {
    void getOrCompileHostedScript(params).catch(() => {});
  });
}

export async function buildFullObfuscatedScriptForEngine(params: {
  scriptId: string;
  scriptName: string;
  source: string;
  sha256?: string;
  keyLabel?: string;
  engine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
}): Promise<string> {
  const { code } = await getOrCompileHostedScript(params);
  return code;
}

export type StandaloneObfuscatorEngine =
  | 'catph'
  | 'azt'
  | 'mercury'
  | 'oxyfuscator'
  | 'cirus'
  | 'boronide'
  | 'ironbrew'
  | 'streaming';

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
  enableAntiEnvlog?: boolean;
  mercuryPreset?: MercuryPreset;
  mercuryTarget?: MercuryTarget;
  oxyPreset?: OxyPresetName;
  cirusTier?: CirusTier;
  boronidePreset?: BoronidePreset;
  ironBrewPreset?: IronBrewPreset;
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
  const enableAntiEnvlog = params.enableAntiEnvlog ?? true;

  if (requestedEngine === 'mercury') {
    const guardPrefix = buildRuntimeGuardLua({
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
      enableAntiEnvlog,
      antiEnvlogMode: 'full',
    });
    const guardedSource = guardPrefix ? `${guardPrefix}\n${params.source}` : params.source;
    if (Buffer.byteLength(guardedSource, 'utf8') > MAX_MERCURY_BYTES) {
      const wrapped = buildStreamingFallbackWrapper({
        scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
        scriptName: 'Obfuscated Script',
        source: params.source,
        reasonNote: 'High-Speed Streaming Wrapper (>450 KB)',
        watermarkComment: '-- protected by keystone Lua',
        enableAntiTamper,
        enableAntiHook,
        enableAntiDump,
        enableAntiEnvlog,
        antiEnvlogMode: 'full',
      });
      return {
        engine: 'streaming',
        engineLabel: 'High-Speed Streaming Loader (Luau Buffer + Shuffled Base64)',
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

    const mercuryRes = await runMercuryObfuscate({
      source: guardedSource,
      preset: normalizeMercuryPreset(params.mercuryPreset),
      target: normalizeMercuryTarget(params.mercuryTarget),
    });
    return {
      engine: 'mercury',
      engineLabel: `Mercury (${mercuryRes.preset}, ${mercuryRes.target})`,
      code: mercuryRes.code,
      elapsedMs: mercuryRes.durationMs,
      inputBytes,
      outputBytes: mercuryRes.outputBytes,
      stats: {
        tokenCount: 0,
        statementCount: 0,
        constantPoolSize: 0,
        irInstructionCount: 0,
        payloadLength: inputBytes,
      },
    };
  }

  if (requestedEngine === 'catph') {
    if (inputBytes > MAX_CATPH_AST_BYTES) {
      const wrapped = buildStreamingFallbackWrapper({
        scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
        scriptName: 'Obfuscated Script',
        source: params.source,
        reasonNote: 'High-Speed Streaming Wrapper (>250 KB)',
        watermarkComment: '-- protected by keystone Lua',
        enableAntiTamper,
        enableAntiHook,
        enableAntiDump,
        enableAntiEnvlog,
        antiEnvlogMode: 'full',
      });
      return {
        engine: 'streaming',
        engineLabel: 'High-Speed Streaming Loader (Luau Buffer + Shuffled Base64)',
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
      enableAntiEnvlog,
      antiEnvlogMode: 'full',
    });
    return {
      engine: 'catph',
      engineLabel:
        catphRes.profile === 'fast'
          ? 'Catph Obfuscator (Fast VM Profile)'
          : 'Catph Obfuscator (CustomVM + StringXOR)',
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

  if (requestedEngine === 'oxyfuscator') {
    const oxyPreset = normalizeOxyPreset(params.oxyPreset);
    const maxBytes =
      oxyPreset === 'minimum' || oxyPreset === 'balanced' ? 2 * 1024 * 1024 : MAX_OXY_AST_BYTES;
    if (inputBytes > maxBytes) {
      const wrapped = buildStreamingFallbackWrapper({
        scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
        scriptName: 'Obfuscated Script',
        source: params.source,
        reasonNote: `High-Speed Streaming Wrapper (>${oxyPreset === 'minimum' || oxyPreset === 'balanced' ? '2 MB' : '350 KB'})`,
        watermarkComment: '-- protected by keystone Lua',
        enableAntiTamper,
        enableAntiHook,
        enableAntiDump,
        enableAntiEnvlog,
        antiEnvlogMode: 'full',
      });
      return {
        engine: 'streaming',
        engineLabel: 'High-Speed Streaming Loader (Luau Buffer + Shuffled Base64)',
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

    const oxyRes = obfuscateOxy(params.source, {
      preset: oxyPreset,
      seed: seedValue,
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
      enableAntiEnvlog,
      antiEnvlogMode: 'full',
    });
    return {
      engine: 'oxyfuscator',
      engineLabel: `Oxyfuscator (${oxyRes.preset})`,
      code: oxyRes.code,
      elapsedMs: oxyRes.elapsedMs,
      inputBytes,
      outputBytes: Buffer.byteLength(oxyRes.code, 'utf8'),
      stats: {
        tokenCount: 0,
        statementCount: 0,
        constantPoolSize: 0,
        irInstructionCount: 0,
        payloadLength: inputBytes,
      },
    };
  }

  if (requestedEngine === 'cirus') {
    const cirusTier = normalizeCirusTier(params.cirusTier);
    if (inputBytes > MAX_CIRUS_BYTES) {
      const wrapped = buildStreamingFallbackWrapper({
        scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
        scriptName: 'Obfuscated Script',
        source: params.source,
        reasonNote: 'High-Speed Streaming Wrapper (>1 MB)',
        watermarkComment: '-- protected by Cirus Obfuscator',
        enableAntiTamper,
        enableAntiHook,
        enableAntiDump,
        enableAntiEnvlog,
        antiEnvlogMode: 'full',
      });
      return {
        engine: 'streaming',
        engineLabel: 'High-Speed Streaming Loader (Luau Buffer + Shuffled Base64)',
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

    const cirusRes = obfuscateCirus(params.source, {
      tier: cirusTier,
      seed: seedValue,
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
      enableAntiEnvlog,
      antiEnvlogMode: 'full',
    });
    return {
      engine: 'cirus',
      engineLabel: `Cirus Obfuscator (${cirusRes.tier})`,
      code: cirusRes.code,
      elapsedMs: cirusRes.elapsedMs,
      inputBytes,
      outputBytes: cirusRes.outputBytes,
      stats: {
        tokenCount: 0,
        statementCount: 0,
        constantPoolSize: 0,
        irInstructionCount: 0,
        payloadLength: inputBytes,
      },
    };
  }

  if (requestedEngine === 'boronide') {
    const boronidePreset = normalizeBoronidePreset(params.boronidePreset);
    if (inputBytes > MAX_BORONIDE_BYTES) {
      const wrapped = buildStreamingFallbackWrapper({
        scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
        scriptName: 'Obfuscated Script',
        source: params.source,
        reasonNote: 'High-Speed Streaming Wrapper (>1 MB)',
        watermarkComment: '-- protected by Boronide Obfuscator',
        enableAntiTamper,
        enableAntiHook,
        enableAntiDump,
        enableAntiEnvlog,
        antiEnvlogMode: 'full',
      });
      return {
        engine: 'streaming',
        engineLabel: 'High-Speed Streaming Loader (Luau Buffer + Shuffled Base64)',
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

    const boronideRes = obfuscateBoronide(params.source, {
      preset: boronidePreset,
      seed: seedValue,
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
      enableAntiEnvlog,
      antiEnvlogMode: 'full',
    });
    return {
      engine: 'boronide',
      engineLabel: `Boronide Obfuscator (${boronideRes.preset})`,
      code: boronideRes.code,
      elapsedMs: boronideRes.elapsedMs,
      inputBytes,
      outputBytes: boronideRes.outputBytes,
      stats: boronideRes.stats,
    };
  }

  if (requestedEngine === 'ironbrew') {
    const ironBrewPreset = normalizeIronBrewPreset(params.ironBrewPreset);
    if (inputBytes > MAX_IRONBREW_BYTES) {
      const wrapped = buildStreamingFallbackWrapper({
        scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
        scriptName: 'Obfuscated Script',
        source: params.source,
        reasonNote: 'High-Speed Streaming Wrapper (>1 MB)',
        watermarkComment: '-- protected by IronBrew 2',
        enableAntiTamper,
        enableAntiHook,
        enableAntiDump,
        enableAntiEnvlog,
        antiEnvlogMode: 'full',
      });
      return {
        engine: 'streaming',
        engineLabel: 'High-Speed Streaming Loader (Luau Buffer + Shuffled Base64)',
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

    const ibRes = obfuscateIronBrew(params.source, {
      preset: ironBrewPreset,
      seed: seedValue,
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
      enableAntiEnvlog,
      antiEnvlogMode: 'full',
    });
    return {
      engine: 'ironbrew',
      engineLabel: `IronBrew 2 (${ibRes.preset})`,
      code: ibRes.code,
      elapsedMs: ibRes.elapsedMs,
      inputBytes,
      outputBytes: ibRes.outputBytes,
      stats: ibRes.stats,
    };
  }

  return obfuscateLuaStandaloneSync({
    source: params.source,
    engine: requestedEngine,
    seed: seedValue,
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
    enableAntiEnvlog,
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
  enableAntiEnvlog: boolean;
  inputBytes: number;
  startMs: number;
}): StandaloneObfuscateResult {
  const {
    inputBytes,
    startMs,
    seed: seedValue,
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
    enableAntiEnvlog,
  } = params;
  const requestedEngine = params.engine;

  if (requestedEngine === 'streaming' || inputBytes > MAX_AZT_AST_BYTES) {
    const wrapped = buildStreamingFallbackWrapper({
      scriptId: `Standalone_${crypto.randomBytes(4).toString('hex')}`,
      scriptName: 'Obfuscated Script',
      source: params.source,
      reasonNote:
        inputBytes > MAX_AZT_AST_BYTES
          ? 'High-Speed Streaming Wrapper (>350 KB)'
          : 'High-Speed Streaming XOR + Shuffled Base64',
      watermarkComment: '-- protected by keystone Lua',
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
      enableAntiEnvlog,
      antiEnvlogMode: 'full',
    });
    return {
      engine: 'streaming',
      engineLabel: 'High-Speed Streaming Loader (Luau Buffer + Shuffled Base64)',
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
    enableAntiEnvlog,
    antiEnvlogMode: 'full',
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
