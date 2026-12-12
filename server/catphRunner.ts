import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { LuaFactory, type LuaEngine } from 'wasmoon';
import { buildRuntimeGuardLua } from './runtimeGuards.ts';

export const MAX_CATPH_AST_BYTES = 250_000; // 250 KB threshold for Catph CustomVM; larger scripts route to Streaming Engine
export const CATPH_FAST_PROFILE_BYTES = 16_000; // Above 16 KB uses Fast Catph VM profile (no JunkLevel/NumbersToExpressions bloat)

let cachedModules: Map<string, string> | null = null;
let sharedEngine: LuaEngine | null = null;
let executionQueue: Promise<unknown> = Promise.resolve();

function loadCatphModules(): Map<string, string> {
  if (cachedModules) return cachedModules;
  const catphRoot = path.resolve(process.cwd(), 'server/catph');
  if (!fs.existsSync(catphRoot)) {
    throw new Error('Catph-Obfuscator runtime files not found in server/catph');
  }
  const map = new Map<string, string>();
  function walk(dir: string, prefix: string): void {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath, prefix ? `${prefix}.${entry.name}` : entry.name);
      } else if (entry.name.endsWith('.lua')) {
        const modName = entry.name.slice(0, -4);
        const key = `catph.${prefix ? `${prefix}.${modName}` : modName}`;
        map.set(key, fs.readFileSync(fullPath, 'utf8'));
      }
    }
  }
  walk(catphRoot, '');
  cachedModules = map;
  return map;
}

async function getCatphLuaEngine(): Promise<LuaEngine> {
  if (sharedEngine) return sharedEngine;
  const modules = loadCatphModules();
  const factory = new LuaFactory();
  const lua = await factory.createEngine();

  lua.global.set('__catph_resolve', (modName: string) => {
    return modules.get(modName) || '';
  });

  await lua.doString(`
    _G.unpack = _G.unpack or table.unpack
    if not newproxy then
      function newproxy(arg)
        local t = {}
        if arg == true then
          setmetatable(t, {})
        elseif type(arg) == "table" or type(arg) == "userdata" then
          local mt = getmetatable(arg)
          if mt then setmetatable(t, mt) end
        end
        return t
      end
    end

    package.preload["config"] = function()
      return {
        IdentPrefix = "__catph_",
        SPACE = " ",
        TAB = "\\t",
        LuaVersion = "LuaU",
        PrettyPrint = false,
        Seed = 0,
        VarNamePrefix = "",
      }
    end

    package.preload["logger"] = function()
      local L = { LogLevel = { Error = 0, Warn = 1, Info = 2, Debug = 3 }, logLevel = 1 }
      function L:debug(...) end
      function L:info(...) end
      function L:warn(...) end
      function L:log(...) end
      function L:error(msg) error(tostring(msg or "Catph error"), 0) end
      return L
    end

    table.insert(package.searchers, 1, function(modName)
      local src = __catph_resolve(modName)
      if type(src) == "string" and #src > 0 then
        local fn, err = load(src, "@" .. modName)
        if not fn then
          error("Failed to load " .. tostring(modName) .. ": " .. tostring(err), 0)
        end
        return fn
      end
      return "\\n\\tno catph module " .. tostring(modName)
    end)

    local bitMod = require("catph.bit")
    _G.bit = _G.bit or bitMod.bit
    _G.bit32 = _G.bit32 or bitMod.bit32

    local Pipeline = require("catph.pipeline")
    local Enums = require("catph.enums")

    function _G.__catph_obfuscate(sourceCode, seedVal, enableAntiDump)
      local steps = {
        { Name = "CatphEncurl", Settings = { Probability = 1.0 } },
        { Name = "StringXOR", Settings = {} },
        { Name = "ConstantArray", Settings = {} },
      }
      if enableAntiDump ~= false then
        table.insert(steps, { Name = "AntiDumpConstants", Settings = {} })
      end
      table.insert(steps, {
        Name = "CustomVM",
        Settings = {
          Renumber = true,
          StreamCipher = true,
          EncryptStrings = true,
          Flatten = true,
          MicroOps = true,
          JunkLevel = 2,
          Compress = true,
        },
      })
      table.insert(steps, { Name = "NumbersToExpressions", Settings = {} })
      local pl = Pipeline:fromConfig({
        LuaVersion = Enums.LuaVersion.LuaU,
        PrettyPrint = false,
        Seed = seedVal or 0,
        NameGenerator = "MangledShuffled",
        Steps = steps,
      })
      return pl:apply(sourceCode, "keystone_script.lua")
    end

    function _G.__catph_obfuscate_fast(sourceCode, seedVal, enableAntiDump)
      local steps = {
        { Name = "StringXOR", Settings = {} },
        { Name = "ConstantArray", Settings = {} },
      }
      if enableAntiDump ~= false then
        table.insert(steps, { Name = "AntiDumpConstants", Settings = {} })
      end
      table.insert(steps, {
        Name = "CustomVM",
        Settings = {
          Renumber = true,
          StreamCipher = true,
          EncryptStrings = true,
          Flatten = false,
          MicroOps = false,
          JunkLevel = 0,
          Compress = true,
        },
      })
      local pl = Pipeline:fromConfig({
        LuaVersion = Enums.LuaVersion.LuaU,
        PrettyPrint = false,
        Seed = seedVal or 0,
        NameGenerator = "MangledShuffled",
        Steps = steps,
      })
      return pl:apply(sourceCode, "keystone_script.lua")
    end
  `);

  sharedEngine = lua;
  return lua;
}

function resetCatphEngine(): void {
  if (sharedEngine) {
    try {
      sharedEngine.global.close();
    } catch {
      // Ignore cleanup error
    }
    sharedEngine = null;
  }
}

function buildExecutorSafeGuardPrefix(params: {
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
}): string {
  return buildRuntimeGuardLua({
    enableAntiTamper: params.enableAntiTamper ?? true,
    enableAntiHook: params.enableAntiHook ?? true,
    enableAntiDump: params.enableAntiDump ?? true,
    enableAntiEnvlog: params.enableAntiEnvlog ?? true,
    antiEnvlogMode: params.antiEnvlogMode ?? 'full',
    failCall: 'return error("[403] Runtime integrity check failed",0)',
  });
}

export interface CatphObfuscateResult {
  code: string;
  elapsedMs: number;
  inputBytes: number;
  outputBytes: number;
  profile: 'full' | 'fast';
}

export function runCatphObfuscate(params: {
  source: string;
  seed?: number;
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
}): Promise<CatphObfuscateResult> {
  const task = async (): Promise<CatphObfuscateResult> => {
    const startMs = Date.now();
    const inputBytes = Buffer.byteLength(params.source, 'utf8');
    if (inputBytes > MAX_CATPH_AST_BYTES) {
      throw new Error('Source exceeds Catph VM 250 KB AST threshold');
    }

    const useFastProfile = inputBytes > CATPH_FAST_PROFILE_BYTES;

    const seedValue =
      typeof params.seed === 'number' && Number.isFinite(params.seed) && params.seed > 0
        ? Math.floor(params.seed) % 2147483647 || 13579
        : (crypto.randomBytes(4).readUInt32BE(0) % 2147483646) + 1;

    const guardPrefix = buildExecutorSafeGuardPrefix({
      enableAntiTamper: params.enableAntiTamper ?? true,
      enableAntiHook: params.enableAntiHook ?? true,
      enableAntiDump: params.enableAntiDump ?? true,
      enableAntiEnvlog: params.enableAntiEnvlog ?? true,
      antiEnvlogMode: params.antiEnvlogMode ?? 'full',
    });

    const sourceWithGuards = guardPrefix
      ? `${guardPrefix}\nlocal function _ks_catph_main(...)\n${params.source}\nend\nreturn _ks_catph_main(...)`
      : params.source;

    try {
      const lua = await getCatphLuaEngine();
      lua.global.set('__catph_input_src', sourceWithGuards);
      lua.global.set('__catph_input_seed', seedValue);
      lua.global.set('__catph_input_antidump', params.enableAntiDump ?? true);
      const luaCall = useFastProfile
        ? 'return _G.__catph_obfuscate_fast(__catph_input_src, __catph_input_seed, __catph_input_antidump)'
        : 'return _G.__catph_obfuscate(__catph_input_src, __catph_input_seed, __catph_input_antidump)';
      const rawOutput = (await lua.doString(luaCall)) as string;
      lua.global.set('__catph_input_src', '');

      if (typeof rawOutput !== 'string' || !rawOutput.trim()) {
        throw new Error('Catph-Obfuscator produced empty output');
      }

      const finalCode = `-- protected by keystone Lua\n${rawOutput}`;
      return {
        code: finalCode,
        elapsedMs: Math.max(1, Date.now() - startMs),
        inputBytes,
        outputBytes: Buffer.byteLength(finalCode, 'utf8'),
        profile: useFastProfile ? 'fast' : 'full',
      };
    } catch (err) {
      resetCatphEngine();
      throw err;
    }
  };

  const chained = executionQueue.then(task, task);
  executionQueue = chained.catch(() => {});
  return chained;
}
