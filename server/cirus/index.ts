import crypto from 'crypto';
import {
  buildLuaChecksumHelper,
  buildPreCompileHookCheck,
  buildRuntimeGuardLua,
  computeLuaChecksumBytes,
  computeLuaChecksumString,
} from '../runtimeGuards.ts';

export type CirusTier = 'cat' | 'fox' | 'tiger';

export interface CirusObfuscateOptions {
  tier?: CirusTier;
  seed?: number;
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
}

export interface CirusObfuscateResult {
  code: string;
  tier: CirusTier;
  seed: number;
  elapsedMs: number;
  inputBytes: number;
  outputBytes: number;
}

export const MAX_CIRUS_BYTES = 1024 * 1024; // 1 MB fast O(N) Cirus threshold; larger scripts use Native Buffer Streaming

export function normalizeCirusTier(raw: unknown): CirusTier {
  if (raw === 'cat' || raw === 'fox' || raw === 'tiger') {
    return raw;
  }
  return 'tiger';
}

function createRng(seed: number): () => number {
  let state = seed >>> 0 || 0x43495255;
  for (let i = 0; i < 16; i++) {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    void (t ^ (t >>> 14));
  }
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

function isIdentCharCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95
  );
}

function matchLongBracketOpen(src: string, pos: number): number {
  if (src[pos] !== '[') return -1;
  let idx = pos + 1;
  let eqCount = 0;
  while (idx < src.length && src[idx] === '=') {
    eqCount++;
    idx++;
  }
  if (src[idx] === '[') {
    return eqCount;
  }
  return -1;
}

function skipLongBracket(src: string, openPos: number, eqCount: number): number {
  const closeToken = `]${'='.repeat(eqCount)}]`;
  const startSearch = openPos + 2 + eqCount;
  const closeIdx = src.indexOf(closeToken, startSearch);
  return closeIdx === -1 ? src.length : closeIdx + closeToken.length;
}

function skipQuotedString(src: string, startPos: number): number {
  const quote = src[startPos];
  let i = startPos + 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i + 1;
    }
    i++;
  }
  return src.length;
}

function skipBacktickString(src: string, startPos: number): number {
  let i = startPos + 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === '`') {
      return i + 1;
    }
    if (ch === '{') {
      let depth = 1;
      i++;
      while (i < src.length && depth > 0) {
        const inner = src[i];
        if (inner === '"' || inner === "'") {
          i = skipQuotedString(src, i);
          continue;
        }
        if (inner === '`') {
          i = skipBacktickString(src, i);
          continue;
        }
        if (inner === '{') depth++;
        else if (inner === '}') depth--;
        i++;
      }
      continue;
    }
    i++;
  }
  return src.length;
}

function extractBalancedParenContent(
  src: string,
  openParenPos: number
): { inner: string; endPos: number } | null {
  if (src[openParenPos] !== '(') return null;
  let i = openParenPos + 1;
  let depth = 1;

  while (i < src.length && depth > 0) {
    const ch = src[i];
    if (ch === '-' && src[i + 1] === '-') {
      const eqCount = matchLongBracketOpen(src, i + 2);
      if (eqCount >= 0) {
        i = skipLongBracket(src, i + 2, eqCount);
      } else {
        const nl = src.indexOf('\n', i + 2);
        i = nl === -1 ? src.length : nl + 1;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      i = skipQuotedString(src, i);
      continue;
    }
    if (ch === '`') {
      i = skipBacktickString(src, i);
      continue;
    }
    if (ch === '[') {
      const eqCount = matchLongBracketOpen(src, i);
      if (eqCount >= 0) {
        i = skipLongBracket(src, i, eqCount);
        continue;
      }
    }
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return { inner: src.slice(openParenPos + 1, i), endPos: i + 1 };
      }
    }
    i++;
  }

  return null;
}

function splitFirstTopLevelArg(inner: string): string {
  let i = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;

  while (i < inner.length) {
    const ch = inner[i];
    if (ch === '-' && inner[i + 1] === '-') {
      const eqCount = matchLongBracketOpen(inner, i + 2);
      if (eqCount >= 0) {
        i = skipLongBracket(inner, i + 2, eqCount);
      } else {
        const nl = inner.indexOf('\n', i + 2);
        i = nl === -1 ? inner.length : nl + 1;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      i = skipQuotedString(inner, i);
      continue;
    }
    if (ch === '`') {
      i = skipBacktickString(inner, i);
      continue;
    }
    if (ch === '[') {
      const eqCount = matchLongBracketOpen(inner, i);
      if (eqCount >= 0) {
        i = skipLongBracket(inner, i, eqCount);
        continue;
      }
      bracketDepth++;
    } else if (ch === ']') {
      if (bracketDepth > 0) bracketDepth--;
    } else if (ch === '(') {
      parenDepth++;
    } else if (ch === ')') {
      if (parenDepth > 0) parenDepth--;
    } else if (ch === '{') {
      braceDepth++;
    } else if (ch === '}') {
      if (braceDepth > 0) braceDepth--;
    } else if (ch === ',' && parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
      return inner.slice(0, i).trim();
    }
    i++;
  }

  return inner.trim();
}

/**
 * Lexer-safe macro expansion for GUF_CFF(...), GUF_ASSUME(expr, ...), and GUF_EXPECT(expr, ...).
 * Ignores occurrences inside comments, strings, or Luau interpolated backtick literals,
 * and handles nested calls with commas inside the first argument safely.
 */
export function expandCirusMacros(source: string): string {
  if (
    !source.includes('GUF_CFF') &&
    !source.includes('GUF_ASSUME') &&
    !source.includes('GUF_EXPECT')
  ) {
    return source;
  }

  const out: string[] = [];
  let i = 0;
  let lastCopied = 0;

  while (i < source.length) {
    const ch = source[i];
    if (ch === '-' && source[i + 1] === '-') {
      const eqCount = matchLongBracketOpen(source, i + 2);
      if (eqCount >= 0) {
        i = skipLongBracket(source, i + 2, eqCount);
      } else {
        const nl = source.indexOf('\n', i + 2);
        i = nl === -1 ? source.length : nl + 1;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      i = skipQuotedString(source, i);
      continue;
    }
    if (ch === '`') {
      i = skipBacktickString(source, i);
      continue;
    }
    if (ch === '[') {
      const eqCount = matchLongBracketOpen(source, i);
      if (eqCount >= 0) {
        i = skipLongBracket(source, i, eqCount);
        continue;
      }
    }

    if (ch === 'G') {
      const prevCode = i > 0 ? source.charCodeAt(i - 1) : 0;
      if (!isIdentCharCode(prevCode)) {
        let matchedMacro: 'GUF_CFF' | 'GUF_ASSUME' | 'GUF_EXPECT' | null = null;
        if (source.startsWith('GUF_ASSUME', i)) matchedMacro = 'GUF_ASSUME';
        else if (source.startsWith('GUF_EXPECT', i)) matchedMacro = 'GUF_EXPECT';
        else if (source.startsWith('GUF_CFF', i)) matchedMacro = 'GUF_CFF';

        if (matchedMacro) {
          let cursor = i + matchedMacro.length;
          while (
            cursor < source.length &&
            (source[cursor] === ' ' ||
              source[cursor] === '\t' ||
              source[cursor] === '\r' ||
              source[cursor] === '\n')
          ) {
            cursor++;
          }
          if (source[cursor] === '(') {
            const parsed = extractBalancedParenContent(source, cursor);
            if (parsed) {
              out.push(source.slice(lastCopied, i));
              if (matchedMacro === 'GUF_CFF') {
                const expandedBody = expandCirusMacros(parsed.inner);
                out.push(`(${expandedBody})`);
              } else {
                const firstArg = expandCirusMacros(splitFirstTopLevelArg(parsed.inner));
                out.push(`(${firstArg})`);
              }
              lastCopied = parsed.endPos;
              i = parsed.endPos;
              continue;
            }
          }
        }
      }
    }
    i++;
  }

  if (lastCopied === 0) return source;
  out.push(source.slice(lastCopied));
  return out.join('');
}

function makeAlphabet(rng: () => number): string {
  const chars: string[] = [];
  for (let c = 33; c <= 126; c++) {
    if (c !== 91 && c !== 93 && c !== 92) {
      chars.push(String.fromCharCode(c));
    }
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

function denseAlphaNoise(rng: () => number, byteCount: number): string {
  const pool: string[] = [];
  for (let c = 33; c <= 126; c++) {
    if (c !== 91 && c !== 93 && c !== 92 && c !== 34) {
      pool.push(String.fromCharCode(c));
    }
  }
  const poolLen = pool.length;
  const out = new Array<string>(byteCount);
  for (let i = 0; i < byteCount; i++) {
    out[i] = pool[Math.floor(rng() * poolLen)];
  }
  return out.join('');
}

function encodeAlphaPayload(srcBytes: Buffer, alpha: string, key: number[]): string {
  const n = alpha.length;
  const keyLen = key.length;
  const srcLen = srcBytes.length;
  const alphaChars = alpha.split('');
  const out = new Array<string>(srcLen * 2);

  for (let idx = 0; idx < srcLen; idx++) {
    const oneBased = idx + 1;
    let b = srcBytes[idx];
    b = (b ^ key[idx % keyLen]) & 0xff;
    b = (b ^ ((oneBased * 19 + 7) & 0xff)) & 0xff;
    const hi = Math.floor(b / n) % n;
    const lo = b % n;
    out[idx * 2] = alphaChars[hi];
    out[idx * 2 + 1] = alphaChars[lo];
  }

  return out.join('');
}

function escapeLuaDoubleQuoted(raw: string): string {
  return raw.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function buildExecutorSafeGuardBlock(params: {
  enableAntiTamper: boolean;
  enableAntiHook: boolean;
  enableAntiDump: boolean;
  enableAntiEnvlog: boolean;
  antiEnvlogMode: 'fast' | 'full';
  failErrFn: string;
}): string {
  return buildRuntimeGuardLua({
    enableAntiTamper: params.enableAntiTamper,
    enableAntiHook: params.enableAntiHook,
    enableAntiDump: params.enableAntiDump,
    enableAntiEnvlog: params.enableAntiEnvlog,
    antiEnvlogMode: params.antiEnvlogMode,
    failCall: `${params.failErrFn}()`,
  });
}

export function obfuscateCirus(
  source: string,
  opts: CirusObfuscateOptions = {}
): CirusObfuscateResult {
  const startMs = Date.now();
  const inputBytes = Buffer.byteLength(source, 'utf8');
  if (inputBytes > MAX_CIRUS_BYTES) {
    throw new Error('Source exceeds 1 MB Cirus Obfuscator threshold');
  }

  const tier = normalizeCirusTier(opts.tier);
  const seed =
    typeof opts.seed === 'number' && Number.isFinite(opts.seed) && opts.seed !== 0
      ? opts.seed >>> 0
      : crypto.randomBytes(4).readUInt32BE(0) || 0x43495255;
  const rng = createRng(seed);

  const enableAntiTamper = opts.enableAntiTamper ?? true;
  const enableAntiHook = opts.enableAntiHook ?? true;
  const enableAntiDump = opts.enableAntiDump ?? true;
  const enableAntiEnvlog = opts.enableAntiEnvlog ?? true;
  const antiEnvlogMode = opts.antiEnvlogMode === 'fast' ? 'fast' : 'full';

  const expandedSource = expandCirusMacros(source);
  const srcBytes = Buffer.from(expandedSource, 'utf8');

  // Tuned Cirus tiers: compact decoy footprint without 100KB+ startup stalls
  let noiseBytes: number;
  let keyLen: number;
  let smStates: number;
  let elseifOps: number;

  if (tier === 'cat') {
    noiseBytes = 8192;
    keyLen = 24;
    smStates = 28;
    elseifOps = 40;
  } else if (tier === 'fox') {
    noiseBytes = 16384;
    keyLen = 32;
    smStates = 44;
    elseifOps = 72;
  } else {
    noiseBytes = 28672;
    keyLen = 40;
    smStates = 60;
    elseifOps = 108;
  }

  const usedNames = new Set<string>([
    'if',
    'do',
    'in',
    'or',
    'and',
    'end',
    'for',
    'not',
    'nil',
    'true',
    'false',
  ]);
  const genName = (): string => {
    while (true) {
      const c1 = String.fromCharCode(randInt(rng, 97, 122));
      const c2 = String.fromCharCode(randInt(rng, 97, 122));
      const num = randInt(rng, 100, 999);
      const name = `_${c1}${c2}${num}`;
      if (!usedNames.has(name)) {
        usedNames.add(name);
        return name;
      }
    }
  };

  const alpha = makeAlphabet(rng);
  const key: number[] = [];
  for (let i = 0; i < keyLen; i++) {
    key.push(randInt(rng, 1, 255));
  }

  const payload = encodeAlphaPayload(srcBytes, alpha, key);
  const noiseBlob = denseAlphaNoise(rng, noiseBytes);

  const usedStates = new Set<number>();
  const nextStateId = (): number => {
    while (true) {
      const candidate = randInt(rng, 10000, 999999);
      if (!usedStates.has(candidate)) {
        usedStates.add(candidate);
        return candidate;
      }
    }
  };

  const states: number[] = [];
  for (let i = 0; i < smStates; i++) {
    states.push(nextStateId());
  }
  const startState = states[0];
  const endState = states[states.length - 1];
  const startChk = nextStateId();
  const endChk = nextStateId();

  const vAlpha = genName();
  const vPayload = genName();
  const vKey = genName();
  const vOpFn = genName();
  const vOut = genName();
  const vMap = genName();
  const vErrFn = genName();
  const vBx = genName();
  const vSmTbl = genName();
  const vSmCur = genName();
  const vSmChk = genName();
  const vHashFn = genName();
  const vRunner = genName();

  const alphaChecksum = computeLuaChecksumString(alpha);
  const payloadChecksum = computeLuaChecksumString(payload);
  const keyChecksum = computeLuaChecksumBytes(key);
  const decodedChecksum = computeLuaChecksumBytes(srcBytes);

  const parts: string[] = [];
  parts.push(`local _z=(getfenv and(getfenv(1)or getfenv(0)))or _ENV or _G;`);
  parts.push(`local _r="${noiseBlob}";`);
  parts.push(`local function ${vErrFn}()error("runtime error-1202",0)end;`);

  const guardBlock = buildExecutorSafeGuardBlock({
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
    enableAntiEnvlog,
    antiEnvlogMode,
    failErrFn: vErrFn,
  });
  if (guardBlock) {
    parts.push(guardBlock);
  }

  parts.push(`local ${vAlpha}="${escapeLuaDoubleQuoted(alpha)}";`);
  parts.push(`local ${vPayload}="${escapeLuaDoubleQuoted(payload)}";`);
  parts.push(`local ${vKey}={${key.join(',')}};`);

  if (enableAntiTamper) {
    parts.push(buildLuaChecksumHelper(vHashFn));
    parts.push(
      `if ${vHashFn}(${vAlpha})~=${alphaChecksum} or ${vHashFn}(${vPayload})~=${payloadChecksum} then ${vErrFn}() end;` +
        `local _kh=0;for _ki=1,#${vKey} do _kh=(_kh*131+${vKey}[_ki]+_ki)%2147483647 end;if _kh~=${keyChecksum} then ${vErrFn}() end;`
    );
  }

  // Fast O(1) nibble XOR fallback when bit32.bxor is unavailable (e.g. plain Lua 5.1/5.4)
  parts.push(
    `local ${vBx}=bit32 and bit32.bxor;if not ${vBx} then local _nx={};for a=0,15 do local rw={};for b=0,15 do local r,p,x,y=0,1,a,b;for _=1,4 do local ax,by=x%2,y%2;if ax~=by then r=r+p end;x=(x-ax)*0.5;y=(y-by)*0.5;p=p*2 end;rw[b]=r end;_nx[a]=rw end;${vBx}=function(a,b)local al,bl=a%16,b%16;return _nx[(a-al)/16][(b-bl)/16]*16+_nx[al][bl] end end;`
  );

  // O(N) byte-map decoder with Luau buffer.create fast path + chunked LUT fallback
  const rawByteLen = srcBytes.length;
  parts.push(
    `local _sb=string.byte;local ${vMap}={};local _n=#${vAlpha};for _z=1,_n do ${vMap}[_sb(${vAlpha},_z)]=_z-1 end;`
  );
  parts.push(
    `local _src="";if ${rawByteLen}>0 then local _kl=#${vKey};local _pl=#${vPayload};` +
      `if type(buffer)=="table" and type(buffer.create)=="function" and type(buffer.writeu8)=="function" and type(buffer.tostring)=="function" then ` +
      `local _bf=buffer.create(${rawByteLen});local _w8=buffer.writeu8;local _idx=1;` +
      `for _i=1,_pl,2 do local _a,_b=_sb(${vPayload},_i,_i+1);local _v=(${vMap}[_a]or 0)*_n+(${vMap}[_b]or 0);` +
      `_v=${vBx}(${vBx}(_v,${vKey}[(_idx-1)%_kl+1]),(_idx*19+7)%256);_w8(_bf,_idx-1,_v);_idx=_idx+1;end;` +
      `_src=buffer.tostring(_bf);_bf=nil;` +
      `else ` +
      `local _ch={};local _sc=string.char;for _c=0,255 do _ch[_c]=_sc(_c)end;local _tc=table.concat;` +
      `local _cks={};local ${vOut}={};local _ci=0;local _idx=1;` +
      `for _i=1,_pl,2 do local _a,_b=_sb(${vPayload},_i,_i+1);local _v=(${vMap}[_a]or 0)*_n+(${vMap}[_b]or 0);` +
      `_v=${vBx}(${vBx}(_v,${vKey}[(_idx-1)%_kl+1]),(_idx*19+7)%256);` +
      `_ci=_ci+1;${vOut}[_ci]=_ch[_v];_idx=_idx+1;if _ci>=4095 then _cks[#_cks+1]=_tc(${vOut},"",1,_ci);_ci=0 end;end;` +
      `if _ci>0 then _cks[#_cks+1]=_tc(${vOut},"",1,_ci)end;_src=_tc(_cks);` +
      `end end;` +
      `${vPayload}="";${vAlpha}="";${vKey}=nil;${vMap}=nil;_r="";`
  );

  if (enableAntiTamper) {
    parts.push(`if ${vHashFn}(_src)~=${decodedChecksum} then ${vErrFn}() end;`);
  }

  // Deduplicated elseif op ladder
  const usedOpcodes = new Set<number>([0]);
  parts.push(`local function ${vOpFn}(B,N)local w;if B==0 then w=function()end;`);
  for (let i = 0; i < elseifOps; i++) {
    let opCode = randInt(rng, 1, 511);
    while (usedOpcodes.has(opCode)) {
      opCode = randInt(rng, 1, 511);
    }
    usedOpcodes.add(opCode);
    const ca = randInt(rng, 1, 99999);
    const cb = randInt(rng, 1, 99999);
    parts.push(
      `elseif B==${opCode} then local a,b=${ca},${cb};w=function(h)return a+b+(h or 0)end;`
    );
  }
  parts.push(`else w=function()end;end;return w;end;`);

  // Consistent state-machine transition chain (validates chk without shadowing sm table)
  const checks: number[] = [startChk];
  for (let i = 1; i < states.length - 1; i++) {
    checks.push(nextStateId());
  }
  checks.push(endChk);

  parts.push(`local ${vSmTbl}={`);
  for (let i = 0; i < states.length - 1; i++) {
    parts.push(
      `[${states[i]}]={${checks[i]},function()return ${states[i + 1]},${checks[i + 1]};end},`
    );
  }
  parts.push(`[${endState}]={${endChk},function()return ${endState},${endChk};end}};`);
  parts.push(
    `local ${vSmCur},${vSmChk}=${startState},${startChk};while ${vSmCur}~=${endState} do local _st=${vSmTbl}[${vSmCur}];if not _st or _st[1]~=${vSmChk} then ${vErrFn}() end;${vSmCur},${vSmChk}=_st[2]();end;${vSmTbl}=nil;`
  );

  // Compile decoded source & clear decoded string reference immediately
  parts.push(
    `local _ld=loadstring or load;if type(_ld)~="function" then ${vErrFn}() end;` +
      buildPreCompileHookCheck(enableAntiHook, '_ld', `${vErrFn}()`) +
      `local _fn,_ce;if loadstring and setfenv then _fn,_ce=loadstring(_src,"@cirus");if _fn and type(_z)=="table" then pcall(setfenv,_fn,_z) end elseif load then _fn,_ce=load(_src,"@cirus","t",_z) else _fn,_ce=_ld(_src,"@cirus") end;` +
      `_src="";_z=nil;if not _fn then return error("[0x1] Compilation error: "..tostring(_ce),0) end;` +
      `${vRunner}=_fn;`
  );

  // Short random bootstrap token safe for [=[...]=]
  const shortChars: string[] = [];
  for (let i = 0; i < 12; i++) {
    const ch = String.fromCharCode(randInt(rng, 33, 126));
    shortChars.push(ch !== '[' && ch !== ']' && ch !== '\\' && ch !== '=' ? ch : '*');
  }
  const shortToken = shortChars.join('');

  const body = parts.join('');
  const wrapper =
    `return(function(...)local ${vRunner};([=[${shortToken}]=]):gsub(".+",function()` +
    body +
    `return"";end);return ${vRunner}(...) end)(...)`;

  const cleanWrapper = wrapper.replace(/\r|\n/g, ' ');
  const finalCode = `-- protected by Cirus Obfuscator\n${cleanWrapper}`;

  return {
    code: finalCode,
    tier,
    seed,
    elapsedMs: Math.max(1, Date.now() - startMs),
    inputBytes,
    outputBytes: Buffer.byteLength(finalCode, 'utf8'),
  };
}
