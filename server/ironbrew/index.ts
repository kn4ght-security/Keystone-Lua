import crypto from 'crypto';
import {
  buildLuaChecksumHelper,
  buildPreCompileHookCheck,
  buildRuntimeGuardLua,
  computeLuaChecksumBytes,
  computeLuaChecksumString,
} from '../runtimeGuards.ts';
import { tokenize } from '../oxyfuscator/tokenizer.ts';
import {
  MAX_IRONBREW_BYTES,
  normalizeIronBrewPreset,
  type IronBrewPreset,
} from './presets.ts';

export { MAX_IRONBREW_BYTES, normalizeIronBrewPreset, type IronBrewPreset };

export interface IronBrewObfuscateOptions {
  preset?: IronBrewPreset;
  seed?: number;
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
  preserveLineInfo?: boolean;
}

export interface IronBrewObfuscateStats {
  tokenCount: number;
  statementCount: number;
  constantPoolSize: number;
  irInstructionCount: number;
  payloadLength: number;
}

export interface IronBrewObfuscateResult {
  code: string;
  preset: IronBrewPreset;
  seed: number;
  elapsedMs: number;
  inputBytes: number;
  outputBytes: number;
  stats: IronBrewObfuscateStats;
}

function createRng(seed: number): () => number {
  let state = seed >>> 0 || 0x49423256;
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

function shuffleInPlace<T>(rng: () => number, list: T[]): T[] {
  for (let i = list.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = list[i];
    list[i] = list[j];
    list[j] = tmp;
  }
  return list;
}

const STATEMENT_KEYWORDS = new Set([
  'local',
  'function',
  'if',
  'for',
  'while',
  'repeat',
  'return',
  'do',
  'break',
]);

/**
 * Lexer-safe Luau preprocessor & telemetry collector using full Luau tokenizer.
 * Replaces IronBrew 2's broken ConstantEncryption regex & UnescapeLuaString (which
 * corrupted comments, backtick interpolated strings `...{expr}...`, and \u{...} escapes),
 * while preserving --!strict / --!native / --!optimize compiler directives.
 */
function preprocessLuauSource(source: string): {
  stripped: string;
  tokenCount: number;
  statementCount: number;
  stringConstantCount: number;
} {
  const tokens = tokenize(source);
  const out: string[] = [];
  let tokenCount = 0;
  let statementCount = 0;
  let stringConstantCount = 0;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.kind === 'comment') {
      if (tok.text.startsWith('--!')) {
        out.push(tok.text);
        continue;
      }
      const nlCount = (tok.text.match(/\n/g) ?? []).length;
      out.push(nlCount > 0 ? '\n'.repeat(nlCount) : ' ');
      continue;
    }
    if (tok.kind !== 'whitespace') {
      tokenCount++;
      if (tok.kind === 'keyword' && STATEMENT_KEYWORDS.has(tok.text)) {
        statementCount++;
      } else if (tok.kind === 'identifier' && tok.text === 'continue') {
        statementCount++;
      } else if (tok.kind === 'string' || tok.kind === 'interp_string') {
        stringConstantCount++;
      }
    }
    out.push(tok.text);
  }

  const joined = out.join('').trim();
  return {
    stripped: joined.length > 0 ? joined : source,
    tokenCount,
    statementCount,
    stringConstantCount,
  };
}

/**
 * Generates an 89-character printable ASCII alphabet free of '\', '"', "'", '[', ']'
 * so 2-character pairs encode every byte 0..255 cleanly (89 * 89 = 7921 >= 256)
 * without Lua escape overhead or binary chunk issues.
 */
function makeIronBrewAlphabet(rng: () => number): string {
  const chars: string[] = [];
  for (let c = 33; c <= 126; c++) {
    if (c !== 34 && c !== 39 && c !== 91 && c !== 92 && c !== 93) {
      chars.push(String.fromCharCode(c));
    }
  }
  return shuffleInPlace(rng, chars).join('');
}

function encodeIronBrewStream(
  rawBytes: Buffer,
  alpha: string,
  primaryKey: number[],
  secondaryKey: number[]
): string {
  const n = alpha.length;
  const pLen = primaryKey.length;
  const sLen = secondaryKey.length;
  const srcLen = rawBytes.length;
  const alphaChars = alpha.split('');
  const out = new Array<string>(srcLen * 2);

  for (let idx = 0; idx < srcLen; idx++) {
    const oneBased = idx + 1;
    let b = rawBytes[idx];
    b = (b ^ primaryKey[idx % pLen]) & 0xff;
    b = (b ^ secondaryKey[(idx * 5) % sLen]) & 0xff;
    b = (b ^ ((oneBased * 37 + 19) & 0xff)) & 0xff;
    const hi = Math.floor(b / n) % n;
    const lo = b % n;
    out[idx * 2] = alphaChars[hi];
    out[idx * 2 + 1] = alphaChars[lo];
  }

  return out.join('');
}

interface BinaryTreeBranch {
  id: number;
  body: string;
}

/**
 * Builds IronBrew 2's signature balanced binary-search VM opcode dispatcher
 * (if Enum <= mid then ... else ... end) instead of flat linear chains.
 */
function buildBinaryTreeSwitch(branches: BinaryTreeBranch[], enumVar: string, errCall: string): string {
  const sorted = [...branches].sort((a, b) => a.id - b.id);

  function emitRange(lo: number, hi: number): string {
    if (lo > hi) {
      return `${errCall}()`;
    }
    if (lo === hi) {
      return `if ${enumVar}==${sorted[lo].id} then ${sorted[lo].body} else ${errCall}() end`;
    }
    if (hi - lo === 1) {
      return (
        `if ${enumVar}==${sorted[lo].id} then ${sorted[lo].body}` +
        ` elseif ${enumVar}==${sorted[hi].id} then ${sorted[hi].body}` +
        ` else ${errCall}() end`
      );
    }
    const mid = Math.floor((lo + hi) / 2);
    const pivot = sorted[mid].id;
    return `if ${enumVar}<=${pivot} then ${emitRange(lo, mid)} else ${emitRange(mid + 1, hi)} end`;
  }

  return emitRange(0, sorted.length - 1);
}

function generateChunkBytes(params: {
  rng: () => number;
  opSetEnv: number;
  opLoadConst: number;
  opGuard: number;
  opDecode: number;
  opClosure: number;
  opReturn: number;
  opDecoys: number[];
  preset: IronBrewPreset;
  rawByteLen: number;
  enableGuards: boolean;
}): number[] {
  const bytes: number[] = [];
  const pushU16LE = (val: number) => {
    bytes.push(val & 0xff, (val >> 8) & 0xff);
  };
  const pushU32LE = (val: number) => {
    bytes.push(val & 0xff, (val >> 8) & 0xff, (val >> 16) & 0xff, (val >>> 24) & 0xff);
  };

  // Bytecode header: ConstCount + RawPayloadLen (gBits32) + ParameterCount (gBits8)
  bytes.push(3); // 3 constants: false, nil-marker, true
  pushU32LE(params.rawByteLen);
  bytes.push(1); // vararg chunk flag

  const insts: Array<{ enumId: number; mask: number; a: number; b: number; c: number; line: number }> = [
    { enumId: params.opSetEnv, mask: 1, a: 1, b: 0, c: 0, line: 1 },
    { enumId: params.opLoadConst, mask: 2, a: 2, b: 1, c: 2, line: 2 },
  ];

  if (params.enableGuards) {
    insts.push({ enumId: params.opGuard, mask: 1, a: 3, b: 1, c: 0, line: 3 });
  }

  insts.push(
    { enumId: params.opDecode, mask: 3, a: 4, b: 1, c: 2, line: 4 },
    { enumId: params.opClosure, mask: 2, a: 5, b: 4, c: 1, line: 5 },
    { enumId: params.opReturn, mask: 1, a: 5, b: 1, c: 0, line: 6 }
  );

  // Post-return decoy opcodes inflate the binary-tree VM dispatcher cleanly for standard/maximum presets
  const decoyCount = params.preset === 'maximum' ? 6 : params.preset === 'standard' ? 3 : 0;
  for (let i = 0; i < decoyCount; i++) {
    const decoyOp = params.opDecoys[i % params.opDecoys.length];
    insts.push({
      enumId: decoyOp,
      mask: randInt(params.rng, 0, 3),
      a: randInt(params.rng, 6, 20),
      b: randInt(params.rng, 10, 400),
      c: randInt(params.rng, 0, 1),
      line: 7 + i,
    });
  }

  pushU16LE(insts.length);
  for (const inst of insts) {
    bytes.push(inst.enumId & 0xff);
    bytes.push(inst.mask & 0xff);
    bytes.push(inst.a & 0xff);
    pushU16LE(inst.b & 0xffff);
    bytes.push(inst.c & 0xff);
    pushU16LE(inst.line & 0xffff);
  }

  return bytes;
}

function buildGuardChecks(params: {
  enableAntiTamper: boolean;
  enableAntiHook: boolean;
  enableAntiDump: boolean;
  enableAntiEnvlog: boolean;
  antiEnvlogMode: 'fast' | 'full';
  errFn: string;
}): string {
  return buildRuntimeGuardLua({
    enableAntiTamper: params.enableAntiTamper,
    enableAntiHook: params.enableAntiHook,
    enableAntiDump: params.enableAntiDump,
    enableAntiEnvlog: params.enableAntiEnvlog,
    antiEnvlogMode: params.antiEnvlogMode,
    failCall: `${params.errFn}()`,
  });
}

export function obfuscateIronBrew(
  source: string,
  opts: IronBrewObfuscateOptions = {}
): IronBrewObfuscateResult {
  const startMs = Date.now();
  const inputBytes = Buffer.byteLength(source, 'utf8');
  if (inputBytes > MAX_IRONBREW_BYTES) {
    throw new Error('Source exceeds 1 MB IronBrew 2 threshold');
  }

  const preset = normalizeIronBrewPreset(opts.preset);
  const seed =
    typeof opts.seed === 'number' && Number.isFinite(opts.seed) && opts.seed !== 0
      ? opts.seed >>> 0
      : crypto.randomBytes(4).readUInt32BE(0) || 0x49423256;
  const rng = createRng(seed);

  const enableAntiTamper = opts.enableAntiTamper ?? true;
  const enableAntiHook = opts.enableAntiHook ?? true;
  const enableAntiDump = opts.enableAntiDump ?? true;
  const enableAntiEnvlog = opts.enableAntiEnvlog ?? true;
  const antiEnvlogMode = opts.antiEnvlogMode === 'fast' ? 'fast' : 'full';
  const preserveLineInfo = opts.preserveLineInfo ?? false;
  const enableGuards = enableAntiTamper || enableAntiHook || enableAntiDump || enableAntiEnvlog;

  const prep = preprocessLuauSource(source);
  const srcBytes = Buffer.from(prep.stripped, 'utf8');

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
  const genVar = (): string => {
    while (true) {
      const a = String.fromCharCode(randInt(rng, 97, 122));
      const b = String.fromCharCode(randInt(rng, 97, 122));
      const n = randInt(rng, 10, 999);
      const name = `_${a}${b}${n}`;
      if (!usedNames.has(name)) {
        usedNames.add(name);
        return name;
      }
    }
  };

  // Unique 8-bit VM opcode IDs per build for binary-tree dispatch
  const opPool = shuffleInPlace(
    rng,
    Array.from({ length: 240 }, (_, idx) => idx + 1)
  );
  const opSetEnv = opPool[0];
  const opLoadConst = opPool[1];
  const opGuard = opPool[2];
  const opDecode = opPool[3];
  const opClosure = opPool[4];
  const opReturn = opPool[5];
  const opDecoys = opPool.slice(6, 14);

  const primaryKeyLen = preset === 'maximum' ? 32 : preset === 'standard' ? 24 : 16;
  const secondaryKeyLen = preset === 'maximum' ? 23 : preset === 'standard' ? 17 : 11;
  const primaryKey: number[] = [];
  const secondaryKey: number[] = [];
  for (let i = 0; i < primaryKeyLen; i++) primaryKey.push(randInt(rng, 1, 255));
  for (let i = 0; i < secondaryKeyLen; i++) secondaryKey.push(randInt(rng, 1, 255));

  const alpha = makeIronBrewAlphabet(rng);
  const encodedPayload = encodeIronBrewStream(srcBytes, alpha, primaryKey, secondaryKey);
  const vmChunkBytes = generateChunkBytes({
    rng,
    opSetEnv,
    opLoadConst,
    opGuard,
    opDecode,
    opClosure,
    opReturn,
    opDecoys,
    preset,
    rawByteLen: srcBytes.length,
    enableGuards,
  });
  const encodedVmChunk = encodeIronBrewStream(
    Buffer.from(vmChunkBytes),
    alpha,
    primaryKey,
    secondaryKey
  );

  // IronBrew 2 VM symbol set (randomized per build)
  const vEnv = genVar();
  const vArgs = genVar();
  const vUnpack = genVar();
  const vErr = genVar();
  const vAlpha = genVar();
  const vAlphaMap = genVar();
  const vPKey = genVar();
  const vSKey = genVar();
  const vBitXor = genVar();
  const vGBit = genVar();
  const vGString = genVar();
  const vPayloadStr = genVar();
  const vChunkStr = genVar();
  const vByteString = genVar();
  const vPos = genVar();
  const vGBits8 = genVar();
  const vGBits16 = genVar();
  const vGBits32 = genVar();
  const vDeserialize = genVar();
  const vWrap = genVar();
  const vHashFn = genVar();
  const vRunner = genVar();

  const alphaChecksum = computeLuaChecksumString(alpha);
  const chunkChecksum = computeLuaChecksumString(encodedVmChunk);
  const payloadChecksum = computeLuaChecksumString(encodedPayload);
  const pKeyChecksum = computeLuaChecksumBytes(primaryKey);
  const sKeyChecksum = computeLuaChecksumBytes(secondaryKey);
  const decodedChecksum = computeLuaChecksumBytes(srcBytes);

  const vmParts: string[] = [];

  vmParts.push(`local ${vEnv}=(getfenv and(getfenv(1)or getfenv(0)))or _ENV or _G;`);
  vmParts.push(`local function ${vErr}()error("IronBrew 2 VM fault",0)end;`);

  // Fixed BitXOR: tries Luau bit32.bxor first, then LuaJIT bit.bxor, then O(1) 16x16 nibble LUT
  vmParts.push(
    `local ${vBitXor}=(bit32 and bit32.bxor)or(bit and bit.bxor);` +
      `if not ${vBitXor} then local _nx={};for a=0,15 do local _rw={};for b=0,15 do local r,p,x,y=0,1,a,b;for _=1,4 do local ax,by=x%2,y%2;if ax~=by then r=r+p end;x=(x-ax)*0.5;y=(y-by)*0.5;p=p*2 end;_rw[b]=r end;_nx[a]=_rw end;` +
      `${vBitXor}=function(a,b)local al,bl=a%16,b%16;return _nx[(a-al)/16][(b-bl)/16]*16+_nx[al][bl] end end;`
  );

  // Shuffled alphabet + dual XOR keys + encoded bytecode chunk & source payload
  vmParts.push(`local ${vAlpha}="${alpha}";`);
  vmParts.push(`local ${vPKey}={${primaryKey.join(',')}};`);
  vmParts.push(`local ${vSKey}={${secondaryKey.join(',')}};`);
  vmParts.push(`local ${vChunkStr}="${encodedVmChunk}";`);
  vmParts.push(`local ${vPayloadStr}="${encodedPayload}";`);

  if (enableAntiTamper) {
    vmParts.push(buildLuaChecksumHelper(vHashFn));
    vmParts.push(
      `if ${vHashFn}(${vAlpha})~=${alphaChecksum} or ${vHashFn}(${vChunkStr})~=${chunkChecksum} or ${vHashFn}(${vPayloadStr})~=${payloadChecksum} then ${vErr}() end;` +
        `local _kh1,_kh2=0,0;for _ki=1,#${vPKey} do _kh1=(_kh1*131+${vPKey}[_ki]+_ki)%2147483647 end;` +
        `for _ki=1,#${vSKey} do _kh2=(_kh2*131+${vSKey}[_ki]+_ki)%2147483647 end;` +
        `if _kh1~=${pKeyChecksum} or _kh2~=${sKeyChecksum} then ${vErr}() end;`
    );
  }

  // Alphabet lookup map + bitmask reader gBit
  vmParts.push(
    `local _sb=string.byte;local ${vAlphaMap}={};local _an=#${vAlpha};for _i=1,_an do ${vAlphaMap}[_sb(${vAlpha},_i)]=_i-1 end;` +
      `local function ${vGBit}(_b,_s,_e)if _e then local _r=(_b/2^(_s-1))%2^((_e-1)-(_s-1)+1);return _r-_r%1 else local _p=2^(_s-1);return((_b%(_p+_p)>=_p)and 1 or 0)end end;`
  );

  // O(N) gString decoder: Luau buffer fast path + chunked table.concat fallback (replaces IB2 Sub(Str,i,i) loop)
  vmParts.push(
    `local function ${vGString}(_s,_rawN)` +
      `if _rawN<=0 then return "" end;` +
      `local _sl=#_s;local _pl=#${vPKey};local _ql=#${vSKey};local _idx=1;` +
      `if type(buffer)=="table" and type(buffer.create)=="function" and type(buffer.writeu8)=="function" and type(buffer.tostring)=="function" then ` +
      `local _bf=buffer.create(_rawN);local _w8=buffer.writeu8;` +
      `for _i=1,_sl,2 do ` +
      `local _a,_b=_sb(_s,_i,_i+1);` +
      `local _v=(${vAlphaMap}[_a]or 0)*_an+(${vAlphaMap}[_b]or 0);` +
      `_v=${vBitXor}(${vBitXor}(${vBitXor}(_v,(_idx*37+19)%256),${vSKey}[((_idx-1)*5)%_ql+1]),${vPKey}[(_idx-1)%_pl+1]);` +
      `_w8(_bf,_idx-1,_v);_idx=_idx+1;` +
      `end;` +
      `local _out=buffer.tostring(_bf);_bf=nil;return _out;` +
      `else ` +
      `local _ch={};local _sc=string.char;for _c=0,255 do _ch[_c]=_sc(_c) end;local _tc=table.concat;` +
      `local _cks={};local _buf={};local _ci=0;` +
      `for _i=1,_sl,2 do ` +
      `local _a,_b=_sb(_s,_i,_i+1);` +
      `local _v=(${vAlphaMap}[_a]or 0)*_an+(${vAlphaMap}[_b]or 0);` +
      `_v=${vBitXor}(${vBitXor}(${vBitXor}(_v,(_idx*37+19)%256),${vSKey}[((_idx-1)*5)%_ql+1]),${vPKey}[(_idx-1)%_pl+1]);` +
      `_ci=_ci+1;_buf[_ci]=_ch[_v];_idx=_idx+1;` +
      `if _ci>=4095 then _cks[#_cks+1]=_tc(_buf,"",1,_ci);_ci=0 end;` +
      `end;` +
      `if _ci>0 then _cks[#_cks+1]=_tc(_buf,"",1,_ci) end;` +
      `return _tc(_cks);` +
      `end;` +
      `end;`
  );

  // Bytecode readers with gBits16 Pos+1 over-read bug fixed!
  vmParts.push(
    `local ${vByteString}=${vGString}(${vChunkStr},${vmChunkBytes.length});${vChunkStr}="";` +
      `local ${vPos}=1;` +
      `local function ${vGBits8}()local _x=_sb(${vByteString},${vPos},${vPos});${vPos}=${vPos}+1;return _x end;` +
      `local function ${vGBits16}()local _w,_x=_sb(${vByteString},${vPos},${vPos}+1);${vPos}=${vPos}+2;return(_x*256)+_w end;` +
      `local function ${vGBits32}()local _w,_x,_y,_z=_sb(${vByteString},${vPos},${vPos}+3);${vPos}=${vPos}+4;return(_z*16777216)+(_y*65536)+(_x*256)+_w end;`
  );

  // Deserialize bytecode Chunk = { Instrs, Functions, nil, Lines, RawLen } (Lines properly in Chunk[4])
  vmParts.push(
    `local function ${vDeserialize}()` +
      `local _cc=${vGBits8}();` +
      `local _rawN=${vGBits32}();` +
      `local _params=${vGBits8}();` +
      `local _insts={};local _protos={};local _lines={};` +
      `local _chunk={_insts,_protos,_params,_lines,_rawN,_cc};` +
      `local _cnt=${vGBits16}();` +
      `for _i=1,_cnt do ` +
      `local _en=${vGBits8}();local _mk=${vGBits8}();local _ra=${vGBits8}();local _rb=${vGBits16}();local _rc=${vGBits8}();local _ln=${vGBits16}();` +
      `_insts[_i]={_en,_mk,_ra,_rb,_rc};_lines[_i]=_ln;` +
      `end;` +
      `${vByteString}="";return _chunk;` +
      `end;`
  );

  // Build binary-tree VM dispatcher branches
  const guardCode = buildGuardChecks({
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
    enableAntiEnvlog,
    antiEnvlogMode,
    errFn: vErr,
  });

  const vChunk = genVar();
  const vLastPc = genVar();

  const branches: BinaryTreeBranch[] = [
    {
      id: opSetEnv,
      body:
        `local _ld=loadstring or load;if type(_ld)~="function" then ${vErr}() end;` +
        `_stk[_inst[3]]=_ld;_stk[0]=${vGBit}(_inst[2],1);`,
    },
    {
      id: opLoadConst,
      // Explicitly checks _chunk[6] and uses falsy-safe [0]=false,[1]=nil,[2]=true constant bank
      body:
        `local _cb=setmetatable({[0]=false,[1]=nil,[2]=true},{__newindex=function()${vErr}() end});` +
        `if _chunk[6]>0 then _consts[0]=_cb[0];_consts[1]=_cb[1];_consts[2]=_cb[2] end;` +
        `_stk[_inst[3]]=_consts[_inst[4]];_stk[_inst[3]+10]=${vGBit}(_inst[2],2);`,
    },
    {
      id: opDecode,
      body:
        `_stk[_inst[3]]=${vGString}(${vPayloadStr},_chunk[5]);${vPayloadStr}="";${vAlpha}="";${vPKey}=nil;${vSKey}=nil;${vAlphaMap}=nil;` +
        `if _stk[_inst[3]]==nil then ${vErr}() end;` +
        (enableAntiTamper ? `if ${vHashFn}(_stk[_inst[3]])~=${decodedChecksum} then ${vErr}() end;` : ''),
    },
    {
      id: opClosure,
      body:
        `local _ld=_stk[1];local _src=_stk[_inst[4]];_stk[_inst[4]]=nil;` +
        buildPreCompileHookCheck(enableAntiHook, '_ld', `${vErr}()`) +
        `local _fn,_ce;if loadstring and setfenv then _fn,_ce=loadstring(_src,"@ironbrew2");if _fn and type(_env)=="table" then pcall(setfenv,_fn,_env) end elseif load then _fn,_ce=load(_src,"@ironbrew2","t",_env) else _fn,_ce=_ld(_src,"@ironbrew2") end;` +
        `_src="";_env=nil;if not _fn then return error("[0x1] Compilation error: "..tostring(_ce),0) end;` +
        `_protos[1]=_fn;_stk[_inst[3]]=_fn;`,
    },
    {
      id: opReturn,
      body: `${vLastPc}=_pc;${vRunner}=_stk[_inst[3]];break;`,
    },
  ];

  if (enableGuards) {
    branches.push({
      id: opGuard,
      body: `${guardCode}_stk[_inst[3]]=true;`,
    });
  }

  const decoyBranchCount = preset === 'maximum' ? 6 : preset === 'standard' ? 3 : 0;
  for (let i = 0; i < decoyBranchCount; i++) {
    const decoyId = opDecoys[i];
    const ka = randInt(rng, 100, 9999);
    const kb = randInt(rng, 100, 9999);
    branches.push({
      id: decoyId,
      body: `local _da=${ka}+_inst[3];local _db=${kb}-_inst[4];_stk[_inst[3]]=(_inst[5]==1 and _da or _db);`,
    });
  }

  const binaryDispatch = buildBinaryTreeSwitch(branches, '_enum', vErr);

  vmParts.push(`local ${vChunk}=${vDeserialize}();local ${vLastPc}=1;`);

  // Wrap(Chunk, Upvalues, Env) with fixed Chunk[4] line info & zero unlocalized globals
  const errHandlerSnippet = preserveLineInfo
    ? `local function _onRes(_ok,...)` +
      `if not _ok then local _ls=${vChunk}[4];local _ln=_ls and _ls[${vLastPc}];` +
      `if _ln then return error("IronBrew2:"..tostring(_ln)..": "..tostring((...)),0) end;` +
      `return error(tostring((...)),0) end;return ... end;`
    : '';

  vmParts.push(
    `local function ${vWrap}(_chunk,_upvalues,_env)` +
      `local _insts=_chunk[1];local _protos=_chunk[2];local _consts={};local _stk={};` +
      `local _pc=1;local _nInst=#_insts;` +
      `while _pc<=_nInst do ` +
      `local _inst=_insts[_pc];local _enum=_inst[1];` +
      binaryDispatch +
      `;${vLastPc}=_pc;_pc=_pc+1;` +
      `end;` +
      `end;`
  );

  vmParts.push(`${vWrap}(${vChunk},nil,${vEnv});`);

  const rawBody = vmParts.join('');
  const returnExpr = preserveLineInfo
    ? `${errHandlerSnippet}if ${vArgs}.n>0 then return _onRes(pcall(${vRunner},${vUnpack}(${vArgs},1,${vArgs}.n))) end;return _onRes(pcall(${vRunner}))`
    : `if ${vArgs}.n>0 then return ${vRunner}(${vUnpack}(${vArgs},1,${vArgs}.n)) end;return ${vRunner}()`;

  const wrapper =
    `return(function(...)` +
    `local ${vArgs}={n=select("#",...),...};` +
    `local ${vUnpack}=table.unpack or unpack;` +
    `local ${vRunner};` +
    rawBody +
    returnExpr +
    ` end)(...)`;

  const finalCode = `-- protected by IronBrew 2\n${wrapper.replace(/\r|\n/g, ' ')}`;
  const irInstCount = (enableGuards ? 6 : 5) + decoyBranchCount;

  return {
    code: finalCode,
    preset,
    seed,
    elapsedMs: Math.max(1, Date.now() - startMs),
    inputBytes,
    outputBytes: Buffer.byteLength(finalCode, 'utf8'),
    stats: {
      tokenCount: prep.tokenCount,
      statementCount: prep.statementCount,
      constantPoolSize: prep.stringConstantCount + 3,
      irInstructionCount: irInstCount,
      payloadLength: encodedPayload.length,
    },
  };
}
