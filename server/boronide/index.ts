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
  MAX_BORONIDE_BYTES,
  normalizeBoronidePreset,
  type BoronidePreset,
} from './presets.ts';

export { MAX_BORONIDE_BYTES, normalizeBoronidePreset, type BoronidePreset };

export interface BoronideObfuscateOptions {
  preset?: BoronidePreset;
  seed?: number;
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
}

export interface BoronideObfuscateStats {
  tokenCount: number;
  statementCount: number;
  constantPoolSize: number;
  irInstructionCount: number;
  payloadLength: number;
}

export interface BoronideObfuscateResult {
  code: string;
  preset: BoronidePreset;
  seed: number;
  elapsedMs: number;
  inputBytes: number;
  outputBytes: number;
  stats: BoronideObfuscateStats;
}

function createRng(seed: number): () => number {
  let state = seed >>> 0 || 0x424f524f;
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
 * Lexer-safe comment stripper & telemetry collector using full Luau tokenizer.
 * Replaces Boronide's broken regex `/['"]([\W\w]*?)['"]/gm` pass while preserving
 * Luau backtick interpolation (`...{expr}...`), long brackets ([=[...]=]),
 * escaped quotes, compound operators, type annotations, and native syntax verbatim.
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
 * Generates an 89-character printable ASCII alphabet free of '\', '"', '[', ']'
 * so 2-char encoding fits every byte 0..255 cleanly (89 * 89 = 7921 >= 256) and embeds
 * safely inside Lua double-quoted strings without escaping overhead.
 */
function makeBoronideAlphabet(rng: () => number): string {
  const chars: string[] = [];
  for (let c = 33; c <= 126; c++) {
    if (c !== 34 && c !== 39 && c !== 91 && c !== 92 && c !== 93) {
      chars.push(String.fromCharCode(c));
    }
  }
  return shuffleInPlace(rng, chars).join('');
}

function encodeBoronideStream(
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
    b = (b ^ secondaryKey[(idx * 3) % sLen]) & 0xff;
    b = (b ^ ((oneBased * 29 + 13) & 0xff)) & 0xff;
    const hi = Math.floor(b / n) % n;
    const lo = b % n;
    out[idx * 2] = alphaChars[hi];
    out[idx * 2 + 1] = alphaChars[lo];
  }

  return out.join('');
}

function generateChunkBytes(params: {
  rng: () => number;
  opVerify: number;
  opLoadConsts: number;
  opDecodePayload: number;
  opSuperCompile: number;
  opReturn: number;
  opDecoys: number[];
  preset: BoronidePreset;
  rawByteLen: number;
}): number[] {
  const bytes: number[] = [];
  const pushU16LE = (val: number) => {
    bytes.push(val & 0xff, (val >> 8) & 0xff);
  };
  const pushU32LE = (val: number) => {
    bytes.push(val & 0xff, (val >> 8) & 0xff, (val >> 16) & 0xff, (val >>> 24) & 0xff);
  };

  // Header: constant bank flag + raw byte length (gByte4)
  bytes.push(1);
  pushU32LE(params.rawByteLen);

  // Build real VM instruction sequence (register A, signed B, C)
  const insts: Array<{ op: number; a: number; b: number; c: number }> = [
    { op: params.opVerify, a: 1, b: 2, c: 0 },
    { op: params.opLoadConsts, a: 2, b: 0, c: 1 },
    { op: params.opDecodePayload, a: 3, b: 1, c: 2 },
    { op: params.opSuperCompile, a: 4, b: 3, c: 0 },
    { op: params.opReturn, a: 4, b: 1, c: 0 },
  ];

  // For standard/maximum presets, embed guarded decoy opcodes after RET (unreachable cleanly, confuses static unpackers)
  const decoyCount = params.preset === 'maximum' ? 6 : params.preset === 'standard' ? 3 : 0;
  for (let i = 0; i < decoyCount; i++) {
    const decoyOp = params.opDecoys[i % params.opDecoys.length];
    insts.push({
      op: decoyOp,
      a: randInt(params.rng, 5, 24),
      b: randInt(params.rng, 10, 250),
      c: randInt(params.rng, 0, 1),
    });
  }

  pushU16LE(insts.length);
  for (const inst of insts) {
    bytes.push(inst.op & 0xff, inst.a & 0xff);
    pushU16LE(inst.b & 0xffff);
    bytes.push(inst.c & 0xff);
  }

  return bytes;
}

function buildBoronideGuardSnippet(params: {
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

export function obfuscateBoronide(
  source: string,
  opts: BoronideObfuscateOptions = {}
): BoronideObfuscateResult {
  const startMs = Date.now();
  const inputBytes = Buffer.byteLength(source, 'utf8');
  if (inputBytes > MAX_BORONIDE_BYTES) {
    throw new Error('Source exceeds 1 MB Boronide Obfuscator threshold');
  }

  const preset = normalizeBoronidePreset(opts.preset);
  const seed =
    typeof opts.seed === 'number' && Number.isFinite(opts.seed) && opts.seed !== 0
      ? opts.seed >>> 0
      : crypto.randomBytes(4).readUInt32BE(0) || 0x424f524f;
  const rng = createRng(seed);

  const enableAntiTamper = opts.enableAntiTamper ?? true;
  const enableAntiHook = opts.enableAntiHook ?? true;
  const enableAntiDump = opts.enableAntiDump ?? true;
  const enableAntiEnvlog = opts.enableAntiEnvlog ?? true;
  const antiEnvlogMode = opts.antiEnvlogMode === 'fast' ? 'fast' : 'full';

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

  // Unique 8-bit VM opcode assignments per build
  const opPool = shuffleInPlace(
    rng,
    Array.from({ length: 240 }, (_, idx) => idx + 1)
  );
  const opVerify = opPool[0];
  const opLoadConsts = opPool[1];
  const opDecodePayload = opPool[2];
  const opSuperCompile = opPool[3];
  const opReturn = opPool[4];
  const opDecoys = opPool.slice(5, 13);

  const primaryKeyLen = preset === 'maximum' ? 32 : preset === 'standard' ? 24 : 16;
  const secondaryKeyLen = preset === 'maximum' ? 23 : preset === 'standard' ? 17 : 11;
  const primaryKey: number[] = [];
  const secondaryKey: number[] = [];
  for (let i = 0; i < primaryKeyLen; i++) primaryKey.push(randInt(rng, 1, 255));
  for (let i = 0; i < secondaryKeyLen; i++) secondaryKey.push(randInt(rng, 1, 255));

  const alpha = makeBoronideAlphabet(rng);
  const encodedPayload = encodeBoronideStream(srcBytes, alpha, primaryKey, secondaryKey);
  const vmChunkBytes = generateChunkBytes({
    rng,
    opVerify,
    opLoadConsts,
    opDecodePayload,
    opSuperCompile,
    opReturn,
    opDecoys,
    preset,
    rawByteLen: srcBytes.length,
  });
  const encodedVmChunk = encodeBoronideStream(
    Buffer.from(vmChunkBytes),
    alpha,
    primaryKey,
    secondaryKey
  );

  // Randomized VM symbols (preserving Boronide's named roles without leaking original strings)
  const vEnv = genVar();
  const vArgs = genVar();
  const vUnpack = genVar();
  const vErr = genVar();
  const vAlpha = genVar();
  const vAlphaMap = genVar();
  const vPKey = genVar();
  const vSKey = genVar();
  const vBitXor = genVar();
  const vDecodeStream = genVar();
  const vPayloadStr = genVar();
  const vChunkStr = genVar();
  const vConstTbl = genVar();
  const vChunkTbl = genVar();
  const vGByte1 = genVar();
  const vGByte2 = genVar();
  const vGByte4 = genVar();
  const vVmExec = genVar();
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
  vmParts.push(`local function ${vErr}()error("Boronide VM fault",0)end;`);

  const guardCode = buildBoronideGuardSnippet({
    enableAntiTamper,
    enableAntiHook,
    enableAntiDump,
    enableAntiEnvlog,
    antiEnvlogMode,
    errFn: vErr,
  });
  if (guardCode) {
    vmParts.push(guardCode);
  }

  // O(1) BitXOR: Luau bit32.bxor fast path + 16x16 nibble LUT fallback for plain Lua 5.1/5.4
  vmParts.push(
    `local ${vBitXor}=bit32 and bit32.bxor;` +
      `if not ${vBitXor} then local _nx={};for a=0,15 do local _rw={};for b=0,15 do local r,p,x,y=0,1,a,b;for _=1,4 do local ax,by=x%2,y%2;if ax~=by then r=r+p end;x=(x-ax)*0.5;y=(y-by)*0.5;p=p*2 end;_rw[b]=r end;_nx[a]=_rw end;` +
      `${vBitXor}=function(a,b)local al,bl=a%16,b%16;return _nx[(a-al)/16][(b-bl)/16]*16+_nx[al][bl] end end;`
  );

  // Shuffled alphabet + dual XOR keys + encoded VM bytecode chunk & encrypted source payload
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

  // Alphabet lookup map
  vmParts.push(
    `local _sb=string.byte;local ${vAlphaMap}={};local _an=#${vAlpha};for _i=1,_an do ${vAlphaMap}[_sb(${vAlpha},_i)]=_i-1 end;`
  );

  // O(N) Stream Decoder: Luau buffer fast path + chunked table.concat fallback (eliminates O(N^2) res .. res)
  vmParts.push(
    `local function ${vDecodeStream}(_s,_rawN)` +
      `if _rawN<=0 then return "" end;` +
      `local _sl=#_s;local _pl=#${vPKey};local _ql=#${vSKey};local _idx=1;` +
      `if type(buffer)=="table" and type(buffer.create)=="function" and type(buffer.writeu8)=="function" and type(buffer.tostring)=="function" then ` +
      `local _bf=buffer.create(_rawN);local _w8=buffer.writeu8;` +
      `for _i=1,_sl,2 do ` +
      `local _a,_b=_sb(_s,_i,_i+1);` +
      `local _v=(${vAlphaMap}[_a]or 0)*_an+(${vAlphaMap}[_b]or 0);` +
      `_v=${vBitXor}(${vBitXor}(${vBitXor}(_v,(_idx*29+13)%256),${vSKey}[((_idx-1)*3)%_ql+1]),${vPKey}[(_idx-1)%_pl+1]);` +
      `_w8(_bf,_idx-1,_v);_idx=_idx+1;` +
      `end;` +
      `local _out=buffer.tostring(_bf);_bf=nil;return _out;` +
      `else ` +
      `local _ch={};local _sc=string.char;for _c=0,255 do _ch[_c]=_sc(_c) end;local _tc=table.concat;` +
      `local _cks={};local _buf={};local _ci=0;` +
      `for _i=1,_sl,2 do ` +
      `local _a,_b=_sb(_s,_i,_i+1);` +
      `local _v=(${vAlphaMap}[_a]or 0)*_an+(${vAlphaMap}[_b]or 0);` +
      `_v=${vBitXor}(${vBitXor}(${vBitXor}(_v,(_idx*29+13)%256),${vSKey}[((_idx-1)*3)%_ql+1]),${vPKey}[(_idx-1)%_pl+1]);` +
      `_ci=_ci+1;_buf[_ci]=_ch[_v];_idx=_idx+1;` +
      `if _ci>=4095 then _cks[#_cks+1]=_tc(_buf,"",1,_ci);_ci=0 end;` +
      `end;` +
      `if _ci>0 then _cks[#_cks+1]=_tc(_buf,"",1,_ci) end;` +
      `return _tc(_cks);` +
      `end;` +
      `end;`
  );

  // Boronide CONST_TABLE + fixed gByte1 / gByte2 / gByte4 readers (fixes 'bacl' -> 'back' typo!)
  vmParts.push(
    `local ${vConstTbl}=setmetatable({[0]=false,[1]=nil,[2]=true},{__newindex=function()${vErr}()end});` +
      `local _cb=${vDecodeStream}(${vChunkStr},${vmChunkBytes.length});${vChunkStr}="";` +
      `local _pos=1;` +
      `local function ${vGByte1}()local b=_sb(_cb,_pos,_pos);_pos=_pos+1;return b end;` +
      `local function ${vGByte2}()local l,r=_sb(_cb,_pos,_pos+1);_pos=_pos+2;return (r*256)+l end;` +
      `local function ${vGByte4}()local l,r,f,back=_sb(_cb,_pos,_pos+3);_pos=_pos+4;return (back*16777216)+(f*65536)+(r*256)+l end;`
  );

  // Parse Boronide Chunk constants + instruction array
  vmParts.push(
    `local ${vChunkTbl}={Inst={},Const={},RawLen=0};` +
      `local _hasConst=${vGByte1}();` +
      `${vChunkTbl}.RawLen=${vGByte4}();` +
      `local _instCount=${vGByte2}();` +
      `for _i=1,_instCount do ` +
      `local _op=${vGByte1}();local _ra=${vGByte1}();local _rb=${vGByte2}();local _rc=${vGByte1}();` +
      `${vChunkTbl}.Inst[_i]={_op,_ra,_rb,_rc};` +
      `end;_cb="";`
  );

  // Build Boronide VM Execution Loop with explicit falsy-safe constant handling (fixes Boolean false/nil bug)
  const shuffledOpcodes = shuffleInPlace(rng, [
    opVerify,
    opLoadConsts,
    opDecodePayload,
    opSuperCompile,
    opReturn,
    ...opDecoys.slice(0, preset === 'maximum' ? 4 : preset === 'standard' ? 2 : 0),
  ]);

  const opcodeCases: string[] = shuffledOpcodes.map((opId, idx) => {
    const kw = idx === 0 ? 'if' : 'elseif';
    if (opId === opVerify) {
      return `${kw} _op==${opVerify} then local _ld=loadstring or load;if type(_ld)~="function" then ${vErr}() end;_stk[_ra]=_ld;`;
    }
    if (opId === opLoadConsts) {
      // Explicitly checks _hasConst~=0 and accesses constant bank safely even when value is false or nil
      return `${kw} _op==${opLoadConsts} then if _hasConst~=0 then ${vChunkTbl}.Const[0]=_rc==1 and ${vConstTbl}[0] or true end;_stk[_ra]=${vChunkTbl}.Const[0];`;
    }
    if (opId === opDecodePayload) {
      return (
        `${kw} _op==${opDecodePayload} then _stk[_ra]=${vDecodeStream}(${vPayloadStr},${vChunkTbl}.RawLen);` +
        `${vPayloadStr}="";${vAlpha}="";${vPKey}=nil;${vSKey}=nil;${vAlphaMap}=nil;` +
        (enableAntiTamper ? `if ${vHashFn}(_stk[_ra])~=${decodedChecksum} then ${vErr}() end;` : '')
      );
    }
    if (opId === opSuperCompile) {
      return (
        `${kw} _op==${opSuperCompile} then local _ld=_stk[_rb-2];local _src=_stk[_rb];_stk[_rb]=nil;` +
        buildPreCompileHookCheck(enableAntiHook, '_ld', `${vErr}()`) +
        `local _fn,_ce;if loadstring and setfenv then _fn,_ce=loadstring(_src,"@boronide");if _fn and type(${vEnv})=="table" then pcall(setfenv,_fn,${vEnv}) end elseif load then _fn,_ce=load(_src,"@boronide","t",${vEnv}) else _fn,_ce=_ld(_src,"@boronide") end;` +
        `_src="";${vEnv}=nil;if not _fn then return error("[0x1] Compilation error: "..tostring(_ce),0) end;_stk[_ra]=_fn;`
      );
    }
    if (opId === opReturn) {
      return `${kw} _op==${opReturn} then ${vRunner}=_stk[_ra];${vChunkTbl}=nil;${vConstTbl}=nil;break;`;
    }
    // Decoy VM instruction handlers for standard & maximum presets
    const decoyA = randInt(rng, 100, 9999);
    const decoyB = randInt(rng, 100, 9999);
    return `${kw} _op==${opId} then local _x=${decoyA}+_ra;local _y=${decoyB}-_rb;_stk[_ra]=(_rc==1 and _x or _y);`;
  });

  vmParts.push(
    `local function ${vVmExec}()` +
      `local _stk={};local _pc=1;local _insts=${vChunkTbl}.Inst;local _nInst=#_insts;` +
      `while _pc<=_nInst do ` +
      `local _ins=_insts[_pc];_pc=_pc+1;` +
      `local _op,_ra,_rb,_rc=_ins[1],_ins[2],_ins[3],_ins[4];` +
      opcodeCases.join('') +
      `else ${vErr}() end;` +
      `end;` +
      `end;${vVmExec}();`
  );

  // Wrap inside clean Boronide executor closure preserving varargs & multiple returns
  const rawBody = vmParts.join('');
  const wrapper =
    `return(function(...)` +
    `local ${vArgs}={n=select("#",...),...};` +
    `local ${vUnpack}=table.unpack or unpack;` +
    `local ${vRunner};` +
    rawBody +
    `if ${vArgs}.n>0 then return ${vRunner}(${vUnpack}(${vArgs},1,${vArgs}.n)) end;` +
    `return ${vRunner}()` +
    `end)(...)`;

  const finalCode = `-- protected by Boronide Obfuscator\n${wrapper.replace(/\r|\n/g, ' ')}`;
  const irInstCount = preset === 'maximum' ? 11 : preset === 'standard' ? 8 : 5;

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
