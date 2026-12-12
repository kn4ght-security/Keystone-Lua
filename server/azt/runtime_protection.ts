// File This Create by AZT Service : https://discord.gg/RneWWcMvG2
//
// RuntimeProtection — commercial-style runtime layer injected into the K3 VM
// bootstrap:
//   1. Anti-tamper  : payload length / pool integrity checked at boot and on a
//                     rolling tick while constants are decoded.
//   2. Anti-hook    : detects executor hook bridges (hookfunction / newcclosure
//                     / replaceclosure / debug.sethook) by identity probing.
//   3. Anti-dump   : neutralizes string.dump / loadstring / debug.getinfo on
//                     the runtime environment; violations terminate through the
//                     existing k[126] error sink with a garbage (Luraph-style)
//                     payload instead of a readable message.
//
// Everything is keyed under hidden numeric table slots (129..133) so the
// protection logic has no readable identifiers in the emitted VM.

import { buildAntiEnvlogLua } from "../runtimeGuards.ts";

export interface ProtectionOptions {
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
  payloadLength?: number;
  payloadText?: string;
  words32?: number[];
}

export interface ProtectionBundle {
  prelude: string;
  ticks: { anchor: string; insert: string }[];
}

export class RuntimeProtection {
  public static build(options: ProtectionOptions): ProtectionBundle {
    const antiTamper = options.enableAntiTamper !== false;
    const antiHook = options.enableAntiHook !== false;
    const antiDump = options.enableAntiDump !== false;
    const antiEnvlog = options.enableAntiEnvlog !== false;
    const antiEnvlogMode = options.antiEnvlogMode === 'fast' ? 'fast' : 'full';
    const payloadLength = options.payloadLength ?? 0;
    const payloadText = options.payloadText ?? "";
    const words = options.words32 ?? [0x415a5435];

    // Byte fingerprint (sum + xor) of the raw payload; recomputed at runtime
    // over k.N3 so a single flipped byte trips the sink. Integer-only math
    // stays exact in both JavaScript doubles and the Luau/Lua runtime.
    let byteSum = 0;
    let byteXor = 0;
    for (let i = 0; i < payloadText.length; i++) {
      const b = payloadText.charCodeAt(i) & 255;
      byteSum = (byteSum + b) >>> 0;
      byteXor = byteXor ^ b;
    }

    const parts: string[] = [];

    // ---- hidden state slots ------------------------------------------------
    parts.push("k[132]=" + Math.floor(payloadLength % 4294967296) + ";");
    parts.push("k[133]=0;");
    parts.push("k[134]=" + (byteSum >>> 0) + ";");
        parts.push("k[135]=" + byteXor + ";");
    parts.push("k[136]=function()",
      "local m={};",
      "local z=(k.t[1] or 0);",
      "for i=1,64 do m[i]=string.char((((z*i*2654435761)+(i*131))%256)); end;",
      "return table.concat(m);",
      "end;");

    // ---- anti-tamper: static payload + constant-pool + checksum-table integrity -------------
    let wordsSum = 0;
    let wordsXor = 0;
    for (let i = 0; i < words.length; i++) {
      const w = (words[i] ?? 0) >>> 0;
      wordsSum = (wordsSum + w) % 4294967296;
      wordsXor = (wordsXor ^ w) >>> 0;
    }
    parts.push("k[137]=" + words.length + ";");
    parts.push("k[138]=" + (wordsSum >>> 0) + ";");
    parts.push("k[139]=" + (wordsXor >>> 0) + ";");

    if (antiTamper) {
      parts.push(
        "k[130]=function()",
        "local n=k.N3;",
        'if type(n)~="string" or #n<16 then k[126](k[136](),0); return; end;',
        "local bx=(bit32 and bit32.bxor) or function(a,b) local r,p=0,1; while a>0 or b>0 do local x,y=a%2,b%2; if x~=y then r=r+p; end; a=math.floor(a/2); b=math.floor(b/2); p=p*2; end; return r; end;",
        "local s=0; local x=0;",
        "for i=1,#n do local b=string.byte(n,i); s=(s+b)%4294967296; x=bx(x,b); end;",
        "if s~=k[134] or x~=k[135] then k[126](k[136](),0); return; end;",
        "local q=k.d3;",
        'if type(q)~="table" or next(q)==nil then k[126](k[136](),0); return; end;',
        'if type(k.t)~="table" or #k.t~=k[137] then k[126](k[136](),0); return; end;',
        "local ws=0; local wx=0;",
        "for i=1,#k.t do local w=(k.t[i] or 0)%4294967296; ws=(ws+w)%4294967296; wx=bx(wx,w); end;",
        "if ws~=k[138] or wx~=k[139] then k[126](k[136](),0); end;",
        "end;"
      );
    }

    // ---- anti-hook: executor-safe hook detection (runs before anti-dump locks debug) ------
    if (antiHook) {
      parts.push(
        "k[129]=function()",
        'local g=(getfenv and getfenv(0)) or _G or _ENV or {};',
        "local ge=nil;",
        'if type(getgenv)=="function" then local okg,gv=pcall(getgenv); if okg and type(gv)=="table" then ge=gv; end; end;',
        "local bad=0;",
        'local isc=rawget(g,"iscclosure") or (ge and rawget(ge,"iscclosure"));',
        'local nvs={pcall,xpcall,error,rawequal,rawget,rawset,setmetatable,getmetatable,type,select,tonumber,tostring,string.byte,string.char,string.sub,table.concat};',
        'if type(isc)=="function" then',
        "if isc(function()end) then bad=bad+1; end;",
        "for i=1,#nvs do if not isc(nvs[i]) then bad=bad+1; end; end;",
        'local lfn=rawget(g,"loadstring") or (ge and rawget(ge,"loadstring"));',
        'if type(lfn)=="function" and not isc(lfn) then bad=bad+1; end;',
        "end;",
        'local d=rawget(g,"debug");',
        'if type(d)=="table" then',
        'if type(d.gethook)=="function" then local okh,h=pcall(d.gethook); if okh and h~=nil and h~="" then bad=bad+1; end; end;',
        'if type(d.info)=="function" then local okdi,ds=pcall(d.info,d.info,"s"); if okdi and ds=="[C]" then for i=1,#nvs do local oki,src=pcall(d.info,nvs[i],"s"); if oki and type(src)=="string" and src~="[C]" then bad=bad+1; end; end; end;',
        'elseif type(d.getinfo)=="function" then local okdi,di=pcall(d.getinfo,d.getinfo,"S"); if okdi and type(di)=="table" and di.what=="C" then for i=1,#nvs do local oki,inf=pcall(d.getinfo,nvs[i],"S"); if oki and type(inf)=="table" and inf.what~="C" then bad=bad+1; end; end; end; end;',
        "end;",
        "if ge then",
        'local gp=rawget(ge,"pcall"); if type(gp)=="function" and not rawequal(gp,pcall) then bad=bad+1; end;',
        'local gr=rawget(ge,"rawequal"); if type(gr)=="function" and not rawequal(gr,rawequal) then bad=bad+1; end;',
        'local gg=rawget(ge,"rawget"); if type(gg)=="function" and not rawequal(gg,rawget) then bad=bad+1; end;',
        "end;",
        "if bad>=1 then",
        'k[126](k[136]()..bad,0);',
        "end;",
        "end;"
      );
    }

    // ---- boot-time integrity & hook pass BEFORE anti-dump locks introspection ----------
    if (antiTamper) {
      parts.push("if k[130] then k[130](); end;");
    }
    if (antiHook) {
      parts.push("if k[129] then k[129](); end;");
    }
    if (antiEnvlog) {
      parts.push(buildAntiEnvlogLua("k[126](k[136](),0)", antiEnvlogMode));
    }

    // ---- anti-dump: safely guard introspection across global and getgenv environments ----
    if (antiDump) {
      parts.push(
        "local function _azt_lock(tbl,key,fn) if type(tbl)==\"table\" then pcall(function() tbl[key]=fn; end); end; end;",
        "local function _azt_protect(env)",
        'if type(env)~="table" then return; end;',
        'local st=rawget(env,"string");',
        '_azt_lock(st,"dump",function(...) k[126](k[136](),0); end);',
        'local db=rawget(env,"debug");',
        '_azt_lock(db,"getinfo",function() return nil; end);',
        '_azt_lock(db,"info",function() return "?"; end);',
        '_azt_lock(db,"getupvalue",function() return nil; end);',
        '_azt_lock(db,"setupvalue",function() return nil; end);',
        '_azt_lock(db,"getlocal",function() return nil; end);',
        '_azt_lock(db,"setlocal",function() return nil; end);',
        '_azt_lock(db,"getregistry",function() return nil; end);',
        "end;",
        "_azt_protect((getfenv and getfenv(0)) or _G or _ENV or {});",
        'if type(getgenv)=="function" then local okg,gv=pcall(getgenv); if okg and type(gv)=="table" then _azt_protect(gv); end; end;'
      );
    }

    // ---- rolling O(1) tick used by the VM dispatch / constant decoder ------
    if (antiTamper || antiHook) {
      parts.push(
        "k[131]=function()",
        "k[133]=(k[133]+1)%37;",
        "if k[133]==0 then",
        (antiHook ? "k[129]();" : ""),
        (antiTamper ? 'if type(k.N3)~="string" or #k.N3~=k[132] or type(k.d3)~="table" or next(k.d3)==nil then k[126](k[136](),0); end;' : ""),
        "end;",
        "end;"
      );
    }

    const ticks: { anchor: string; insert: string }[] = [];
    if (antiTamper || antiHook) {
      ticks.push({ anchor: "f=f+4;", insert: "k[131]();" });
      ticks.push({ anchor: "local m=k[90](c);", insert: "k[131]();" });
    }

    return { prelude: parts.join(" "), ticks };
  }
}
