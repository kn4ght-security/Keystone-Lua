export interface RuntimeGuardOptions {
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
  failCall?: string;
}

/**
 * Deterministic 31-bit polynomial checksum matching the Lua runtime helper
 * `(acc * 131 + byte + idx) % 2147483647`.
 * Safe for exact IEEE-754 integer arithmetic in both JS and Lua 5.1/5.4/Luau.
 */
export function computeLuaChecksumBytes(bytes: Uint8Array | number[]): number {
  let acc = 0;
  const mod = 2147483647;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc * 131 + (bytes[i]! & 0xff) + (i + 1)) % mod;
  }
  return acc;
}

export function computeLuaChecksumString(text: string): number {
  return computeLuaChecksumBytes(Buffer.from(text, 'utf8'));
}

/**
 * Builds a compact Lua expression that computes the same 31-bit checksum over a string
 * without relying on unverified globals.
 */
export function buildLuaChecksumHelper(fnName: string): string {
  return (
    `local function ${fnName}(_s)` +
    `local _a=0;local _sb=string.byte;` +
    `for _i=1,#_s do _a=(_a*131+_sb(_s,_i)+_i)%2147483647 end;` +
    `return _a end;`
  );
}

/**
 * Anti-Envlog runtime guard (adapted from Anti-envlog-by-jerry):
 * - In genuine Roblox (PC & Mobile executors including Delta): verifies real C++ Instance
 *   userdata/typeof tags, DataModel/Workspace hierarchy, Vector3/CFrame/Color3/Enum userdata math,
 *   detached Model/Part child & attribute APIs, and distinct RunService/Players services without
 *   any fragile Terrain WriteVoxels, QueryDescendants, Tween, or executor-wrapped print checks.
 * - In envloggers (stubbed fake game/workspace/Instance tables): fails immediately before payload runs.
 * - In plain Lua CLI (game == nil): verifies print/warn have not been replaced by Lua spy hooks.
 */
export function buildAntiEnvlogLua(
  failCall = 'error("[403] Environment logger detected",0)',
  _mode: 'fast' | 'full' = 'full'
): string {
  return (
    `do ` +
    `local function _aeFail() ${failCall} end;` +
    `local _g=(getfenv and getfenv(0)) or _G or _ENV or {};` +
    `local _gm=game;local _ws=workspace;local _inst=Instance;` +
    `if _gm~=nil or _ws~=nil or _inst~=nil then ` +
    `if type(_gm)~="userdata" or type(_ws)~="userdata" then _aeFail() end;` +
    `if type(typeof)~="function" or typeof(_gm)~="Instance" or typeof(_ws)~="Instance" then _aeFail() end;` +
    `if (type(_inst)~="table" and type(_inst)~="userdata") or type(_inst.new)~="function" or Vector3==nil or CFrame==nil or Color3==nil or Enum==nil then _aeFail() end;` +
    `local _okA=pcall(function()` +
    `if _gm.ClassName~="DataModel" or not _gm:IsA("DataModel") or _ws.ClassName~="Workspace" or not _ws:IsA("Workspace") then error("",0) end;` +
    `if _ws.Parent~=_gm then error("",0) end ` +
    `end);` +
    `if not _okA then _aeFail() end;` +
    `local _okB=pcall(function()` +
    `local _v1=Vector3.new(1,2,3);local _v2=Vector3.new(3,2,1);` +
    `local _cf=CFrame.new(1,2,3);local _c3=Color3.fromRGB(10,20,30);local _em=Enum.Material.Plastic;` +
    `if typeof(_v1)~="Vector3" or typeof(_cf)~="CFrame" or typeof(_c3)~="Color3" or typeof(_em)~="EnumItem" then error("",0) end;` +
    `local _mag=(_v1+_v2).Magnitude;` +
    `if type(_mag)~="number" or math.abs(_mag-math.sqrt(48))>0.01 then error("",0) end;` +
    `if (_cf.Position-_v1).Magnitude>0.001 then error("",0) end;` +
    `if Vector3.new(2,0,0):Dot(Vector3.new(3,4,0))~=6 then error("",0) end ` +
    `end);` +
    `if not _okB then _aeFail() end;` +
    `local _okC=pcall(function()` +
    `local _mdl=_inst.new("Model");local _pa=_inst.new("Part",_mdl);local _pb=_inst.new("Part",_mdl);` +
    `_pa.Name="A";_pb.Name="B";_pa:SetAttribute("X",true);` +
    `local _ch=_mdl:GetChildren();local _desc=_mdl:GetDescendants();` +
    `local _fa=_mdl:FindFirstChild("A");local _fb=_mdl:FindFirstChild("B");` +
    `local _attr=_pa:GetAttribute("X");local _pos=_pa.Position;` +
    `local _cls=_mdl.ClassName;local _isM=_mdl:IsA("Model");local _isI=_mdl:IsA("Instance");` +
    `local _typM=typeof(_mdl);local _typP=typeof(_pos);` +
    `_mdl:Destroy();` +
    `if _typM~="Instance" or _cls~="Model" or not _isM or not _isI then error("",0) end;` +
    `if _typP~="Vector3" or _attr~=true then error("",0) end;` +
    `if type(_ch)~="table" or #_ch~=2 or type(_desc)~="table" or #_desc~=2 then error("",0) end;` +
    `if _fa~=_pa or _fb~=_pb then error("",0) end ` +
    `end);` +
    `if not _okC then _aeFail() end;` +
    `local _okD=pcall(function()` +
    `local _rs=_gm:GetService("RunService");local _pl=_gm:GetService("Players");` +
    `if not _rs or not _pl or _rs==_pl then error("",0) end;` +
    `if _rs.ClassName~="RunService" or _pl.ClassName~="Players" or not _rs:IsA("RunService") or not _pl:IsA("Players") then error("",0) end ` +
    `end);` +
    `if not _okD then _aeFail() end;` +
    `else ` +
    `local _isc=rawget(_g,"iscclosure");` +
    `if type(_isc)~="function" and type(getgenv)=="function" then local _okg,_gv=pcall(getgenv);if _okg and type(_gv)=="table" then _isc=rawget(_gv,"iscclosure") end end;` +
    `if type(_isc)=="function" and not _isc(function()end) then ` +
    `if type(print)=="function" and not _isc(print) then _aeFail() end;` +
    `if type(warn)=="function" and not _isc(warn) then _aeFail() end;` +
    `elseif type(debug)=="table" then ` +
    `if type(debug.info)=="function" then ` +
    `local _okd,_ds=pcall(debug.info,debug.info,"s");` +
    `if _okd and _ds=="[C]" then ` +
    `if type(print)=="function" then local _okp,_sp=pcall(debug.info,print,"s");if _okp and type(_sp)=="string" and _sp~="[C]" then _aeFail() end end;` +
    `if type(warn)=="function" then local _okw,_sw=pcall(debug.info,warn,"s");if _okw and type(_sw)=="string" and _sw~="[C]" then _aeFail() end end;` +
    `end;` +
    `elseif type(debug.getinfo)=="function" then ` +
    `local _okd,_di=pcall(debug.getinfo,debug.getinfo,"S");` +
    `if _okd and type(_di)=="table" and _di.what=="C" then ` +
    `if type(print)=="function" then local _okp,_ip=pcall(debug.getinfo,print,"S");if _okp and type(_ip)=="table" and _ip.what~="C" then _aeFail() end end;` +
    `if type(warn)=="function" then local _okw,_iw=pcall(debug.getinfo,warn,"S");if _okw and type(_iw)=="table" and _iw.what~="C" then _aeFail() end end;` +
    `end;` +
    `end;` +
    `end;` +
    `end;` +
    `end;`
  );
}

/**
 * Shared executor-safe Anti-Hook, Anti-Tamper, Anti-Envlog, and Anti-Dump runtime guards.
 * Execution order is critical:
 *   1. Anti-Tamper verifies primitive identity & semantics
 *   2. Anti-Hook inspects native stdlib & loadstring BEFORE Anti-Dump wraps debug/string
 *   3. Anti-Envlog validates real engine authenticity & print/warn closure BEFORE Anti-Dump
 *   4. Anti-Dump safely locks introspection (string.dump, debug.getinfo, debug.info,
 *      debug.getupvalue, debug.getlocal) across local env and getgenv()
 */
export function buildRuntimeGuardLua(options: RuntimeGuardOptions = {}): string {
  const enableAntiTamper = options.enableAntiTamper !== false;
  const enableAntiHook = options.enableAntiHook !== false;
  const enableAntiDump = options.enableAntiDump !== false;
  const enableAntiEnvlog = options.enableAntiEnvlog !== false;
  const antiEnvlogMode = options.antiEnvlogMode === 'fast' ? 'fast' : 'full';
  const failCall = options.failCall || 'error("[403] Runtime integrity check failed",0)';

  const parts: string[] = [];

  if (enableAntiTamper) {
    parts.push(
      `do ` +
        `local _ps={error,pcall,xpcall,rawget,rawset,setmetatable,getmetatable,rawequal,type,select,tonumber,tostring,math.floor,string.byte,string.char,string.sub,table.concat};` +
        `for _i=1,#_ps do if type(_ps[_i])~="function" then ${failCall} end end;` +
        `local _o1,_o2={},{};` +
        `local _mt=setmetatable({[_o1]=_o2},{__index=function()return _o1 end});` +
        `if type(false)~="boolean" or type(0)~="number" or not rawequal(_o1,_o1) or rawequal(_o1,_o2) or rawget(_mt,_o1)~=_o2 or rawget(_mt,1)~=nil or _mt[1]~=_o1 or type(getmetatable(_mt))~="table" or tonumber(" -23 ")~=-23 or tonumber("not-num")~=nil or math.floor(-1.25)~=-2 or select("#",nil,false,nil)~=3 then ${failCall} end;` +
        `local _ok1,_r1,_r2=pcall(function()return _o1,nil end);` +
        `if not _ok1 or not rawequal(_r1,_o1) or _r2~=nil then ${failCall} end;` +
        `local _ok2,_er=pcall(function()error(_o1,0)end);` +
        `if _ok2 or not rawequal(_er,_o1) then ${failCall} end;` +
        `end;`
    );
  }

  if (enableAntiHook) {
    parts.push(
      `do ` +
        `local _g=(getfenv and getfenv(0)) or _G or _ENV or {};` +
        `local _ge=nil;if type(getgenv)=="function" then local _okg,_gv=pcall(getgenv);if _okg and type(_gv)=="table" then _ge=_gv end end;` +
        `if type(debug)=="table" and type(debug.gethook)=="function" then local _oh,_hk=pcall(debug.gethook);if _oh and _hk~=nil and _hk~="" then ${failCall} end end;` +
        `local _isc=rawget(_g,"iscclosure") or (_ge and rawget(_ge,"iscclosure"));` +
        `local _natives={pcall,xpcall,error,rawequal,rawget,rawset,setmetatable,getmetatable,type,select,tonumber,tostring,string.byte,string.char,string.sub,table.concat};` +
        `if type(_isc)=="function" then ` +
        `if _isc(function()end) then ${failCall} end;` +
        `for _i=1,#_natives do if not _isc(_natives[_i]) then ${failCall} end end;` +
        `local _ld=rawget(_g,"loadstring") or (_ge and rawget(_ge,"loadstring"));` +
        `if type(_ld)=="function" and not _isc(_ld) then ${failCall} end;` +
        `end;` +
        `if type(debug)=="table" then ` +
        `if type(debug.info)=="function" then ` +
        `local _okd,_ds=pcall(debug.info,debug.info,"s");` +
        `if _okd and _ds=="[C]" then ` +
        `for _i=1,#_natives do local _oki,_src=pcall(debug.info,_natives[_i],"s");if _oki and type(_src)=="string" and _src~="[C]" then ${failCall} end end;` +
        `end;` +
        `elseif type(debug.getinfo)=="function" then ` +
        `local _okd,_di=pcall(debug.getinfo,debug.getinfo,"S");` +
        `if _okd and type(_di)=="table" and _di.what=="C" then ` +
        `for _i=1,#_natives do local _oki,_inf=pcall(debug.getinfo,_natives[_i],"S");if _oki and type(_inf)=="table" and _inf.what~="C" then ${failCall} end end;` +
        `end;` +
        `end;` +
        `end;` +
        `if _ge then ` +
        `local _gp=rawget(_ge,"pcall");if type(_gp)=="function" and not rawequal(_gp,pcall) then ${failCall} end;` +
        `local _gr=rawget(_ge,"rawequal");if type(_gr)=="function" and not rawequal(_gr,rawequal) then ${failCall} end;` +
        `local _gg=rawget(_ge,"rawget");if type(_gg)=="function" and not rawequal(_gg,rawget) then ${failCall} end;` +
        `local _gl=rawget(_ge,"loadstring");local _ll=rawget(_g,"loadstring");if type(_gl)=="function" and type(_ll)=="function" and not rawequal(_gl,_ll) then ${failCall} end;` +
        `end;` +
        `end;`
    );
  }

  if (enableAntiEnvlog) {
    parts.push(buildAntiEnvlogLua(failCall, antiEnvlogMode));
  }

  if (enableAntiDump) {
    parts.push(
      `do ` +
        `local function _lockTbl(_t,_k,_fn)if type(_t)=="table" then pcall(function()_t[_k]=_fn end) end end;` +
        `local _blockDump=function()return error("[403] Dump blocked",0) end;` +
        `local _nilFn=function()return nil end;` +
        `local _qFn=function()return "?" end;` +
        `local function _protectEnv(_env)` +
        `if type(_env)~="table" then return end;` +
        `local _st=rawget(_env,"string");` +
        `_lockTbl(_st,"dump",_blockDump);` +
        `local _db=rawget(_env,"debug");` +
        `_lockTbl(_db,"getinfo",_nilFn);` +
        `_lockTbl(_db,"info",_qFn);` +
        `_lockTbl(_db,"getupvalue",_nilFn);` +
        `_lockTbl(_db,"setupvalue",_nilFn);` +
        `_lockTbl(_db,"getlocal",_nilFn);` +
        `_lockTbl(_db,"setlocal",_nilFn);` +
        `_lockTbl(_db,"getregistry",_nilFn);` +
        `end;` +
        `_protectEnv({string=string,debug=debug});` +
        `if type(getgenv)=="function" then local _okg,_gv=pcall(getgenv);if _okg and type(_gv)=="table" then _protectEnv(_gv) end end;` +
        `if type(getfenv)=="function" then local _okf,_fe=pcall(getfenv,0);if _okf and type(_fe)=="table" then _protectEnv(_fe) end end;` +
        `end;`
    );
  }

  return parts.join('');
}

/**
 * Generates an inline dynamic re-check immediately before calling loadstring/load,
 * preventing mid-execution hookfunction(loadstring, ...) / string.byte hooks.
 */
export function buildPreCompileHookCheck(
  enableAntiHook: boolean,
  loaderExpr: string,
  failCall: string
): string {
  if (!enableAntiHook) return '';
  return (
    `if type(debug)=="table" and type(debug.gethook)=="function" then ` +
    `local _oh2,_hk2=pcall(debug.gethook);if _oh2 and _hk2~=nil and _hk2~="" then ${failCall} end end;` +
    `local _isc2=iscclosure;if type(_isc2)~="function" and type(getgenv)=="function" then local _okg2,_gv2=pcall(getgenv);if _okg2 and type(_gv2)=="table" then _isc2=rawget(_gv2,"iscclosure") end end;` +
    `if type(_isc2)=="function" then ` +
    `if _isc2(function()end) or not _isc2(pcall) or not _isc2(string.byte) or not _isc2(table.concat) then ${failCall} end;` +
    `if type(${loaderExpr})=="function" and not _isc2(${loaderExpr}) then ${failCall} end;` +
    `end;`
  );
}
