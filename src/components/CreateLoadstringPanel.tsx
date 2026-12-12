import { Check, Copy, FileCode2, ShieldCheck, Upload, X } from 'lucide-react';
import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react';
import {
  MAX_UPLOAD_BYTES,
  copyTextSafe,
  createLoadstringScript,
  formatBytes,
  snapshotPickedFile,
} from '../api';
import type { AuthKeyItem, HostedObfuscatorEngine, ScriptItem } from '../types';

interface CreateLoadstringPanelProps {
  token: string;
  keys: AuthKeyItem[];
  generated: ScriptItem | null;
  onGeneratedChange: (script: ScriptItem | null) => void;
  initialCode?: string | null;
  onConsumeInitialCode?: () => void;
  onCreated: (script: ScriptItem, sourceText: string | null) => void;
  onInspectScript?: (scriptId: string) => void;
}

const SAMPLE_LUA_SCRIPT = `-- Keystone Demo Module
local Players = game:GetService("Players")
local LocalPlayer = Players.LocalPlayer

local function initProtectedModule()
  local username = LocalPlayer and LocalPlayer.Name or "Guest"
  print("[Keystone] Authenticated session started for: " .. username)
  return true
end

initProtectedModule()`;

export function CreateLoadstringPanel({
  token,
  keys,
  generated,
  onGeneratedChange,
  initialCode,
  onConsumeInitialCode,
  onCreated,
  onInspectScript,
}: CreateLoadstringPanelProps) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [code, setCode] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [requireAuth, setRequireAuth] = useState(true);
  const [enableAntiEnvlog, setEnableAntiEnvlog] = useState(true);
  const [obfuscatorEngine, setObfuscatorEngine] = useState<HostedObfuscatorEngine>('azt');
  const [dragActive, setDragActive] = useState(false);
  const [readingFile, setReadingFile] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (initialCode) {
      setSelectedFile(null);
      setCode(initialCode);
      onGeneratedChange(null);
      if (!name.trim()) {
        setName('Obfuscated Script');
      }
      onConsumeInitialCode?.();
    }
  }, [initialCode, name, onConsumeInitialCode, onGeneratedChange]);

  const activeMatchingKey = generated
    ? keys.find(
        (k) => k.active && (k.scriptId === 'ALL' || k.scriptId === generated.id)
      )?.key
    : undefined;

  const displayedLoadstring = generated
    ? generated.requireAuth && activeMatchingKey
      ? `script_key = "${activeMatchingKey}"\nloadstring(game:HttpGet("${generated.endpointUrl}?key=" .. tostring(script_key)))()`
      : generated.loadstring
    : '';

  const pastedByteLength = new TextEncoder().encode(code).length;
  const activePayloadBytes = selectedFile ? selectedFile.size : pastedByteLength;
  const sizePercent = Math.min(100, (activePayloadBytes / MAX_UPLOAD_BYTES) * 100);

  async function handleFilePick(file: File | undefined) {
    setError(null);
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setError(
        `File "${file.name}" is ${formatBytes(file.size)}, which exceeds the 40 MB maximum limit.`
      );
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      return;
    }
    if (file.size === 0) {
      setError('Uploaded file is empty.');
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      return;
    }
    setReadingFile(true);
    try {
      const snapshotted = await snapshotPickedFile(file);
      setSelectedFile(snapshotted);
    } catch (err) {
      setSelectedFile(null);
      setError(err instanceof Error ? err.message : 'Could not read the selected file.');
    } finally {
      setReadingFile(false);
    }
  }

  async function onFileInputChange(e: ChangeEvent<HTMLInputElement>) {
    const input = e.target;
    const picked = input.files?.[0];
    try {
      await handleFilePick(picked);
    } finally {
      input.value = '';
    }
  }

  function onDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDragActive(false);
    void handleFilePick(e.dataTransfer.files?.[0]);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    const trimmedName = name.trim();
    if (!trimmedName) {
      setError('Please enter a script name.');
      return;
    }
    if (!selectedFile && !code.trim()) {
      setError('Please upload a script file (max 40 MB) or paste Lua code.');
      return;
    }
    if (activePayloadBytes > MAX_UPLOAD_BYTES) {
      setError('Payload exceeds the 40 MB maximum limit.');
      return;
    }

    setSubmitting(true);
    try {
      let sourceText: string | null = null;
      if (selectedFile) {
        if (selectedFile.size <= 700_000) {
          sourceText = await selectedFile.text();
        }
      } else {
        sourceText = code;
      }

      const created = await createLoadstringScript(token, {
        name: trimmedName,
        description: description.trim(),
        requireAuth,
        obfuscatorEngine,
        enableAntiEnvlog,
        file: selectedFile,
        code,
      });
      onGeneratedChange(created);
      onCreated(created, sourceText);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate loadstring.');
    } finally {
      setSubmitting(false);
    }
  }

  function handleCopy(text: string, field: string) {
    void copyTextSafe(text).then((ok) => {
      if (ok) {
        setCopiedField(field);
        setTimeout(() => setCopiedField(null), 1600);
      }
    });
  }

  function handleResetForm() {
    setName('');
    setDescription('');
    setCode('');
    setSelectedFile(null);
    setError(null);
    onGeneratedChange(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      <form
        onSubmit={handleSubmit}
        className="xl:col-span-7 bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#252E42]">
          <div>
            <h2 className="text-xl font-semibold text-slate-100">Create Loadstring</h2>
            <p className="text-sm text-slate-400 mt-1">
              Upload up to 40 MB or paste Lua source to generate a protected 403 endpoint delivering your full obfuscated script.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setSelectedFile(null);
              setCode(SAMPLE_LUA_SCRIPT);
              if (!name.trim()) setName('Combat Utility Hub');
              if (!description.trim()) {
                setDescription('Protected client module with script_key authentication.');
              }
            }}
            className="px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 transition-colors whitespace-nowrap shrink-0"
          >
            Load Sample Lua
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="md:col-span-2">
            <label htmlFor="script-name" className="block text-sm font-medium text-slate-200 mb-1.5">
              Script Name
            </label>
            <input
              id="script-name"
              type="text"
              maxLength={100}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Nexus Auto Farm Module"
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
            />
          </div>

          <div className="md:col-span-2">
            <label
              htmlFor="script-description"
              className="block text-sm font-medium text-slate-200 mb-1.5"
            >
              Description
            </label>
            <textarea
              id="script-description"
              rows={2}
              maxLength={1000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe what this script executes and its intended runtime..."
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400 resize-y"
            />
          </div>
        </div>

        {/* Upload File (40 MB max limit) */}
        <div>
          <div className="flex items-center justify-between gap-4 mb-1.5">
            <label className="text-sm font-medium text-slate-200">
              Upload Lua File (40 MB Max Limit)
            </label>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {formatBytes(activePayloadBytes)} / 40.00 MB
            </span>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={onDrop}
            className={`rounded-lg border border-dashed p-5 transition-colors ${
              dragActive
                ? 'border-sky-400 bg-sky-400/5'
                : 'border-[#252E42] bg-[#0B0E14] hover:border-slate-500'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              onChange={onFileInputChange}
              className="sr-only"
              id="lua-file-upload"
            />

            {selectedFile ? (
              <div className="flex items-center justify-between gap-4">
                <div className="flex items-center gap-3 min-w-0">
                  <FileCode2 className="w-5 h-5 text-sky-400 shrink-0" />
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-100 truncate">
                      {selectedFile.name}
                    </p>
                    <p className="text-xs font-mono tabular-nums text-slate-400">
                      {formatBytes(selectedFile.size)} · Ready to obfuscate
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedFile(null);
                    if (fileInputRef.current) fileInputRef.current.value = '';
                  }}
                  aria-label="Remove uploaded file"
                  className="p-2 text-slate-400 hover:text-slate-100 rounded-lg hover:bg-[#171D2B]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            ) : (
              <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
                <div className="flex items-center gap-3 text-left">
                  <Upload className="w-5 h-5 text-slate-400 shrink-0" />
                  <div>
                    <p className="text-sm text-slate-200">
                      Drop a <span className="font-mono">.lua</span>,{' '}
                      <span className="font-mono">.luau</span>, or{' '}
                      <span className="font-mono">.txt</span> file here
                    </p>
                    <p className="text-xs text-slate-500 mt-0.5">
                      Maximum file size enforced at 40 MB (41,943,040 bytes)
                    </p>
                  </div>
                </div>
                <label
                  htmlFor="lua-file-upload"
                  className="px-4 py-2 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 cursor-pointer whitespace-nowrap shrink-0"
                >
                  {readingFile ? 'Reading File...' : 'Browse File'}
                </label>
              </div>
            )}

            <div className="mt-3 h-1.5 w-full bg-[#171D2B] rounded-full overflow-hidden">
              <div
                className={`h-full transition-all ${
                  sizePercent > 90 ? 'bg-amber-500' : 'bg-sky-400'
                }`}
                style={{ width: `${Math.max(activePayloadBytes > 0 ? 2 : 0, sizePercent)}%` }}
              />
            </div>
          </div>
        </div>

        {/* Pasted Code */}
        <div>
          <div className="flex items-center justify-between gap-4 mb-1.5">
            <label htmlFor="pasted-lua-code" className="text-sm font-medium text-slate-200">
              Pasted Code
            </label>
            <span className="text-xs text-slate-400">
              {selectedFile
                ? 'Uploaded file takes priority over pasted text'
                : 'Paste Lua source directly'}
            </span>
          </div>
          <textarea
            id="pasted-lua-code"
            rows={10}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            disabled={Boolean(selectedFile)}
            placeholder="-- Paste your Lua script here..."
            className="w-full px-3.5 py-3 font-mono text-xs leading-relaxed bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-400 disabled:opacity-50"
          />
        </div>

        {/* Obfuscator Engine & Lua Auth Mode */}
        <div className="space-y-4 pt-2 border-t border-[#252E42]">
          <div>
            <label
              htmlFor="loadstring-obfuscator-engine"
              className="block text-sm font-medium text-slate-200 mb-1.5"
            >
              Obfuscator Engine
            </label>
            <select
              id="loadstring-obfuscator-engine"
              value={obfuscatorEngine}
              onChange={(e) => setObfuscatorEngine(e.target.value as HostedObfuscatorEngine)}
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
            >
              <option value="catph">Catph</option>
              <option value="azt">AZT Obfuscator</option>
              <option value="mercury">Mercury</option>
              <option value="oxyfuscator">Oxyfuscator</option>
              <option value="cirus">Cirus Obfuscator</option>
              <option value="boronide">Boronide (Luau VM)</option>
              <option value="ironbrew">IronBrew 2 (Luau VM)</option>
            </select>
            <p className="text-xs text-slate-400 mt-1">
              {obfuscatorEngine === 'mercury'
                ? 'Mercury Obfuscator (maximum preset, Roblox target) up to 450 KB; larger scripts automatically stream via native Luau buffer decoding (up to 40 MB).'
                : obfuscatorEngine === 'oxyfuscator'
                  ? 'Oxyfuscator (maximum preset: LZ + Base85 + Guard) up to 350 KB; larger scripts automatically stream via native Luau buffer decoding (up to 40 MB).'
                  : obfuscatorEngine === 'cirus'
                    ? 'Cirus Obfuscator (2-line base-91 alphabet + state-machine + Luau buffer decode) up to 1 MB; larger scripts automatically stream via native Luau buffer decoding (up to 40 MB).'
                    : obfuscatorEngine === 'boronide'
                      ? 'Boronide Obfuscator (patched Dual-XOR Luau VM + opcode chunk decoder + buffer fast path) up to 1 MB; larger scripts automatically stream via native Luau buffer decoding (up to 40 MB).'
                      : obfuscatorEngine === 'ironbrew'
                        ? 'IronBrew 2 (patched binary-tree Luau VM + Chunk[4] line info + buffer fast path) up to 1 MB; larger scripts automatically stream via native Luau buffer decoding (up to 40 MB).'
                        : obfuscatorEngine === 'catph'
                          ? 'Full/Fast Catph CustomVM up to 250 KB; larger scripts automatically stream via native Luau buffer decoding (up to 40 MB).'
                          : 'AZT Obfuscator VM up to 350 KB; larger scripts automatically stream via native Luau buffer decoding (up to 40 MB).'}
            </p>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
            <div className="space-y-3">
              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={requireAuth}
                  onChange={(e) => setRequireAuth(e.target.checked)}
                  className="mt-1 h-4 w-4 rounded border-[#252E42] bg-[#0B0E14] accent-sky-400"
                />
                <div>
                  <span className="block text-sm font-medium text-slate-100">
                    Require Lua Authentication Key (script_key)
                  </span>
                  <span className="block text-xs text-slate-400 mt-0.5">
                    Verifies an active key and HWID before serving the full obfuscated script.
                  </span>
                </div>
              </label>

              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableAntiEnvlog}
                  onChange={(e) => setEnableAntiEnvlog(e.target.checked)}
                  className="mt-1 h-4 w-4 rounded border-[#252E42] bg-[#0B0E14] accent-sky-400"
                />
                <div>
                  <span className="block text-sm font-medium text-slate-100">
                    Anti-Envlog Protection
                  </span>
                  <span className="block text-xs text-slate-400 mt-0.5">
                    Detects fake Roblox stubs, hooked print/warn spies, and environment loggers across all loader stages.
                  </span>
                </div>
              </label>
            </div>

            <button
              type="submit"
              disabled={submitting || readingFile}
              className="px-5 py-2.5 text-sm font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 self-start sm:self-end"
            >
              {readingFile ? 'Reading File...' : submitting ? 'Generating...' : 'Generate Loadstring'}
            </button>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="p-3.5 rounded-lg border border-red-500/40 bg-red-500/10 text-sm text-red-200"
          >
            {error}
          </div>
        )}
      </form>

      {/* Right Column: Generated Loadstring & Protection Summary */}
      <div className="xl:col-span-5 bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
        <div className="flex items-center justify-between gap-3 pb-4 border-b border-[#252E42]">
          <div>
            <h3 className="text-lg font-semibold text-slate-100">Generated Loadstring</h3>
            <p className="text-xs text-slate-400 mt-1">
              Copy and deploy inside any Roblox executor, or manage anytime in Script Vault.
            </p>
          </div>
          {generated && (
            <button
              type="button"
              onClick={handleResetForm}
              className="text-xs font-medium text-slate-400 hover:text-slate-100 whitespace-nowrap shrink-0"
            >
              New Script
            </button>
          )}
        </div>

        {!generated ? (
          <div className="py-10 text-center space-y-3">
            <ShieldCheck className="w-8 h-8 text-slate-500 mx-auto" />
            <p className="text-sm font-medium text-slate-200">No loadstring generated yet</p>
            <p className="text-xs text-slate-400 max-w-sm mx-auto leading-relaxed">
              Enter a script name, description, and upload or paste Lua code on the left, then click{' '}
              <span className="text-slate-200 font-medium">Generate Loadstring</span>.
            </p>
          </div>
        ) : (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span className="text-slate-200 font-medium">{generated.name}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono text-sky-400">{generated.id}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{formatBytes(generated.sizeBytes)}</span>
              <span aria-hidden="true">·</span>
              <span>{generated.requireAuth ? 'Auth Required' : 'Public Loader'}</span>
              <span aria-hidden="true">·</span>
              <span>{generated.enableAntiEnvlog !== false ? 'Anti-Envlog On' : 'Anti-Envlog Off'}</span>
              <span aria-hidden="true">·</span>
              <span className="text-sky-300">
                {generated.obfuscatorEngine === 'mercury'
                  ? 'Mercury'
                  : generated.obfuscatorEngine === 'oxyfuscator'
                    ? 'Oxyfuscator'
                    : generated.obfuscatorEngine === 'cirus'
                      ? 'Cirus Obfuscator'
                      : generated.obfuscatorEngine === 'boronide'
                        ? 'Boronide Obfuscator'
                        : generated.obfuscatorEngine === 'ironbrew'
                          ? 'IronBrew 2'
                          : generated.obfuscatorEngine === 'catph'
                            ? 'Catph CustomVM'
                            : 'AZT VM'}
              </span>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-medium text-slate-300">Public Loader Endpoint</span>
                <button
                  type="button"
                  onClick={() => handleCopy(generated.endpointUrl, 'url')}
                  className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300"
                >
                  {copiedField === 'url' ? (
                    <>
                      <Check className="w-3.5 h-3.5" /> Copied URL
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" /> Copy URL
                    </>
                  )}
                </button>
              </div>
              <div className="p-3 bg-[#0B0E14] border border-[#252E42] rounded-lg font-mono text-xs text-slate-200 break-all">
                {generated.endpointUrl}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-medium text-slate-300">Lua Loadstring</span>
                <button
                  type="button"
                  onClick={() => handleCopy(displayedLoadstring, 'loadstring')}
                  className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300"
                >
                  {copiedField === 'loadstring' ? (
                    <>
                      <Check className="w-3.5 h-3.5" /> Copied Loadstring
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" /> Copy Loadstring
                    </>
                  )}
                </button>
              </div>
              <pre className="p-3.5 bg-[#0B0E14] border border-[#252E42] rounded-lg font-mono text-xs text-slate-100 overflow-x-auto whitespace-pre-wrap break-all">
                {displayedLoadstring}
              </pre>
              {typeof window !== 'undefined' &&
                window.location.hostname.startsWith('ais-dev-') && (
                  <p className="mt-2 p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-200 leading-relaxed">
                    You are currently on the private AI Studio developer preview URL (
                    <span className="font-mono">ais-dev-…</span>), which requires Google login
                    cookies and blocks external Roblox executor{' '}
                    <span className="font-mono">HttpGet</span> requests. Publish the app first and
                    generate/copy the loadstring from your public URL so Roblox executors can fetch
                    it.
                  </p>
                )}
            </div>

            <div className="pt-2 space-y-2.5 text-xs text-slate-300 border-t border-[#252E42]">
              <p className="font-medium text-slate-100">Active Protection Pipeline</p>
              <div className="space-y-1.5 text-slate-400">
                <p>
                  01. <span className="text-slate-200">Protected Link · 403 Endpoint</span> — PC
                  &amp; mobile browsers or unauthorized accesses loop infinitely on the 403
                  Unauthorized Endpoint page.
                </p>
                <p>
                  02.{' '}
                  <span className="text-slate-200">
                    Full Obfuscated Script (
                    {generated.obfuscatorEngine === 'mercury'
                      ? 'Mercury'
                      : generated.obfuscatorEngine === 'oxyfuscator'
                        ? 'Oxyfuscator'
                        : generated.obfuscatorEngine === 'cirus'
                          ? 'Cirus Obfuscator'
                          : generated.obfuscatorEngine === 'boronide'
                            ? 'Boronide Obfuscator'
                            : generated.obfuscatorEngine === 'ironbrew'
                              ? 'IronBrew 2'
                              : generated.obfuscatorEngine === 'catph'
                                ? 'Catph'
                                : 'AZT Obfuscator'}
                    )
                  </span>{' '}
                  — Delivered directly from the endpoint with zero extra hops
                  {generated.requireAuth ? ', script_key verification' : ''}
                  {generated.enableAntiEnvlog !== false
                    ? ', and Anti-Envlog hidden inside the obfuscated payload'
                    : ''}
                  .
                </p>
              </div>
            </div>

            <div className="flex flex-wrap gap-3 pt-2">
              {onInspectScript ? (
                <button
                  type="button"
                  onClick={() => onInspectScript(generated.id)}
                  className="flex-1 px-4 py-2.5 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 transition-colors whitespace-nowrap"
                >
                  Inspect Endpoint
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleResetForm}
                  className="flex-1 px-4 py-2.5 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 transition-colors whitespace-nowrap"
                >
                  Create Another Script
                </button>
              )}
              <a
                href={`/loader/V1/public/${generated.id}.lua`}
                target="_blank"
                rel="noopener noreferrer"
                className="px-4 py-2.5 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 transition-colors whitespace-nowrap text-center"
              >
                Test 403 Endpoint
              </a>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
