import { Check, Copy, Download, FileCode2, Shield, Upload } from 'lucide-react';
import { useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { MAX_UPLOAD_BYTES, formatBytes, obfuscateLuaCode } from '../api';
import type { ObfuscateResult, ObfuscatorEngine } from '../types';

interface ObfuscatorPanelProps {
  token: string;
  onUseInLoadstring: (obfuscatedCode: string) => void;
}

const SAMPLE_OBFUSCATOR_LUA = `-- AZT Obfuscator Sample Script
local Players = game:GetService("Players")
local RunService = game:GetService("RunService")

local config = {
  target = "Keystone",
  multiplier = 2.5,
  enabled = true
}

local function computeScore(playerName, base)
  local bonus = config.enabled and (base * config.multiplier) or base
  return string.format("[%s] %s -> %.2f", config.target, playerName, bonus)
end

local localPlayer = Players and Players.LocalPlayer
local name = localPlayer and localPlayer.Name or "ExecutorClient"
print(computeScore(name, 42))`;

const MAX_PREVIEW_CHARS = 240_000;

export function ObfuscatorPanel({ token, onUseInLoadstring }: ObfuscatorPanelProps) {
  const [engine, setEngine] = useState<ObfuscatorEngine>('azt');
  const [sourceCode, setSourceCode] = useState('');
  const [seedInput, setSeedInput] = useState('');
  const [enableAntiTamper, setEnableAntiTamper] = useState(true);
  const [enableAntiHook, setEnableAntiHook] = useState(true);
  const [enableAntiDump, setEnableAntiDump] = useState(true);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ObfuscateResult | null>(null);
  const [copied, setCopied] = useState(false);

  const fileRef = useRef<HTMLInputElement | null>(null);
  const inputBytes = new TextEncoder().encode(sourceCode).length;

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    setError(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setError(`File exceeds the 40 MB maximum limit (${formatBytes(file.size)}).`);
      return;
    }
    if (file.size === 0) {
      setError('Selected Lua file is empty.');
      return;
    }
    const text = await file.text();
    setSourceCode(text);
    if (file.size > 2 * 1024 * 1024) {
      setEngine('streaming');
    }
  }

  async function handleObfuscate(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (!sourceCode.trim()) {
      setError('Please paste Lua code or load a .lua file to obfuscate.');
      return;
    }
    if (inputBytes > MAX_UPLOAD_BYTES) {
      setError('Input script exceeds the 40 MB maximum limit.');
      return;
    }

    setBusy(true);
    try {
      const res = await obfuscateLuaCode(token, {
        code: sourceCode,
        engine,
        seed: seedInput.trim() || undefined,
        enableAntiTamper,
        enableAntiHook,
        enableAntiDump,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Obfuscation failed.');
    } finally {
      setBusy(false);
    }
  }

  function handleCopyOutput() {
    if (!result || !navigator.clipboard) return;
    navigator.clipboard.writeText(result.code).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    });
  }

  function handleDownloadLua() {
    if (!result) return;
    const blob = new Blob([result.code], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `obfuscated-${result.engine}.lua`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  const outputPreview =
    result && result.code.length > MAX_PREVIEW_CHARS
      ? `${result.code.slice(0, MAX_PREVIEW_CHARS)}\n\n-- [Preview truncated at 240 KB; Copy Code and Download .lua export the full ${formatBytes(result.outputBytes)} payload]`
      : result?.code || '';

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      {/* Left Column: Input & Engine Settings */}
      <form
        onSubmit={handleObfuscate}
        className="xl:col-span-6 bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#252E42]">
          <div>
            <h2 className="text-xl font-semibold text-slate-100">Lua Obfuscator</h2>
            <p className="text-xs text-slate-400 mt-1">
              Default engine: AZT Obfuscator (Luau AST, Polymorphic IR VM &amp; RC4 encryption).
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <input
              ref={fileRef}
              type="file"
              accept=".lua,.luau,.txt"
              onChange={handleFileSelect}
              className="hidden"
              id="obfuscator-file-input"
            />
            <label
              htmlFor="obfuscator-file-input"
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Upload className="w-3.5 h-3.5" /> Load File
            </label>
            <button
              type="button"
              onClick={() => setSourceCode(SAMPLE_OBFUSCATOR_LUA)}
              className="px-3 py-2 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap shrink-0"
            >
              Load Sample
            </button>
          </div>
        </div>

        {/* Engine Selection (Default: AZT Obfuscator) */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="obf-engine" className="block text-xs font-medium text-slate-300 mb-1.5">
              Obfuscator Engine
            </label>
            <select
              id="obf-engine"
              value={engine}
              onChange={(e) => setEngine(e.target.value as ObfuscatorEngine)}
              className="w-full px-3 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
            >
              <option value="azt">AZT Obfuscator (Default)</option>
              <option value="azt_wrapper">AZT Obfuscator + Loader Wrapper</option>
              <option value="streaming">Streaming XOR + Base64 (Up to 40 MB)</option>
            </select>
          </div>

          <div>
            <label htmlFor="obf-seed" className="block text-xs font-medium text-slate-300 mb-1.5">
              Custom Seed (Optional)
            </label>
            <input
              id="obf-seed"
              type="text"
              value={seedInput}
              onChange={(e) => setSeedInput(e.target.value)}
              disabled={engine === 'streaming'}
              placeholder="Auto random seed"
              className="w-full px-3 py-2.5 text-sm font-mono bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400 disabled:opacity-50"
            />
          </div>
        </div>

        {/* AZT Protection Flags */}
        {engine !== 'streaming' && (
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3.5 rounded-lg bg-[#0B0E14] border border-[#252E42]">
            <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableAntiTamper}
                onChange={(e) => setEnableAntiTamper(e.target.checked)}
                className="h-4 w-4 rounded border-[#252E42] bg-[#121722] accent-sky-400"
              />
              <span>Anti-Tamper</span>
            </label>
            <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableAntiHook}
                onChange={(e) => setEnableAntiHook(e.target.checked)}
                className="h-4 w-4 rounded border-[#252E42] bg-[#121722] accent-sky-400"
              />
              <span>Anti-Hook</span>
            </label>
            <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableAntiDump}
                onChange={(e) => setEnableAntiDump(e.target.checked)}
                className="h-4 w-4 rounded border-[#252E42] bg-[#121722] accent-sky-400"
              />
              <span>Anti-Dump</span>
            </label>
          </div>
        )}

        {/* Source Input */}
        <div>
          <div className="flex items-center justify-between gap-4 mb-1.5">
            <label htmlFor="obf-source-code" className="text-xs font-medium text-slate-300">
              Lua Source Input
            </label>
            <div className="flex items-center gap-3 text-xs text-slate-400">
              <span className="font-mono tabular-nums">{formatBytes(inputBytes)}</span>
              {sourceCode && (
                <button
                  type="button"
                  onClick={() => {
                    setSourceCode('');
                    if (fileRef.current) fileRef.current.value = '';
                  }}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          <textarea
            id="obf-source-code"
            rows={13}
            value={sourceCode}
            onChange={(e) => setSourceCode(e.target.value)}
            placeholder="-- Paste your Lua or Luau script here..."
            className="w-full px-3.5 py-3 font-mono text-xs leading-relaxed bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-400"
          />
        </div>

        {error && (
          <div
            role="alert"
            className="p-3.5 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-200"
          >
            {error}
          </div>
        )}

        <div className="flex items-center justify-between gap-4 pt-1">
          <span className="text-xs text-slate-400">
            {inputBytes > 2 * 1024 * 1024
              ? 'Payloads over 2 MB automatically use Streaming XOR.'
              : 'AZT Obfuscator compiles up to 2 MB directly into VM bytecode.'}
          </span>
          <button
            type="submit"
            disabled={busy}
            className="px-5 py-2.5 text-sm font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg transition-colors disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            {busy ? 'Obfuscating...' : 'Obfuscate Lua'}
          </button>
        </div>
      </form>

      {/* Right Column: Obfuscated Output */}
      <div className="xl:col-span-6 bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#252E42]">
          <div>
            <h3 className="text-lg font-semibold text-slate-100">Obfuscated Output</h3>
            <p className="text-xs text-slate-400 mt-1">
              {result
                ? `${result.engineLabel} · Compiled in ${result.elapsedMs} ms`
                : 'Ready to compile with AZT Obfuscator'}
            </p>
          </div>

          {result && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleCopyOutput}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap shrink-0"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" /> Copy Code
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={handleDownloadLua}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" /> Download .lua
              </button>
              <button
                type="button"
                onClick={() => onUseInLoadstring(result.code)}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg whitespace-nowrap shrink-0"
              >
                <FileCode2 className="w-3.5 h-3.5" /> Host Loadstring
              </button>
            </div>
          )}
        </div>

        {!result ? (
          <div className="py-16 text-center space-y-3">
            <Shield className="w-8 h-8 text-slate-500 mx-auto" />
            <p className="text-sm font-medium text-slate-200">No obfuscated output yet</p>
            <p className="text-xs text-slate-400 max-w-sm mx-auto leading-relaxed">
              Paste your Lua script on the left and click{' '}
              <span className="text-slate-200 font-medium">Obfuscate Lua</span> to protect it with
              AZT Obfuscator.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {/* Compiler Telemetry Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 border border-[#252E42] bg-[#0B0E14] rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-[#252E42]">
              <div className="p-3">
                <p className="text-[11px] text-slate-400">Input / Output</p>
                <p className="mt-0.5 text-xs font-mono tabular-nums text-slate-100">
                  {formatBytes(result.inputBytes)} / {formatBytes(result.outputBytes)}
                </p>
              </div>
              <div className="p-3">
                <p className="text-[11px] text-slate-400">Tokens</p>
                <p className="mt-0.5 text-xs font-mono tabular-nums text-slate-100">
                  {result.stats.tokenCount}
                </p>
              </div>
              <div className="p-3">
                <p className="text-[11px] text-slate-400">IR Instructions</p>
                <p className="mt-0.5 text-xs font-mono tabular-nums text-slate-100">
                  {result.stats.irInstructionCount}
                </p>
              </div>
              <div className="p-3">
                <p className="text-[11px] text-slate-400">Encrypted Constants</p>
                <p className="mt-0.5 text-xs font-mono tabular-nums text-slate-100">
                  {result.stats.constantPoolSize}
                </p>
              </div>
            </div>

            <pre className="p-4 bg-[#0B0E14] border border-[#252E42] rounded-lg font-mono text-xs leading-relaxed text-slate-200 max-h-[440px] overflow-auto whitespace-pre-wrap break-all">
              {outputPreview}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
