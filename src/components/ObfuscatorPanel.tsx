import { Check, Copy, Download, FileCode2, Shield, Upload, X } from 'lucide-react';
import {
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from 'react';
import {
  MAX_UPLOAD_BYTES,
  copyTextSafe,
  fetchFullObfuscatedBlob,
  fetchFullObfuscatedCode,
  formatBytes,
  obfuscateLuaCode,
  snapshotPickedFile,
} from '../api';
import type {
  BoronidePreset,
  CirusTier,
  IronBrewPreset,
  MercuryPreset,
  MercuryTarget,
  ObfuscateResult,
  ObfuscatorEngine,
  OxyPreset,
} from '../types';

interface ObfuscatorPanelProps {
  token: string;
  onUseInLoadstring: (obfuscatedCode: string) => void;
}

const SAMPLE_OBFUSCATOR_LUA = `-- Keystone Lua Sample Script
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
  const [engine, setEngine] = useState<ObfuscatorEngine>('catph');
  const [mercuryPreset, setMercuryPreset] = useState<MercuryPreset>('maximum');
  const [mercuryTarget, setMercuryTarget] = useState<MercuryTarget>('roblox');
  const [oxyPreset, setOxyPreset] = useState<OxyPreset>('maximum');
  const [cirusTier, setCirusTier] = useState<CirusTier>('tiger');
  const [boronidePreset, setBoronidePreset] = useState<BoronidePreset>('maximum');
  const [ironBrewPreset, setIronBrewPreset] = useState<IronBrewPreset>('maximum');
  const [sourceCode, setSourceCode] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [seedInput, setSeedInput] = useState('');
  const [enableAntiTamper, setEnableAntiTamper] = useState(true);
  const [enableAntiHook, setEnableAntiHook] = useState(true);
  const [enableAntiDump, setEnableAntiDump] = useState(true);
  const [enableAntiEnvlog, setEnableAntiEnvlog] = useState(true);

  const [readingFile, setReadingFile] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progressText, setProgressText] = useState<string | null>(null);
  const [exportingAction, setExportingAction] = useState<'copy' | 'download' | 'host' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ObfuscateResult | null>(null);
  const [copied, setCopied] = useState(false);

  const fileRef = useRef<HTMLInputElement | null>(null);
  const pastedBytes = new TextEncoder().encode(sourceCode).length;
  const activePayloadBytes = selectedFile ? selectedFile.size : pastedBytes;
  const sizePercent = Math.min(100, (activePayloadBytes / MAX_UPLOAD_BYTES) * 100);

  async function handleFilePick(file: File | undefined) {
    setError(null);
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setError(
        `File "${file.name}" is ${formatBytes(file.size)}, which exceeds the 40 MB maximum limit.`
      );
      setSelectedFile(null);
      if (fileRef.current) fileRef.current.value = '';
      return;
    }
    if (file.size === 0) {
      setError('Selected Lua file is empty.');
      setSelectedFile(null);
      if (fileRef.current) fileRef.current.value = '';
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

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    const input = e.target;
    const picked = input.files?.[0];
    try {
      await handleFilePick(picked);
    } finally {
      input.value = '';
    }
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDragActive(false);
    void handleFilePick(e.dataTransfer.files?.[0]);
  }

  async function handleObfuscate(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (!selectedFile && !sourceCode.trim()) {
      setError('Please upload a .lua file (max 40 MB) or paste Lua code to obfuscate.');
      return;
    }
    if (activePayloadBytes > MAX_UPLOAD_BYTES) {
      setError('Input script exceeds the 40 MB maximum limit.');
      return;
    }

    setBusy(true);
    setProgressText(selectedFile ? 'Preparing file upload...' : 'Obfuscating...');
    try {
      const res = await obfuscateLuaCode(
        token,
        {
          file: selectedFile,
          code: selectedFile ? undefined : sourceCode,
          engine,
          seed: seedInput.trim() || undefined,
          enableAntiTamper,
          enableAntiHook,
          enableAntiDump,
          enableAntiEnvlog,
          preset:
            engine === 'mercury'
              ? mercuryPreset
              : engine === 'oxyfuscator'
                ? oxyPreset
                : engine === 'cirus'
                  ? cirusTier
                  : engine === 'boronide'
                    ? boronidePreset
                    : engine === 'ironbrew'
                      ? ironBrewPreset
                      : undefined,
          target: engine === 'mercury' ? mercuryTarget : undefined,
        },
        (percent, stage) => {
          setProgressText(`${stage} (${percent}%)`);
        }
      );
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Obfuscation failed.');
    } finally {
      setBusy(false);
      setProgressText(null);
    }
  }

  async function handleCopyOutput() {
    if (!result) return;
    setError(null);
    setExportingAction('copy');
    try {
      const fullCode = await fetchFullObfuscatedCode(token, result);
      const ok = await copyTextSafe(fullCode);
      if (!ok) {
        throw new Error('Clipboard access was denied by this browser. Use Download .lua instead.');
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to copy obfuscated output.');
    } finally {
      setExportingAction(null);
    }
  }

  async function handleDownloadLua() {
    if (!result) return;
    setError(null);
    setExportingAction('download');
    try {
      const blob = await fetchFullObfuscatedBlob(token, result);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `obfuscated-${result.engine}.lua`;
      a.rel = 'noopener';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 15_000);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to download obfuscated .lua file.');
    } finally {
      setExportingAction(null);
    }
  }

  async function handleHostLoadstring() {
    if (!result) return;
    setError(null);
    if (result.outputBytes > MAX_UPLOAD_BYTES) {
      setError(
        `Obfuscated output is ${formatBytes(result.outputBytes)}, which exceeds the 40 MB loadstring limit. Upload your original file directly in Create Loadstring — it obfuscates automatically.`
      );
      return;
    }
    setExportingAction('host');
    try {
      const fullCode = await fetchFullObfuscatedCode(token, result);
      onUseInLoadstring(fullCode);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load obfuscated script for hosting.');
    } finally {
      setExportingAction(null);
    }
  }

  const isTruncated = Boolean(
    result && (result.truncatedPreview || result.code.length > MAX_PREVIEW_CHARS)
  );
  const outputPreview =
    result && isTruncated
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
              Upload up to 40 MB or paste Lua/Luau source to compile with Catph, AZT Obfuscator, Mercury, Oxyfuscator, Cirus Obfuscator, Boronide, or IronBrew 2.
            </p>
          </div>

          <button
            type="button"
            onClick={() => {
              setSelectedFile(null);
              if (fileRef.current) fileRef.current.value = '';
              setSourceCode(SAMPLE_OBFUSCATOR_LUA);
              setError(null);
            }}
            className="px-3 py-2 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap shrink-0"
          >
            Load Sample
          </button>
        </div>

        {/* Upload File (40 MB Max Limit) */}
        <div>
          <div className="flex items-center justify-between gap-4 mb-1.5">
            <label className="text-xs font-medium text-slate-300">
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
            onDrop={handleDrop}
            className={`rounded-lg border border-dashed p-4 transition-colors ${
              dragActive
                ? 'border-sky-400 bg-sky-400/5'
                : 'border-[#252E42] bg-[#0B0E14] hover:border-slate-500'
            }`}
          >
            <input
              ref={fileRef}
              type="file"
              onChange={handleFileSelect}
              className="sr-only"
              id="obfuscator-file-input"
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
                    if (fileRef.current) fileRef.current.value = '';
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
                  htmlFor="obfuscator-file-input"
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

        {/* Engine Selection */}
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
              <option value="catph">Catph</option>
              <option value="azt">AZT Obfuscator</option>
              <option value="mercury">Mercury</option>
              <option value="oxyfuscator">Oxyfuscator</option>
              <option value="cirus">Cirus Obfuscator</option>
              <option value="boronide">Boronide (Luau VM)</option>
              <option value="ironbrew">IronBrew 2 (Luau VM)</option>
            </select>
          </div>

          {engine === 'mercury' ? (
            <div>
              <label
                htmlFor="obf-mercury-preset"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Mercury Preset
              </label>
              <select
                id="obf-mercury-preset"
                value={mercuryPreset}
                onChange={(e) => setMercuryPreset(e.target.value as MercuryPreset)}
                className="w-full px-3 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              >
                <option value="maximum">Maximum</option>
                <option value="standard">Standard</option>
                <option value="minimum">Minimum</option>
              </select>
            </div>
          ) : engine === 'oxyfuscator' ? (
            <div>
              <label
                htmlFor="obf-oxy-preset"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Oxyfuscator Preset
              </label>
              <select
                id="obf-oxy-preset"
                value={oxyPreset}
                onChange={(e) => setOxyPreset(e.target.value as OxyPreset)}
                className="w-full px-3 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              >
                <option value="maximum">Maximum (LZ + Base85 + Guard)</option>
                <option value="swear">Swear (Confused IDs + Guard)</option>
                <option value="balanced">Balanced (Encrypt + Rename)</option>
                <option value="minimum">Minimum (Light Rename)</option>
              </select>
            </div>
          ) : engine === 'cirus' ? (
            <div>
              <label
                htmlFor="obf-cirus-tier"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Cirus Tier
              </label>
              <select
                id="obf-cirus-tier"
                value={cirusTier}
                onChange={(e) => setCirusTier(e.target.value as CirusTier)}
                className="w-full px-3 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              >
                <option value="tiger">Tiger (Heavy · 60-State SM)</option>
                <option value="fox">Fox (Balanced · 44-State SM)</option>
                <option value="cat">Cat (Compact · 28-State SM)</option>
              </select>
            </div>
          ) : engine === 'boronide' ? (
            <div>
              <label
                htmlFor="obf-boronide-preset"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Boronide Preset
              </label>
              <select
                id="obf-boronide-preset"
                value={boronidePreset}
                onChange={(e) => setBoronidePreset(e.target.value as BoronidePreset)}
                className="w-full px-3 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              >
                <option value="maximum">Maximum (Dual-XOR VM + Decoys)</option>
                <option value="standard">Standard (Balanced VM)</option>
                <option value="fast">Fast (Lightweight Buffer VM)</option>
              </select>
            </div>
          ) : engine === 'ironbrew' ? (
            <div>
              <label
                htmlFor="obf-ironbrew-preset"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                IronBrew 2 Preset
              </label>
              <select
                id="obf-ironbrew-preset"
                value={ironBrewPreset}
                onChange={(e) => setIronBrewPreset(e.target.value as IronBrewPreset)}
                className="w-full px-3 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              >
                <option value="maximum">Maximum (Binary-Tree VM + Decoys)</option>
                <option value="standard">Standard (Balanced Binary-Tree VM)</option>
                <option value="fast">Fast (Compact Buffer VM)</option>
              </select>
            </div>
          ) : (
            <div>
              <label htmlFor="obf-seed" className="block text-xs font-medium text-slate-300 mb-1.5">
                Custom Seed (Optional)
              </label>
              <input
                id="obf-seed"
                type="text"
                value={seedInput}
                onChange={(e) => setSeedInput(e.target.value)}
                placeholder="Auto random seed"
                className="w-full px-3 py-2.5 text-sm font-mono bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
              />
            </div>
          )}
        </div>

        {/* Engine Options */}
        {engine === 'mercury' ? (
          <div className="space-y-3 p-3.5 rounded-lg bg-[#0B0E14] border border-[#252E42]">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-center">
              <div>
                <label
                  htmlFor="obf-mercury-target"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Target Runtime
                </label>
                <select
                  id="obf-mercury-target"
                  value={mercuryTarget}
                  onChange={(e) => setMercuryTarget(e.target.value as MercuryTarget)}
                  className="w-full px-3 py-2 text-xs bg-[#121722] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
                >
                  <option value="roblox">Roblox (roblox)</option>
                  <option value="luau">Standard Luau (luau)</option>
                </select>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Uses the official Mercury API up to 450 KB (queued 1 concurrent request per server key).
              </p>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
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
              <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableAntiEnvlog}
                  onChange={(e) => setEnableAntiEnvlog(e.target.checked)}
                  className="h-4 w-4 rounded border-[#252E42] bg-[#121722] accent-sky-400"
                />
                <span>Anti-Envlog</span>
              </label>
            </div>
          </div>
        ) : engine === 'oxyfuscator' ||
          engine === 'cirus' ||
          engine === 'boronide' ||
          engine === 'ironbrew' ? (
          <div className="space-y-3 p-3.5 rounded-lg bg-[#0B0E14] border border-[#252E42]">
            <div>
              <label htmlFor="obf-vm-seed" className="block text-xs font-medium text-slate-300 mb-1.5">
                Custom Seed (Optional)
              </label>
              <input
                id="obf-vm-seed"
                type="text"
                value={seedInput}
                onChange={(e) => setSeedInput(e.target.value)}
                placeholder="Auto random seed"
                className="w-full px-3 py-2 text-xs font-mono bg-[#121722] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
              />
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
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
              <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableAntiEnvlog}
                  onChange={(e) => setEnableAntiEnvlog(e.target.checked)}
                  className="h-4 w-4 rounded border-[#252E42] bg-[#121722] accent-sky-400"
                />
                <span>Anti-Envlog</span>
              </label>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 p-3.5 rounded-lg bg-[#0B0E14] border border-[#252E42]">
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
            <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableAntiEnvlog}
                onChange={(e) => setEnableAntiEnvlog(e.target.checked)}
                className="h-4 w-4 rounded border-[#252E42] bg-[#121722] accent-sky-400"
              />
              <span>Anti-Envlog</span>
            </label>
          </div>
        )}

        {/* Source Input */}
        <div>
          <div className="flex items-center justify-between gap-4 mb-1.5">
            <label htmlFor="obf-source-code" className="text-xs font-medium text-slate-300">
              Pasted Lua Source
            </label>
            <div className="flex items-center gap-3 text-xs text-slate-400">
              <span>
                {selectedFile
                  ? 'Uploaded file takes priority over pasted text'
                  : formatBytes(pastedBytes)}
              </span>
              {!selectedFile && sourceCode && (
                <button
                  type="button"
                  onClick={() => setSourceCode('')}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          <textarea
            id="obf-source-code"
            rows={10}
            value={sourceCode}
            onChange={(e) => setSourceCode(e.target.value)}
            disabled={Boolean(selectedFile)}
            placeholder="-- Paste your Lua or Luau script here..."
            className="w-full px-3.5 py-3 font-mono text-xs leading-relaxed bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-400 disabled:opacity-50"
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

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
          <span className="text-xs text-slate-400">
            {busy && progressText
              ? progressText
              : engine === 'mercury'
                ? activePayloadBytes > 450 * 1024
                  ? 'Payloads over 450 KB use High-Speed Native Buffer Streaming.'
                  : `Mercury Cloud Luau Obfuscator (${mercuryPreset}, ${mercuryTarget} target · max 450 KB).`
                : engine === 'cirus'
                  ? activePayloadBytes > 1024 * 1024
                    ? 'Payloads over 1 MB use High-Speed Native Buffer Streaming.'
                    : `Cirus Obfuscator (${cirusTier} tier · Luau Buffer + State-Machine · up to 1 MB).`
                  : engine === 'boronide'
                    ? activePayloadBytes > 1024 * 1024
                      ? 'Payloads over 1 MB use High-Speed Native Buffer Streaming.'
                      : `Boronide Obfuscator (${boronidePreset} preset · Patched Luau VM + Dual-XOR · up to 1 MB).`
                    : engine === 'ironbrew'
                      ? activePayloadBytes > 1024 * 1024
                        ? 'Payloads over 1 MB use High-Speed Native Buffer Streaming.'
                        : `IronBrew 2 (${ironBrewPreset} preset · Patched Binary-Tree Luau VM + Chunk[4] · up to 1 MB).`
                      : engine === 'oxyfuscator'
                    ? (oxyPreset === 'maximum' || oxyPreset === 'swear') &&
                      activePayloadBytes > 350 * 1024
                      ? 'Payloads over 350 KB use High-Speed Native Buffer Streaming.'
                      : oxyPreset === 'minimum' || oxyPreset === 'balanced'
                        ? activePayloadBytes > 2 * 1024 * 1024
                          ? 'Payloads over 2 MB use High-Speed Native Buffer Streaming.'
                          : `Oxyfuscator (${oxyPreset} preset · up to 2 MB).`
                        : `Oxyfuscator (${oxyPreset} preset · LZ + Base85 + Guard up to 350 KB).`
                    : engine === 'catph'
                      ? activePayloadBytes > 250_000
                        ? 'Payloads over 250 KB use High-Speed Native Buffer Streaming.'
                        : activePayloadBytes > 16_000
                          ? 'Catph Fast VM Profile (16 KB – 250 KB, lag-free runtime).'
                          : 'Catph CustomVM + StringXOR + ConstantArray (up to 16 KB).'
                      : activePayloadBytes > 350 * 1024
                        ? 'Payloads over 350 KB use High-Speed Native Buffer Streaming.'
                        : 'AZT Obfuscator 512-bit RC4 VM + Anti-Tamper (up to 350 KB).'}
          </span>
          <button
            type="submit"
            disabled={busy || readingFile}
            className="px-5 py-2.5 text-sm font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg transition-colors disabled:opacity-60 whitespace-nowrap shrink-0 self-start sm:self-auto"
          >
            {readingFile ? 'Reading File...' : busy ? 'Obfuscating...' : 'Obfuscate Lua'}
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
                : `Ready to compile with ${
                    engine === 'mercury'
                      ? 'Mercury'
                      : engine === 'oxyfuscator'
                        ? 'Oxyfuscator'
                        : engine === 'cirus'
                          ? 'Cirus Obfuscator'
                          : engine === 'boronide'
                            ? 'Boronide Obfuscator'
                            : engine === 'ironbrew'
                              ? 'IronBrew 2'
                              : engine === 'catph'
                                ? 'Catph'
                                : 'AZT Obfuscator'
                  }`}
            </p>
          </div>

          {result && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={exportingAction !== null}
                onClick={handleCopyOutput}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap shrink-0 disabled:opacity-60"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />{' '}
                    {exportingAction === 'copy' ? 'Fetching...' : 'Copy Code'}
                  </>
                )}
              </button>
              <button
                type="button"
                disabled={exportingAction !== null}
                onClick={handleDownloadLua}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap shrink-0 disabled:opacity-60"
              >
                <Download className="w-3.5 h-3.5" />{' '}
                {exportingAction === 'download' ? 'Preparing...' : 'Download .lua'}
              </button>
              <button
                type="button"
                disabled={exportingAction !== null}
                onClick={handleHostLoadstring}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg whitespace-nowrap shrink-0 disabled:opacity-60"
              >
                <FileCode2 className="w-3.5 h-3.5" />{' '}
                {exportingAction === 'host' ? 'Loading...' : 'Host Loadstring'}
              </button>
            </div>
          )}
        </div>

        {!result ? (
          <div className="py-16 text-center space-y-3">
            <Shield className="w-8 h-8 text-slate-500 mx-auto" />
            <p className="text-sm font-medium text-slate-200">No obfuscated output yet</p>
            <p className="text-xs text-slate-400 max-w-sm mx-auto leading-relaxed">
              Upload a Lua file (up to 40 MB) or paste your script on the left and click{' '}
              <span className="text-slate-200 font-medium">Obfuscate Lua</span>.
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
