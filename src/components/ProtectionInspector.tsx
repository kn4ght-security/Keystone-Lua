import { Check, Copy, ExternalLink, Laptop, RefreshCw, Smartphone } from 'lucide-react';
import { useEffect, useState } from 'react';
import { simulateLayer } from '../api';
import type { AuthKeyItem, LayerSimulationResult, ScriptItem } from '../types';

interface ProtectionInspectorProps {
  token: string;
  scripts: ScriptItem[];
  keys: AuthKeyItem[];
  selectedScriptId: string | null;
  onSelectScript: (id: string) => void;
  onGoCreate: () => void;
}

type LayerTab = 'layer1' | 'layer2' | 'layer3';

export function ProtectionInspector({
  token,
  scripts,
  keys,
  selectedScriptId,
  onSelectScript,
  onGoCreate,
}: ProtectionInspectorProps) {
  const activeScript =
    scripts.find((s) => s.id === selectedScriptId) || scripts[0] || null;

  const [layerTab, setLayerTab] = useState<LayerTab>('layer1');
  const [viewportMode, setViewportMode] = useState<'desktop' | 'mobile'>('desktop');
  const [testKey, setTestKey] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<LayerSimulationResult | null>(null);
  const [copied, setCopied] = useState(false);
  const [iframeKey, setIframeKey] = useState(0);

  const matchingKeys = activeScript
    ? keys.filter((k) => k.active && (k.scriptId === 'ALL' || k.scriptId === activeScript.id))
    : [];

  useEffect(() => {
    if (matchingKeys.length > 0 && !testKey) {
      setTestKey(matchingKeys[0].key);
    }
  }, [activeScript?.id, matchingKeys.length]);

  useEffect(() => {
    if (!activeScript || layerTab === 'layer1') return;
    let cancelled = false;
    setLoading(true);
    simulateLayer(token, activeScript.id, {
      layer: layerTab,
      scriptKey: testKey,
      hwid: 'INSPECTOR-WORKSTATION',
    })
      .then((res) => {
        if (!cancelled) setResult(res);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [activeScript?.id, layerTab, token]);

  async function runSimulation(targetLayer: LayerTab, overrideKey?: string) {
    if (!activeScript) return;
    setLoading(true);
    try {
      const res = await simulateLayer(token, activeScript.id, {
        layer: targetLayer,
        scriptKey: overrideKey !== undefined ? overrideKey : testKey,
        hwid: 'INSPECTOR-WORKSTATION',
      });
      setResult(res);
    } finally {
      setLoading(false);
    }
  }

  function handleCopyPreview() {
    if (!result?.preview || !navigator.clipboard) return;
    navigator.clipboard.writeText(result.preview).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    });
  }

  if (!activeScript) {
    return (
      <div className="bg-[#121722] border border-[#252E42] rounded-xl p-10 text-center space-y-3">
        <h2 className="text-lg font-semibold text-slate-100">No scripts in vault yet</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Create a script first to inspect its live Layer 1 403 endpoint, Layer 2 obfuscated
          bootstrap, and Layer 3 loader wrapper.
        </p>
        <button
          type="button"
          onClick={onGoCreate}
          className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 transition-colors"
        >
          Create Loadstring
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Selector & Layer Tabs */}
      <div className="bg-[#121722] border border-[#252E42] rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <label htmlFor="inspector-script-select" className="text-xs font-medium text-slate-400">
            Target Script
          </label>
          <select
            id="inspector-script-select"
            value={activeScript.id}
            onChange={(e) => onSelectScript(e.target.value)}
            className="px-3 py-2 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
          >
            {scripts.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.id})
              </option>
            ))}
          </select>
          <span className="text-xs text-slate-400">
            {activeScript.requireAuth ? 'Auth Key Required' : 'Public Loader'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B0E14] border border-[#252E42] rounded-lg">
          <button
            type="button"
            onClick={() => setLayerTab('layer1')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              layerTab === 'layer1'
                ? 'bg-[#171D2B] text-sky-400'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            Layer 1 · 403 Endpoint
          </button>
          <button
            type="button"
            onClick={() => setLayerTab('layer2')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              layerTab === 'layer2'
                ? 'bg-[#171D2B] text-sky-400'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            Layer 2 · Obfuscated Bootstrap
          </button>
          <button
            type="button"
            onClick={() => setLayerTab('layer3')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              layerTab === 'layer3'
                ? 'bg-[#171D2B] text-sky-400'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            Layer 3 · Loader Wrapper
          </button>
        </div>
      </div>

      {/* Layer 1: Live 403 Unauthorized Endpoint (PC & Mobile + Infinite Loop Trap) */}
      {layerTab === 'layer1' && (
        <div className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#252E42]">
            <div>
              <h3 className="text-lg font-semibold text-slate-100">
                Layer 1 · 403 Unauthorized Endpoint (PC &amp; Mobile)
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Browser visits to <span className="font-mono text-slate-200">{activeScript.endpointUrl}</span>{' '}
                return HTTP 403 with the loadstring. Clicking Protected Loader loops back onto this same page infinitely.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1 p-1 bg-[#0B0E14] border border-[#252E42] rounded-lg">
                <button
                  type="button"
                  onClick={() => setViewportMode('desktop')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                    viewportMode === 'desktop'
                      ? 'bg-[#171D2B] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Laptop className="w-3.5 h-3.5" /> PC
                </button>
                <button
                  type="button"
                  onClick={() => setViewportMode('mobile')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                    viewportMode === 'mobile'
                      ? 'bg-[#171D2B] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Smartphone className="w-3.5 h-3.5" /> Mobile
                </button>
              </div>
              <button
                type="button"
                onClick={() => setIframeKey((k) => k + 1)}
                className="p-2 text-slate-300 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500"
                title="Reload 403 preview"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
              <a
                href={`/loader/V1/public/${activeScript.id}.lua`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 whitespace-nowrap"
              >
                Open Tab <ExternalLink className="w-3.5 h-3.5" />
              </a>
            </div>
          </div>

          <div className="flex justify-center bg-[#080B10] border border-[#252E42] rounded-xl p-4 overflow-x-auto">
            <iframe
              key={`${activeScript.id}-${iframeKey}`}
              src={`/loader/V1/public/${activeScript.id}.lua`}
              title="403 Unauthorized Endpoint Preview"
              className={`bg-[#0B0E14] border border-[#252E42] rounded-lg transition-all ${
                viewportMode === 'mobile' ? 'w-[375px] h-[640px]' : 'w-full h-[560px]'
              }`}
            />
          </div>
        </div>
      )}

      {/* Layer 2: Obfuscated Bootstrap */}
      {layerTab === 'layer2' && (
        <div className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#252E42]">
            <div>
              <h3 className="text-lg font-semibold text-slate-100">
                Layer 2 · Obfuscated Bootstrap (Azt-Obfuscator VM)
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Served if someone bypasses browser checks. Compiled with Azt-Obfuscator (512-bit
                checksum, RC4, anti-tamper, anti-hook) and a single-use HMAC nonce that falls back
                to the Protected Loader trap if tampered.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => runSimulation('layer2')}
                disabled={loading}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" /> Rotate Nonce
              </button>
              <button
                type="button"
                onClick={handleCopyPreview}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 whitespace-nowrap"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy Lua'}
              </button>
            </div>
          </div>

          <pre className="p-4 bg-[#080B10] border border-[#252E42] rounded-lg font-mono text-xs leading-relaxed text-slate-200 overflow-x-auto max-h-[540px]">
            {loading ? 'Generating obfuscated bootstrap...' : result?.preview || ''}
          </pre>
        </div>
      )}

      {/* Layer 3: Final Loader Wrapper + Obfuscated Main Script */}
      {layerTab === 'layer3' && (
        <div className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-[#252E42]">
            <div>
              <h3 className="text-lg font-semibold text-slate-100">
                Layer 3 · Loader Wrapper + Azt-Obfuscator Main Script
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Final protection tier delivered only after Layer 2 passes key &amp; nonce validation.
                Sandboxes execution in <span className="font-mono text-slate-200">xpcall</span> and
                wraps your Azt-Obfuscator compiled Luau bytecode VM with lazy constants, RC4, and
                anti-dump protection.
              </p>
            </div>
            <button
              type="button"
              onClick={handleCopyPreview}
              disabled={!result?.preview}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy Wrapper'}
            </button>
          </div>

          {activeScript.requireAuth && (
            <div className="flex flex-col md:flex-row md:items-end gap-3 p-4 bg-[#0B0E14] border border-[#252E42] rounded-lg">
              <div className="flex-1">
                <label htmlFor="sim-key-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Test Lua Auth Key (script_key)
                </label>
                <input
                  id="sim-key-input"
                  type="text"
                  value={testKey}
                  onChange={(e) => setTestKey(e.target.value)}
                  placeholder="Enter an active KSL-... key or test an invalid key"
                  className="w-full px-3 py-2 font-mono text-xs bg-[#121722] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
                />
              </div>

              {matchingKeys.length > 0 && (
                <div>
                  <label htmlFor="sim-key-pick" className="block text-xs font-medium text-slate-300 mb-1.5">
                    Pick Saved Key
                  </label>
                  <select
                    id="sim-key-pick"
                    value={matchingKeys.some((k) => k.key === testKey) ? testKey : ''}
                    onChange={(e) => {
                      setTestKey(e.target.value);
                      runSimulation('layer3', e.target.value);
                    }}
                    className="px-3 py-2 font-mono text-xs bg-[#121722] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
                  >
                    <option value="">Select active key...</option>
                    {matchingKeys.map((k) => (
                      <option key={k.id} value={k.key}>
                        {k.label} ({k.key})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <button
                type="button"
                onClick={() => runSimulation('layer3')}
                disabled={loading}
                className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 transition-colors whitespace-nowrap shrink-0"
              >
                {loading ? 'Verifying...' : 'Verify & Render Layer 3'}
              </button>
            </div>
          )}

          {result && (
            <div className="flex items-center gap-3 text-xs">
              <span
                className={`font-mono font-medium ${
                  result.httpStatus === 200 ? 'text-emerald-400' : 'text-red-400'
                }`}
              >
                HTTP {result.httpStatus}
              </span>
              <span className="text-slate-500">·</span>
              <span className="text-slate-300">
                {result.httpStatus === 200
                  ? 'Authenticated — Loader Wrapper + Obfuscated Main Script generated'
                  : result.error || 'Rejected by Protected Loader'}
              </span>
            </div>
          )}

          <pre className="p-4 bg-[#080B10] border border-[#252E42] rounded-lg font-mono text-xs leading-relaxed text-slate-200 overflow-x-auto max-h-[540px]">
            {loading ? 'Encrypting main script into loader wrapper...' : result?.preview || ''}
          </pre>
        </div>
      )}
    </div>
  );
}
