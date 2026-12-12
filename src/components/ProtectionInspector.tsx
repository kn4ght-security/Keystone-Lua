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

type InspectorTab = 'payload' | 'bootstrap' | 'wrapper' | 'layer1';

function formatEngineName(engine?: ScriptItem['obfuscatorEngine']): string {
  if (engine === 'mercury') return 'Mercury';
  if (engine === 'oxyfuscator') return 'Oxyfuscator';
  if (engine === 'cirus') return 'Cirus Obfuscator';
  if (engine === 'boronide') return 'Boronide Obfuscator';
  if (engine === 'ironbrew') return 'IronBrew 2';
  if (engine === 'catph') return 'Catph';
  return 'AZT Obfuscator';
}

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

  const [activeTab, setActiveTab] = useState<InspectorTab>('payload');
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
    if (!activeScript || activeTab === 'layer1') return;
    let cancelled = false;
    setLoading(true);
    simulateLayer(token, activeScript.id, {
      layer: activeTab,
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
  }, [activeScript?.id, activeTab, token]);

  async function runSimulation(overrideKey?: string) {
    if (!activeScript || activeTab === 'layer1') return;
    setLoading(true);
    try {
      const res = await simulateLayer(token, activeScript.id, {
        layer: activeTab,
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
          Create a script first to inspect its 403 Unauthorized Endpoint, Bootstrap, Loader Wrapper,
          and full obfuscated script delivery.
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

  const engineName = formatEngineName(activeScript.obfuscatorEngine);

  return (
    <div className="space-y-6">
      {/* Top Selector & Tabs */}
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
            {activeScript.requireAuth ? 'Auth Key Required' : 'Public Loader'} ·{' '}
            {activeScript.enableAntiEnvlog !== false ? 'Anti-Envlog Active' : 'Anti-Envlog Off'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B0E14] border border-[#252E42] rounded-lg">
          <button
            type="button"
            onClick={() => setActiveTab('payload')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === 'payload'
                ? 'bg-[#171D2B] text-sky-400'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            1 · Full Obfuscated Script
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('bootstrap')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === 'bootstrap'
                ? 'bg-[#171D2B] text-sky-400'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            2 · Bootstrap
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('wrapper')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === 'wrapper'
                ? 'bg-[#171D2B] text-sky-400'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            3 · Loader Wrapper
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('layer1')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              activeTab === 'layer1'
                ? 'bg-[#171D2B] text-sky-400'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            4 · 403 Endpoint
          </button>
        </div>
      </div>

      {/* Lua Stage Previews: Full Obfuscated Script / Bootstrap / Loader Wrapper */}
      {activeTab !== 'layer1' && (
        <div className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-[#252E42]">
            <div>
              <h3 className="text-lg font-semibold text-slate-100">
                {activeTab === 'bootstrap'
                  ? `Stage 1 · Obfuscated Bootstrap (${engineName})`
                  : activeTab === 'wrapper'
                    ? `Stage 2 · Obfuscated Loader Wrapper (${engineName})`
                    : `Stage 3 · Full Obfuscated Script (${engineName})`}
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                {activeTab === 'bootstrap'
                  ? `Served to Lua clients at ${activeScript.endpointUrl}. Executes the obfuscated bootstrap with Anti-Tamper, Anti-Hook, Anti-Dump${activeScript.enableAntiEnvlog !== false ? ', and Anti-Envlog' : ''} guards, resolves runtime transport & ${activeScript.requireAuth ? 'script_key/HWID' : 'endpoint'}, and chains directly to the Loader Wrapper link.`
                  : activeTab === 'wrapper'
                    ? `Served at /loader/V1/wrapper/${activeScript.id}.lua in the exact same obfuscated wrapper format as the Bootstrap. Enforces layer guards & authorization before fetching the Full Obfuscated Script.`
                    : activeScript.obfuscatorEngine === 'mercury'
                      ? 'Protected link serves the clean full script compiled via the Mercury Obfuscator API (maximum preset, Roblox target, no extra layer guards).'
                      : activeScript.obfuscatorEngine === 'oxyfuscator'
                        ? 'Protected link serves the clean full script compiled with Oxyfuscator (LZ compression & Base85, no extra layer guards).'
                        : activeScript.obfuscatorEngine === 'cirus'
                          ? 'Protected link serves the clean full script compiled with Cirus Obfuscator (2-line state-machine wrapper with Luau buffer decode, no extra layer guards).'
                          : activeScript.obfuscatorEngine === 'boronide'
                            ? 'Protected link serves the clean full script compiled with Boronide Obfuscator (patched Dual-XOR Luau VM, opcode chunk stream, and Luau buffer decoding).'
                            : activeScript.obfuscatorEngine === 'ironbrew'
                              ? 'Protected link serves the clean full script compiled with IronBrew 2 (patched binary-tree Luau VM, Chunk[4] line info, and Luau buffer decoding).'
                              : activeScript.obfuscatorEngine === 'catph'
                                ? 'Protected link serves the clean full script compiled with Catph CustomVM, StringXOR, and ConstantArray (no extra layer guards).'
                                : 'Protected link serves the clean full script compiled with AZT Obfuscator 512-bit RC4 VM (no extra layer guards).'}
              </p>
            </div>
            <button
              type="button"
              onClick={handleCopyPreview}
              disabled={!result?.preview}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy Script'}
            </button>
          </div>

          {activeScript.requireAuth && activeTab !== 'bootstrap' && (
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
                      runSimulation(e.target.value);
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
                onClick={() => runSimulation()}
                disabled={loading}
                className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 transition-colors whitespace-nowrap shrink-0"
              >
                {loading
                  ? 'Verifying...'
                  : activeTab === 'wrapper'
                    ? 'Verify & Render Wrapper'
                    : 'Verify & Render Script'}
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
                  ? activeTab === 'bootstrap'
                    ? 'Obfuscated Bootstrap ready (chains to Loader Wrapper endpoint)'
                    : activeTab === 'wrapper'
                      ? 'Verified — Obfuscated Loader Wrapper ready (chains to Full Obfuscated Script)'
                      : 'Verified — Full Obfuscated Script delivered'
                  : result.error || 'Rejected by Protected Endpoint'}
              </span>
            </div>
          )}

          <pre className="p-4 bg-[#080B10] border border-[#252E42] rounded-lg font-mono text-xs leading-relaxed text-slate-200 overflow-x-auto max-h-[540px]">
            {loading
              ? activeTab === 'bootstrap'
                ? 'Compiling obfuscated bootstrap...'
                : activeTab === 'wrapper'
                  ? 'Compiling obfuscated loader wrapper...'
                  : 'Compiling obfuscated script...'
              : result?.preview || ''}
          </pre>
        </div>
      )}

      {/* 403 Unauthorized Endpoint (PC & Mobile + Infinite Loop) */}
      {activeTab === 'layer1' && (
        <div className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#252E42]">
            <div>
              <h3 className="text-lg font-semibold text-slate-100">
                403 Unauthorized Endpoint (PC &amp; Mobile)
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
    </div>
  );
}
