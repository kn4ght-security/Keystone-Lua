import { Check, Copy, KeyRound, RotateCcw, Trash2 } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { createKey, deleteKey, updateKey } from '../api';
import {
  deleteAuthKeyFromFirestore,
  saveAuthKeyToFirestore,
  updateAuthKeyInFirestore,
} from '../firebase';
import type { AuthKeyItem, ScriptItem } from '../types';

interface KeysManagerPanelProps {
  token: string;
  scripts: ScriptItem[];
  keys: AuthKeyItem[];
  onKeysChanged: () => void;
}

export function KeysManagerPanel({
  token,
  scripts,
  keys,
  onKeysChanged,
}: KeysManagerPanelProps) {
  const [label, setLabel] = useState('');
  const [scriptId, setScriptId] = useState<string>('ALL');
  const [expiresInDays, setExpiresInDays] = useState<string>('30');
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function handleCreateKey(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!label.trim()) {
      setError('Enter a label for this key (e.g. Subscriber Name).');
      return;
    }
    setCreating(true);
    try {
      const daysNum = expiresInDays === 'never' ? null : Number(expiresInDays);
      const created = await createKey(token, {
        label: label.trim(),
        scriptId,
        expiresInDays: daysNum,
      });
      await saveAuthKeyToFirestore(created).catch((fbErr) => {
        console.warn('Firestore key backup skipped:', fbErr);
      });
      setLabel('');
      onKeysChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create key');
    } finally {
      setCreating(false);
    }
  }

  function copyKey(keyObj: AuthKeyItem) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(keyObj.key).then(() => {
      setCopiedId(keyObj.id);
      setTimeout(() => setCopiedId(null), 1500);
    });
  }

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleCreateKey}
        className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-4"
      >
        <div className="pb-3 border-b border-[#252E42]">
          <h2 className="text-xl font-semibold text-slate-100">Issue Lua Auth Key</h2>
          <p className="text-sm text-slate-400 mt-1">
            Generate <span className="font-mono text-slate-200">script_key</span> licenses bound to
            specific scripts or your entire vault, with automatic HWID locking on first run.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-12 gap-4 items-end">
          <div className="sm:col-span-2 xl:col-span-4">
            <label htmlFor="key-label" className="block text-xs font-medium text-slate-300 mb-1.5">
              Key Label / User
            </label>
            <input
              id="key-label"
              type="text"
              maxLength={80}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. Alpha Tester #1"
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
            />
          </div>

          <div className="xl:col-span-3">
            <label htmlFor="key-script" className="block text-xs font-medium text-slate-300 mb-1.5">
              Script Scope
            </label>
            <select
              id="key-script"
              value={scriptId}
              onChange={(e) => setScriptId(e.target.value)}
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
            >
              <option value="ALL">All Protected Scripts</option>
              {scripts.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.id})
                </option>
              ))}
            </select>
          </div>

          <div className="xl:col-span-2">
            <label htmlFor="key-expiry" className="block text-xs font-medium text-slate-300 mb-1.5">
              Expiration
            </label>
            <select
              id="key-expiry"
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(e.target.value)}
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
            >
              <option value="1">24 Hours</option>
              <option value="7">7 Days</option>
              <option value="30">30 Days</option>
              <option value="never">Lifetime</option>
            </select>
          </div>

          <div className="sm:col-span-2 xl:col-span-3">
            <button
              type="submit"
              disabled={creating}
              className="w-full px-4 py-2.5 text-sm font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 disabled:opacity-60 transition-colors whitespace-nowrap"
            >
              {creating ? 'Creating...' : 'Create Key'}
            </button>
          </div>
        </div>

        {error && (
          <p role="alert" className="text-xs text-red-400">
            {error}
          </p>
        )}
      </form>

      <div className="bg-[#121722] border border-[#252E42] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#252E42] flex items-center justify-between">
          <h3 className="text-base font-semibold text-slate-100">Issued Authentication Keys</h3>
          <span className="text-xs font-mono tabular-nums text-slate-400">
            {keys.length} total
          </span>
        </div>

        {keys.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <KeyRound className="w-7 h-7 text-slate-500 mx-auto" />
            <p className="text-sm font-medium text-slate-200">No auth keys issued yet</p>
            <p className="text-xs text-slate-400">
              Create a key above to authenticate protected Layer 2 and Layer 3 Lua executions.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#252E42] text-xs text-slate-400">
                  <th className="py-3 px-6 font-medium">Label</th>
                  <th className="py-3 px-4 font-medium">Script Key</th>
                  <th className="py-3 px-4 font-medium">Scope</th>
                  <th className="py-3 px-4 font-medium">HWID</th>
                  <th className="py-3 px-4 font-medium text-right">Uses</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-6 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#252E42] text-sm">
                {keys.map((k) => {
                  const expired = k.expiresAt && new Date(k.expiresAt).getTime() < Date.now();
                  return (
                    <tr key={k.id} className="hover:bg-[#171D2B]/60 transition-colors">
                      <td className="py-3 px-6 text-slate-100 font-medium">{k.label}</td>
                      <td className="py-3 px-4 font-mono text-xs text-sky-400 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span>{k.key}</span>
                          <button
                            type="button"
                            onClick={() => copyKey(k)}
                            aria-label="Copy key"
                            className="text-slate-400 hover:text-slate-100"
                          >
                            {copiedId === k.id ? (
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-300">
                        {k.scriptId === 'ALL' ? 'All Scripts' : k.scriptId}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-400">
                        {k.hwid ? k.hwid.slice(0, 14) : 'Unbound'}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-300 text-right">
                        {k.uses}
                      </td>
                      <td className="py-3 px-4 text-xs whitespace-nowrap">
                        {expired ? (
                          <span className="text-amber-400 font-medium">Expired</span>
                        ) : k.active ? (
                          <span className="text-emerald-400 font-medium">Active</span>
                        ) : (
                          <span className="text-red-400 font-medium">Revoked</span>
                        )}
                      </td>
                      <td className="py-3 px-6 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          {k.hwid && (
                            <button
                              type="button"
                              onClick={async () => {
                                const updated = await updateKey(token, k.id, { resetHwid: true });
                                await updateAuthKeyInFirestore(updated).catch(() => {});
                                onKeysChanged();
                              }}
                              title="Reset HWID lock"
                              className="p-1.5 text-slate-400 hover:text-slate-100 rounded hover:bg-[#171D2B]"
                            >
                              <RotateCcw className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={async () => {
                              const updated = await updateKey(token, k.id, { active: !k.active });
                              await updateAuthKeyInFirestore(updated).catch(() => {});
                              onKeysChanged();
                            }}
                            className="px-2.5 py-1 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded hover:border-slate-500"
                          >
                            {k.active ? 'Revoke' : 'Activate'}
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await deleteKey(token, k.id);
                              await deleteAuthKeyFromFirestore(k.id).catch(() => {});
                              onKeysChanged();
                            }}
                            aria-label="Delete key"
                            className="p-1.5 text-slate-400 hover:text-red-400 rounded hover:bg-[#171D2B]"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
