import { onAuthStateChanged } from 'firebase/auth';
import {
  Check,
  Code2,
  Copy,
  ExternalLink,
  FilePlus2,
  KeyRound,
  Layers,
  LogOut,
  Menu,
  ScrollText,
  Search,
  Shield,
  ShieldAlert,
  Trash2,
  User,
  X,
} from 'lucide-react';
import { Component, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  deleteScript,
  exchangeFirebaseIdToken,
  fetchAccessLogs,
  fetchKeys,
  fetchScripts,
  formatBytes,
  toggleScriptAuth,
  type AuthSessionResponse,
} from './api';
import { AuthScreen } from './components/AuthScreen';
import { CreateLoadstringPanel } from './components/CreateLoadstringPanel';
import { KeysManagerPanel } from './components/KeysManagerPanel';
import { ObfuscatorPanel } from './components/ObfuscatorPanel';
import { ProfilePanel } from './components/ProfilePanel';
import { ProtectionInspector } from './components/ProtectionInspector';
import { auth, signOutFirebase, syncFirebaseProfileToFirestore } from './firebase';
import type { AccessLogItem, ActiveView, AuthKeyItem, ScriptItem, UserProfile } from './types';

interface ErrorBoundaryState {
  error: Error | null;
}

class WorkspaceErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  render() {
    if (this.state.error) {
      let friendlyMessage = this.state.error.message;
      try {
        const parsed = JSON.parse(this.state.error.message) as { error?: string; path?: string };
        if (parsed && parsed.error) {
          friendlyMessage = `${parsed.error}${parsed.path ? ` (${parsed.path})` : ''}`;
        }
      } catch {
        // Not JSON
      }
      return (
        <div className="min-h-screen bg-[#0B0E14] text-slate-100 flex items-center justify-center p-6">
          <div className="max-w-md w-full bg-[#121722] border border-red-500/40 rounded-xl p-6 space-y-4">
            <h1 className="font-display text-lg font-bold text-slate-100">
              Workspace Encountered an Error
            </h1>
            <p className="text-xs text-red-200 leading-relaxed break-words">{friendlyMessage}</p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg"
            >
              Reload Application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function WorkspaceApp() {
  const [token, setToken] = useState<string | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [activeView, setActiveView] = useState<ActiveView>('create');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [scripts, setScripts] = useState<ScriptItem[]>([]);
  const [keys, setKeys] = useState<AuthKeyItem[]>([]);
  const [logs, setLogs] = useState<AccessLogItem[]>([]);
  const [loadingData, setLoadingData] = useState(false);

  const [selectedScriptId, setSelectedScriptId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedScriptId, setCopiedScriptId] = useState<string | null>(null);
  const [prefilledLuaCode, setPrefilledLuaCode] = useState<string | null>(null);

  const activeUidRef = useRef<string | null>(null);
  const authFlowActiveRef = useRef(false);

  const handleAuthBusyChange = useCallback((busy: boolean) => {
    authFlowActiveRef.current = busy;
  }, []);

  const loadWorkspaceData = useCallback(async (authToken: string) => {
    setLoadingData(true);
    setSessionError(null);
    try {
      const [sList, kList, lList] = await Promise.all([
        fetchScripts(authToken),
        fetchKeys(authToken),
        fetchAccessLogs(authToken),
      ]);
      setScripts(sList);
      setKeys(kList);
      setLogs(lList);
      setSelectedScriptId((prev) => prev || sList[0]?.id || null);
    } catch (err) {
      setSessionError(err instanceof Error ? err.message : 'Failed to load workspace data');
    } finally {
      setLoadingData(false);
    }
  }, []);

  const handleAuthenticated = useCallback(
    (session: AuthSessionResponse, notice?: string | null) => {
      activeUidRef.current = session.profile.uid;
      setToken(session.token);
      setProfile(session.profile);
      setAuthNotice(notice ?? null);
      setSessionError(null);
      setAuthChecking(false);
      loadWorkspaceData(session.token);
    },
    [loadWorkspaceData]
  );

  const handleSignOut = useCallback(async () => {
    activeUidRef.current = null;
    await signOutFirebase();
    setToken(null);
    setProfile(null);
    setAuthNotice(null);
    setScripts([]);
    setKeys([]);
    setLogs([]);
    setSelectedScriptId(null);
    setActiveView('create');
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (fbUser) => {
      if (!fbUser) {
        setAuthChecking(false);
        return;
      }
      if (authFlowActiveRef.current || activeUidRef.current === fbUser.uid) {
        setAuthChecking(false);
        return;
      }
      try {
        const idToken = await fbUser.getIdToken();
        const session = await exchangeFirebaseIdToken(idToken);
        await syncFirebaseProfileToFirestore(fbUser, session.profile.hasProfilePassword);
        handleAuthenticated(session);
      } catch {
        setAuthChecking(false);
      }
    });
    return () => unsubscribe();
  }, [handleAuthenticated]);

  const filteredScripts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return scripts;
    return scripts.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.id.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q)
    );
  }, [scripts, searchQuery]);

  const totalProtectedExecutions = useMemo(
    () => scripts.reduce((sum, s) => sum + s.execCount, 0),
    [scripts]
  );
  const totalBlockedTraps = useMemo(
    () => scripts.reduce((sum, s) => sum + s.blockedCount, 0),
    [scripts]
  );

  function handleCopyLoadstring(script: ScriptItem) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(script.loadstring).then(() => {
      setCopiedScriptId(script.id);
      setTimeout(() => setCopiedScriptId(null), 1500);
    });
  }

  function switchView(view: ActiveView) {
    setActiveView(view);
    setMobileMenuOpen(false);
    if (token && (view === 'logs' || view === 'vault' || view === 'inspector')) {
      loadWorkspaceData(token);
    }
  }

  const viewTitleMap: Record<ActiveView, string> = {
    create: 'Create Loadstring',
    obfuscator: 'Lua Obfuscator',
    vault: 'Script Vault',
    inspector: 'Protection Inspector',
    keys: 'Lua Auth Keys',
    logs: 'Access Audit Log',
    profile: 'Account Profile',
  };

  const navItems: Array<{ id: ActiveView; label: string; icon: typeof FilePlus2 }> = [
    { id: 'create', label: 'Create Loadstring', icon: FilePlus2 },
    { id: 'obfuscator', label: 'Obfuscator', icon: Shield },
    { id: 'vault', label: 'Script Vault', icon: Code2 },
    { id: 'inspector', label: 'Protection Layers', icon: Layers },
    { id: 'keys', label: 'Auth Keys', icon: KeyRound },
    { id: 'logs', label: 'Access Logs', icon: ScrollText },
    { id: 'profile', label: 'Profile & Password', icon: User },
  ];

  if (authChecking) {
    return (
      <div className="min-h-screen bg-[#0B0E14] text-slate-100 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-[#121722] border border-[#252E42] rounded-xl p-8 space-y-4">
          <div className="h-5 w-36 bg-[#171D2B] rounded animate-pulse" />
          <div className="h-4 w-64 bg-[#171D2B] rounded animate-pulse" />
          <div className="h-10 w-full bg-[#171D2B] rounded animate-pulse" />
        </div>
      </div>
    );
  }

  if (!token || !profile) {
    return (
      <AuthScreen
        onAuthenticated={handleAuthenticated}
        onAuthBusyChange={handleAuthBusyChange}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#0B0E14] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 border-r border-[#252E42] bg-[#0F131C]">
        <div className="h-16 px-6 flex items-center border-b border-[#252E42]">
          <span className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap">
            Keystone Lua
          </span>
        </div>

        <nav className="flex-1 p-4 space-y-1" aria-label="Primary Sidebar">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => switchView(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#171D2B] text-sky-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-[#141925]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-[#252E42] space-y-4">
          <div className="space-y-1.5 text-xs text-slate-400 px-1">
            <div className="flex items-center justify-between">
              <span>Hosted Scripts</span>
              <span className="font-mono tabular-nums text-slate-200">{scripts.length}</span>
            </div>
            <div className="flex items-center justify-between">
              <span>Active Auth Keys</span>
              <span className="font-mono tabular-nums text-slate-200">
                {keys.filter((k) => k.active).length}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>403 Traps Triggered</span>
              <span className="font-mono tabular-nums text-slate-200">{totalBlockedTraps}</span>
            </div>
          </div>

          <div className="pt-3 border-t border-[#252E42] flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => switchView('profile')}
              className="flex items-center gap-2.5 min-w-0 text-left hover:opacity-90"
            >
              {profile.photoURL ? (
                <img
                  src={profile.photoURL}
                  alt={profile.displayName}
                  className="w-8 h-8 rounded-md object-cover border border-[#252E42] shrink-0"
                  referrerPolicy="no-referrer"
                />
              ) : (
                <div className="w-8 h-8 rounded-md bg-[#171D2B] border border-[#252E42] flex items-center justify-center text-xs font-bold text-sky-400 shrink-0">
                  {profile.displayName.slice(0, 2).toUpperCase()}
                </div>
              )}
              <div className="min-w-0">
                <p className="text-xs font-semibold text-slate-100 truncate">
                  {profile.displayName}
                </p>
                <p className="text-[11px] text-slate-400 capitalize truncate">
                  {profile.provider}
                </p>
              </div>
            </button>
            <button
              type="button"
              onClick={handleSignOut}
              title="Sign Out"
              aria-label="Sign Out"
              className="p-2 text-slate-400 hover:text-red-400 rounded-md hover:bg-[#171D2B] shrink-0"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 max-w-[80vw] bg-[#0F131C] border-r border-[#252E42] flex flex-col">
            <div className="h-16 px-5 flex items-center justify-between border-b border-[#252E42]">
              <span className="font-display text-lg font-bold text-slate-100">Keystone Lua</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 text-slate-400 hover:text-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-4 space-y-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => switchView(item.id)}
                    className={`w-full flex items-center gap-3 px-3.5 py-2.5 text-sm font-medium rounded-lg ${
                      active ? 'bg-[#171D2B] text-sky-400' : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="p-4 border-t border-[#252E42]">
              <button
                type="button"
                onClick={handleSignOut}
                className="w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium text-red-300 hover:bg-[#171D2B] rounded-lg"
              >
                <LogOut className="w-4 h-4 shrink-0" />
                <span>Sign Out ({profile.displayName})</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: 3 zones */}
        <header className="h-16 px-4 sm:px-6 xl:px-8 border-b border-[#252E42] bg-[#0F131C] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0 flex-1 xl:flex-initial">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-300 hover:text-white shrink-0"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="text-sm text-slate-400 truncate">
              Workspace / <span className="text-slate-100 font-medium">{viewTitleMap[activeView]}</span>
            </span>
          </div>

          <nav className="hidden xl:flex items-center gap-5 text-sm text-slate-400 min-w-0">
            <button
              type="button"
              onClick={() => switchView('obfuscator')}
              className={`transition-colors whitespace-nowrap shrink-0 ${
                activeView === 'obfuscator' ? 'text-sky-400 font-medium' : 'hover:text-slate-100'
              }`}
            >
              Obfuscator
            </button>
            <button
              type="button"
              onClick={() => switchView('vault')}
              className={`transition-colors whitespace-nowrap shrink-0 ${
                activeView === 'vault' ? 'text-sky-400 font-medium' : 'hover:text-slate-100'
              }`}
            >
              Vault
            </button>
            <button
              type="button"
              onClick={() => switchView('inspector')}
              className={`transition-colors whitespace-nowrap shrink-0 ${
                activeView === 'inspector' ? 'text-sky-400 font-medium' : 'hover:text-slate-100'
              }`}
            >
              Inspector
            </button>
            <button
              type="button"
              onClick={() => switchView('keys')}
              className={`transition-colors whitespace-nowrap shrink-0 ${
                activeView === 'keys' ? 'text-sky-400 font-medium' : 'hover:text-slate-100'
              }`}
            >
              Keys
            </button>
            <button
              type="button"
              onClick={() => switchView('logs')}
              className={`transition-colors whitespace-nowrap shrink-0 ${
                activeView === 'logs' ? 'text-sky-400 font-medium' : 'hover:text-slate-100'
              }`}
            >
              Logs
            </button>
          </nav>

          <div className="flex items-center gap-2.5 sm:gap-3 shrink-0">
            <button
              type="button"
              onClick={() => switchView('profile')}
              className="hidden sm:inline-flex items-center gap-2 px-3 py-2 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap shrink-0"
            >
              <User className="w-3.5 h-3.5 text-sky-400 shrink-0" />
              <span className="max-w-[110px] truncate">{profile.displayName}</span>
            </button>
            <button
              type="button"
              onClick={() => switchView('create')}
              className="px-3.5 sm:px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300 transition-colors whitespace-nowrap shrink-0"
            >
              Create Loadstring
            </button>
          </div>
        </header>

        {/* Responsive Tab Bar for mobile/tablet/narrow viewports */}
        <nav
          aria-label="Workspace Tabs"
          className="lg:hidden border-b border-[#252E42] bg-[#0F131C] px-4 py-2 flex items-center gap-2 overflow-x-auto"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => switchView(item.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-[#171D2B] text-sky-400 border border-sky-400/40'
                    : 'text-slate-400 hover:text-slate-100 border border-transparent'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Main Workspace Body */}
        <main className="flex-1 p-4 sm:p-8 max-w-[1320px] w-full mx-auto space-y-6">
          {sessionError && (
            <div
              role="alert"
              className="p-4 rounded-xl border border-red-500/40 bg-red-500/10 text-sm text-red-200"
            >
              {sessionError}
            </div>
          )}

          {!token || loadingData ? (
            <div className="bg-[#121722] border border-[#252E42] rounded-xl p-8 space-y-4">
              <div className="h-6 w-48 bg-[#171D2B] rounded animate-pulse" />
              <div className="h-4 w-80 bg-[#171D2B] rounded animate-pulse" />
              <div className="h-40 w-full bg-[#171D2B] rounded animate-pulse" />
            </div>
          ) : (
            <>
              {activeView === 'create' && (
                <CreateLoadstringPanel
                  token={token}
                  keys={keys}
                  initialCode={prefilledLuaCode}
                  onConsumeInitialCode={() => setPrefilledLuaCode(null)}
                  onCreated={(created) => {
                    setScripts((prev) => [created, ...prev]);
                    setSelectedScriptId(created.id);
                  }}
                  onInspectScript={(scriptId) => {
                    setSelectedScriptId(scriptId);
                    switchView('inspector');
                  }}
                />
              )}

              {activeView === 'obfuscator' && (
                <ObfuscatorPanel
                  token={token}
                  onUseInLoadstring={(obfuscatedCode) => {
                    setPrefilledLuaCode(obfuscatedCode);
                    switchView('create');
                  }}
                />
              )}

              {activeView === 'vault' && (
                <div className="space-y-6">
                  {/* Compact Metric Strip */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 border border-[#252E42] bg-[#121722] rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-[#252E42]">
                    <div className="p-5">
                      <p className="text-xs text-slate-400">Protected Scripts</p>
                      <p className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-100">
                        {scripts.length}
                      </p>
                    </div>
                    <div className="p-5">
                      <p className="text-xs text-slate-400">Authenticated Layer 3 Loads</p>
                      <p className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-100">
                        {totalProtectedExecutions}
                      </p>
                    </div>
                    <div className="p-5">
                      <p className="text-xs text-slate-400">403 Browser &amp; Loop Blocks</p>
                      <p className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-100">
                        {totalBlockedTraps}
                      </p>
                    </div>
                  </div>

                  {/* Script Table */}
                  <div className="bg-[#121722] border border-[#252E42] rounded-xl overflow-hidden">
                    <div className="p-5 border-b border-[#252E42] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div>
                        <h2 className="text-lg font-semibold text-slate-100">Hosted Loadstrings</h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Endpoints served under{' '}
                          <span className="font-mono text-slate-200">/loader/V1/public/:scriptid.lua</span>
                        </p>
                      </div>

                      <div className="relative w-full sm:w-72">
                        <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                        <input
                          type="text"
                          value={searchQuery}
                          onChange={(e) => setSearchQuery(e.target.value)}
                          placeholder="Search name or script ID..."
                          className="w-full pl-9 pr-3 py-2 text-xs bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
                        />
                      </div>
                    </div>

                    {filteredScripts.length === 0 ? (
                      <div className="p-12 text-center space-y-3">
                        <Code2 className="w-8 h-8 text-slate-500 mx-auto" />
                        <p className="text-sm font-medium text-slate-200">
                          {scripts.length === 0
                            ? 'No loadstrings created yet'
                            : 'No matching scripts found'}
                        </p>
                        <p className="text-xs text-slate-400 max-w-sm mx-auto">
                          Create your first protected Lua loadstring with up to 40 MB upload support.
                        </p>
                        {scripts.length === 0 && (
                          <button
                            type="button"
                            onClick={() => switchView('create')}
                            className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300"
                          >
                            Create Loadstring
                          </button>
                        )}
                      </div>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse">
                          <thead>
                            <tr className="border-b border-[#252E42] text-xs text-slate-400">
                              <th className="py-3 px-5 font-medium">Script</th>
                              <th className="py-3 px-4 font-medium">Script ID</th>
                              <th className="py-3 px-4 font-medium text-right">Size</th>
                              <th className="py-3 px-4 font-medium">Auth</th>
                              <th className="py-3 px-4 font-medium text-right">Loads / 403s</th>
                              <th className="py-3 px-5 font-medium text-right">Actions</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#252E42] text-sm">
                            {filteredScripts.map((script) => (
                              <tr key={script.id} className="hover:bg-[#171D2B]/60 transition-colors">
                                <td className="py-3.5 px-5 max-w-xs">
                                  <p className="font-medium text-slate-100 truncate">{script.name}</p>
                                  <p className="text-xs text-slate-400 truncate mt-0.5">
                                    {script.description || 'No description'}
                                  </p>
                                </td>
                                <td className="py-3.5 px-4 font-mono text-xs text-sky-400 whitespace-nowrap">
                                  {script.id}
                                </td>
                                <td className="py-3.5 px-4 font-mono tabular-nums text-xs text-slate-300 text-right whitespace-nowrap">
                                  {formatBytes(script.sizeBytes)}
                                </td>
                                <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                                  <button
                                    type="button"
                                    onClick={async () => {
                                      const updated = await toggleScriptAuth(
                                        token,
                                        script.id,
                                        !script.requireAuth
                                      );
                                      setScripts((prev) =>
                                        prev.map((item) => (item.id === updated.id ? updated : item))
                                      );
                                    }}
                                    className="font-medium text-slate-200 hover:text-sky-400"
                                  >
                                    {script.requireAuth ? 'Key Required' : 'Public'}
                                  </button>
                                </td>
                                <td className="py-3.5 px-4 font-mono tabular-nums text-xs text-slate-300 text-right whitespace-nowrap">
                                  {script.execCount} / {script.blockedCount}
                                </td>
                                <td className="py-3.5 px-5 text-right whitespace-nowrap">
                                  <div className="inline-flex items-center gap-2">
                                    <button
                                      type="button"
                                      onClick={() => handleCopyLoadstring(script)}
                                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-md hover:border-slate-500"
                                    >
                                      {copiedScriptId === script.id ? (
                                        <>
                                          <Check className="w-3.5 h-3.5 text-emerald-400" /> Copied
                                        </>
                                      ) : (
                                        <>
                                          <Copy className="w-3.5 h-3.5" /> Loadstring
                                        </>
                                      )}
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setSelectedScriptId(script.id);
                                        switchView('inspector');
                                      }}
                                      className="px-2.5 py-1.5 text-xs font-medium text-sky-400 bg-[#171D2B] border border-[#252E42] rounded-md hover:border-sky-400/50"
                                    >
                                      Inspect
                                    </button>
                                    <a
                                      href={`/loader/V1/public/${script.id}.lua`}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      title="Open 403 endpoint"
                                      className="p-1.5 text-slate-400 hover:text-slate-100 rounded hover:bg-[#171D2B]"
                                    >
                                      <ExternalLink className="w-4 h-4" />
                                    </a>
                                    <button
                                      type="button"
                                      onClick={async () => {
                                        await deleteScript(token, script.id);
                                        setScripts((prev) =>
                                          prev.filter((item) => item.id !== script.id)
                                        );
                                      }}
                                      aria-label="Delete script"
                                      className="p-1.5 text-slate-400 hover:text-red-400 rounded hover:bg-[#171D2B]"
                                    >
                                      <Trash2 className="w-4 h-4" />
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {activeView === 'inspector' && (
                <ProtectionInspector
                  token={token}
                  scripts={scripts}
                  keys={keys}
                  selectedScriptId={selectedScriptId}
                  onSelectScript={(id) => setSelectedScriptId(id)}
                  onGoCreate={() => switchView('create')}
                />
              )}

              {activeView === 'keys' && (
                <KeysManagerPanel
                  token={token}
                  scripts={scripts}
                  keys={keys}
                  onKeysChanged={() => loadWorkspaceData(token)}
                />
              )}

              {activeView === 'logs' && (
                <div className="bg-[#121722] border border-[#252E42] rounded-xl overflow-hidden">
                  <div className="px-6 py-4 border-b border-[#252E42] flex items-center justify-between">
                    <div>
                      <h2 className="text-lg font-semibold text-slate-100">Access Audit Log</h2>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Recorded requests across 403 browser traps, Layer 2 bootstraps, and Layer 3
                        script deliveries.
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => loadWorkspaceData(token)}
                      className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500"
                    >
                      Refresh
                    </button>
                  </div>

                  {logs.length === 0 ? (
                    <div className="p-10 text-center space-y-2">
                      <ShieldAlert className="w-7 h-7 text-slate-500 mx-auto" />
                      <p className="text-sm font-medium text-slate-200">No access events yet</p>
                      <p className="text-xs text-slate-400">
                        Open a script endpoint or run the Layer Inspector to record protection
                        events.
                      </p>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-[#252E42] text-xs text-slate-400">
                            <th className="py-3 px-6 font-medium">Timestamp</th>
                            <th className="py-3 px-4 font-medium">Script ID</th>
                            <th className="py-3 px-4 font-medium">Layer</th>
                            <th className="py-3 px-4 font-medium">Client</th>
                            <th className="py-3 px-6 font-medium">Outcome</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#252E42] text-xs">
                          {logs.map((entry) => (
                            <tr key={entry.id} className="hover:bg-[#171D2B]/50">
                              <td className="py-3 px-6 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                                {new Date(entry.timestamp).toLocaleString()}
                              </td>
                              <td className="py-3 px-4 font-mono text-sky-400 whitespace-nowrap">
                                {entry.scriptId}
                              </td>
                              <td className="py-3 px-4 font-mono whitespace-nowrap">
                                <span
                                  className={
                                    entry.layer === 'layer3_wrapper'
                                      ? 'text-emerald-400'
                                      : entry.layer === 'layer2_bootstrap'
                                        ? 'text-amber-400'
                                        : 'text-red-400'
                                  }
                                >
                                  {entry.layer}
                                </span>
                              </td>
                              <td className="py-3 px-4 text-slate-300 max-w-[200px] truncate">
                                {entry.clientType}
                              </td>
                              <td className="py-3 px-6 text-slate-200">{entry.outcome}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {activeView === 'profile' && (
                <ProfilePanel
                  token={token}
                  profile={profile}
                  initialNotice={authNotice}
                  onProfileUpdated={(updated, newToken) => {
                    setProfile(updated);
                    if (newToken) {
                      setToken(newToken);
                    }
                    setAuthNotice(null);
                  }}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <WorkspaceErrorBoundary>
      <WorkspaceApp />
    </WorkspaceErrorBoundary>
  );
}
