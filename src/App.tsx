import { onAuthStateChanged } from 'firebase/auth';
import {
  Check,
  Code2,
  Copy,
  FilePlus2,
  KeyRound,
  Layers,
  Lock,
  LogOut,
  Menu,
  Scale,
  ScrollText,
  Search,
  Shield,
  ShieldAlert,
  Trash2,
  Unlock,
  User,
  X,
} from 'lucide-react';
import { Component, useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import {
  clearPersistedAuthSession,
  deleteScript,
  exchangeFirebaseIdToken,
  fetchAccessLogs,
  fetchKeys,
  fetchProfile,
  fetchScripts,
  formatBytes,
  loadPersistedAuthSession,
  restoreWorkspaceRecords,
  toggleScriptAuth,
  type AuthSessionResponse,
} from './api';
import { AuthScreen } from './components/AuthScreen';
import { CreateLoadstringPanel } from './components/CreateLoadstringPanel';
import { KeysManagerPanel } from './components/KeysManagerPanel';
import { LegalAndInfoPage, type LegalSection } from './components/LegalAndInfoPage';
import { ObfuscatorPanel } from './components/ObfuscatorPanel';
import { ProfilePanel } from './components/ProfilePanel';
import { ProtectionInspector } from './components/ProtectionInspector';
import {
  auth,
  deleteScriptFromFirestore,
  ensureAuthPersistence,
  loadUserAuthKeysFromFirestore,
  loadUserScriptsFromFirestore,
  saveAuthKeyToFirestore,
  saveScriptToFirestore,
  signOutFirebase,
  syncFirebaseProfileToFirestoreSafe,
  updateScriptAuthInFirestore,
} from './firebase';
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

function detectInitialLegalSection(): LegalSection | null {
  if (typeof window === 'undefined') return null;
  const raw = `${window.location.pathname}${window.location.hash}`.toLowerCase();
  if (raw.includes('how-to-use') || raw.includes('guide')) return 'how-to-use';
  if (raw.includes('how-it-works') || raw.includes('purpose')) return 'how-it-works';
  if (raw.includes('terms')) return 'terms';
  if (raw.includes('privacy')) return 'privacy';
  if (raw.includes('faq')) return 'faq';
  return null;
}

function WorkspaceApp() {
  const initialLegal = detectInitialLegalSection();
  const initialPersistedSession = loadPersistedAuthSession();
  const [token, setToken] = useState<string | null>(initialPersistedSession?.token ?? null);
  const [profile, setProfile] = useState<UserProfile | null>(
    initialPersistedSession?.profile ?? null
  );
  const [authChecking, setAuthChecking] = useState(!initialPersistedSession);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [activeView, setActiveView] = useState<ActiveView>(initialLegal ? 'legal' : 'create');
  const [legalSection, setLegalSection] = useState<LegalSection>(initialLegal || 'how-it-works');
  const [guestLegalSection, setGuestLegalSection] = useState<LegalSection | null>(initialLegal);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [scripts, setScripts] = useState<ScriptItem[]>([]);
  const [keys, setKeys] = useState<AuthKeyItem[]>([]);
  const [logs, setLogs] = useState<AccessLogItem[]>([]);
  const [loadingData, setLoadingData] = useState(false);
  const [workspaceReady, setWorkspaceReady] = useState(false);

  const [selectedScriptId, setSelectedScriptId] = useState<string | null>(null);
  const [lastGeneratedScript, setLastGeneratedScript] = useState<ScriptItem | null>(null);
  const [prefilledLuaCode, setPrefilledLuaCode] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedScriptId, setCopiedScriptId] = useState<string | null>(null);

  const activeUidRef = useRef<string | null>(initialPersistedSession?.profile.uid ?? null);
  const authFlowActiveRef = useRef(false);
  const initialSessionLoadedRef = useRef(false);
  const inFlightExchangeUidRef = useRef<string | null>(null);

  const handleAuthBusyChange = useCallback((busy: boolean) => {
    authFlowActiveRef.current = busy;
  }, []);

  const updateLastGeneratedScript = useCallback(
    (script: ScriptItem | null) => {
      setLastGeneratedScript(script);
      const uid = activeUidRef.current;
      if (!uid || typeof window === 'undefined') return;
      try {
        const storageKey = `ks_last_generated_${uid}`;
        if (script) {
          window.localStorage.setItem(storageKey, JSON.stringify(script));
        } else {
          window.localStorage.removeItem(storageKey);
        }
      } catch {
        // Ignore storage errors
      }
    },
    []
  );

  const loadWorkspaceData = useCallback(async (authToken: string) => {
    setLoadingData(true);
    setSessionError(null);
    let activeToken = authToken;
    try {
      const fetchAll = async (tok: string) =>
        Promise.all([fetchScripts(tok), fetchKeys(tok), fetchAccessLogs(tok)]);

      let sList: ScriptItem[];
      let kList: AuthKeyItem[];
      let lList: AccessLogItem[];
      try {
        [sList, kList, lList] = await fetchAll(activeToken);
      } catch (firstErr) {
        const msg = firstErr instanceof Error ? firstErr.message : '';
        if (
          auth.currentUser &&
          (msg.includes('Authentication required') || msg.includes('401'))
        ) {
          const freshIdToken = await auth.currentUser.getIdToken(true);
          const refreshed = await exchangeFirebaseIdToken(freshIdToken);
          activeToken = refreshed.token;
          setToken(refreshed.token);
          setProfile(refreshed.profile);
          [sList, kList, lList] = await fetchAll(activeToken);
        } else {
          throw firstErr;
        }
      }

      if (auth.currentUser) {
        try {
          const [fbScripts, fbKeys] = await Promise.all([
            loadUserScriptsFromFirestore(),
            loadUserAuthKeysFromFirestore(),
          ]);

          const serverScriptIds = new Set(sList.map((s) => s.id));
          const serverKeyIds = new Set(kList.map((k) => k.id));

          const scriptsToRestore = fbScripts
            .filter(
              (fsItem) =>
                !serverScriptIds.has(fsItem.id) &&
                fsItem.hasInlineSource &&
                fsItem.sourceCode.length > 0
            )
            .map((fsItem) => ({
              id: fsItem.id,
              name: fsItem.name,
              description: fsItem.description,
              requireAuth: fsItem.requireAuth,
              obfuscatorEngine:
                fsItem.obfuscatorEngine === 'catph' ||
                fsItem.obfuscatorEngine === 'mercury' ||
                fsItem.obfuscatorEngine === 'oxyfuscator' ||
                fsItem.obfuscatorEngine === 'cirus' ||
                fsItem.obfuscatorEngine === 'boronide' ||
                fsItem.obfuscatorEngine === 'ironbrew'
                  ? fsItem.obfuscatorEngine
                  : ('azt' as const),
              enableAntiEnvlog: fsItem.enableAntiEnvlog !== false,
              sizeBytes: fsItem.sizeBytes,
              sourceType: fsItem.sourceType,
              originalFilename: fsItem.originalFilename || null,
              sha256: fsItem.sha256,
              createdAt: fsItem.createdAtIso,
              updatedAt: fsItem.updatedAtIso,
              sourceCode: fsItem.sourceCode,
            }));

          const keysToRestore = fbKeys
            .filter((fkItem) => !serverKeyIds.has(fkItem.id))
            .map((fkItem) => ({
              id: fkItem.id,
              key: fkItem.key,
              label: fkItem.label,
              scriptId: fkItem.scriptId,
              hwid: fkItem.hwid || null,
              active: fkItem.active,
              expiresAt: fkItem.expiresAt || null,
              createdAt: fkItem.createdAtIso,
              lastUsedAt: fkItem.lastUsedAtIso || null,
              uses: fkItem.uses,
            }));

          if (scriptsToRestore.length > 0 || keysToRestore.length > 0) {
            const restored = await restoreWorkspaceRecords(activeToken, {
              scripts: scriptsToRestore,
              keys: keysToRestore,
            });
            sList = restored.scripts;
            kList = restored.keys;
          }

          const fbKeyIds = new Set(fbKeys.map((k) => k.id));
          for (const srvKey of kList) {
            if (!fbKeyIds.has(srvKey.id)) {
              await saveAuthKeyToFirestore(srvKey).catch(() => {});
            }
          }
        } catch (syncErr) {
          console.warn('Firestore workspace sync skipped:', syncErr);
        }
      }

      setScripts(sList);
      setKeys(kList);
      setLogs(lList);
      setSelectedScriptId((prev) => prev || sList[0]?.id || null);
      setLastGeneratedScript((prev) => {
        if (!prev) return null;
        return sList.find((s) => s.id === prev.id) || null;
      });
      setWorkspaceReady(true);
    } catch (err) {
      setSessionError(err instanceof Error ? err.message : 'Failed to load workspace data');
    } finally {
      setLoadingData(false);
    }
  }, []);

  const handleAuthenticated = useCallback(
    (session: AuthSessionResponse, notice?: string | null) => {
      activeUidRef.current = session.profile.uid;
      if (typeof window !== 'undefined') {
        try {
          const cached = window.localStorage.getItem(`ks_last_generated_${session.profile.uid}`);
          if (cached) {
            setLastGeneratedScript(JSON.parse(cached) as ScriptItem);
          }
        } catch {
          // Ignore invalid cache
        }
      }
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
    inFlightExchangeUidRef.current = null;
    clearPersistedAuthSession();
    await signOutFirebase().catch(() => {});
    setToken(null);
    setProfile(null);
    setAuthNotice(null);
    setScripts([]);
    setKeys([]);
    setLogs([]);
    setSelectedScriptId(null);
    setLastGeneratedScript(null);
    setWorkspaceReady(false);
    setActiveView('create');
  }, []);

  useEffect(() => {
    if (initialSessionLoadedRef.current) return;
    initialSessionLoadedRef.current = true;
    const saved = loadPersistedAuthSession();
    if (!saved) return;

    void (async () => {
      try {
        const freshProfile = await fetchProfile(saved.token);
        setProfile(freshProfile);
        loadWorkspaceData(saved.token);
      } catch (err) {
        const msg = err instanceof Error ? err.message : '';
        if (msg.includes('Authentication required') || msg.includes('401')) {
          clearPersistedAuthSession();
          activeUidRef.current = null;
          setToken(null);
          setProfile(null);
        } else {
          loadWorkspaceData(saved.token);
        }
      }
    })();
  }, [loadWorkspaceData]);

  useEffect(() => {
    void ensureAuthPersistence();
    const unsubscribe = onAuthStateChanged(auth, async (fbUser) => {
      if (!fbUser) {
        setAuthChecking(false);
        return;
      }
      if (
        authFlowActiveRef.current ||
        activeUidRef.current === fbUser.uid ||
        inFlightExchangeUidRef.current === fbUser.uid
      ) {
        setAuthChecking(false);
        return;
      }
      inFlightExchangeUidRef.current = fbUser.uid;
      try {
        let session: AuthSessionResponse;
        try {
          const idToken = await fbUser.getIdToken();
          session = await exchangeFirebaseIdToken(idToken);
        } catch {
          const refreshedIdToken = await fbUser.getIdToken(true);
          session = await exchangeFirebaseIdToken(refreshedIdToken);
        }
        void syncFirebaseProfileToFirestoreSafe(fbUser, session.profile.hasProfilePassword);
        handleAuthenticated(session);
      } catch {
        setAuthChecking(false);
      } finally {
        if (inFlightExchangeUidRef.current === fbUser.uid) {
          inFlightExchangeUidRef.current = null;
        }
      }
    });
    return () => unsubscribe();
  }, [handleAuthenticated]);

  function switchView(view: ActiveView) {
    setActiveView(view);
    setMobileMenuOpen(false);
    if (token && (view === 'logs' || view === 'vault' || view === 'inspector')) {
      loadWorkspaceData(token);
    }
  }

  function openLegalSection(section: LegalSection) {
    setLegalSection(section);
    switchView('legal');
  }

  function handleCopyLoadstring(script: ScriptItem) {
    if (!navigator.clipboard) return;
    const matchingKey = keys.find(
      (k) => k.active && (k.scriptId === 'ALL' || k.scriptId === script.id)
    )?.key;
    const snippet =
      script.requireAuth && matchingKey
        ? `script_key = "${matchingKey}"\nloadstring(game:HttpGet("${script.endpointUrl}?key=" .. tostring(script_key)))()`
        : script.loadstring;
    navigator.clipboard.writeText(snippet).then(() => {
      setCopiedScriptId(script.id);
      setTimeout(() => setCopiedScriptId(null), 1500);
    });
  }

  const filteredScripts = scripts.filter((s) => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      s.name.toLowerCase().includes(q) ||
      s.id.toLowerCase().includes(q) ||
      s.description.toLowerCase().includes(q)
    );
  });

  const totalProtectedExecutions = scripts.reduce((acc, s) => acc + s.execCount, 0);
  const totalBlockedTraps = scripts.reduce((acc, s) => acc + s.blockedCount, 0);

  const viewTitleMap: Record<ActiveView, string> = {
    create: 'Create Loadstring',
    obfuscator: 'Lua Obfuscator',
    vault: 'Script Vault',
    inspector: 'Protection Inspector',
    keys: 'Lua Auth Keys',
    logs: 'Access Audit Log',
    profile: 'Account Profile',
    legal: 'Guide, Terms & Privacy',
  };

  const navItems: Array<{ id: ActiveView; label: string; icon: typeof FilePlus2 }> = [
    { id: 'create', label: 'Create Loadstring', icon: FilePlus2 },
    { id: 'obfuscator', label: 'Obfuscator', icon: Shield },
    { id: 'vault', label: 'Script Vault', icon: Code2 },
    { id: 'inspector', label: 'Protection Layers', icon: Layers },
    { id: 'keys', label: 'Auth Keys', icon: KeyRound },
    { id: 'logs', label: 'Access Logs', icon: ScrollText },
    { id: 'profile', label: 'Profile & Password', icon: User },
    { id: 'legal', label: 'Guide, Terms & Privacy', icon: Scale },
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
    if (guestLegalSection) {
      return (
        <div className="min-h-screen bg-[#0B0E14] text-slate-100 py-8 px-4 sm:px-6">
          <div className="max-w-[980px] mx-auto">
            <LegalAndInfoPage
              initialSection={guestLegalSection}
              backLabel="Back to Sign In"
              onBack={() => setGuestLegalSection(null)}
            />
          </div>
        </div>
      );
    }
    return (
      <AuthScreen
        onAuthenticated={handleAuthenticated}
        onAuthBusyChange={handleAuthBusyChange}
        onOpenLegal={(section) => setGuestLegalSection(section)}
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
              <span className="font-mono tabular-nums text-amber-400">{totalBlockedTraps}</span>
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

          {!token || (loadingData && !workspaceReady) ? (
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
                  generated={lastGeneratedScript}
                  onGeneratedChange={updateLastGeneratedScript}
                  initialCode={prefilledLuaCode}
                  onConsumeInitialCode={() => setPrefilledLuaCode(null)}
                  onCreated={(created, sourceText) => {
                    setScripts((prev) => [created, ...prev.filter((s) => s.id !== created.id)]);
                    setSelectedScriptId(created.id);
                    updateLastGeneratedScript(created);
                    saveScriptToFirestore(created, sourceText).catch((err) => {
                      console.warn('Firestore script backup skipped:', err);
                    });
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
                  {/* Single Top Summary Strip */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    <div className="bg-[#121722] border border-[#252E42] rounded-xl p-5">
                      <span className="text-xs text-slate-400">Hosted Endpoints</span>
                      <p className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                        {scripts.length}
                      </p>
                    </div>
                    <div className="bg-[#121722] border border-[#252E42] rounded-xl p-5">
                      <span className="text-xs text-slate-400">Authenticated Runs</span>
                      <p className="text-2xl font-bold font-mono tabular-nums text-emerald-400 mt-1">
                        {totalProtectedExecutions}
                      </p>
                    </div>
                    <div className="bg-[#121722] border border-[#252E42] rounded-xl p-5">
                      <span className="text-xs text-slate-400">403 Browser Traps</span>
                      <p className="text-2xl font-bold font-mono tabular-nums text-amber-400 mt-1">
                        {totalBlockedTraps}
                      </p>
                    </div>
                  </div>

                  {/* Script List Card */}
                  <div className="bg-[#121722] border border-[#252E42] rounded-xl overflow-hidden">
                    <div className="p-5 border-b border-[#252E42] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div>
                        <h2 className="text-lg font-semibold text-slate-100">Script Vault</h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Manage hosted Lua endpoints, copy executor loadstrings, or inspect protection layers.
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
                            ? 'No hosted scripts yet'
                            : 'No scripts match your search'}
                        </p>
                        {scripts.length === 0 && (
                          <button
                            type="button"
                            onClick={() => switchView('create')}
                            className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 rounded-lg hover:bg-sky-300"
                          >
                            Create Your First Loadstring
                          </button>
                        )}
                      </div>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse">
                          <thead>
                            <tr className="border-b border-[#252E42] text-xs text-slate-400">
                              <th className="py-3 px-6 font-medium">Script</th>
                              <th className="py-3 px-4 font-medium">Script ID</th>
                              <th className="py-3 px-4 font-medium">Size</th>
                              <th className="py-3 px-4 font-medium">Auth Mode</th>
                              <th className="py-3 px-4 font-medium text-right">Runs</th>
                              <th className="py-3 px-6 font-medium text-right">Actions</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#252E42] text-sm">
                            {filteredScripts.map((script) => (
                              <tr
                                key={script.id}
                                className="hover:bg-[#171D2B]/60 transition-colors"
                              >
                                <td className="py-3.5 px-6">
                                  <p className="font-medium text-slate-100">{script.name}</p>
                                  {script.description && (
                                    <p className="text-xs text-slate-400 line-clamp-1 max-w-xs mt-0.5">
                                      {script.description}
                                    </p>
                                  )}
                                </td>
                                <td className="py-3.5 px-4 font-mono text-xs text-sky-400">
                                  {script.id}
                                </td>
                                <td className="py-3.5 px-4 font-mono tabular-nums text-xs text-slate-300">
                                  {formatBytes(script.sizeBytes)}
                                </td>
                                <td className="py-3.5 px-4">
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
                                      if (lastGeneratedScript?.id === updated.id) {
                                        updateLastGeneratedScript(updated);
                                      }
                                      updateScriptAuthInFirestore(
                                        updated.id,
                                        updated.requireAuth,
                                        updated.updatedAt
                                      ).catch(() => {});
                                    }}
                                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-200 hover:text-sky-400 whitespace-nowrap"
                                  >
                                    {script.requireAuth ? (
                                      <>
                                        <Lock className="w-3.5 h-3.5 text-sky-400" /> Auth Key
                                      </>
                                    ) : (
                                      <>
                                        <Unlock className="w-3.5 h-3.5 text-slate-400" /> Public
                                      </>
                                    )}
                                  </button>
                                </td>
                                <td className="py-3.5 px-4 font-mono tabular-nums text-xs text-slate-300 text-right">
                                  {script.execCount}
                                </td>
                                <td className="py-3.5 px-6 text-right whitespace-nowrap">
                                  <div className="inline-flex items-center gap-2">
                                    <button
                                      type="button"
                                      onClick={() => handleCopyLoadstring(script)}
                                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-100 bg-[#171D2B] border border-[#252E42] rounded hover:border-slate-500"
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
                                      className="px-2.5 py-1.5 text-xs font-medium text-sky-400 bg-[#171D2B] border border-[#252E42] rounded hover:border-sky-400/50"
                                    >
                                      Inspect
                                    </button>
                                    <button
                                      type="button"
                                      onClick={async () => {
                                        await deleteScript(token, script.id);
                                        setScripts((prev) =>
                                          prev.filter((item) => item.id !== script.id)
                                        );
                                        if (selectedScriptId === script.id) {
                                          setSelectedScriptId(null);
                                        }
                                        if (lastGeneratedScript?.id === script.id) {
                                          updateLastGeneratedScript(null);
                                        }
                                        deleteScriptFromFirestore(script.id).catch(() => {});
                                      }}
                                      aria-label={`Delete ${script.name}`}
                                      className="p-1.5 text-slate-400 hover:text-red-400 rounded hover:bg-[#171D2B]"
                                    >
                                      <Trash2 className="w-3.5 h-3.5" />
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
                        Real-time record of 403 endpoint traps, key checks, and full obfuscated script deliveries.
                      </p>
                    </div>
                    <span className="text-xs font-mono tabular-nums text-slate-400">
                      {logs.length} events
                    </span>
                  </div>

                  {logs.length === 0 ? (
                    <div className="p-10 text-center space-y-2">
                      <ShieldAlert className="w-7 h-7 text-slate-500 mx-auto" />
                      <p className="text-sm font-medium text-slate-200">No access events yet</p>
                      <p className="text-xs text-slate-400">
                        Open any generated public endpoint in a browser or execute it in Roblox to populate the log.
                      </p>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-[#252E42] text-xs text-slate-400">
                            <th className="py-3 px-6 font-medium">Time</th>
                            <th className="py-3 px-4 font-medium">Script ID</th>
                            <th className="py-3 px-4 font-medium">Layer</th>
                            <th className="py-3 px-4 font-medium">Client</th>
                            <th className="py-3 px-6 font-medium">Outcome</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#252E42] text-xs">
                          {logs.map((log) => (
                            <tr key={log.id} className="hover:bg-[#171D2B]/60">
                              <td className="py-3 px-6 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                                {new Date(log.timestamp).toLocaleTimeString()}
                              </td>
                              <td className="py-3 px-4 font-mono text-sky-400 whitespace-nowrap">
                                {log.scriptId}
                              </td>
                              <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap">
                                {log.layer === 'layer1_403'
                                  ? '403 Endpoint'
                                  : log.layer === 'protected_payload'
                                    ? 'Full Obfuscated Script'
                                    : log.layer === 'auth_denied'
                                      ? 'Auth Denied'
                                      : log.layer === 'layer2_bootstrap'
                                        ? 'Legacy Bootstrap'
                                        : log.layer === 'layer3_wrapper'
                                          ? 'Legacy Wrapper'
                                          : log.layer}
                              </td>
                              <td className="py-3 px-4 text-slate-400 max-w-[200px] truncate">
                                {log.clientType}
                              </td>
                              <td className="py-3 px-6 text-slate-200">{log.outcome}</td>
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

              {activeView === 'legal' && (
                <LegalAndInfoPage
                  initialSection={legalSection}
                  backLabel="Back to Workspace"
                  onBack={() => switchView('create')}
                />
              )}
            </>
          )}
        </main>

        <footer className="border-t border-[#252E42] bg-[#0F131C] px-4 sm:px-8 py-4">
          <div className="max-w-[1320px] mx-auto flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500">
            <span>Keystone Lua · Global Protected Script Delivery</span>
            <nav aria-label="Workspace Legal Links" className="flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={() => openLegalSection('how-it-works')}
                className="hover:text-sky-400 transition-colors"
              >
                How It Works
              </button>
              <button
                type="button"
                onClick={() => openLegalSection('how-to-use')}
                className="hover:text-sky-400 transition-colors"
              >
                How to Use
              </button>
              <button
                type="button"
                onClick={() => openLegalSection('terms')}
                className="hover:text-sky-400 transition-colors"
              >
                Terms of Service
              </button>
              <button
                type="button"
                onClick={() => openLegalSection('privacy')}
                className="hover:text-sky-400 transition-colors"
              >
                Privacy Policy
              </button>
              <button
                type="button"
                onClick={() => openLegalSection('faq')}
                className="hover:text-sky-400 transition-colors"
              >
                Security &amp; FAQ
              </button>
            </nav>
          </div>
        </footer>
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
