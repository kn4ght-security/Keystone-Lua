import { AlertCircle, CheckCircle2, KeyRound, Lock, Mail, ShieldCheck } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import {
  exchangeFirebaseIdToken,
  loginWithPassword,
  registerWithPassword,
  type AuthSessionResponse,
} from '../api';
import {
  firebaseSignInEmail,
  firebaseSignUpEmail,
  signInWithGooglePopup,
  syncFirebaseProfileToFirestoreSafe,
} from '../firebase';

import type { LegalSection } from './LegalAndInfoPage';

interface AuthScreenProps {
  onAuthenticated: (session: AuthSessionResponse, notice?: string | null) => void;
  onAuthBusyChange?: (busy: boolean) => void;
  onOpenLegal?: (section: LegalSection) => void;
}

function formatAuthError(err: unknown, fallback: string): string {
  const code = (err as { code?: string })?.code || '';
  const host = typeof window !== 'undefined' ? window.location.hostname : 'this domain';

  switch (code) {
    case 'auth/popup-closed-by-user':
      return 'Google sign-in popup was closed before finishing.';
    case 'auth/cancelled-popup-request':
      return 'Sign-in popup request was superseded. Please click Continue with Google once.';
    case 'auth/popup-blocked':
      return 'Your browser blocked the Google sign-in popup. Allow popups for this site and try again.';
    case 'auth/unauthorized-domain':
      return `Google sign-in requires "${host}" to be listed under Firebase Console -> Authentication -> Settings -> Authorized domains.`;
    case 'auth/operation-not-allowed':
      return 'Google sign-in is not enabled in Firebase Authentication yet. Enable Google under Sign-in method in Firebase Console.';
    case 'auth/network-request-failed':
      return 'Network error while contacting Google authentication. Check your connection and try again.';
    case 'auth/account-exists-with-different-credential':
      return 'An account already exists with this email using a different sign-in method.';
    case 'auth/internal-error':
      return 'Google sign-in encountered a temporary authentication error. Please try again.';
    default:
      break;
  }

  if (err instanceof Error) {
    try {
      const parsed = JSON.parse(err.message) as { error?: string; path?: string };
      if (parsed && parsed.error) {
        return `Profile sync failed: ${parsed.error}`;
      }
    } catch {
      // Plain error message
    }
    return err.message || fallback;
  }

  return fallback;
}

export function AuthScreen({ onAuthenticated, onAuthBusyChange, onOpenLegal }: AuthScreenProps) {
  const [mode, setMode] = useState<'signin' | 'signup'>('signin');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busyProvider, setBusyProvider] = useState<'google' | 'password' | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleGoogleLogin() {
    setErrorMsg(null);
    setBusyProvider('google');
    onAuthBusyChange?.(true);
    try {
      const user = await signInWithGooglePopup();
      const idToken = await user.getIdToken();
      const session = await exchangeFirebaseIdToken(idToken);
      void syncFirebaseProfileToFirestoreSafe(user, session.profile.hasProfilePassword);
      onAuthenticated(session);
    } catch (err) {
      setErrorMsg(formatAuthError(err, 'Google sign-in failed.'));
    } finally {
      onAuthBusyChange?.(false);
      setBusyProvider(null);
    }
  }

  async function handlePasswordSubmit(e: FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    const trimmedEmail = email.trim().toLowerCase();

    if (!trimmedEmail || !password) {
      setErrorMsg('Please enter your email address and password.');
      return;
    }

    setBusyProvider('password');
    onAuthBusyChange?.(true);
    try {
      if (mode === 'signup') {
        if (!displayName.trim()) {
          throw new Error('Display name is required.');
        }
        if (password.length < 8) {
          throw new Error('Password must be at least 8 characters.');
        }

        try {
          const { user, verificationSent } = await firebaseSignUpEmail(
            displayName.trim(),
            trimmedEmail,
            password
          );
          const idToken = await user.getIdToken(true);
          const session = await exchangeFirebaseIdToken(idToken);
          void syncFirebaseProfileToFirestoreSafe(user, true, displayName.trim());
          onAuthenticated(
            session,
            verificationSent
              ? `Verification email sent to ${trimmedEmail}. Check your inbox and click Refresh Status in your Profile.`
              : null
          );
          return;
        } catch (fbErr) {
          const code = (fbErr as { code?: string })?.code || '';
          if (code !== 'auth/operation-not-allowed') {
            throw fbErr;
          }
          // Fallback to server scrypt password account if Email/Password isn't toggled in Firebase Console
          const session = await registerWithPassword(displayName.trim(), trimmedEmail, password);
          onAuthenticated(
            session,
            'Account created with server password storage. Enable Email/Password in Firebase Console to send email verification links.'
          );
          return;
        }
      }

      // Sign-in mode: try Firebase Email/Password first, then fall back to server profile password
      try {
        const user = await firebaseSignInEmail(trimmedEmail, password);
        const idToken = await user.getIdToken();
        const session = await exchangeFirebaseIdToken(idToken);
        void syncFirebaseProfileToFirestoreSafe(user, session.profile.hasProfilePassword);
        onAuthenticated(session);
        return;
      } catch (fbErr) {
        const code = (fbErr as { code?: string })?.code || '';
        const shouldTryServerPassword =
          code === 'auth/operation-not-allowed' ||
          code === 'auth/user-not-found' ||
          code === 'auth/invalid-credential' ||
          code === 'auth/invalid-login-credentials' ||
          code === 'auth/wrong-password';

        if (!shouldTryServerPassword) {
          throw fbErr;
        }
        const session = await loginWithPassword(trimmedEmail, password);
        onAuthenticated(session);
      }
    } catch (err) {
      setErrorMsg(formatAuthError(err, 'Authentication failed.'));
    } finally {
      onAuthBusyChange?.(false);
      setBusyProvider(null);
    }
  }

  return (
    <div className="min-h-screen bg-[#0B0E14] text-slate-100 flex flex-col justify-center px-4 py-10">
      <div className="w-full max-w-[920px] mx-auto grid grid-cols-1 lg:grid-cols-12 bg-[#121722] border border-[#252E42] rounded-xl overflow-hidden">
        {/* Left Context Column */}
        <div className="lg:col-span-5 p-8 bg-[#0F131C] border-b lg:border-b-0 lg:border-r border-[#252E42] flex flex-col justify-between gap-8">
          <div className="space-y-4">
            <div className="flex items-center gap-2.5 text-sky-400">
              <ShieldCheck className="w-5 h-5 shrink-0" />
              <span className="font-display text-lg font-bold tracking-tight text-slate-100">
                Keystone Lua
              </span>
            </div>

            <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-100 leading-tight">
              Sign in to your Lua protection vault
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Host scripts up to 40 MB with Catph CustomVM and AZT Obfuscator, direct 403 Endpoint
              protection, global Brotli &amp; Gzip delivery, and hardware-bound <code className="font-mono text-slate-300">script_key</code> licensing.
            </p>
          </div>

          <div className="space-y-3 pt-6 border-t border-[#252E42] text-xs text-slate-400">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>Protected Link = 403 Endpoint = Full Obfuscated Script with zero extra hops</span>
            </div>
            <div className="flex items-start gap-2.5">
              <KeyRound className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
              <span>Set a dedicated profile password inside your account settings anytime</span>
            </div>
            <div className="flex items-start gap-2.5">
              <Mail className="w-4 h-4 text-slate-300 shrink-0 mt-0.5" />
              <span>Instant Google sign-in and verified email/password session recovery</span>
            </div>
          </div>
        </div>

        {/* Right Auth Actions Column */}
        <div className="lg:col-span-7 p-8 space-y-6">
          <div className="space-y-3">
            <button
              type="button"
              disabled={busyProvider !== null}
              onClick={handleGoogleLogin}
              className="w-full flex items-center justify-between gap-3 px-4 py-3 rounded-lg bg-slate-100 hover:bg-white text-slate-950 font-semibold text-sm transition-colors disabled:opacity-60"
            >
              <span className="flex items-center gap-3 min-w-0">
                <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                  <path
                    fill="#4285F4"
                    d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
                  />
                  <path
                    fill="#34A853"
                    d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
                  />
                  <path
                    fill="#FBBC05"
                    d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
                  />
                  <path
                    fill="#EA4335"
                    d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
                  />
                </svg>
                <span className="truncate">
                  {busyProvider === 'google' ? 'Connecting to Google...' : 'Continue with Google'}
                </span>
              </span>
              <span className="text-xs font-medium text-slate-600 whitespace-nowrap shrink-0">
                Recommended
              </span>
            </button>
          </div>

          <div className="relative flex items-center py-1">
            <div className="flex-grow border-t border-[#252E42]" />
            <span className="px-3 text-xs text-slate-500">or use email and password</span>
            <div className="flex-grow border-t border-[#252E42]" />
          </div>

          <div className="flex border border-[#252E42] rounded-lg p-1 bg-[#0B0E14]">
            <button
              type="button"
              onClick={() => {
                setMode('signin');
                setErrorMsg(null);
              }}
              className={`flex-1 py-2 text-xs font-semibold rounded-md transition-colors ${
                mode === 'signin'
                  ? 'bg-[#171D2B] text-sky-400'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('signup');
                setErrorMsg(null);
              }}
              className={`flex-1 py-2 text-xs font-semibold rounded-md transition-colors ${
                mode === 'signup'
                  ? 'bg-[#171D2B] text-sky-400'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handlePasswordSubmit} className="space-y-4">
            {mode === 'signup' && (
              <div>
                <label
                  htmlFor="auth-display-name"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Display Name
                </label>
                <input
                  id="auth-display-name"
                  type="text"
                  required
                  maxLength={80}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Creator handle or name"
                  className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
                />
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-xs font-medium text-slate-300 mb-1.5">
                Email Address
              </label>
              <input
                id="auth-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
              />
            </div>

            <div>
              <label
                htmlFor="auth-password"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="auth-password"
                  type="password"
                  required
                  minLength={mode === 'signup' ? 8 : 1}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === 'signup' ? 'Minimum 8 characters' : 'Enter your password'}
                  className="w-full pl-10 pr-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-400"
                />
              </div>
            </div>

            {errorMsg && (
              <div
                role="alert"
                className="p-3.5 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-200 flex items-start gap-2.5"
              >
                <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                <p>{errorMsg}</p>
              </div>
            )}

            <button
              type="submit"
              disabled={busyProvider !== null}
              className="w-full py-2.5 px-4 text-sm font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg transition-colors disabled:opacity-60"
            >
              {busyProvider === 'password'
                ? 'Authenticating...'
                : mode === 'signup'
                  ? 'Create Account & Send Verification'
                  : 'Sign In with Email & Password'}
            </button>
          </form>
        </div>
      </div>

      {onOpenLegal && (
        <footer className="w-full max-w-[920px] mx-auto mt-6 px-1 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500">
          <span>Keystone Lua · Global Protected Script Delivery</span>
          <nav aria-label="Documentation and Legal" className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={() => onOpenLegal('how-it-works')}
              className="hover:text-sky-400 transition-colors"
            >
              How It Works
            </button>
            <button
              type="button"
              onClick={() => onOpenLegal('how-to-use')}
              className="hover:text-sky-400 transition-colors"
            >
              How to Use
            </button>
            <button
              type="button"
              onClick={() => onOpenLegal('terms')}
              className="hover:text-sky-400 transition-colors"
            >
              Terms of Service
            </button>
            <button
              type="button"
              onClick={() => onOpenLegal('privacy')}
              className="hover:text-sky-400 transition-colors"
            >
              Privacy Policy
            </button>
            <button
              type="button"
              onClick={() => onOpenLegal('faq')}
              className="hover:text-sky-400 transition-colors"
            >
              Security &amp; FAQ
            </button>
          </nav>
        </footer>
      )}
    </div>
  );
}
