import { CheckCircle2, KeyRound, Lock, Mail, RefreshCw, ShieldAlert, User } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { exchangeFirebaseIdToken, updateProfile } from '../api';
import {
  auth,
  reloadFirebaseUser,
  sendUserEmailVerification,
  syncFirebasePasswordChange,
  syncFirebaseProfileToFirestoreSafe,
  updateFirebaseDisplayName,
} from '../firebase';
import type { UserProfile } from '../types';

interface ProfilePanelProps {
  token: string;
  profile: UserProfile;
  initialNotice?: string | null;
  onProfileUpdated: (updated: UserProfile, newToken?: string) => void;
}

export function ProfilePanel({
  token,
  profile,
  initialNotice,
  onProfileUpdated,
}: ProfilePanelProps) {
  const [displayName, setDisplayName] = useState(profile.displayName);
  const [email, setEmail] = useState(profile.email);
  const [savingDetails, setSavingDetails] = useState(false);
  const [detailsFeedback, setDetailsFeedback] = useState<{
    kind: 'ok' | 'err';
    text: string;
  } | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [savingPassword, setSavingPassword] = useState(false);
  const [passwordFeedback, setPasswordFeedback] = useState<{
    kind: 'ok' | 'err';
    text: string;
  } | null>(null);

  const [verifyingBusy, setVerifyingBusy] = useState(false);
  const [verifyFeedback, setVerifyFeedback] = useState<{
    kind: 'ok' | 'err';
    text: string;
  } | null>(initialNotice ? { kind: 'ok', text: initialNotice } : null);

  const isFirebaseUser = Boolean(auth.currentUser && auth.currentUser.uid === profile.uid);
  const providerLabel =
    profile.provider === 'google' ? 'Google Account' : 'Email & Password';

  const initials = (profile.displayName || 'KL')
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('');

  async function handleSaveDetails(e: FormEvent) {
    e.preventDefault();
    setDetailsFeedback(null);
    setSavingDetails(true);
    try {
      const updated = await updateProfile(token, {
        displayName: displayName.trim(),
        email: email.trim(),
      });
      if (isFirebaseUser && auth.currentUser) {
        await updateFirebaseDisplayName(updated.displayName).catch(() => {});
        void syncFirebaseProfileToFirestoreSafe(
          auth.currentUser,
          updated.hasProfilePassword,
          updated.displayName
        );
      }
      onProfileUpdated(updated);
      setDetailsFeedback({ kind: 'ok', text: 'Profile details updated.' });
    } catch (err) {
      setDetailsFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Unable to save profile details.',
      });
    } finally {
      setSavingDetails(false);
    }
  }

  async function handleSavePassword(e: FormEvent) {
    e.preventDefault();
    setPasswordFeedback(null);

    if (newPassword.length < 8) {
      setPasswordFeedback({ kind: 'err', text: 'New password must be at least 8 characters.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordFeedback({ kind: 'err', text: 'New passwords do not match.' });
      return;
    }

    setSavingPassword(true);
    try {
      const updated = await updateProfile(token, {
        currentPassword: profile.hasProfilePassword ? currentPassword : '',
        newPassword,
      });

      let note = profile.hasProfilePassword
        ? 'Profile password updated.'
        : 'Profile password created. You can now also sign in with your email and this password.';

      if (isFirebaseUser && auth.currentUser) {
        const fbResult = await syncFirebasePasswordChange(currentPassword, newPassword);
        void syncFirebaseProfileToFirestoreSafe(auth.currentUser, true, updated.displayName);
        if (fbResult.note) {
          note = fbResult.note;
        }
      }

      onProfileUpdated(updated);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPasswordFeedback({ kind: 'ok', text: note });
    } catch (err) {
      setPasswordFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to update profile password.',
      });
    } finally {
      setSavingPassword(false);
    }
  }

  async function handleSendVerificationEmail() {
    setVerifyFeedback(null);
    setVerifyingBusy(true);
    try {
      await sendUserEmailVerification();
      setVerifyFeedback({
        kind: 'ok',
        text: `Verification email sent to ${auth.currentUser?.email || profile.email}. Open the link in your inbox, then click Refresh Status.`,
      });
    } catch (err) {
      setVerifyFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to send verification email.',
      });
    } finally {
      setVerifyingBusy(false);
    }
  }

  async function handleRefreshVerification() {
    setVerifyFeedback(null);
    setVerifyingBusy(true);
    try {
      const reloaded = await reloadFirebaseUser();
      if (!reloaded) {
        setVerifyFeedback({
          kind: 'err',
          text: 'Sign in with Google or Firebase Email/Password to refresh Firebase verification status.',
        });
        return;
      }
      const idToken = await reloaded.getIdToken(true);
      const session = await exchangeFirebaseIdToken(idToken);
      void syncFirebaseProfileToFirestoreSafe(reloaded, session.profile.hasProfilePassword);
      onProfileUpdated(session.profile, session.token);
      setVerifyFeedback({
        kind: session.profile.emailVerified ? 'ok' : 'err',
        text: session.profile.emailVerified
          ? 'Email address is now verified.'
          : 'Still marked unverified. Click the confirmation link sent to your inbox first.',
      });
    } catch (err) {
      setVerifyFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Unable to refresh verification status.',
      });
    } finally {
      setVerifyingBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Identity Overview Card */}
      <section className="bg-[#121722] border border-[#252E42] rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-6">
        <div className="flex items-center gap-4 min-w-0">
          {profile.photoURL ? (
            <img
              src={profile.photoURL}
              alt={profile.displayName}
              className="w-14 h-14 rounded-lg object-cover border border-[#252E42] shrink-0"
              referrerPolicy="no-referrer"
            />
          ) : (
            <div className="w-14 h-14 rounded-lg bg-[#171D2B] border border-[#252E42] flex items-center justify-center font-display text-lg font-bold text-sky-400 shrink-0">
              {initials || <User className="w-6 h-6" />}
            </div>
          )}

          <div className="min-w-0 space-y-1">
            <h2 className="text-xl font-display font-bold text-slate-100 truncate">
              {profile.displayName}
            </h2>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
              <span>Signed in via {providerLabel}</span>
              <span className="font-mono text-slate-300 truncate">{profile.email || 'No email set'}</span>
            </div>
          </div>
        </div>

        <div className="text-xs text-slate-400 sm:text-right space-y-1 shrink-0">
          <div>
            Account ID: <span className="font-mono text-slate-200">{profile.uid}</span>
          </div>
          <div>
            Joined:{' '}
            <span className="font-mono text-slate-300">
              {new Date(profile.createdAt).toLocaleDateString()}
            </span>
          </div>
        </div>
      </section>

      {/* Email Verifier Status & Support Section */}
      <section className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Mail className="w-4 h-4 text-sky-400 shrink-0" />
              <h3 className="text-base font-semibold text-slate-100">Email Verification</h3>
            </div>
            <p className="text-xs text-slate-400 max-w-2xl">
              Email verification is supported natively through Firebase Authentication for
              email/password signups, and inherited automatically when verified by Google.
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {profile.emailVerified ? (
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 whitespace-nowrap">
                <CheckCircle2 className="w-4 h-4" /> Email Verified
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
                <ShieldAlert className="w-4 h-4" /> Email Not Verified
              </span>
            )}
          </div>
        </div>

        {isFirebaseUser && !profile.emailVerified && (
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              disabled={verifyingBusy}
              onClick={handleSendVerificationEmail}
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg transition-colors whitespace-nowrap disabled:opacity-60"
            >
              {verifyingBusy ? 'Sending...' : 'Send Verification Email'}
            </button>
            <button
              type="button"
              disabled={verifyingBusy}
              onClick={handleRefreshVerification}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-200 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 whitespace-nowrap disabled:opacity-60"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Refresh Status
            </button>
          </div>
        )}

        {!isFirebaseUser && !profile.emailVerified && (
          <p className="text-xs text-slate-400">
            Sign in with Google or Firebase Email &amp; Password to use automated Firebase
            verification emails.
          </p>
        )}

        {verifyFeedback && (
          <div
            role="status"
            className={`p-3 rounded-lg border text-xs ${
              verifyFeedback.kind === 'ok'
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
            }`}
          >
            {verifyFeedback.text}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Profile Details Card */}
        <section className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-2">
            <User className="w-4 h-4 text-sky-400" />
            <h3 className="text-base font-semibold text-slate-100">Profile Details</h3>
          </div>

          <form onSubmit={handleSaveDetails} className="space-y-4">
            <div>
              <label
                htmlFor="profile-display-name"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Display Name
              </label>
              <input
                id="profile-display-name"
                type="text"
                required
                maxLength={80}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              />
            </div>

            <div>
              <label
                htmlFor="profile-email"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Account Email
              </label>
              <input
                id="profile-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              />
            </div>

            {detailsFeedback && (
              <p
                className={`text-xs ${
                  detailsFeedback.kind === 'ok' ? 'text-emerald-400' : 'text-red-400'
                }`}
              >
                {detailsFeedback.text}
              </p>
            )}

            <button
              type="submit"
              disabled={savingDetails}
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg transition-colors disabled:opacity-60"
            >
              {savingDetails ? 'Saving...' : 'Save Profile Details'}
            </button>
          </form>
        </section>

        {/* Profile Password Card */}
        <section className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-sky-400" />
              <h3 className="text-base font-semibold text-slate-100">Profile Password</h3>
            </div>
            <span className="text-xs text-slate-400 whitespace-nowrap">
              {profile.hasProfilePassword ? 'Password Configured' : 'Not Set Yet'}
            </span>
          </div>

          <p className="text-xs text-slate-400">
            {profile.hasProfilePassword
              ? 'Update your profile password. Passwords are stored salted with scrypt.'
              : 'Add a password to your Google profile so you can also sign in directly with email and password.'}
          </p>

          <form onSubmit={handleSavePassword} className="space-y-4">
            {profile.hasProfilePassword && (
              <div>
                <label
                  htmlFor="profile-current-password"
                  className="block text-xs font-medium text-slate-300 mb-1.5"
                >
                  Current Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="profile-current-password"
                    type="password"
                    required
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    placeholder="Enter current password"
                    className="w-full pl-10 pr-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
                  />
                </div>
              </div>
            )}

            <div>
              <label
                htmlFor="profile-new-password"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                {profile.hasProfilePassword ? 'New Password' : 'Set Profile Password'}
              </label>
              <input
                id="profile-new-password"
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              />
            </div>

            <div>
              <label
                htmlFor="profile-confirm-password"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Confirm Password
              </label>
              <input
                id="profile-confirm-password"
                type="password"
                required
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter password"
                className="w-full px-3.5 py-2.5 text-sm bg-[#0B0E14] border border-[#252E42] rounded-lg text-slate-100 focus:outline-none focus:border-sky-400"
              />
            </div>

            {passwordFeedback && (
              <p
                className={`text-xs ${
                  passwordFeedback.kind === 'ok' ? 'text-emerald-400' : 'text-red-400'
                }`}
              >
                {passwordFeedback.text}
              </p>
            )}

            <button
              type="submit"
              disabled={savingPassword}
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg transition-colors disabled:opacity-60"
            >
              {savingPassword
                ? 'Saving Password...'
                : profile.hasProfilePassword
                  ? 'Update Password'
                  : 'Set Password'}
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
