import { initializeApp } from 'firebase/app';
import {
  EmailAuthProvider,
  GoogleAuthProvider,
  browserLocalPersistence,
  browserSessionPersistence,
  createUserWithEmailAndPassword,
  getAuth,
  inMemoryPersistence,
  linkWithCredential,
  reauthenticateWithCredential,
  reload,
  sendEmailVerification,
  setPersistence,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updatePassword,
  updateProfile,
  type User,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import type { AuthKeyItem, HostedObfuscatorEngine, ScriptItem } from './types';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

let persistenceReadyPromise: Promise<void> | null = null;

export function ensureAuthPersistence(): Promise<void> {
  if (persistenceReadyPromise) return persistenceReadyPromise;
  persistenceReadyPromise = (async () => {
    for (const mode of [
      browserLocalPersistence,
      browserSessionPersistence,
      inMemoryPersistence,
    ]) {
      try {
        await setPersistence(auth, mode);
        return;
      } catch {
        // Try next available persistence mode (handles iframe/privacy restrictions)
      }
    }
  })();
  return persistenceReadyPromise;
}
void ensureAuthPersistence();

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId: string | undefined;
    email: string | null | undefined;
    emailVerified: boolean | undefined;
    isAnonymous: boolean | undefined;
    tenantId: string | null | undefined;
    providerInfo: Array<{
      providerId: string;
      displayName: string | null;
      email: string | null;
      photoUrl: string | null;
    }>;
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData.map((provider) => ({
          providerId: provider.providerId,
          displayName: provider.displayName,
          email: provider.email,
          photoUrl: provider.photoURL,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error:', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}
void testConnection();

const inFlightProfileSyncs = new Map<string, Promise<void>>();

export async function syncFirebaseProfileToFirestore(
  user: User,
  hasProfilePassword: boolean,
  overrideDisplayName?: string
): Promise<void> {
  const existingSync = inFlightProfileSyncs.get(user.uid);
  if (existingSync) {
    return existingSync;
  }

  const syncPromise = (async () => {
    const publicPath = `users/${user.uid}`;
    const privatePath = `users/${user.uid}/private/info`;
    const publicRef = doc(db, 'users', user.uid);
    const privateRef = doc(db, 'users', user.uid, 'private', 'info');

    const safeDisplayName = (
      overrideDisplayName ||
      user.displayName ||
      user.email?.split('@')[0] ||
      'Keystone User'
    )
      .trim()
      .slice(0, 80);
    const safePhotoUrl = (user.photoURL || '').slice(0, 500);
    const safeEmail = (user.email || '').trim().toLowerCase().slice(0, 254);
    const provider = user.providerData.some((p) => p.providerId === 'google.com')
      ? 'google'
      : 'password';

    try {
      const existingPublic = await getDoc(publicRef);
      if (!existingPublic.exists()) {
        await setDoc(publicRef, {
          uid: user.uid,
          displayName: safeDisplayName,
          photoURL: safePhotoUrl,
          provider,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(publicRef, {
          displayName: safeDisplayName,
          photoURL: safePhotoUrl,
          updatedAt: serverTimestamp(),
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, publicPath);
    }

    try {
      const existingPrivate = await getDoc(privateRef);
      if (!existingPrivate.exists()) {
        await setDoc(privateRef, {
          uid: user.uid,
          email: safeEmail,
          emailVerified: user.emailVerified,
          hasProfilePassword,
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(privateRef, {
          email: safeEmail,
          emailVerified: user.emailVerified,
          hasProfilePassword,
          updatedAt: serverTimestamp(),
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, privatePath);
    }
  })().finally(() => {
    inFlightProfileSyncs.delete(user.uid);
  });

  inFlightProfileSyncs.set(user.uid, syncPromise);
  return syncPromise;
}

export async function syncFirebaseProfileToFirestoreSafe(
  user: User,
  hasProfilePassword: boolean,
  overrideDisplayName?: string
): Promise<boolean> {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      await syncFirebaseProfileToFirestore(user, hasProfilePassword, overrideDisplayName);
      return true;
    } catch (err) {
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, 300));
        continue;
      }
      console.warn('Background Firestore profile sync deferred:', err);
      return false;
    }
  }
  return false;
}

let inFlightGooglePopup: Promise<User> | null = null;

export async function signInWithGooglePopup(): Promise<User> {
  if (inFlightGooglePopup) {
    return inFlightGooglePopup;
  }
  inFlightGooglePopup = (async () => {
    await ensureAuthPersistence();
    const credential = await signInWithPopup(auth, googleProvider);
    return credential.user;
  })().finally(() => {
    inFlightGooglePopup = null;
  });
  return inFlightGooglePopup;
}

export async function firebaseSignUpEmail(
  displayName: string,
  email: string,
  password: string
): Promise<{ user: User; verificationSent: boolean }> {
  await ensureAuthPersistence();
  const credential = await createUserWithEmailAndPassword(auth, email, password);
  if (displayName.trim()) {
    try {
      await updateProfile(credential.user, { displayName: displayName.trim().slice(0, 80) });
    } catch {
      // Non-fatal; display name also passed directly to Firestore & server profile sync
    }
  }
  let verificationSent = false;
  try {
    await sendEmailVerification(credential.user);
    verificationSent = true;
  } catch {
    verificationSent = false;
  }
  return { user: credential.user, verificationSent };
}

export async function firebaseSignInEmail(email: string, password: string): Promise<User> {
  await ensureAuthPersistence();
  const credential = await signInWithEmailAndPassword(auth, email, password);
  return credential.user;
}

export async function sendUserEmailVerification(): Promise<void> {
  if (!auth.currentUser) {
    throw new Error('Sign in with a Firebase account to send a verification email.');
  }
  await sendEmailVerification(auth.currentUser);
}

export async function reloadFirebaseUser(): Promise<User | null> {
  if (!auth.currentUser) return null;
  await reload(auth.currentUser);
  return auth.currentUser;
}

export async function updateFirebaseDisplayName(displayName: string): Promise<void> {
  if (!auth.currentUser) return;
  await updateProfile(auth.currentUser, { displayName: displayName.trim().slice(0, 80) });
}

export async function syncFirebasePasswordChange(
  currentPassword: string,
  newPassword: string
): Promise<{ syncedToFirebase: boolean; note?: string }> {
  const user = auth.currentUser;
  if (!user || !user.email) {
    return { syncedToFirebase: false };
  }
  const hasPasswordProvider = user.providerData.some((p) => p.providerId === 'password');
  try {
    if (hasPasswordProvider) {
      if (currentPassword) {
        const cred = EmailAuthProvider.credential(user.email, currentPassword);
        await reauthenticateWithCredential(user, cred);
      }
      await updatePassword(user, newPassword);
      return { syncedToFirebase: true };
    }
    const cred = EmailAuthProvider.credential(user.email, newPassword);
    await linkWithCredential(user, cred);
    return { syncedToFirebase: true };
  } catch (err) {
    const code = (err as { code?: string })?.code || '';
    if (code === 'auth/operation-not-allowed') {
      return {
        syncedToFirebase: false,
        note: 'Profile password saved on server. Enable Email/Password in Firebase Console to also sync Firebase credential linking.',
      };
    }
    if (code === 'auth/requires-recent-login') {
      return {
        syncedToFirebase: false,
        note: 'Profile password saved on server. Re-sign in with Google if you also want to update Firebase credential linking.',
      };
    }
    return { syncedToFirebase: false };
  }
}

export async function signOutFirebase(): Promise<void> {
  if (auth.currentUser) {
    await signOut(auth);
  }
}

export interface PersistedUserScript {
  id: string;
  uid: string;
  name: string;
  description: string;
  requireAuth: boolean;
  obfuscatorEngine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
  sizeBytes: number;
  sourceType: 'pasted' | 'uploaded';
  originalFilename: string;
  sha256: string;
  hasInlineSource: boolean;
  sourceCode: string;
  createdAtIso: string;
  updatedAtIso: string;
}

const MAX_INLINE_FIRESTORE_SOURCE_CHARS = 700_000;

export async function saveScriptToFirestore(
  script: ScriptItem,
  sourceCode: string | null
): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docPath = `users/${uid}/scripts/${script.id}`;
  const ref = doc(db, 'users', uid, 'scripts', script.id);

  const normalizedSource = sourceCode ?? '';
  const byteLength = new TextEncoder().encode(normalizedSource).length;
  const canInline =
    normalizedSource.length > 0 &&
    normalizedSource.length <= MAX_INLINE_FIRESTORE_SOURCE_CHARS &&
    byteLength <= MAX_INLINE_FIRESTORE_SOURCE_CHARS;

  const payload = {
    id: script.id,
    uid,
    name: script.name.slice(0, 100),
    description: (script.description || '').slice(0, 1000),
    requireAuth: Boolean(script.requireAuth),
    obfuscatorEngine:
      script.obfuscatorEngine === 'catph' ||
      script.obfuscatorEngine === 'mercury' ||
      script.obfuscatorEngine === 'oxyfuscator' ||
      script.obfuscatorEngine === 'cirus' ||
      script.obfuscatorEngine === 'boronide' ||
      script.obfuscatorEngine === 'ironbrew'
        ? script.obfuscatorEngine
        : 'azt',
    enableAntiEnvlog: script.enableAntiEnvlog !== false,
    sizeBytes: Math.max(1, Math.min(41_943_040, Math.floor(script.sizeBytes || 1))),
    sourceType: script.sourceType === 'uploaded' ? 'uploaded' : 'pasted',
    originalFilename: (script.originalFilename || '').slice(0, 120),
    sha256: script.sha256,
    hasInlineSource: canInline,
    sourceCode: canInline ? normalizedSource : '',
    createdAtIso: (script.createdAt || new Date().toISOString()).slice(0, 40),
    updatedAtIso: (script.updatedAt || new Date().toISOString()).slice(0, 40),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(ref, payload);
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, docPath);
  }
}

export async function updateScriptAuthInFirestore(
  scriptId: string,
  requireAuth: boolean,
  updatedAtIso: string
): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docPath = `users/${uid}/scripts/${scriptId}`;
  const ref = doc(db, 'users', uid, 'scripts', scriptId);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) return;
    await updateDoc(ref, {
      requireAuth: Boolean(requireAuth),
      updatedAtIso: updatedAtIso.slice(0, 40),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, docPath);
  }
}

export async function deleteScriptFromFirestore(scriptId: string): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docPath = `users/${uid}/scripts/${scriptId}`;
  const ref = doc(db, 'users', uid, 'scripts', scriptId);
  try {
    await deleteDoc(ref);
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, docPath);
  }
}

export async function loadUserScriptsFromFirestore(): Promise<PersistedUserScript[]> {
  const uid = auth.currentUser?.uid;
  if (!uid) return [];
  const colPath = `users/${uid}/scripts`;
  try {
    const q = query(
      collection(db, 'users', uid, 'scripts'),
      where('uid', '==', uid),
      limit(100)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as PersistedUserScript);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, colPath);
  }
}

export interface PersistedUserAuthKey {
  id: string;
  uid: string;
  key: string;
  label: string;
  scriptId: string;
  hwid: string;
  active: boolean;
  expiresAt: string;
  createdAtIso: string;
  lastUsedAtIso: string;
  uses: number;
}

export async function saveAuthKeyToFirestore(keyItem: AuthKeyItem): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docPath = `users/${uid}/keys/${keyItem.id}`;
  const ref = doc(db, 'users', uid, 'keys', keyItem.id);
  try {
    await setDoc(ref, {
      id: keyItem.id.slice(0, 64),
      uid,
      key: keyItem.key.slice(0, 64),
      label: keyItem.label.slice(0, 80),
      scriptId: (keyItem.scriptId || 'ALL').slice(0, 32),
      hwid: (keyItem.hwid || '').slice(0, 128),
      active: Boolean(keyItem.active),
      expiresAt: (keyItem.expiresAt || '').slice(0, 40),
      createdAtIso: (keyItem.createdAt || new Date().toISOString()).slice(0, 40),
      lastUsedAtIso: (keyItem.lastUsedAt || '').slice(0, 40),
      uses: Math.max(0, Math.floor(keyItem.uses || 0)),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, docPath);
  }
}

export async function updateAuthKeyInFirestore(keyItem: AuthKeyItem): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docPath = `users/${uid}/keys/${keyItem.id}`;
  const ref = doc(db, 'users', uid, 'keys', keyItem.id);
  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) {
      await saveAuthKeyToFirestore(keyItem);
      return;
    }
    await updateDoc(ref, {
      active: Boolean(keyItem.active),
      hwid: (keyItem.hwid || '').slice(0, 128),
      lastUsedAtIso: (keyItem.lastUsedAt || '').slice(0, 40),
      uses: Math.max(0, Math.floor(keyItem.uses || 0)),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, docPath);
  }
}

export async function deleteAuthKeyFromFirestore(keyId: string): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) return;
  const docPath = `users/${uid}/keys/${keyId}`;
  const ref = doc(db, 'users', uid, 'keys', keyId);
  try {
    await deleteDoc(ref);
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, docPath);
  }
}

export async function loadUserAuthKeysFromFirestore(): Promise<PersistedUserAuthKey[]> {
  const uid = auth.currentUser?.uid;
  if (!uid) return [];
  const colPath = `users/${uid}/keys`;
  try {
    const q = query(
      collection(db, 'users', uid, 'keys'),
      where('uid', '==', uid),
      limit(100)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => d.data() as PersistedUserAuthKey);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, colPath);
  }
}
