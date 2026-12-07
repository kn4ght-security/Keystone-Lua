import { initializeApp } from 'firebase/app';
import {
  EmailAuthProvider,
  GoogleAuthProvider,
  createUserWithEmailAndPassword,
  getAuth,
  linkWithCredential,
  reauthenticateWithCredential,
  reload,
  sendEmailVerification,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updatePassword,
  updateProfile,
  type User,
} from 'firebase/auth';
import {
  doc,
  getDoc,
  getDocFromServer,
  getFirestore,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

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

export async function signInWithGooglePopup(): Promise<User> {
  const credential = await signInWithPopup(auth, googleProvider);
  return credential.user;
}

export async function firebaseSignUpEmail(
  displayName: string,
  email: string,
  password: string
): Promise<{ user: User; verificationSent: boolean }> {
  const credential = await createUserWithEmailAndPassword(auth, email, password);
  if (displayName.trim()) {
    await updateProfile(credential.user, { displayName: displayName.trim().slice(0, 80) });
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
