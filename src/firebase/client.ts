import { initializeApp } from 'firebase/app';
import {
  GoogleAuthProvider,
  User,
  getAuth,
  signInWithPopup,
  signOut,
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
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  where,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import {
  AvatarPreset,
  CompetitionEntry,
  LearningProgressState,
  StudyNote,
  UserPreferences,
  UserProfileData,
} from '../types/curriculum';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
const googleProvider = new GoogleAuthProvider();

export const DEFAULT_PREFERENCES: UserPreferences = {
  threatMapSpeed: '1x',
  reducedMotion: false,
  compactTables: false,
  publicLeaderboard: true,
  emailDigest: false,
  terminalVerbosity: 'forensic',
  autoVerifyDefense: true,
  examTimerAlerts: true,
  certificateTheme: 'crimson',
};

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
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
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
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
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

export function sanitizeHandle(raw: string, fallback = 'operator'): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 40);
  return cleaned || fallback;
}

function normalizeAvatarPreset(raw: unknown): AvatarPreset {
  if (
    raw === 'crimson-shield' ||
    raw === 'obsidian-node' ||
    raw === 'cipher-grid' ||
    raw === 'kernel-hex'
  ) {
    return raw;
  }
  return 'crimson-shield';
}

function normalizePreferences(raw: unknown): UserPreferences {
  const p = (raw && typeof raw === 'object' ? raw : {}) as Partial<UserPreferences>;
  return {
    threatMapSpeed: p.threatMapSpeed === '2x' ? '2x' : '1x',
    reducedMotion: Boolean(p.reducedMotion),
    compactTables: Boolean(p.compactTables),
    publicLeaderboard: p.publicLeaderboard !== undefined ? Boolean(p.publicLeaderboard) : true,
    emailDigest: Boolean(p.emailDigest),
    terminalVerbosity: p.terminalVerbosity === 'compact' ? 'compact' : 'forensic',
    autoVerifyDefense: p.autoVerifyDefense !== undefined ? Boolean(p.autoVerifyDefense) : true,
    examTimerAlerts: p.examTimerAlerts !== undefined ? Boolean(p.examTimerAlerts) : true,
    certificateTheme:
      p.certificateTheme === 'obsidian' || p.certificateTheme === 'iso' ? p.certificateTheme : 'crimson',
  };
}

function toFirestorePreferences(prefs: UserPreferences) {
  return {
    threatMapSpeed: prefs.threatMapSpeed,
    reducedMotion: prefs.reducedMotion,
    compactTables: prefs.compactTables,
    publicLeaderboard: prefs.publicLeaderboard,
    emailDigest: prefs.emailDigest,
  };
}

export async function signInWithGoogle(): Promise<User> {
  const credential = await signInWithPopup(auth, googleProvider);
  await upsertUserProfile(credential.user);
  return credential.user;
}

export async function signOutUser(): Promise<void> {
  await signOut(auth);
}

export async function upsertUserProfile(user: User): Promise<UserProfileData> {
  const path = `users/${user.uid}`;
  const ref = doc(db, 'users', user.uid);
  try {
    const snap = await getDoc(ref);
    const defaultDisplayName = (user.displayName || user.email?.split('@')[0] || 'Learner').slice(0, 100);
    const email = (user.email || '').slice(0, 254);
    const defaultHandle = sanitizeHandle(user.email?.split('@')[0] || 'operator', 'operator');

    if (!snap.exists()) {
      const freshProfile = {
        uid: user.uid,
        displayName: defaultDisplayName,
        email,
        handle: defaultHandle,
        title: 'Security Engineer',
        organization: 'Independent Lab',
        bio: '',
        certificateName: defaultDisplayName,
        avatarPreset: 'crimson-shield' as AvatarPreset,
        preferences: toFirestorePreferences(DEFAULT_PREFERENCES),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      };
      await setDoc(ref, freshProfile);
      return {
        uid: user.uid,
        displayName: defaultDisplayName,
        email,
        handle: defaultHandle,
        title: 'Security Engineer',
        organization: 'Independent Lab',
        bio: '',
        certificateName: defaultDisplayName,
        avatarPreset: 'crimson-shield',
        preferences: DEFAULT_PREFERENCES,
      };
    } else {
      const existing = snap.data();
      const mergedDisplayName = String(existing.displayName || defaultDisplayName).slice(0, 100);
      const mergedHandle = sanitizeHandle(String(existing.handle || defaultHandle), defaultHandle);
      const mergedTitle = String(existing.title || 'Security Engineer').slice(0, 80);
      const mergedOrg = String(existing.organization || '').slice(0, 80);
      const mergedBio = String(existing.bio || '').slice(0, 300);
      const mergedCertName = String(existing.certificateName || mergedDisplayName).slice(0, 100);
      const mergedAvatar = normalizeAvatarPreset(existing.avatarPreset);
      const mergedPrefs = normalizePreferences(existing.preferences);

      await setDoc(
        ref,
        {
          uid: user.uid,
          displayName: mergedDisplayName,
          email,
          handle: mergedHandle,
          title: mergedTitle,
          organization: mergedOrg,
          bio: mergedBio,
          certificateName: mergedCertName,
          avatarPreset: mergedAvatar,
          preferences: toFirestorePreferences(mergedPrefs),
          createdAt: existing.createdAt,
          updatedAt: serverTimestamp(),
        },
        { merge: false }
      );

      return {
        uid: user.uid,
        displayName: mergedDisplayName,
        email,
        handle: mergedHandle,
        title: mergedTitle,
        organization: mergedOrg,
        bio: mergedBio,
        certificateName: mergedCertName,
        avatarPreset: mergedAvatar,
        preferences: mergedPrefs,
      };
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function saveUserProfile(
  uid: string,
  profile: UserProfileData
): Promise<UserProfileData> {
  const path = `users/${uid}`;
  const ref = doc(db, 'users', uid);
  try {
    const snap = await getDoc(ref);
    const createdAt = snap.exists() ? snap.data().createdAt : serverTimestamp();
    const fullPrefs = normalizePreferences(profile.preferences);
    const firestorePreferences = toFirestorePreferences(fullPrefs);
    const firestorePayload = {
      uid,
      displayName: (profile.displayName.trim() || 'Security Practitioner').slice(0, 100),
      email: (profile.email || auth.currentUser?.email || '').slice(0, 254),
      handle: sanitizeHandle(profile.handle, 'operator'),
      title: profile.title.trim().slice(0, 80),
      organization: profile.organization.trim().slice(0, 80),
      bio: profile.bio.trim().slice(0, 300),
      certificateName: (profile.certificateName.trim() || profile.displayName.trim() || 'Security Practitioner').slice(0, 100),
      avatarPreset: normalizeAvatarPreset(profile.avatarPreset),
      preferences: firestorePreferences,
    };

    await setDoc(ref, {
      ...firestorePayload,
      createdAt,
      updatedAt: serverTimestamp(),
    });
    return {
      ...firestorePayload,
      preferences: fullPrefs,
      lmsGoals: profile.lmsGoals,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function loadUserProgress(uid: string): Promise<LearningProgressState | null> {
  const path = `users/${uid}/progress/state`;
  try {
    const snap = await getDoc(doc(db, 'users', uid, 'progress', 'state'));
    if (!snap.exists()) return null;
    const data = snap.data();
    return {
      completedLessons: Array.isArray(data.completedLessons) ? data.completedLessons : [],
      completedLabs: Array.isArray(data.completedLabs) ? data.completedLabs : [],
      examScores: typeof data.examScores === 'object' && data.examScores ? data.examScores : {},
      activeCourseId: typeof data.activeCourseId === 'string' ? data.activeCourseId : undefined,
      capturedFlags: Array.isArray(data.capturedFlags) ? data.capturedFlags : [],
      solvedChallenges: Array.isArray(data.solvedChallenges) ? data.solvedChallenges : [],
      competitionPoints: typeof data.competitionPoints === 'number' ? data.competitionPoints : 0,
      winsCount: typeof data.winsCount === 'number' ? data.winsCount : 0,
      streakDays: typeof data.streakDays === 'number' ? data.streakDays : 1,
      lastActiveDate: typeof data.lastActiveDate === 'string' ? data.lastActiveDate : undefined,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function saveUserProgress(
  uid: string,
  progress: LearningProgressState
): Promise<void> {
  const path = `users/${uid}/progress/state`;
  const payload: Record<string, unknown> = {
    ownerId: uid,
    completedLessons: progress.completedLessons.slice(0, 200),
    completedLabs: progress.completedLabs.slice(0, 50),
    examScores: progress.examScores,
    capturedFlags: (progress.capturedFlags || []).slice(0, 50),
    solvedChallenges: (progress.solvedChallenges || []).slice(0, 50),
    competitionPoints: Math.min(1000000, Math.max(0, Math.round(progress.competitionPoints || 0))),
    winsCount: Math.min(10000, Math.max(0, Math.round(progress.winsCount || 0))),
    streakDays: Math.min(5000, Math.max(0, Math.round(progress.streakDays || 1))),
    lastActiveDate: (progress.lastActiveDate || new Date().toISOString().slice(0, 10)).slice(0, 32),
    updatedAt: serverTimestamp(),
  };
  if (progress.activeCourseId) {
    payload.activeCourseId = progress.activeCourseId.slice(0, 80);
  }
  try {
    await setDoc(doc(db, 'users', uid, 'progress', 'state'), payload);
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function loadUserNotes(uid: string): Promise<StudyNote[]> {
  const path = `users/${uid}/notes`;
  try {
    const q = query(
      collection(db, 'users', uid, 'notes'),
      where('ownerId', '==', uid),
      limit(100)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        courseId: String(data.courseId || ''),
        lessonId: String(data.lessonId || ''),
        content: String(data.content || ''),
        updatedAt:
          data.updatedAt && typeof data.updatedAt.toDate === 'function'
            ? data.updatedAt.toDate().toISOString()
            : new Date().toISOString(),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function saveStudyNote(
  uid: string,
  courseId: string,
  lessonId: string,
  content: string,
  noteId: string
): Promise<void> {
  const safeId = noteId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  const path = `users/${uid}/notes/${safeId}`;
  const ref = doc(db, 'users', uid, 'notes', safeId);
  try {
    const existing = await getDoc(ref);
    if (existing.exists()) {
      await setDoc(ref, {
        ownerId: uid,
        courseId: courseId.slice(0, 80),
        lessonId: lessonId.slice(0, 80),
        content: content.slice(0, 4000),
        createdAt: existing.data().createdAt,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(ref, {
        ownerId: uid,
        courseId: courseId.slice(0, 80),
        lessonId: lessonId.slice(0, 80),
        content: content.slice(0, 4000),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteStudyNote(uid: string, noteId: string): Promise<void> {
  const safeId = noteId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  const path = `users/${uid}/notes/${safeId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'notes', safeId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export const COMPETITION_SEASON_ID = 'global_season_1';

export async function upsertCompetitionEntry(
  uid: string,
  entry: Omit<CompetitionEntry, 'uid' | 'updatedAt'>
): Promise<void> {
  const path = `competitions/${COMPETITION_SEASON_ID}/entries/${uid}`;
  try {
    await setDoc(doc(db, 'competitions', COMPETITION_SEASON_ID, 'entries', uid), {
      uid,
      handle: sanitizeHandle(entry.handle, 'operator'),
      title: entry.title.trim().slice(0, 80) || 'Security Engineer',
      avatarPreset: normalizeAvatarPreset(entry.avatarPreset),
      score: Math.min(1000000, Math.max(0, Math.round(entry.score))),
      flagsCaptured: Math.min(500, Math.max(0, Math.round(entry.flagsCaptured))),
      challengesSolved: Math.min(500, Math.max(0, Math.round(entry.challengesSolved))),
      certsEarned: Math.min(100, Math.max(0, Math.round(entry.certsEarned))),
      winsCount: Math.min(10000, Math.max(0, Math.round(entry.winsCount))),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function removeCompetitionEntry(uid: string): Promise<void> {
  const path = `competitions/${COMPETITION_SEASON_ID}/entries/${uid}`;
  try {
    await deleteDoc(doc(db, 'competitions', COMPETITION_SEASON_ID, 'entries', uid));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export function subscribeCompetitionLeaderboard(
  onData: (entries: CompetitionEntry[]) => void,
  onError: (err: unknown) => void
): () => void {
  const path = `competitions/${COMPETITION_SEASON_ID}/entries`;
  const q = query(
    collection(db, 'competitions', COMPETITION_SEASON_ID, 'entries'),
    where('score', '>=', 0),
    orderBy('score', 'desc'),
    limit(25)
  );
  return onSnapshot(
    q,
    (snapshot) => {
      const items: CompetitionEntry[] = snapshot.docs.map((d) => {
        const data = d.data();
        return {
          uid: String(data.uid || d.id),
          handle: String(data.handle || 'operator'),
          title: String(data.title || 'Security Engineer'),
          avatarPreset: normalizeAvatarPreset(data.avatarPreset),
          score: Number(data.score || 0),
          flagsCaptured: Number(data.flagsCaptured || 0),
          challengesSolved: Number(data.challengesSolved || 0),
          certsEarned: Number(data.certsEarned || 0),
          winsCount: Number(data.winsCount || 0),
          updatedAt:
            data.updatedAt && typeof data.updatedAt.toDate === 'function'
              ? data.updatedAt.toDate().toISOString()
              : new Date().toISOString(),
        };
      });
      onData(items);
    },
    (error) => {
      onError(error);
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch {
        // Surfaced through onError callback
      }
    }
  );
}
