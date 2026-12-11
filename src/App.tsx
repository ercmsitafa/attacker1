import { useCallback, useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { ALL_COURSES, SKILL_PATHS, getCourseById } from './data/curriculumIndex';
import { getAllMatrixModules } from './data/moduleMatrix';
import {
  ActiveView,
  LabType,
  LearningProgressState,
  StudyNote,
  UserProfileData,
} from './types/curriculum';
import {
  DEFAULT_PREFERENCES,
  auth,
  deleteStudyNote,
  loadUserNotes,
  loadUserProgress,
  removeCompetitionEntry,
  saveStudyNote,
  saveUserProfile,
  saveUserProgress,
  signInWithGoogle,
  signOutUser,
  upsertCompetitionEntry,
  upsertUserProfile,
} from './firebase/client';
import { buildEarnedCertificates } from './utils/certificateEngine';
import { buildPathForView, parseLocationToRoute } from './utils/routing';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Header } from './components/Header';
import { WelcomePage } from './components/WelcomePage';
import { CourseCatalog } from './components/CourseCatalog';
import { CourseWorkspace } from './components/CourseWorkspace';
import { LabsHub } from './components/LabsHub';
import { SkillPathsView } from './components/SkillPathsView';
import { AssessmentsView } from './components/AssessmentsView';
import { RemoteTerminalStudio } from './components/RemoteTerminalStudio';
import { CompanionDeviceMode } from './components/CompanionDeviceMode';
import { CompetitionsView } from './components/CompetitionsView';
import { ProfileSettingsView } from './components/ProfileSettingsView';
import { AttackDefenseStudio } from './components/AttackDefenseStudio';

const STORAGE_PROGRESS_KEY = 'redline_academy_progress_v1';
const STORAGE_NOTES_KEY = 'redline_academy_notes_v1';
const STORAGE_MATRIX_KEY = 'redline_academy_matrix_v1';
const STORAGE_PROFILE_KEY = 'redline_academy_profile_v1';

const DEFAULT_PROGRESS: LearningProgressState = {
  completedLessons: [],
  completedLabs: [],
  examScores: {},
  activeCourseId: ALL_COURSES[0].id,
  capturedFlags: [],
  solvedChallenges: [],
  competitionPoints: 0,
  winsCount: 0,
  streakDays: 1,
  lastActiveDate: new Date().toISOString().slice(0, 10),
};

const DEFAULT_PROFILE: UserProfileData = {
  uid: 'local-operator',
  displayName: 'Security Practitioner',
  email: '',
  handle: 'operator',
  title: 'Security Engineer',
  organization: 'Independent Lab',
  bio: '',
  certificateName: 'Security Practitioner',
  avatarPreset: 'crimson-shield',
  preferences: DEFAULT_PREFERENCES,
};

function touchDailyStreak(prev: LearningProgressState): { streakDays: number; lastActiveDate: string } {
  const today = new Date().toISOString().slice(0, 10);
  const last = prev.lastActiveDate || '';
  const curStreak = prev.streakDays || 1;
  if (last === today) {
    return { streakDays: curStreak, lastActiveDate: today };
  }
  if (!last) {
    return { streakDays: 1, lastActiveDate: today };
  }
  const diffDays = Math.round(
    (Date.parse(today) - Date.parse(last)) / (1000 * 60 * 60 * 24)
  );
  if (diffDays === 1) {
    return { streakDays: curStreak + 1, lastActiveDate: today };
  }
  return { streakDays: 1, lastActiveDate: today };
}

function readLocalProgress(): LearningProgressState {
  try {
    const raw = localStorage.getItem(STORAGE_PROGRESS_KEY);
    if (!raw) return DEFAULT_PROGRESS;
    const parsed = JSON.parse(raw);
    return {
      completedLessons: Array.isArray(parsed.completedLessons) ? parsed.completedLessons : [],
      completedLabs: Array.isArray(parsed.completedLabs) ? parsed.completedLabs : [],
      examScores:
        typeof parsed.examScores === 'object' && parsed.examScores ? parsed.examScores : {},
      activeCourseId:
        typeof parsed.activeCourseId === 'string' ? parsed.activeCourseId : ALL_COURSES[0].id,
      capturedFlags: Array.isArray(parsed.capturedFlags) ? parsed.capturedFlags : [],
      solvedChallenges: Array.isArray(parsed.solvedChallenges) ? parsed.solvedChallenges : [],
      competitionPoints: typeof parsed.competitionPoints === 'number' ? parsed.competitionPoints : 0,
      winsCount: typeof parsed.winsCount === 'number' ? parsed.winsCount : 0,
      streakDays: typeof parsed.streakDays === 'number' ? parsed.streakDays : 1,
      lastActiveDate:
        typeof parsed.lastActiveDate === 'string'
          ? parsed.lastActiveDate
          : new Date().toISOString().slice(0, 10),
    };
  } catch {
    return DEFAULT_PROGRESS;
  }
}

function readLocalProfile(): UserProfileData {
  try {
    const raw = localStorage.getItem(STORAGE_PROFILE_KEY);
    if (!raw) return DEFAULT_PROFILE;
    const parsed = JSON.parse(raw) as Partial<UserProfileData>;
    return {
      uid: typeof parsed.uid === 'string' ? parsed.uid : DEFAULT_PROFILE.uid,
      displayName: typeof parsed.displayName === 'string' ? parsed.displayName : DEFAULT_PROFILE.displayName,
      email: typeof parsed.email === 'string' ? parsed.email : '',
      handle: typeof parsed.handle === 'string' ? parsed.handle : DEFAULT_PROFILE.handle,
      title: typeof parsed.title === 'string' ? parsed.title : DEFAULT_PROFILE.title,
      organization: typeof parsed.organization === 'string' ? parsed.organization : DEFAULT_PROFILE.organization,
      bio: typeof parsed.bio === 'string' ? parsed.bio : '',
      certificateName:
        typeof parsed.certificateName === 'string'
          ? parsed.certificateName
          : DEFAULT_PROFILE.certificateName,
      avatarPreset: parsed.avatarPreset || 'crimson-shield',
      preferences: {
        ...DEFAULT_PREFERENCES,
        ...(parsed.preferences || {}),
      },
      lmsGoals: parsed.lmsGoals
        ? {
            weeklyGoalHours: Number(parsed.lmsGoals.weeklyGoalHours || 8),
            targetTrack: parsed.lmsGoals.targetTrack || 'All',
            linkedinHandle: parsed.lmsGoals.linkedinHandle || '',
            githubHandle: parsed.lmsGoals.githubHandle || '',
          }
        : { weeklyGoalHours: 8, targetTrack: 'All', linkedinHandle: '', githubHandle: '' },
    };
  } catch {
    return DEFAULT_PROFILE;
  }
}

function readLocalNotes(): StudyNote[] {
  try {
    const raw = localStorage.getItem(STORAGE_NOTES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function readLocalMatrixIds(): string[] {
  try {
    const raw = localStorage.getItem(STORAGE_MATRIX_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [urlBootParams] = useState<{
    verify: string;
    sig: string;
    pair: string;
    token: string;
    autostart: boolean;
  }>(() => {
    try {
      const sp = new URLSearchParams(window.location.search);
      return {
        verify: sp.get('verify') || '',
        sig: sp.get('sig') || '',
        pair: sp.get('pair') || '',
        token: sp.get('token') || '',
        autostart: sp.get('autostart') === '1',
      };
    } catch {
      return { verify: '', sig: '', pair: '', token: '', autostart: false };
    }
  });

  const [initialRoute] = useState(() =>
    parseLocationToRoute(window.location.pathname, window.location.search)
  );

  const [companionPair, setCompanionPair] = useState<{ pairId: string; token: string } | null>(
    () =>
      urlBootParams.pair && urlBootParams.token
        ? { pairId: urlBootParams.pair, token: urlBootParams.token }
        : null
  );

  const [activeView, setActiveView] = useState<ActiveView>(() => initialRoute.view);
  const [selectedCourseId, setSelectedCourseId] = useState<string>(() =>
    initialRoute.view === 'course' && initialRoute.courseId
      ? getCourseById(initialRoute.courseId)?.id || ALL_COURSES[0].id
      : ALL_COURSES[0].id
  );
  const [selectedLabId, setSelectedLabId] = useState<LabType>('pcap-hunter');
  const [labsInitialSection, setLabsInitialSection] = useState<'sandboxes' | 'intel'>('sandboxes');
  const [assessmentCourseId, setAssessmentCourseId] = useState<string>(() =>
    initialRoute.view === 'assessments' && initialRoute.courseId
      ? getCourseById(initialRoute.courseId)?.id || ALL_COURSES[0].id
      : ALL_COURSES[0].id
  );

  const [rangeHostId, setRangeHostId] = useState<string>('corp-web-01');
  const [rangeInitialCmd, setRangeInitialCmd] = useState<string>('');
  const [rangeInitialMode, setRangeInitialMode] = useState<'remote' | 'compiler' | 'device-bridge' | 'network-recon'>('remote');
  const [remoteFlagsCaptured, setRemoteFlagsCaptured] = useState<number>(0);
  const totalMatrixCount = getAllMatrixModules().length;

  const [progress, setProgress] = useState<LearningProgressState>(readLocalProgress);
  const [profile, setProfile] = useState<UserProfileData>(readLocalProfile);
  const [notes, setNotes] = useState<StudyNote[]>(readLocalNotes);
  const [completedMatrixIds, setCompletedMatrixIds] = useState<string[]>(readLocalMatrixIds);

  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [cloudNotice, setCloudNotice] = useState<string | null>(null);

  const navigateTo = useCallback((view: ActiveView, courseId?: string) => {
    setActiveView(view);
    if (view !== 'pair') {
      const targetPath = buildPathForView(view, courseId);
      if (window.location.pathname !== targetPath || (window.location.search && !urlBootParams.verify)) {
        window.history.pushState(null, '', targetPath);
      }
    }
    window.scrollTo(0, 0);
  }, [urlBootParams.verify]);

  useEffect(() => {
    const onPopState = () => {
      const parsed = parseLocationToRoute(window.location.pathname, window.location.search);
      setActiveView(parsed.view);
      if (parsed.view === 'course' && parsed.courseId) {
        const matched = getCourseById(parsed.courseId);
        if (matched) setSelectedCourseId(matched.id);
      } else if (parsed.view === 'assessments' && parsed.courseId) {
        const matched = getCourseById(parsed.courseId);
        if (matched) setAssessmentCourseId(matched.id);
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const earnedCertificates = useMemo(
    () =>
      buildEarnedCertificates(
        ALL_COURSES,
        progress,
        profile.certificateName || profile.displayName || 'Security Practitioner'
      ),
    [progress, profile.certificateName, profile.displayName]
  );

  // Sync Firebase Auth and load user cloud profile, progress, and notes gracefully
  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (firebaseUser) => {
      setUser(firebaseUser);
      setAuthReady(true);
      if (firebaseUser) {
        try {
          const syncedProfile = await upsertUserProfile(firebaseUser);
          setProfile((prev) => {
            const merged = {
              ...syncedProfile,
              preferences: {
                ...syncedProfile.preferences,
                terminalVerbosity: prev.preferences.terminalVerbosity,
                autoVerifyDefense: prev.preferences.autoVerifyDefense,
                examTimerAlerts: prev.preferences.examTimerAlerts,
                certificateTheme: prev.preferences.certificateTheme,
              },
              lmsGoals: prev.lmsGoals || {
                weeklyGoalHours: 8,
                targetTrack: 'All',
                linkedinHandle: '',
                githubHandle: '',
              },
            };
            localStorage.setItem(STORAGE_PROFILE_KEY, JSON.stringify(merged));
            return merged;
          });
          setCloudNotice(null);

          const [cloudProgress, cloudNotes] = await Promise.all([
            loadUserProgress(firebaseUser.uid),
            loadUserNotes(firebaseUser.uid),
          ]);

          if (cloudProgress) {
            setProgress((prev) => {
              const merged: LearningProgressState = {
                completedLessons: Array.from(
                  new Set([...prev.completedLessons, ...cloudProgress.completedLessons])
                ),
                completedLabs: Array.from(
                  new Set([...prev.completedLabs, ...cloudProgress.completedLabs])
                ),
                examScores: { ...prev.examScores, ...cloudProgress.examScores },
                activeCourseId: cloudProgress.activeCourseId || prev.activeCourseId,
                capturedFlags: Array.from(
                  new Set([...(prev.capturedFlags || []), ...(cloudProgress.capturedFlags || [])])
                ),
                solvedChallenges: Array.from(
                  new Set([...(prev.solvedChallenges || []), ...(cloudProgress.solvedChallenges || [])])
                ),
                competitionPoints: Math.max(
                  prev.competitionPoints || 0,
                  cloudProgress.competitionPoints || 0
                ),
                winsCount: Math.max(prev.winsCount || 0, cloudProgress.winsCount || 0),
                streakDays: Math.max(prev.streakDays || 1, cloudProgress.streakDays || 1),
                lastActiveDate: cloudProgress.lastActiveDate || prev.lastActiveDate,
              };
              localStorage.setItem(STORAGE_PROGRESS_KEY, JSON.stringify(merged));
              return merged;
            });
          } else {
            await saveUserProgress(firebaseUser.uid, readLocalProgress());
          }
          if (cloudNotes.length > 0) {
            setNotes(cloudNotes);
            localStorage.setItem(STORAGE_NOTES_KEY, JSON.stringify(cloudNotes));
          }
        } catch {
          setCloudNotice(
            'Cloud profile/progress sync hit a Firestore permissions boundary (updated firestore.rules may need deployment by project owner). Changes continue saving locally.'
          );
        }
      }
    });
    return () => unsubscribe();
  }, []);

  const syncLeaderboardScore = useCallback(
    async (nextProg: LearningProgressState, activeProf: UserProfileData) => {
      if (!authReady || !user) return;
      try {
        if (!activeProf.preferences.publicLeaderboard) {
          await removeCompetitionEntry(user.uid);
          return;
        }
        const totalFlags = Math.max(remoteFlagsCaptured, (nextProg.capturedFlags || []).length);
        const certCount = buildEarnedCertificates(
          ALL_COURSES,
          nextProg,
          activeProf.certificateName || activeProf.displayName
        ).length;
        const score =
          (nextProg.competitionPoints || 0) +
          nextProg.completedLabs.length * 100 +
          certCount * 150 +
          totalFlags * 50;

        await upsertCompetitionEntry(user.uid, {
          handle: activeProf.handle || 'operator',
          title: activeProf.title || 'Security Engineer',
          avatarPreset: activeProf.avatarPreset,
          score,
          flagsCaptured: totalFlags,
          challengesSolved: (nextProg.solvedChallenges || []).length,
          certsEarned: certCount,
          winsCount: nextProg.winsCount || 0,
        });
      } catch {
        // Non-blocking fallback when Firestore rules haven't been deployed yet
      }
    },
    [authReady, remoteFlagsCaptured, user]
  );

  const persistProgress = useCallback(
    (next: LearningProgressState) => {
      const streak = touchDailyStreak(next);
      const updated: LearningProgressState = {
        ...next,
        streakDays: streak.streakDays,
        lastActiveDate: streak.lastActiveDate,
      };
      setProgress(updated);
      localStorage.setItem(STORAGE_PROGRESS_KEY, JSON.stringify(updated));
      if (authReady && user) {
        void saveUserProgress(user.uid, updated).catch(() => {});
        void syncLeaderboardScore(updated, profile);
      }
    },
    [authReady, profile, syncLeaderboardScore, user]
  );

  const handleSaveProfile = async (nextProfile: UserProfileData) => {
    setProfile(nextProfile);
    localStorage.setItem(STORAGE_PROFILE_KEY, JSON.stringify(nextProfile));
    if (authReady && user) {
      try {
        const saved = await saveUserProfile(user.uid, nextProfile);
        setProfile(saved);
        localStorage.setItem(STORAGE_PROFILE_KEY, JSON.stringify(saved));
        setCloudNotice(null);
        await syncLeaderboardScore(progress, saved);
      } catch {
        setCloudNotice(
          'Profile saved locally. Cloud Firestore write requires updated firestore.rules deployment.'
        );
      }
    }
  };

  const handleSaveCertificateName = (name: string) => {
    const clean = name.trim() || 'Security Practitioner';
    void handleSaveProfile({ ...profile, certificateName: clean });
  };

  const handleToggleLessonComplete = (lessonId: string) => {
    const exists = progress.completedLessons.includes(lessonId);
    const nextLessons = exists
      ? progress.completedLessons.filter((id) => id !== lessonId)
      : [...progress.completedLessons, lessonId];
    persistProgress({
      ...progress,
      completedLessons: nextLessons,
      activeCourseId: selectedCourseId,
    });
  };

  const handleToggleMatrixModule = (moduleId: string) => {
    setCompletedMatrixIds((prev) => {
      const next = prev.includes(moduleId)
        ? prev.filter((id) => id !== moduleId)
        : [...prev, moduleId];
      localStorage.setItem(STORAGE_MATRIX_KEY, JSON.stringify(next));
      return next;
    });
  };

  const handleMarkLabPassed = (labId: LabType) => {
    if (progress.completedLabs.includes(labId)) return;
    persistProgress({
      ...progress,
      completedLabs: [...progress.completedLabs, labId],
    });
  };

  const handleRecordExamScore = (courseId: string, scorePercent: number) => {
    const prevBest = progress.examScores[courseId] ?? 0;
    const best = Math.max(prevBest, scorePercent);
    persistProgress({
      ...progress,
      examScores: { ...progress.examScores, [courseId]: best },
    });
  };

  const handleSolveCompetitionChallenge = (
    challengeId: string,
    points: number,
    isWin = false
  ) => {
    const existingSolved = progress.solvedChallenges || [];
    const alreadySolved = existingSolved.includes(challengeId);
    persistProgress({
      ...progress,
      solvedChallenges: alreadySolved ? existingSolved : [...existingSolved, challengeId],
      competitionPoints: (progress.competitionPoints || 0) + (alreadySolved ? 0 : points),
      winsCount: (progress.winsCount || 0) + (isWin ? 1 : 0),
    });
  };

  const handleFlagsSync = useCallback(
    (flags: string[], count: number) => {
      setRemoteFlagsCaptured(count);
      setProgress((prev) => {
        const mergedFlags = Array.from(new Set([...(prev.capturedFlags || []), ...flags]));
        if (mergedFlags.length === (prev.capturedFlags || []).length) {
          return prev;
        }
        const next: LearningProgressState = {
          ...prev,
          capturedFlags: mergedFlags,
        };
        localStorage.setItem(STORAGE_PROGRESS_KEY, JSON.stringify(next));
        if (authReady && user) {
          void saveUserProgress(user.uid, next).catch(() => {});
          void syncLeaderboardScore(next, profile);
        }
        return next;
      });
    },
    [authReady, profile, syncLeaderboardScore, user]
  );

  const handleCaptureAttackLabFlag = useCallback(
    (flag: string, points = 100) => {
      if (!flag) return;
      const existingFlags = progress.capturedFlags || [];
      if (existingFlags.includes(flag)) return;
      persistProgress({
        ...progress,
        capturedFlags: [...existingFlags, flag].slice(-50),
        competitionPoints: (progress.competitionPoints || 0) + points,
      });
    },
    [persistProgress, progress]
  );

  const handleResetLocalProgress = () => {
    localStorage.removeItem(STORAGE_PROGRESS_KEY);
    localStorage.removeItem(STORAGE_NOTES_KEY);
    localStorage.removeItem(STORAGE_MATRIX_KEY);
    setProgress(DEFAULT_PROGRESS);
    setNotes([]);
    setCompletedMatrixIds([]);
    setRemoteFlagsCaptured(0);
  };

  const handleImportBackup = async (payload: {
    profile?: Partial<UserProfileData>;
    progress?: Partial<LearningProgressState>;
    notes?: StudyNote[];
  }) => {
    let activeProfile = profile;
    if (payload.profile && typeof payload.profile === 'object') {
      const mergedProfile: UserProfileData = {
        ...profile,
        displayName:
          typeof payload.profile.displayName === 'string' && payload.profile.displayName.trim()
            ? payload.profile.displayName.trim().slice(0, 100)
            : profile.displayName,
        handle:
          typeof payload.profile.handle === 'string' && payload.profile.handle.trim()
            ? payload.profile.handle.trim().slice(0, 40)
            : profile.handle,
        title:
          typeof payload.profile.title === 'string'
            ? payload.profile.title.slice(0, 80)
            : profile.title,
        organization:
          typeof payload.profile.organization === 'string'
            ? payload.profile.organization.slice(0, 80)
            : profile.organization,
        bio:
          typeof payload.profile.bio === 'string'
            ? payload.profile.bio.slice(0, 300)
            : profile.bio,
        certificateName:
          typeof payload.profile.certificateName === 'string' && payload.profile.certificateName.trim()
            ? payload.profile.certificateName.trim().slice(0, 100)
            : profile.certificateName,
        avatarPreset: payload.profile.avatarPreset || profile.avatarPreset,
        preferences: {
          ...profile.preferences,
          ...(payload.profile.preferences || {}),
        },
        lmsGoals: payload.profile.lmsGoals
          ? {
              weeklyGoalHours: Number(payload.profile.lmsGoals.weeklyGoalHours || 8),
              targetTrack: payload.profile.lmsGoals.targetTrack || 'All',
              linkedinHandle: payload.profile.lmsGoals.linkedinHandle || '',
              githubHandle: payload.profile.lmsGoals.githubHandle || '',
            }
          : profile.lmsGoals,
      };
      activeProfile = mergedProfile;
      await handleSaveProfile(mergedProfile);
    }

    if (payload.progress && typeof payload.progress === 'object') {
      const p = payload.progress;
      const restoredProgress: LearningProgressState = {
        completedLessons: Array.from(
          new Set([
            ...(progress.completedLessons || []),
            ...(Array.isArray(p.completedLessons) ? p.completedLessons : []),
          ])
        ),
        completedLabs: Array.from(
          new Set([
            ...(progress.completedLabs || []),
            ...(Array.isArray(p.completedLabs) ? p.completedLabs : []),
          ])
        ) as LabType[],
        examScores: {
          ...progress.examScores,
          ...(typeof p.examScores === 'object' && p.examScores ? p.examScores : {}),
        },
        activeCourseId:
          typeof p.activeCourseId === 'string' && p.activeCourseId
            ? p.activeCourseId
            : progress.activeCourseId,
        capturedFlags: Array.from(
          new Set([
            ...(progress.capturedFlags || []),
            ...(Array.isArray(p.capturedFlags) ? p.capturedFlags : []),
          ])
        ),
        solvedChallenges: Array.from(
          new Set([
            ...(progress.solvedChallenges || []),
            ...(Array.isArray(p.solvedChallenges) ? p.solvedChallenges : []),
          ])
        ),
        competitionPoints: Math.max(
          progress.competitionPoints || 0,
          typeof p.competitionPoints === 'number' ? p.competitionPoints : 0
        ),
        winsCount: Math.max(
          progress.winsCount || 0,
          typeof p.winsCount === 'number' ? p.winsCount : 0
        ),
        streakDays: Math.max(
          progress.streakDays || 1,
          typeof p.streakDays === 'number' ? p.streakDays : 1
        ),
        lastActiveDate:
          typeof p.lastActiveDate === 'string' && p.lastActiveDate
            ? p.lastActiveDate
            : progress.lastActiveDate,
      };
      setProgress(restoredProgress);
      localStorage.setItem(STORAGE_PROGRESS_KEY, JSON.stringify(restoredProgress));
      if (authReady && user) {
        void saveUserProgress(user.uid, restoredProgress).catch(() => {});
        void syncLeaderboardScore(restoredProgress, activeProfile);
      }
    }

    if (Array.isArray(payload.notes) && payload.notes.length > 0) {
      const mergedMap = new Map<string, StudyNote>();
      notes.forEach((n) => mergedMap.set(n.id, n));
      const validImported: StudyNote[] = [];
      payload.notes.forEach((rawNote) => {
        if (
          rawNote &&
          typeof rawNote.id === 'string' &&
          typeof rawNote.courseId === 'string' &&
          typeof rawNote.lessonId === 'string' &&
          typeof rawNote.content === 'string' &&
          rawNote.content.trim().length > 0
        ) {
          const normalized: StudyNote = {
            id: rawNote.id,
            courseId: rawNote.courseId,
            lessonId: rawNote.lessonId,
            content: rawNote.content.slice(0, 4000),
            updatedAt: rawNote.updatedAt || new Date().toISOString(),
          };
          mergedMap.set(normalized.id, normalized);
          validImported.push(normalized);
        }
      });
      const nextNotes = Array.from(mergedMap.values());
      setNotes(nextNotes);
      localStorage.setItem(STORAGE_NOTES_KEY, JSON.stringify(nextNotes));
      if (authReady && user) {
        await Promise.all(
          validImported.map((n) =>
            saveStudyNote(user.uid, n.courseId, n.lessonId, n.content, n.id).catch(() => {})
          )
        );
      }
    }
  };

  const handleSaveNote = (
    courseId: string,
    lessonId: string,
    content: string,
    existingId?: string
  ) => {
    const noteId = existingId || `${courseId}_${lessonId}`;
    const updatedNote: StudyNote = {
      id: noteId,
      courseId,
      lessonId,
      content,
      updatedAt: new Date().toISOString(),
    };
    const nextNotes = [...notes.filter((n) => n.id !== noteId), updatedNote];
    setNotes(nextNotes);
    localStorage.setItem(STORAGE_NOTES_KEY, JSON.stringify(nextNotes));
    if (authReady && user) {
      void saveStudyNote(user.uid, courseId, lessonId, content, noteId).catch(() => {});
    }
  };

  const handleDeleteNote = (noteId: string) => {
    const nextNotes = notes.filter((n) => n.id !== noteId);
    setNotes(nextNotes);
    localStorage.setItem(STORAGE_NOTES_KEY, JSON.stringify(nextNotes));
    if (authReady && user) {
      void deleteStudyNote(user.uid, noteId).catch(() => {});
    }
  };

  const handleSelectCourse = (courseId: string) => {
    setSelectedCourseId(courseId);
    navigateTo('course', courseId);
    persistProgress({ ...progress, activeCourseId: courseId });
  };

  const handleLaunchLab = (labId: LabType) => {
    setSelectedLabId(labId);
    setLabsInitialSection('sandboxes');
    navigateTo('labs');
  };

  const handleOpenLabsSection = (section: 'sandboxes' | 'intel' = 'sandboxes') => {
    setLabsInitialSection(section);
    navigateTo('labs');
  };

  const handleLaunchExam = (courseId: string) => {
    setAssessmentCourseId(courseId);
    navigateTo('assessments');
  };

  const handleOpenRange = (
    hostId?: string,
    initialCommand?: string,
    mode: 'remote' | 'compiler' | 'device-bridge' | 'network-recon' = 'remote'
  ) => {
    if (hostId) setRangeHostId(hostId);
    if (typeof initialCommand === 'string') setRangeInitialCmd(initialCommand);
    setRangeInitialMode(mode);
    navigateTo('range');
  };

  const handleSignIn = async () => {
    setAuthBusy(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      console.error('Sign-in failed:', err);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    setAuthBusy(true);
    try {
      await signOutUser();
    } finally {
      setAuthBusy(false);
    }
  };

  const activeCourse = getCourseById(selectedCourseId) || ALL_COURSES[0];
  const flagsDisplayCount = Math.max(remoteFlagsCaptured, (progress.capturedFlags || []).length);

  if (activeView === 'pair' && companionPair) {
    return (
      <ErrorBoundary>
        <CompanionDeviceMode
          pairId={companionPair.pairId}
          token={companionPair.token}
          onExitCompanion={() => {
            setCompanionPair(null);
            setActiveView('range');
            setRangeInitialMode('device-bridge');
          }}
        />
      </ErrorBoundary>
    );
  }

  return (
    <ErrorBoundary>
      <div className="min-h-screen flex flex-col bg-[#FAFAFA] text-[#09090B]">
        <Header
          activeView={activeView}
          onNavigate={(view) => {
            if (view === 'labs') setLabsInitialSection('sandboxes');
            if (view === 'range') setRangeInitialMode('remote');
            navigateTo(view, view === 'course' ? selectedCourseId : undefined);
          }}
          userEmail={user?.email || null}
          userHandle={profile.handle || null}
          userName={profile.displayName || user?.displayName || null}
          authBusy={authBusy}
        />

        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8">
          {activeView === 'welcome' && (
            <WelcomePage
              courses={ALL_COURSES}
              totalMatrixCount={totalMatrixCount}
              progress={progress}
              remoteFlagsCaptured={flagsDisplayCount}
              onEnterCatalog={() => navigateTo('catalog')}
              onSelectCourse={handleSelectCourse}
              onOpenRange={(mode, hostId, cmd) => handleOpenRange(hostId, cmd, mode || 'remote')}
              onOpenLabs={(section) => handleOpenLabsSection(section || 'sandboxes')}
              onOpenPaths={() => navigateTo('paths')}
              onOpenAssessments={() => navigateTo('assessments')}
              onOpenCompetitions={() => navigateTo('competitions')}
              onOpenAttackDefense={() => navigateTo('attack-defense')}
            />
          )}

          {activeView === 'catalog' && (
            <CourseCatalog
              courses={ALL_COURSES}
              progress={progress}
              completedMatrixIds={completedMatrixIds}
              remoteFlagsCaptured={flagsDisplayCount}
              userPreferences={profile.preferences}
              onSelectCourse={handleSelectCourse}
              onOpenLabs={() => handleOpenLabsSection('sandboxes')}
              onOpenRange={(hostId, cmd) => handleOpenRange(hostId, cmd, 'remote')}
              onOpenWelcome={() => navigateTo('welcome')}
              onOpenDeviceBridge={() => handleOpenRange(undefined, undefined, 'device-bridge')}
              onOpenThreatIntel={() => handleOpenLabsSection('intel')}
              onOpenPaths={() => navigateTo('paths')}
              onOpenCompetitions={() => navigateTo('competitions')}
              onOpenAttackDefense={() => navigateTo('attack-defense')}
              onToggleMatrixModule={handleToggleMatrixModule}
            />
          )}

          {activeView === 'course' && (
            <CourseWorkspace
              course={activeCourse}
              progress={progress}
              notes={notes}
              onBackToCatalog={() => navigateTo('catalog')}
              onToggleLessonComplete={handleToggleLessonComplete}
              onSaveNote={handleSaveNote}
              onDeleteNote={handleDeleteNote}
              onLaunchLab={handleLaunchLab}
              onLaunchExam={handleLaunchExam}
              onLaunchRange={(hostId, cmd, mode) => handleOpenRange(hostId, cmd, mode || 'remote')}
              onOpenAttackDefense={() => navigateTo('attack-defense')}
            />
          )}

          {activeView === 'attack-defense' && (
            <AttackDefenseStudio
              capturedFlags={progress.capturedFlags || []}
              onCaptureFlag={handleCaptureAttackLabFlag}
              onOpenRange={(hostId, cmd) => handleOpenRange(hostId, cmd, 'remote')}
              onOpenLab={handleLaunchLab}
            />
          )}

          {activeView === 'range' && (
            <RemoteTerminalStudio
              initialHostId={rangeHostId}
              initialCommand={rangeInitialCmd}
              initialMode={rangeInitialMode}
              terminalVerbosity={profile.preferences.terminalVerbosity}
              autoVerifyDefense={profile.preferences.autoVerifyDefense}
              onFlagCaptured={setRemoteFlagsCaptured}
              onFlagsSync={handleFlagsSync}
              onLaunchLocalPairView={(pid, tok) => {
                setCompanionPair({ pairId: pid, token: tok });
                setActiveView('pair');
              }}
            />
          )}

          {activeView === 'labs' && (
            <LabsHub
              key={labsInitialSection}
              courses={ALL_COURSES}
              selectedLabId={selectedLabId}
              initialSection={labsInitialSection}
              progress={progress}
              onSelectLab={setSelectedLabId}
              onMarkLabPassed={handleMarkLabPassed}
              onOpenCourse={handleSelectCourse}
              onOpenRange={() => handleOpenRange()}
              onOpenAttackDefense={() => navigateTo('attack-defense')}
            />
          )}

          {activeView === 'paths' && (
            <SkillPathsView
              paths={SKILL_PATHS}
              courses={ALL_COURSES}
              progress={progress}
              onSelectCourse={handleSelectCourse}
            />
          )}

          {activeView === 'assessments' && (
            <AssessmentsView
              courses={ALL_COURSES}
              paths={SKILL_PATHS}
              initialCourseId={assessmentCourseId}
              initialVerifyQuery={urlBootParams.verify}
              initialVerifySignature={urlBootParams.sig}
              progress={progress}
              learnerName={
                profile.certificateName ||
                profile.displayName ||
                user?.displayName ||
                user?.email ||
                null
              }
              learnerHandle={profile.handle}
              learnerEmail={profile.email}
              learnerTitle={profile.title}
              learnerOrganization={profile.organization}
              learnerGithub={profile.lmsGoals?.githubHandle}
              learnerLinkedIn={profile.lmsGoals?.linkedinHandle}
              initialCertTheme={profile.preferences.certificateTheme}
              onRecordExamScore={handleRecordExamScore}
              onOpenCourse={handleSelectCourse}
              onOpenLab={handleLaunchLab}
              onSaveRecipientName={handleSaveCertificateName}
            />
          )}

          {activeView === 'competitions' && (
            <CompetitionsView
              profile={profile}
              progress={progress}
              earnedCertsCount={earnedCertificates.length}
              remoteFlagsCount={flagsDisplayCount}
              userSignedIn={Boolean(user)}
              authReady={authReady}
              onSignIn={() => void handleSignIn()}
              onSyncLeaderboard={() => syncLeaderboardScore(progress, profile)}
              onSolveChallenge={handleSolveCompetitionChallenge}
              onOpenAssessments={() => navigateTo('assessments')}
              onOpenRange={() => handleOpenRange(undefined, undefined, 'remote')}
              onOpenProfile={() => navigateTo('profile')}
            />
          )}

          {activeView === 'profile' && (
            <ProfileSettingsView
              profile={profile}
              courses={ALL_COURSES}
              paths={SKILL_PATHS}
              progress={progress}
              notes={notes}
              completedMatrixCount={completedMatrixIds.length}
              remoteFlagsCount={flagsDisplayCount}
              userSignedIn={Boolean(user)}
              authBusy={authBusy}
              syncStatusMessage={cloudNotice}
              onSignIn={() => void handleSignIn()}
              onSignOut={() => void handleSignOut()}
              onSaveProfile={handleSaveProfile}
              onImportBackup={handleImportBackup}
              onResetLocalProgress={handleResetLocalProgress}
              onOpenAssessments={(cid) => {
                if (cid) setAssessmentCourseId(cid);
                navigateTo('assessments');
              }}
              onOpenCompetitions={() => navigateTo('competitions')}
              onOpenCourse={handleSelectCourse}
              onDeleteNote={handleDeleteNote}
            />
          )}
        </main>

        <footer className="border-t border-zinc-200 bg-white mt-12">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-zinc-500">
            <p className="font-medium text-zinc-700 text-center sm:text-left">
              Redline Academy · Comprehensive Cybersecurity Engineering Curriculum
            </p>
            <div className="flex flex-wrap items-center justify-center sm:justify-end gap-5">
              {(
                [
                  { view: 'catalog', label: 'Catalog' },
                  { view: 'attack-defense', label: 'Attack & Defense' },
                  { view: 'range', label: 'Remote Range' },
                  { view: 'labs', label: 'Labs' },
                  { view: 'paths', label: 'Skill Paths' },
                  { view: 'competitions', label: 'Competitions' },
                  { view: 'assessments', label: 'Assessments' },
                  { view: 'profile', label: 'Profile & LMS' },
                ] as const
              ).map((link) => (
                <a
                  key={link.view}
                  href={buildPathForView(link.view)}
                  onClick={(e) => {
                    e.preventDefault();
                    navigateTo(link.view);
                  }}
                  className="hover:text-[#09090B] transition-colors whitespace-nowrap"
                >
                  {link.label}
                </a>
              ))}
            </div>
          </div>
        </footer>
      </div>
    </ErrorBoundary>
  );
}
