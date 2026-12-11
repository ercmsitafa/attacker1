import React, { useEffect, useMemo, useState } from 'react';
import {
  Award,
  BookOpen,
  CheckCircle2,
  Cpu,
  Download,
  ExternalLink,
  FileText,
  LogIn,
  LogOut,
  RotateCcw,
  Save,
  Search,
  Settings,
  ShieldCheck,
  Trash2,
  Trophy,
  Upload,
  User as UserIcon,
} from 'lucide-react';
import {
  AvatarPreset,
  CertificateTheme,
  Course,
  CourseTrack,
  LearningProgressState,
  SkillPath,
  StudyNote,
  UserPreferences,
  UserProfileData,
} from '../types/curriculum';
import { computeCourseCompletion } from '../utils/courseProgress';
import {
  EarnedCertificate,
  buildCourseCompletionLedger,
  buildEarnedCertificates,
  buildEarnedPathDiplomas,
  exportPortfolioSummaryPdf,
  exportTranscriptToPdf,
} from '../utils/certificateEngine';
import { AvatarGlyph } from './CompetitionsView';
import { RedlineLogoMark } from './RedlineLogoMark';

interface ProfileSettingsViewProps {
  profile: UserProfileData;
  courses: Course[];
  paths: SkillPath[];
  progress: LearningProgressState;
  notes: StudyNote[];
  completedMatrixCount: number;
  remoteFlagsCount: number;
  userSignedIn: boolean;
  authBusy: boolean;
  syncStatusMessage: string | null;
  onSignIn: () => void;
  onSignOut: () => void;
  onSaveProfile: (nextProfile: UserProfileData) => Promise<void> | void;
  onImportBackup?: (payload: {
    profile?: Partial<UserProfileData>;
    progress?: Partial<LearningProgressState>;
    notes?: StudyNote[];
  }) => Promise<void> | void;
  onResetLocalProgress: () => void;
  onOpenAssessments: (courseId?: string) => void;
  onOpenCompetitions: () => void;
  onOpenCourse: (courseId: string) => void;
  onDeleteNote: (noteId: string) => void;
}

const AVATAR_PRESETS: { id: AvatarPreset; label: string }[] = [
  { id: 'crimson-shield', label: 'Crimson Shield' },
  { id: 'obsidian-node', label: 'Obsidian Node' },
  { id: 'cipher-grid', label: 'Cipher Grid' },
  { id: 'kernel-hex', label: 'Kernel Hex' },
];

const TRACK_NAMES: CourseTrack[] = [
  'Offensive & Network',
  'Application Security',
  'Defensive & Blue Team',
  'Cryptography & IAM',
  'Cloud & DevSecOps',
  'Malware & Binary',
  'Wireless & Air',
  'IoT & Devices',
  'Emerging Tech & AI',
  'Systems & Memory',
];

export const ProfileSettingsView: React.FC<ProfileSettingsViewProps> = ({
  profile,
  courses,
  paths,
  progress,
  notes,
  completedMatrixCount,
  remoteFlagsCount,
  userSignedIn,
  authBusy,
  syncStatusMessage,
  onSignIn,
  onSignOut,
  onSaveProfile,
  onImportBackup,
  onResetLocalProgress,
  onOpenAssessments,
  onOpenCompetitions,
  onOpenCourse,
  onDeleteNote,
}) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'lms' | 'profile' | 'settings'>('overview');
  const [draft, setDraft] = useState<UserProfileData>(profile);
  const [saving, setSaving] = useState(false);
  const [transcriptBusy, setTranscriptBusy] = useState(false);
  const [summaryPdfBusy, setSummaryPdfBusy] = useState(false);
  const [summaryScope, setSummaryScope] = useState<'all' | 'active-and-earned' | 'earned-only'>('all');
  const [ledgerFilter, setLedgerFilter] = useState<'all' | 'certified' | 'in-progress'>('all');
  const [noteQuery, setNoteQuery] = useState('');
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const backupFileInputRef = React.useRef<HTMLInputElement | null>(null);
  const [cryptoCheckResult, setCryptoCheckResult] = useState<{
    webCrypto: boolean;
    aesGcm: boolean;
    webUsb: boolean;
    webSerial: boolean;
    webBluetooth: boolean;
    storageKb: string;
    keyFingerprint: string;
  } | null>(null);

  useEffect(() => {
    setDraft(profile);
  }, [profile]);

  const earnedCertificates: EarnedCertificate[] = useMemo(
    () =>
      buildEarnedCertificates(
        courses,
        progress,
        draft.certificateName || draft.displayName || 'Security Practitioner'
      ),
    [courses, progress, draft.certificateName, draft.displayName]
  );

  const earnedDiplomas = useMemo(
    () =>
      buildEarnedPathDiplomas(
        paths,
        courses,
        progress,
        draft.certificateName || draft.displayName || 'Security Practitioner'
      ),
    [paths, courses, progress, draft.certificateName, draft.displayName]
  );

  const courseLedger = useMemo(
    () => buildCourseCompletionLedger(courses, progress, earnedCertificates),
    [courses, progress, earnedCertificates]
  );

  const visibleLedger = useMemo(() => {
    if (ledgerFilter === 'certified') {
      return courseLedger.filter((r) => r.statusLabel === 'CERTIFIED');
    }
    if (ledgerFilter === 'in-progress') {
      return courseLedger.filter((r) => r.statusLabel === 'IN PROGRESS');
    }
    return courseLedger;
  }, [courseLedger, ledgerFilter]);

  const trackMastery = useMemo(() => {
    return TRACK_NAMES.map((track) => {
      const trackCourses = courses.filter((c) => c.track === track);
      const summaries = trackCourses.map((c) => computeCourseCompletion(c, progress));
      const avgPercent =
        summaries.length > 0
          ? Math.round(summaries.reduce((acc, s) => acc + s.percentComplete, 0) / summaries.length)
          : 0;
      const certsEarned = summaries.filter((s) => s.certificateEarned).length;
      const labsPassed = summaries.filter((s) => s.labCompleted).length;
      return {
        track,
        courseCount: trackCourses.length,
        avgPercent,
        certsEarned,
        labsPassed,
        nextCourse: trackCourses.find((_, idx) => !summaries[idx]?.certificateEarned) || trackCourses[0],
      };
    });
  }, [courses, progress]);

  const recommendedCourse = useMemo(() => {
    const goalTrack = draft.lmsGoals?.targetTrack || 'All';
    const pool =
      goalTrack === 'All' ? courses : courses.filter((c) => c.track === goalTrack);
    return (
      pool.find((c) => !computeCourseCompletion(c, progress).certificateEarned) ||
      pool[0] ||
      courses[0]
    );
  }, [courses, draft.lmsGoals?.targetTrack, progress]);

  const filteredNotes = useMemo(() => {
    const q = noteQuery.trim().toLowerCase();
    return notes
      .slice()
      .sort((a, b) => Date.parse(b.updatedAt || '') - Date.parse(a.updatedAt || ''))
      .filter((n) => {
        if (!q) return true;
        const c = courses.find((cr) => cr.id === n.courseId);
        return (
          n.content.toLowerCase().includes(q) ||
          n.courseId.toLowerCase().includes(q) ||
          (c?.code.toLowerCase().includes(q) ?? false) ||
          (c?.title.toLowerCase().includes(q) ?? false)
        );
      });
  }, [courses, noteQuery, notes]);

  const totalLessons = useMemo(
    () =>
      courses.reduce(
        (acc, c) => acc + c.modules.reduce((mAcc, m) => mAcc + m.lessons.length, 0),
        0
      ),
    [courses]
  );

  const flagsCount = Math.max(remoteFlagsCount, (progress.capturedFlags || []).length);
  const compositeXp =
    (progress.competitionPoints || 0) +
    progress.completedLessons.length * 15 +
    progress.completedLabs.length * 100 +
    earnedCertificates.length * 150 +
    flagsCount * 50;

  const rankTitle =
    compositeXp >= 3000
      ? 'Redline Principal Fellow'
      : compositeXp >= 1500
      ? 'Principal Security Operator'
      : compositeXp >= 500
      ? 'Senior Security Engineer'
      : 'Associate Cyber Analyst';

  const handlePersistProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedBanner(null);
    try {
      await onSaveProfile(draft);
      setSavedBanner('Profile and credential settings saved.');
    } finally {
      setSaving(false);
    }
  };

  const handleTogglePref = async (
    key: keyof UserPreferences,
    val: boolean | '1x' | '2x' | 'compact' | 'forensic' | CertificateTheme
  ) => {
    const next: UserProfileData = {
      ...draft,
      preferences: {
        ...draft.preferences,
        [key]: val,
      },
    };
    setDraft(next);
    await onSaveProfile(next);
    setSavedBanner('Workspace preferences updated.');
  };

  const handleRestoreBackupFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setRestoreError(null);
    setSavedBanner(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as {
        profile?: Partial<UserProfileData>;
        progress?: Partial<LearningProgressState>;
        notes?: StudyNote[];
      };
      if (!parsed || typeof parsed !== 'object' || (!parsed.profile && !parsed.progress)) {
        throw new Error('Invalid Redline Academy JSON backup format.');
      }
      if (onImportBackup) {
        await onImportBackup(parsed);
      }
      setSavedBanner(`Restored workspace backup from "${file.name}".`);
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : 'Unable to parse backup JSON.');
    }
  };

  const runRuntimeSecuritySelfCheck = async () => {
    const webCrypto = typeof crypto !== 'undefined' && Boolean(crypto.subtle);
    let aesGcm = false;
    let keyFingerprint = 'Unavailable';
    if (webCrypto) {
      try {
        const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
        const raw = await crypto.subtle.exportKey('raw', key);
        const digest = await crypto.subtle.digest('SHA-256', raw);
        const hex = Array.from(new Uint8Array(digest))
          .slice(0, 8)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('')
          .toUpperCase();
        aesGcm = true;
        keyFingerprint = `SHA256-${hex}`;
      } catch {
        aesGcm = false;
      }
    }
    let totalBytes = 0;
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && k.startsWith('redline_')) {
          totalBytes += k.length + (localStorage.getItem(k)?.length || 0);
        }
      }
    } catch {
      totalBytes = 0;
    }
    const nav = navigator as Navigator & {
      usb?: unknown;
      serial?: unknown;
      bluetooth?: unknown;
    };
    setCryptoCheckResult({
      webCrypto,
      aesGcm,
      webUsb: Boolean(nav.usb),
      webSerial: Boolean(nav.serial),
      webBluetooth: Boolean(nav.bluetooth),
      storageKb: `${(totalBytes / 1024).toFixed(1)} KB`,
      keyFingerprint,
    });
  };

  const adaptiveSprintQueue = useMemo(() => {
    const goalTrack = draft.lmsGoals?.targetTrack || 'All';
    return courses
      .map((c) => ({
        course: c,
        summary: computeCourseCompletion(c, progress),
      }))
      .filter((item) => !item.summary.certificateEarned)
      .sort((a, b) => {
        const aBoost = goalTrack !== 'All' && a.course.track === goalTrack ? 1 : 0;
        const bBoost = goalTrack !== 'All' && b.course.track === goalTrack ? 1 : 0;
        if (aBoost !== bBoost) return bBoost - aBoost;
        return b.summary.percentComplete - a.summary.percentComplete;
      })
      .slice(0, 4);
  }, [courses, draft.lmsGoals?.targetTrack, progress]);

  const handleExportJsonBackup = () => {
    const backup = {
      exportedAt: new Date().toISOString(),
      profile: draft,
      progress,
      notes,
      earnedCertificates,
    };
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `redline-academy-backup-${draft.handle || 'operator'}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExportSummaryPdf = async (
    scopeOverride?: 'all' | 'active-and-earned' | 'earned-only'
  ) => {
    setSummaryPdfBusy(true);
    try {
      await exportPortfolioSummaryPdf({
        recipientName: draft.certificateName || draft.displayName,
        handle: draft.handle,
        email: draft.email,
        title: draft.title,
        organization: draft.organization,
        githubHandle: draft.lmsGoals?.githubHandle,
        linkedinHandle: draft.lmsGoals?.linkedinHandle,
        courses,
        paths,
        progress,
        earnedCertificates,
        earnedDiplomas,
        scope: scopeOverride || summaryScope,
      });
      setSavedBanner('Formatted Certifications & Course Completion Summary PDF downloaded.');
    } finally {
      setSummaryPdfBusy(false);
    }
  };

  return (
    <div className="py-6 sm:py-8 space-y-6 sm:space-y-8">
      {/* Header Banner */}
      <div className="border-b border-zinc-200 pb-6 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="flex items-start gap-3.5 sm:gap-4 min-w-0">
          <AvatarGlyph preset={draft.avatarPreset} className="w-12 h-12 sm:w-14 sm:h-14 text-base shrink-0" />
          <div className="min-w-0">
            <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1 truncate">
              {rankTitle.toUpperCase()} · @{draft.handle || 'operator'}
            </p>
            <h1 className="font-display text-2xl sm:text-3xl font-bold text-[#09090B] tracking-tight truncate">
              {draft.displayName || 'Security Practitioner'}
            </h1>
            <p className="text-xs text-zinc-600 mt-0.5 break-words">
              {draft.title}
              {draft.organization ? ` · ${draft.organization}` : ''} ·{' '}
              {userSignedIn ? `Cloud Verified (${draft.email})` : 'Local Workspace Session'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0 max-w-full">
          <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
            {(
              [
                { id: 'overview', label: 'Progress & Certs' },
                { id: 'lms', label: 'Learning Hub (LMS)' },
                { id: 'profile', label: 'Profile & Account' },
                { id: 'settings', label: 'Preferences' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  activeTab === item.id
                    ? 'bg-[#09090B] text-white'
                    : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {userSignedIn ? (
            <button
              type="button"
              disabled={authBusy}
              onClick={onSignOut}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 border border-zinc-200 rounded-lg transition-colors whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign Out</span>
            </button>
          ) : (
            <button
              type="button"
              disabled={authBusy}
              onClick={onSignIn}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors whitespace-nowrap"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>{authBusy ? 'Signing In...' : 'Sign In with Google'}</span>
            </button>
          )}
        </div>
      </div>

      {syncStatusMessage && (
        <div className="p-3.5 rounded-lg border border-amber-300 bg-amber-50 text-xs text-amber-950">
          {syncStatusMessage}
        </div>
      )}

      {savedBanner && (
        <div className="p-3.5 rounded-lg border border-emerald-300 bg-emerald-50 text-xs text-emerald-950 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
          <span>{savedBanner}</span>
        </div>
      )}

      {restoreError && (
        <div className="p-3.5 rounded-lg border border-red-300 bg-red-50 text-xs text-red-950">
          {restoreError}
        </div>
      )}

      {activeTab === 'overview' && (
        <div className="space-y-8">
          {/* Winning Progress Metrics Strip */}
          <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-px bg-zinc-200 border border-zinc-200 rounded-xl overflow-hidden">
            <div className="bg-white p-4 sm:p-5">
              <p className="text-xs text-zinc-500 mb-1">Career XP &amp; Tier</p>
              <p className="font-display text-lg sm:text-xl font-bold text-[#DC2626] tabular-nums">
                {compositeXp.toLocaleString()} XP
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">{rankTitle}</p>
            </div>
            <div className="bg-white p-4 sm:p-5">
              <p className="text-xs text-zinc-500 mb-1">Lessons &amp; Matrix Drills</p>
              <p className="font-display text-lg sm:text-xl font-bold text-[#09090B] tabular-nums">
                {progress.completedLessons.length} / {totalLessons}
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">{completedMatrixCount} drills logged</p>
            </div>
            <div className="bg-white p-4 sm:p-5">
              <p className="text-xs text-zinc-500 mb-1">Hands-On Security Labs</p>
              <p className="font-display text-lg sm:text-xl font-bold text-[#09090B] tabular-nums">
                {progress.completedLabs.length} / 20
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">{flagsCount} / 24 range flags</p>
            </div>
            <div className="bg-white p-4 sm:p-5">
              <p className="text-xs text-zinc-500 mb-1">Competition Wins &amp; Streak</p>
              <p className="font-display text-lg sm:text-xl font-bold text-[#09090B] tabular-nums flex items-center gap-1.5">
                <Trophy className="w-4 h-4 text-[#DC2626] shrink-0" />
                <span>
                  {progress.winsCount || 0} Wins · {progress.streakDays || 1}d
                </span>
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">
                {(progress.solvedChallenges || []).length} CTF challenges solved
              </p>
            </div>
            <div className="bg-white p-4 sm:p-5 sm:col-span-2 lg:col-span-1">
              <p className="text-xs text-zinc-500 mb-1">Verified Credentials</p>
              <p className="font-display text-lg sm:text-xl font-bold text-emerald-700 tabular-nums">
                {earnedCertificates.length} Certs · {earnedDiplomas.length} Diplomas
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">Holder: {draft.certificateName}</p>
            </div>
          </section>

          {/* Certificates & Diplomas Vault */}
          <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 pb-4">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Earned Certificates &amp; Marks Portfolio
                </h2>
                <p className="text-xs text-zinc-600">
                  All earned credentials bind automatically to "{draft.certificateName || draft.displayName}".
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <label htmlFor="pdf-summary-scope" className="sr-only">
                  PDF Export Record Scope
                </label>
                <select
                  id="pdf-summary-scope"
                  value={summaryScope}
                  onChange={(e) =>
                    setSummaryScope(e.target.value as 'all' | 'active-and-earned' | 'earned-only')
                  }
                  className="px-2.5 py-2 text-xs font-medium bg-[#FAFAFA] border border-zinc-200 rounded-lg text-[#09090B]"
                >
                  <option value="all">All 20 Courses &amp; Certs</option>
                  <option value="active-and-earned">Completed &amp; Active</option>
                  <option value="earned-only">Certified Only</option>
                </select>
                <button
                  type="button"
                  disabled={summaryPdfBusy}
                  onClick={() => void handleExportSummaryPdf()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-[#DC2626] hover:bg-[#B91C1C] text-white rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{summaryPdfBusy ? 'Exporting PDF...' : 'Export Certs & Course PDF'}</span>
                </button>
                <button
                  type="button"
                  disabled={transcriptBusy}
                  onClick={async () => {
                    setTranscriptBusy(true);
                    try {
                      await exportTranscriptToPdf({
                        recipientName: draft.certificateName || draft.displayName,
                        handle: draft.handle,
                        title: draft.title,
                        organization: draft.organization,
                        earnedCertificates,
                        earnedDiplomas,
                        totalLessonsCompleted: progress.completedLessons.length,
                        totalLessonsCount: totalLessons,
                        totalLabsCompleted: progress.completedLabs.length,
                        flagsCapturedCount: flagsCount,
                        ctfSolvedCount: (progress.solvedChallenges || []).length,
                        competitionPoints: progress.competitionPoints || 0,
                      });
                    } finally {
                      setTranscriptBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-white border border-zinc-300 hover:border-[#09090B] text-[#09090B] rounded-lg whitespace-nowrap"
                >
                  <FileText className="w-3.5 h-3.5 text-[#DC2626]" />
                  <span>{transcriptBusy ? 'Generating...' : 'Transcript PDF'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => onOpenAssessments()}
                  className="px-3.5 py-2 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg whitespace-nowrap"
                >
                  Credential Studio
                </button>
              </div>
            </div>

            {earnedCertificates.length === 0 ? (
              <div className="p-8 rounded-lg bg-[#FAFAFA] border border-zinc-200 text-center space-y-2">
                <Award className="w-8 h-8 text-zinc-400 mx-auto" />
                <p className="font-display text-sm font-bold text-[#09090B]">
                  No Verified Course Certificates Issued Yet
                </p>
                <p className="text-xs text-zinc-600 max-w-md mx-auto">
                  Complete all lessons, pass the hands-on lab, and score 80%+ on the course exam to unlock an interactive QR-signed PDF certificate with your marks breakdown. You can still export your full course completion summary PDF at any time.
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {earnedCertificates.map((cert) => (
                  <div
                    key={cert.credentialId}
                    className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] flex items-start justify-between gap-4"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <RedlineLogoMark className="w-10 h-10 shrink-0" />
                      <div className="space-y-1 min-w-0">
                        <p className="text-xs font-mono font-bold text-[#DC2626] truncate">
                          {cert.courseCode} · {cert.internationalTier} · {cert.compositeMark}% ({cert.gradeBand})
                        </p>
                        <p className="font-display text-sm font-bold text-[#09090B] truncate">
                          {cert.courseTitle}
                        </p>
                        <p className="text-[11px] font-mono text-zinc-500 truncate">
                          {cert.credentialId} · {cert.cpeCredits} CPE · Issued {cert.issuedDate}
                        </p>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => onOpenAssessments(cert.courseId)}
                      className="px-3 py-1.5 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg shrink-0"
                    >
                      Inspect
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Course Completion Records Ledger */}
          <section className="bg-white border border-zinc-200 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 pb-4">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Course Completion Records ({courseLedger.length} Courses)
                </h2>
                <p className="text-xs text-zinc-600">
                  Real-time syllabus, lab verification, exam score, and credential ledger included in your PDF export.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 max-w-full">
                <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
                  {(
                    [
                      { id: 'all', label: `All (${courseLedger.length})` },
                      {
                        id: 'certified',
                        label: `Certified (${courseLedger.filter((r) => r.statusLabel === 'CERTIFIED').length})`,
                      },
                      {
                        id: 'in-progress',
                        label: `In Progress (${courseLedger.filter((r) => r.statusLabel === 'IN PROGRESS').length})`,
                      },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setLedgerFilter(f.id)}
                      className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                        ledgerFilter === f.id
                          ? 'bg-[#09090B] text-white'
                          : 'text-zinc-700 hover:text-[#09090B]'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={onOpenCompetitions}
                  className="px-3 py-1.5 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg whitespace-nowrap"
                >
                  Competitions
                </button>
              </div>
            </div>

            {visibleLedger.length === 0 ? (
              <div className="p-6 text-center text-xs text-zinc-500 bg-[#FAFAFA] rounded-lg border border-zinc-200">
                No courses match this completion filter yet. Launch any course or lab to log verified records.
              </div>
            ) : (
              <>
                {/* Desktop & Tablet Responsive Table */}
                <div className="hidden md:block overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 text-[11px] font-mono text-zinc-500 uppercase">
                        <th className="py-2.5 pr-3">Code</th>
                        <th className="py-2.5 pr-3">Course &amp; Track</th>
                        <th className="py-2.5 pr-3">Lessons</th>
                        <th className="py-2.5 pr-3">Lab</th>
                        <th className="py-2.5 pr-3">Exam</th>
                        <th className="py-2.5 pr-3">Completion</th>
                        <th className="py-2.5 pr-3">Status</th>
                        <th className="py-2.5 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100">
                      {visibleLedger.map((rec) => (
                        <tr key={rec.courseId} className="hover:bg-[#FAFAFA]">
                          <td className="py-3 pr-3 font-mono font-bold text-[#DC2626] whitespace-nowrap">
                            {rec.courseCode}
                          </td>
                          <td className="py-3 pr-3">
                            <p className="font-semibold text-[#09090B]">{rec.courseTitle}</p>
                            <p className="text-[11px] text-zinc-500">
                              {rec.track} · {rec.durationHours} hrs
                            </p>
                          </td>
                          <td className="py-3 pr-3 font-mono tabular-nums whitespace-nowrap">
                            {rec.completedLessons}/{rec.totalLessons}
                          </td>
                          <td className="py-3 pr-3 font-mono whitespace-nowrap">
                            <span
                              className={
                                rec.labCompleted
                                  ? 'font-semibold text-emerald-700'
                                  : 'text-zinc-500'
                              }
                            >
                              {rec.labCompleted ? 'PASSED' : 'PENDING'}
                            </span>
                          </td>
                          <td className="py-3 pr-3 font-mono tabular-nums whitespace-nowrap">
                            {rec.examBestScore !== null ? `${rec.examBestScore}%` : '—'}
                          </td>
                          <td className="py-3 pr-3 font-mono font-semibold tabular-nums whitespace-nowrap">
                            {rec.percentComplete}%
                          </td>
                          <td className="py-3 pr-3 font-mono text-[11px] whitespace-nowrap">
                            <span
                              className={
                                rec.statusLabel === 'CERTIFIED'
                                  ? 'font-bold text-emerald-700'
                                  : rec.statusLabel === 'IN PROGRESS'
                                  ? 'font-bold text-amber-700'
                                  : 'text-zinc-500'
                              }
                            >
                              {rec.statusLabel}
                            </span>
                          </td>
                          <td className="py-3 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() =>
                                rec.certificateEarned
                                  ? onOpenAssessments(rec.courseId)
                                  : onOpenCourse(rec.courseId)
                              }
                              className="px-2.5 py-1 text-[11px] font-semibold text-[#09090B] bg-zinc-100 hover:bg-[#09090B] hover:text-white rounded-md transition-colors"
                            >
                              {rec.certificateEarned ? 'View Cert' : 'Open Course'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Mobile Compact Cards */}
                <div className="md:hidden space-y-2.5">
                  {visibleLedger.map((rec) => (
                    <div
                      key={rec.courseId}
                      className="p-3.5 rounded-lg border border-zinc-200 bg-[#FAFAFA] space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                        <span className="font-bold text-[#DC2626]">{rec.courseCode}</span>
                        <span
                          className={
                            rec.statusLabel === 'CERTIFIED'
                              ? 'font-bold text-emerald-700'
                              : rec.statusLabel === 'IN PROGRESS'
                              ? 'font-bold text-amber-700'
                              : 'text-zinc-500'
                          }
                        >
                          {rec.statusLabel} · {rec.percentComplete}%
                        </span>
                      </div>
                      <p className="font-display text-sm font-bold text-[#09090B]">
                        {rec.courseTitle}
                      </p>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-zinc-600 pt-1">
                        <span>
                          Lessons {rec.completedLessons}/{rec.totalLessons} · Lab{' '}
                          {rec.labCompleted ? 'PASS' : 'PEND'} · Exam{' '}
                          {rec.examBestScore !== null ? `${rec.examBestScore}%` : '—'}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            rec.certificateEarned
                              ? onOpenAssessments(rec.courseId)
                              : onOpenCourse(rec.courseId)
                          }
                          className="font-semibold text-[#09090B] underline"
                        >
                          {rec.certificateEarned ? 'View Cert' : 'Open'}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </section>
        </div>
      )}

      {activeTab === 'lms' && (
        <div className="space-y-8">
          {/* Weekly Study Goal & Recommended Course */}
          <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between border-b border-zinc-200 pb-3">
                <div className="flex items-center gap-2">
                  <BookOpen className="w-4 h-4 text-[#DC2626]" />
                  <h2 className="font-display text-lg font-bold text-[#09090B]">
                    Learning Management &amp; Weekly Cadence
                  </h2>
                </div>
                <span className="text-xs font-mono text-zinc-500 tabular-nums">
                  {draft.lmsGoals?.weeklyGoalHours || 8} hrs/week Target
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="lms-target-track" className="block text-xs font-semibold text-[#09090B]">
                    Active Career Focus Track
                  </label>
                  <select
                    id="lms-target-track"
                    value={draft.lmsGoals?.targetTrack || 'All'}
                    onChange={(e) => {
                      const next: UserProfileData = {
                        ...draft,
                        lmsGoals: {
                          weeklyGoalHours: draft.lmsGoals?.weeklyGoalHours || 8,
                          targetTrack: e.target.value as CourseTrack | 'All',
                          linkedinHandle: draft.lmsGoals?.linkedinHandle || '',
                          githubHandle: draft.lmsGoals?.githubHandle || '',
                        },
                      };
                      setDraft(next);
                      void onSaveProfile(next);
                    }}
                    className="w-full px-3 py-2 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg font-medium"
                  >
                    <option value="All">All 10 Security Disciplines</option>
                    {TRACK_NAMES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="lms-weekly-hours" className="block text-xs font-semibold text-[#09090B]">
                    Weekly Study Commitment (Hours)
                  </label>
                  <select
                    id="lms-weekly-hours"
                    value={draft.lmsGoals?.weeklyGoalHours || 8}
                    onChange={(e) => {
                      const next: UserProfileData = {
                        ...draft,
                        lmsGoals: {
                          weeklyGoalHours: Number(e.target.value),
                          targetTrack: draft.lmsGoals?.targetTrack || 'All',
                          linkedinHandle: draft.lmsGoals?.linkedinHandle || '',
                          githubHandle: draft.lmsGoals?.githubHandle || '',
                        },
                      };
                      setDraft(next);
                      void onSaveProfile(next);
                    }}
                    className="w-full px-3 py-2 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg font-medium tabular-nums"
                  >
                    {[4, 8, 12, 16, 20, 30].map((hrs) => (
                      <option key={hrs} value={hrs}>
                        {hrs} hours / week
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {recommendedCourse && (
                <div className="p-4 rounded-xl bg-[#FAFAFA] border border-zinc-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <p className="text-[11px] font-mono font-bold text-[#DC2626]">
                      NEXT RECOMMENDED MODULE · {recommendedCourse.code} · {recommendedCourse.track}
                    </p>
                    <p className="font-display text-sm font-bold text-[#09090B]">
                      {recommendedCourse.title}
                    </p>
                    <p className="text-xs text-zinc-600 line-clamp-1">
                      {recommendedCourse.subtitle}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onOpenCourse(recommendedCourse.id)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>Open Course</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>

            <div className="lg:col-span-5 bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
              <h2 className="font-display text-lg font-bold text-[#09090B] border-b border-zinc-200 pb-3">
                Curriculum &amp; CPE Readiness
              </h2>
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3.5 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[11px] font-mono text-zinc-500">EARNED CPE HOURS</p>
                  <p className="font-display text-xl font-bold text-[#09090B] tabular-nums">
                    {earnedCertificates.reduce((s, c) => s + c.cpeCredits, 0)} hrs
                  </p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[11px] font-mono text-zinc-500">SAVED STUDY NOTES</p>
                  <p className="font-display text-xl font-bold text-[#DC2626] tabular-nums">
                    {notes.length} Notes
                  </p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[11px] font-mono text-zinc-500">ACTIVE STREAK</p>
                  <p className="font-display text-xl font-bold text-[#09090B] tabular-nums">
                    {progress.streakDays || 1} Days
                  </p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[11px] font-mono text-zinc-500">TRACK DIPLOMAS</p>
                  <p className="font-display text-xl font-bold text-emerald-700 tabular-nums">
                    {earnedDiplomas.length} / {paths.length}
                  </p>
                </div>
              </div>
            </div>
          </section>

          {/* Adaptive Learning Sprint Planner */}
          <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-zinc-200 pb-3">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Priority Study Sprint Queue ({adaptiveSprintQueue.length} Next Milestones)
                </h2>
                <p className="text-xs text-zinc-600">
                  Prioritized around your {draft.lmsGoals?.targetTrack || 'All'} focus track and {draft.lmsGoals?.weeklyGoalHours || 8} hrs/week study cadence.
                </p>
              </div>
              <span className="text-xs font-mono text-zinc-500 tabular-nums">
                Est. Next Cert: ~{Math.max(1, Math.ceil((adaptiveSprintQueue[0]?.course.durationHours || 8) / (draft.lmsGoals?.weeklyGoalHours || 8)))} wk
              </span>
            </div>

            {adaptiveSprintQueue.length === 0 ? (
              <div className="p-5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-950 font-medium">
                All {courses.length} curriculum credentials completed. Export your International Transcript PDF or compete in Live Season 1 CTF challenges.
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {adaptiveSprintQueue.map(({ course: c, summary: s }) => {
                  const missingStep =
                    s.completedLessonsCount < s.totalLessonsCount
                      ? `${s.totalLessonsCount - s.completedLessonsCount} lessons left`
                      : !s.labCompleted
                      ? 'Pass interactive lab'
                      : 'Pass final exam (80%+)';
                  return (
                    <div
                      key={c.id}
                      className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] flex flex-col justify-between gap-3"
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                          <span className="font-bold text-[#DC2626]">{c.code} · {c.track}</span>
                          <span className="font-bold text-[#09090B] tabular-nums">{s.percentComplete}%</span>
                        </div>
                        <p className="font-display text-sm font-bold text-[#09090B]">{c.title}</p>
                        <p className="text-xs text-zinc-600">Next milestone: <span className="font-semibold text-[#09090B]">{missingStep}</span> · {c.durationHours} hrs</p>
                      </div>
                      <div className="flex items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => onOpenCourse(c.id)}
                          className="px-3 py-1.5 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
                        >
                          Open Course
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenAssessments(c.id)}
                          className="px-3 py-1.5 text-xs font-semibold text-[#09090B] bg-white border border-zinc-200 hover:border-[#09090B] rounded-lg transition-colors"
                        >
                          Go to Exam
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* 10-Track Domain Mastery Matrix */}
          <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-zinc-200 pb-3">
              <h2 className="font-display text-lg font-bold text-[#09090B]">
                10-Track Domain Mastery Matrix
              </h2>
              <span className="text-xs font-mono text-zinc-500 tabular-nums">
                {courses.length} Courses · {progress.completedLessons.length}/{totalLessons} Lessons
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {trackMastery.map((tm) => (
                <div
                  key={tm.track}
                  className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-bold text-[#09090B]">{tm.track}</span>
                    <span className="text-xs font-mono font-bold text-[#DC2626] tabular-nums">
                      {tm.avgPercent}%
                    </span>
                  </div>
                  <div className="h-1.5 bg-zinc-200 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-[#09090B] transition-all duration-300"
                      style={{ width: `${tm.avgPercent}%` }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-[11px] font-mono text-zinc-600">
                    <span>
                      {tm.courseCount} courses · {tm.labsPassed} labs · {tm.certsEarned} certs
                    </span>
                    {tm.nextCourse && (
                      <button
                        type="button"
                        onClick={() => onOpenCourse(tm.nextCourse!.id)}
                        className="font-semibold text-[#09090B] hover:text-[#DC2626] underline"
                      >
                        Resume {tm.nextCourse.code}
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Study Notes & Field Research Manager */}
          <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 pb-4">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Study Notes &amp; Technical Playbook Repository ({notes.length})
                </h2>
                <p className="text-xs text-zinc-600">
                  Search, jump back to lessons, or curate notes captured across courses.
                </p>
              </div>
              <div className="relative w-full sm:w-72">
                <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <label htmlFor="lms-notes-search" className="sr-only">
                  Search study notes
                </label>
                <input
                  id="lms-notes-search"
                  type="search"
                  value={noteQuery}
                  onChange={(e) => setNoteQuery(e.target.value)}
                  placeholder="Filter notes by keyword or SEC code..."
                  className="w-full pl-8 pr-3 py-2 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>
            </div>

            {filteredNotes.length === 0 ? (
              <p className="text-xs text-zinc-500 p-6 text-center bg-[#FAFAFA] rounded-lg border border-zinc-200">
                {notes.length === 0
                  ? 'No study notes recorded yet. Save technical notes inside any course lesson and they will sync here.'
                  : 'No saved notes match your search filter.'}
              </p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {filteredNotes.map((note) => {
                  const courseObj = courses.find((c) => c.id === note.courseId);
                  return (
                    <article
                      key={note.id}
                      className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] flex flex-col justify-between gap-3"
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                          <span className="font-bold text-[#DC2626]">
                            {courseObj ? `${courseObj.code} · ${courseObj.title}` : note.courseId}
                          </span>
                          <span className="text-zinc-500 shrink-0">
                            {new Date(note.updatedAt).toLocaleDateString()}
                          </span>
                        </div>
                        <p className="text-xs text-zinc-700 whitespace-pre-wrap leading-relaxed">
                          {note.content}
                        </p>
                      </div>
                      <div className="flex items-center justify-between gap-2 pt-2 border-t border-zinc-200 text-xs">
                        <button
                          type="button"
                          onClick={() => onOpenCourse(note.courseId)}
                          className="font-semibold text-[#09090B] hover:text-[#DC2626] inline-flex items-center gap-1"
                        >
                          <span>Open in Course</span>
                          <ExternalLink className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteNote(note.id)}
                          aria-label="Delete study note"
                          className="inline-flex items-center gap-1 text-zinc-500 hover:text-[#DC2626]"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Delete</span>
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}

      {activeTab === 'profile' && (
        <form onSubmit={(e) => void handlePersistProfile(e)} className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-8 bg-white border border-zinc-200 rounded-xl p-6 space-y-5">
            <div className="flex items-center gap-2 border-b border-zinc-200 pb-3">
              <UserIcon className="w-4 h-4 text-[#DC2626]" />
              <h2 className="font-display text-lg font-bold text-[#09090B]">
                Identity &amp; Certificate Holder Profile
              </h2>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="prof-display" className="block text-xs font-semibold text-[#09090B]">
                  Display Name
                </label>
                <input
                  id="prof-display"
                  type="text"
                  maxLength={100}
                  value={draft.displayName}
                  onChange={(e) => setDraft({ ...draft, displayName: e.target.value })}
                  className="w-full px-3.5 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="prof-cert-name" className="block text-xs font-semibold text-[#09090B]">
                  Legal Certificate Name (QR &amp; PDF)
                </label>
                <input
                  id="prof-cert-name"
                  type="text"
                  maxLength={100}
                  value={draft.certificateName}
                  onChange={(e) => setDraft({ ...draft, certificateName: e.target.value })}
                  className="w-full px-3.5 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="prof-handle" className="block text-xs font-semibold text-[#09090B]">
                  Competition Handle (@)
                </label>
                <input
                  id="prof-handle"
                  type="text"
                  maxLength={40}
                  value={draft.handle}
                  onChange={(e) => setDraft({ ...draft, handle: e.target.value })}
                  className="w-full px-3.5 py-2 text-sm font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="prof-title" className="block text-xs font-semibold text-[#09090B]">
                  Engineering Role / Title
                </label>
                <input
                  id="prof-title"
                  type="text"
                  maxLength={80}
                  value={draft.title}
                  onChange={(e) => setDraft({ ...draft, title: e.target.value })}
                  className="w-full px-3.5 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>

              <div className="sm:col-span-2 space-y-1.5">
                <label htmlFor="prof-org" className="block text-xs font-semibold text-[#09090B]">
                  Organization / Team
                </label>
                <input
                  id="prof-org"
                  type="text"
                  maxLength={80}
                  value={draft.organization}
                  onChange={(e) => setDraft({ ...draft, organization: e.target.value })}
                  className="w-full px-3.5 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="prof-github" className="block text-xs font-semibold text-[#09090B]">
                  GitHub Handle
                </label>
                <input
                  id="prof-github"
                  type="text"
                  maxLength={40}
                  value={draft.lmsGoals?.githubHandle || ''}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      lmsGoals: {
                        weeklyGoalHours: draft.lmsGoals?.weeklyGoalHours || 8,
                        targetTrack: draft.lmsGoals?.targetTrack || 'All',
                        linkedinHandle: draft.lmsGoals?.linkedinHandle || '',
                        githubHandle: e.target.value,
                      },
                    })
                  }
                  placeholder="e.g., octocat"
                  className="w-full px-3.5 py-2 text-sm font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="prof-linkedin" className="block text-xs font-semibold text-[#09090B]">
                  LinkedIn Profile Slug
                </label>
                <input
                  id="prof-linkedin"
                  type="text"
                  maxLength={60}
                  value={draft.lmsGoals?.linkedinHandle || ''}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      lmsGoals: {
                        weeklyGoalHours: draft.lmsGoals?.weeklyGoalHours || 8,
                        targetTrack: draft.lmsGoals?.targetTrack || 'All',
                        githubHandle: draft.lmsGoals?.githubHandle || '',
                        linkedinHandle: e.target.value,
                      },
                    })
                  }
                  placeholder="e.g., in/security-engineer"
                  className="w-full px-3.5 py-2 text-sm font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>

              <div className="sm:col-span-2 space-y-1.5">
                <label htmlFor="prof-bio" className="block text-xs font-semibold text-[#09090B]">
                  Engineering Bio &amp; Focus Areas
                </label>
                <textarea
                  id="prof-bio"
                  rows={3}
                  maxLength={300}
                  value={draft.bio}
                  onChange={(e) => setDraft({ ...draft, bio: e.target.value })}
                  placeholder="Describe your offensive/defensive specialties, e.g., kernel hardening, SIEM engineering, PQC..."
                  className="w-full p-3.5 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>
            </div>

            <div className="space-y-2">
              <span className="block text-xs font-semibold text-[#09090B]">Avatar Crest Preset</span>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                {AVATAR_PRESETS.map((av) => {
                  const selected = draft.avatarPreset === av.id;
                  return (
                    <button
                      key={av.id}
                      type="button"
                      onClick={() => setDraft({ ...draft, avatarPreset: av.id })}
                      className={`p-3 rounded-lg border flex items-center gap-2.5 text-xs font-semibold transition-colors ${
                        selected
                          ? 'bg-[#09090B] border-[#09090B] text-white'
                          : 'bg-[#FAFAFA] border-zinc-200 text-[#09090B] hover:border-zinc-400'
                      }`}
                    >
                      <AvatarGlyph preset={av.id} className="w-7 h-7" />
                      <span>{av.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="pt-2 flex justify-end">
              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors"
              >
                <Save className="w-4 h-4" />
                <span>{saving ? 'Saving Profile...' : 'Save Profile & Sync Certificates'}</span>
              </button>
            </div>
          </div>

          {/* Account Security & Data Portability Sidebar */}
          <div className="lg:col-span-4 space-y-6">
            <div className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
              <div className="flex items-center gap-2 border-b border-zinc-200 pb-3">
                <ShieldCheck className="w-4 h-4 text-[#DC2626]" />
                <h2 className="font-display text-base font-bold text-[#09090B]">
                  Account &amp; Backup Controls
                </h2>
              </div>

              <div className="space-y-2 text-xs font-mono bg-[#FAFAFA] p-3.5 rounded-lg border border-zinc-200">
                <p>STATUS : {userSignedIn ? 'GOOGLE AUTH VERIFIED' : 'GUEST / LOCAL ONLY'}</p>
                <p className="truncate">UID    : {draft.uid || 'local-session'}</p>
                <p className="truncate">EMAIL  : {draft.email || 'Not linked'}</p>
              </div>

              <button
                type="button"
                disabled={summaryPdfBusy}
                onClick={() => void handleExportSummaryPdf('all')}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors disabled:opacity-50"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>{summaryPdfBusy ? 'Generating PDF Summary...' : 'Export Certs & Completions PDF'}</span>
              </button>

              <button
                type="button"
                onClick={handleExportJsonBackup}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-[#09090B] hover:bg-zinc-800 rounded-lg transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Full JSON Progress Backup</span>
              </button>

              {onImportBackup && (
                <>
                  <input
                    ref={backupFileInputRef}
                    type="file"
                    accept="application/json,.json"
                    onChange={(e) => void handleRestoreBackupFile(e)}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => backupFileInputRef.current?.click()}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 border border-zinc-200 rounded-lg transition-colors"
                  >
                    <Upload className="w-3.5 h-3.5" />
                    <span>Restore JSON Progress Backup</span>
                  </button>
                </>
              )}

              {!confirmReset ? (
                <button
                  type="button"
                  onClick={() => setConfirmReset(true)}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-[#DC2626] bg-red-50 hover:bg-red-100 border border-red-200 rounded-lg transition-colors"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset Local Progress</span>
                </button>
              ) : (
                <div className="p-3.5 rounded-lg bg-red-50 border border-red-300 space-y-2 text-xs">
                  <p className="font-semibold text-red-950">
                    Confirm clearing local lessons, labs, notes, and exam scores?
                  </p>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        onResetLocalProgress();
                        setConfirmReset(false);
                        setSavedBanner('Local progress state cleared.');
                      }}
                      className="flex-1 py-1.5 font-semibold bg-[#DC2626] text-white rounded-md"
                    >
                      Yes, Reset
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmReset(false)}
                      className="flex-1 py-1.5 font-semibold bg-white border border-zinc-300 text-[#09090B] rounded-md"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </form>
      )}

      {activeTab === 'settings' && (
        <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-6">
          <div className="flex items-center gap-2 border-b border-zinc-200 pb-4">
            <Settings className="w-4 h-4 text-[#DC2626]" />
            <h2 className="font-display text-lg font-bold text-[#09090B]">
              Workspace &amp; Telemetry Preferences
            </h2>
          </div>

          <div className="divide-y divide-zinc-100">
            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  D3 Global Threat Map Stream Speed
                </p>
                <p className="text-xs text-zinc-600">
                  Control default geodesic attack/defense animation tempo in the Catalog threat map.
                </p>
              </div>
              <div className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0">
                {(['1x', '2x'] as const).map((sp) => (
                  <button
                    key={sp}
                    type="button"
                    onClick={() => void handleTogglePref('threatMapSpeed', sp)}
                    className={`px-3.5 py-1.5 text-xs font-mono font-semibold rounded-md ${
                      draft.preferences.threatMapSpeed === sp
                        ? 'bg-[#09090B] text-white'
                        : 'text-zinc-700'
                    }`}
                  >
                    {sp}
                  </button>
                ))}
              </div>
            </div>

            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  Public Competition Leaderboard Visibility
                </p>
                <p className="text-xs text-zinc-600">
                  Publish your operator handle, rank, and non-PII competition XP to Season 1 standings.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.preferences.publicLeaderboard}
                onClick={() =>
                  void handleTogglePref('publicLeaderboard', !draft.preferences.publicLeaderboard)
                }
                className={`px-4 py-1.5 text-xs font-mono font-bold rounded-lg border transition-colors ${
                  draft.preferences.publicLeaderboard
                    ? 'bg-[#09090B] border-[#09090B] text-white'
                    : 'bg-zinc-100 border-zinc-300 text-zinc-600'
                }`}
              >
                {draft.preferences.publicLeaderboard ? 'ENABLED' : 'PRIVATE'}
              </button>
            </div>

            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  Reduced Motion Mode
                </p>
                <p className="text-xs text-zinc-600">
                  Pause automatic threat-map animations on load for focused telemetry inspection.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.preferences.reducedMotion}
                onClick={() =>
                  void handleTogglePref('reducedMotion', !draft.preferences.reducedMotion)
                }
                className={`px-4 py-1.5 text-xs font-mono font-bold rounded-lg border transition-colors ${
                  draft.preferences.reducedMotion
                    ? 'bg-[#DC2626] border-[#DC2626] text-white'
                    : 'bg-zinc-100 border-zinc-300 text-zinc-600'
                }`}
              >
                {draft.preferences.reducedMotion ? 'ON' : 'OFF'}
              </button>
            </div>

            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  Compact Density Tables
                </p>
                <p className="text-xs text-zinc-600">
                  Prefer higher row density in leaderboard and curriculum matrices.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.preferences.compactTables}
                onClick={() =>
                  void handleTogglePref('compactTables', !draft.preferences.compactTables)
                }
                className={`px-4 py-1.5 text-xs font-mono font-bold rounded-lg border transition-colors ${
                  draft.preferences.compactTables
                    ? 'bg-[#09090B] border-[#09090B] text-white'
                    : 'bg-zinc-100 border-zinc-300 text-zinc-600'
                }`}
              >
                {draft.preferences.compactTables ? 'COMPACT' : 'STANDARD'}
              </button>
            </div>

            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  Weekly CVE &amp; Season Digest Opt-In
                </p>
                <p className="text-xs text-zinc-600">
                  Store digest preference for curated CVE advisories and Season 1 competition alerts.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.preferences.emailDigest}
                onClick={() =>
                  void handleTogglePref('emailDigest', !draft.preferences.emailDigest)
                }
                className={`px-4 py-1.5 text-xs font-mono font-bold rounded-lg border transition-colors ${
                  draft.preferences.emailDigest
                    ? 'bg-[#09090B] border-[#09090B] text-white'
                    : 'bg-zinc-100 border-zinc-300 text-zinc-600'
                }`}
              >
                {draft.preferences.emailDigest ? 'SUBSCRIBED' : 'OFF'}
              </button>
            </div>

            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  C++20 Cyber-Range Terminal Output Detail
                </p>
                <p className="text-xs text-zinc-600">
                  Choose full forensic timing telemetry or streamlined terminal metadata in Remote Computers.
                </p>
              </div>
              <div className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0">
                {(['forensic', 'compact'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => void handleTogglePref('terminalVerbosity', mode)}
                    className={`px-3.5 py-1.5 text-xs font-mono font-semibold rounded-md capitalize ${
                      (draft.preferences.terminalVerbosity || 'forensic') === mode
                        ? 'bg-[#09090B] text-white'
                        : 'text-zinc-700'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            </div>

            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  Auto-Verify Defense Reminder After Patch
                </p>
                <p className="text-xs text-zinc-600">
                  Automatically prompt for defense validation checks whenever a remediation patch runs on a range host.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={draft.preferences.autoVerifyDefense !== false}
                onClick={() =>
                  void handleTogglePref(
                    'autoVerifyDefense',
                    !(draft.preferences.autoVerifyDefense !== false)
                  )
                }
                className={`px-4 py-1.5 text-xs font-mono font-bold rounded-lg border transition-colors ${
                  draft.preferences.autoVerifyDefense !== false
                    ? 'bg-[#09090B] border-[#09090B] text-white'
                    : 'bg-zinc-100 border-zinc-300 text-zinc-600'
                }`}
              >
                {draft.preferences.autoVerifyDefense !== false ? 'ENABLED' : 'MANUAL'}
              </button>
            </div>

            <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <p className="font-display text-sm font-bold text-[#09090B]">
                  Default International Certificate Edition
                </p>
                <p className="text-xs text-zinc-600">
                  Set your preferred visual edition inside Credential Studio &amp; PDF downloads.
                </p>
              </div>
              <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0">
                {(
                  [
                    { id: 'crimson', label: 'Crimson Classic' },
                    { id: 'obsidian', label: 'Obsidian Exec' },
                    { id: 'iso', label: 'ISO White-Paper' },
                  ] as const
                ).map((theme) => (
                  <button
                    key={theme.id}
                    type="button"
                    onClick={() => void handleTogglePref('certificateTheme', theme.id)}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-md whitespace-nowrap ${
                      (draft.preferences.certificateTheme || 'crimson') === theme.id
                        ? 'bg-[#DC2626] text-white'
                        : 'text-zinc-700'
                    }`}
                  >
                    {theme.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Client Runtime WebCrypto & Hardware Self-Check */}
          <div className="pt-4 border-t border-zinc-200 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="font-display text-base font-bold text-[#09090B] flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-[#DC2626]" />
                  <span>Browser Cryptography &amp; Hardware Bus Diagnostics</span>
                </h3>
                <p className="text-xs text-zinc-600">
                  Verify WebCrypto AES-256-GCM signing, WebUSB/WebSerial/BLE hardware bridge readiness, and local encrypted workspace quota.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void runRuntimeSecuritySelfCheck()}
                className="px-4 py-2 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg transition-colors whitespace-nowrap self-start sm:self-auto"
              >
                Run Hardware &amp; Crypto Self-Check
              </button>
            </div>

            {cryptoCheckResult && (
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs font-mono">
                <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[10px] text-zinc-500">AES-256-GCM</p>
                  <p className={`font-bold ${cryptoCheckResult.aesGcm ? 'text-emerald-700' : 'text-[#DC2626]'}`}>
                    {cryptoCheckResult.aesGcm ? 'VERIFIED' : 'BLOCKED'}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[10px] text-zinc-500">WEBUSB API</p>
                  <p className={`font-bold ${cryptoCheckResult.webUsb ? 'text-emerald-700' : 'text-zinc-600'}`}>
                    {cryptoCheckResult.webUsb ? 'READY' : 'UNSUPPORTED'}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[10px] text-zinc-500">WEBSERIAL UART</p>
                  <p className={`font-bold ${cryptoCheckResult.webSerial ? 'text-emerald-700' : 'text-zinc-600'}`}>
                    {cryptoCheckResult.webSerial ? 'READY' : 'UNSUPPORTED'}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[10px] text-zinc-500">BLE GATT</p>
                  <p className={`font-bold ${cryptoCheckResult.webBluetooth ? 'text-emerald-700' : 'text-zinc-600'}`}>
                    {cryptoCheckResult.webBluetooth ? 'READY' : 'UNSUPPORTED'}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[10px] text-zinc-500">LOCAL STATE</p>
                  <p className="font-bold text-[#09090B] tabular-nums">{cryptoCheckResult.storageKb}</p>
                </div>
                <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[10px] text-zinc-500">EPHEMERAL KEY</p>
                  <p className="font-bold text-[#09090B] truncate">{cryptoCheckResult.keyFingerprint}</p>
                </div>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
};
