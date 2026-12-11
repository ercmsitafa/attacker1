import React, { useMemo, useState } from 'react';
import {
  Award,
  CheckCircle2,
  Download,
  LogIn,
  LogOut,
  RotateCcw,
  Save,
  Settings,
  ShieldCheck,
  Trophy,
  User as UserIcon,
} from 'lucide-react';
import {
  AvatarPreset,
  Course,
  LearningProgressState,
  SkillPath,
  StudyNote,
  UserPreferences,
  UserProfileData,
} from '../types/curriculum';
import {
  EarnedCertificate,
  buildEarnedCertificates,
  buildEarnedPathDiplomas,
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
  onResetLocalProgress: () => void;
  onOpenAssessments: (courseId?: string) => void;
  onOpenCompetitions: () => void;
}

const AVATAR_PRESETS: { id: AvatarPreset; label: string }[] = [
  { id: 'crimson-shield', label: 'Crimson Shield' },
  { id: 'obsidian-node', label: 'Obsidian Node' },
  { id: 'cipher-grid', label: 'Cipher Grid' },
  { id: 'kernel-hex', label: 'Kernel Hex' },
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
  onResetLocalProgress,
  onOpenAssessments,
  onOpenCompetitions,
}) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'profile' | 'settings'>('overview');
  const [draft, setDraft] = useState<UserProfileData>(profile);
  const [saving, setSaving] = useState(false);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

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

  const handleTogglePref = async (key: keyof UserPreferences, val: boolean | '1x' | '2x') => {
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

  return (
    <div className="py-8 space-y-8">
      {/* Header Banner */}
      <div className="border-b border-zinc-200 pb-6 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="flex items-start gap-4">
          <AvatarGlyph preset={draft.avatarPreset} className="w-14 h-14 text-base" />
          <div>
            <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1">
              {rankTitle.toUpperCase()} · @{draft.handle || 'operator'}
            </p>
            <h1 className="font-display text-3xl font-bold text-[#09090B] tracking-tight">
              {draft.displayName || 'Security Practitioner'}
            </h1>
            <p className="text-xs text-zinc-600 mt-0.5">
              {draft.title}
              {draft.organization ? ` · ${draft.organization}` : ''} ·{' '}
              {userSignedIn ? `Cloud Verified (${draft.email})` : 'Local Workspace Session'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <div className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
            {(
              [
                { id: 'overview', label: 'Winning Progress & Certs' },
                { id: 'profile', label: 'Profile & Account' },
                { id: 'settings', label: 'Preferences' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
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
          <CheckCircle2 className="w-4 h-4 text-emerald-700" />
          <span>{savedBanner}</span>
        </div>
      )}

      {activeTab === 'overview' && (
        <div className="space-y-8">
          {/* Winning Progress Metrics Strip */}
          <section className="grid grid-cols-2 lg:grid-cols-5 gap-px bg-zinc-200 border border-zinc-200 rounded-xl overflow-hidden">
            <div className="bg-white p-5">
              <p className="text-xs text-zinc-500 mb-1">Career XP &amp; Tier</p>
              <p className="font-display text-xl font-bold text-[#DC2626] tabular-nums">
                {compositeXp.toLocaleString()} XP
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">{rankTitle}</p>
            </div>
            <div className="bg-white p-5">
              <p className="text-xs text-zinc-500 mb-1">Lessons &amp; Matrix Drills</p>
              <p className="font-display text-xl font-bold text-[#09090B] tabular-nums">
                {progress.completedLessons.length} / {totalLessons}
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">{completedMatrixCount} drills logged</p>
            </div>
            <div className="bg-white p-5">
              <p className="text-xs text-zinc-500 mb-1">Hands-On Security Labs</p>
              <p className="font-display text-xl font-bold text-[#09090B] tabular-nums">
                {progress.completedLabs.length} / 20
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">{flagsCount} / 24 range flags</p>
            </div>
            <div className="bg-white p-5">
              <p className="text-xs text-zinc-500 mb-1">Competition Wins &amp; Streak</p>
              <p className="font-display text-xl font-bold text-[#09090B] tabular-nums flex items-center gap-1.5">
                <Trophy className="w-4 h-4 text-[#DC2626]" />
                <span>
                  {progress.winsCount || 0} Wins · {progress.streakDays || 1}d
                </span>
              </p>
              <p className="text-[11px] text-zinc-500 mt-0.5">
                {(progress.solvedChallenges || []).length} CTF challenges solved
              </p>
            </div>
            <div className="bg-white p-5">
              <p className="text-xs text-zinc-500 mb-1">Verified Credentials</p>
              <p className="font-display text-xl font-bold text-emerald-700 tabular-nums">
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
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onOpenCompetitions}
                  className="px-3.5 py-2 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg"
                >
                  Enter Competitions
                </button>
                <button
                  type="button"
                  onClick={() => onOpenAssessments()}
                  className="px-3.5 py-2 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg"
                >
                  Open Credential Studio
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
                  Complete all lessons, pass the hands-on lab, and score 80%+ on the course exam to unlock an interactive QR-signed PDF certificate with your marks breakdown.
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {earnedCertificates.map((cert) => (
                  <div
                    key={cert.credentialId}
                    className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] flex items-start justify-between gap-4"
                  >
                    <div className="flex items-start gap-3">
                      <RedlineLogoMark className="w-10 h-10 shrink-0" />
                      <div className="space-y-1">
                        <p className="text-xs font-mono font-bold text-[#DC2626]">
                          {cert.courseCode} · {cert.honors ? 'PASSED WITH HONORS' : 'PASSED'} · {cert.compositeMark}% ({cert.gradeBand})
                        </p>
                        <p className="font-display text-sm font-bold text-[#09090B]">
                          {cert.courseTitle}
                        </p>
                        <p className="text-[11px] font-mono text-zinc-500">
                          {cert.credentialId} · Issued {cert.issuedDate}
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
                onClick={handleExportJsonBackup}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-[#09090B] hover:bg-zinc-800 rounded-lg transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Full JSON Progress Backup</span>
              </button>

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

            <div className="py-4 flex items-center justify-between gap-4">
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

            <div className="py-4 flex items-center justify-between gap-4">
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

            <div className="py-4 flex items-center justify-between gap-4">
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

            <div className="py-4 flex items-center justify-between gap-4">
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
          </div>
        </section>
      )}
    </div>
  );
};
