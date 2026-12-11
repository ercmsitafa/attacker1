import React, { useEffect, useMemo, useState } from 'react';
import {
  Award,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  FileText,
  Printer,
  QrCode,
  RotateCcw,
  Search,
  ShieldCheck,
  Timer,
} from 'lucide-react';
import {
  CertificateTheme,
  Course,
  CourseTrack,
  LearningProgressState,
  SkillPath,
} from '../types/curriculum';
import { computeCourseCompletion, gradeExam } from '../utils/courseProgress';
import { getAllMatrixModules } from '../data/moduleMatrix';
import { RedlineLogoMark } from './RedlineLogoMark';
import {
  EarnedCertificate,
  buildCourseCompletionLedger,
  buildEarnedCertificates,
  buildEarnedPathDiplomas,
  buildMarkdownCredentialBadge,
  buildVerificationUrl,
  exportCertificateToPdf,
  exportDiplomaToPdf,
  exportPortfolioSummaryPdf,
  exportTranscriptToPdf,
  generateQrDataUrl,
  renderCertificatePngWithQr,
  verifyCredentialId,
} from '../utils/certificateEngine';

interface AssessmentsViewProps {
  courses: Course[];
  paths: SkillPath[];
  initialCourseId?: string;
  initialVerifyQuery?: string;
  initialVerifySignature?: string;
  progress: LearningProgressState;
  learnerName: string | null;
  learnerHandle?: string;
  learnerEmail?: string;
  learnerTitle?: string;
  learnerOrganization?: string;
  learnerGithub?: string;
  learnerLinkedIn?: string;
  initialCertTheme?: CertificateTheme;
  onRecordExamScore: (courseId: string, scorePercent: number) => void;
  onOpenCourse: (courseId: string) => void;
  onOpenLab?: (labId: Course['labId']) => void;
  onSaveRecipientName?: (name: string) => void;
}

interface DrillQuestion {
  id: string;
  sourceLabel: string;
  domain: string;
  prompt: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

const TRACK_OPTIONS: (CourseTrack | 'All')[] = [
  'All',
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

export const AssessmentsView: React.FC<AssessmentsViewProps> = ({
  courses,
  paths,
  initialCourseId,
  initialVerifyQuery,
  initialVerifySignature,
  progress,
  learnerName,
  learnerHandle,
  learnerEmail,
  learnerTitle,
  learnerOrganization,
  learnerGithub,
  learnerLinkedIn,
  initialCertTheme = 'crimson',
  onRecordExamScore,
  onOpenCourse,
  onOpenLab,
  onSaveRecipientName,
}) => {
  const [viewMode, setViewMode] = useState<'exams' | 'quiz-drill' | 'readiness'>('exams');
  const [selectedCourseId, setSelectedCourseId] = useState<string>(
    initialCourseId || courses[0].id
  );
  const [courseTrackFilter, setCourseTrackFilter] = useState<CourseTrack | 'All'>('All');
  const [courseSearch, setCourseSearch] = useState('');

  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [submitted, setSubmitted] = useState(false);

  const [customRecipient, setCustomRecipient] = useState<string>(
    learnerName || 'Security Practitioner'
  );
  const [certTab, setCertTab] = useState<'preview' | 'marks' | 'proof'>('preview');
  const [certTheme, setCertTheme] = useState<CertificateTheme>(initialCertTheme);
  const [verifyQuery, setVerifyQuery] = useState(initialVerifyQuery || '');
  const [verifyFeedback, setVerifyFeedback] = useState<ReturnType<
    typeof verifyCredentialId
  > | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [pdfBusy, setPdfBusy] = useState(false);
  const [transcriptBusy, setTranscriptBusy] = useState(false);
  const [summaryPdfBusy, setSummaryPdfBusy] = useState(false);
  const [copiedVerifyUrl, setCopiedVerifyUrl] = useState(false);
  const [copiedMarkdown, setCopiedMarkdown] = useState(false);

  // Sync recipient name if profile certificateName updates from Account Hub
  useEffect(() => {
    if (learnerName && learnerName.trim()) {
      setCustomRecipient(learnerName.trim());
    }
  }, [learnerName]);

  // Timed Track Quiz Drill Simulator state
  const [drillTrack, setDrillTrack] = useState<CourseTrack | 'All'>('All');
  const [drillSeed, setDrillSeed] = useState<number>(1);
  const [drillAnswers, setDrillAnswers] = useState<Record<string, number>>({});
  const [drillSubmitted, setDrillSubmitted] = useState(false);
  const [drillElapsedSec, setDrillElapsedSec] = useState(0);

  const course = courses.find((c) => c.id === selectedCourseId) || courses[0];
  const completion = computeCourseCompletion(course, progress);

  const visibleCourses = useMemo(() => {
    const q = courseSearch.trim().toLowerCase();
    return courses.filter((c) => {
      if (courseTrackFilter !== 'All' && c.track !== courseTrackFilter) return false;
      if (!q) return true;
      return (
        c.code.toLowerCase().includes(q) ||
        c.title.toLowerCase().includes(q) ||
        c.track.toLowerCase().includes(q)
      );
    });
  }, [courses, courseTrackFilter, courseSearch]);

  const earnedCertificates = useMemo(
    () => buildEarnedCertificates(courses, progress, customRecipient),
    [courses, progress, customRecipient]
  );

  const earnedDiplomas = useMemo(
    () => buildEarnedPathDiplomas(paths, courses, progress, customRecipient),
    [paths, courses, progress, customRecipient]
  );

  const readinessLedger = useMemo(
    () => buildCourseCompletionLedger(courses, progress, earnedCertificates),
    [courses, progress, earnedCertificates]
  );

  const activeCertificate: EarnedCertificate | undefined = earnedCertificates.find(
    (c) => c.courseId === course.id
  );

  // Auto-run verification lookup when arriving via QR link (?verify=...)
  useEffect(() => {
    if (initialVerifyQuery) {
      setVerifyQuery(initialVerifyQuery);
      setVerifyFeedback(
        verifyCredentialId(
          initialVerifyQuery,
          earnedCertificates,
          initialVerifySignature
        )
      );
    }
  }, [initialVerifyQuery, initialVerifySignature, earnedCertificates]);

  // Generate live QR code for the active earned certificate
  useEffect(() => {
    let active = true;
    if (!activeCertificate) {
      setQrDataUrl('');
      return;
    }
    void generateQrDataUrl(activeCertificate)
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {
        if (active) setQrDataUrl('');
      });
    return () => {
      active = false;
    };
  }, [activeCertificate]);

  // Timer tick for Quiz Drill mode
  useEffect(() => {
    if (viewMode !== 'quiz-drill' || drillSubmitted) return;
    const id = window.setInterval(() => {
      setDrillElapsedSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(id);
  }, [viewMode, drillSubmitted]);

  const drillQuestions = useMemo<DrillQuestion[]>(() => {
    const coursePool: DrillQuestion[] = courses
      .filter((c) => drillTrack === 'All' || c.track === drillTrack)
      .flatMap((c) =>
        c.exam.map((q) => ({
          id: `${c.code}-${q.id}`,
          sourceLabel: `${c.code} · Exam Bank`,
          domain: q.domain,
          prompt: `${q.scenario} — ${q.question}`,
          options: q.options,
          correctIndex: q.correctIndex,
          explanation: q.explanation,
        }))
      );

    const matrixPool: DrillQuestion[] = getAllMatrixModules()
      .filter((m) => drillTrack === 'All' || m.track === drillTrack)
      .slice(0, 60)
      .map((m) => ({
        id: m.id,
        sourceLabel: `${m.code} · Drill Matrix`,
        domain: m.domain,
        prompt: m.checkQuestion,
        options: m.checkOptions,
        correctIndex: m.correctIndex,
        explanation: m.rationale,
      }));

    const combined = [...coursePool, ...matrixPool];
    // Deterministic seeded selection so user can reshuffle cleanly
    const step = Math.max(1, Math.floor(combined.length / 10));
    const offset = (drillSeed * 3) % Math.max(1, combined.length);
    const chosen: DrillQuestion[] = [];
    const seen = new Set<string>();
    for (let i = 0; i < combined.length && chosen.length < 10; i++) {
      const idx = (offset + i * step) % combined.length;
      const item = combined[idx];
      if (!seen.has(item.id)) {
        seen.add(item.id);
        chosen.push(item);
      }
    }
    return chosen;
  }, [courses, drillTrack, drillSeed]);

  const drillCorrectCount = drillQuestions.filter(
    (q) => drillAnswers[q.id] === q.correctIndex
  ).length;
  const drillScorePercent =
    drillQuestions.length > 0
      ? Math.round((drillCorrectCount / drillQuestions.length) * 100)
      : 0;

  const gradingResult = useMemo(
    () => (submitted ? gradeExam(course.exam, answers) : null),
    [submitted, course.exam, answers]
  );

  const allAnswered = course.exam.every((q) => typeof answers[q.id] === 'number');

  const handleSelectCourse = (courseId: string) => {
    setSelectedCourseId(courseId);
    setAnswers({});
    setSubmitted(false);
  };

  const handleSubmitExam = (e: React.FormEvent) => {
    e.preventDefault();
    if (!allAnswered) return;
    const res = gradeExam(course.exam, answers);
    setSubmitted(true);
    onRecordExamScore(course.id, res.scorePercent);
  };

  const handleDownloadPng = async (cert: EarnedCertificate) => {
    const dataUrl = await renderCertificatePngWithQr(cert, certTheme);
    if (!dataUrl) return;
    const link = document.createElement('a');
    link.href = dataUrl;
    link.download = `${cert.credentialId}.png`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleDownloadPdf = async (cert: EarnedCertificate) => {
    setPdfBusy(true);
    try {
      await exportCertificateToPdf(cert, certTheme);
    } finally {
      setPdfBusy(false);
    }
  };

  const totalLessonsAll = useMemo(
    () =>
      courses.reduce(
        (acc, c) => acc + c.modules.reduce((mAcc, m) => mAcc + m.lessons.length, 0),
        0
      ),
    [courses]
  );

  const handleDownloadTranscript = async () => {
    setTranscriptBusy(true);
    try {
      await exportTranscriptToPdf({
        recipientName: customRecipient,
        handle: learnerHandle || 'operator',
        title: learnerTitle || 'Security Engineer',
        organization: learnerOrganization || 'Independent Lab',
        earnedCertificates,
        earnedDiplomas,
        totalLessonsCompleted: progress.completedLessons.length,
        totalLessonsCount: totalLessonsAll,
        totalLabsCompleted: progress.completedLabs.length,
        flagsCapturedCount: (progress.capturedFlags || []).length,
        ctfSolvedCount: (progress.solvedChallenges || []).length,
        competitionPoints: progress.competitionPoints || 0,
      });
    } finally {
      setTranscriptBusy(false);
    }
  };

  const handleDownloadPortfolioSummary = async () => {
    setSummaryPdfBusy(true);
    try {
      await exportPortfolioSummaryPdf({
        recipientName: customRecipient,
        handle: learnerHandle || 'operator',
        email: learnerEmail,
        title: learnerTitle || 'Security Engineer',
        organization: learnerOrganization || 'Independent Lab',
        githubHandle: learnerGithub,
        linkedinHandle: learnerLinkedIn,
        courses,
        paths,
        progress,
        earnedCertificates,
        earnedDiplomas,
        scope: 'all',
      });
    } finally {
      setSummaryPdfBusy(false);
    }
  };

  const handleCopyVerifyLink = (cert: EarnedCertificate) => {
    const url = buildVerificationUrl(window.location.origin, cert);
    void navigator.clipboard?.writeText(url);
    setCopiedVerifyUrl(true);
    window.setTimeout(() => setCopiedVerifyUrl(false), 1800);
  };

  const handleCopyMarkdownBadge = (cert: EarnedCertificate) => {
    const md = buildMarkdownCredentialBadge(cert, window.location.origin);
    void navigator.clipboard?.writeText(md);
    setCopiedMarkdown(true);
    window.setTimeout(() => setCopiedMarkdown(false), 1800);
  };

  const formatTimer = (sec: number) => {
    const m = Math.floor(sec / 60)
      .toString()
      .padStart(2, '0');
    const s = (sec % 60).toString().padStart(2, '0');
    return `${m}:${s}`;
  };

  return (
    <div className="py-8 space-y-8">
      <div className="border-b border-zinc-200 pb-6 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-2">
            INTERNATIONAL SCORE-DRIVEN CREDENTIALS · NIST / ISO-27001 / MITRE
          </p>
          <h1 className="font-display text-3xl font-bold text-[#09090B] tracking-tight">
            Technical Assessments, Transcripts &amp; PDF Certificates
          </h1>
          <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
            Earn internationally aligned, QR-signed PDF certificates driven by your exam, lab, curriculum, range flag, and competition scores across {courses.length} courses.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0 max-w-full">
          <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
            <button
              type="button"
              onClick={() => setViewMode('exams')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                viewMode === 'exams'
                  ? 'bg-[#09090B] text-white'
                  : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              Course Exams &amp; PDF Certs
            </button>
            <button
              type="button"
              onClick={() => setViewMode('quiz-drill')}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                viewMode === 'quiz-drill'
                  ? 'bg-[#DC2626] text-white'
                  : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              <Timer className="w-3.5 h-3.5" />
              <span>Timed Practice Quiz</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('readiness')}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                viewMode === 'readiness'
                  ? 'bg-[#09090B] text-white'
                  : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              <Award className="w-3.5 h-3.5" />
              <span>Readiness Matrix</span>
            </button>
          </div>
          <button
            type="button"
            disabled={summaryPdfBusy}
            onClick={() => void handleDownloadPortfolioSummary()}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{summaryPdfBusy ? 'Exporting...' : 'Certs & Courses PDF'}</span>
          </button>
          <button
            type="button"
            disabled={transcriptBusy}
            onClick={() => void handleDownloadTranscript()}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-white border border-zinc-300 hover:border-[#09090B] rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
          >
            <FileText className="w-3.5 h-3.5 text-[#DC2626]" />
            <span>{transcriptBusy ? 'Exporting...' : 'Transcript PDF'}</span>
          </button>
          <span className="text-xs font-mono text-zinc-700 tabular-nums whitespace-nowrap">
            {earnedCertificates.length}/{courses.length} Certs · {earnedCertificates.reduce((s, c) => s + c.cpeCredits, 0)} CPE
          </span>
        </div>
      </div>

      {viewMode === 'readiness' ? (
        <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 pb-4">
            <div>
              <p className="text-xs font-mono font-semibold text-[#DC2626]">
                ALL {courses.length} COURSES · CERTIFICATION PREREQUISITE AUDIT
              </p>
              <h2 className="font-display text-xl font-bold text-[#09090B]">
                International Credential Readiness Matrix
              </h2>
              <p className="text-xs text-zinc-600">
                Complete all course lessons, pass the interactive security lab, and score 80%+ on the assessment to mint a QR-verified credential.
              </p>
            </div>
            <span className="text-xs font-mono font-bold text-[#09090B] tabular-nums">
              Unlocked: {earnedCertificates.length} / {courses.length}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {readinessLedger.map((rec) => {
              const targetCourse = courses.find((c) => c.id === rec.courseId);
              return (
                <div
                  key={rec.courseId}
                  className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] flex flex-col justify-between gap-3"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                      <span className="font-bold text-[#DC2626]">{rec.courseCode} · {rec.track}</span>
                      <span
                        className={`font-bold tabular-nums ${
                          rec.certificateEarned ? 'text-emerald-700' : 'text-[#09090B]'
                        }`}
                      >
                        {rec.statusLabel} ({rec.percentComplete}%)
                      </span>
                    </div>
                    <p className="font-display text-sm font-bold text-[#09090B]">{rec.courseTitle}</p>
                    <p className="text-[11px] font-mono text-zinc-600">
                      Lessons: {rec.completedLessons}/{rec.totalLessons} · Lab: {rec.labCompleted ? 'PASS' : 'PEND'} · Exam: {rec.examBestScore !== null ? `${rec.examBestScore}%` : '—'}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    {rec.completedLessons < rec.totalLessons && (
                      <button
                        type="button"
                        onClick={() => onOpenCourse(rec.courseId)}
                        className="px-2.5 py-1 text-[11px] font-semibold bg-white border border-zinc-200 hover:border-[#09090B] rounded-md"
                      >
                        Finish Lessons
                      </button>
                    )}
                    {!rec.labCompleted && onOpenLab && targetCourse && (
                      <button
                        type="button"
                        onClick={() => onOpenLab(targetCourse.labId)}
                        className="px-2.5 py-1 text-[11px] font-semibold bg-white border border-zinc-200 hover:border-[#09090B] rounded-md"
                      >
                        Pass Lab
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        handleSelectCourse(rec.courseId);
                        setViewMode('exams');
                      }}
                      className="px-3 py-1 text-[11px] font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-md transition-colors"
                    >
                      {rec.certificateEarned ? 'Inspect Credential' : 'Attempt Exam'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      ) : viewMode === 'quiz-drill' ? (
        /* TIMED TRACK QUIZ & DRILL SIMULATOR */
        <section className="space-y-6">
          <div className="bg-white border border-zinc-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1">
              <p className="text-xs font-mono font-semibold text-[#DC2626]">
                CROSS-DISCIPLINE READINESS SIMULATOR
              </p>
              <h2 className="font-display text-xl font-bold text-[#09090B]">
                10-Question Timed Cybersecurity Practice Drill
              </h2>
              <p className="text-xs text-zinc-600">
                Drawn dynamically across all {courses.length} course exams and module drills for high-intensity scenario rehearsal.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <label htmlFor="drill-track-select" className="sr-only">
                Practice Quiz Track
              </label>
              <select
                id="drill-track-select"
                value={drillTrack}
                onChange={(e) => {
                  setDrillTrack(e.target.value as CourseTrack | 'All');
                  setDrillAnswers({});
                  setDrillSubmitted(false);
                  setDrillElapsedSec(0);
                }}
                className="px-3 py-2 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg font-medium"
              >
                {TRACK_OPTIONS.map((t) => (
                  <option key={t} value={t}>
                    {t === 'All' ? 'All 10 Security Tracks' : t}
                  </option>
                ))}
              </select>

              <span className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#09090B] text-white font-mono text-xs tabular-nums">
                <Clock className="w-3.5 h-3.5 text-[#DC2626]" />
                <span>{formatTimer(drillElapsedSec)}</span>
              </span>

              <button
                type="button"
                onClick={() => {
                  setDrillSeed((s) => s + 1);
                  setDrillAnswers({});
                  setDrillSubmitted(false);
                  setDrillElapsedSec(0);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>New Question Set</span>
              </button>
            </div>
          </div>

          {drillSubmitted && (
            <div
              className={`p-6 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                drillScorePercent >= 80
                  ? 'bg-emerald-50 border-emerald-300 text-emerald-950'
                  : 'bg-red-50 border-red-300 text-red-950'
              }`}
            >
              <div>
                <p className="font-display text-xl font-bold tabular-nums">
                  Drill Score: {drillScorePercent}% ({drillCorrectCount}/{drillQuestions.length} correct) in {formatTimer(drillElapsedSec)}
                </p>
                <p className="text-xs mt-1">
                  Inspect each explanation below or generate a fresh randomized 10-question drill.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setDrillSeed((s) => s + 1);
                  setDrillAnswers({});
                  setDrillSubmitted(false);
                  setDrillElapsedSec(0);
                }}
                className="px-4 py-2 text-xs font-semibold bg-[#09090B] text-white rounded-lg hover:bg-[#DC2626] shrink-0"
              >
                Start Next Drill Set
              </button>
            </div>
          )}

          <div className="space-y-4">
            {drillQuestions.map((dq, idx) => {
              const chosen = drillAnswers[dq.id];
              const isRight = chosen === dq.correctIndex;
              return (
                <div
                  key={dq.id}
                  className="bg-white border border-zinc-200 rounded-xl p-6 space-y-3"
                >
                  <div className="flex items-center justify-between gap-2 text-xs font-mono text-zinc-500">
                    <span>
                      Drill #{idx + 1} · {dq.sourceLabel} · {dq.domain}
                    </span>
                    {drillSubmitted && (
                      <span
                        className={`font-bold ${
                          isRight ? 'text-emerald-700' : 'text-[#DC2626]'
                        }`}
                      >
                        {isRight ? 'CORRECT' : 'INCORRECT'}
                      </span>
                    )}
                  </div>
                  <p className="font-display text-base font-bold text-[#09090B]">
                    {dq.prompt}
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {dq.options.map((opt, optIdx) => {
                      const checked = chosen === optIdx;
                      let borderCls = 'border-zinc-200 bg-white hover:border-zinc-400';
                      if (drillSubmitted) {
                        if (optIdx === dq.correctIndex) {
                          borderCls = 'border-emerald-500 bg-emerald-50';
                        } else if (checked) {
                          borderCls = 'border-[#DC2626] bg-red-50';
                        }
                      } else if (checked) {
                        borderCls = 'border-[#09090B] bg-zinc-50';
                      }
                      return (
                        <button
                          key={optIdx}
                          type="button"
                          disabled={drillSubmitted}
                          onClick={() =>
                            setDrillAnswers({ ...drillAnswers, [dq.id]: optIdx })
                          }
                          className={`text-left p-3 rounded-lg border text-xs transition-colors ${borderCls}`}
                        >
                          {opt}
                        </button>
                      );
                    })}
                  </div>
                  {drillSubmitted && (
                    <p className="text-xs text-zinc-700 bg-zinc-50 border border-zinc-200 rounded-lg p-3">
                      <span className="font-semibold text-[#09090B]">Rationale: </span>
                      {dq.explanation}
                    </p>
                  )}
                </div>
              );
            })}
          </div>

          {!drillSubmitted && (
            <div className="flex items-center justify-between gap-4">
              <span className="text-xs text-zinc-500 tabular-nums">
                Answered {Object.keys(drillAnswers).length} of {drillQuestions.length}
              </span>
              <button
                type="button"
                disabled={Object.keys(drillAnswers).length < drillQuestions.length}
                onClick={() => setDrillSubmitted(true)}
                className="inline-flex items-center gap-2 px-6 py-3 text-sm font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] disabled:opacity-40 transition-colors"
              >
                <CheckCircle2 className="w-4 h-4" />
                <span>Grade Timed Practice Drill</span>
              </button>
            </div>
          )}
        </section>
      ) : (
        /* COURSE CERTIFICATION EXAMS & QR PDF CREDENTIAL STUDIO */
        <>
          {/* Credential Studio: Name Customization + Verification Registry */}
          <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 bg-white border border-zinc-200 rounded-xl p-6">
            <div className="lg:col-span-5 space-y-2">
              <label htmlFor="cert-recipient-name" className="block text-xs font-semibold text-[#09090B]">
                Certificate Holder Name (Bound Into QR &amp; PDF Signature)
              </label>
              <div className="flex gap-2">
                <input
                  id="cert-recipient-name"
                  type="text"
                  maxLength={80}
                  value={customRecipient}
                  onChange={(e) => setCustomRecipient(e.target.value)}
                  placeholder="Enter full name for certificate..."
                  className="flex-1 px-3.5 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
                {onSaveRecipientName && (
                  <button
                    type="button"
                    onClick={() => onSaveRecipientName(customRecipient)}
                    className="px-3.5 py-2 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg border border-zinc-200 transition-colors whitespace-nowrap"
                  >
                    Save to Profile
                  </button>
                )}
              </div>
              <p className="text-xs text-zinc-500">
                Verification serials and SHA-256 board signatures bind deterministically to holder name, course code, and score.
              </p>
            </div>

            <div className="lg:col-span-7 space-y-2">
              <label htmlFor="credential-verify-input" className="block text-xs font-semibold text-[#09090B]">
                Verify Credential ID, Signature Digest, or QR Verification URL
              </label>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  id="credential-verify-input"
                  type="text"
                  value={verifyQuery}
                  onChange={(e) => setVerifyQuery(e.target.value)}
                  placeholder="Paste RLA-2026-SEC301-... or SIG-SHA256-... or QR URL"
                  className="flex-1 px-3.5 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
                <button
                  type="button"
                  onClick={() =>
                    setVerifyFeedback(
                      verifyCredentialId(verifyQuery, earnedCertificates, initialVerifySignature)
                    )
                  }
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Verify Credential</span>
                </button>
              </div>
              {verifyFeedback && (
                <p
                  className={`text-xs font-medium ${
                    verifyFeedback.valid ? 'text-emerald-700' : 'text-[#DC2626]'
                  }`}
                >
                  {verifyFeedback.message}
                </p>
              )}
            </div>
          </section>

          {/* Search & Track Filter for All Course Assessments */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search
                className="w-4 h-4 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="exam-course-search" className="sr-only">
                Filter course exams
              </label>
              <input
                id="exam-course-search"
                type="search"
                value={courseSearch}
                onChange={(e) => setCourseSearch(e.target.value)}
                placeholder="Search SEC-101..SEC-424 or topic..."
                className="w-full pl-9 pr-3 py-2 text-xs bg-white border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
              />
            </div>

            <div className="flex items-center gap-2">
              <label htmlFor="exam-track-filter" className="sr-only">
                Filter exams by track
              </label>
              <select
                id="exam-track-filter"
                value={courseTrackFilter}
                onChange={(e) =>
                  setCourseTrackFilter(e.target.value as CourseTrack | 'All')
                }
                className="px-3 py-2 text-xs bg-white border border-zinc-200 rounded-lg font-medium"
              >
                {TRACK_OPTIONS.map((t) => (
                  <option key={t} value={t}>
                    {t === 'All' ? `All ${courses.length} Course Exams` : t}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Course Selector Tabs */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {visibleCourses.map((c) => {
              const sum = computeCourseCompletion(c, progress);
              const isCurrent = c.id === course.id;
              return (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => handleSelectCourse(c.id)}
                  className={`text-left p-4 rounded-xl border transition-colors ${
                    isCurrent
                      ? 'bg-[#09090B] border-[#09090B] text-white'
                      : 'bg-white border-zinc-200 text-[#09090B] hover:border-zinc-400'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs font-mono mb-1">
                    <span className="text-[#DC2626] font-semibold">{c.code}</span>
                    <span className="tabular-nums">
                      {sum.certificateEarned
                        ? `CERTIFIED · ${sum.examBestScore}%`
                        : sum.examBestScore !== null
                        ? `Best: ${sum.examBestScore}%`
                        : 'Not Attempted'}
                    </span>
                  </div>
                  <p className="font-display text-sm font-bold leading-snug">{c.title}</p>
                </button>
              );
            })}
          </div>

          {/* Earned Certificates Interactive Quick-Switch Gallery */}
          {earnedCertificates.length > 0 && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-base font-bold text-[#09090B]">
                  Your Earned Certificates ({earnedCertificates.length})
                </h2>
                <span className="text-xs font-mono text-zinc-500">
                  Holder: {customRecipient || 'Security Practitioner'}
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {earnedCertificates.map((cert) => {
                  const isFocused = cert.courseId === course.id;
                  return (
                    <button
                      key={cert.credentialId}
                      type="button"
                      onClick={() => handleSelectCourse(cert.courseId)}
                      className={`text-left p-4 rounded-xl border transition-colors flex items-start gap-3 ${
                        isFocused
                          ? 'bg-[#09090B] border-[#09090B] text-white'
                          : 'bg-white border-zinc-200 hover:border-zinc-400 text-[#09090B]'
                      }`}
                    >
                      <RedlineLogoMark className="w-9 h-9 shrink-0" />
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                          <span className="font-bold text-[#DC2626]">{cert.courseCode}</span>
                          <span className="font-bold text-emerald-500 tabular-nums">
                            PASSED · {cert.compositeMark}% ({cert.gradeBand})
                          </span>
                        </div>
                        <p className="font-display text-xs font-bold truncate">{cert.courseTitle}</p>
                        <p className={`text-[11px] font-mono truncate ${isFocused ? 'text-zinc-400' : 'text-zinc-500'}`}>
                          {cert.credentialId}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>
          )}

          {/* Credential Progress Checklist or Interactive QR-Signed Certificate Document */}
          {activeCertificate ? (
            <div
              className={`border-2 rounded-xl overflow-hidden transition-colors ${
                certTheme === 'obsidian'
                  ? 'bg-[#0C0C0F] border-zinc-700 text-white'
                  : certTheme === 'iso'
                  ? 'bg-[#F8FAFC] border-slate-700 text-[#09090B]'
                  : 'bg-white border-[#09090B] text-[#09090B]'
              }`}
            >
              <div className={`h-2.5 ${certTheme === 'iso' ? 'bg-slate-900' : 'bg-[#DC2626]'}`} />
              <div className="p-6 sm:p-8 space-y-6">
                {/* Interactive Certificate Top Bar with Brand Logo, Pass Stamp, Edition Switcher & Studio Tabs */}
                <div
                  className={`flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b pb-5 ${
                    certTheme === 'obsidian' ? 'border-zinc-800' : 'border-zinc-200'
                  }`}
                >
                  <div className="flex items-center gap-3.5">
                    <RedlineLogoMark className="w-12 h-12 shrink-0" />
                    <div>
                      <p
                        className={`font-display text-lg font-bold tracking-tight ${
                          certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'
                        }`}
                      >
                        REDLINE ACADEMY
                      </p>
                      <p className="text-xs font-mono font-bold text-[#DC2626]">
                        OFFICIAL ENGINEERING CREDENTIAL · {activeCertificate.courseCode}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 max-w-full">
                    <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
                      {(
                        [
                          { id: 'crimson', label: 'Crimson' },
                          { id: 'obsidian', label: 'Obsidian' },
                          { id: 'iso', label: 'ISO Spec' },
                        ] as const
                      ).map((ed) => (
                        <button
                          key={ed.id}
                          type="button"
                          onClick={() => setCertTheme(ed.id)}
                          className={`px-2.5 py-1 text-[11px] font-semibold rounded transition-colors whitespace-nowrap shrink-0 ${
                            certTheme === ed.id
                              ? 'bg-[#DC2626] text-white'
                              : 'text-zinc-700 hover:text-[#09090B]'
                          }`}
                        >
                          {ed.label}
                        </button>
                      ))}
                    </div>

                    <div className="px-3.5 py-2 bg-[#09090B] text-white rounded-lg border-t-4 border-[#DC2626] font-mono text-xs tabular-nums">
                      <span className="font-bold text-emerald-400">
                        {activeCertificate.internationalTier.toUpperCase()}
                      </span>
                      <span className="text-zinc-300 ml-2">
                        · {activeCertificate.compositeMark}% ({activeCertificate.gradeBand}) · {activeCertificate.cpeCredits} CPE
                      </span>
                    </div>

                    <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
                      {(
                        [
                          { id: 'preview', label: 'Credential' },
                          { id: 'marks', label: 'Marks & Standards' },
                          { id: 'proof', label: 'Crypto Proof' },
                        ] as const
                      ).map((tab) => (
                        <button
                          key={tab.id}
                          type="button"
                          onClick={() => setCertTab(tab.id)}
                          className={`px-2.5 py-1 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                            certTab === tab.id
                              ? 'bg-[#09090B] text-white'
                              : 'text-zinc-700 hover:text-[#09090B]'
                          }`}
                        >
                          {tab.label}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {certTab === 'preview' && (
                  <div
                    className={`flex flex-col lg:flex-row lg:items-start justify-between gap-6 border-b pb-6 ${
                      certTheme === 'obsidian' ? 'border-zinc-800' : 'border-zinc-200'
                    }`}
                  >
                    <div className="space-y-3 flex-1">
                      <p
                        className={`text-xs font-mono uppercase tracking-wider ${
                          certTheme === 'obsidian' ? 'text-zinc-400' : 'text-zinc-500'
                        }`}
                      >
                        This International Credential Certifies That
                      </p>
                      <h2
                        className={`font-display text-3xl sm:text-4xl font-bold tracking-tight ${
                          certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'
                        }`}
                      >
                        {activeCertificate.recipientName}
                      </h2>
                      <p
                        className={`text-sm leading-relaxed max-w-2xl ${
                          certTheme === 'obsidian' ? 'text-zinc-300' : 'text-zinc-600'
                        }`}
                      >
                        Has completed all technical curriculum modules, hands-on exploit &amp; defense lab evaluations, and passed the scenario certification examination for{' '}
                        <span
                          className={`font-semibold ${
                            certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'
                          }`}
                        >
                          {activeCertificate.courseTitle}
                        </span>
                        .
                      </p>

                      {/* Inline Marks Strip */}
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 text-[#09090B]">
                        <div className="p-3 bg-[#FAFAFA] border border-zinc-200 rounded-lg">
                          <p className="text-[11px] font-mono text-zinc-500">EXAM MARK</p>
                          <p className="font-display text-lg font-bold text-[#09090B] tabular-nums">
                            {activeCertificate.examScore}% · PASS
                          </p>
                        </div>
                        <div className="p-3 bg-[#FAFAFA] border border-zinc-200 rounded-lg">
                          <p className="text-[11px] font-mono text-zinc-500">LAB &amp; PRACTICAL</p>
                          <p className="font-display text-lg font-bold text-emerald-700 tabular-nums">
                            {activeCertificate.labPassed ? '100%' : '0%'}
                            {activeCertificate.practicalBonus > 0 ? ` (+${activeCertificate.practicalBonus}%)` : ''}
                          </p>
                        </div>
                        <div className="p-3 bg-[#FAFAFA] border border-zinc-200 rounded-lg">
                          <p className="text-[11px] font-mono text-zinc-500">CPE / CEU CREDITS</p>
                          <p className="font-display text-lg font-bold text-[#09090B] tabular-nums">
                            {activeCertificate.cpeCredits} CPE · {activeCertificate.ceuCredits} CEU
                          </p>
                        </div>
                        <div className="p-3 bg-[#FAFAFA] border border-zinc-200 rounded-lg">
                          <p className="text-[11px] font-mono text-zinc-500">COMPOSITE GRADE</p>
                          <p className="font-display text-lg font-bold text-[#DC2626] tabular-nums">
                            {activeCertificate.compositeMark}% ({activeCertificate.gradeBand})
                          </p>
                        </div>
                      </div>

                      <div className="pt-1 space-y-1 font-mono text-xs">
                        <p className={certTheme === 'obsidian' ? 'text-white font-semibold' : 'text-[#09090B] font-semibold'}>
                          VERIFICATION SERIAL: {activeCertificate.credentialId}
                        </p>
                        <p className="text-[#DC2626] font-semibold">
                          DIGITAL SIGNATURE: {activeCertificate.signature}
                        </p>
                        <p className={certTheme === 'obsidian' ? 'text-zinc-300' : 'text-zinc-600'}>
                          {activeCertificate.nistNiceRole} · {activeCertificate.iso27001Domain}
                        </p>
                        <p className={certTheme === 'obsidian' ? 'text-zinc-400' : 'text-zinc-500'}>
                          Issued {activeCertificate.issuedDate} · Track: {activeCertificate.track} · {activeCertificate.mitreFocus}
                        </p>
                      </div>
                    </div>

                    {/* Live Embedded Scannable QR Code Card */}
                    <div className="bg-[#FAFAFA] border-2 border-[#09090B] rounded-xl p-3.5 flex flex-col items-center justify-center shrink-0 self-start text-[#09090B]">
                      {qrDataUrl ? (
                        <img
                          src={qrDataUrl}
                          alt={`QR verification code for ${activeCertificate.credentialId}`}
                          className="w-32 h-32 bg-white rounded"
                        />
                      ) : (
                        <div className="w-32 h-32 flex items-center justify-center bg-white border border-zinc-200 rounded">
                          <QrCode className="w-10 h-10 text-zinc-400" />
                        </div>
                      )}
                      <span className="mt-2 text-[10px] font-mono font-bold text-[#09090B] tracking-wide">
                        SCAN QR TO VERIFY
                      </span>
                    </div>
                  </div>
                )}

                {certTab === 'marks' && (
                  <div className="space-y-4 border-b border-zinc-200 pb-6 text-[#09090B]">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                      <div className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-2">
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className="text-zinc-500">SCENARIO EXAM (70%)</span>
                          <span className="font-bold text-emerald-700">PASSED</span>
                        </div>
                        <p className="font-display text-2xl font-bold text-[#09090B] tabular-nums">
                          {activeCertificate.examScore} / 100
                        </p>
                        <div className="h-1.5 bg-zinc-200 rounded-full overflow-hidden">
                          <div className="h-full bg-[#09090B]" style={{ width: `${activeCertificate.examScore}%` }} />
                        </div>
                      </div>

                      <div className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-2">
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className="text-zinc-500">INTERACTIVE LAB (15%)</span>
                          <span className="font-bold text-emerald-700">VERIFIED</span>
                        </div>
                        <p className="font-display text-2xl font-bold text-[#09090B] tabular-nums">
                          {activeCertificate.labPassed ? '100 / 100' : '0 / 100'}
                        </p>
                        <p className="text-xs text-zinc-600">Lab Engine: {course.labTitle}</p>
                      </div>

                      <div className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-2">
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className="text-zinc-500">CURRICULUM MODULES (15%)</span>
                          <span className="font-bold text-emerald-700">COMPLETE</span>
                        </div>
                        <p className="font-display text-2xl font-bold text-[#09090B] tabular-nums">
                          {activeCertificate.lessonsCompletedCount} / {activeCertificate.lessonsTotalCount}
                        </p>
                        <p className="text-xs text-zinc-600">
                          Composite Score: {activeCertificate.compositeMark}% · Grade {activeCertificate.gradeBand}
                        </p>
                      </div>
                    </div>
                    <p className={`text-xs ${certTheme === 'obsidian' ? 'text-zinc-300' : 'text-zinc-600'}`}>
                      Tools &amp; Technical Standards Assessed: {activeCertificate.skills.join(' · ')}
                    </p>
                  </div>
                )}

                {certTab === 'proof' && (
                  <div className="grid grid-cols-1 md:grid-cols-12 gap-6 border-b border-zinc-200 pb-6 items-center">
                    <div className="md:col-span-8 space-y-3 font-mono text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className={`font-bold ${certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'}`}>
                          CRYPTOGRAPHIC BOARD ATTESTATION
                        </p>
                        <button
                          type="button"
                          onClick={() => handleCopyMarkdownBadge(activeCertificate)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-md"
                        >
                          {copiedMarkdown ? <Check className="w-3 h-3 text-emerald-700" /> : <Copy className="w-3 h-3" />}
                          <span>{copiedMarkdown ? 'Copied Markdown Badge' : 'Copy GitHub/LinkedIn Badge'}</span>
                        </button>
                      </div>
                      <div className="p-4 bg-[#09090B] border border-zinc-800 text-zinc-100 rounded-lg space-y-1.5 overflow-x-auto">
                        <p>HOLDER       : {activeCertificate.recipientName}</p>
                        <p>CREDENTIAL   : {activeCertificate.credentialId}</p>
                        <p>COURSE       : {activeCertificate.courseCode} — {activeCertificate.courseTitle}</p>
                        <p>MARKS        : EXAM {activeCertificate.examScore}% | COMPOSITE {activeCertificate.compositeMark}% ({activeCertificate.gradeBand}) | PASSED</p>
                        <p className="text-red-400">SIGNATURE    : {activeCertificate.signature}</p>
                        <p className="text-zinc-400">STANDARDS    : {activeCertificate.nistNiceRole} · {activeCertificate.iso27001Domain}</p>
                        <p className="text-zinc-400">ISSUED DATE  : {activeCertificate.issuedDate}</p>
                      </div>
                    </div>
                    <div className="md:col-span-4 flex flex-col items-center justify-center p-4 bg-[#FAFAFA] border border-zinc-200 rounded-xl text-[#09090B]">
                      {qrDataUrl && (
                        <img
                          src={qrDataUrl}
                          alt={`QR verification code for ${activeCertificate.credentialId}`}
                          className="w-32 h-32 bg-white rounded"
                        />
                      )}
                      <span className="mt-2 text-[11px] font-mono text-zinc-600">
                        Offline &amp; QR Verification Ready
                      </span>
                    </div>
                  </div>
                )}

                {/* Dual Digital Board Signatures Strip */}
                <div
                  className={`grid grid-cols-1 sm:grid-cols-2 gap-6 border-b pb-6 ${
                    certTheme === 'obsidian' ? 'border-zinc-800 text-white' : 'border-zinc-200 text-[#09090B]'
                  }`}
                >
                  <div>
                    <svg
                      viewBox="0 0 180 42"
                      className={`h-9 w-40 ${certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'}`}
                      aria-hidden="true"
                    >
                      <path
                        d="M 8 32 Q 26 8, 42 26 T 82 18 T 126 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                      />
                    </svg>
                    <div className="border-t border-zinc-300 pt-1.5">
                      <p className={`text-xs font-bold ${certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'}`}>Dr. M. Vance</p>
                      <p className={`text-[11px] ${certTheme === 'obsidian' ? 'text-zinc-400' : 'text-zinc-500'}`}>Director of Offensive Research</p>
                    </div>
                  </div>
                  <div>
                    <svg
                      viewBox="0 0 180 42"
                      className={`h-9 w-40 ${certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'}`}
                      aria-hidden="true"
                    >
                      <path
                        d="M 10 28 C 28 6, 48 36, 70 16 S 110 28, 138 14"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                      />
                    </svg>
                    <div className="border-t border-zinc-300 pt-1.5">
                      <p className={`text-xs font-bold ${certTheme === 'obsidian' ? 'text-white' : 'text-[#09090B]'}`}>E. Sato</p>
                      <p className={`text-[11px] ${certTheme === 'obsidian' ? 'text-zinc-400' : 'text-zinc-500'}`}>Chief Systems &amp; Cryptography Architect</p>
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4">
                  <p className="text-xs font-mono text-zinc-600">
                    Verified Competencies: {activeCertificate.skills.join(' · ')}
                  </p>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => handleCopyVerifyLink(activeCertificate)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 border border-zinc-200 hover:bg-zinc-200 rounded-lg transition-colors"
                    >
                      {copiedVerifyUrl ? (
                        <Check className="w-3.5 h-3.5 text-emerald-700" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                      <span>{copiedVerifyUrl ? 'Copied Verify Link' : 'Copy Verification Link'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setVerifyQuery(activeCertificate.credentialId);
                        setVerifyFeedback(
                          verifyCredentialId(
                            activeCertificate.credentialId,
                            earnedCertificates,
                            activeCertificate.signature
                          )
                        );
                      }}
                      className="px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 border border-zinc-200 hover:bg-zinc-200 rounded-lg transition-colors"
                    >
                      Verify Serial
                    </button>
                    <button
                      type="button"
                      onClick={() => window.print()}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-white border border-zinc-300 hover:border-[#09090B] rounded-lg transition-colors"
                    >
                      <Printer className="w-3.5 h-3.5" />
                      <span>Print</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDownloadPng(activeCertificate)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-zinc-800 rounded-lg transition-colors"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>QR PNG</span>
                    </button>
                    <button
                      type="button"
                      disabled={pdfBusy}
                      onClick={() => void handleDownloadPdf(activeCertificate)}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors"
                    >
                      <FileText className="w-3.5 h-3.5" />
                      <span>{pdfBusy ? 'Generating PDF...' : 'Download Modern PDF (.PDF)'}</span>
                    </button>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="bg-white border border-zinc-200 rounded-xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-1">
                <p className="text-xs font-mono font-semibold text-[#DC2626]">
                  CREDENTIAL REQUIREMENTS · {course.code}
                </p>
                <p className="text-sm text-zinc-700">
                  Lessons: <span className="font-mono font-semibold">{completion.completedLessonsCount}/{completion.totalLessonsCount}</span> ·
                  Interactive Lab: <span className="font-mono font-semibold">{completion.labCompleted ? 'PASSED' : 'PENDING'}</span> ·
                  Exam (&ge; 80%): <span className="font-mono font-semibold">{completion.examPassed ? `${completion.examBestScore}% PASSED` : 'PENDING'}</span>
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => onOpenCourse(course.id)}
                  className="px-3.5 py-2 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg transition-colors"
                >
                  Complete Lessons
                </button>
                {onOpenLab && !completion.labCompleted && (
                  <button
                    type="button"
                    onClick={() => onOpenLab(course.labId)}
                    className="px-3.5 py-2 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg transition-colors"
                  >
                    Pass Course Lab
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Earned Skill Path Specialization Diplomas */}
          {earnedDiplomas.length > 0 && (
            <section className="space-y-3">
              <h2 className="font-display text-lg font-bold text-[#09090B]">
                Specialization Track Diplomas Earned
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {earnedDiplomas.map((d) => (
                  <div
                    key={d.path.id}
                    className="bg-[#09090B] text-white rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                  >
                    <div className="space-y-1">
                      <p className="text-xs font-mono text-[#DC2626] font-semibold">
                        TRACK DIPLOMA · {d.path.role}
                      </p>
                      <p className="font-display text-lg font-bold">{d.path.title}</p>
                      <p className="text-xs text-zinc-300 font-mono">
                        Avg: {d.avgScore}% · ID: {d.credentialId} · {d.signature}
                      </p>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <button
                        type="button"
                        onClick={() => void exportDiplomaToPdf(d, customRecipient)}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors whitespace-nowrap"
                      >
                        <FileText className="w-3.5 h-3.5" />
                        <span>Download Diploma PDF</span>
                      </button>
                      <Award className="w-7 h-7 text-[#DC2626] shrink-0" />
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Exam Form or Results */}
          <form onSubmit={handleSubmitExam} className="space-y-6">
            {gradingResult && (
              <div
                className={`p-6 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                  gradingResult.passed
                    ? 'bg-emerald-50 border-emerald-300 text-emerald-950'
                    : 'bg-red-50 border-red-300 text-red-950'
                }`}
              >
                <div className="space-y-1">
                  <p className="font-display text-xl font-bold tabular-nums">
                    Score: {gradingResult.scorePercent}% ({gradingResult.correctCount}/
                    {gradingResult.totalQuestions} correct) —{' '}
                    {gradingResult.passed ? 'PASSED' : 'RETAKE REQUIRED (80% min)'}
                  </p>
                  <p className="text-xs">
                    Review each scenario explanation below or return to the course modules before retrying.
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onOpenCourse(course.id)}
                    className="px-3.5 py-2 text-xs font-semibold bg-white border border-zinc-300 rounded-lg text-[#09090B] hover:bg-zinc-100"
                  >
                    Review Course
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAnswers({});
                      setSubmitted(false);
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-[#09090B] text-white rounded-lg hover:bg-[#DC2626]"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>Retake Exam</span>
                  </button>
                </div>
              </div>
            )}

            <div className="space-y-5">
              {course.exam.map((q, idx) => {
                const selected = answers[q.id];
                const resultItem = gradingResult?.perQuestionResults.find(
                  (r) => r.questionId === q.id
                );

                return (
                  <div
                    key={q.id}
                    className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs font-mono text-zinc-500">
                      <span>
                        Question 0{idx + 1} · {q.domain}
                      </span>
                      {resultItem && (
                        <span
                          className={`font-semibold ${
                            resultItem.isCorrect ? 'text-emerald-700' : 'text-[#DC2626]'
                          }`}
                        >
                          {resultItem.isCorrect ? 'CORRECT' : 'INCORRECT'}
                        </span>
                      )}
                    </div>

                    <p className="text-xs sm:text-sm text-zinc-600 bg-[#FAFAFA] border border-zinc-200 rounded-lg p-3.5 leading-relaxed">
                      {q.scenario}
                    </p>

                    <h3 className="font-display text-base sm:text-lg font-bold text-[#09090B]">
                      {q.question}
                    </h3>

                    <div className="space-y-2">
                      {q.options.map((opt, optIdx) => {
                        const isChecked = selected === optIdx;
                        let optionBorder = 'border-zinc-200 bg-white hover:border-zinc-400';
                        if (submitted) {
                          if (optIdx === q.correctIndex) {
                            optionBorder = 'border-emerald-500 bg-emerald-50';
                          } else if (isChecked && optIdx !== q.correctIndex) {
                            optionBorder = 'border-[#DC2626] bg-red-50';
                          }
                        } else if (isChecked) {
                          optionBorder = 'border-[#09090B] bg-zinc-50';
                        }

                        return (
                          <label
                            key={optIdx}
                            className={`flex items-start gap-3 p-3.5 rounded-lg border cursor-pointer text-sm transition-colors ${optionBorder}`}
                          >
                            <input
                              type="radio"
                              name={q.id}
                              disabled={submitted}
                              checked={isChecked}
                              onChange={() => setAnswers({ ...answers, [q.id]: optIdx })}
                              className="mt-0.5 accent-[#DC2626]"
                            />
                            <span className="text-zinc-800">{opt}</span>
                          </label>
                        );
                      })}
                    </div>

                    {submitted && (
                      <div className="p-3.5 rounded-lg bg-zinc-50 border border-zinc-200 text-xs text-zinc-700 leading-relaxed">
                        <span className="font-semibold text-[#09090B]">Explanation: </span>
                        {q.explanation}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {!submitted && (
              <div className="flex items-center justify-between gap-4 pt-2">
                <span className="text-xs text-zinc-500 tabular-nums">
                  Answered {Object.keys(answers).length} of {course.exam.length} questions
                </span>
                <button
                  type="submit"
                  disabled={!allAnswered}
                  className="inline-flex items-center gap-2 px-6 py-3 text-sm font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] disabled:opacity-40 transition-colors"
                >
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Submit Exam for Grading</span>
                </button>
              </div>
            )}
          </form>
        </>
      )}
    </div>
  );
};
