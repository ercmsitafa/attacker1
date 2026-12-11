import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Circle,
  Copy,
  Check,
  Terminal,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  Course,
  Lesson,
  LearningProgressState,
  StudyNote,
} from '../types/curriculum';
import { computeCourseCompletion } from '../utils/courseProgress';

interface CourseWorkspaceProps {
  course: Course;
  progress: LearningProgressState;
  notes: StudyNote[];
  onBackToCatalog: () => void;
  onToggleLessonComplete: (lessonId: string) => void;
  onSaveNote: (courseId: string, lessonId: string, content: string, noteId?: string) => void;
  onDeleteNote: (noteId: string) => void;
  onLaunchLab: (labId: Course['labId']) => void;
  onLaunchExam: (courseId: string) => void;
  onLaunchRange?: (
    hostId?: string,
    initialCmd?: string,
    mode?: 'remote' | 'compiler' | 'device-bridge'
  ) => void;
  onOpenAttackDefense?: () => void;
}

function resolveCourseRangeTarget(course: Course): {
  hostId: string;
  attackCmd: string;
  defenseCmd: string;
} {
  if (course.labId === 'ad-kerberos') {
    return {
      hostId: 'ad-dc-01',
      attackCmd: 'kerberoast && bloodhound',
      defenseCmd: 'patch all && verify-defense',
    };
  }
  if (course.labId === 'mcp-agent-fuzz' || course.track === 'Emerging Tech & AI') {
    return {
      hostId: 'llm-rag-api',
      attackCmd: 'audit-mcp && linpeas',
      defenseCmd: 'patch all && verify-defense',
    };
  }
  if (course.labId === 'cloud-iam-k8s' || course.labId === 'container-breakout' || course.labId === 'cicd-supply-chain') {
    return {
      hostId: 'k8s-worker-03',
      attackCmd: 'linpeas && ebpf-trace',
      defenseCmd: 'patch all && verify-defense',
    };
  }
  if (course.labId === 'siem-sigma' || course.labId === 'dfir-hunting' || course.labId === 'binary-yara') {
    return {
      hostId: 'soc-siem-node',
      attackCmd: 'sigma all && yara /opt/malware/beacon.bin',
      defenseCmd: 'patch all && verify-defense',
    };
  }
  if (course.labId === 'iot-firmware' || course.labId === 'wireless-rf' || course.labId === 'telecom-5g-sdr-can') {
    return {
      hostId: 'edge-iot-gw',
      attackCmd: 'ss -tulpn && dmesg',
      defenseCmd: 'patch all && verify-defense',
    };
  }
  if (course.labId === 'c2-evasion-edr' || course.labId === 'rust-cpp-memory') {
    return {
      hostId: 'edr-win-07',
      attackCmd: 'edr-telemetry && redteam-chain',
      defenseCmd: 'patch all && verify-defense',
    };
  }
  if (course.labId === 'crypto-auditor' || course.labId === 'pqc-quantum' || course.labId === 'smart-contract-zk') {
    return {
      hostId: 'fin-vault-02',
      attackCmd: 'pqc-check && defacement-audit',
      defenseCmd: 'patch all && verify-defense',
    };
  }
  return {
    hostId: 'corp-web-01',
    attackCmd: 'linpeas && mitre-map',
    defenseCmd: 'patch all && verify-defense',
  };
}

export const CourseWorkspace: React.FC<CourseWorkspaceProps> = ({
  course,
  progress,
  notes,
  onBackToCatalog,
  onToggleLessonComplete,
  onSaveNote,
  onDeleteNote,
  onLaunchLab,
  onLaunchExam,
  onLaunchRange,
  onOpenAttackDefense,
}) => {
  const rangeTarget = useMemo(() => resolveCourseRangeTarget(course), [course]);
  const flatLessons = useMemo(
    () =>
      course.modules.flatMap((mod) =>
        mod.lessons.map((lesson) => ({ module: mod, lesson }))
      ),
    [course]
  );

  const [selectedLessonId, setSelectedLessonId] = useState<string>(
    flatLessons[0]?.lesson.id || ''
  );
  const [mechanicsTab, setMechanicsTab] = useState<'attack' | 'defense'>('attack');
  const [selectedOption, setSelectedOption] = useState<number | null>(null);
  const [copiedCode, setCopiedCode] = useState(false);

  const currentLessonEntry =
    flatLessons.find((item) => item.lesson.id === selectedLessonId) || flatLessons[0];
  const currentIndex = flatLessons.findIndex(
    (item) => item.lesson.id === currentLessonEntry?.lesson.id
  );
  const currentLesson: Lesson | undefined = currentLessonEntry?.lesson;

  const existingNote = useMemo(
    () =>
      notes.find(
        (n) => n.courseId === course.id && n.lessonId === currentLesson?.id
      ),
    [notes, course.id, currentLesson?.id]
  );

  const [noteDraft, setNoteDraft] = useState('');
  const [noteSavedNotice, setNoteSavedNotice] = useState(false);

  useEffect(() => {
    setSelectedLessonId(flatLessons[0]?.lesson.id || '');
  }, [course.id, flatLessons]);

  useEffect(() => {
    setSelectedOption(null);
    setMechanicsTab('attack');
    setNoteDraft(existingNote?.content || '');
    setNoteSavedNotice(false);
  }, [currentLesson?.id, existingNote?.content]);

  if (!currentLesson) {
    return null;
  }

  const summary = computeCourseCompletion(course, progress);
  const isLessonComplete = progress.completedLessons.includes(currentLesson.id);
  const activeArtifact =
    mechanicsTab === 'attack'
      ? currentLesson.attackMechanics.artifact
      : currentLesson.defenseCountermeasures.artifact;

  const handleCopyCode = () => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(activeArtifact.code);
      setCopiedCode(true);
      setTimeout(() => setCopiedCode(false), 1800);
    }
  };

  const handleNoteSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = noteDraft.trim();
    if (!trimmed) return;
    onSaveNote(course.id, currentLesson.id, trimmed, existingNote?.id);
    setNoteSavedNotice(true);
    setTimeout(() => setNoteSavedNotice(false), 2000);
  };

  return (
    <div className="py-8 space-y-6">
      {/* Top Breadcrumb & Course Summary Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-6 border-b border-zinc-200">
        <div className="space-y-1.5">
          <button
            type="button"
            onClick={onBackToCatalog}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-600 hover:text-[#09090B] transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Course Catalog</span>
          </button>
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-zinc-500">
            <span className="font-semibold text-[#DC2626]">{course.code}</span>
            <span aria-hidden="true">·</span>
            <span>{course.track}</span>
            <span aria-hidden="true">·</span>
            <span>{course.difficulty}</span>
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-[#09090B] tracking-tight">
            {course.title}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <div className="px-4 py-2 bg-white border border-zinc-200 rounded-lg text-xs">
            <span className="text-zinc-500">Course Progress: </span>
            <span className="font-mono font-bold text-[#09090B] tabular-nums">
              {summary.percentComplete}%
            </span>
          </div>
          <button
            type="button"
            onClick={() => onLaunchLab(course.labId)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] transition-colors whitespace-nowrap"
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Launch Course Lab</span>
          </button>
        </div>
      </div>

      {/* Main Split Workspace: Syllabus Rail + Technical Reader */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Left Syllabus Rail */}
        <aside
          aria-label="Course Syllabus"
          className="lg:col-span-4 bg-white border border-zinc-200 rounded-xl p-5 space-y-6 lg:sticky lg:top-24"
        >
          <div>
            <h2 className="font-display text-sm font-bold text-[#09090B] uppercase tracking-wider mb-1">
              Syllabus &amp; Modules
            </h2>
            <p className="text-xs text-zinc-500 tabular-nums">
              {summary.completedLessonsCount} of {summary.totalLessonsCount} lessons completed
            </p>
          </div>

          <div className="space-y-5">
            {course.modules.map((mod) => (
              <div key={mod.id} className="space-y-2">
                <div className="text-xs font-semibold text-zinc-900">
                  {mod.number}. {mod.title}
                </div>
                <div className="space-y-1">
                  {mod.lessons.map((lesson) => {
                    const active = lesson.id === currentLesson.id;
                    const done = progress.completedLessons.includes(lesson.id);
                    return (
                      <button
                        key={lesson.id}
                        type="button"
                        onClick={() => setSelectedLessonId(lesson.id)}
                        className={`w-full text-left px-3 py-2.5 rounded-lg text-xs flex items-start gap-2.5 transition-colors ${
                          active
                            ? 'bg-[#09090B] text-white'
                            : 'text-zinc-700 hover:bg-zinc-100'
                        }`}
                      >
                        {done ? (
                          <CheckCircle2
                            className={`w-4 h-4 shrink-0 mt-0.5 ${
                              active ? 'text-[#DC2626]' : 'text-emerald-600'
                            }`}
                          />
                        ) : (
                          <Circle
                            className={`w-4 h-4 shrink-0 mt-0.5 ${
                              active ? 'text-zinc-400' : 'text-zinc-300'
                            }`}
                          />
                        )}
                        <span className="flex-1 leading-snug font-medium">
                          {lesson.title}
                        </span>
                        <span
                          className={`font-mono text-[11px] tabular-nums shrink-0 ${
                            active ? 'text-zinc-400' : 'text-zinc-400'
                          }`}
                        >
                          {lesson.durationMinutes}m
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>

          <div className="pt-4 border-t border-zinc-200 space-y-2">
            <button
              type="button"
              onClick={() => onLaunchLab(course.labId)}
              className="w-full px-3 py-2.5 text-left text-xs font-semibold rounded-lg border border-zinc-200 hover:border-[#09090B] flex items-center justify-between transition-colors"
            >
              <span>Interactive Lab: {course.labTitle}</span>
              <span className="font-mono text-[11px] text-[#DC2626]">
                {summary.labCompleted ? 'PASS' : 'OPEN'}
              </span>
            </button>
            {onLaunchRange && (
              <button
                type="button"
                onClick={() =>
                  onLaunchRange(rangeTarget.hostId, rangeTarget.attackCmd, 'remote')
                }
                className="w-full px-3 py-2.5 text-left text-xs font-semibold rounded-lg border border-zinc-200 hover:border-[#09090B] flex items-center justify-between transition-colors"
              >
                <span>Live C++20 Range: {rangeTarget.hostId}</span>
                <span className="font-mono text-[11px] text-[#DC2626]">SSH</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => onLaunchExam(course.id)}
              className="w-full px-3 py-2.5 text-left text-xs font-semibold rounded-lg border border-zinc-200 hover:border-[#09090B] flex items-center justify-between transition-colors"
            >
              <span>Certification Assessment</span>
              <span className="font-mono text-[11px] text-zinc-600 tabular-nums">
                {summary.examBestScore !== null ? `${summary.examBestScore}%` : 'START'}
              </span>
            </button>
          </div>
        </aside>

        {/* Main Lesson Content Area */}
        <div className="lg:col-span-8 space-y-6">
          <article className="bg-white border border-zinc-200 rounded-xl p-6 sm:p-8 space-y-8">
            {/* Lesson Title Header */}
            <div className="space-y-3 pb-6 border-b border-zinc-200">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="text-xs font-mono text-[#DC2626] font-medium">
                  Module {currentLessonEntry.module.number} · {currentLesson.frameworkRef} ·{' '}
                  {currentLesson.durationMinutes} min
                </p>
                <button
                  type="button"
                  onClick={() => onToggleLessonComplete(currentLesson.id)}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
                    isLessonComplete
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-800 hover:bg-emerald-100'
                      : 'bg-[#09090B] border-[#09090B] text-white hover:bg-[#DC2626] hover:border-[#DC2626]'
                  }`}
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>{isLessonComplete ? 'Lesson Completed' : 'Mark Lesson Complete'}</span>
                </button>
              </div>
              <h2 className="font-display text-2xl sm:text-3xl font-bold text-[#09090B] leading-tight">
                {currentLesson.title}
              </h2>
              <p className="text-sm sm:text-base text-zinc-600 leading-relaxed">
                {currentLesson.summary}
              </p>
            </div>

            {/* Architecture & Protocol Mechanics */}
            <section className="space-y-3">
              <h3 className="font-display text-lg font-bold text-[#09090B]">
                Architecture &amp; Protocol Mechanics
              </h3>
              <div className="space-y-3 text-sm sm:text-[15px] text-zinc-700 leading-relaxed max-w-[72ch]">
                {currentLesson.architectureOverview.map((para, idx) => (
                  <p key={idx}>{para}</p>
                ))}
              </div>
            </section>

            {/* Attack Mechanics vs Hardened Countermeasures Switcher */}
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h3 className="font-display text-lg font-bold text-[#09090B]">
                  Exploitation &amp; Engineering Defense
                </h3>
                <div
                  role="tablist"
                  aria-label="Lesson perspective"
                  className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mechanicsTab === 'attack'}
                    onClick={() => setMechanicsTab('attack')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors ${
                      mechanicsTab === 'attack'
                        ? 'bg-[#DC2626] text-white'
                        : 'text-zinc-700 hover:text-[#09090B]'
                    }`}
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    <span>Attack Mechanics</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mechanicsTab === 'defense'}
                    onClick={() => setMechanicsTab('defense')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors ${
                      mechanicsTab === 'defense'
                        ? 'bg-[#09090B] text-white'
                        : 'text-zinc-700 hover:text-[#09090B]'
                    }`}
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Hardened Defense</span>
                  </button>
                </div>
              </div>

              <div className="bg-[#FAFAFA] border border-zinc-200 rounded-xl p-5 space-y-4">
                <h4 className="font-display text-base font-bold text-[#09090B]">
                  {mechanicsTab === 'attack'
                    ? currentLesson.attackMechanics.heading
                    : currentLesson.defenseCountermeasures.heading}
                </h4>

                <ul className="space-y-2 text-sm text-zinc-700 list-disc pl-5">
                  {(mechanicsTab === 'attack'
                    ? currentLesson.attackMechanics.points
                    : currentLesson.defenseCountermeasures.points
                  ).map((point, idx) => (
                    <li key={idx} className="leading-relaxed">
                      {point}
                    </li>
                  ))}
                </ul>

                {/* Technical Code / Command Block */}
                <div className="rounded-lg overflow-hidden border border-zinc-800 bg-[#09090B] text-zinc-100">
                  <div className="px-4 py-2.5 bg-zinc-900 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-mono text-zinc-300 truncate">
                      {activeArtifact.title} ({activeArtifact.language})
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      {onOpenAttackDefense && (
                        <button
                          type="button"
                          onClick={onOpenAttackDefense}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-mono text-zinc-200 hover:text-white bg-zinc-800 border border-zinc-700 rounded transition-colors"
                        >
                          <span>Attack &amp; Defense Studio</span>
                        </button>
                      )}
                      {onLaunchRange && (
                        <>
                          <button
                            type="button"
                            onClick={() =>
                              onLaunchRange(
                                rangeTarget.hostId,
                                mechanicsTab === 'attack'
                                  ? rangeTarget.attackCmd
                                  : rangeTarget.defenseCmd,
                                'remote'
                              )
                            }
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-mono text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded transition-colors"
                          >
                            <Terminal className="w-3 h-3" />
                            <span>Run on {rangeTarget.hostId}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onLaunchRange(rangeTarget.hostId, undefined, 'compiler')}
                            className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono text-zinc-200 hover:text-white bg-zinc-800 rounded transition-colors"
                          >
                            <span>C++/Rust/Go Lab</span>
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={handleCopyCode}
                        className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono text-zinc-300 hover:text-white bg-zinc-800 rounded transition-colors shrink-0"
                      >
                        {copiedCode ? (
                          <>
                            <Check className="w-3 h-3 text-emerald-400" />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                  <pre className="p-4 text-xs font-mono leading-relaxed overflow-x-auto text-zinc-100">
                    <code>{activeArtifact.code}</code>
                  </pre>
                </div>
              </div>
            </section>

            {/* Inline Knowledge Check */}
            <section className="pt-6 border-t border-zinc-200 space-y-4">
              <div>
                <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1">
                  CONCEPT VERIFICATION
                </p>
                <h3 className="font-display text-lg font-bold text-[#09090B]">
                  {currentLesson.knowledgeCheck.question}
                </h3>
              </div>

              <div className="space-y-2.5">
                {currentLesson.knowledgeCheck.options.map((opt, idx) => {
                  const isPicked = selectedOption === idx;
                  const isCorrect = idx === currentLesson.knowledgeCheck.correctIndex;
                  let styleClass =
                    'bg-white border-zinc-200 text-zinc-800 hover:border-[#09090B]';
                  if (selectedOption !== null) {
                    if (isCorrect) {
                      styleClass = 'bg-emerald-50 border-emerald-500 text-emerald-950';
                    } else if (isPicked && !isCorrect) {
                      styleClass = 'bg-red-50 border-[#DC2626] text-red-950';
                    }
                  }

                  return (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => setSelectedOption(idx)}
                      className={`w-full text-left p-3.5 rounded-lg border text-sm transition-colors ${styleClass}`}
                    >
                      {opt}
                    </button>
                  );
                })}
              </div>

              {selectedOption !== null && (
                <div
                  className={`p-4 rounded-lg border text-sm ${
                    selectedOption === currentLesson.knowledgeCheck.correctIndex
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                      : 'bg-red-50 border-red-200 text-red-900'
                  }`}
                >
                  <p className="font-semibold mb-1">
                    {selectedOption === currentLesson.knowledgeCheck.correctIndex
                      ? 'Correct — Engineering rationale:'
                      : 'Incorrect — Review rationale:'}
                  </p>
                  <p className="leading-relaxed">
                    {currentLesson.knowledgeCheck.explanation}
                  </p>
                </div>
              )}
            </section>

            {/* Previous / Next Lesson Controls */}
            <div className="pt-6 border-t border-zinc-200 flex items-center justify-between gap-4">
              <button
                type="button"
                disabled={currentIndex <= 0}
                onClick={() =>
                  currentIndex > 0 &&
                  setSelectedLessonId(flatLessons[currentIndex - 1].lesson.id)
                }
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-zinc-800 bg-zinc-100 rounded-lg hover:bg-zinc-200 disabled:opacity-40 transition-colors"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Previous Lesson</span>
              </button>

              {currentIndex < flatLessons.length - 1 ? (
                <button
                  type="button"
                  onClick={() =>
                    setSelectedLessonId(flatLessons[currentIndex + 1].lesson.id)
                  }
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#09090B] rounded-lg hover:bg-[#DC2626] transition-colors"
                >
                  <span>Next Lesson</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => onLaunchLab(course.labId)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] transition-colors"
                >
                  <span>Proceed to Interactive Lab</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </article>

          {/* Personal Lesson Study Notes */}
          <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between gap-4">
              <div>
                <h3 className="font-display text-lg font-bold text-[#09090B]">
                  Personal Field Notes
                </h3>
                <p className="text-xs text-zinc-500">
                  Save commands, packet filters, or review notes for "{currentLesson.title}".
                </p>
              </div>
              {existingNote && (
                <button
                  type="button"
                  onClick={() => {
                    onDeleteNote(existingNote.id);
                    setNoteDraft('');
                  }}
                  aria-label="Delete study note"
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-zinc-600 hover:text-[#DC2626] border border-zinc-200 rounded-lg transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Delete</span>
                </button>
              )}
            </div>

            <form onSubmit={handleNoteSubmit} className="space-y-3">
              <label htmlFor="lesson-note-input" className="sr-only">
                Study notes for this lesson
              </label>
              <textarea
                id="lesson-note-input"
                rows={4}
                maxLength={4000}
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
                placeholder="Write technical notes, BPF filters, or mitigation checklists..."
                className="w-full p-3 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg text-[#09090B] placeholder:text-zinc-400 focus:outline-none focus:border-[#09090B]"
              />
              <div className="flex items-center justify-between gap-3">
                <span className="text-xs text-zinc-500 font-mono tabular-nums">
                  {noteDraft.length}/4000 chars
                  {noteSavedNotice ? ' · Saved' : ''}
                </span>
                <button
                  type="submit"
                  disabled={!noteDraft.trim()}
                  className="px-4 py-2 text-xs font-semibold text-white bg-[#09090B] rounded-lg hover:bg-[#DC2626] disabled:opacity-40 transition-colors"
                >
                  Save Note
                </button>
              </div>
            </form>
          </section>
        </div>
      </div>
    </div>
  );
};
