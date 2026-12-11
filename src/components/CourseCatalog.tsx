import React, { useMemo, useState } from 'react';
import { ArrowRight, Play, Search, Server, Terminal } from 'lucide-react';
import {
  Course,
  CourseDifficulty,
  CourseTrack,
  LearningProgressState,
  UserPreferences,
} from '../types/curriculum';
import { computeCourseCompletion, filterCourses } from '../utils/courseProgress';
import { getAllMatrixModules } from '../data/moduleMatrix';
import { CourseDiagram } from './CourseDiagram';
import { ModuleMatrixExplorer } from './ModuleMatrixExplorer';
import { GlobalThreatMap } from './GlobalThreatMap';
import { NetworkReconAndPocStudio } from './NetworkReconAndPocStudio';

interface CourseCatalogProps {
  courses: Course[];
  progress: LearningProgressState;
  completedMatrixIds: string[];
  remoteFlagsCaptured: number;
  userPreferences?: UserPreferences;
  onSelectCourse: (courseId: string) => void;
  onOpenLabs: () => void;
  onOpenRange: (hostId?: string, initialCommand?: string) => void;
  onOpenWelcome: () => void;
  onOpenDeviceBridge: () => void;
  onOpenThreatIntel: () => void;
  onOpenPaths?: () => void;
  onOpenCompetitions?: () => void;
  onOpenAttackDefense?: () => void;
  onToggleMatrixModule: (moduleId: string) => void;
}

const TRACK_FILTERS: (CourseTrack | 'All')[] = [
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

const HOME_QUICK_HOSTS: {
  id:
    | 'corp-web-01'
    | 'edge-iot-gw'
    | 'k8s-worker-03'
    | 'soc-siem-node'
    | 'ad-dc-01'
    | 'llm-rag-api'
    | 'fin-vault-02'
    | 'edr-win-07';
  label: string;
  ip: string;
  sampleCmd: string;
}[] = [
  { id: 'corp-web-01', label: 'Corp Web & API Gateway', ip: '10.10.24.15', sampleCmd: 'nmap 10.10.24.0/24' },
  { id: 'edge-iot-gw', label: 'IoT & OT/Modbus Edge', ip: '10.10.40.8', sampleCmd: 'cat /opt/firmware/plc-bridge.conf' },
  { id: 'k8s-worker-03', label: 'Kubernetes & eBPF Plane', ip: '10.10.88.21', sampleCmd: 'cat /etc/cilium/egress-policy.yaml' },
  { id: 'soc-siem-node', label: 'DFIR & SIEM Workstation', ip: '10.10.12.5', sampleCmd: 'objdump -d /opt/malware/beacon.bin' },
  { id: 'ad-dc-01', label: 'Active Directory & PQC KDC', ip: '10.10.55.2', sampleCmd: 'kerberoast' },
  { id: 'llm-rag-api', label: 'MCP AI Gateway & Guardrail', ip: '10.10.90.14', sampleCmd: 'audit-mcp' },
  { id: 'fin-vault-02', label: 'WAF & Defacement Forensics', ip: '10.10.64.22', sampleCmd: 'defacement-audit' },
  { id: 'edr-win-07', label: 'Purple-Team EDR & SOAR Host', ip: '10.10.72.7', sampleCmd: 'redteam-chain' },
];

export const CourseCatalog: React.FC<CourseCatalogProps> = ({
  courses,
  progress,
  completedMatrixIds,
  remoteFlagsCaptured,
  userPreferences,
  onSelectCourse,
  onOpenLabs,
  onOpenRange,
  onOpenWelcome,
  onOpenDeviceBridge,
  onOpenThreatIntel,
  onOpenPaths,
  onOpenCompetitions,
  onOpenAttackDefense,
  onToggleMatrixModule,
}) => {
  const [selectedTrack, setSelectedTrack] = useState<CourseTrack | 'All'>('All');
  const [selectedDifficulty, setSelectedDifficulty] = useState<CourseDifficulty | 'All'>('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [heroImgError, setHeroImgError] = useState(false);

  // Interactive Home Quick-Probe State (executes real C++20 /api/range/exec backend)
  const [previewHostId, setPreviewHostId] = useState<string>('corp-web-01');
  const [previewCmd, setPreviewCmd] = useState<string>('nmap 10.10.24.0/24');
  const [previewOutput, setPreviewOutput] = useState<string>(
    'Select a target machine and click "Run Live Probe" to query the native C++20 cyber-range kernel directly from the Home workbench.'
  );
  const [previewBusy, setPreviewBusy] = useState(false);
  const [extractedPocTarget, setExtractedPocTarget] = useState<{
    ip: string;
    label: string;
    port?: number;
  } | null>(null);

  const filteredCourses = useMemo(
    () =>
      filterCourses(courses, {
        track: selectedTrack,
        difficulty: selectedDifficulty,
        query: searchQuery,
      }),
    [courses, selectedTrack, selectedDifficulty, searchQuery]
  );

  const totalMatrixCount = useMemo(() => getAllMatrixModules().length, []);

  const totalLessons = useMemo(
    () =>
      courses.reduce(
        (acc, c) => acc + c.modules.reduce((mAcc, m) => mAcc + m.lessons.length, 0),
        0
      ),
    [courses]
  );

  const activeCourse =
    courses.find((c) => c.id === progress.activeCourseId) || courses[0];

  const totalCompletedLessons = progress.completedLessons.length;
  const totalCompletedLabs = progress.completedLabs.length;

  const handleRunHomeProbe = async () => {
    setPreviewBusy(true);
    try {
      const res = await fetch('/api/range/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId: 'home-preview',
          hostId: previewHostId,
          command: previewCmd,
        }),
      });
      const data = (await res.json()) as { stdout?: string; stderr?: string; error?: string };
      setPreviewOutput((data.stdout || data.stderr || data.error || 'No output').trim());
    } catch {
      setPreviewOutput('Unable to reach C++ range backend.');
    } finally {
      setPreviewBusy(false);
    }
  };

  return (
    <div className="space-y-12">
      {/* Split Hero Section */}
      <section className="pt-6 sm:pt-8 lg:pt-12">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-10 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-between bg-white border border-zinc-200 rounded-xl p-5 sm:p-8 lg:p-10">
            <div>
              <p className="text-xs font-mono font-semibold text-[#DC2626] tracking-wide mb-3 sm:mb-4">
                CYBERSECURITY ENGINEERING &amp; LIVE C++20 RANGE
              </p>
              <h1
                className="font-display font-bold text-[#09090B] tracking-tight leading-[1.08] mb-4 sm:mb-5 max-w-xl"
                style={{
                  fontSize: 'clamp(1.8rem, 3.6vw, 3.35rem)',
                  textWrap: 'balance',
                }}
              >
                Real-World Cybersecurity Engineering, Not Toy Quizzes.
              </h1>
              <p className="text-sm sm:text-base text-zinc-600 leading-relaxed max-w-xl mb-6 sm:mb-8">
                Practice across {courses.length} master courses, {totalMatrixCount.toLocaleString()}+ technical drill modules, 8 isolated remote practice computers powered by a compiled C++20 virtual kernel, 20 interactive exploit &amp; defense labs, live global threat telemetry, and QR-signed PDF certificates.
              </p>
            </div>

            <div className="space-y-3 pt-2">
              <div className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-3">
                <button
                  type="button"
                  onClick={() => onSelectCourse(activeCourse.id)}
                  className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-5 py-3 text-xs sm:text-sm font-semibold text-white bg-[#09090B] rounded-lg hover:bg-[#DC2626] transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <span>
                    {totalCompletedLessons > 0 ? 'Resume Learning' : 'Start First Course'}
                  </span>
                  <ArrowRight className="w-4 h-4 shrink-0" />
                </button>
                <button
                  type="button"
                  onClick={() => onOpenRange(previewHostId, previewCmd)}
                  className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-5 py-3 text-xs sm:text-sm font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] transition-colors duration-150 whitespace-nowrap shrink-0"
                >
                  <Terminal className="w-4 h-4 shrink-0" />
                  <span>Launch Remote Computer</span>
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-4 text-xs font-semibold">
                <button
                  type="button"
                  onClick={onOpenWelcome}
                  className="inline-flex items-center gap-1 text-zinc-700 hover:text-[#DC2626] transition-colors"
                >
                  <span>Welcome Overview</span>
                </button>
                <span className="text-zinc-300" aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={onOpenDeviceBridge}
                  className="inline-flex items-center gap-1 text-zinc-700 hover:text-[#DC2626] transition-colors"
                >
                  <span>Connect Real Phone / Computer</span>
                </button>
                <span className="text-zinc-300" aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={onOpenThreatIntel}
                  className="inline-flex items-center gap-1 text-zinc-700 hover:text-[#DC2626] transition-colors"
                >
                  <span>Global CVE &amp; Rule Engine</span>
                </button>
                {onOpenPaths && (
                  <>
                    <span className="text-zinc-300" aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={onOpenPaths}
                      className="inline-flex items-center gap-1 text-zinc-700 hover:text-[#DC2626] transition-colors"
                    >
                      <span>11 Career Skill Paths</span>
                    </button>
                  </>
                )}
                {onOpenCompetitions && (
                  <>
                    <span className="text-zinc-300" aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={onOpenCompetitions}
                      className="inline-flex items-center gap-1 text-zinc-700 hover:text-[#DC2626] transition-colors"
                    >
                      <span>Online Competitions</span>
                    </button>
                  </>
                )}
                {onOpenAttackDefense && (
                  <>
                    <span className="text-zinc-300" aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={onOpenAttackDefense}
                      className="inline-flex items-center gap-1 text-[#DC2626] hover:text-[#09090B] transition-colors"
                    >
                      <span>Attack &amp; Defense Studio</span>
                    </button>
                  </>
                )}
                <span className="text-zinc-300" aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={onOpenLabs}
                  className="inline-flex items-center gap-1 text-zinc-700 hover:text-[#DC2626] transition-colors"
                >
                  <span>20 Security Labs</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>

          <div className="lg:col-span-6">
            <div className="h-full min-h-[280px] lg:min-h-[400px] rounded-xl overflow-hidden border border-zinc-200 bg-zinc-100">
              {!heroImgError ? (
                <img
                  src="/src/assets/images/hero_cyber_operations_1796975532087.jpg"
                  alt="Modern cybersecurity operations workstation displaying network topology"
                  referrerPolicy="no-referrer"
                  onError={() => setHeroImgError(true)}
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="w-full h-full flex items-center justify-center p-8 bg-zinc-950 text-white">
                  <div className="text-center space-y-2">
                    <p className="text-xs font-mono text-[#DC2626]">REDLINE ACADEMY</p>
                    <p className="text-lg font-display font-semibold">
                      Cybersecurity Engineering Lab Environment
                    </p>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Full-Width 4-Column Metrics Strip */}
        <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px bg-zinc-200 border border-zinc-200 rounded-xl overflow-hidden">
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">Curriculum Depth</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#09090B] tabular-nums leading-snug">
              {courses.length} Courses · {totalMatrixCount.toLocaleString()} Modules
            </p>
          </div>
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">C++20 Remote Range</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#09090B] tabular-nums leading-snug">
              8 Hosts · 24 Flags
            </p>
          </div>
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">Mastery Progress</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#DC2626] tabular-nums leading-snug">
              {totalCompletedLessons} / {totalLessons} Lessons · {completedMatrixIds.length} Drills
            </p>
          </div>
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">Labs &amp; Flags Verified</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#09090B] tabular-nums leading-snug">
              {totalCompletedLabs} / 20 Labs · {remoteFlagsCaptured} Flags
            </p>
          </div>
        </div>
      </section>

      {/* D3.js Live Global Threat Feed & Red-Team Geospatial Telemetry */}
      <GlobalThreatMap
        defaultSpeed={userPreferences?.threatMapSpeed || '1x'}
        reducedMotion={Boolean(userPreferences?.reducedMotion)}
        onPracticeInRange={(hostId, cmd) => onOpenRange(hostId, cmd)}
        onSelectCourse={onSelectCourse}
        onInspectExtractedIp={(ip, label, port) => setExtractedPocTarget({ ip, label, port })}
      />

      {/* Connected Network Auto-Detection, Same-Network Peer Scanner & Extracted IP PoC Workbench */}
      <NetworkReconAndPocStudio
        extractedIp={extractedPocTarget?.ip}
        extractedContext={extractedPocTarget?.label}
        extractedPort={extractedPocTarget?.port}
        onOpenRange={(hostId, cmd) => onOpenRange(hostId, cmd)}
        onOpenBridge={onOpenDeviceBridge}
      />

      {/* Interactive Home Remote Cyber-Range Quick Workbench */}
      <section aria-labelledby="home-range-heading" className="bg-white border border-zinc-200 rounded-xl overflow-hidden">
        <div className="px-4 sm:px-6 py-4 border-b border-zinc-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <p className="text-xs font-mono font-semibold text-[#DC2626]">
              LIVE REMOTE MACHINE CONSOLE
            </p>
            <h2 id="home-range-heading" className="font-display text-lg font-bold text-[#09090B]">
              Execute Recon Directly on C++20 Practice Targets
            </h2>
          </div>
          <button
            type="button"
            onClick={() => onOpenRange(previewHostId, previewCmd)}
            className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Terminal className="w-3.5 h-3.5 shrink-0" />
            <span>Open Remote Terminal &amp; C++/Rust Lab</span>
          </button>
        </div>

        <div className="p-4 sm:p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 space-y-2.5">
            {HOME_QUICK_HOSTS.map((h) => {
              const active = previewHostId === h.id;
              return (
                <button
                  key={h.id}
                  type="button"
                  onClick={() => {
                    setPreviewHostId(h.id);
                    setPreviewCmd(h.sampleCmd);
                  }}
                  className={`w-full text-left p-3.5 rounded-lg border transition-colors duration-75 flex items-center justify-between gap-3 ${
                    active
                      ? 'bg-[#09090B] border-[#09090B] text-white'
                      : 'bg-[#FAFAFA] border-zinc-200 text-[#09090B] hover:border-zinc-400'
                  }`}
                >
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2 text-xs font-mono">
                      <Server className="w-3.5 h-3.5 text-[#DC2626]" />
                      <span className="font-semibold">{h.id}</span>
                      <span className={active ? 'text-zinc-400' : 'text-zinc-500'}>({h.ip})</span>
                    </div>
                    <p className={`text-xs ${active ? 'text-zinc-300' : 'text-zinc-600'}`}>
                      {h.label}
                    </p>
                  </div>
                  <span className="text-[11px] font-mono text-[#DC2626] shrink-0">Select</span>
                </button>
              );
            })}
          </div>

          <div className="lg:col-span-7 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <label htmlFor="home-quick-cmd" className="sr-only">
                Quick command for remote host
              </label>
              <input
                id="home-quick-cmd"
                type="text"
                value={previewCmd}
                onChange={(e) => setPreviewCmd(e.target.value)}
                className="flex-1 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
              />
              <button
                type="button"
                disabled={previewBusy}
                onClick={() => void handleRunHomeProbe()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{previewBusy ? 'Executing...' : 'Run Live Probe'}</span>
              </button>
            </div>
            <pre className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs leading-relaxed overflow-x-auto min-h-[176px] max-h-[210px]">
              {previewOutput}
            </pre>
          </div>
        </div>
      </section>

      {/* Catalog Filtering Toolbar & Course Grid */}
      <section aria-labelledby="catalog-heading" className="space-y-6">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-zinc-200 pb-5">
          <div>
            <h2
              id="catalog-heading"
              className="scroll-mt-20 font-display text-2xl sm:text-3xl font-bold text-[#09090B] tracking-tight"
            >
              Master Security Courses
            </h2>
            <p className="text-sm text-zinc-600 mt-1">
              Every course pairs attack mechanics with production countermeasures, a live lab, and a verifiable certification exam.
            </p>
          </div>
          <p className="text-xs font-mono text-zinc-500 tabular-nums shrink-0">
            Showing {filteredCourses.length} of {courses.length} courses
          </p>
        </div>

        {/* Interactive Search & Filters */}
        <div className="flex flex-col lg:flex-row gap-4 lg:items-center justify-between">
          <div
            role="group"
            aria-label="Filter courses by track"
            className="flex flex-nowrap sm:flex-wrap max-w-full overflow-x-auto items-center gap-1.5 p-1 bg-zinc-100 rounded-lg border border-zinc-200"
          >
            {TRACK_FILTERS.map((track) => {
              const active = selectedTrack === track;
              return (
                <button
                  key={track}
                  type="button"
                  onClick={() => setSelectedTrack(track)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-[#09090B] text-white'
                      : 'text-zinc-700 hover:text-[#09090B] hover:bg-white/70'
                  }`}
                >
                  {track === 'All' ? 'All Tracks' : track}
                </button>
              );
            })}
          </div>

          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
            <div className="relative">
              <Search
                className="w-4 h-4 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="course-search" className="sr-only">
                Search courses, tools, or techniques
              </label>
              <input
                id="course-search"
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search Wireshark, Rust, Kerberos..."
                className="w-full sm:w-64 pl-9 pr-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg text-[#09090B] placeholder:text-zinc-400 focus:outline-none focus:border-[#09090B]"
              />
            </div>

            <div>
              <label htmlFor="difficulty-filter" className="sr-only">
                Filter by difficulty
              </label>
              <select
                id="difficulty-filter"
                value={selectedDifficulty}
                onChange={(e) =>
                  setSelectedDifficulty(e.target.value as CourseDifficulty | 'All')
                }
                className="w-full sm:w-auto px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg text-[#09090B] focus:outline-none focus:border-[#09090B]"
              >
                <option value="All">All Levels</option>
                <option value="Intermediate">Intermediate</option>
                <option value="Advanced">Advanced</option>
                <option value="Expert">Expert</option>
              </select>
            </div>
          </div>
        </div>

        {/* Courses Grid */}
        {filteredCourses.length === 0 ? (
          <div className="bg-white border border-zinc-200 rounded-xl p-12 text-center space-y-3">
            <p className="font-display text-lg font-semibold text-[#09090B]">
              No courses match your current filters
            </p>
            <p className="text-sm text-zinc-600">
              Try clearing the search query or switching back to All Tracks.
            </p>
            <button
              type="button"
              onClick={() => {
                setSelectedTrack('All');
                setSelectedDifficulty('All');
                setSearchQuery('');
              }}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#09090B] rounded-lg hover:bg-[#DC2626] transition-colors"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {filteredCourses.map((course) => {
              const summary = computeCourseCompletion(course, progress);
              return (
                <article
                  key={course.id}
                  className="group bg-white border border-zinc-200 rounded-xl overflow-hidden flex flex-col justify-between transition-colors hover:border-zinc-400"
                >
                  <div>
                    <CourseDiagram course={course} />
                    <div className="p-6 space-y-3">
                      <div className="flex flex-wrap items-center gap-1.5 text-xs text-zinc-500 font-mono">
                        <span className="font-semibold text-[#DC2626]">{course.code}</span>
                        <span aria-hidden="true">·</span>
                        <span>{course.track}</span>
                        <span aria-hidden="true">·</span>
                        <span className="tabular-nums">{course.durationHours} hrs</span>
                        <span aria-hidden="true">·</span>
                        <span>{course.difficulty}</span>
                      </div>

                      <h3 className="font-display text-xl font-bold text-[#09090B] leading-snug">
                        {course.title}
                      </h3>

                      <p className="text-sm text-zinc-600 leading-relaxed">
                        {course.subtitle}
                      </p>

                      <p className="text-xs text-zinc-500 pt-1">
                        Tools: {course.tools.join(' · ')}
                      </p>
                    </div>
                  </div>

                  <div className="px-6 pb-6 pt-3 border-t border-zinc-100 space-y-3">
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-zinc-600 tabular-nums">
                          {summary.completedLessonsCount}/{summary.totalLessonsCount} lessons
                          {summary.labCompleted ? ' · Lab passed' : ''}
                        </span>
                        <span className="font-mono font-semibold text-[#09090B] tabular-nums">
                          {summary.percentComplete}%
                        </span>
                      </div>
                      <div className="h-1.5 w-full bg-zinc-100 rounded-full overflow-hidden">
                        <div
                          className="h-full bg-[#DC2626] transition-all duration-300"
                          style={{ width: `${summary.percentComplete}%` }}
                        />
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => onSelectCourse(course.id)}
                      className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-[#09090B] rounded-lg hover:bg-[#DC2626] transition-colors duration-150"
                    >
                      <span>
                        {summary.percentComplete > 0 ? 'Continue Course' : 'Open Course'}
                      </span>
                      <ArrowRight className="w-4 h-4" />
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* 1,260-Module Cybersecurity Technical Drill Matrix */}
      <ModuleMatrixExplorer
        completedModuleIds={completedMatrixIds}
        onToggleModuleComplete={onToggleMatrixModule}
        onPracticeInRange={onOpenRange}
      />
    </div>
  );
};
