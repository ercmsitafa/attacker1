import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Play,
  Search,
  Terminal,
  X,
} from 'lucide-react';
import {
  CourseDifficulty,
  CourseTrack,
  MatrixModule,
} from '../types/curriculum';
import { queryMatrixModules } from '../data/moduleMatrix';

interface ModuleMatrixExplorerProps {
  completedModuleIds: string[];
  onToggleModuleComplete: (moduleId: string) => void;
  onPracticeInRange: (hostId: string, command: string) => void;
}

const MATRIX_TRACKS: (CourseTrack | 'All')[] = [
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

function getSessionIdForDrill(): string {
  try {
    return localStorage.getItem('redline_range_session_v1') || 'op_default';
  } catch {
    return 'op_default';
  }
}

export const ModuleMatrixExplorer: React.FC<ModuleMatrixExplorerProps> = ({
  completedModuleIds,
  onToggleModuleComplete,
  onPracticeInRange,
}) => {
  const [track, setTrack] = useState<CourseTrack | 'All'>('All');
  const [difficulty, setDifficulty] = useState<CourseDifficulty | 'All'>('All');
  const [completionFilter, setCompletionFilter] = useState<'all' | 'remaining' | 'mastered'>('all');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const [activeModule, setActiveModule] = useState<MatrixModule | null>(null);
  const [selectedAnswer, setSelectedAnswer] = useState<number | null>(null);
  const [drillCommand, setDrillCommand] = useState('');
  const [drillOutput, setDrillOutput] = useState<{
    stdout: string;
    stderr: string;
    durationMs?: number;
    capturedFlags?: string[];
  } | null>(null);
  const [drillBusy, setDrillBusy] = useState(false);

  const pageSize = 9;
  const completedSet = useMemo(() => new Set(completedModuleIds), [completedModuleIds]);

  const result = useMemo(() => {
    if (completionFilter === 'all') {
      return queryMatrixModules({
        track,
        difficulty,
        query,
        page,
        pageSize,
      });
    }
    const allMatched = queryMatrixModules({
      track,
      difficulty,
      query,
      page: 1,
      pageSize: 2000,
    });
    const filtered = allMatched.items.filter((m) =>
      completionFilter === 'mastered' ? completedSet.has(m.id) : !completedSet.has(m.id)
    );
    const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
    const safePage = Math.min(Math.max(1, page), totalPages);
    const start = (safePage - 1) * pageSize;
    return {
      items: filtered.slice(start, start + pageSize),
      totalMatched: filtered.length,
      totalCatalogCount: allMatched.totalCatalogCount,
      page: safePage,
      totalPages,
    };
  }, [track, difficulty, completionFilter, query, page, completedSet]);

  const handleOpenModule = (mod: MatrixModule) => {
    setActiveModule(mod);
    setSelectedAnswer(null);
    setDrillCommand(mod.commandExample);
    setDrillOutput(null);
  };

  const runLiveModuleCommand = async () => {
    if (!activeModule || !drillCommand.trim()) return;
    setDrillBusy(true);
    try {
      const res = await fetch('/api/range/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId: getSessionIdForDrill(),
          hostId: activeModule.targetHostId,
          command: drillCommand.trim(),
        }),
      });
      const data = await res.json();
      setDrillOutput({
        stdout: data.stdout || '',
        stderr: data.stderr || data.error || '',
        durationMs: data.engineDurationMs,
        capturedFlags: data.capturedFlags || [],
      });
    } catch (err) {
      setDrillOutput({
        stdout: '',
        stderr: err instanceof Error ? err.message : 'Unable to reach range host API.',
      });
    } finally {
      setDrillBusy(false);
    }
  };

  return (
    <section
      id="module-encyclopedia"
      aria-labelledby="matrix-heading"
      className="space-y-6 pt-6 border-t border-zinc-200 pb-12"
    >
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1.5">
            COMPREHENSIVE TECHNICAL PRACTICE MATRIX
          </p>
          <h2
            id="matrix-heading"
            className="font-display text-2xl sm:text-3xl font-bold text-[#09090B] tracking-tight"
          >
            {result.totalCatalogCount.toLocaleString()}-Module Interactive Practice Matrix
          </h2>
          <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
            Filter attack primitives, detection rules, and systems defense drills across 10 tracks. Open any drill to run real commands inline against the remote C++20 range or launch the full terminal workspace.
          </p>
        </div>
        <div className="text-xs font-mono text-zinc-600 tabular-nums shrink-0">
          {completedModuleIds.length} / {result.totalCatalogCount.toLocaleString()} Mastered · Showing{' '}
          {result.totalMatched.toLocaleString()} Matches
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-col lg:flex-row gap-3 lg:items-center justify-between bg-white border border-zinc-200 rounded-xl p-4">
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 flex-1">
          <div className="relative flex-1 max-w-md">
            <Search
              className="w-4 h-4 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <label htmlFor="matrix-search" className="sr-only">
              Search cybersecurity modules
            </label>
            <input
              id="matrix-search"
              type="search"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search e.g. Kerberoasting, eBPF, std::span, WPA3, Modbus..."
              className="w-full pl-9 pr-3 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
          </div>

          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 min-w-0">
            <label htmlFor="matrix-track" className="sr-only">
              Filter modules by track
            </label>
            <select
              id="matrix-track"
              value={track}
              onChange={(e) => {
                setTrack(e.target.value as CourseTrack | 'All');
                setPage(1);
              }}
              className="w-full sm:w-auto min-w-0 px-3 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg"
            >
              {MATRIX_TRACKS.map((t) => (
                <option key={t} value={t}>
                  {t === 'All' ? 'All 10 Tracks' : t}
                </option>
              ))}
            </select>

            <label htmlFor="matrix-difficulty" className="sr-only">
              Filter modules by difficulty
            </label>
            <select
              id="matrix-difficulty"
              value={difficulty}
              onChange={(e) => {
                setDifficulty(e.target.value as CourseDifficulty | 'All');
                setPage(1);
              }}
              className="w-full sm:w-auto min-w-0 px-3 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg"
            >
              <option value="All">All Levels</option>
              <option value="Intermediate">Intermediate</option>
              <option value="Advanced">Advanced</option>
              <option value="Expert">Expert</option>
            </select>

            <label htmlFor="matrix-status" className="sr-only">
              Filter modules by mastery status
            </label>
            <select
              id="matrix-status"
              value={completionFilter}
              onChange={(e) => {
                setCompletionFilter(e.target.value as 'all' | 'remaining' | 'mastered');
                setPage(1);
              }}
              className="w-full sm:w-auto min-w-0 px-3 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg"
            >
              <option value="all">All Drills</option>
              <option value="remaining">Remaining</option>
              <option value="mastered">Mastered</option>
            </select>
          </div>
        </div>

        {/* Pagination Controls */}
        <div className="flex items-center justify-between sm:justify-end gap-2 shrink-0">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="Previous modules page"
            className="p-2 rounded-lg border border-zinc-200 bg-white hover:bg-zinc-100 disabled:opacity-40"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          <span className="text-xs font-mono text-zinc-700 tabular-nums px-2">
            Page {page} / {result.totalPages}
          </span>
          <button
            type="button"
            disabled={page >= result.totalPages}
            onClick={() => setPage((p) => Math.min(result.totalPages, p + 1))}
            aria-label="Next modules page"
            className="p-2 rounded-lg border border-zinc-200 bg-white hover:bg-zinc-100 disabled:opacity-40"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Inline Active Module Drill Workbench */}
      {activeModule && (
        <div className="bg-white border-2 border-[#09090B] rounded-xl p-6 space-y-5">
          <div className="flex items-start justify-between gap-4 border-b border-zinc-200 pb-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-zinc-500">
                <span className="font-bold text-[#DC2626]">{activeModule.code}</span>
                <span aria-hidden="true">·</span>
                <span>{activeModule.track}</span>
                <span aria-hidden="true">·</span>
                <span>{activeModule.frameworkRef}</span>
                <span aria-hidden="true">·</span>
                <span>{activeModule.durationMinutes} min</span>
              </div>
              <h3 className="font-display text-xl font-bold text-[#09090B]">
                {activeModule.title}
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setActiveModule(null)}
              aria-label="Close module workbench"
              className="p-2 rounded-lg border border-zinc-200 hover:bg-zinc-100 text-zinc-700"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <p className="text-sm text-zinc-700 leading-relaxed">{activeModule.summary}</p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200 space-y-1.5">
              <p className="font-mono font-bold text-[#DC2626]">ATTACK MECHANISM</p>
              <p className="text-zinc-700 leading-relaxed">{activeModule.attackVector}</p>
            </div>
            <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200 space-y-1.5">
              <p className="font-mono font-bold text-[#09090B]">HARDENED CONTROL</p>
              <p className="text-zinc-700 leading-relaxed">{activeModule.defenseControl}</p>
            </div>
          </div>

          {/* Live Inline Remote Range Execution */}
          <div className="rounded-lg bg-[#09090B] text-zinc-100 border border-zinc-800 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <span className="text-xs font-mono text-zinc-400">
                Live Target Host: <strong className="text-zinc-100">{activeModule.targetHostId}</strong>
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={drillBusy}
                  onClick={() => void runLiveModuleCommand()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold bg-[#DC2626] hover:bg-[#B91C1C] text-white rounded-lg disabled:opacity-50 transition-colors"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{drillBusy ? 'Executing...' : 'Execute Live on Host'}</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onPracticeInRange(activeModule.targetHostId, drillCommand || activeModule.commandExample)
                  }
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold bg-zinc-800 hover:bg-zinc-700 text-zinc-100 rounded-lg transition-colors"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>Open Full Range</span>
                </button>
              </div>
            </div>

            <div className="flex items-center gap-2 bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2">
              <span className="text-xs font-mono text-[#DC2626] select-none">$</span>
              <input
                type="text"
                aria-label="Edit range command"
                value={drillCommand}
                onChange={(e) => setDrillCommand(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    void runLiveModuleCommand();
                  }
                }}
                className="flex-1 bg-transparent font-mono text-xs text-emerald-400 focus:outline-none"
              />
            </div>

            {drillOutput && (
              <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3 font-mono text-xs space-y-2 max-h-56 overflow-y-auto">
                {typeof drillOutput.durationMs === 'number' && (
                  <p className="text-[11px] text-zinc-500">
                    Executed on {activeModule.targetHostId} in {drillOutput.durationMs.toFixed(2)} ms
                    {drillOutput.capturedFlags && drillOutput.capturedFlags.length > 0
                      ? ` · Flags on host: ${drillOutput.capturedFlags.length}`
                      : ''}
                  </p>
                )}
                {drillOutput.stdout && (
                  <pre className="whitespace-pre-wrap text-zinc-200 leading-relaxed">
                    {drillOutput.stdout}
                  </pre>
                )}
                {drillOutput.stderr && (
                  <pre className="whitespace-pre-wrap text-red-400 leading-relaxed">
                    {drillOutput.stderr}
                  </pre>
                )}
              </div>
            )}
          </div>

          {/* Micro Verification Check */}
          <div className="space-y-2.5 pt-2 border-t border-zinc-200">
            <p className="text-xs font-semibold text-[#09090B]">{activeModule.checkQuestion}</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {activeModule.checkOptions.map((opt, idx) => {
                const picked = selectedAnswer === idx;
                const isRight = idx === activeModule.correctIndex;
                let cls = 'bg-white border-zinc-200 text-zinc-800 hover:border-[#09090B]';
                if (selectedAnswer !== null) {
                  if (isRight) cls = 'bg-emerald-50 border-emerald-500 text-emerald-950';
                  else if (picked) cls = 'bg-red-50 border-[#DC2626] text-red-950';
                }
                return (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => setSelectedAnswer(idx)}
                    className={`text-left p-3 rounded-lg border text-xs transition-colors ${cls}`}
                  >
                    {opt}
                  </button>
                );
              })}
            </div>
            {selectedAnswer !== null && (
              <p className="text-xs text-zinc-700 bg-zinc-50 border border-zinc-200 rounded-lg p-3">
                {activeModule.rationale}
              </p>
            )}
          </div>

          <div className="flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={() => onToggleModuleComplete(activeModule.id)}
              className={`inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg transition-colors ${
                completedSet.has(activeModule.id)
                  ? 'bg-emerald-50 border border-emerald-300 text-emerald-800'
                  : 'bg-[#09090B] text-white hover:bg-[#DC2626]'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>
                {completedSet.has(activeModule.id) ? 'Module Mastered' : 'Mark Module Complete'}
              </span>
            </button>
          </div>
        </div>
      )}

      {/* Paginated Module Cards Grid */}
      {result.items.length === 0 ? (
        <div className="p-10 bg-white border border-zinc-200 rounded-xl text-center space-y-2">
          <p className="font-display font-bold text-[#09090B]">No modules match your search</p>
          <p className="text-xs text-zinc-600">Reset search terms or choose All 10 Tracks.</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {result.items.map((mod) => {
            const done = completedSet.has(mod.id);
            return (
              <button
                key={mod.id}
                type="button"
                onClick={() => handleOpenModule(mod)}
                className="text-left bg-white border border-zinc-200 hover:border-[#09090B] rounded-xl p-5 flex flex-col justify-between gap-3 transition-colors"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="font-bold text-[#DC2626]">{mod.code}</span>
                    <span className="text-zinc-500">
                      {mod.difficulty} · {mod.durationMinutes}m
                    </span>
                  </div>
                  <h3 className="font-display text-sm font-bold text-[#09090B] leading-snug">
                    {mod.title}
                  </h3>
                  <p className="text-xs text-zinc-600 line-clamp-2">{mod.summary}</p>
                </div>
                <div className="pt-2 border-t border-zinc-100 flex items-center justify-between text-[11px] font-mono text-zinc-500">
                  <span className="truncate">{mod.domain}</span>
                  {done ? (
                    <span className="inline-flex items-center gap-1 text-emerald-700 font-semibold shrink-0">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Mastered</span>
                    </span>
                  ) : (
                    <span className="text-[#09090B] font-semibold shrink-0">Open Drill</span>
                  )}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
};
