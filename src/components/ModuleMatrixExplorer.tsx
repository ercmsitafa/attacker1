import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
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

export const ModuleMatrixExplorer: React.FC<ModuleMatrixExplorerProps> = ({
  completedModuleIds,
  onToggleModuleComplete,
  onPracticeInRange,
}) => {
  const [track, setTrack] = useState<CourseTrack | 'All'>('All');
  const [difficulty, setDifficulty] = useState<CourseDifficulty | 'All'>('All');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const [activeModule, setActiveModule] = useState<MatrixModule | null>(null);
  const [selectedAnswer, setSelectedAnswer] = useState<number | null>(null);

  const pageSize = 9;

  const result = useMemo(
    () =>
      queryMatrixModules({
        track,
        difficulty,
        query,
        page,
        pageSize,
      }),
    [track, difficulty, query, page]
  );

  const completedSet = useMemo(() => new Set(completedModuleIds), [completedModuleIds]);

  const handleOpenModule = (mod: MatrixModule) => {
    setActiveModule(mod);
    setSelectedAnswer(null);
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
            COMPREHENSIVE TECHNICAL ENCYCLOPEDIA
          </p>
          <h2
            id="matrix-heading"
            className="font-display text-2xl sm:text-3xl font-bold text-[#09090B] tracking-tight"
          >
            {result.totalCatalogCount.toLocaleString()}-Module Cybersecurity Drill Matrix
          </h2>
          <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
            Browse every attack primitive, detection rule, and systems defense drill across 10 disciplines. Open any module to verify knowledge or launch directly into the C++20 remote range.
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

          <div className="p-4 rounded-lg bg-[#09090B] text-zinc-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="font-mono text-xs space-y-1 min-w-0">
              <p className="text-zinc-400">
                Remote Host Drill ({activeModule.targetHostId})
              </p>
              <code className="text-emerald-400 break-all">{activeModule.commandExample}</code>
            </div>
            <button
              type="button"
              onClick={() =>
                onPracticeInRange(activeModule.targetHostId, activeModule.commandExample)
              }
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-[#DC2626] hover:bg-[#B91C1C] text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Run on Remote Computer</span>
            </button>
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
