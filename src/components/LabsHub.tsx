import React, { useMemo, useState } from 'react';
import { CheckCircle2, Search } from 'lucide-react';
import { Course, LabType, LearningProgressState } from '../types/curriculum';
import { InteractiveLabRunner } from './InteractiveLabRunner';
import { LiveCryptoBenchPanel } from './labs/LiveCryptoBenchPanel';
import { ThreatIntelWorkbench } from './ThreatIntelWorkbench';

interface LabsHubProps {
  courses: Course[];
  selectedLabId: LabType;
  progress: LearningProgressState;
  initialSection?: 'sandboxes' | 'intel';
  onSelectLab: (labId: LabType) => void;
  onMarkLabPassed: (labId: LabType) => void;
  onOpenCourse: (courseId: string) => void;
  onOpenRange?: () => void;
  onOpenAttackDefense?: () => void;
}

type LabDiscipline =
  | 'All'
  | 'Network & Forensics'
  | 'AppSec & APIs'
  | 'Crypto & Quantum'
  | 'Cloud, K8s & CI/CD'
  | 'Kernel, AD & DFIR'
  | 'AI & Emerging Tech';

const DISCIPLINES: LabDiscipline[] = [
  'All',
  'Network & Forensics',
  'AppSec & APIs',
  'Crypto & Quantum',
  'Cloud, K8s & CI/CD',
  'Kernel, AD & DFIR',
  'AI & Emerging Tech',
];

function classifyLabDiscipline(labId: LabType): Exclude<LabDiscipline, 'All'> {
  if (labId === 'pcap-hunter' || labId === 'wireless-rf' || labId === 'telecom-5g-sdr-can') {
    return 'Network & Forensics';
  }
  if (labId === 'web-exploit' || labId === 'api-smuggle-grpc' || labId === 'rust-cpp-memory') {
    return 'AppSec & APIs';
  }
  if (labId === 'crypto-auditor' || labId === 'pqc-quantum' || labId === 'smart-contract-zk') {
    return 'Crypto & Quantum';
  }
  if (labId === 'cloud-iam-k8s' || labId === 'container-breakout' || labId === 'cicd-supply-chain') {
    return 'Cloud, K8s & CI/CD';
  }
  if (labId === 'siem-sigma' || labId === 'binary-yara' || labId === 'ad-kerberos' || labId === 'dfir-hunting' || labId === 'c2-evasion-edr') {
    return 'Kernel, AD & DFIR';
  }
  return 'AI & Emerging Tech';
}

interface UniqueLabItem {
  labId: LabType;
  discipline: Exclude<LabDiscipline, 'All'>;
  primaryCourse: Course;
  courseCodes: string[];
}

export const LabsHub: React.FC<LabsHubProps> = ({
  courses,
  selectedLabId,
  progress,
  initialSection,
  onSelectLab,
  onMarkLabPassed,
  onOpenCourse,
  onOpenRange,
  onOpenAttackDefense,
}) => {
  const [hubFocus, setHubFocus] = useState<'sandboxes' | 'crypto-bench' | 'intel'>(
    initialSection === 'intel' ? 'intel' : 'sandboxes'
  );
  const [selectedDiscipline, setSelectedDiscipline] = useState<LabDiscipline>('All');
  const [statusFilter, setStatusFilter] = useState<'all' | 'pending' | 'verified'>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const uniqueLabs = useMemo<UniqueLabItem[]>(() => {
    const map = new Map<LabType, UniqueLabItem>();
    for (const c of courses) {
      const existing = map.get(c.labId);
      if (existing) {
        existing.courseCodes.push(c.code);
      } else {
        map.set(c.labId, {
          labId: c.labId,
          discipline: classifyLabDiscipline(c.labId),
          primaryCourse: c,
          courseCodes: [c.code],
        });
      }
    }
    return Array.from(map.values());
  }, [courses]);

  const filteredLabs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return uniqueLabs.filter((item) => {
      if (selectedDiscipline !== 'All' && item.discipline !== selectedDiscipline) return false;
      const done = progress.completedLabs.includes(item.labId);
      if (statusFilter === 'verified' && !done) return false;
      if (statusFilter === 'pending' && done) return false;
      if (!q) return true;
      return (
        item.primaryCourse.labTitle.toLowerCase().includes(q) ||
        item.primaryCourse.labSummary.toLowerCase().includes(q) ||
        item.courseCodes.some((code) => code.toLowerCase().includes(q)) ||
        item.labId.toLowerCase().includes(q)
      );
    });
  }, [uniqueLabs, selectedDiscipline, statusFilter, searchQuery, progress.completedLabs]);

  const activeLabEntry =
    uniqueLabs.find((u) => u.labId === selectedLabId) || uniqueLabs[0];
  const activeCourse = activeLabEntry.primaryCourse;

  return (
    <div className="py-8 space-y-8 min-w-0 max-w-full">
      {/* Header & Top Navigation Switcher */}
      <div className="border-b border-zinc-200 pb-6 flex flex-col xl:flex-row xl:items-end justify-between gap-4 min-w-0">
        <div className="min-w-0">
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-2">
            HANDS-ON SECURITY SANDBOXES &amp; CRYPTO ENGINE
          </p>
          <h1 className="font-display text-3xl font-bold text-[#09090B] tracking-tight">
            {uniqueLabs.length} Interactive Cybersecurity Labs
          </h1>
          <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
            Practice packet forensics, Sigma/YARA parsers, Kubernetes &amp; Tetragon eBPF manifests, PQC lattice cryptography, ASan memory debugging, CAN-FD SecOC, Solidity/Circom proofs, and autonomous MCP firewalls.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 w-full xl:w-auto min-w-0">
          <div className="flex flex-wrap sm:inline-flex gap-1 p-1 bg-zinc-100 border border-zinc-200 rounded-lg w-full sm:w-auto max-w-full">
            <button
              type="button"
              onClick={() => setHubFocus('sandboxes')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                hubFocus === 'sandboxes' ? 'bg-[#09090B] text-white' : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              20 Security Labs ({progress.completedLabs.length}/{uniqueLabs.length})
            </button>
            <button
              type="button"
              onClick={() => setHubFocus('crypto-bench')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                hubFocus === 'crypto-bench' ? 'bg-[#09090B] text-white' : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              Live Crypto, PQC &amp; WebAuthn Bench
            </button>
            <button
              type="button"
              onClick={() => setHubFocus('intel')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                hubFocus === 'intel' ? 'bg-[#DC2626] text-white' : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              Global CVE &amp; Rule Engine
            </button>
          </div>
          {onOpenAttackDefense && (
            <button
              type="button"
              onClick={onOpenAttackDefense}
              className="px-3.5 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors whitespace-nowrap"
            >
              Attack &amp; Defense Studio
            </button>
          )}
          {onOpenRange && (
            <button
              type="button"
              onClick={onOpenRange}
              className="px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors whitespace-nowrap"
            >
              Open Remote Computer
            </button>
          )}
        </div>
      </div>

      {hubFocus === 'intel' ? (
        <ThreatIntelWorkbench />
      ) : hubFocus === 'crypto-bench' ? (
        <LiveCryptoBenchPanel />
      ) : (
        <div className="space-y-6 min-w-0">
          {/* Well-Arranged Discipline Filter & Search Bar */}
          <div className="bg-white border border-zinc-200 rounded-xl p-4 space-y-3 min-w-0">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="relative flex-1 max-w-md min-w-0">
                <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="search"
                  aria-label="Filter labs"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search labs by protocol, tool, or code (PQC, YARA, ASan, MCP)..."
                  className="pl-8 pr-3 py-2 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B] w-full"
                />
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <select
                  aria-label="Filter labs by completion status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}
                  className="px-3 py-2 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                >
                  <option value="all">All Statuses ({uniqueLabs.length})</option>
                  <option value="pending">Pending ({uniqueLabs.length - progress.completedLabs.length})</option>
                  <option value="verified">Verified ({progress.completedLabs.length})</option>
                </select>
                <span className="text-xs font-mono text-zinc-500 tabular-nums whitespace-nowrap">
                  Showing {filteredLabs.length} / {uniqueLabs.length}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5 pt-1 border-t border-zinc-100">
              {DISCIPLINES.map((disc) => (
                <button
                  key={disc}
                  type="button"
                  onClick={() => setSelectedDiscipline(disc)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap ${
                    selectedDiscipline === disc
                      ? 'bg-[#09090B] text-white border-[#09090B]'
                      : 'bg-[#FAFAFA] text-zinc-700 border-zinc-200 hover:border-zinc-400'
                  }`}
                >
                  {disc}
                </button>
              ))}
            </div>
          </div>

          {/* Filtered Lab Selector Grid */}
          {filteredLabs.length === 0 ? (
            <div className="p-8 bg-white border border-zinc-200 rounded-xl text-center space-y-2">
              <p className="font-display font-bold text-[#09090B]">No labs match your filter criteria</p>
              <button
                type="button"
                onClick={() => {
                  setSelectedDiscipline('All');
                  setStatusFilter('all');
                  setSearchQuery('');
                }}
                className="px-3 py-1.5 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 rounded-lg"
              >
                Reset Lab Filters
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {filteredLabs.map((item) => {
                const course = item.primaryCourse;
                const isSelected = item.labId === activeCourse.labId;
                const isDone = progress.completedLabs.includes(item.labId);
                return (
                  <button
                    key={item.labId}
                    type="button"
                    onClick={() => onSelectLab(item.labId)}
                    className={`text-left p-4 rounded-xl border transition-colors duration-75 ${
                      isSelected
                        ? 'bg-[#09090B] border-[#09090B] text-white'
                        : 'bg-white border-zinc-200 text-[#09090B] hover:border-zinc-400'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="text-[11px] font-mono font-semibold text-[#DC2626] truncate">
                        {item.courseCodes.join(' · ')}
                      </span>
                      {isDone && (
                        <CheckCircle2
                          className={`w-4 h-4 shrink-0 ${
                            isSelected ? 'text-emerald-400' : 'text-emerald-600'
                          }`}
                        />
                      )}
                    </div>
                    <p className={`text-[11px] font-mono mb-1 ${isSelected ? 'text-zinc-400' : 'text-zinc-500'}`}>
                      {item.discipline}
                    </p>
                    <p className="font-display text-sm font-bold leading-snug">
                      {course.labTitle}
                    </p>
                    <p
                      className={`text-xs mt-1 line-clamp-2 ${
                        isSelected ? 'text-zinc-300' : 'text-zinc-500'
                      }`}
                    >
                      {course.labSummary}
                    </p>
                  </button>
                );
              })}
            </div>
          )}

          {/* Active Lab Workbench */}
          <div className="space-y-4 pt-2">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-xl font-bold text-[#09090B]">
                  {activeCourse.labTitle}
                </h2>
                <p className="text-xs text-zinc-600">
                  {activeLabEntry.discipline} · Applies to: {activeLabEntry.courseCodes.join(', ')} · {activeCourse.labSummary}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onOpenCourse(activeCourse.id)}
                className="px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 border border-zinc-200 rounded-lg hover:bg-zinc-200 transition-colors"
              >
                Review {activeCourse.code} Course Material
              </button>
            </div>

            <InteractiveLabRunner
              labId={activeCourse.labId}
              isCompleted={progress.completedLabs.includes(activeCourse.labId)}
              onMarkLabPassed={onMarkLabPassed}
            />
          </div>
        </div>
      )}
    </div>
  );
};
