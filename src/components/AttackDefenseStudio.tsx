import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Copy,
  Check,
  Crosshair,
  Flag,
  Layers,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  ATTACK_DEFENSE_PLAYBOOKS,
  ATTACK_LAYERS,
  AttackLayer,
  AttackTechniquePlaybook,
  KILL_CHAIN_PATHS,
  THREAT_EXPOSURES,
} from '../data/attackDefensePlaybook';
import {
  ATTACK_VECTOR_CATALOG,
  AttackLabResult,
  AttackLabVectorId,
  DefenseTier,
  executeAttackDefenseSimulation,
} from '../utils/attackDefenseEngine';
import { LabType } from '../types/curriculum';

interface AttackDefenseStudioProps {
  capturedFlags: string[];
  onCaptureFlag: (flag: string, points?: number) => void;
  onOpenRange: (hostId?: string, initialCmd?: string) => void;
  onOpenLab: (labId: LabType) => void;
}

export const AttackDefenseStudio: React.FC<AttackDefenseStudioProps> = ({
  capturedFlags,
  onCaptureFlag,
  onOpenRange,
  onOpenLab,
}) => {
  const [studioTab, setStudioTab] = useState<'sandbox' | 'playbook' | 'killchain'>('sandbox');

  // Tab 1: Live Exploit & Defense Sandbox state
  const [activeVectorId, setActiveVectorId] = useState<AttackLabVectorId>('sqli');
  const [defenseTier, setDefenseTier] = useState<DefenseTier>('vulnerable');
  const [payloadInput, setPayloadInput] = useState<string>(
    ATTACK_VECTOR_CATALOG[0].presets[1].payload
  );
  const [secondaryInput, setSecondaryInput] = useState<string>('superadmin');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AttackLabResult | null>(null);
  const [verifiedProgress, setVerifiedProgress] = useState<
    Record<string, { exploited: boolean; bypassed: boolean; hardened: boolean }>
  >({});

  // Tab 2: Playbook Encyclopedia state
  const [selectedLayer, setSelectedLayer] = useState<AttackLayer | 'All'>('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedPlaybookId, setSelectedPlaybookId] = useState<string>(
    ATTACK_DEFENSE_PLAYBOOKS[0].id
  );
  const [drillAnswer, setDrillAnswer] = useState<number | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Tab 3: Interactive Threat Model & Kill-Chain Mapper state
  const [activeExposures, setActiveExposures] = useState<string[]>([
    'exp-sqli-concat',
    'exp-ssrf-imds',
    'exp-k8s-sock',
  ]);

  const activeVector = useMemo(
    () => ATTACK_VECTOR_CATALOG.find((v) => v.id === activeVectorId) || ATTACK_VECTOR_CATALOG[0],
    [activeVectorId]
  );

  const selectVector = (vecId: AttackLabVectorId, presetIndex = 1) => {
    const vec = ATTACK_VECTOR_CATALOG.find((v) => v.id === vecId) || ATTACK_VECTOR_CATALOG[0];
    const preset = vec.presets[presetIndex] || vec.presets[0];
    setActiveVectorId(vecId);
    setPayloadInput(preset.payload);
    setSecondaryInput(preset.secondaryInput || 'superadmin');
    setResult(null);
  };

  const runLiveProbe = async (
    overrideTier?: DefenseTier,
    overridePayload?: string,
    overrideVectorId?: AttackLabVectorId,
    overrideSecondary?: string
  ) => {
    const vectorToUse = overrideVectorId || activeVectorId;
    const tierToUse = overrideTier || defenseTier;
    const payloadToUse = overridePayload !== undefined ? overridePayload : payloadInput;
    const secondaryToUse = overrideSecondary !== undefined ? overrideSecondary : secondaryInput;
    setBusy(true);
    try {
      const res = await fetch('/api/attack-lab/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vectorId: vectorToUse,
          defenseTier: tierToUse,
          payload: payloadToUse,
          secondaryInput: secondaryToUse,
        }),
      });
      const data: AttackLabResult = res.ok
        ? ((await res.json()) as AttackLabResult)
        : executeAttackDefenseSimulation({
            vectorId: vectorToUse,
            defenseTier: tierToUse,
            payload: payloadToUse,
            secondaryInput: secondaryToUse,
          });

      setResult(data);
      if (data.flag) {
        onCaptureFlag(data.flag, data.bypassedNaiveFilter ? 150 : 100);
      }

      setVerifiedProgress((prev) => {
        const cur = prev[vectorToUse] || {
          exploited: false,
          bypassed: false,
          hardened: false,
        };
        return {
          ...prev,
          [vectorToUse]: {
            exploited: cur.exploited || data.exploited,
            bypassed: cur.bypassed || data.bypassedNaiveFilter,
            hardened: cur.hardened || (tierToUse === 'hardened' && data.blocked),
          },
        };
      });
    } catch {
      const fallback = executeAttackDefenseSimulation({
        vectorId: vectorToUse,
        defenseTier: tierToUse,
        payload: payloadToUse,
        secondaryInput: secondaryToUse,
      });
      setResult(fallback);
    } finally {
      setBusy(false);
    }
  };

  const filteredPlaybooks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return ATTACK_DEFENSE_PLAYBOOKS.filter((p) => {
      const matchesLayer = selectedLayer === 'All' || p.layer === selectedLayer;
      if (!matchesLayer) return false;
      if (!q) return true;
      return (
        p.title.toLowerCase().includes(q) ||
        p.mitreId.toLowerCase().includes(q) ||
        p.cweId.toLowerCase().includes(q) ||
        p.entryPoint.toLowerCase().includes(q) ||
        p.whyAttackersPass.toLowerCase().includes(q)
      );
    });
  }, [selectedLayer, searchQuery]);

  const activePlaybook: AttackTechniquePlaybook = useMemo(
    () =>
      filteredPlaybooks.find((p) => p.id === selectedPlaybookId) ||
      filteredPlaybooks[0] ||
      ATTACK_DEFENSE_PLAYBOOKS[0],
    [filteredPlaybooks, selectedPlaybookId]
  );

  const activeKillChains = useMemo(
    () =>
      KILL_CHAIN_PATHS.filter((kc) =>
        kc.requiredExposureIds.every((id) => activeExposures.includes(id))
      ),
    [activeExposures]
  );

  const handleCopy = (key: string, text: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    }
  };

  const masteredVectorsCount = Object.values(verifiedProgress).filter(
    (v) => v.exploited && v.hardened
  ).length;

  return (
    <div className="py-8 space-y-8">
      {/* Page Header + Studio Mode Switcher */}
      <div className="border-b border-zinc-200 pb-6 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-2 max-w-3xl">
          <p className="text-xs font-mono font-semibold text-[#DC2626]">
            OFFENSIVE INGRESS &amp; ENGINEERING DEFENSE WORKBENCH
          </p>
          <h1 className="font-display text-3xl sm:text-4xl font-bold text-[#09090B] tracking-tight">
            Attack &amp; Defense Engineering Studio
          </h1>
          <p className="text-sm text-zinc-600 leading-relaxed">
            You cannot defend an application if you do not know every path an attacker can pass through. Probe live vulnerable endpoints, bypass naive regex filters, inspect full kill-chain explanations, and verify root-cause engineering defenses.
          </p>
        </div>

        <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0 self-start">
          <button
            type="button"
            onClick={() => setStudioTab('sandbox')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              studioTab === 'sandbox'
                ? 'bg-[#DC2626] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Crosshair className="w-3.5 h-3.5" />
            <span>Live Exploit &amp; Bypass Lab ({masteredVectorsCount}/8)</span>
          </button>
          <button
            type="button"
            onClick={() => setStudioTab('playbook')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              studioTab === 'playbook'
                ? 'bg-[#09090B] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>All 14 Attack Techniques</span>
          </button>
          <button
            type="button"
            onClick={() => setStudioTab('killchain')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              studioTab === 'killchain'
                ? 'bg-[#09090B] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            <span>Kill-Chain Threat Mapper</span>
          </button>
        </div>
      </div>

      {/* TAB 1: LIVE EXPLOIT, FILTER-BYPASS & DEFENSE SANDBOX */}
      {studioTab === 'sandbox' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Rail: 8 Attack Target Selector */}
          <aside className="lg:col-span-4 space-y-2.5">
            <div className="flex items-center justify-between text-xs font-mono text-zinc-500 px-1">
              <span>SELECT ATTACK SURFACE TARGET</span>
              <span className="tabular-nums">{capturedFlags.length} Flags Total</span>
            </div>
            {ATTACK_VECTOR_CATALOG.map((vec) => {
              const selected = vec.id === activeVectorId;
              const status = verifiedProgress[vec.id];
              const fullyMastered = Boolean(status?.exploited && status?.hardened);
              return (
                <button
                  key={vec.id}
                  type="button"
                  onClick={() => selectVector(vec.id, 1)}
                  className={`w-full text-left p-4 rounded-xl border transition-colors ${
                    selected
                      ? 'bg-[#09090B] border-[#09090B] text-white'
                      : 'bg-white border-zinc-200 text-[#09090B] hover:border-zinc-400'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className="text-[11px] font-mono font-semibold text-[#DC2626]">
                      {vec.code} · {vec.mitreId} · {vec.cweId}
                    </span>
                    {fullyMastered ? (
                      <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-500">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>MASTERED</span>
                      </span>
                    ) : status?.exploited ? (
                      <span className="text-[11px] font-mono text-amber-500">EXPLOITED</span>
                    ) : null}
                  </div>
                  <p className="font-display text-sm font-bold leading-snug">{vec.title}</p>
                  <p
                    className={`text-xs mt-1 line-clamp-2 ${
                      selected ? 'text-zinc-300' : 'text-zinc-600'
                    }`}
                  >
                    {vec.ingressSummary}
                  </p>
                </button>
              );
            })}
          </aside>

          {/* Right Stage: Interactive Attack & Defense Execution */}
          <section className="lg:col-span-8 bg-white border border-zinc-200 rounded-xl overflow-hidden">
            <div className="bg-[#09090B] text-white p-6 space-y-4 border-b border-zinc-800">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="text-xs font-mono text-[#DC2626] font-semibold mb-1">
                    {activeVector.code} · {activeVector.mitreId} · {activeVector.cweId}
                  </p>
                  <h2 className="font-display text-xl font-bold">{activeVector.title}</h2>
                  <p className="text-xs text-zinc-400 mt-1">{activeVector.ingressSummary}</p>
                </div>
              </div>

              {/* 3-Tier Defense Mode Switcher */}
              <div className="space-y-2">
                <p className="text-[11px] font-mono text-zinc-400">
                  TARGET SERVER DEFENSE POSTURE (TEST EXPLOIT → BYPASS NAIVE FILTER → VERIFY FIX)
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  {(
                    [
                      {
                        id: 'vulnerable' as const,
                        label: '1. Vulnerable Target',
                        sub: 'No input/protocol guard',
                      },
                      {
                        id: 'naive-filter' as const,
                        label: '2. Naive Filter / WAF',
                        sub: 'Blocklist — bypassable!',
                      },
                      {
                        id: 'hardened' as const,
                        label: '3. Hardened Fix',
                        sub: 'Root-cause defense',
                      },
                    ] as const
                  ).map((tierOption) => {
                    const active = defenseTier === tierOption.id;
                    return (
                      <button
                        key={tierOption.id}
                        type="button"
                        onClick={() => {
                          setDefenseTier(tierOption.id);
                          void runLiveProbe(tierOption.id, payloadInput);
                        }}
                        className={`text-left px-3.5 py-2.5 rounded-lg border transition-colors ${
                          active
                            ? tierOption.id === 'hardened'
                              ? 'bg-emerald-700 border-emerald-500 text-white'
                              : tierOption.id === 'naive-filter'
                                ? 'bg-amber-600 border-amber-400 text-white'
                                : 'bg-[#DC2626] border-[#DC2626] text-white'
                            : 'bg-zinc-900 border-zinc-800 text-zinc-300 hover:border-zinc-600'
                        }`}
                      >
                        <div className="text-xs font-semibold">{tierOption.label}</div>
                        <div className="text-[11px] opacity-80">{tierOption.sub}</div>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="p-6 space-y-5">
              {/* Defense Tier Context Explanation */}
              <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200 text-xs text-zinc-700 leading-relaxed">
                <span className="font-semibold text-[#09090B]">
                  {defenseTier === 'vulnerable'
                    ? 'Vulnerable Posture: '
                    : defenseTier === 'naive-filter'
                      ? 'Why Naive Filters Fail: '
                      : 'Engineering Fix: '}
                </span>
                {defenseTier === 'vulnerable'
                  ? 'Attacker input enters the parser/runtime directly without structural separation or canonical validation.'
                  : defenseTier === 'naive-filter'
                    ? activeVector.naiveFilterDescription
                    : activeVector.hardenedDefenseDescription}
              </div>

              {/* One-Click Attack & Bypass Payload Presets */}
              <div className="space-y-2">
                <p className="text-xs font-semibold text-[#09090B]">
                  Attack Techniques &amp; Filter-Bypass Payloads
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {activeVector.presets.map((preset) => {
                    const isPicked = payloadInput === preset.payload;
                    return (
                      <button
                        key={preset.label}
                        type="button"
                        onClick={() => {
                          setPayloadInput(preset.payload);
                          if (preset.secondaryInput) {
                            setSecondaryInput(preset.secondaryInput);
                          }
                          void runLiveProbe(defenseTier, preset.payload);
                        }}
                        className={`text-left p-3 rounded-lg border transition-colors ${
                          isPicked
                            ? 'bg-red-50 border-[#DC2626] text-[#09090B]'
                            : 'bg-white border-zinc-200 hover:border-[#09090B]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs font-semibold">
                          <span>{preset.label}</span>
                          <span className="font-mono text-[10px] uppercase text-[#DC2626]">
                            {preset.tierHint}
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-600 mt-1">{preset.note}</p>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Custom Payload Form */}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void runLiveProbe();
                }}
                className="space-y-3"
              >
                <div className="space-y-1.5">
                  <label htmlFor="attack-payload-input" className="block text-xs font-semibold text-zinc-800">
                    Craft or Customize Offensive Payload
                  </label>
                  <textarea
                    id="attack-payload-input"
                    rows={3}
                    value={payloadInput}
                    onChange={(e) => setPayloadInput(e.target.value)}
                    className="w-full p-3 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                  />
                </div>

                {activeVectorId === 'jwt' && (
                  <div className="space-y-1.5">
                    <label htmlFor="jwt-role-claim" className="block text-xs font-semibold text-zinc-800">
                      Target JWT Claim Role
                    </label>
                    <input
                      id="jwt-role-claim"
                      type="text"
                      value={secondaryInput}
                      onChange={(e) => setSecondaryInput(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                    />
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className="text-xs text-zinc-500">
                    Executes safely against isolated backend parser &amp; AST simulation engine.
                  </span>
                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>{busy ? 'Executing Probe...' : 'Launch Live Attack Probe'}</span>
                  </button>
                </div>
              </form>

              {/* Live Forensic Output */}
              {result && (
                <div className="space-y-4 pt-4 border-t border-zinc-200">
                  <div
                    className={`p-4 rounded-lg border flex flex-wrap items-center justify-between gap-3 text-xs ${
                      result.exploited
                        ? 'bg-red-50 border-[#DC2626] text-red-950'
                        : result.blocked
                          ? 'bg-emerald-50 border-emerald-400 text-emerald-950'
                          : 'bg-zinc-50 border-zinc-200 text-zinc-900'
                    }`}
                  >
                    <div className="flex items-center gap-2 font-semibold">
                      {result.exploited ? (
                        <ShieldAlert className="w-4 h-4 text-[#DC2626]" />
                      ) : (
                        <ShieldCheck className="w-4 h-4 text-emerald-700" />
                      )}
                      <span>
                        {result.exploited
                          ? result.bypassedNaiveFilter
                            ? 'FILTER BYPASSED & EXPLOITED'
                            : 'TARGET EXPLOITED'
                          : result.blocked
                            ? 'ATTACK BLOCKED BY DEFENSE'
                            : 'NORMAL EXECUTION'}
                      </span>
                    </div>
                    <span className="font-mono tabular-nums">
                      HTTP {result.httpStatus} · {result.severity}
                    </span>
                  </div>

                  {result.flag && (
                    <div className="p-3.5 rounded-lg bg-[#09090B] text-white flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                      <span className="inline-flex items-center gap-2 text-emerald-400 font-bold">
                        <Flag className="w-4 h-4" />
                        <span>PROOF FLAG CAPTURED: {result.flag}</span>
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setDefenseTier('hardened');
                          void runLiveProbe('hardened', payloadInput);
                        }}
                        className="px-3 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded text-[11px] font-semibold"
                      >
                        Now Test Hardened Fix
                      </button>
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <p className="text-xs font-semibold text-[#09090B]">Ingress Path Traversed</p>
                    <div className="p-3 rounded-lg bg-zinc-100 border border-zinc-200 font-mono text-xs text-zinc-900">
                      {result.ingressPath}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <p className="text-xs font-semibold text-[#09090B]">Backend Execution Trace</p>
                      <pre className="p-3.5 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-[11px] overflow-x-auto max-h-48">
                        {result.executionTrace}
                      </pre>
                    </div>
                    <div className="space-y-1.5">
                      <p className="text-xs font-semibold text-[#09090B]">Server Response Artifact</p>
                      <pre className="p-3.5 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-[11px] overflow-x-auto max-h-48">
                        {result.responseArtifact}
                      </pre>
                    </div>
                  </div>

                  <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200 text-xs text-zinc-800 leading-relaxed">
                    <span className="font-bold text-[#09090B]">Engineering Analysis: </span>
                    {result.explanation}
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {/* TAB 2: ALL 14 ATTACK & DEFENSE TECHNIQUES PLAYBOOK */}
      {studioTab === 'playbook' && (
        <div className="space-y-6">
          {/* Layer Filter & Search */}
          <div className="bg-white border border-zinc-200 rounded-xl p-4 space-y-3">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="relative flex-1 max-w-md">
                <Search className="w-4 h-4 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <label htmlFor="playbook-search" className="sr-only">
                  Search attack techniques
                </label>
                <input
                  id="playbook-search"
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search SQLi, SSRF, Kerberoasting, eBPF, MCP, Solidity, C++20..."
                  className="w-full pl-9 pr-3 py-2 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                />
              </div>
              <span className="text-xs font-mono text-zinc-500 tabular-nums">
                Showing {filteredPlaybooks.length} / {ATTACK_DEFENSE_PLAYBOOKS.length} Full-Stack Techniques
              </span>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {ATTACK_LAYERS.map((layer) => (
                <button
                  key={layer}
                  type="button"
                  onClick={() => setSelectedLayer(layer)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors ${
                    selectedLayer === layer
                      ? 'bg-[#09090B] border-[#09090B] text-white'
                      : 'bg-zinc-50 border-zinc-200 text-zinc-700 hover:border-[#09090B]'
                  }`}
                >
                  {layer}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Technique Index List */}
            <aside className="lg:col-span-4 space-y-2.5 max-h-[820px] overflow-y-auto pr-1">
              {filteredPlaybooks.map((item) => {
                const selected = item.id === activePlaybook.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setSelectedPlaybookId(item.id);
                      setDrillAnswer(null);
                    }}
                    className={`w-full text-left p-4 rounded-xl border transition-colors ${
                      selected
                        ? 'bg-[#09090B] border-[#09090B] text-white'
                        : 'bg-white border-zinc-200 text-[#09090B] hover:border-zinc-400'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono mb-1">
                      <span className="font-semibold text-[#DC2626]">
                        {item.code} · {item.mitreId}
                      </span>
                      <span className={selected ? 'text-zinc-400' : 'text-zinc-500'}>
                        {item.cweId}
                      </span>
                    </div>
                    <p className="font-display text-sm font-bold leading-snug">{item.title}</p>
                    <p className={`text-xs mt-1 ${selected ? 'text-zinc-400' : 'text-zinc-500'}`}>
                      {item.layer}
                    </p>
                  </button>
                );
              })}
            </aside>

            {/* Full Technical Breakdown Panel */}
            <article className="lg:col-span-8 bg-white border border-zinc-200 rounded-xl p-6 sm:p-8 space-y-7">
              <div className="border-b border-zinc-200 pb-5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-zinc-500">
                  <span className="font-bold text-[#DC2626]">
                    {activePlaybook.code} · {activePlaybook.layer} · {activePlaybook.mitreId} · {activePlaybook.cweId}
                  </span>
                  <span>{activePlaybook.owaspRef}</span>
                </div>
                <h2 className="font-display text-2xl font-bold text-[#09090B]">
                  {activePlaybook.title}
                </h2>
                <div className="flex flex-wrap gap-2 pt-2">
                  {activePlaybook.simulatorVector && (
                    <button
                      type="button"
                      onClick={() => {
                        selectVector(activePlaybook.simulatorVector!, 1);
                        setStudioTab('sandbox');
                      }}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors"
                    >
                      <Crosshair className="w-3.5 h-3.5" />
                      <span>Exploit Live in Attack Sandbox</span>
                    </button>
                  )}
                  {activePlaybook.rangeHostId && (
                    <button
                      type="button"
                      onClick={() =>
                        onOpenRange(activePlaybook.rangeHostId, activePlaybook.rangeCommand)
                      }
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
                    >
                      <Terminal className="w-3.5 h-3.5" />
                      <span>Run on {activePlaybook.rangeHostId}</span>
                    </button>
                  )}
                  {activePlaybook.labId && (
                    <button
                      type="button"
                      onClick={() => onOpenLab(activePlaybook.labId!)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 border border-zinc-200 rounded-lg transition-colors"
                    >
                      <span>Open Interactive Lab</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>

              {/* Where Attackers Pass Through + Root Cause */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-4 rounded-xl bg-red-50 border border-red-200 space-y-1.5">
                  <p className="text-xs font-mono font-bold text-[#DC2626]">
                    WHERE ATTACKERS PASS THROUGH (INGRESS)
                  </p>
                  <p className="text-xs sm:text-sm text-zinc-900 leading-relaxed">
                    {activePlaybook.entryPoint}
                  </p>
                </div>
                <div className="p-4 rounded-xl bg-[#FAFAFA] border border-zinc-200 space-y-1.5">
                  <p className="text-xs font-mono font-bold text-[#09090B]">
                    ROOT-CAUSE EXPLANATION
                  </p>
                  <p className="text-xs sm:text-sm text-zinc-700 leading-relaxed">
                    {activePlaybook.whyAttackersPass}
                  </p>
                </div>
              </div>

              {/* 4-Step Kill Chain */}
              <div className="space-y-3">
                <h3 className="font-display text-base font-bold text-[#09090B]">
                  Step-by-Step Offensive Kill Chain
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  {activePlaybook.killChain.map((step) => (
                    <div
                      key={step.stage}
                      className="p-3.5 rounded-lg bg-[#FAFAFA] border border-zinc-200 space-y-1"
                    >
                      <p className="text-xs font-mono font-bold text-[#DC2626]">{step.stage}</p>
                      <p className="text-xs text-zinc-700 leading-relaxed">{step.detail}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Attack Payloads & Filter Bypasses */}
              <div className="space-y-3">
                <h3 className="font-display text-base font-bold text-[#09090B]">
                  Attack Payloads &amp; Filter Bypass Techniques
                </h3>
                <div className="space-y-3">
                  {activePlaybook.attackPayloads.map((ap, idx) => (
                    <div
                      key={ap.name}
                      className="border border-zinc-200 rounded-xl overflow-hidden"
                    >
                      <div className="px-4 py-2.5 bg-zinc-50 border-b border-zinc-200 flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-bold text-[#09090B]">{ap.name}</span>
                        <div className="flex items-center gap-2">
                          {activePlaybook.simulatorVector && (
                            <button
                              type="button"
                              onClick={() => {
                                const vec = activePlaybook.simulatorVector!;
                                setActiveVectorId(vec);
                                setPayloadInput(ap.payload);
                                if (vec === 'jwt') {
                                  setSecondaryInput('superadmin');
                                }
                                setStudioTab('sandbox');
                                window.scrollTo({ top: 0, behavior: 'smooth' });
                                void runLiveProbe(
                                  defenseTier,
                                  ap.payload,
                                  vec,
                                  vec === 'jwt' ? 'superadmin' : undefined
                                );
                              }}
                              className="text-[11px] font-mono font-semibold text-[#DC2626] hover:underline"
                            >
                              Test Payload Live
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleCopy(`ap-${idx}`, ap.payload)}
                            className="inline-flex items-center gap-1 text-[11px] font-mono text-zinc-600 hover:text-[#09090B]"
                          >
                            {copiedKey === `ap-${idx}` ? (
                              <Check className="w-3 h-3 text-emerald-600" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                            <span>{copiedKey === `ap-${idx}` ? 'Copied' : 'Copy'}</span>
                          </button>
                        </div>
                      </div>
                      <pre className="p-3.5 bg-[#09090B] text-red-300 font-mono text-xs overflow-x-auto">
                        {ap.payload}
                      </pre>
                      <p className="px-4 py-2.5 text-xs text-zinc-700 bg-white">
                        {ap.explanation}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Vulnerable vs Hardened Code Side-by-Side */}
              <div className="space-y-3">
                <h3 className="font-display text-base font-bold text-[#09090B]">
                  Vulnerable Code vs. Hardened Engineering Fix
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="rounded-xl overflow-hidden border border-red-200 bg-[#09090B]">
                    <div className="px-3.5 py-2 bg-red-950 text-red-200 text-xs font-mono font-semibold">
                      VULNERABLE ({activePlaybook.vulnerableSnippet.language})
                    </div>
                    <pre className="p-3.5 text-xs font-mono text-zinc-100 overflow-x-auto leading-relaxed">
                      {activePlaybook.vulnerableSnippet.code}
                    </pre>
                  </div>
                  <div className="rounded-xl overflow-hidden border border-emerald-300 bg-[#09090B]">
                    <div className="px-3.5 py-2 bg-emerald-950 text-emerald-200 text-xs font-mono font-semibold">
                      HARDENED FIX ({activePlaybook.hardenedSnippet.language})
                    </div>
                    <pre className="p-3.5 text-xs font-mono text-zinc-100 overflow-x-auto leading-relaxed">
                      {activePlaybook.hardenedSnippet.code}
                    </pre>
                  </div>
                </div>
              </div>

              {/* Detection Signature */}
              <div className="space-y-2">
                <h3 className="font-display text-base font-bold text-[#09090B]">
                  Production Detection Rule ({activePlaybook.detectionRule.engine})
                </h3>
                <pre className="p-4 rounded-xl bg-[#09090B] text-zinc-100 font-mono text-xs overflow-x-auto">
                  {activePlaybook.detectionRule.rule}
                </pre>
              </div>

              {/* Interactive Knowledge Practice Drill */}
              <div className="pt-5 border-t border-zinc-200 space-y-3">
                <p className="text-xs font-mono font-bold text-[#DC2626]">
                  HANDS-ON ENGINEERING PRACTICE DRILL
                </p>
                <p className="text-sm font-semibold text-[#09090B]">
                  {activePlaybook.practiceDrill.question}
                </p>
                <div className="space-y-2">
                  {activePlaybook.practiceDrill.options.map((opt, idx) => {
                    const picked = drillAnswer === idx;
                    const correct = idx === activePlaybook.practiceDrill.correctIndex;
                    let cls = 'bg-white border-zinc-200 text-zinc-800 hover:border-[#09090B]';
                    if (drillAnswer !== null) {
                      if (correct) cls = 'bg-emerald-50 border-emerald-500 text-emerald-950';
                      else if (picked) cls = 'bg-red-50 border-[#DC2626] text-red-950';
                    }
                    return (
                      <button
                        key={idx}
                        type="button"
                        onClick={() => setDrillAnswer(idx)}
                        className={`w-full text-left p-3 rounded-lg border text-xs sm:text-sm transition-colors ${cls}`}
                      >
                        {opt}
                      </button>
                    );
                  })}
                </div>
                {drillAnswer !== null && (
                  <p className="p-3.5 rounded-lg bg-[#FAFAFA] border border-zinc-200 text-xs text-zinc-800 leading-relaxed">
                    {activePlaybook.practiceDrill.rationale}
                  </p>
                )}
              </div>
            </article>
          </div>
        </div>
      )}

      {/* TAB 3: INTERACTIVE THREAT MODELING & KILL-CHAIN MAPPER */}
      {studioTab === 'killchain' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
            <div>
              <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1">
                SIMULATED ARCHITECTURE EXPOSURE SWITCHES
              </p>
              <h2 className="font-display text-lg font-bold text-[#09090B]">
                Toggle Weaknesses to Trace Attacker Paths
              </h2>
              <p className="text-xs text-zinc-600 mt-1">
                Enable or remediate real misconfigurations across your stack to see which multi-hop kill chains attackers can chain together.
              </p>
            </div>

            <div className="space-y-2.5">
              {THREAT_EXPOSURES.map((exp) => {
                const enabled = activeExposures.includes(exp.id);
                return (
                  <label
                    key={exp.id}
                    className={`flex items-start gap-3 p-3.5 rounded-xl border cursor-pointer transition-colors ${
                      enabled
                        ? 'bg-red-50 border-[#DC2626]'
                        : 'bg-[#FAFAFA] border-zinc-200'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={enabled}
                      onChange={() =>
                        setActiveExposures((prev) =>
                          prev.includes(exp.id)
                            ? prev.filter((x) => x !== exp.id)
                            : [...prev, exp.id]
                        )
                      }
                      className="mt-1 accent-[#DC2626]"
                    />
                    <div className="space-y-1 text-xs">
                      <div className="font-mono text-[10px] text-zinc-500">{exp.layer}</div>
                      <div className="font-bold text-[#09090B]">{exp.title}</div>
                      <p className="text-zinc-600">{exp.weaknessDescription}</p>
                      {!enabled && (
                        <p className="text-emerald-800 font-medium">
                          Mitigated: {exp.remediation}
                        </p>
                      )}
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="lg:col-span-7 space-y-4">
            <div className="bg-[#09090B] text-white border border-zinc-800 rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
              <div>
                <p className="text-xs font-mono text-[#DC2626] font-semibold">
                  LIVE ATTACK GRAPH EVALUATION
                </p>
                <h3 className="font-display text-xl font-bold mt-1">
                  {activeKillChains.length === 0
                    ? 'All Chained Kill Paths Severed'
                    : `${activeKillChains.length} Active Attacker Kill Chains Open`}
                </h3>
              </div>
              <div className="text-right font-mono text-xs tabular-nums">
                <div className="text-zinc-400">Open Exposures</div>
                <div className="text-lg font-bold text-white">
                  {activeExposures.length} / {THREAT_EXPOSURES.length}
                </div>
              </div>
            </div>

            {activeKillChains.length === 0 ? (
              <div className="bg-emerald-50 border border-emerald-300 rounded-xl p-8 text-center space-y-2">
                <ShieldCheck className="w-8 h-8 text-emerald-700 mx-auto" />
                <p className="font-display text-lg font-bold text-emerald-950">
                  Zero Multi-Hop Attack Chains Reachable
                </p>
                <p className="text-xs text-emerald-900 max-w-md mx-auto">
                  Every simulated entry vector has been hardened at the protocol or parser boundary. Toggle exposures on the left to study how attackers chain weaknesses.
                </p>
              </div>
            ) : (
              activeKillChains.map((kc) => (
                <div
                  key={kc.id}
                  className="bg-white border border-zinc-200 rounded-xl p-5 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-[#DC2626]" />
                      <h4 className="font-display text-base font-bold text-[#09090B]">
                        {kc.name}
                      </h4>
                    </div>
                    <span className="font-mono text-[11px] font-bold text-[#DC2626]">
                      {kc.severity}
                    </span>
                  </div>

                  <div className="space-y-1.5">
                    {kc.hops.map((hop) => (
                      <div
                        key={hop}
                        className="px-3 py-2 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs"
                      >
                        {hop}
                      </div>
                    ))}
                  </div>

                  <p className="text-xs text-zinc-700 leading-relaxed">
                    <span className="font-semibold text-[#09090B]">Impact: </span>
                    {kc.impact}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
};
