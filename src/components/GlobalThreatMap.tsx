import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import worldAtlas from 'world-atlas/countries-110m.json';
import {
  Activity,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';

export type ThreatCategory = 'intrusion' | 'defacement' | 'c2' | 'mitigated';

export interface ThreatNode {
  id: string;
  city: string;
  country: string;
  coords: [number, number]; // [lon, lat]
  sector: string;
}

export interface SimulatedThreatEvent {
  id: string;
  timestamp: string;
  category: ThreatCategory;
  source: ThreatNode;
  target: ThreatNode;
  technique: string;
  vector: string;
  cveOrRef: string;
  severity: 'CRITICAL' | 'HIGH' | 'CONTAINED';
  recommendedHostId: 'corp-web-01' | 'edge-iot-gw' | 'k8s-worker-03' | 'soc-siem-node' | 'ad-dc-01' | 'llm-rag-api' | 'fin-vault-02' | 'edr-win-07';
  recommendedCourseId: string;
  progress: number; // 0 -> 1 animation phase
}

interface GlobalThreatMapProps {
  defaultSpeed?: '1x' | '2x';
  reducedMotion?: boolean;
  onPracticeInRange: (hostId: string, cmd?: string) => void;
  onSelectCourse: (courseId: string) => void;
}

const THREAT_NODES: ThreatNode[] = [
  { id: 'iad', city: 'Ashburn', country: 'US', coords: [-77.49, 39.04], sector: 'Cloud Identity Hub' },
  { id: 'sjc', city: 'San Jose', country: 'US', coords: [-121.89, 37.33], sector: 'AI Inference Cluster' },
  { id: 'fra', city: 'Frankfurt', country: 'DE', coords: [8.68, 50.11], sector: 'Core Banking API' },
  { id: 'lhr', city: 'London', country: 'UK', coords: [-0.12, 51.51], sector: 'FinTech Edge' },
  { id: 'ams', city: 'Amsterdam', country: 'NL', coords: [4.9, 52.37], sector: 'IXP Transit Gateway' },
  { id: 'waw', city: 'Warsaw', country: 'PL', coords: [21.01, 52.23], sector: 'Enterprise AD Forest' },
  { id: 'sto', city: 'Stockholm', country: 'SE', coords: [18.06, 59.33], sector: '5G Telecom Core' },
  { id: 'zrh', city: 'Zurich', country: 'CH', coords: [8.54, 47.37], sector: 'PQC HSM Vault' },
  { id: 'nrt', city: 'Tokyo', country: 'JP', coords: [139.69, 35.69], sector: 'Industrial OT Mesh' },
  { id: 'sin', city: 'Singapore', country: 'SG', coords: [103.82, 1.35], sector: 'Container Ingress' },
  { id: 'icn', city: 'Seoul', country: 'KR', coords: [126.97, 37.56], sector: 'Firmware Build CI' },
  { id: 'blr', city: 'Bangalore', country: 'IN', coords: [77.59, 12.97], sector: 'SaaS API Gateway' },
  { id: 'gru', city: 'Sao Paulo', country: 'BR', coords: [-46.63, -23.55], sector: 'Retail WAF Edge' },
  { id: 'syd', city: 'Sydney', country: 'AU', coords: [151.21, -33.87], sector: 'Kubernetes Control' },
  { id: 'dxb', city: 'Dubai', country: 'AE', coords: [55.27, 25.2], sector: 'Zero-Trust Proxy' },
  { id: 'nbo', city: 'Nairobi', country: 'KE', coords: [36.82, -1.29], sector: 'Mobile Telemetry Relay' },
];

const SCENARIO_TEMPLATES: Omit<SimulatedThreatEvent, 'id' | 'timestamp' | 'source' | 'target' | 'progress'>[] = [
  {
    category: 'intrusion',
    technique: 'T1558.003 Kerberoast RC4 Downgrade',
    vector: 'Active Directory KDC TGS-REQ Sweep',
    cveOrRef: 'MITRE T1558.003',
    severity: 'CRITICAL',
    recommendedHostId: 'ad-dc-01',
    recommendedCourseId: 'active-directory-kerberos-defense',
  },
  {
    category: 'defacement',
    technique: 'T1491.001 Web Root Defacement Probe',
    vector: 'HTTP/2 Smuggling + Reverse Proxy Cache Poison',
    cveOrRef: 'CWE-444 · T1491.001',
    severity: 'HIGH',
    recommendedHostId: 'fin-vault-02',
    recommendedCourseId: 'web-defacement-rasp-forensics',
  },
  {
    category: 'intrusion',
    technique: 'T1611 Privileged HostPath Escape',
    vector: 'Kubernetes Pod Break-Out Attempt',
    cveOrRef: 'MITRE T1611',
    severity: 'CRITICAL',
    recommendedHostId: 'k8s-worker-03',
    recommendedCourseId: 'container-breakout-cgroups-forensics',
  },
  {
    category: 'c2',
    technique: 'T1071.004 High-Entropy DNS TXT Tunnel',
    vector: 'Exfiltration Beacon > 3.8 bits/char',
    cveOrRef: 'MITRE T1071.004',
    severity: 'HIGH',
    recommendedHostId: 'corp-web-01',
    recommendedCourseId: 'network-exploitation-forensics',
  },
  {
    category: 'defacement',
    technique: 'T1190 Edge CMS Template Injection',
    vector: 'DOM Banner Swap & Integrity Hash Tamper',
    cveOrRef: 'OWASP A03 · T1491',
    severity: 'HIGH',
    recommendedHostId: 'corp-web-01',
    recommendedCourseId: 'web-defacement-rasp-forensics',
  },
  {
    category: 'mitigated',
    technique: 'T1055.001 eBPF Tetragon SIGKILL Block',
    vector: 'Unbacked RWX Memory Injection Halted',
    cveOrRef: 'EDR / eBPF LSM',
    severity: 'CONTAINED',
    recommendedHostId: 'edr-win-07',
    recommendedCourseId: 'purple-team-soar-containment',
  },
  {
    category: 'intrusion',
    technique: 'T1059 MCP Tool Docstring Rug-Pull',
    vector: 'Indirect RAG Prompt Execution Probe',
    cveOrRef: 'OWASP LLM01',
    severity: 'CRITICAL',
    recommendedHostId: 'llm-rag-api',
    recommendedCourseId: 'autonomous-agents-mcp-redteaming',
  },
  {
    category: 'mitigated',
    technique: 'T1552.005 IMDSv1 Hop Blocked by Cilium',
    vector: '169.254.169.254 L7 Policy Drop',
    cveOrRef: 'CIS K8s 5.2',
    severity: 'CONTAINED',
    recommendedHostId: 'k8s-worker-03',
    recommendedCourseId: 'k8s-ebpf-tetragon-cilium-mesh',
  },
];

function pickDistinctPair(seed: number): [ThreatNode, ThreatNode] {
  const srcIdx = seed % THREAT_NODES.length;
  let dstIdx = (seed * 7 + 5) % THREAT_NODES.length;
  if (dstIdx === srcIdx) dstIdx = (srcIdx + 3) % THREAT_NODES.length;
  return [THREAT_NODES[srcIdx], THREAT_NODES[dstIdx]];
}

function createSimulatedEvent(seq: number): SimulatedThreatEvent {
  const [source, target] = pickDistinctPair(seq + Math.floor(Math.random() * 11));
  const tpl = SCENARIO_TEMPLATES[(seq + Math.floor(Math.random() * 3)) % SCENARIO_TEMPLATES.length];
  return {
    id: `evt_${Date.now()}_${seq}_${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toLocaleTimeString(),
    category: tpl.category,
    source,
    target,
    technique: tpl.technique,
    vector: tpl.vector,
    cveOrRef: tpl.cveOrRef,
    severity: tpl.severity,
    recommendedHostId: tpl.recommendedHostId,
    recommendedCourseId: tpl.recommendedCourseId,
    progress: 0.08,
  };
}

const CATEGORY_META: Record<
  ThreatCategory,
  { label: string; color: string; shortTag: string }
> = {
  intrusion: { label: 'Red-Team Intrusion', color: '#DC2626', shortTag: 'INTRUSION' },
  defacement: { label: 'Web Defacement', color: '#F59E0B', shortTag: 'DEFACEMENT' },
  c2: { label: 'C2 Beacon', color: '#FB7185', shortTag: 'C2 BEACON' },
  mitigated: { label: 'Blocked by Defense', color: '#10B981', shortTag: 'MITIGATED' },
};

export const GlobalThreatMap: React.FC<GlobalThreatMapProps> = ({
  defaultSpeed = '1x',
  reducedMotion = false,
  onPracticeInRange,
  onSelectCourse,
}) => {
  const [isPlaying, setIsPlaying] = useState(!reducedMotion);
  const [speed, setSpeed] = useState<'1x' | '2x'>(defaultSpeed);
  const [filterCategory, setFilterCategory] = useState<ThreatCategory | 'all'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [events, setEvents] = useState<SimulatedThreatEvent[]>(() => [
    { ...createSimulatedEvent(1), progress: 0.45 },
    { ...createSimulatedEvent(4), progress: 0.72 },
    { ...createSimulatedEvent(8), progress: 0.3 },
    { ...createSimulatedEvent(11), progress: 0.85 },
    { ...createSimulatedEvent(14), progress: 0.58 },
  ]);
  const [totalCounters, setTotalCounters] = useState({
    intrusions: 142,
    defacements: 38,
    c2: 64,
    mitigated: 219,
  });

  const seqRef = useRef(20);

  useEffect(() => {
    setSpeed(defaultSpeed);
  }, [defaultSpeed]);

  // Real-time D3 geodesic arc animation & stream generator
  useEffect(() => {
    if (!isPlaying) return;
    const tickMs = speed === '2x' ? 75 : 130;
    const stepDelta = speed === '2x' ? 0.065 : 0.04;

    const interval = window.setInterval(() => {
      setEvents((prev) => {
        const advanced = prev
          .map((ev) => ({ ...ev, progress: ev.progress + stepDelta }))
          .filter((ev) => ev.progress <= 1.15);

        if (advanced.length < 7 && Math.random() < (speed === '2x' ? 0.45 : 0.3)) {
          seqRef.current += 1;
          const nextEv = createSimulatedEvent(seqRef.current);
          setTotalCounters((c) => ({
            intrusions: c.intrusions + (nextEv.category === 'intrusion' ? 1 : 0),
            defacements: c.defacements + (nextEv.category === 'defacement' ? 1 : 0),
            c2: c.c2 + (nextEv.category === 'c2' ? 1 : 0),
            mitigated: c.mitigated + (nextEv.category === 'mitigated' ? 1 : 0),
          }));
          advanced.unshift(nextEv);
        }
        return advanced.slice(0, 12);
      });
    }, tickMs);

    return () => window.clearInterval(interval);
  }, [isPlaying, speed]);

  // D3 projection & world-atlas GeoJSON paths (computed once)
  const mapGeometry = useMemo(() => {
    const width = 960;
    const height = 430;
    const projection = d3
      .geoNaturalEarth1()
      .scale(172)
      .translate([width / 2, height / 2 + 12]);
    const pathGen = d3.geoPath(projection);

    const topo = worldAtlas as unknown as Topology<{
      countries: GeometryCollection;
      land: GeometryCollection;
    }>;
    const countriesGeo = feature(topo, topo.objects.countries);
    const graticulePath = pathGen(d3.geoGraticule10()) || '';

    const countryPaths =
      countriesGeo.type === 'FeatureCollection'
        ? countriesGeo.features.map((f, idx) => ({
            id: String(f.id || idx),
            d: pathGen(f) || '',
          }))
        : [];

    const projectedNodes = THREAT_NODES.map((node) => {
      const xy = projection(node.coords) || [0, 0];
      return { ...node, x: xy[0], y: xy[1] };
    });

    return { width, height, projection, pathGen, graticulePath, countryPaths, projectedNodes };
  }, []);

  const visibleEvents = useMemo(() => {
    return events.filter((ev) => {
      if (filterCategory !== 'all' && ev.category !== filterCategory) return false;
      if (selectedNodeId && ev.source.id !== selectedNodeId && ev.target.id !== selectedNodeId) {
        return false;
      }
      return true;
    });
  }, [events, filterCategory, selectedNodeId]);

  const handleInjectBurst = () => {
    const burst: SimulatedThreatEvent[] = [0, 1, 2, 4].map((offset) => {
      seqRef.current += 1 + offset;
      return createSimulatedEvent(seqRef.current);
    });
    setTotalCounters((c) => ({
      intrusions: c.intrusions + burst.filter((b) => b.category === 'intrusion').length,
      defacements: c.defacements + burst.filter((b) => b.category === 'defacement').length,
      c2: c.c2 + burst.filter((b) => b.category === 'c2').length,
      mitigated: c.mitigated + burst.filter((b) => b.category === 'mitigated').length,
    }));
    setEvents((prev) => [...burst, ...prev].slice(0, 12));
  };

  const activeSelectedNode = THREAT_NODES.find((n) => n.id === selectedNodeId) || null;

  return (
    <section
      aria-labelledby="global-threat-map-heading"
      className="bg-white border border-zinc-200 rounded-xl overflow-hidden"
    >
      {/* Top Toolbar */}
      <div className="px-4 sm:px-6 py-4 border-b border-zinc-200 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-[#DC2626]">
            <Activity className="w-3.5 h-3.5 shrink-0" />
            <span>SIMULATED GLOBAL THREAT TELEMETRY · D3.JS GEOSPATIAL ENGINE</span>
          </div>
          <h2 id="global-threat-map-heading" className="font-display text-lg sm:text-xl font-bold text-[#09090B] mt-0.5">
            Live Simulated Red-Team Intrusions &amp; Defacement Feed
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 max-w-full">
          <div
            role="group"
            aria-label="Filter simulated threat events"
            className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg"
          >
            {(
              [
                { id: 'all', label: 'All Vectors' },
                { id: 'intrusion', label: 'Intrusions' },
                { id: 'defacement', label: 'Defacements' },
                { id: 'c2', label: 'C2 Beacons' },
                { id: 'mitigated', label: 'Mitigated' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterCategory(tab.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  filterCategory === tab.id
                    ? 'bg-[#09090B] text-white'
                    : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setSpeed((s) => (s === '1x' ? '2x' : '1x'))}
            className="px-3 py-1.5 text-xs font-mono font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg border border-zinc-200 tabular-nums whitespace-nowrap"
          >
            Speed: {speed}
          </button>

          <button
            type="button"
            onClick={() => setIsPlaying((p) => !p)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg border border-zinc-200 whitespace-nowrap"
          >
            {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isPlaying ? 'Pause' : 'Resume'}</span>
          </button>

          <button
            type="button"
            onClick={handleInjectBurst}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Simulate Burst</span>
          </button>
        </div>
      </div>

      {/* Main Split: D3 Map Canvas + Live Telemetry Event Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12">
        <div className="lg:col-span-8 bg-[#09090B] relative p-4 flex flex-col justify-between">
          {/* Telemetry Summary Row */}
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-zinc-800/80 text-xs font-mono">
            <div className="flex flex-wrap items-center gap-4 text-zinc-300 tabular-nums">
              <span>
                Intrusions: <strong className="text-red-400">{totalCounters.intrusions}</strong>
              </span>
              <span>
                Defacements: <strong className="text-amber-400">{totalCounters.defacements}</strong>
              </span>
              <span>
                C2 Beacons: <strong className="text-rose-400">{totalCounters.c2}</strong>
              </span>
              <span>
                Mitigated: <strong className="text-emerald-400">{totalCounters.mitigated}</strong>
              </span>
            </div>
            {activeSelectedNode && (
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="text-[11px] text-zinc-300 hover:text-white underline"
              >
                Node Filter: {activeSelectedNode.city} (Clear)
              </button>
            )}
          </div>

          {/* D3 Natural Earth Map SVG */}
          <div className="w-full overflow-hidden py-2">
            <svg
              viewBox={`0 0 ${mapGeometry.width} ${mapGeometry.height}`}
              className="w-full h-auto block select-none"
              role="img"
              aria-label="Global map displaying simulated red-team intrusion arcs and defacement targets"
            >
              <defs>
                <radialGradient id="redline-arc-glow" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#DC2626" stopOpacity="0.45" />
                  <stop offset="100%" stopColor="#DC2626" stopOpacity="0" />
                </radialGradient>
              </defs>

              {/* Graticule grid */}
              <path
                d={mapGeometry.graticulePath}
                fill="none"
                stroke="#18181B"
                strokeWidth="0.6"
              />

              {/* Landmasses from world-atlas */}
              <g>
                {mapGeometry.countryPaths.map((c) => (
                  <path
                    key={c.id}
                    d={c.d}
                    fill="#18181B"
                    stroke="#27272A"
                    strokeWidth="0.6"
                  />
                ))}
              </g>

              {/* Geodesic Threat Arcs via d3.geoInterpolate */}
              <g>
                {visibleEvents.map((ev) => {
                  const interp = d3.geoInterpolate(ev.source.coords, ev.target.coords);
                  const clampedT = Math.min(1, Math.max(0.05, ev.progress));
                  const steps = 22;
                  const arcCoords: [number, number][] = [];
                  for (let i = 0; i <= steps; i++) {
                    const t = (i / steps) * clampedT;
                    arcCoords.push(interp(t));
                  }
                  const lineString: GeoJSON.Feature<GeoJSON.LineString> = {
                    type: 'Feature',
                    properties: {},
                    geometry: {
                      type: 'LineString',
                      coordinates: arcCoords,
                    },
                  };
                  const arcD = mapGeometry.pathGen(lineString) || '';
                  const headCoord = interp(clampedT);
                  const headPt = mapGeometry.projection(headCoord) || [0, 0];
                  const targetPt = mapGeometry.projection(ev.target.coords) || [0, 0];
                  const meta = CATEGORY_META[ev.category];
                  const fadeOpacity =
                    ev.progress > 1 ? Math.max(0.15, 1 - (ev.progress - 1) * 5) : 0.92;

                  return (
                    <g key={ev.id} opacity={fadeOpacity}>
                      <path
                        d={arcD}
                        fill="none"
                        stroke={meta.color}
                        strokeWidth={ev.category === 'intrusion' ? 2 : 1.6}
                        strokeLinecap="round"
                        strokeDasharray={ev.category === 'defacement' ? '5 3' : undefined}
                      />
                      <circle cx={headPt[0]} cy={headPt[1]} r={3.4} fill={meta.color} />
                      {ev.progress >= 0.9 && (
                        <circle
                          cx={targetPt[0]}
                          cy={targetPt[1]}
                          r={8 + (ev.progress - 0.9) * 34}
                          fill="none"
                          stroke={meta.color}
                          strokeWidth="1.4"
                          opacity={Math.max(0, 1 - (ev.progress - 0.9) * 3.5)}
                        />
                      )}
                    </g>
                  );
                })}
              </g>

              {/* Clickable Regional Sensor Nodes */}
              <g>
                {mapGeometry.projectedNodes.map((node) => {
                  const isSelected = selectedNodeId === node.id;
                  const isActiveTarget = visibleEvents.some((e) => e.target.id === node.id);
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${node.x}, ${node.y})`}
                      onClick={() =>
                        setSelectedNodeId((cur) => (cur === node.id ? null : node.id))
                      }
                      className="cursor-pointer"
                    >
                      {isActiveTarget && (
                        <circle r="7" fill="url(#redline-arc-glow)" />
                      )}
                      <circle
                        r={isSelected ? 5 : 3.2}
                        fill={isSelected ? '#FFFFFF' : isActiveTarget ? '#DC2626' : '#A1A1AA'}
                        stroke="#09090B"
                        strokeWidth="1.2"
                      />
                      <text
                        x="6"
                        y="3"
                        fill={isSelected ? '#FFFFFF' : '#A1A1AA'}
                        fontSize="8.5"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {node.id.toUpperCase()}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>

          {/* Map Legend Footer */}
          <div className="pt-3 border-t border-zinc-800/80 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono text-zinc-400">
            <div className="flex flex-wrap items-center gap-4">
              {(Object.keys(CATEGORY_META) as ThreatCategory[]).map((k) => (
                <span key={k} className="inline-flex items-center gap-1.5 text-zinc-300">
                  <span
                    className="inline-block w-2.5 h-2.5 rounded-sm"
                    style={{ backgroundColor: CATEGORY_META[k].color }}
                    aria-hidden="true"
                  />
                  <span>{CATEGORY_META[k].label}</span>
                </span>
              ))}
            </div>
            <span>Click any node (e.g. IAD, FRA, NRT) to isolate traffic</span>
          </div>
        </div>

        {/* Right Panel: Live Simulated Attack & Defacement Stream */}
        <div className="lg:col-span-4 border-t lg:border-t-0 lg:border-l border-zinc-200 bg-[#FAFAFA] flex flex-col max-h-[500px]">
          <div className="px-4 py-3 border-b border-zinc-200 bg-white flex items-center justify-between">
            <span className="text-xs font-mono font-bold text-[#09090B]">
              LIVE EVENT DISPATCH ({visibleEvents.length})
            </span>
            <span className="text-[11px] font-mono text-zinc-500">SIMULATED TRAINING STREAM</span>
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-zinc-200">
            {visibleEvents.length === 0 ? (
              <div className="p-6 text-center text-xs text-zinc-500">
                No simulated events match your current filter.
              </div>
            ) : (
              visibleEvents.map((ev) => {
                const meta = CATEGORY_META[ev.category];
                return (
                  <div key={ev.id} className="p-3.5 bg-white hover:bg-zinc-50 transition-colors space-y-2">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                      <span
                        className="inline-flex items-center gap-1 font-bold"
                        style={{ color: meta.color }}
                      >
                        {ev.category === 'mitigated' ? (
                          <ShieldCheck className="w-3.5 h-3.5" />
                        ) : (
                          <ShieldAlert className="w-3.5 h-3.5" />
                        )}
                        <span>{meta.shortTag}</span>
                      </span>
                      <span className="text-zinc-500 tabular-nums">{ev.timestamp}</span>
                    </div>

                    <p className="font-display text-xs font-bold text-[#09090B] leading-snug">
                      {ev.technique}
                    </p>
                    <p className="text-[11px] text-zinc-600">
                      {ev.source.city} ({ev.source.country}) &rarr; {ev.target.city} · {ev.target.sector}
                    </p>
                    <p className="text-[11px] font-mono text-zinc-500">
                      {ev.vector} · {ev.cveOrRef}
                    </p>

                    <div className="flex items-center gap-2 pt-1">
                      <button
                        type="button"
                        onClick={() => onPracticeInRange(ev.recommendedHostId, 'cat README.txt')}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-md transition-colors"
                      >
                        <Terminal className="w-3 h-3" />
                        <span>Range: {ev.recommendedHostId}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onSelectCourse(ev.recommendedCourseId)}
                        className="px-2.5 py-1 text-[11px] font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-md transition-colors"
                      >
                        Study Course
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
