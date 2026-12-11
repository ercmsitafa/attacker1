import React, { useState } from 'react';
import {
  AlertTriangle,
  Database,
  FileCode2,
  Play,
  Radar,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  SAMPLE_SCAN_PRESETS,
  StaticScanReport,
  analyzeDefensiveSource,
} from '../utils/vulnScanner';

interface OsvVulnItem {
  id: string;
  summary?: string;
  details?: string;
  published?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  references?: { type: string; url: string }[];
}

export const ThreatIntelWorkbench: React.FC = () => {
  const [tab, setTab] = useState<'osv-cve' | 'static-scanner'>('osv-cve');

  // OSV Live CVE Lookup state
  const [lookupMode, setLookupMode] = useState<'package' | 'vuln-id'>('package');
  const [ecosystem, setEcosystem] = useState('PyPI');
  const [packageName, setPackageName] = useState('torch');
  const [pkgVersion, setPkgVersion] = useState('');
  const [vulnIdInput, setVulnIdInput] = useState('CVE-2024-3094');
  const [osvBusy, setOsvBusy] = useState(false);
  const [osvError, setOsvError] = useState<string | null>(null);
  const [osvResults, setOsvResults] = useState<OsvVulnItem[]>([]);
  const [osvTotal, setOsvTotal] = useState<number>(0);

  // Static Vulnerability & Detection Rule Generator state
  const [sourceCode, setSourceCode] = useState(SAMPLE_SCAN_PRESETS[0].code);
  const [scanReport, setScanReport] = useState<StaticScanReport>(() =>
    analyzeDefensiveSource(SAMPLE_SCAN_PRESETS[0].code)
  );

  const handleOsvQuery = async (e?: React.FormEvent, customPkg?: { eco: string; pkg: string }) => {
    if (e) e.preventDefault();
    const targetEco = customPkg?.eco || ecosystem;
    const targetPkg = customPkg?.pkg || packageName;
    if (customPkg) {
      setLookupMode('package');
      setEcosystem(targetEco);
      setPackageName(targetPkg);
    }

    setOsvBusy(true);
    setOsvError(null);
    try {
      const payload =
        !customPkg && lookupMode === 'vuln-id'
          ? { mode: 'vuln-id', vulnId: vulnIdInput }
          : {
              mode: 'package',
              ecosystem: targetEco,
              packageName: targetPkg,
              version: pkgVersion.trim(),
            };

      const res = await fetch('/api/intel/cve-lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as {
        vulns?: OsvVulnItem[];
        totalFound?: number;
        error?: string;
      };
      if (!res.ok) {
        setOsvError(data.error || 'Unable to query OSV global CVE feed.');
        setOsvResults([]);
      } else {
        setOsvResults(data.vulns || []);
        setOsvTotal(data.totalFound ?? (data.vulns?.length || 0));
      }
    } catch (err) {
      setOsvError(err instanceof Error ? err.message : 'OSV API network failure.');
    } finally {
      setOsvBusy(false);
    }
  };

  return (
    <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-200 pb-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1">
            GLOBAL VULNERABILITY &amp; DETECTION ENGINEERING ENGINE
          </p>
          <h2 className="font-display text-xl font-bold text-[#09090B]">
            Live OSV CVE Advisory Feed &amp; Multi-Language Detection Rule Generator
          </h2>
          <p className="text-xs text-zinc-600 mt-1">
            Search live advisories across millions of open-source releases (PyPI, npm, Crates.io, Go, Linux) or scan code, Kubernetes YAML, Dockerfiles, and MCP schemas to generate verified Semgrep, Sigma, Falco eBPF, and YARA defenses.
          </p>
        </div>

        <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0 self-start">
          <button
            type="button"
            onClick={() => setTab('osv-cve')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              tab === 'osv-cve'
                ? 'bg-[#09090B] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Database className="w-3.5 h-3.5" />
            <span>Global OSV CVE Lookup</span>
          </button>
          <button
            type="button"
            onClick={() => setTab('static-scanner')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              tab === 'static-scanner'
                ? 'bg-[#DC2626] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Radar className="w-3.5 h-3.5" />
            <span>Code, AI &amp; K8s Detection Engine</span>
          </button>
        </div>
      </div>

      {tab === 'osv-cve' ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
              <button
                type="button"
                onClick={() => setLookupMode('package')}
                className={`px-3 py-1 text-xs font-semibold rounded-md ${
                  lookupMode === 'package' ? 'bg-white text-[#09090B] shadow-xs' : 'text-zinc-600'
                }`}
              >
                Query Package Ecosystem
              </button>
              <button
                type="button"
                onClick={() => setLookupMode('vuln-id')}
                className={`px-3 py-1 text-xs font-semibold rounded-md ${
                  lookupMode === 'vuln-id' ? 'bg-white text-[#09090B] shadow-xs' : 'text-zinc-600'
                }`}
              >
                Direct CVE / GHSA ID
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-zinc-500">Presets:</span>
              {[
                { eco: 'PyPI', pkg: 'torch' },
                { eco: 'PyPI', pkg: 'langchain' },
                { eco: 'npm', pkg: 'express' },
                { eco: 'crates.io', pkg: 'openssl' },
              ].map((p) => (
                <button
                  key={`${p.eco}-${p.pkg}`}
                  type="button"
                  onClick={() => void handleOsvQuery(undefined, p)}
                  className="px-2.5 py-1 text-xs font-mono bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-md"
                >
                  {p.eco}:{p.pkg}
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={(e) => void handleOsvQuery(e)} className="grid grid-cols-1 md:grid-cols-12 gap-3">
            {lookupMode === 'package' ? (
              <>
                <div className="md:col-span-3">
                  <label htmlFor="osv-eco" className="sr-only">
                    Ecosystem
                  </label>
                  <select
                    id="osv-eco"
                    value={ecosystem}
                    onChange={(e) => setEcosystem(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  >
                    <option value="PyPI">PyPI (Python / AI)</option>
                    <option value="npm">npm (Node / JS)</option>
                    <option value="crates.io">crates.io (Rust)</option>
                    <option value="Go">Go Modules</option>
                    <option value="Maven">Maven (Java)</option>
                    <option value="Linux">Linux Kernel</option>
                  </select>
                </div>
                <div className="md:col-span-4">
                  <label htmlFor="osv-pkg" className="sr-only">
                    Package Name
                  </label>
                  <input
                    id="osv-pkg"
                    type="text"
                    value={packageName}
                    onChange={(e) => setPackageName(e.target.value)}
                    placeholder="Package name (e.g., torch, transformers)"
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  />
                </div>
                <div className="md:col-span-3">
                  <label htmlFor="osv-ver" className="sr-only">
                    Optional Version
                  </label>
                  <input
                    id="osv-ver"
                    type="text"
                    value={pkgVersion}
                    onChange={(e) => setPkgVersion(e.target.value)}
                    placeholder="Version (optional)"
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  />
                </div>
              </>
            ) : (
              <div className="md:col-span-10">
                <label htmlFor="osv-vuln-id" className="sr-only">
                  CVE or GHSA ID
                </label>
                <input
                  id="osv-vuln-id"
                  type="text"
                  value={vulnIdInput}
                  onChange={(e) => setVulnIdInput(e.target.value)}
                  placeholder="Enter CVE-2024-3094, GHSA-..., or PYSEC-..."
                  className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                />
              </div>
            )}

            <div className="md:col-span-2">
              <button
                type="submit"
                disabled={osvBusy}
                className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors"
              >
                <Search className="w-3.5 h-3.5" />
                <span>{osvBusy ? 'Searching...' : 'Query OSV'}</span>
              </button>
            </div>
          </form>

          {osvError && (
            <div className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900">
              {osvError}
            </div>
          )}

          {osvResults.length > 0 && (
            <div className="space-y-2.5">
              <p className="text-xs font-mono text-zinc-600 tabular-nums">
                Showing {osvResults.length} advisory record(s) (Total matched in OSV: {osvTotal})
              </p>
              <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
                {osvResults.map((v) => (
                  <div
                    key={v.id}
                    className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                      <span className="font-bold text-[#DC2626]">{v.id}</span>
                      <span className="text-zinc-500">
                        {v.aliases?.slice(0, 3).join(' · ') || 'Advisory'}
                        {v.published ? ` · ${v.published.slice(0, 10)}` : ''}
                      </span>
                    </div>
                    <p className="text-sm font-semibold text-[#09090B]">
                      {v.summary || 'Vulnerability Advisory'}
                    </p>
                    {v.details && (
                      <p className="text-xs text-zinc-600 line-clamp-2">{v.details}</p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        /* STATIC VULNERABILITY & DETECTION RULE GENERATOR */
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#09090B]">
              Select Sample Artifact or Paste Untrusted Code / YAML / MCP Schema:
            </span>
            <div className="flex flex-wrap gap-2">
              {SAMPLE_SCAN_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => {
                    setSourceCode(preset.code);
                    setScanReport(analyzeDefensiveSource(preset.code));
                  }}
                  className="px-3 py-1.5 text-xs font-medium bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div className="lg:col-span-5 space-y-3">
              <label htmlFor="static-scanner-textarea" className="sr-only">
                Source code or manifest to scan
              </label>
              <textarea
                id="static-scanner-textarea"
                rows={11}
                value={sourceCode}
                onChange={(e) => setSourceCode(e.target.value)}
                className="w-full p-3.5 text-xs font-mono bg-[#09090B] text-zinc-100 rounded-lg border border-zinc-800 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setScanReport(analyzeDefensiveSource(sourceCode))}
                className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Scan &amp; Emit Detection Rules</span>
              </button>
            </div>

            <div className="lg:col-span-7 space-y-3">
              <div
                className={`p-3.5 rounded-lg border text-xs flex items-center justify-between ${
                  scanReport.findings.length === 0
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                    : 'bg-red-50 border-red-200 text-red-950'
                }`}
              >
                <span className="font-semibold flex items-center gap-1.5">
                  {scanReport.findings.length === 0 ? (
                    <ShieldCheck className="w-4 h-4 text-emerald-700" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 text-[#DC2626]" />
                  )}
                  <span>{scanReport.summary}</span>
                </span>
                <span className="font-mono font-bold tabular-nums shrink-0">
                  Risk: {scanReport.riskScore}/100
                </span>
              </div>

              <div className="space-y-3 max-h-[300px] overflow-y-auto pr-1">
                {scanReport.findings.map((f) => (
                  <div
                    key={f.id}
                    className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                      <span className="font-bold text-[#DC2626]">
                        {f.severity} · {f.cwe} · {f.ruleId} (Line {f.line})
                      </span>
                      <span className="text-zinc-500">Rule Engine: {f.detectionRule.engine}</span>
                    </div>
                    <p className="font-display text-sm font-bold text-[#09090B]">{f.title}</p>
                    <p className="text-zinc-700">
                      <span className="font-semibold">Fix:</span> {f.remediation}
                    </p>
                    <pre className="p-2.5 rounded-lg bg-[#09090B] text-zinc-200 font-mono text-[11px] overflow-x-auto">
                      {f.detectionRule.snippet}
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
