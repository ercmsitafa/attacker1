import React, { useMemo, useState } from 'react';
import { CheckCircle2, Play, Terminal } from 'lucide-react';
import { LabType } from '../types/curriculum';
import {
  CryptoAuditConfig,
  PCAP_FRAMES,
  WirelessHardeningConfig,
  auditCryptoConfiguration,
  evaluateJwtTamperLab,
  evaluateSqlInjectionLab,
  evaluateWirelessRfAudit,
  filterPcapFrames,
  validateFirewallRule,
} from '../utils/labEngine';
import {
  ENRICHED_SIEM_EVENTS,
  evaluateStructuredSigmaRule,
} from './labs/labHelperAdapters';
import { InfraAndForensicsLabs } from './labs/InfraAndForensicsLabs';
import { EmergingSecurityLabs } from './labs/EmergingSecurityLabs';

interface InteractiveLabRunnerProps {
  labId: LabType;
  isCompleted: boolean;
  onMarkLabPassed: (labId: LabType) => void;
}

export const InteractiveLabRunner: React.FC<InteractiveLabRunnerProps> = ({
  labId,
  isCompleted,
  onMarkLabPassed,
}) => {
  // Lab 1: PCAP Hunter
  const [bpfFilter, setBpfFilter] = useState('');
  const [selectedFrameId, setSelectedFrameId] = useState<number>(102);
  const [firewallRule, setFirewallRule] = useState(
    'iptables -A INPUT -s 198.51.100.77 -j DROP'
  );
  const [firewallResult, setFirewallResult] = useState<{
    valid: boolean;
    feedback: string;
  } | null>(null);

  // Lab 2: Web Exploit & Live Backend Check
  const [webMode, setWebMode] = useState<'sqli' | 'jwt'>('sqli');
  const [sqliInput, setSqliInput] = useState("' UNION SELECT 1,username,password FROM users--");
  const [jwtAlg, setJwtAlg] = useState('none');
  const [jwtRole, setJwtRole] = useState('admin');
  const [webPatched, setWebPatched] = useState(false);
  const [webFlagCaptured, setWebFlagCaptured] = useState(false);
  const [liveWebResp, setLiveWebResp] = useState<string | null>(null);

  // Lab 3: Real Structured SIEM & Sigma Parser
  const [siemSearch, setSiemSearch] = useState('');
  const [sigmaText, setSigmaText] = useState(
    `title: Encoded PowerShell and LSASS Access\ndetection:\n  selection_ps:\n    Image|endswith: '\\powershell.exe'\n    CommandLine|contains: '-EncodedCommand'\n  selection_lsass:\n    TargetImage|endswith: '\\lsass.exe'\n  condition: selection_ps or selection_lsass`
  );
  const [sigmaResult, setSigmaResult] = useState<ReturnType<typeof evaluateStructuredSigmaRule> | null>(
    null
  );

  // Lab 4: Crypto Auditor + Real Backend AEAD Nonce-Reuse Oracle
  const [cryptoConfig, setCryptoConfig] = useState<CryptoAuditConfig>({
    cipherMode: 'AES-128-ECB',
    nonceStrategy: 'static-zero',
    kdfAlgorithm: 'PBKDF2-10k',
    oauthFlow: 'implicit-token',
  });
  const cryptoAudit = useMemo(() => auditCryptoConfiguration(cryptoConfig), [cryptoConfig]);
  const [nonceDemoOut, setNonceDemoOut] = useState<string | null>(null);
  const [nonceDemoBusy, setNonceDemoBusy] = useState(false);

  // Lab 7: Wireless, RF & Air-Interface
  const [wirelessConfig, setWirelessConfig] = useState<WirelessHardeningConfig>({
    wlanMode: 'wpa3-transition',
    pmf80211w: 'optional',
    blePairing: 'legacy-justworks',
    blePrivacy: 'static-mac',
    rfProtocol: 'oneway-rolling',
  });
  const wirelessAudit = useMemo(
    () => evaluateWirelessRfAudit(wirelessConfig),
    [wirelessConfig]
  );

  const filteredFrames = useMemo(
    () => filterPcapFrames(PCAP_FRAMES, bpfFilter),
    [bpfFilter]
  );
  const activeFrame =
    PCAP_FRAMES.find((f) => f.id === selectedFrameId) || PCAP_FRAMES[0];

  const webEval = useMemo(() => {
    return webMode === 'sqli'
      ? evaluateSqlInjectionLab(sqliInput, webPatched)
      : evaluateJwtTamperLab(jwtAlg, jwtRole, webPatched);
  }, [webMode, sqliInput, jwtAlg, jwtRole, webPatched]);

  const filteredSiem = useMemo(() => {
    const q = siemSearch.trim().toLowerCase();
    if (!q) return ENRICHED_SIEM_EVENTS;
    return ENRICHED_SIEM_EVENTS.filter(
      (ev) =>
        ev.processName.toLowerCase().includes(q) ||
        ev.CommandLine.toLowerCase().includes(q) ||
        ev.source.toLowerCase().includes(q) ||
        ev.host.toLowerCase().includes(q)
    );
  }, [siemSearch]);

  const runLiveBackendWebProbe = async () => {
    const url = webMode === 'sqli' ? '/api/labs/sqli-sim' : '/api/labs/jwt-forge';
    const body =
      webMode === 'sqli'
        ? { username: sqliInput, parameterized: webPatched }
        : { alg: jwtAlg, role: jwtRole, strictPinning: webPatched };
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const json = await r.json();
    setLiveWebResp(JSON.stringify(json, null, 2));
  };

  const runLiveNonceReuseCheck = async () => {
    setNonceDemoBusy(true);
    try {
      const r = await fetch('/api/labs/aead-nonce-reuse', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          plaintext1: 'session=alpha_token_1234',
          plaintext2: 'secret=master_flag_9999!',
          reuseSameNonce: cryptoConfig.nonceStrategy === 'static-zero',
        }),
      });
      setNonceDemoOut(JSON.stringify(await r.json(), null, 2));
    } finally {
      setNonceDemoBusy(false);
    }
  };

  return (
    <div className="bg-white border border-zinc-200 rounded-xl overflow-hidden">
      {/* Lab Status Banner */}
      <div className="px-6 py-4 bg-[#09090B] text-white flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Terminal className="w-4 h-4 text-[#DC2626]" />
          <span className="font-mono text-xs font-semibold uppercase tracking-wider">
            Interactive Security Sandbox · {labId}
          </span>
        </div>
        {isCompleted ? (
          <span className="inline-flex items-center gap-1.5 text-xs font-mono text-emerald-400">
            <CheckCircle2 className="w-4 h-4" />
            <span>LAB VERIFIED &amp; COMPLETED</span>
          </span>
        ) : (
          <span className="text-xs font-mono text-zinc-400">
            Complete objective below to verify lab
          </span>
        )}
      </div>

      {/* LAB 1: PCAP HUNTER */}
      {labId === 'pcap-hunter' && (
        <div className="p-6 space-y-6">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div>
              <h3 className="font-display text-lg font-bold text-[#09090B]">
                1. Inspect Capture with BPF Display Filters
              </h3>
              <p className="text-xs text-zinc-600">
                Isolate the SYN scanner, DNS exfiltration tunnel, or gratuitous ARP spoof frame, then deploy an ingress drop rule.
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {['all', 'tcp.flags.syn == 1', 'dns.entropy > 3.5', 'arp'].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setBpfFilter(preset === 'all' ? '' : preset)}
                  className={`px-2.5 py-1 text-xs font-mono rounded border transition-colors ${
                    (preset === 'all' && !bpfFilter) || bpfFilter === preset
                      ? 'bg-[#09090B] text-white border-[#09090B]'
                      : 'bg-zinc-50 text-zinc-700 border-zinc-200 hover:border-zinc-400'
                  }`}
                >
                  {preset}
                </button>
              ))}
            </div>
          </div>

          <div className="flex gap-2">
            <label htmlFor="bpf-filter-input" className="sr-only">
              BPF Filter
            </label>
            <input
              id="bpf-filter-input"
              type="text"
              value={bpfFilter}
              onChange={(e) => setBpfFilter(e.target.value)}
              placeholder="Enter filter (e.g., tcp.flags.syn == 1, dns.entropy > 3.5, 198.51.100.77)..."
              className="flex-1 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
          </div>

          <div className="overflow-x-auto border border-zinc-200 rounded-lg">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead className="bg-zinc-100 text-zinc-700 border-b border-zinc-200">
                <tr>
                  <th className="py-2.5 px-3">No.</th>
                  <th className="py-2.5 px-3">Source</th>
                  <th className="py-2.5 px-3">Destination</th>
                  <th className="py-2.5 px-3">Proto</th>
                  <th className="py-2.5 px-3">Entropy</th>
                  <th className="py-2.5 px-3">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200">
                {filteredFrames.map((pkt) => (
                  <tr
                    key={pkt.id}
                    onClick={() => setSelectedFrameId(pkt.id)}
                    className={`cursor-pointer transition-colors ${
                      selectedFrameId === pkt.id
                        ? 'bg-red-50 text-[#09090B]'
                        : 'hover:bg-zinc-50 text-zinc-800'
                    }`}
                  >
                    <td className="py-2.5 px-3 tabular-nums">{pkt.id}</td>
                    <td className="py-2.5 px-3">{pkt.srcIp}</td>
                    <td className="py-2.5 px-3">{pkt.dstIp}</td>
                    <td className="py-2.5 px-3">{pkt.protocol}</td>
                    <td className="py-2.5 px-3 tabular-nums">{pkt.entropy.toFixed(2)}</td>
                    <td className="py-2.5 px-3">{pkt.info}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="bg-[#09090B] text-zinc-100 rounded-lg p-4 font-mono text-xs space-y-1.5">
            <div className="flex items-center justify-between text-zinc-400">
              <span>Frame #{activeFrame.id} Payload Inspection</span>
              <span>
                {activeFrame.isMalicious
                  ? `ALERT: ${activeFrame.threatCategory}`
                  : 'BENIGN TRAFFIC'}
              </span>
            </div>
            <p className="text-zinc-200 break-all">{activeFrame.payloadAscii}</p>
          </div>

          <div className="pt-4 border-t border-zinc-200 space-y-3">
            <h4 className="font-display text-sm font-bold text-[#09090B]">
              2. Deploy Ingress Mitigation Rule (iptables / nftables)
            </h4>
            <div className="flex flex-col sm:flex-row gap-2">
              <label htmlFor="iptables-input" className="sr-only">
                Firewall rule
              </label>
              <input
                id="iptables-input"
                type="text"
                value={firewallRule}
                onChange={(e) => setFirewallRule(e.target.value)}
                className="flex-1 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
              />
              <button
                type="button"
                onClick={() => {
                  const res = validateFirewallRule(firewallRule);
                  setFirewallResult(res);
                  if (res.valid) onMarkLabPassed('pcap-hunter');
                }}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] transition-colors shrink-0"
              >
                Verify Mitigation Rule
              </button>
            </div>
            {firewallResult && (
              <p className={`text-xs font-medium ${firewallResult.valid ? 'text-emerald-700' : 'text-[#DC2626]'}`}>
                {firewallResult.feedback}
              </p>
            )}
          </div>
        </div>
      )}

      {/* LAB 2: WEB EXPLOIT & LIVE SERVER PATCH WORKBENCH */}
      {labId === 'web-exploit' && (
        <div className="p-6 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
              <button
                type="button"
                onClick={() => setWebMode('sqli')}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors ${
                  webMode === 'sqli' ? 'bg-[#09090B] text-white' : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                Target A: SQL Injection AST
              </button>
              <button
                type="button"
                onClick={() => setWebMode('jwt')}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors ${
                  webMode === 'jwt' ? 'bg-[#09090B] text-white' : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                Target B: JWT alg:none Confusion
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void runLiveBackendWebProbe()}
                className="px-3 py-1.5 text-xs font-semibold text-white bg-[#09090B] hover:bg-zinc-800 rounded-lg"
              >
                Execute Against Backend API
              </button>
              <button
                type="button"
                onClick={() => setWebPatched((p) => !p)}
                className={`px-3.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
                  webPatched
                    ? 'bg-emerald-50 border-emerald-500 text-emerald-900'
                    : 'bg-red-50 border-[#DC2626] text-[#DC2626]'
                }`}
              >
                {webPatched
                  ? 'Defense: PATCHED (Click to Reset)'
                  : 'Defense: VULNERABLE (Click to Patch)'}
              </button>
            </div>
          </div>

          {webMode === 'sqli' ? (
            <div className="space-y-3">
              <label htmlFor="sqli-payload" className="block text-xs font-semibold text-zinc-700">
                POST /api/labs/sqli-sim — username parameter
              </label>
              <input
                id="sqli-payload"
                type="text"
                value={sqliInput}
                onChange={(e) => setSqliInput(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="jwt-alg" className="block text-xs font-semibold text-zinc-700 mb-1">
                  JWT Header "alg"
                </label>
                <input
                  id="jwt-alg"
                  type="text"
                  value={jwtAlg}
                  onChange={(e) => setJwtAlg(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                />
              </div>
              <div>
                <label htmlFor="jwt-role" className="block text-xs font-semibold text-zinc-700 mb-1">
                  JWT Payload "role"
                </label>
                <input
                  id="jwt-role"
                  type="text"
                  value={jwtRole}
                  onChange={(e) => setJwtRole(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                />
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#09090B] text-zinc-100 rounded-lg p-4 font-mono text-xs space-y-2">
              <p className="text-zinc-400">SQL AST / JWT Execution Trace</p>
              <p className="text-red-400 break-all">{webEval.executedQueryOrDecoded}</p>
            </div>
            <div className="bg-[#09090B] text-zinc-100 rounded-lg p-4 font-mono text-xs space-y-2">
              <p className="text-zinc-400">HTTP {webEval.serverStatus} Response {liveWebResp ? '(Live Server Verified)' : ''}</p>
              <pre className="text-zinc-100 overflow-x-auto max-h-44">{liveWebResp || webEval.responseBody}</pre>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
            <p className="text-xs text-zinc-600">
              {webEval.exploited
                ? 'Exploit succeeded! Now toggle "Click to Patch" and verify payload blocking to complete.'
                : webFlagCaptured && webPatched
                ? 'Exploit captured and remediation verified.'
                : 'Craft a UNION SELECT or alg:none payload while vulnerable, then verify the hardened patch.'}
            </p>
            <button
              type="button"
              onClick={() => {
                if (webEval.exploited) {
                  setWebFlagCaptured(true);
                }
                if (webPatched && (webFlagCaptured || !webEval.exploited)) {
                  onMarkLabPassed('web-exploit');
                }
              }}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] transition-colors"
            >
              {webEval.exploited
                ? 'Record Captured Flag'
                : webPatched
                ? 'Verify Patch & Complete Lab'
                : 'Execute Probe'}
            </button>
          </div>
        </div>
      )}

      {/* LAB 3: STRUCTURED SIEM & SIGMA YAML PARSER */}
      {labId === 'siem-sigma' && (
        <div className="p-6 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-lg font-bold text-[#09090B]">
                Structured Sigma YAML Parser &amp; Multi-Source SIEM Telemetry ({ENRICHED_SIEM_EVENTS.length} Events)
              </h3>
              <p className="text-xs text-zinc-600">
                Write real Sigma detection rules with `|endswith`, `|contains`, boolean `condition:` expressions (`and`/`or`/`not`) against Sysmon, Auth, and eBPF logs with zero false positives.
              </p>
            </div>
            <input
              type="search"
              aria-label="Filter telemetry logs"
              value={siemSearch}
              onChange={(e) => setSiemSearch(e.target.value)}
              placeholder="Filter logs (lsass, powershell, nsenter)..."
              className="px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg w-full sm:w-64"
            />
          </div>

          <div className="overflow-x-auto border border-zinc-200 rounded-lg">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead className="bg-zinc-100 text-zinc-700 border-b border-zinc-200">
                <tr>
                  <th className="py-2 px-3">Time</th>
                  <th className="py-2 px-3">Source</th>
                  <th className="py-2 px-3">Image / Process</th>
                  <th className="py-2 px-3">CommandLine / Target</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200">
                {filteredSiem.map((ev) => {
                  const highlighted = sigmaResult?.matchedIds.includes(ev.id);
                  return (
                    <tr key={ev.id} className={highlighted ? 'bg-red-50' : 'bg-white'}>
                      <td className="py-2 px-3 tabular-nums whitespace-nowrap">{ev.timestamp}</td>
                      <td className="py-2 px-3 whitespace-nowrap">{ev.source} ({ev.eventId})</td>
                      <td className="py-2 px-3 font-semibold">{ev.processName}</td>
                      <td className="py-2 px-3 break-all">{ev.CommandLine}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="space-y-3">
            <label htmlFor="sigma-editor" className="block text-xs font-semibold text-[#09090B]">
              Sigma Detection YAML (`detection:` + field modifiers + boolean `condition:`)
            </label>
            <textarea
              id="sigma-editor"
              rows={7}
              value={sigmaText}
              onChange={(e) => setSigmaText(e.target.value)}
              className="w-full p-3 text-xs font-mono bg-[#09090B] text-zinc-100 rounded-lg border border-zinc-800"
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              {sigmaResult ? (
                <p className={`text-xs font-medium ${sigmaResult.passed ? 'text-emerald-700' : 'text-[#DC2626]'}`}>
                  {sigmaResult.feedback}
                </p>
              ) : (
                <span className="text-xs text-zinc-500">
                  Evaluates real Sigma YAML field modifiers against {ENRICHED_SIEM_EVENTS.length} telemetry events.
                </span>
              )}
              <button
                type="button"
                onClick={() => {
                  const res = evaluateStructuredSigmaRule(sigmaText);
                  setSigmaResult(res);
                  if (res.passed) onMarkLabPassed('siem-sigma');
                }}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] transition-colors"
              >
                Parse &amp; Evaluate Sigma YAML
              </button>
            </div>
          </div>
        </div>
      )}

      {/* LAB 4: CRYPTO AUDITOR + LIVE AES-256-GCM NONCE REUSE ORACLE */}
      {labId === 'crypto-auditor' && (
        <div className="p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="font-display text-lg font-bold text-[#09090B]">
                Harden Cryptographic Architecture &amp; Test Live AES-256-GCM Nonce-Reuse
              </h3>
              <p className="text-xs text-zinc-600">
                Eliminate ECB leakage, nonce reuse (test it live against Node.js `node:crypto`), weak KDFs, and deprecated OAuth Implicit flows.
              </p>
            </div>
            <button
              type="button"
              disabled={nonceDemoBusy}
              onClick={() => void runLiveNonceReuseCheck()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{nonceDemoBusy ? 'Testing GCM Keystream...' : 'Test Nonce Reuse on Server'}</span>
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="cipher-mode" className="block text-xs font-semibold text-zinc-800 mb-1">
                Symmetric Encryption Mode
              </label>
              <select
                id="cipher-mode"
                value={cryptoConfig.cipherMode}
                onChange={(e) => setCryptoConfig({ ...cryptoConfig, cipherMode: e.target.value as CryptoAuditConfig['cipherMode'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="AES-128-ECB">AES-128-ECB</option>
                <option value="AES-256-CBC">AES-256-CBC (Unauthenticated)</option>
                <option value="AES-256-GCM">AES-256-GCM (AEAD)</option>
              </select>
            </div>
            <div>
              <label htmlFor="nonce-strategy" className="block text-xs font-semibold text-zinc-800 mb-1">
                IV / Nonce Strategy
              </label>
              <select
                id="nonce-strategy"
                value={cryptoConfig.nonceStrategy}
                onChange={(e) => setCryptoConfig({ ...cryptoConfig, nonceStrategy: e.target.value as CryptoAuditConfig['nonceStrategy'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="static-zero">Static Zero Nonce</option>
                <option value="random-96bit-per-message">CSPRNG 96-bit Nonce per Message</option>
              </select>
            </div>
            <div>
              <label htmlFor="kdf-algo" className="block text-xs font-semibold text-zinc-800 mb-1">
                Password Hashing KDF
              </label>
              <select
                id="kdf-algo"
                value={cryptoConfig.kdfAlgorithm}
                onChange={(e) => setCryptoConfig({ ...cryptoConfig, kdfAlgorithm: e.target.value as CryptoAuditConfig['kdfAlgorithm'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="MD5-salted">MD5 Salted</option>
                <option value="PBKDF2-10k">PBKDF2-SHA256 (10,000 iter)</option>
                <option value="Argon2id-64MiB">Argon2id (64 MiB memory, t=3)</option>
              </select>
            </div>
            <div>
              <label htmlFor="oauth-flow" className="block text-xs font-semibold text-zinc-800 mb-1">
                SPA / Mobile OAuth 2.1 Grant
              </label>
              <select
                id="oauth-flow"
                value={cryptoConfig.oauthFlow}
                onChange={(e) => setCryptoConfig({ ...cryptoConfig, oauthFlow: e.target.value as CryptoAuditConfig['oauthFlow'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="implicit-token">Implicit Flow (response_type=token)</option>
                <option value="auth-code-pkce-s256">Authorization Code + PKCE (S256)</option>
              </select>
            </div>
          </div>

          {nonceDemoOut && (
            <pre className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs overflow-x-auto max-h-48">
              {nonceDemoOut}
            </pre>
          )}

          <div className="space-y-2">
            {cryptoAudit.findings.map((f) => (
              <div
                key={f.control}
                className={`p-3 rounded-lg border text-xs flex items-start justify-between gap-3 ${
                  f.status === 'PASS' ? 'bg-emerald-50 border-emerald-200 text-emerald-950' : 'bg-red-50 border-red-200 text-red-950'
                }`}
              >
                <div><span className="font-bold">{f.control}: </span><span>{f.detail}</span></div>
                <span className="font-mono font-bold shrink-0">{f.status}</span>
              </div>
            ))}
          </div>

          <div className="flex items-center justify-between pt-2">
            <span className="text-sm font-mono font-bold text-[#09090B] tabular-nums">
              Audit Score: {cryptoAudit.score}%
            </span>
            <button
              type="button"
              disabled={!cryptoAudit.passed}
              onClick={() => onMarkLabPassed('crypto-auditor')}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] disabled:opacity-40 transition-colors"
            >
              Verify Hardened Profile
            </button>
          </div>
        </div>
      )}

      {/* LAB 7: WIRELESS, RF & AIR-INTERFACE */}
      {labId === 'wireless-rf' && (
        <div className="p-6 space-y-6">
          <div>
            <h3 className="font-display text-lg font-bold text-[#09090B]">
              Harden 802.11ax WLAN, BLE Pairing &amp; Sub-GHz RF Links
            </h3>
            <p className="text-xs text-zinc-600">
              Eliminate WPA2/WPA3 transition downgrades, unauthenticated Deauths, BLE JustWorks MitM, and Sub-GHz capture-and-jam vulnerabilities.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <div>
              <label htmlFor="wlan-mode" className="block text-xs font-semibold text-zinc-800 mb-1">
                802.11 WLAN Auth Suite
              </label>
              <select
                id="wlan-mode"
                value={wirelessConfig.wlanMode}
                onChange={(e) => setWirelessConfig({ ...wirelessConfig, wlanMode: e.target.value as WirelessHardeningConfig['wlanMode'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="wpa2-psk">WPA2-PSK (Legacy 4-Way)</option>
                <option value="wpa3-transition">WPA2/WPA3 Transition Mode</option>
                <option value="wpa3-eap-tls">Pure WPA3-Enterprise (EAP-TLS)</option>
              </select>
            </div>
            <div>
              <label htmlFor="pmf-mode" className="block text-xs font-semibold text-zinc-800 mb-1">
                802.11w Protected Mgmt Frames
              </label>
              <select
                id="pmf-mode"
                value={wirelessConfig.pmf80211w}
                onChange={(e) => setWirelessConfig({ ...wirelessConfig, pmf80211w: e.target.value as WirelessHardeningConfig['pmf80211w'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="disabled">Disabled</option>
                <option value="optional">Optional (MFPC=1, MFPR=0)</option>
                <option value="required">Required (BIP-CMAC-128)</option>
              </select>
            </div>
            <div>
              <label htmlFor="ble-pairing" className="block text-xs font-semibold text-zinc-800 mb-1">
                BLE SMP Pairing Mode
              </label>
              <select
                id="ble-pairing"
                value={wirelessConfig.blePairing}
                onChange={(e) => setWirelessConfig({ ...wirelessConfig, blePairing: e.target.value as WirelessHardeningConfig['blePairing'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="legacy-justworks">Legacy JustWorks (TK=0)</option>
                <option value="lesc-numeric-16">LESC P-256 + Numeric (16B Key)</option>
              </select>
            </div>
            <div>
              <label htmlFor="ble-privacy" className="block text-xs font-semibold text-zinc-800 mb-1">
                BLE Address Privacy
              </label>
              <select
                id="ble-privacy"
                value={wirelessConfig.blePrivacy}
                onChange={(e) => setWirelessConfig({ ...wirelessConfig, blePrivacy: e.target.value as WirelessHardeningConfig['blePrivacy'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="static-mac">Static Public MAC</option>
                <option value="rpa-irk-rotating">Rotating RPA + IRK Privacy</option>
              </select>
            </div>
            <div className="sm:col-span-2 lg:col-span-2">
              <label htmlFor="rf-proto" className="block text-xs font-semibold text-zinc-800 mb-1">
                Sub-GHz RF Access Protocol
              </label>
              <select
                id="rf-proto"
                value={wirelessConfig.rfProtocol}
                onChange={(e) => setWirelessConfig({ ...wirelessConfig, rfProtocol: e.target.value as WirelessHardeningConfig['rfProtocol'] })}
                className="w-full px-3 py-2 text-sm bg-white border border-zinc-200 rounded-lg"
              >
                <option value="static-ook">Static Fixed-Bit OOK</option>
                <option value="oneway-rolling">One-Way Rolling Counter</option>
                <option value="bidirectional-aes-nonce">Bidirectional AES Challenge-Response (128-bit Nonce)</option>
              </select>
            </div>
          </div>

          <div className="space-y-2">
            {wirelessAudit.findings.map((f) => (
              <div
                key={f.layer}
                className={`p-3.5 rounded-lg border text-xs flex items-start justify-between gap-3 ${
                  f.status === 'PASS' ? 'bg-emerald-50 border-emerald-200 text-emerald-950' : 'bg-red-50 border-red-200 text-red-950'
                }`}
              >
                <div><span className="font-bold">{f.layer}: </span><span>{f.detail}</span></div>
                <span className="font-mono font-bold shrink-0">{f.status}</span>
              </div>
            ))}
          </div>

          <div className="flex items-center justify-between pt-2">
            <span className="text-sm font-mono font-bold text-[#09090B] tabular-nums">
              RF &amp; Air Posture: {wirelessAudit.score}%
            </span>
            <button
              type="button"
              disabled={!wirelessAudit.passed}
              onClick={() => onMarkLabPassed('wireless-rf')}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] disabled:opacity-40 transition-colors"
            >
              Verify Wireless Posture
            </button>
          </div>
        </div>
      )}

      {/* LABS 5, 6, 8, 9, 10, 11, 12 */}
      <InfraAndForensicsLabs labId={labId} onMarkLabPassed={onMarkLabPassed} />

      {/* LABS 13–20 */}
      <EmergingSecurityLabs labId={labId} onMarkLabPassed={onMarkLabPassed} />
    </div>
  );
};
