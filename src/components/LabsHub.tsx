import React, { useMemo, useState } from 'react';
import { CheckCircle2, Play, ShieldAlert } from 'lucide-react';
import { Course, LabType, LearningProgressState } from '../types/curriculum';
import { analyzePayloadArtifact } from '../utils/labEngine';
import { InteractiveLabRunner } from './InteractiveLabRunner';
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

interface UniqueLabItem {
  labId: LabType;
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
  const [hubFocus, setHubFocus] = useState<'sandboxes' | 'intel'>(initialSection || 'sandboxes');
  const uniqueLabs = useMemo<UniqueLabItem[]>(() => {
    const map = new Map<LabType, UniqueLabItem>();
    for (const c of courses) {
      const existing = map.get(c.labId);
      if (existing) {
        existing.courseCodes.push(c.code);
      } else {
        map.set(c.labId, {
          labId: c.labId,
          primaryCourse: c,
          courseCodes: [c.code],
        });
      }
    }
    return Array.from(map.values());
  }, [courses]);

  const activeLabEntry =
    uniqueLabs.find((u) => u.labId === selectedLabId) || uniqueLabs[0];
  const activeCourse = activeLabEntry.primaryCourse;

  const [toolkitMode, setToolkitMode] = useState<
    'base64-decode' | 'hex-decode' | 'url-decode' | 'jwt-inspect'
  >('jwt-inspect');
  const [toolkitInput, setToolkitInput] = useState(
    'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyXzQwMjEiLCJyb2xlIjoiYWRtaW4ifQ.'
  );

  const toolkitResult = useMemo(
    () => analyzePayloadArtifact(toolkitInput, toolkitMode),
    [toolkitInput, toolkitMode]
  );

  // Live Backend Server Exploit & Crypto Bench State
  const [benchMode, setBenchMode] = useState<'jwt' | 'aead' | 'sqli' | 'webhook' | 'vault'>('jwt');
  const [benchBusy, setBenchBusy] = useState(false);

  // JWT Forge state
  const [jwtAlgInput, setJwtAlgInput] = useState('none');
  const [jwtRoleInput, setJwtRoleInput] = useState('admin');
  const [jwtPinning, setJwtPinning] = useState(false);

  // AEAD AES-256-GCM Oracle state
  const [aeadPlaintext, setAeadPlaintext] = useState('role=operator&clearance=tier1');
  const [aeadTamper, setAeadTamper] = useState(false);

  // SQLi AST vs Prepared state
  const [sqlUserInput, setSqlUserInput] = useState("' UNION SELECT 1,username,role FROM users--");
  const [sqlParam, setSqlParam] = useState(false);

  // Defensive Webhook HMAC + Replay Guard state
  const [webhookPayload, setWebhookPayload] = useState('{"event":"payout.settled","amountMinor":42000,"currency":"USD"}');
  const [webhookSkewSec, setWebhookSkewSec] = useState(0);
  const [webhookTamper, setWebhookTamper] = useState(false);
  const [webhookReplayGuard, setWebhookReplayGuard] = useState(true);

  // Defensive Vault & Settlement Invariant Audit state
  const [vaultSource, setVaultSource] = useState(
    `function withdraw(uint256 amount) external {\n  (bool ok,) = msg.sender.call{value: amount}("");\n  balances[msg.sender] -= amount;\n}`
  );

  // Browser WebCrypto ECDSA P-256 Attestation Bench state
  const [ecdsaChallenge, setEcdsaChallenge] = useState('REDLINE-ATTEST-CHALLENGE-2026');
  const [ecdsaOutput, setEcdsaOutput] = useState<string>('Generate an ephemeral ECDSA P-256 hardware-grade keypair to sign and verify messages via WebCrypto.');
  const [ecdsaBusy, setEcdsaBusy] = useState(false);

  const [benchResponse, setBenchResponse] = useState<string>(
    'Click "Execute Live Server Test" to call the isolated Node.js crypto / AST endpoint.'
  );

  const runServerBench = async () => {
    setBenchBusy(true);
    try {
      let url = '/api/labs/jwt-forge';
      let payload: Record<string, unknown> = {};
      if (benchMode === 'jwt') {
        url = '/api/labs/jwt-forge';
        payload = { alg: jwtAlgInput, role: jwtRoleInput, strictPinning: jwtPinning };
      } else if (benchMode === 'aead') {
        url = '/api/labs/aead-oracle';
        payload = { plaintext: aeadPlaintext, tamperCiphertext: aeadTamper };
      } else if (benchMode === 'sqli') {
        url = '/api/labs/sqli-sim';
        payload = { username: sqlUserInput, parameterized: sqlParam };
      } else if (benchMode === 'webhook') {
        url = '/api/labs/webhook-hmac';
        payload = {
          payload: webhookPayload,
          timestampOffsetSec: webhookSkewSec,
          tamperPayload: webhookTamper,
          enforceReplayWindow: webhookReplayGuard,
        };
      } else {
        url = '/api/labs/vault-audit';
        payload = { sourceCode: vaultSource };
      }

      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const json = await res.json();
      setBenchResponse(JSON.stringify(json, null, 2));
    } catch (err) {
      setBenchResponse(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setBenchBusy(false);
    }
  };

  const runWebCryptoEcdsaTest = async (simulateTamper: boolean) => {
    if (!window.crypto?.subtle) {
      setEcdsaOutput('WebCrypto SubtleCrypto API unavailable in this browser context.');
      return;
    }
    setEcdsaBusy(true);
    try {
      const keyPair = await window.crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
      );
      const spki = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
      const spkiBytes = new Uint8Array(spki);
      const fpHash = new Uint8Array(await window.crypto.subtle.digest('SHA-256', spkiBytes));
      const fpHex = Array.from(fpHash.slice(0, 8))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase();

      const enc = new TextEncoder();
      const rawBytes = enc.encode(ecdsaChallenge);
      const signature = await window.crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        keyPair.privateKey,
        rawBytes
      );
      const sigHex = Array.from(new Uint8Array(signature).slice(0, 16))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase();

      const verifyBytes = simulateTamper
        ? enc.encode(`${ecdsaChallenge}_MODIFIED`)
        : rawBytes;
      const valid = await window.crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        keyPair.publicKey,
        signature,
        verifyBytes
      );

      setEcdsaOutput(
        [
          `Algorithm     : ECDSA NIST P-256 + SHA-256 (WebCrypto SubtleCrypto)`,
          `Public Key FP : ${fpHex}... (${spkiBytes.length} bytes SPKI)`,
          `Signature Hex : ${sigHex}... (${signature.byteLength} bytes raw R||S)`,
          `Verify Input  : ${simulateTamper ? 'Tampered Challenge Bytes' : 'Original Challenge Bytes'}`,
          `Verify Result : ${valid ? 'VALID SIGNATURE (Authenticated)' : 'REJECTED (Signature Mismatch Detected)'}`,
        ].join('\n')
      );
    } catch (err) {
      setEcdsaOutput(err instanceof Error ? err.message : 'WebCrypto error');
    } finally {
      setEcdsaBusy(false);
    }
  };

  return (
    <div className="py-8 space-y-8">
      <div className="border-b border-zinc-200 pb-6 flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-2">
            HANDS-ON SECURITY SANDBOXES
          </p>
          <h1 className="font-display text-3xl font-bold text-[#09090B] tracking-tight">
            {uniqueLabs.length} Interactive Cybersecurity Labs
          </h1>
          <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
            Practice packet forensics, web &amp; HTTP/2 smuggling exploitation, SIEM Sigma engineering, PQC lattice cryptography, container breakouts, CI/CD SLSA, kernel BYOVD/C2 detection, 5G/GNSS/CAN, smart-contract/ZK verification, autonomous MCP agent guardrails, and native C++20/Rust safety.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0 max-w-full">
          <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
            <button
              type="button"
              onClick={() => setHubFocus('sandboxes')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                hubFocus === 'sandboxes'
                  ? 'bg-[#09090B] text-white'
                  : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              20 Security Labs ({progress.completedLabs.length}/{uniqueLabs.length})
            </button>
            <button
              type="button"
              onClick={() => setHubFocus('intel')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                hubFocus === 'intel'
                  ? 'bg-[#DC2626] text-white'
                  : 'text-zinc-700 hover:text-[#09090B]'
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
      ) : (
        <>
          {/* Deduplicated 20 Unique Lab Selector Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {uniqueLabs.map((item) => {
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
              <div className="flex items-center justify-between gap-2 mb-1.5">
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

      {/* Active Lab Info + Runner */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-xl font-bold text-[#09090B]">
              {activeCourse.labTitle}
            </h2>
            <p className="text-xs text-zinc-600">
              Applies to: {activeLabEntry.courseCodes.join(', ')} · {activeCourse.labSummary}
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

      {/* Real Server-Side Cryptographic & Exploit Execution Bench */}
      <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-zinc-200 pb-4">
          <div>
            <p className="text-[11px] font-mono font-semibold text-[#DC2626] mb-1">
              LIVE BACKEND CRYPTO &amp; AST SANDBOX
            </p>
            <h2 className="font-display text-lg font-bold text-[#09090B]">
              Real Node.js Exploit &amp; Countermeasure Execution Bench
            </h2>
            <p className="text-xs text-zinc-600">
              Execute live server-side HMAC/JWT token forging, real AES-256-GCM AEAD ciphertext byte-tampering verification, and parameterized vs. concatenated SQL probes.
            </p>
          </div>

          <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0 self-start">
            {(
              [
                { id: 'jwt', label: 'JWT Crypto Forge' },
                { id: 'aead', label: 'AES-256-GCM Oracle' },
                { id: 'sqli', label: 'SQLi AST vs Prepared' },
                { id: 'webhook', label: 'Webhook HMAC + Replay' },
                { id: 'vault', label: 'Vault Invariant Audit' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setBenchMode(tab.id)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  benchMode === tab.id
                    ? 'bg-[#09090B] text-white'
                    : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 space-y-4">
            {benchMode === 'jwt' && (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="bench-jwt-alg" className="block text-xs font-semibold text-zinc-700 mb-1">
                      Header alg
                    </label>
                    <select
                      id="bench-jwt-alg"
                      value={jwtAlgInput}
                      onChange={(e) => setJwtAlgInput(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                    >
                      <option value="none">none (Unsigned)</option>
                      <option value="HS256">HS256 (Key Confusion)</option>
                      <option value="RS256">RS256 (Asymmetric)</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="bench-jwt-role" className="block text-xs font-semibold text-zinc-700 mb-1">
                      Claim role
                    </label>
                    <input
                      id="bench-jwt-role"
                      type="text"
                      value={jwtRoleInput}
                      onChange={(e) => setJwtRoleInput(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                    />
                  </div>
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input
                    type="checkbox"
                    checked={jwtPinning}
                    onChange={(e) => setJwtPinning(e.target.checked)}
                    className="mt-0.5 accent-[#DC2626]"
                  />
                  <span className="font-medium text-zinc-800">
                    Enforce strict server-side RS256/EdDSA algorithm allowlist
                  </span>
                </label>
              </>
            )}

            {benchMode === 'aead' && (
              <>
                <div>
                  <label htmlFor="bench-aead-pt" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Plaintext Payload (Encrypted via AES-256-GCM + CSPRNG 96-bit IV)
                  </label>
                  <input
                    id="bench-aead-pt"
                    type="text"
                    value={aeadPlaintext}
                    onChange={(e) => setAeadPlaintext(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  />
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input
                    type="checkbox"
                    checked={aeadTamper}
                    onChange={(e) => setAeadTamper(e.target.checked)}
                    className="mt-0.5 accent-[#DC2626]"
                  />
                  <span className="font-medium text-zinc-800">
                    Bit-flip Ciphertext Byte[0] XOR 0xFF (Test GHASH Tag Rejection)
                  </span>
                </label>
              </>
            )}

            {benchMode === 'sqli' && (
              <>
                <div>
                  <label htmlFor="bench-sql-input" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Simulated Username Input
                  </label>
                  <input
                    id="bench-sql-input"
                    type="text"
                    value={sqlUserInput}
                    onChange={(e) => setSqlUserInput(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  />
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input
                    type="checkbox"
                    checked={sqlParam}
                    onChange={(e) => setSqlParam(e.target.checked)}
                    className="mt-0.5 accent-[#DC2626]"
                  />
                  <span className="font-medium text-zinc-800">
                    Bind parameter safely via PreparedStatement ($1)
                  </span>
                </label>
              </>
            )}

            {benchMode === 'webhook' && (
              <>
                <div>
                  <label htmlFor="bench-wh-payload" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Webhook JSON Body (Signed with HMAC-SHA256)
                  </label>
                  <input
                    id="bench-wh-payload"
                    type="text"
                    value={webhookPayload}
                    onChange={(e) => setWebhookPayload(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="bench-wh-skew" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Timestamp Skew Offset (Anti-Replay Test)
                  </label>
                  <select
                    id="bench-wh-skew"
                    value={webhookSkewSec}
                    onChange={(e) => setWebhookSkewSec(Number(e.target.value))}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  >
                    <option value={0}>0s (Fresh Timestamp)</option>
                    <option value={600}>600s (Stale Replay Packet)</option>
                  </select>
                </div>
                <div className="space-y-2">
                  <label className="flex items-start gap-2.5 p-2.5 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                    <input
                      type="checkbox"
                      checked={webhookTamper}
                      onChange={(e) => setWebhookTamper(e.target.checked)}
                      className="mt-0.5 accent-[#DC2626]"
                    />
                    <span className="font-medium text-zinc-800">Tamper Payload Byte After Signing</span>
                  </label>
                  <label className="flex items-start gap-2.5 p-2.5 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                    <input
                      type="checkbox"
                      checked={webhookReplayGuard}
                      onChange={(e) => setWebhookReplayGuard(e.target.checked)}
                      className="mt-0.5 accent-[#DC2626]"
                    />
                    <span className="font-medium text-zinc-800">Enforce 300s Replay Window Check</span>
                  </label>
                </div>
              </>
            )}

            {benchMode === 'vault' && (
              <>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      setVaultSource(
                        `function withdraw(uint256 amount) external {\n  (bool ok,) = msg.sender.call{value: amount}("");\n  balances[msg.sender] -= amount;\n}`
                      )
                    }
                    className="px-2.5 py-1 text-[11px] font-semibold bg-zinc-100 hover:bg-zinc-200 rounded-md"
                  >
                    Load Vulnerable Sample
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setVaultSource(
                        `function withdraw(uint256 amount, uint256 nonce) external nonReentrant {\n  require(!usedNonces[nonce], "replay");\n  usedNonces[nonce] = true;\n  balances[msg.sender] -= amount;\n  (bool ok,) = msg.sender.call{value: amount}("");\n  require(ok);\n}`
                      )
                    }
                    className="px-2.5 py-1 text-[11px] font-semibold bg-emerald-50 text-emerald-900 border border-emerald-200 hover:bg-emerald-100 rounded-md"
                  >
                    Load Hardened CEI + Nonce Fix
                  </button>
                </div>
                <textarea
                  rows={5}
                  value={vaultSource}
                  onChange={(e) => setVaultSource(e.target.value)}
                  className="w-full p-2.5 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                />
              </>
            )}

            <button
              type="button"
              disabled={benchBusy}
              onClick={() => void runServerBench()}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{benchBusy ? 'Running Backend Bench...' : 'Execute Live Server Test'}</span>
            </button>
            <p className="text-[11px] text-zinc-500 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
              <span>Executes safely against isolated backend memory/node:crypto routines.</span>
            </p>
          </div>

          <div className="lg:col-span-7">
            <pre className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs overflow-x-auto min-h-[180px] max-h-[260px]">
              {benchResponse}
            </pre>
          </div>
        </div>
      </section>

      {/* Security Engineering Payload & Entropy Analyzer */}
      <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 pb-4">
          <div>
            <h2 className="font-display text-lg font-bold text-[#09090B]">
              Payload Decoder &amp; Shannon Entropy Workbench
            </h2>
            <p className="text-xs text-zinc-600">
              Inspect encoded payloads, JWT headers/claims, hex byte sequences, and character entropy in real time.
            </p>
          </div>
          <div className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
            {(
              [
                { id: 'jwt-inspect', label: 'JWT Inspect' },
                { id: 'base64-decode', label: 'Base64' },
                { id: 'hex-decode', label: 'Hex Bytes' },
                { id: 'url-decode', label: 'URL Decode' },
              ] as const
            ).map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => setToolkitMode(m.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  toolkitMode === m.id
                    ? 'bg-[#09090B] text-white'
                    : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                {m.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            <label htmlFor="payload-decoder-input" className="block text-xs font-semibold text-zinc-700">
              Input Artifact
            </label>
            <textarea
              id="payload-decoder-input"
              rows={4}
              value={toolkitInput}
              onChange={(e) => setToolkitInput(e.target.value)}
              className="w-full p-3 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
            <p className="text-xs font-mono text-zinc-500 tabular-nums">
              Shannon Entropy: {toolkitResult.entropy} bits/char{' '}
              {toolkitResult.entropy > 3.8 ? '(High randomness / encrypted or encoded)' : ''}
            </p>
          </div>

          <div className="space-y-2">
            <span className="block text-xs font-semibold text-zinc-700">
              Decoded Output
            </span>
            <pre
              className={`p-3 rounded-lg border text-xs font-mono overflow-x-auto min-h-[104px] ${
                toolkitResult.valid
                  ? 'bg-[#09090B] border-zinc-800 text-zinc-100'
                  : 'bg-red-50 border-red-200 text-red-900'
              }`}
            >
              {toolkitResult.output}
            </pre>
          </div>
        </div>
      </section>

      {/* Client WebCrypto ECDSA P-256 Attestation & Signature Verifier */}
      <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 pb-4">
          <div>
            <p className="text-[11px] font-mono font-semibold text-[#DC2626] mb-1">
              CLIENT WEBCRYPTO FIDO2 / ECDSA P-256 ENGINE
            </p>
            <h2 className="font-display text-lg font-bold text-[#09090B]">
              Asymmetric Signature &amp; Tamper Detection Workbench
            </h2>
            <p className="text-xs text-zinc-600">
              Generate real browser SubtleCrypto ECDSA P-256 keypairs, sign attestation challenges, and verify signature rejection when bytes are altered.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={ecdsaBusy}
              onClick={() => void runWebCryptoEcdsaTest(false)}
              className="px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
            >
              Sign &amp; Verify Valid
            </button>
            <button
              type="button"
              disabled={ecdsaBusy}
              onClick={() => void runWebCryptoEcdsaTest(true)}
              className="px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 border border-zinc-200 rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
            >
              Test Tampered Payload
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          <div className="lg:col-span-5 space-y-2">
            <label htmlFor="ecdsa-challenge-input" className="block text-xs font-semibold text-zinc-700">
              Attestation Challenge String
            </label>
            <input
              id="ecdsa-challenge-input"
              type="text"
              value={ecdsaChallenge}
              onChange={(e) => setEcdsaChallenge(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
          </div>
          <div className="lg:col-span-7">
            <pre className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs overflow-x-auto leading-relaxed">
              {ecdsaOutput}
            </pre>
          </div>
        </div>
      </section>
        </>
      )}
    </div>
  );
};
