import React, { useMemo, useState } from 'react';
import { Play, ShieldAlert } from 'lucide-react';
import { analyzePayloadArtifact } from '../../utils/labEngine';

export const LiveCryptoBenchPanel: React.FC = () => {
  const [benchMode, setBenchMode] = useState<
    'jwt' | 'jwk-rsa' | 'pqc-kem' | 'webauthn' | 'nonce-reuse' | 'aead' | 'sqli' | 'webhook' | 'vault'
  >('pqc-kem');
  const [benchBusy, setBenchBusy] = useState(false);
  const [benchResponse, setBenchResponse] = useState<string>(
    'Select a real cryptographic, PQC, WebAuthn, or AST engine above and click "Execute Live Server Test".'
  );

  // Classic modes
  const [jwtAlgInput, setJwtAlgInput] = useState('none');
  const [jwtRoleInput, setJwtRoleInput] = useState('admin');
  const [jwtPinning, setJwtPinning] = useState(false);

  const [aeadPlaintext, setAeadPlaintext] = useState('role=operator&clearance=tier1');
  const [aeadTamper, setAeadTamper] = useState(false);

  const [sqlUserInput, setSqlUserInput] = useState("' UNION SELECT 1,username,role FROM users--");
  const [sqlParam, setSqlParam] = useState(false);

  const [webhookPayload, setWebhookPayload] = useState('{"event":"payout.settled","amountMinor":42000,"currency":"USD"}');
  const [webhookSkewSec, setWebhookSkewSec] = useState(0);
  const [webhookTamper, setWebhookTamper] = useState(false);
  const [webhookReplayGuard, setWebhookReplayGuard] = useState(true);

  const [vaultSource, setVaultSource] = useState(
    `function withdraw(uint256 amount) external {\n  (bool ok,) = msg.sender.call{value: amount}("");\n  balances[msg.sender] -= amount;\n}`
  );

  // New modern crypto/auth modes
  const [pqcMode, setPqcMode] = useState<'RSA-2048' | 'ML-KEM-768-ONLY' | 'X25519MLKEM768'>('X25519MLKEM768');
  const [pqcFoMode, setPqcFoMode] = useState<'early-abort' | 'constant-time-fo'>('constant-time-fo');
  const [pqcCorruptBit, setPqcCorruptBit] = useState(false);

  const [webauthnOrigin, setWebauthnOrigin] = useState('https://login.evilginx-phish.example');
  const [webauthnTamperSig, setWebauthnTamperSig] = useState(false);

  const [noncePt1, setNoncePt1] = useState('session=alpha_token_1234');
  const [noncePt2, setNoncePt2] = useState('secret=master_flag_9999!');
  const [reuseSameNonce, setReuseSameNonce] = useState(true);

  const [rsaAttackMode, setRsaAttackMode] = useState<'hs256-pubkey-confusion' | 'rs256-legit'>('hs256-pubkey-confusion');
  const [rsaPinning, setRsaPinning] = useState(false);

  // Payload Decoder state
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

  // Browser WebCrypto ECDSA P-256 Attestation Bench
  const [ecdsaChallenge, setEcdsaChallenge] = useState('REDLINE-ATTEST-CHALLENGE-2026');
  const [ecdsaOutput, setEcdsaOutput] = useState<string>(
    'Generate an ephemeral ECDSA P-256 hardware-grade keypair to sign and verify messages via WebCrypto SubtleCrypto.'
  );
  const [ecdsaBusy, setEcdsaBusy] = useState(false);

  const runServerBench = async () => {
    setBenchBusy(true);
    try {
      let url = '/api/labs/pqc-kem-exchange';
      let payload: Record<string, unknown> = {};

      if (benchMode === 'pqc-kem') {
        url = '/api/labs/pqc-kem-exchange';
        payload = { hybridMode: pqcMode, foMode: pqcFoMode, corruptCiphertextBit: pqcCorruptBit };
      } else if (benchMode === 'webauthn') {
        url = '/api/labs/webauthn-verify';
        payload = {
          expectedRpId: 'redline.academy',
          expectedOrigin: 'https://redline.academy',
          claimedOrigin: webauthnOrigin,
          tamperSignature: webauthnTamperSig,
        };
      } else if (benchMode === 'nonce-reuse') {
        url = '/api/labs/aead-nonce-reuse';
        payload = { plaintext1: noncePt1, plaintext2: noncePt2, reuseSameNonce };
      } else if (benchMode === 'jwk-rsa') {
        url = '/api/labs/jwk-audit';
        payload = { attackMode: rsaAttackMode, strictRs256Pinning: rsaPinning };
      } else if (benchMode === 'jwt') {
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
      setBenchResponse(JSON.stringify(await res.json(), null, 2));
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

      const verifyBytes = simulateTamper ? enc.encode(`${ecdsaChallenge}_MODIFIED`) : rawBytes;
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
    <div className="space-y-6">
      <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-5">
        <div className="space-y-3 border-b border-zinc-200 pb-4">
          <div>
            <p className="text-[11px] font-mono font-semibold text-[#DC2626] mb-1">
              LIVE NODE:CRYPTO, PQC LATTICE &amp; AUTH EXECUTION BENCH
            </p>
            <h2 className="font-display text-lg font-bold text-[#09090B]">
              Real Cryptography, Hybrid PQC, WebAuthn FIDO2 &amp; AST Sandbox
            </h2>
            <p className="text-xs text-zinc-600">
              Every module executes real cryptographic routines on the Node.js backend (`node:crypto` X25519, Ed25519, RSA-2048, AES-256-GCM, HKDF-SHA256, ECDSA-P256, HMAC timingSafeEqual).
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                { id: 'pqc-kem', label: 'PQC X25519+LWE KEM' },
                { id: 'webauthn', label: 'FIDO2 WebAuthn Origin' },
                { id: 'jwk-rsa', label: 'RSA-2048 Key Confusion' },
                { id: 'nonce-reuse', label: 'GCM Nonce Reuse XOR' },
                { id: 'aead', label: 'AES-GCM Tamper' },
                { id: 'jwt', label: 'JWT alg:none' },
                { id: 'sqli', label: 'SQLi Prepared AST' },
                { id: 'webhook', label: 'Webhook HMAC Replay' },
                { id: 'vault', label: 'Vault CEI Audit' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setBenchMode(tab.id)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap ${
                  benchMode === tab.id
                    ? 'bg-[#09090B] text-white border-[#09090B]'
                    : 'bg-[#FAFAFA] text-zinc-700 border-zinc-200 hover:border-zinc-400'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 space-y-4">
            {benchMode === 'pqc-kem' && (
              <>
                <div>
                  <label htmlFor="bench-pqc-mode" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Hybrid KEM Mode
                  </label>
                  <select
                    id="bench-pqc-mode"
                    value={pqcMode}
                    onChange={(e) => setPqcMode(e.target.value as typeof pqcMode)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  >
                    <option value="X25519MLKEM768">X25519MLKEM768 (Hybrid FIPS 203)</option>
                    <option value="ML-KEM-768-ONLY">ML-KEM-768 Standalone</option>
                    <option value="RSA-2048">RSA-2048 Classical</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="bench-pqc-fo" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Fujisaki-Okamoto Decapsulation
                  </label>
                  <select
                    id="bench-pqc-fo"
                    value={pqcFoMode}
                    onChange={(e) => setPqcFoMode(e.target.value as typeof pqcFoMode)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  >
                    <option value="constant-time-fo">Constant-Time cmov Implicit Reject</option>
                    <option value="early-abort">Early-Abort (KyberSlash Oracle)</option>
                  </select>
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input type="checkbox" checked={pqcCorruptBit} onChange={(e) => setPqcCorruptBit(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                  <span className="font-medium text-zinc-800">Perturb KEM Ciphertext (Test FO Implicit Rejection)</span>
                </label>
              </>
            )}

            {benchMode === 'webauthn' && (
              <>
                <div>
                  <label htmlFor="bench-wa-origin" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Claimed clientDataJSON.origin (Expected: https://redline.academy)
                  </label>
                  <input
                    id="bench-wa-origin"
                    type="text"
                    value={webauthnOrigin}
                    onChange={(e) => setWebauthnOrigin(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  />
                </div>
                <div className="flex gap-2">
                  <button type="button" onClick={() => setWebauthnOrigin('https://redline.academy')} className="px-2.5 py-1 text-[11px] font-semibold bg-emerald-50 text-emerald-900 border border-emerald-200 rounded-md">
                    Genuine Origin
                  </button>
                  <button type="button" onClick={() => setWebauthnOrigin('https://login.evilginx-phish.example')} className="px-2.5 py-1 text-[11px] font-semibold bg-zinc-100 rounded-md">
                    AiTM Proxy Origin
                  </button>
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input type="checkbox" checked={webauthnTamperSig} onChange={(e) => setWebauthnTamperSig(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                  <span className="font-medium text-zinc-800">Bit-flip ECDSA P-256 Assertion Signature</span>
                </label>
              </>
            )}

            {benchMode === 'jwk-rsa' && (
              <>
                <div>
                  <label htmlFor="bench-rsa-mode" className="block text-xs font-semibold text-zinc-700 mb-1">
                    RSA-2048 Attack Vector
                  </label>
                  <select
                    id="bench-rsa-mode"
                    value={rsaAttackMode}
                    onChange={(e) => setRsaAttackMode(e.target.value as typeof rsaAttackMode)}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                  >
                    <option value="hs256-pubkey-confusion">HS256 Signed with Public RSA PEM Key</option>
                    <option value="rs256-legit">Legitimate RS256 Private-Key Signature</option>
                  </select>
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input type="checkbox" checked={rsaPinning} onChange={(e) => setRsaPinning(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                  <span className="font-medium text-zinc-800">Pin Asymmetric RS256 Algorithm on Verifier</span>
                </label>
              </>
            )}

            {benchMode === 'nonce-reuse' && (
              <>
                <div>
                  <label htmlFor="bench-nr-1" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Known Plaintext #1 (Intercepted)
                  </label>
                  <input id="bench-nr-1" type="text" value={noncePt1} onChange={(e) => setNoncePt1(e.target.value)} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg" />
                </div>
                <div>
                  <label htmlFor="bench-nr-2" className="block text-xs font-semibold text-zinc-700 mb-1">
                    Secret Plaintext #2 (Target Encrypted with Same Key)
                  </label>
                  <input id="bench-nr-2" type="text" value={noncePt2} onChange={(e) => setNoncePt2(e.target.value)} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg" />
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input type="checkbox" checked={reuseSameNonce} onChange={(e) => setReuseSameNonce(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                  <span className="font-medium text-zinc-800">Reuse Identical 96-bit IV Across Both Encryptions</span>
                </label>
              </>
            )}

            {benchMode === 'jwt' && (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="bench-jwt-alg" className="block text-xs font-semibold text-zinc-700 mb-1">Header alg</label>
                    <select id="bench-jwt-alg" value={jwtAlgInput} onChange={(e) => setJwtAlgInput(e.target.value)} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg">
                      <option value="none">none (Unsigned)</option>
                      <option value="HS256">HS256 (Key Confusion)</option>
                      <option value="RS256">RS256 (Asymmetric)</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="bench-jwt-role" className="block text-xs font-semibold text-zinc-700 mb-1">Claim role</label>
                    <input id="bench-jwt-role" type="text" value={jwtRoleInput} onChange={(e) => setJwtRoleInput(e.target.value)} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg" />
                  </div>
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input type="checkbox" checked={jwtPinning} onChange={(e) => setJwtPinning(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                  <span className="font-medium text-zinc-800">Enforce strict server-side RS256/EdDSA allowlist</span>
                </label>
              </>
            )}

            {benchMode === 'aead' && (
              <>
                <div>
                  <label htmlFor="bench-aead-pt" className="block text-xs font-semibold text-zinc-700 mb-1">Plaintext Payload (AES-256-GCM)</label>
                  <input id="bench-aead-pt" type="text" value={aeadPlaintext} onChange={(e) => setAeadPlaintext(e.target.value)} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg" />
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input type="checkbox" checked={aeadTamper} onChange={(e) => setAeadTamper(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                  <span className="font-medium text-zinc-800">Bit-flip Ciphertext Byte[0] XOR 0xFF (GHASH Reject)</span>
                </label>
              </>
            )}

            {benchMode === 'sqli' && (
              <>
                <div>
                  <label htmlFor="bench-sql-input" className="block text-xs font-semibold text-zinc-700 mb-1">Simulated Username Input</label>
                  <input id="bench-sql-input" type="text" value={sqlUserInput} onChange={(e) => setSqlUserInput(e.target.value)} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg" />
                </div>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                  <input type="checkbox" checked={sqlParam} onChange={(e) => setSqlParam(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                  <span className="font-medium text-zinc-800">Bind parameter safely via PreparedStatement ($1)</span>
                </label>
              </>
            )}

            {benchMode === 'webhook' && (
              <>
                <div>
                  <label htmlFor="bench-wh-payload" className="block text-xs font-semibold text-zinc-700 mb-1">Webhook JSON Body (HMAC-SHA256)</label>
                  <input id="bench-wh-payload" type="text" value={webhookPayload} onChange={(e) => setWebhookPayload(e.target.value)} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg" />
                </div>
                <select aria-label="Timestamp skew offset" value={webhookSkewSec} onChange={(e) => setWebhookSkewSec(Number(e.target.value))} className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg">
                  <option value={0}>0s (Fresh Timestamp)</option>
                  <option value={600}>600s (Stale Replay Packet)</option>
                </select>
                <div className="space-y-2">
                  <label className="flex items-start gap-2.5 p-2.5 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                    <input type="checkbox" checked={webhookTamper} onChange={(e) => setWebhookTamper(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                    <span className="font-medium text-zinc-800">Tamper Payload Byte After Signing</span>
                  </label>
                  <label className="flex items-start gap-2.5 p-2.5 rounded-lg border border-zinc-200 cursor-pointer text-xs">
                    <input type="checkbox" checked={webhookReplayGuard} onChange={(e) => setWebhookReplayGuard(e.target.checked)} className="mt-0.5 accent-[#DC2626]" />
                    <span className="font-medium text-zinc-800">Enforce 300s Replay Window Check</span>
                  </label>
                </div>
              </>
            )}

            {benchMode === 'vault' && (
              <textarea rows={5} aria-label="Solidity vault function" value={vaultSource} onChange={(e) => setVaultSource(e.target.value)} className="w-full p-2.5 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg" />
            )}

            <button
              type="button"
              disabled={benchBusy}
              onClick={() => void runServerBench()}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{benchBusy ? 'Executing Node.js Crypto...' : 'Execute Live Server Test'}</span>
            </button>
            <p className="text-[11px] text-zinc-500 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
              <span>Executes safely against isolated backend memory/node:crypto routines.</span>
            </p>
          </div>

          <div className="lg:col-span-7">
            <pre className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs overflow-x-auto min-h-[220px] max-h-[320px]">
              {benchResponse}
            </pre>
          </div>
        </div>
      </section>

      {/* Client WebCrypto ECDSA P-256 + Payload Entropy Decoder side-by-side */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
          <div className="border-b border-zinc-200 pb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="text-[11px] font-mono font-semibold text-[#DC2626]">CLIENT WEBCRYPTO ECDSA P-256</p>
              <h3 className="font-display text-base font-bold text-[#09090B]">Hardware Keypair Sign &amp; Tamper Check</h3>
            </div>
            <div className="flex gap-2">
              <button type="button" disabled={ecdsaBusy} onClick={() => void runWebCryptoEcdsaTest(false)} className="px-3 py-1.5 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg">
                Sign &amp; Verify
              </button>
              <button type="button" disabled={ecdsaBusy} onClick={() => void runWebCryptoEcdsaTest(true)} className="px-3 py-1.5 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 border border-zinc-200 rounded-lg">
                Test Tampered
              </button>
            </div>
          </div>
          <input
            type="text"
            aria-label="Attestation challenge string"
            value={ecdsaChallenge}
            onChange={(e) => setEcdsaChallenge(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
          />
          <pre className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs overflow-x-auto leading-relaxed">
            {ecdsaOutput}
          </pre>
        </section>

        <section className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4">
          <div className="border-b border-zinc-200 pb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="text-[11px] font-mono font-semibold text-[#DC2626]">ARTIFACT DECODER &amp; ENTROPY</p>
              <h3 className="font-display text-base font-bold text-[#09090B]">JWT / Base64 / Hex / Shannon H</h3>
            </div>
            <div className="inline-flex p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
              {(['jwt-inspect', 'base64-decode', 'hex-decode', 'url-decode'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setToolkitMode(m)}
                  className={`px-2 py-1 text-[11px] font-medium rounded transition-colors ${
                    toolkitMode === m ? 'bg-[#09090B] text-white' : 'text-zinc-700'
                  }`}
                >
                  {m.replace('-decode', '').replace('-inspect', '').toUpperCase()}
                </button>
              ))}
            </div>
          </div>
          <textarea
            rows={2}
            aria-label="Payload decoder input"
            value={toolkitInput}
            onChange={(e) => setToolkitInput(e.target.value)}
            className="w-full p-2.5 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
          />
          <p className="text-xs font-mono text-zinc-600 tabular-nums">
            Shannon Entropy: {toolkitResult.entropy} bits/char {toolkitResult.entropy > 3.8 ? '(High randomness)' : ''}
          </p>
          <pre className={`p-3 rounded-lg border text-xs font-mono overflow-x-auto min-h-[84px] ${toolkitResult.valid ? 'bg-[#09090B] border-zinc-800 text-zinc-100' : 'bg-red-50 border-red-200 text-red-900'}`}>
            {toolkitResult.output}
          </pre>
        </section>
      </div>
    </div>
  );
};
