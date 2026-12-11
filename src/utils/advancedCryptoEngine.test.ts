import assert from 'node:assert/strict';
import test from 'node:test';
import {
  demonstrateAeadNonceReuse,
  runRealHybridPqcKemExchange,
  verifyRealWebAuthnAssertion,
} from './advancedCryptoEngine.ts';

test('Hybrid X25519 + Module-LWE KEM produces matching secrets and blocks KyberSlash in constant-time FO mode', () => {
  const safe = runRealHybridPqcKemExchange({
    hybridMode: 'X25519MLKEM768',
    foMode: 'constant-time-fo',
    corruptCiphertextBit: false,
  });
  assert.equal(safe.kemSecretsMatch, true);
  assert.equal(safe.kyberSlashVulnerable, false);
  assert.equal(safe.quantumResistant, true);
  assert.equal(safe.timingOracleDeltaUs, 0);

  const tamperedEarlyAbort = runRealHybridPqcKemExchange({
    hybridMode: 'X25519MLKEM768',
    foMode: 'early-abort',
    corruptCiphertextBit: true,
  });
  assert.equal(tamperedEarlyAbort.kemSecretsMatch, false);
  assert.equal(tamperedEarlyAbort.kyberSlashVulnerable, true);
  assert.ok(tamperedEarlyAbort.timingOracleDeltaUs > 0);
});

test('Real WebAuthn assertion verifier accepts authentic RP origin and rejects Evilginx AiTM phishing proxy origin', () => {
  const valid = verifyRealWebAuthnAssertion({
    expectedRpId: 'redline.academy',
    expectedOrigin: 'https://redline.academy',
    claimedOrigin: 'https://redline.academy',
  });
  assert.equal(valid.authenticated, true);
  assert.equal(valid.originMatched, true);
  assert.equal(valid.signatureValid, true);

  const aitmBlocked = verifyRealWebAuthnAssertion({
    expectedRpId: 'redline.academy',
    expectedOrigin: 'https://redline.academy',
    claimedOrigin: 'https://redline-login.evilginx.example',
  });
  assert.equal(aitmBlocked.authenticated, false);
  assert.equal(aitmBlocked.originMatched, false);
  assert.match(aitmBlocked.verdict, /AITM PHISHING PROXY BLOCKED/);
});

test('AES-256-GCM nonce reuse leaks plaintext2 via known plaintext1 XOR while unique IV hides plaintext2', () => {
  const pt1 = 'session=alpha_token_1234';
  const pt2 = 'secret=master_flag_9999!';
  const reused = demonstrateAeadNonceReuse({
    plaintext1: pt1,
    plaintext2: pt2,
    reuseSameNonce: true,
  });
  assert.equal(reused.recoveredPlaintext2Preview, pt2);

  const fresh = demonstrateAeadNonceReuse({
    plaintext1: pt1,
    plaintext2: pt2,
    reuseSameNonce: false,
  });
  assert.notEqual(fresh.recoveredPlaintext2Preview, pt2);
});
