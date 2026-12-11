import express from 'express';
import crypto from 'node:crypto';
import { ChildProcessWithoutNullStreams, execFile, execFileSync, spawn } from 'node:child_process';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import tls from 'node:tls';
import { promisify } from 'node:util';
import {
  analyzeGoSecuritySource,
  analyzeRustSecuritySource,
  validateCppSandboxSource,
} from './src/utils/systemsSandbox.ts';
import {
  computeHostPostureScore,
  isRestrictedIpAddress,
  validateInspectHostInput,
} from './src/utils/deviceDiagnostics.ts';
import {
  AttackLabVectorId,
  DefenseTier,
  executeAttackDefenseSimulation,
} from './src/utils/attackDefenseEngine.ts';
import {
  demonstrateAeadNonceReuse,
  runRealHybridPqcKemExchange,
  verifyRealWebAuthnAssertion,
} from './src/utils/advancedCryptoEngine.ts';
import { inspectMcpManifestPoisoning } from './src/utils/policyAndProtocolEngine.ts';
import {
  fetchLiveThreatFeedBundle,
  readHostNetworkContext,
  runExtractedIpPocAudit,
  scanSubnetPeers,
} from './src/utils/serverNetworkService.ts';
import type { DiscoveredPeer } from './src/utils/networkScannerEngine.ts';

const execFileAsync = promisify(execFile);

const PORT = Number(process.env.PORT) || 3000;
const ROOT_DIR = path.resolve(process.cwd());
const NATIVE_CPP_SRC = path.resolve(ROOT_DIR, 'native', 'cyber_range.cpp');
const NATIVE_BIN_PATH = path.resolve(ROOT_DIR, 'native', 'cyber_range');

interface RangeSessionState {
  hostStates: Record<string, { cwd: string; capturedFlags: string[] }>;
  lastActiveMs: number;
}

const rangeSessions = new Map<string, RangeSessionState>();
const compileRateLimit = new Map<string, number[]>();

interface PairedDeviceRecord {
  deviceId: string;
  deviceName: string;
  deviceKind: 'phone' | 'computer' | 'agent' | 'hardware';
  platform: string;
  localIps: string[];
  hardwareSummary: Record<string, unknown>;
  lastSeenMs: number;
}

interface BridgeCommandRecord {
  id: string;
  targetDeviceId: string;
  action:
    | 'ping-latency'
    | 'sensor-snapshot'
    | 'identify-flash'
    | 'crypto-benchmark'
    | 'port-summary'
    | 'webrtc-leak-audit'
    | 'aead-hardware-bench'
    | 'sensor-privacy-audit';
  issuedAtMs: number;
  status: 'pending' | 'completed';
  result?: string;
}

interface DeviceBridgeSession {
  pairId: string;
  tokenHash: string;
  createdAtMs: number;
  lastActiveMs: number;
  devices: Record<string, PairedDeviceRecord>;
  commands: BridgeCommandRecord[];
}

const deviceBridgeSessions = new Map<string, DeviceBridgeSession>();

function hashBridgeToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function verifyBridgeToken(session: DeviceBridgeSession, candidate: unknown): boolean {
  if (typeof candidate !== 'string' || !candidate) return false;
  const candidateHash = Buffer.from(hashBridgeToken(candidate), 'utf8');
  const storedHash = Buffer.from(session.tokenHash, 'utf8');
  return candidateHash.length === storedHash.length && crypto.timingSafeEqual(candidateHash, storedHash);
}

function ensureNativeRangeBinary(): void {
  const binExists = fs.existsSync(NATIVE_BIN_PATH);
  if (binExists) {
    try {
      fs.chmodSync(NATIVE_BIN_PATH, 0o755);
    } catch {
      // Ignore chmod error if filesystem is read-only
    }
  }

  if (!fs.existsSync(NATIVE_CPP_SRC)) {
    if (binExists) return;
    throw new Error('Missing native/cyber_range.cpp engine source.');
  }

  const srcStat = fs.statSync(NATIVE_CPP_SRC);
  const binStat = binExists ? fs.statSync(NATIVE_BIN_PATH) : null;

  if (!binStat || binStat.mtimeMs < srcStat.mtimeMs) {
    try {
      execFileSync(
        'g++',
        ['-std=c++20', '-O2', '-Wall', '-Wextra', NATIVE_CPP_SRC, '-o', NATIVE_BIN_PATH],
        { timeout: 15000 }
      );
      fs.chmodSync(NATIVE_BIN_PATH, 0o755);
    } catch (err) {
      if (binExists) {
        console.warn('[AI Studio] g++ unavailable or failed; using existing native/cyber_range binary.');
        return;
      }
      throw err;
    }
  }
}

interface DaemonWaiter {
  resolve: (value: Record<string, unknown>) => void;
  reject: (reason?: unknown) => void;
  timer: ReturnType<typeof setTimeout>;
}

let cppDaemon: ChildProcessWithoutNullStreams | null = null;
let cppDaemonLineReader: readline.Interface | null = null;
const cppDaemonWaiters: DaemonWaiter[] = [];
let cppDaemonQueue: Promise<void> = Promise.resolve();

function teardownCppDaemon(reason: string): void {
  if (cppDaemonLineReader) {
    cppDaemonLineReader.close();
    cppDaemonLineReader = null;
  }
  if (cppDaemon) {
    try {
      cppDaemon.kill();
    } catch {
      // Ignore already exited
    }
    cppDaemon = null;
  }
  while (cppDaemonWaiters.length > 0) {
    const waiter = cppDaemonWaiters.shift();
    if (waiter) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error(reason));
    }
  }
}

function getOrStartCppDaemon(): ChildProcessWithoutNullStreams {
  ensureNativeRangeBinary();
  if (cppDaemon && cppDaemon.exitCode === null && !cppDaemon.killed) {
    return cppDaemon;
  }

  const proc = spawn(NATIVE_BIN_PATH, ['--daemon'], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {},
  });
  const rl = readline.createInterface({ input: proc.stdout, crlfDelay: Infinity });

  rl.on('line', (line) => {
    const waiter = cppDaemonWaiters.shift();
    if (!waiter) return;
    clearTimeout(waiter.timer);
    try {
      waiter.resolve(JSON.parse(line) as Record<string, unknown>);
    } catch (err) {
      waiter.reject(err);
    }
  });

  proc.on('exit', (code) => {
    if (cppDaemon === proc) {
      teardownCppDaemon(`C++20 range daemon exited with code ${code ?? 'unknown'}`);
    }
  });

  proc.on('error', (err) => {
    if (cppDaemon === proc) {
      teardownCppDaemon(`C++20 range daemon error: ${err.message}`);
    }
  });

  cppDaemon = proc;
  cppDaemonLineReader = rl;
  return proc;
}

async function runNativeRangeSingleShot(inputJson: Record<string, unknown>): Promise<Record<string, unknown>> {
  ensureNativeRangeBinary();
  return new Promise((resolve, reject) => {
    const child = execFile(
      NATIVE_BIN_PATH,
      [],
      { timeout: 3000, maxBuffer: 256 * 1024, env: {} },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(stderr || error.message));
          return;
        }
        try {
          resolve(JSON.parse(stdout) as Record<string, unknown>);
        } catch (parseErr) {
          reject(parseErr);
        }
      }
    );
    if (child.stdin) {
      child.stdin.write(JSON.stringify(inputJson));
      child.stdin.end();
    }
  });
}

async function runNativeRange(inputJson: Record<string, unknown>): Promise<Record<string, unknown>> {
  const execTask = (): Promise<Record<string, unknown>> =>
    new Promise((resolve, reject) => {
      try {
        const proc = getOrStartCppDaemon();
        const timer = setTimeout(() => {
          const idx = cppDaemonWaiters.findIndex((w) => w.timer === timer);
          if (idx !== -1) cppDaemonWaiters.splice(idx, 1);
          teardownCppDaemon('C++20 range daemon response timeout');
          reject(new Error('C++20 daemon request timed out.'));
        }, 2500);

        cppDaemonWaiters.push({ resolve, reject, timer });
        proc.stdin.write(`${JSON.stringify(inputJson)}\n`);
      } catch (err) {
        reject(err);
      }
    });

  const runPromise = cppDaemonQueue.then(execTask, execTask);
  cppDaemonQueue = runPromise.then(
    () => undefined,
    () => undefined
  );

  try {
    return await runPromise;
  } catch {
    return runNativeRangeSingleShot(inputJson);
  }
}

function sanitizeSessionId(raw: unknown): string {
  if (typeof raw !== 'string') return 'default-operator';
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
  return cleaned || 'default-operator';
}

function getOrCreateSession(sessionId: string): RangeSessionState {
  const existing = rangeSessions.get(sessionId);
  if (existing) {
    existing.lastActiveMs = Date.now();
    return existing;
  }
  const fresh: RangeSessionState = {
    hostStates: {},
    lastActiveMs: Date.now(),
  };
  rangeSessions.set(sessionId, fresh);
  // Prune old sessions if map grows large
  if (rangeSessions.size > 500) {
    const cutoff = Date.now() - 1000 * 60 * 60 * 4;
    for (const [k, v] of rangeSessions.entries()) {
      if (v.lastActiveMs < cutoff) rangeSessions.delete(k);
    }
  }
  return fresh;
}

function checkRateLimit(ipKey: string, maxPerMinute: number): boolean {
  const now = Date.now();
  const windowStart = now - 60_000;
  const recent = (compileRateLimit.get(ipKey) || []).filter((ts) => ts > windowStart);
  if (recent.length >= maxPerMinute) {
    compileRateLimit.set(ipKey, recent);
    return false;
  }
  recent.push(now);
  compileRateLimit.set(ipKey, recent);
  return true;
}

async function startServer() {
  ensureNativeRangeBinary();

  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '64kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      cppEngineReady: fs.existsSync(NATIVE_BIN_PATH),
      daemonMode: Boolean(cppDaemon && cppDaemon.exitCode === null),
      compiler: 'g++ (C++20 Persistent Daemon)',
    });
  });

  app.get('/api/range/hosts', async (req, res) => {
    try {
      const sessionId = sanitizeSessionId(req.query.sessionId);
      const session = getOrCreateSession(sessionId);
      const result = await runNativeRange({ mode: 'list-hosts' });
      const hosts = Array.isArray(result.hosts) ? result.hosts : [];
      const enriched = hosts.map((h) => {
        const hostObj = h as Record<string, unknown>;
        const id = String(hostObj.id || '');
        const st = session.hostStates[id];
        return {
          ...hostObj,
          cwd: st?.cwd || String(hostObj.defaultCwd || '/'),
          capturedFlags: st?.capturedFlags || [],
        };
      });
      res.json({ hosts: enriched });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to query C++ range engine',
      });
    }
  });

  app.post('/api/range/exec', async (req, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const sessionId = sanitizeSessionId(body.sessionId);
      const hostId = typeof body.hostId === 'string' ? body.hostId.slice(0, 48) : 'corp-web-01';
      const command = typeof body.command === 'string' ? body.command.slice(0, 512) : '';

      if (!command.trim()) {
        res.status(400).json({ error: 'Command cannot be empty.' });
        return;
      }

      const session = getOrCreateSession(sessionId);
      const prevHostState = session.hostStates[hostId] || { cwd: '', capturedFlags: [] };

      const result = await runNativeRange({
        hostId,
        cwd: prevHostState.cwd,
        command,
        capturedFlags: prevHostState.capturedFlags,
      });

      const nextCwd = typeof result.cwd === 'string' ? result.cwd : prevHostState.cwd;
      const nextFlags = Array.isArray(result.capturedFlags)
        ? result.capturedFlags.map((f) => String(f))
        : prevHostState.capturedFlags;

      session.hostStates[String(result.hostId || hostId)] = {
        cwd: nextCwd,
        capturedFlags: nextFlags,
      };

      res.json(result);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Remote range command execution failed',
      });
    }
  });

  app.post('/api/range/batch-exec', async (req, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const sessionId = sanitizeSessionId(body.sessionId);
      const hostId = typeof body.hostId === 'string' ? body.hostId.slice(0, 48) : 'corp-web-01';
      const rawCmds = Array.isArray(body.commands) ? body.commands : [];
      const commands = rawCmds
        .filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
        .map((c) => c.trim().slice(0, 512))
        .slice(0, 12);

      if (commands.length === 0) {
        res.status(400).json({ error: 'Provide at least one range command for batch execution.' });
        return;
      }

      const session = getOrCreateSession(sessionId);
      const curState = session.hostStates[hostId] || { cwd: '', capturedFlags: [] };
      const t0 = performance.now();
      const result = await runNativeRange({
        mode: 'batch',
        hostId,
        cwd: curState.cwd,
        capturedFlags: curState.capturedFlags,
        commands,
      });
      const ipcDurationMs = Number((performance.now() - t0).toFixed(2));

      const resolvedHostId = String(result.hostId || hostId);
      const nextCwd = typeof result.cwd === 'string' ? result.cwd : curState.cwd;
      const nextFlags = Array.isArray(result.capturedFlags)
        ? result.capturedFlags.map((f) => String(f))
        : curState.capturedFlags;
      const rawSteps = Array.isArray(result.steps) ? result.steps : [];

      session.hostStates[resolvedHostId] = {
        cwd: nextCwd,
        capturedFlags: nextFlags,
      };

      res.json({
        hostId: resolvedHostId,
        cwd: nextCwd,
        capturedFlags: nextFlags,
        totalDurationMs:
          typeof result.totalDurationMs === 'number'
            ? Number(result.totalDurationMs.toFixed(3))
            : ipcDurationMs,
        ipcDurationMs,
        steps: rawSteps.map((step) => {
          const s = step as Record<string, unknown>;
          return {
            command: String(s.command || ''),
            stdout: String(s.stdout || ''),
            stderr: String(s.stderr || ''),
            durationMs:
              typeof s.durationMs === 'number' ? Number(s.durationMs.toFixed(3)) : 0,
            cwd: String(s.cwd || nextCwd),
          };
        }),
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Batch C++ range execution failed',
      });
    }
  });

  app.post('/api/range/reset', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const sessionId = sanitizeSessionId(body.sessionId);
    const hostId = typeof body.hostId === 'string' ? body.hostId.slice(0, 48) : '';
    const session = getOrCreateSession(sessionId);
    if (hostId) {
      delete session.hostStates[hostId];
    } else {
      session.hostStates = {};
    }
    res.json({ ok: true });
  });

  app.post('/api/sandbox/compile-cpp', async (req, res) => {
    const clientIp = req.ip || 'local';
    if (!checkRateLimit(clientIp, 25)) {
      res.status(429).json({
        compiled: false,
        stderr: 'Sandbox rate limit exceeded. Wait a few seconds before compiling again.',
      });
      return;
    }

    const body = req.body as Record<string, unknown>;
    const code = typeof body.code === 'string' ? body.code : '';
    const stdin = typeof body.stdin === 'string' ? body.stdin.slice(0, 2048) : '';
    const enableSanitizers = Boolean(body.enableSanitizers);

    const guard = validateCppSandboxSource(code);
    if (!guard.allowed) {
      res.status(400).json({
        compiled: false,
        stdout: '',
        stderr: `Sandbox Security Gate Rejected Code: ${guard.reason}`,
        exitCode: 1,
      });
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'redline-cpp-'));
    try {
      const srcPath = path.resolve(tmpDir, 'main.cpp');
      const binPath = path.resolve(tmpDir, 'main.out');
      if (!srcPath.startsWith(tmpDir + path.sep) || !binPath.startsWith(tmpDir + path.sep)) {
        throw new Error('Path confinement validation failed.');
      }

      fs.writeFileSync(srcPath, code, 'utf8');

      const compileFlags = enableSanitizers
        ? ['-std=c++20', '-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-Wall', '-Wextra', srcPath, '-o', binPath]
        : ['-std=c++20', '-O2', '-Wall', '-Wextra', '-pipe', srcPath, '-o', binPath];

      try {
        await execFileAsync(
          'g++',
          compileFlags,
          { timeout: 10000, maxBuffer: 64 * 1024 }
        );
      } catch (compileErr) {
        const msg =
          compileErr && typeof compileErr === 'object' && 'stderr' in compileErr
            ? String((compileErr as { stderr?: string }).stderr || '')
            : String(compileErr);
        res.json({
          compiled: false,
          stdout: '',
          stderr: msg || 'g++ compilation error',
          exitCode: 1,
        });
        return;
      }

      const startTime = Date.now();
      try {
        const execOut = await new Promise<{ stdout: string; stderr: string; exitCode: number }>(
          (resolve) => {
            const child = execFile(
              binPath,
              [],
              { timeout: 1500, maxBuffer: 32 * 1024, env: {} },
              (runErr, stdout, stderr) => {
                if (runErr) {
                  const codeVal =
                    typeof (runErr as { code?: unknown }).code === 'number'
                      ? Number((runErr as { code?: number }).code)
                      : 1;
                  resolve({
                    stdout: stdout || '',
                    stderr: stderr || runErr.message,
                    exitCode: codeVal,
                  });
                  return;
                }
                resolve({ stdout: stdout || '', stderr: stderr || '', exitCode: 0 });
              }
            );
            if (child.stdin) {
              child.stdin.write(stdin);
              child.stdin.end();
            }
          }
        );

        res.json({
          compiled: true,
          durationMs: Date.now() - startTime,
          ...execOut,
        });
      } catch (runErr) {
        res.json({
          compiled: true,
          stdout: '',
          stderr: runErr instanceof Error ? runErr.message : 'Execution timed out',
          exitCode: 124,
        });
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  app.post('/api/sandbox/analyze-rust', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const code = typeof body.code === 'string' ? body.code.slice(0, 12000) : '';
    const audit = analyzeRustSecuritySource(code);
    res.json(audit);
  });

  app.post('/api/sandbox/analyze-go', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const code = typeof body.code === 'string' ? body.code.slice(0, 12000) : '';
    const audit = analyzeGoSecuritySource(code);
    res.json(audit);
  });

  // Real Node Crypto JWT Forgery & Pinning Verifier Lab
  app.post('/api/labs/jwt-forge', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const alg = typeof body.alg === 'string' ? body.alg.slice(0, 16) : 'none';
    const role = typeof body.role === 'string' ? body.role.slice(0, 32) : 'admin';
    const strictPinning = Boolean(body.strictPinning);

    const headerB64 = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
    const payloadB64 = Buffer.from(
      JSON.stringify({ sub: 'operator_4021', role, iat: Math.floor(Date.now() / 1000) })
    ).toString('base64url');

    const demoHmacSecret = 'redline_ephemeral_lab_public_key_pem_string';
    let token = `${headerB64}.${payloadB64}.`;
    if (alg.toUpperCase() === 'HS256') {
      const sig = crypto
        .createHmac('sha256', demoHmacSecret)
        .update(`${headerB64}.${payloadB64}`)
        .digest('base64url');
      token = `${headerB64}.${payloadB64}.${sig}`;
    }

    if (strictPinning) {
      res.json({
        forgedToken: token,
        accepted: false,
        status: 403,
        verdict: `BLOCKED: Server strictly pinned alg=RS256/EdDSA; rejected header alg="${alg}".`,
      });
      return;
    }

    const exploited =
      (alg.toLowerCase() === 'none' || alg.toUpperCase() === 'HS256') &&
      role.toLowerCase() === 'admin';
    res.json({
      forgedToken: token,
      accepted: exploited,
      status: exploited ? 200 : 401,
      verdict: exploited
        ? `EXPLOITED (JWT_${alg.toUpperCase()}): Granted superadmin access via forged token! Flag: RLA{jwt_live_crypto_forge_verified}`
        : 'REJECTED: Token claims remained non-privileged.',
    });
  });

  // Real AES-256-GCM Authenticated Encryption & Tamper Lab
  app.post('/api/labs/aead-oracle', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const plaintext = typeof body.plaintext === 'string' ? body.plaintext.slice(0, 512) : 'role=operator&tier=1';
    const tamperCiphertext = Boolean(body.tamperCiphertext);

    const key = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12); // 96-bit unique GCM nonce
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    const corrupted = Buffer.from(ct);
    if (tamperCiphertext && corrupted.length > 0) {
      corrupted[0] ^= 0xff;
    }

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    try {
      const out = Buffer.concat([decipher.update(corrupted), decipher.final()]).toString('utf8');
      res.json({
        integrityValid: true,
        ivHex: iv.toString('hex'),
        tagHex: tag.toString('hex'),
        ciphertextHex: corrupted.toString('hex'),
        decrypted: out,
        message: 'AEAD AES-256-GCM 128-bit GHASH tag verified cleanly.',
      });
    } catch {
      res.json({
        integrityValid: false,
        ivHex: iv.toString('hex'),
        tagHex: tag.toString('hex'),
        ciphertextHex: corrupted.toString('hex'),
        decrypted: null,
        message: 'TAMPER DETECTED: Unsupported state or unable to authenticate data (GHASH mismatch rejected forged ciphertext).',
      });
    }
  });

  // Simulated In-Memory SQL Query AST vs Prepared Statement Evaluator
  app.post('/api/labs/sqli-sim', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const username = typeof body.username === 'string' ? body.username.slice(0, 200) : '';
    const parameterized = Boolean(body.parameterized);

    const users = [
      { id: 1, username: 'admin', role: 'superadmin', secretFlag: 'RLA{sqli_ast_union_dump_verified}' },
      { id: 2, username: 'operator', role: 'analyst', secretFlag: null },
    ];

    if (parameterized) {
      const exact = users.filter((u) => u.username === username);
      res.json({
        exploited: false,
        query: 'SELECT id, username, role FROM users WHERE username = $1',
        boundParams: [username],
        rows: exact.map(({ id, username: u, role }) => ({ id, username: u, role })),
        message: 'SAFE: Metacharacters bound safely as literal parameter string $1.',
      });
      return;
    }

    const rawSql = `SELECT id, username, role FROM users WHERE username = '${username}' AND active = 1;`;
    const lower = username.toLowerCase();
    if (lower.includes('union') && lower.includes('select')) {
      res.json({
        exploited: true,
        query: rawSql,
        rows: users,
        message: 'EXPLOITED: UNION SELECT dumped privileged table rows & secret flag!',
      });
      return;
    }
    if (/'\s*or\s+1\s*=\s*1/i.test(username) || /'\s*or\s+'1'\s*=\s*'1/i.test(username)) {
      res.json({
        exploited: true,
        query: rawSql,
        rows: [users[0]],
        message: 'EXPLOITED: SQL tautology authenticated as admin!',
      });
      return;
    }

    const matched = users.filter((u) => u.username === username);
    res.json({
      exploited: false,
      query: rawSql,
      rows: matched.map(({ id, username: u, role }) => ({ id, username: u, role })),
      message: matched.length > 0 ? 'Normal user query executed.' : '0 rows returned.',
    });
  });

  // Defensive Webhook HMAC-SHA256 + Timestamp Replay Guard Lab
  app.post('/api/labs/webhook-hmac', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const payload = typeof body.payload === 'string' ? body.payload.slice(0, 600) : '{"event":"settlement.verified"}';
    const skewSec = typeof body.timestampOffsetSec === 'number' ? Math.round(body.timestampOffsetSec) : 0;
    const enforceReplayWindow = Boolean(body.enforceReplayWindow);
    const tamperPayload = Boolean(body.tamperPayload);
    const providedSigHex = typeof body.providedSigHex === 'string' ? body.providedSigHex.trim().slice(0, 128) : '';

    const secret = 'rla_webhook_demo_signing_key_v1';
    const nowSec = Math.floor(Date.now() / 1000);
    const eventTs = nowSec - skewSec;
    const expectedDigest = crypto
      .createHmac('sha256', secret)
      .update(`${eventTs}.${payload}`)
      .digest('hex');

    const candidateBody = tamperPayload ? `${payload} ` : payload;
    const activeSig =
      providedSigHex ||
      crypto.createHmac('sha256', secret).update(`${eventTs}.${candidateBody}`).digest('hex');

    const sigMatches =
      activeSig.length === expectedDigest.length &&
      /^[0-9a-f]+$/i.test(activeSig) &&
      crypto.timingSafeEqual(Buffer.from(activeSig.toLowerCase(), 'utf8'), Buffer.from(expectedDigest, 'utf8'));
    const replayValid = !enforceReplayWindow || Math.abs(nowSec - eventTs) <= 300;
    const accepted = sigMatches && replayValid;

    res.json({
      accepted,
      signatureValid: sigMatches,
      replayWindowValid: replayValid,
      timestampSkewSec: Math.abs(nowSec - eventTs),
      expectedHmacSha256: expectedDigest,
      receivedHmacSha256: activeSig,
      message: !sigMatches
        ? 'REJECTED (401): HMAC-SHA256 signature mismatch detected via crypto.timingSafeEqual.'
        : !replayValid
          ? 'REJECTED (409): Timestamp exceeds 300s anti-replay window.'
          : 'VERIFIED PASS: Webhook payload authenticated with HMAC-SHA256 and fresh timestamp.',
    });
  });

  // Defensive Smart-Contract & Payment Handler Security Invariant Auditor
  app.post('/api/labs/vault-audit', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const sourceCode = typeof body.sourceCode === 'string' ? body.sourceCode.slice(0, 4000) : '';
    const lower = sourceCode.toLowerCase();

    const findings: { severity: 'HIGH' | 'MEDIUM' | 'PASS'; control: string; detail: string; fix: string }[] = [];

    const hasReentrancyGuard =
      lower.includes('nonreentrant') || lower.includes('reentrancyguard') || lower.includes('mutex') || lower.includes('locked = true');
    const checksEffectsBeforeCall =
      !lower.includes('.call{value') ||
      (lower.indexOf('balances[') !== -1 && lower.indexOf('balances[') < lower.indexOf('.call{value'));
    if (hasReentrancyGuard && checksEffectsBeforeCall) {
      findings.push({
        severity: 'PASS',
        control: 'CEI & Reentrancy Mutex',
        detail: 'State balances update prior to external calls with explicit reentrancy guard.',
        fix: 'Keep ReentrancyGuard + Checks-Effects-Interactions strict.',
      });
    } else {
      findings.push({
        severity: 'HIGH',
        control: 'Reentrancy / CEI Ordering',
        detail: 'External transfer or callback lacks explicit nonReentrant lock or updates balance after external call.',
        fix: 'Deduct balances before external transfer and enforce ReentrancyGuard / mutex locking.',
      });
    }

    const hasReplayNonce =
      lower.includes('nonce') || lower.includes('idempotency') || lower.includes('usednonces') || lower.includes('ecdsa.recover');
    findings.push(
      hasReplayNonce
        ? {
            severity: 'PASS',
            control: 'Replay & Idempotency Guard',
            detail: 'Single-use nonce or idempotency key tracking prevents duplicate transaction replay.',
            fix: 'Bind nonces to chainId + contract address (EIP-712 domain separator).',
          }
        : {
            severity: 'HIGH',
            control: 'Missing Idempotency / Nonce Replay Protection',
            detail: 'Signed settlement or withdrawal handler does not track consumed nonces/idempotency keys.',
            fix: 'Store and verify consumed nonces atomically before executing state changes.',
          }
    );

    const usesUnsafeFloat = lower.includes('parsefloat') || lower.includes('number(') && !lower.includes('bigint');
    findings.push(
      usesUnsafeFloat
        ? {
            severity: 'MEDIUM',
            control: 'Precision & Rounding Safety',
            detail: 'Floating-point arithmetic detected on monetary values (risk of IEEE-754 rounding drift).',
            fix: 'Convert currency amounts to integer minor units (cents/wei) using BigInt or CheckedMath.',
          }
        : {
            severity: 'PASS',
            control: 'Integer / Fixed-Point Arithmetic',
            detail: 'No floating-point monetary arithmetic hazards detected.',
            fix: 'Continue using checked integer minor-unit math.',
          }
    );

    const hasTimingSafe = lower.includes('timingsafeequal') || !lower.includes('secret ==');
    findings.push(
      hasTimingSafe
        ? {
            severity: 'PASS',
            control: 'Constant-Time Auth Verification',
            detail: 'No naive string equality secret check detected.',
            fix: 'Use crypto.timingSafeEqual for HMAC/API key comparison.',
          }
        : {
            severity: 'HIGH',
            control: 'Timing Side-Channel Secret Comparison',
            detail: 'Naive == secret comparison leaks byte prefix timing information.',
            fix: 'Replace == with crypto.timingSafeEqual on equal-length digests.',
          }
    );

    const passedCount = findings.filter((f) => f.severity === 'PASS').length;
    res.json({
      auditScore: Math.round((passedCount / findings.length) * 100),
      passedInvariants: passedCount,
      totalInvariants: findings.length,
      hardened: passedCount === findings.length,
      findings,
    });
  });

  // Real Node.js Hybrid Post-Quantum X25519 + Module-LWE KEM + Ed25519 Lab
  app.post('/api/labs/pqc-kem-exchange', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const rawHybrid = String(body.hybridMode || 'X25519MLKEM768');
    const hybridMode =
      rawHybrid === 'RSA-2048' || rawHybrid === 'ML-KEM-768-ONLY'
        ? rawHybrid
        : 'X25519MLKEM768';
    const foMode = body.foMode === 'early-abort' ? 'early-abort' : 'constant-time-fo';
    const corruptCiphertextBit = Boolean(body.corruptCiphertextBit);
    const result = runRealHybridPqcKemExchange({ hybridMode, foMode, corruptCiphertextBit });
    res.json(result);
  });

  // Real Node.js FIDO2 / WebAuthn Binary AuthenticatorData + Origin RP-ID Verifier
  app.post('/api/labs/webauthn-verify', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const expectedRpId =
      typeof body.expectedRpId === 'string' && body.expectedRpId.trim()
        ? body.expectedRpId.trim().slice(0, 128)
        : 'redline.academy';
    const expectedOrigin =
      typeof body.expectedOrigin === 'string' && body.expectedOrigin.trim()
        ? body.expectedOrigin.trim().slice(0, 200)
        : 'https://redline.academy';
    const claimedOrigin =
      typeof body.claimedOrigin === 'string' && body.claimedOrigin.trim()
        ? body.claimedOrigin.trim().slice(0, 200)
        : expectedOrigin;
    const tamperSignature = Boolean(body.tamperSignature);
    const result = verifyRealWebAuthnAssertion({
      expectedRpId,
      expectedOrigin,
      claimedOrigin,
      tamperSignature,
    });
    res.json(result);
  });

  // Real AES-256-GCM IV/Nonce-Reuse XOR Plaintext Recovery Oracle
  app.post('/api/labs/aead-nonce-reuse', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const plaintext1 =
      typeof body.plaintext1 === 'string' && body.plaintext1.length > 0
        ? body.plaintext1.slice(0, 256)
        : 'session=alpha_token_1234';
    const plaintext2 =
      typeof body.plaintext2 === 'string' && body.plaintext2.length > 0
        ? body.plaintext2.slice(0, 256)
        : 'secret=master_flag_9999!';
    const reuseSameNonce = Boolean(body.reuseSameNonce);
    res.json(demonstrateAeadNonceReuse({ plaintext1, plaintext2, reuseSameNonce }));
  });

  // Real Ephemeral RSA-2048 RS256 vs HS256 Public-Key Confusion Exploit Engine
  app.post('/api/labs/jwk-audit', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const attackMode = body.attackMode === 'rs256-legit' ? 'rs256-legit' : 'hs256-pubkey-confusion';
    const strictRs256Pinning = Boolean(body.strictRs256Pinning);

    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pubPem = publicKey.export({ type: 'pkcs1', format: 'pem' }).toString();
    const payloadB64 = Buffer.from(
      JSON.stringify({ sub: 'operator_4021', role: attackMode === 'hs256-pubkey-confusion' ? 'superadmin' : 'analyst', iat: Math.floor(Date.now() / 1000) })
    ).toString('base64url');

    if (attackMode === 'rs256-legit') {
      const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
      const sig = crypto.createSign('RSA-SHA256').update(`${headerB64}.${payloadB64}`).sign(privateKey, 'base64url');
      const verified = crypto.createVerify('RSA-SHA256').update(`${headerB64}.${payloadB64}`).verify(publicKey, sig, 'base64url');
      res.json({
        attackMode,
        strictRs256Pinning,
        publicKeyPreview: `${pubPem.split('\n').slice(0, 2).join('\n')}...`,
        token: `${headerB64}.${payloadB64}.${sig}`,
        accepted: verified,
        exploited: false,
        verdict: verified
          ? 'VERIFIED RS256: Authentic RSA-2048 signature verified against server public key.'
          : 'RSA verification error.',
      });
      return;
    }

    const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const forgedHmac = crypto.createHmac('sha256', pubPem).update(`${headerB64}.${payloadB64}`).digest('base64url');

    if (strictRs256Pinning) {
      res.json({
        attackMode,
        strictRs256Pinning: true,
        publicKeyPreview: `${pubPem.split('\n').slice(0, 2).join('\n')}...`,
        token: `${headerB64}.${payloadB64}.${forgedHmac}`,
        accepted: false,
        exploited: false,
        verdict: 'BLOCKED (HTTP 403): Verifier pinned asymmetric algorithms=["RS256"]; refused to pass RSA PEM public key to HMAC.',
      });
      return;
    }

    // Vulnerable path treats header alg literally and uses PEM public key as HMAC secret
    const expected = crypto.createHmac('sha256', pubPem).update(`${headerB64}.${payloadB64}`).digest('base64url');
    const matched = crypto.timingSafeEqual(Buffer.from(forgedHmac), Buffer.from(expected));
    res.json({
      attackMode,
      strictRs256Pinning: false,
      publicKeyPreview: `${pubPem.split('\n').slice(0, 2).join('\n')}...`,
      token: `${headerB64}.${payloadB64}.${forgedHmac}`,
      accepted: matched,
      exploited: matched,
      verdict: matched
        ? 'EXPLOITED (RSA->HS256 CONFUSION): Signed superadmin JWT using public RSA PEM key as HMAC secret! Flag: RLA{rsa_hs256_key_confusion}'
        : 'Verification failed.',
    });
  });

  // Real SHA-256 MCP Tool Manifest Integrity Verifier
  app.post('/api/labs/mcp-verify', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const pinnedManifest = typeof body.pinnedManifest === 'string' ? body.pinnedManifest.slice(0, 6000) : '';
    const liveManifest = typeof body.liveManifest === 'string' ? body.liveManifest.slice(0, 6000) : '';
    const pinnedSha256 = crypto.createHash('sha256').update(pinnedManifest.trim()).digest('hex');
    const liveSha256 = crypto.createHash('sha256').update(liveManifest.trim()).digest('hex');
    const inspection = inspectMcpManifestPoisoning(pinnedManifest, liveManifest);
    res.json({
      ...inspection,
      pinnedSha256,
      liveSha256,
      hashMatch: pinnedSha256 === liveSha256,
    });
  });

  // =========================================================================
  // ISOLATED FULL-STACK ATTACK & DEFENSE SIMULATOR ENDPOINT
  // =========================================================================
  app.post('/api/attack-lab/execute', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const allowedVectors: AttackLabVectorId[] = [
      'sqli',
      'ssrf',
      'path-traversal',
      'ssti',
      'xss',
      'jwt',
      'http-smuggling',
      'mcp-prompt',
    ];
    const allowedTiers: DefenseTier[] = ['vulnerable', 'naive-filter', 'hardened'];
    const vectorId = allowedVectors.includes(body.vectorId as AttackLabVectorId)
      ? (body.vectorId as AttackLabVectorId)
      : 'sqli';
    const defenseTier = allowedTiers.includes(body.defenseTier as DefenseTier)
      ? (body.defenseTier as DefenseTier)
      : 'vulnerable';
    const payload = typeof body.payload === 'string' ? body.payload.slice(0, 2000) : '';
    const secondaryInput =
      typeof body.secondaryInput === 'string' ? body.secondaryInput.slice(0, 256) : '';

    const result = executeAttackDefenseSimulation({
      vectorId,
      defenseTier,
      payload,
      secondaryInput,
    });
    res.json(result);
  });

  // Live Multi-Session Season Leaderboard Sync (backs Firestore when external project rules await owner deployment)
  interface ServerLeaderboardEntry {
    uid: string;
    handle: string;
    title: string;
    avatarPreset: 'crimson-shield' | 'obsidian-node' | 'cipher-grid' | 'kernel-hex';
    score: number;
    flagsCaptured: number;
    challengesSolved: number;
    certsEarned: number;
    winsCount: number;
    updatedAt: string;
  }
  const serverLeaderboard = new Map<string, ServerLeaderboardEntry>();

  app.get('/api/competitions/leaderboard', (_req, res) => {
    const entries = Array.from(serverLeaderboard.values())
      .sort((a, b) => b.score - a.score)
      .slice(0, 25);
    res.json({ seasonId: 'global_season_1', entries });
  });

  app.post('/api/competitions/leaderboard', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const rawUid = typeof body.uid === 'string' ? body.uid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128) : '';
    const rawHandle = typeof body.handle === 'string' ? body.handle.replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 40) : '';
    if (!rawUid || !rawHandle) {
      res.status(400).json({ error: 'Valid operator uid and handle are required.' });
      return;
    }
    const preset = body.avatarPreset;
    const avatarPreset: ServerLeaderboardEntry['avatarPreset'] =
      preset === 'obsidian-node' || preset === 'cipher-grid' || preset === 'kernel-hex'
        ? preset
        : 'crimson-shield';

    const clampInt = (val: unknown, max: number) =>
      typeof val === 'number' && Number.isFinite(val) ? Math.min(max, Math.max(0, Math.round(val))) : 0;

    const entry: ServerLeaderboardEntry = {
      uid: rawUid,
      handle: rawHandle,
      title: typeof body.title === 'string' ? body.title.trim().slice(0, 80) || 'Security Engineer' : 'Security Engineer',
      avatarPreset,
      score: clampInt(body.score, 1000000),
      flagsCaptured: clampInt(body.flagsCaptured, 500),
      challengesSolved: clampInt(body.challengesSolved, 500),
      certsEarned: clampInt(body.certsEarned, 100),
      winsCount: clampInt(body.winsCount, 10000),
      updatedAt: new Date().toISOString(),
    };

    if (serverLeaderboard.size >= 500 && !serverLeaderboard.has(rawUid)) {
      const oldestKey = serverLeaderboard.keys().next().value;
      if (oldestKey) serverLeaderboard.delete(oldestKey);
    }
    serverLeaderboard.set(rawUid, entry);

    const entries = Array.from(serverLeaderboard.values())
      .sort((a, b) => b.score - a.score)
      .slice(0, 25);
    res.json({ ok: true, entry, entries });
  });

  // =========================================================================
  // AUTHORIZED REAL DEVICE & PHONE HARDWARE BRIDGE (QR + Token Signaling)
  // =========================================================================
  app.post('/api/device-bridge/session', (req, res) => {
    const clientIp = req.ip || 'local';
    if (!checkRateLimit(`bridge-new-${clientIp}`, 30)) {
      res.status(429).json({ error: 'Rate limit exceeded. Wait before creating another pairing session.' });
      return;
    }
    const pairId = crypto.randomBytes(3).toString('hex').toUpperCase();
    const secretToken = crypto.randomBytes(16).toString('hex');
    const now = Date.now();

    if (deviceBridgeSessions.size > 200) {
      const cutoff = now - 1000 * 60 * 60 * 2;
      for (const [k, s] of deviceBridgeSessions.entries()) {
        if (s.lastActiveMs < cutoff) deviceBridgeSessions.delete(k);
      }
    }

    deviceBridgeSessions.set(pairId, {
      pairId,
      tokenHash: hashBridgeToken(secretToken),
      createdAtMs: now,
      lastActiveMs: now,
      devices: {},
      commands: [],
    });

    res.json({ pairId, secretToken, createdAt: new Date(now).toISOString() });
  });

  app.get('/api/device-bridge/status', (req, res) => {
    const pairId = typeof req.query.pairId === 'string' ? req.query.pairId.trim().toUpperCase().slice(0, 12) : '';
    const token = typeof req.query.token === 'string' ? req.query.token.trim().slice(0, 64) : '';
    const session = deviceBridgeSessions.get(pairId);
    if (!session || !verifyBridgeToken(session, token)) {
      res.status(401).json({ error: 'Invalid or expired device pairing session.' });
      return;
    }
    session.lastActiveMs = Date.now();
    res.json({
      pairId: session.pairId,
      devices: Object.values(session.devices).sort((a, b) => b.lastSeenMs - a.lastSeenMs),
      commands: session.commands.slice(-25),
    });
  });

  app.post('/api/device-bridge/telemetry', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const pairId = typeof body.pairId === 'string' ? body.pairId.trim().toUpperCase().slice(0, 12) : '';
    const token = typeof body.token === 'string' ? body.token.trim().slice(0, 64) : '';
    const session = deviceBridgeSessions.get(pairId);
    if (!session || !verifyBridgeToken(session, token)) {
      res.status(401).json({ error: 'Unauthorized device telemetry token.' });
      return;
    }

    const deviceId =
      typeof body.deviceId === 'string'
        ? body.deviceId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48)
        : '';
    if (!deviceId) {
      res.status(400).json({ error: 'Missing valid deviceId.' });
      return;
    }

    const rawKind = typeof body.deviceKind === 'string' ? body.deviceKind : 'computer';
    const deviceKind: PairedDeviceRecord['deviceKind'] =
      rawKind === 'phone' || rawKind === 'agent' || rawKind === 'hardware' ? rawKind : 'computer';

    const localIps = Array.isArray(body.localIps)
      ? body.localIps.filter((x): x is string => typeof x === 'string').slice(0, 8)
      : [];

    const hardwareSummary =
      body.hardwareSummary && typeof body.hardwareSummary === 'object' && !Array.isArray(body.hardwareSummary)
        ? (body.hardwareSummary as Record<string, unknown>)
        : {};

    const now = Date.now();
    session.lastActiveMs = now;
    session.devices[deviceId] = {
      deviceId,
      deviceName: typeof body.deviceName === 'string' ? body.deviceName.slice(0, 80) : deviceId,
      deviceKind,
      platform: typeof body.platform === 'string' ? body.platform.slice(0, 80) : 'Unknown OS',
      localIps,
      hardwareSummary,
      lastSeenMs: now,
    };

    const pendingCommands = session.commands.filter(
      (c) => c.targetDeviceId === deviceId && c.status === 'pending'
    );
    res.json({ ok: true, pendingCommands });
  });

  app.post('/api/device-bridge/command', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const pairId = typeof body.pairId === 'string' ? body.pairId.trim().toUpperCase().slice(0, 12) : '';
    const token = typeof body.token === 'string' ? body.token.trim().slice(0, 64) : '';
    const session = deviceBridgeSessions.get(pairId);
    if (!session || !verifyBridgeToken(session, token)) {
      res.status(401).json({ error: 'Unauthorized device command token.' });
      return;
    }

    const targetDeviceId = typeof body.targetDeviceId === 'string' ? body.targetDeviceId.slice(0, 48) : '';
    const actionRaw = typeof body.action === 'string' ? body.action : '';
    const allowedActions: BridgeCommandRecord['action'][] = [
      'ping-latency',
      'sensor-snapshot',
      'identify-flash',
      'crypto-benchmark',
      'port-summary',
      'webrtc-leak-audit',
      'aead-hardware-bench',
      'sensor-privacy-audit',
    ];
    if (!allowedActions.includes(actionRaw as BridgeCommandRecord['action'])) {
      res.status(400).json({ error: 'Unsupported diagnostic command.' });
      return;
    }

    const cmd: BridgeCommandRecord = {
      id: `cmd_${crypto.randomBytes(4).toString('hex')}`,
      targetDeviceId,
      action: actionRaw as BridgeCommandRecord['action'],
      issuedAtMs: Date.now(),
      status: 'pending',
    };
    session.commands.push(cmd);
    if (session.commands.length > 50) session.commands = session.commands.slice(-50);
    session.lastActiveMs = Date.now();
    res.json({ ok: true, command: cmd });
  });

  app.post('/api/device-bridge/ack', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const pairId = typeof body.pairId === 'string' ? body.pairId.trim().toUpperCase().slice(0, 12) : '';
    const token = typeof body.token === 'string' ? body.token.trim().slice(0, 64) : '';
    const session = deviceBridgeSessions.get(pairId);
    if (!session || !verifyBridgeToken(session, token)) {
      res.status(401).json({ error: 'Unauthorized device ack token.' });
      return;
    }

    const commandId = typeof body.commandId === 'string' ? body.commandId.slice(0, 32) : '';
    const resultText = typeof body.result === 'string' ? body.result.slice(0, 2000) : '';
    const target = session.commands.find((c) => c.id === commandId);
    if (!target) {
      res.status(404).json({ error: 'Command not found.' });
      return;
    }
    target.status = 'completed';
    target.result = resultText;
    session.lastActiveMs = Date.now();
    res.json({ ok: true, command: target });
  });

  // =========================================================================
  // SSRF-GUARDED REAL TLS / DNS / HTTP HEADER POSTURE INSPECTOR
  // =========================================================================
  app.post('/api/network/inspect-host', async (req, res) => {
    const clientIp = req.ip || 'local';
    if (!checkRateLimit(`inspect-${clientIp}`, 20)) {
      res.status(429).json({ error: 'Inspection rate limit reached. Wait a moment before auditing another host.' });
      return;
    }

    const body = req.body as Record<string, unknown>;
    const rawTarget = typeof body.target === 'string' ? body.target.slice(0, 255) : '';
    const validation = validateInspectHostInput(rawTarget);
    if (!validation.valid || !validation.hostname) {
      res.status(400).json({ error: validation.reason || 'Invalid target.' });
      return;
    }

    const hostname = validation.hostname;
    const port = validation.port || 443;

    try {
      const addresses = await dns.lookup(hostname, { all: true });
      if (!addresses.length) {
        res.status(400).json({ error: 'DNS resolution returned zero addresses.' });
        return;
      }

      for (const addr of addresses) {
        if (isRestrictedIpAddress(addr.address)) {
          res.status(403).json({
            error: `Blocked by SSRF guard: ${hostname} resolved to restricted/internal IP ${addr.address}. Use the QR Device Bridge for local LAN machines.`,
          });
          return;
        }
      }

      const primaryIp = addresses[0].address;

      // Connect directly to verified resolved IP (prevents DNS rebinding)
      const tlsInfo = await new Promise<{
        protocol: string | null;
        cipherName: string | null;
        certSubject: string;
        certIssuer: string;
        validFrom: string;
        validTo: string;
        daysRemaining: number | null;
        authorized: boolean;
        sanCount: number;
      }>((resolve) => {
        const socket = tls.connect(
          {
            host: primaryIp,
            port,
            servername: hostname,
            rejectUnauthorized: false,
            timeout: 4500,
          },
          () => {
            const cipher = socket.getCipher();
            const cert = socket.getPeerCertificate();
            const validTo = cert?.valid_to || '';
            const validToMs = validTo ? Date.parse(validTo) : NaN;
            const daysRemaining = Number.isNaN(validToMs)
              ? null
              : Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24));
            const sanRaw = typeof cert?.subjectaltname === 'string' ? cert.subjectaltname : '';
            const rawSubjectCn = cert?.subject?.CN;
            const rawIssuerO = cert?.issuer?.O;
            const rawIssuerCn = cert?.issuer?.CN;
            const certSubject = Array.isArray(rawSubjectCn) ? rawSubjectCn[0] : rawSubjectCn;
            const issuerVal = rawIssuerO || rawIssuerCn;
            const certIssuer = Array.isArray(issuerVal) ? issuerVal[0] : issuerVal;
            resolve({
              protocol: socket.getProtocol() || null,
              cipherName: cipher?.name || null,
              certSubject: certSubject || hostname,
              certIssuer: certIssuer || 'Unknown CA',
              validFrom: cert?.valid_from || '',
              validTo,
              daysRemaining,
              authorized: socket.authorized,
              sanCount: sanRaw ? sanRaw.split(',').length : 0,
            });
            socket.end();
          }
        );
        socket.on('timeout', () => {
          socket.destroy();
          resolve({
            protocol: null,
            cipherName: null,
            certSubject: hostname,
            certIssuer: 'Timeout',
            validFrom: '',
            validTo: '',
            daysRemaining: null,
            authorized: false,
            sanCount: 0,
          });
        });
        socket.on('error', () => {
          resolve({
            protocol: null,
            cipherName: null,
            certSubject: hostname,
            certIssuer: 'TLS Handshake Unreachable',
            validFrom: '',
            validTo: '',
            daysRemaining: null,
            authorized: false,
            sanCount: 0,
          });
        });
      });

      // DNS SPF & DMARC checks
      let hasSpf = false;
      let hasDmarc = false;
      try {
        const txtRecords = await dns.resolveTxt(hostname);
        hasSpf = txtRecords.some((chunks) => chunks.join('').toLowerCase().includes('v=spf1'));
      } catch {
        hasSpf = false;
      }
      try {
        const dmarcRecords = await dns.resolveTxt(`_dmarc.${hostname}`);
        hasDmarc = dmarcRecords.some((chunks) => chunks.join('').toLowerCase().includes('v=dmarc1'));
      } catch {
        hasDmarc = false;
      }

      // Safe HTTPS response header inspection (manual redirects, no SSRF redirect follow)
      const headerSnapshot = {
        strictTransportSecurity: null as string | null,
        contentSecurityPolicy: null as string | null,
        xContentTypeOptions: null as string | null,
        xFrameOptions: null as string | null,
        referrerPolicy: null as string | null,
        permissionsPolicy: null as string | null,
        serverHeader: null as string | null,
      };
      let httpStatus: number | null = null;
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), 4500);
      try {
        const headResp = await fetch(`https://${hostname}${port === 443 ? '' : `:${port}`}/`, {
          method: 'GET',
          redirect: 'manual',
          signal: ac.signal,
        });
        httpStatus = headResp.status;
        headerSnapshot.strictTransportSecurity = headResp.headers.get('strict-transport-security');
        headerSnapshot.contentSecurityPolicy = headResp.headers.get('content-security-policy');
        headerSnapshot.xContentTypeOptions = headResp.headers.get('x-content-type-options');
        headerSnapshot.xFrameOptions = headResp.headers.get('x-frame-options');
        headerSnapshot.referrerPolicy = headResp.headers.get('referrer-policy');
        headerSnapshot.permissionsPolicy = headResp.headers.get('permissions-policy');
        headerSnapshot.serverHeader = headResp.headers.get('server');
      } catch {
        httpStatus = null;
      } finally {
        clearTimeout(timer);
      }

      const posture = computeHostPostureScore({
        tlsProtocol: tlsInfo.protocol,
        certDaysRemaining: tlsInfo.daysRemaining,
        certAuthorized: tlsInfo.authorized,
        headers: headerSnapshot,
        hasDmarc,
        hasSpf,
      });

      res.json({
        hostname,
        port,
        resolvedIps: addresses.map((a) => `${a.address} (IPv${a.family})`),
        httpStatus,
        tls: tlsInfo,
        dns: { hasSpf, hasDmarc },
        headers: headerSnapshot,
        posture,
      });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Unable to inspect public host posture.',
      });
    }
  });

  // =========================================================================
  // REAL GLOBAL OSV.DEV CVE & ADVISORY LOOKUP PROXY
  // =========================================================================
  app.post('/api/intel/cve-lookup', async (req, res) => {
    const clientIp = req.ip || 'local';
    if (!checkRateLimit(`osv-${clientIp}`, 30)) {
      res.status(429).json({ error: 'CVE lookup rate limit exceeded. Wait a few seconds.' });
      return;
    }

    const body = req.body as Record<string, unknown>;
    const mode = body.mode === 'vuln-id' ? 'vuln-id' : 'package';
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 6000);

    try {
      if (mode === 'vuln-id') {
        const vulnId = typeof body.vulnId === 'string' ? body.vulnId.trim().replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 48) : '';
        if (!vulnId) {
          res.status(400).json({ error: 'Enter a valid CVE or GHSA identifier (e.g., CVE-2024-3094).' });
          return;
        }
        const resp = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(vulnId)}`, {
          signal: ac.signal,
        });
        if (!resp.ok) {
          res.status(resp.status).json({ error: `OSV database returned HTTP ${resp.status} for ${vulnId}.` });
          return;
        }
        const vuln = (await resp.json()) as Record<string, unknown>;
        res.json({ mode: 'vuln-id', vulns: [vuln] });
        return;
      }

      const allowedEcosystems = ['PyPI', 'npm', 'crates.io', 'Go', 'Maven', 'NuGet', 'Linux'];
      const ecosystem = allowedEcosystems.includes(String(body.ecosystem))
        ? String(body.ecosystem)
        : 'PyPI';
      const packageName =
        typeof body.packageName === 'string'
          ? body.packageName.trim().slice(0, 96)
          : '';
      const version = typeof body.version === 'string' ? body.version.trim().slice(0, 48) : '';

      if (!packageName) {
        res.status(400).json({ error: 'Enter a package name (e.g., torch, transformers, express, openssl).' });
        return;
      }

      const osvPayload: Record<string, unknown> = {
        package: { name: packageName, ecosystem },
      };
      if (version) osvPayload.version = version;

      const resp = await fetch('https://api.osv.dev/v1/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(osvPayload),
        signal: ac.signal,
      });

      if (!resp.ok) {
        res.status(resp.status).json({ error: `OSV package query returned HTTP ${resp.status}.` });
        return;
      }

      const data = (await resp.json()) as { vulns?: Record<string, unknown>[] };
      const vulns = Array.isArray(data.vulns) ? data.vulns.slice(0, 20) : [];
      res.json({
        mode: 'package',
        ecosystem,
        packageName,
        totalFound: Array.isArray(data.vulns) ? data.vulns.length : 0,
        vulns,
      });
    } catch (err) {
      res.status(502).json({
        error:
          err instanceof Error
            ? `OSV global advisory query unavailable: ${err.message}`
            : 'OSV global advisory query failed.',
      });
    } finally {
      clearTimeout(timer);
    }
  });

  // =========================================================================
  // LIVE GLOBAL THREAT FEEDS (CISA KEV + ABUSE.CH FEODO C2)
  // =========================================================================
  app.get('/api/threat-intel/live', async (req, res) => {
    const force = req.query.refresh === '1';
    try {
      const bundle = await fetchLiveThreatFeedBundle(force);
      res.json(bundle);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Unable to retrieve live global threat feeds.',
      });
    }
  });

  // =========================================================================
  // REAL NETWORK AUTO-DETECTION, SAME-NETWORK PEERS & EXTRACTED IP PoC
  // =========================================================================
  app.get('/api/network/context', async (req, res) => {
    try {
      const forwarded = req.headers['x-forwarded-for'];
      const clientIpRaw =
        typeof forwarded === 'string'
          ? forwarded.split(',')[0]
          : Array.isArray(forwarded)
          ? forwarded[0]
          : req.socket.remoteAddress || '127.0.0.1';

      const ctx = await readHostNetworkContext(clientIpRaw);
      const pairId =
        typeof req.query.pairId === 'string' ? req.query.pairId.trim().toUpperCase().slice(0, 12) : '';
      const token =
        typeof req.query.token === 'string' ? req.query.token.trim().slice(0, 64) : '';

      const pairedPeers: DiscoveredPeer[] = [];
      if (pairId && token) {
        const session = deviceBridgeSessions.get(pairId);
        if (session && verifyBridgeToken(session, token)) {
          for (const dev of Object.values(session.devices)) {
            for (const ip of dev.localIps || []) {
              if (!pairedPeers.some((p) => p.ip === ip)) {
                pairedPeers.push({
                  ip,
                  hostname: dev.deviceName,
                  mac: 'bridge-verified',
                  vendor: dev.platform,
                  source: 'lan-agent',
                  latencyMs: 1.2,
                  openPorts: [],
                  osGuess: dev.platform,
                  riskSummary: `Paired ${dev.deviceKind} telemetry active`,
                });
              }
            }
            const rawPeers = dev.hardwareSummary?.lanPeers;
            if (Array.isArray(rawPeers)) {
              for (const rp of rawPeers.slice(0, 64)) {
                if (rp && typeof rp === 'object') {
                  const rec = rp as Record<string, unknown>;
                  const ip = typeof rec.ip === 'string' ? rec.ip.trim() : '';
                  if (ip && !pairedPeers.some((p) => p.ip === ip)) {
                    const openNums = Array.isArray(rec.ports)
                      ? rec.ports.filter((n): n is number => typeof n === 'number')
                      : [];
                    pairedPeers.push({
                      ip,
                      hostname: typeof rec.hostname === 'string' ? rec.hostname : `lan-${ip.replace(/\./g, '-')}`,
                      mac: typeof rec.mac === 'string' ? rec.mac : 'arp-discovered',
                      vendor: typeof rec.vendor === 'string' ? rec.vendor : 'LAN Peer',
                      source: 'lan-agent',
                      latencyMs: typeof rec.latencyMs === 'number' ? rec.latencyMs : 2.0,
                      openPorts: openNums.map((port) => ({
                        port,
                        open: true,
                        service: `TCP/${port}`,
                        latencyMs: 2.0,
                        banner: '',
                      })),
                      osGuess: 'Local Subnet Peer',
                      riskSummary: openNums.length ? `Open TCP ${openNums.join(', ')}` : 'Active LAN ARP/Ping peer',
                    });
                  }
                }
              }
            }
          }
        }
      }

      res.json({ ...ctx, pairedPeers });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Unable to detect network interfaces.',
      });
    }
  });

  app.post('/api/network/scan-subnet', async (req, res) => {
    const clientIp = req.ip || 'local';
    if (!checkRateLimit(`scan-${clientIp}`, 15)) {
      res.status(429).json({ error: 'Subnet scan rate limit reached. Wait a moment before running another sweep.' });
      return;
    }

    const body = req.body as Record<string, unknown>;
    const cidr = typeof body.cidr === 'string' ? body.cidr.trim().slice(0, 64) : '';
    const ports = Array.isArray(body.ports)
      ? body.ports.filter((n): n is number => Number.isInteger(n) && n >= 1 && n <= 65535).slice(0, 10)
      : undefined;

    const pairId = typeof body.pairId === 'string' ? body.pairId.trim().toUpperCase().slice(0, 12) : '';
    const token = typeof body.token === 'string' ? body.token.trim().slice(0, 64) : '';
    const extraPeers: DiscoveredPeer[] = [];

    if (pairId && token) {
      const session = deviceBridgeSessions.get(pairId);
      if (session && verifyBridgeToken(session, token)) {
        for (const dev of Object.values(session.devices)) {
          for (const ip of dev.localIps || []) {
            extraPeers.push({
              ip,
              hostname: dev.deviceName,
              mac: 'bridge-verified',
              vendor: dev.platform,
              source: 'lan-agent',
              latencyMs: 1.0,
              openPorts: [],
              osGuess: dev.platform,
              riskSummary: `Paired ${dev.deviceKind} telemetry`,
            });
          }
          const rawPeers = dev.hardwareSummary?.lanPeers;
          if (Array.isArray(rawPeers)) {
            for (const rp of rawPeers.slice(0, 64)) {
              if (rp && typeof rp === 'object') {
                const rec = rp as Record<string, unknown>;
                const ip = typeof rec.ip === 'string' ? rec.ip.trim() : '';
                if (ip && !extraPeers.some((p) => p.ip === ip)) {
                  const openNums = Array.isArray(rec.ports)
                    ? rec.ports.filter((n): n is number => typeof n === 'number')
                    : [];
                  extraPeers.push({
                    ip,
                    hostname: typeof rec.hostname === 'string' ? rec.hostname : `lan-${ip.replace(/\./g, '-')}`,
                    mac: typeof rec.mac === 'string' ? rec.mac : 'arp-discovered',
                    vendor: typeof rec.vendor === 'string' ? rec.vendor : 'LAN Peer',
                    source: 'lan-agent',
                    latencyMs: typeof rec.latencyMs === 'number' ? rec.latencyMs : 2.0,
                    openPorts: openNums.map((port) => ({
                      port,
                      open: true,
                      service: `TCP/${port}`,
                      latencyMs: 2.0,
                      banner: '',
                    })),
                    osGuess: 'Local Subnet Peer',
                    riskSummary: openNums.length ? `Open TCP ${openNums.join(', ')}` : 'Active LAN peer',
                  });
                }
              }
            }
          }
        }
      }
    }

    try {
      const result = await scanSubnetPeers({ cidr, ports, extraPeers });
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Subnet scan blocked or invalid.',
      });
    }
  });

  app.post('/api/network/poc-verify', async (req, res) => {
    const clientIp = req.ip || 'local';
    if (!checkRateLimit(`poc-${clientIp}`, 25)) {
      res.status(429).json({ error: 'PoC verification rate limit exceeded. Wait a few seconds.' });
      return;
    }

    const body = req.body as Record<string, unknown>;
    const target = typeof body.target === 'string' ? body.target.trim().slice(0, 255) : '';
    const port = typeof body.port === 'number' && Number.isInteger(body.port) ? body.port : undefined;

    try {
      const report = await runExtractedIpPocAudit(target, port);
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to run PoC verification against extracted target.',
      });
    }
  });

  const distDir = path.resolve(ROOT_DIR, 'dist');
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(distDir);

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Redline Academy server running on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
