import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Flag,
  Play,
  Radar,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
} from 'lucide-react';
import { DeviceBridgeStudio } from './DeviceBridgeStudio';
import { NetworkReconAndPocStudio } from './NetworkReconAndPocStudio';

export interface RangeHostSummary {
  id: string;
  hostname: string;
  ip: string;
  osBanner: string;
  role: string;
  user: string;
  defaultCwd: string;
  cwd: string;
  totalFlags: number;
  capturedFlags: string[];
}

interface TerminalLine {
  id: string;
  type: 'prompt' | 'stdout' | 'stderr' | 'system';
  text: string;
}

interface RemoteTerminalStudioProps {
  initialHostId?: string;
  initialCommand?: string;
  initialMode?: 'remote' | 'compiler' | 'device-bridge' | 'network-recon';
  terminalVerbosity?: 'compact' | 'forensic';
  autoVerifyDefense?: boolean;
  onFlagCaptured?: (totalCaptured: number) => void;
  onFlagsSync?: (flags: string[], totalCaptured: number) => void;
  onLaunchLocalPairView?: (pairId: string, token: string) => void;
}

const SESSION_KEY = 'redline_range_session_v1';

function getSessionId(): string {
  try {
    const existing = localStorage.getItem(SESSION_KEY);
    if (existing) return existing;
    const created = `op_${Math.random().toString(36).slice(2, 10)}`;
    localStorage.setItem(SESSION_KEY, created);
    return created;
  } catch {
    return 'op_default';
  }
}

const CPP_PRESETS: { label: string; code: string; stdin: string }[] = [
  {
    label: 'Safe std::span Packet Slicer',
    stdin: '12 4',
    code: `#include <iostream>
#include <span>
#include <vector>
#include <cstdint>
#include <optional>
#include <iomanip>

std::optional<std::span<const uint8_t>> safe_slice(
    std::span<const uint8_t> frame, size_t offset, size_t len) {
  if (offset > frame.size() || len > frame.size() - offset) {
    return std::nullopt;
  }
  return frame.subspan(offset, len);
}

int main() {
  std::vector<uint8_t> frame = {
    0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00,
    0x40, 0x06, 0xb1, 0xe6, 0x0a, 0x0a, 0x18, 0x0f
  };
  size_t off = 12, len = 4;
  if (!(std::cin >> off >> len)) { off = 12; len = 4; }

  auto slice = safe_slice(frame, off, len);
  if (!slice) {
    std::cout << "BLOCKED: Out-of-bounds or integer-wraparound slice rejected.\\n";
    return 0;
  }
  std::cout << "IPv4 Source Bytes: ";
  for (size_t i = 0; i < slice->size(); ++i) {
    if (i > 0) std::cout << ".";
    std::cout << static_cast<int>((*slice)[i]);
  }
  std::cout << "\\n";
  return 0;
}`,
  },
  {
    label: 'XOR Malware Payload Decryptor',
    stdin: '',
    code: `#include <iostream>
#include <array>
#include <cstdint>
#include <string>

int main() {
  constexpr std::array<uint8_t, 18> enc = {
    0x39, 0x68, 0x77, 0x3e, 0x28, 0x35, 0x2a, 0x2a, 0x3f,
    0x28, 0x74, 0x33, 0x34, 0x2c, 0x3b, 0x36, 0x33, 0x3e
  };
  constexpr uint8_t key = 0x5A;
  std::string decoded;
  for (uint8_t b : enc) {
    decoded.push_back(static_cast<char>(b ^ key));
  }
  std::cout << "Decoded IOC Host: " << decoded << "\\n";
  return 0;
}`,
  },
  {
    label: 'Constant-Time Auth Digest Compare',
    stdin: '',
    code: `#include <iostream>
#include <string_view>
#include <cstdint>

bool constant_time_equal(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  volatile uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

int main() {
  std::string_view expected = "RLA_HMAC_9F3C2B10";
  std::string_view supplied = "RLA_HMAC_9F3C2B10";
  std::cout << "Constant-Time MAC Check: "
            << (constant_time_equal(expected, supplied) ? "MATCH (Timing-Safe)" : "REJECTED")
            << "\\n";
  return 0;
}`,
  },
  {
    label: 'FNV-1a & Binary Integrity Verifier',
    stdin: 'REDLINE_KERNEL_v6.8',
    code: `#include <iostream>
#include <string>
#include <cstdint>
#include <iomanip>

constexpr uint64_t fnv1a_64(std::string_view data) {
  uint64_t hash = 0xcbf29ce484222325ULL;
  for (unsigned char c : data) {
    hash ^= c;
    hash *= 0x100000001b3ULL;
  }
  return hash;
}

int main() {
  std::string payload;
  if (!std::getline(std::cin, payload) || payload.empty()) {
    payload = "REDLINE_KERNEL_v6.8";
  }
  uint64_t digest = fnv1a_64(payload);
  std::cout << "FNV-1a 64-bit Digest [" << payload << "]: 0x"
            << std::hex << std::setw(16) << std::setfill('0') << digest << "\\n";
  return 0;
}`,
  },
  {
    label: 'OOB Heap Overflow (ASan Trap)',
    stdin: '',
    code: `#include <iostream>
#include <vector>
#include <cstdint>

int main() {
  std::vector<uint32_t> ring_buf = {10, 20, 30, 40};
  // Deliberate 1-element out-of-bounds read to trigger AddressSanitizer:
  volatile uint32_t leaked = ring_buf[4];
  std::cout << "Leaked adjacent heap word: " << leaked << "\\n";
  return 0;
}`,
  },
];

const RUST_PRESETS: { label: string; code: string }[] = [
  {
    label: 'Forbid-Unsafe Packet Header Parser',
    code: `#![forbid(unsafe_code)]

pub fn parse_ipv4_len(packet: &[u8]) -> Option<u16> {
  let bytes: [u8; 2] = packet.get(2..4)?.try_into().ok()?;
  let total_len = u16::from_be_bytes(bytes);
  total_len.checked_add(0)
}

fn main() {
  let frame = [0x45u8, 0x00, 0x00, 0x3c];
  match parse_ipv4_len(&frame) {
    Some(len) => println!("Verified IPv4 Length (no panic): {} bytes", len),
    None => println!("Rejected truncated packet"),
  }
}`,
  },
  {
    label: 'Zeroize Secret Memory & AEAD Guard',
    code: `#![forbid(unsafe_code)]

pub struct SecretKey([u8; 32]);

impl SecretKey {
  pub fn wipe(&mut self) {
    for b in self.0.iter_mut() {
      *b = 0;
    }
  }
}

fn main() {
  let mut key = SecretKey([0xA5; 32]);
  key.wipe();
  println!("Verified key material zeroized across 32 bytes cleanly");
}`,
  },
  {
    label: 'Vulnerable Unsafe Pointer & Panic Example',
    code: `fn parse_untrusted(packet: &[u8]) -> u8 {
  // RISK: Direct indexing panics on short frames
  let header = packet[0];
  unsafe {
    // RISK: Raw pointer arithmetic + transmute bypasses borrow checks
    let raw = packet.as_ptr().add(4);
    let _val: u8 = std::mem::transmute(*raw);
  }
  header
}

fn main() {
  let pkt = [0x45u8, 0x00];
  let _ = parse_untrusted(&pkt);
  println!("Executed unsafe parser");
}`,
  },
];

const GO_PRESETS: { label: string; code: string }[] = [
  {
    label: 'Hardened TLS 1.3 Gateway (Go)',
    code: `package main

import (
  "crypto/rand"
  "crypto/tls"
  "fmt"
  "net/http"
  "time"
)

func main() {
  cfg := &tls.Config{MinVersion: tls.VersionTLS13}
  srv := &http.Server{
    Addr:              ":8443",
    TLSConfig:         cfg,
    ReadHeaderTimeout: 5 * time.Second,
  }
  fmt.Println("Hardened Go TLS 1.3 gateway configured with ReadHeaderTimeout")
  _ = srv
  _ = rand.Reader
}`,
  },
  {
    label: 'Vulnerable exec / TLS SkipVerify / SQLi',
    code: `package main

import (
  "crypto/tls"
  "fmt"
  "math/rand"
  "net/http"
  "os/exec"
)

func main() {
  _ = &tls.Config{InsecureSkipVerify: true}
  _ = exec.Command("sh", "-c", "nslookup internal.corp")
  _ = db.Query(fmt.Sprintf("SELECT * FROM tokens WHERE user='%s'", "admin"))
  _ = rand.Int()
  http.ListenAndServe(":8080", nil)
  fmt.Println("Started unhardened microservice")
}`,
  },
];

interface HostPracticeGuide {
  attackFocus: string;
  defenseFocus: string;
  fastChainCommands: string[];
}

const HOST_GUIDES: Record<string, HostPracticeGuide> = {
  'corp-web-01': {
    attackFocus: 'Enumerate exposed HTTP/JWT services, audit defaced landing routes, and locate leaked backup credentials inside the web root.',
    defenseFocus: 'Pin strict RS256/EdDSA JWT algorithms, replace raw SQL string formatting with bound parameters, and enforce SRI + immutable web roots.',
    fastChainCommands: ['cat README.txt', 'ls -la', 'defacement-audit', 'redteam-chain'],
  },
  'edge-iot-gw': {
    attackFocus: 'Discover unauthenticated MQTT broker topics, weak UART debug shells, and unsigned OTA firmware manifests.',
    defenseFocus: 'Mandate mTLS client certificates for MQTT topics, disable factory UART boot consoles, and enforce Ed25519 signed firmware updates.',
    fastChainCommands: ['cat README.txt', 'ls -la', 'ss -tulpn', 'pqc-check'],
  },
  'k8s-worker-03': {
    attackFocus: 'Inspect overly permissive RBAC ClusterRoles, writable hostPath mounts, and exposed kubelet read-only endpoints.',
    defenseFocus: 'Enforce Pod Security Standards (Restricted), drop ALL Linux capabilities, and migrate secrets to short-lived OIDC workloads.',
    fastChainCommands: ['cat README.txt', 'ls -la', 'ss -tulpn', 'audit-mcp'],
  },
  'soc-siem-node': {
    attackFocus: 'Correlate brute-force SSH logs, outbound DNS tunneling anomalies, and staged XOR payloads.',
    defenseFocus: 'Deploy Sigma detection pipelines, sinkhole suspicious egress domains, and verify log forwarder integrity hashes.',
    fastChainCommands: ['cat README.txt', 'ls -la', 'edr-telemetry', 'objdump -d /opt/malware/beacon.bin'],
  },
  'ad-dc-01': {
    attackFocus: 'Enumerate Kerberoastable service principal names (SPNs), AS-REP roastable accounts, and shortest BloodHound ACL paths to Domain Admins.',
    defenseFocus: 'Enforce Managed Service Accounts (gMSA) with 24+ char random keys, disable RC4 Kerberos downgrade, and restrict Tier-0 ACL delegation.',
    fastChainCommands: ['cat README.txt', 'kerberoast', 'bloodhound', 'redteam-chain'],
  },
  'llm-rag-api': {
    attackFocus: 'Audit MCP server tool schemas for indirect prompt injection, overly broad SSRF URL fetchers, and unredacted vector store tenants.',
    defenseFocus: 'Enforce JSON-schema tool allowlists, strip untrusted metadata before context assembly, and enforce tenant namespace ACLs.',
    fastChainCommands: ['cat README.txt', 'audit-mcp', 'defacement-audit', 'pqc-check'],
  },
  'fin-vault-02': {
    attackFocus: 'Identify legacy RSA-1024 / TLS 1.2 key exchanges vulnerable to Harvest-Now Decrypt-Later and check envelope encryption key rotation.',
    defenseFocus: 'Upgrade to hybrid X25519+ML-KEM-768 post-quantum KEM TLS profiles and enforce KMS dual-control policies.',
    fastChainCommands: ['cat README.txt', 'pqc-check', 'ss -tulpn', 'nmap 10.10.24.0/24'],
  },
  'edr-win-07': {
    attackFocus: 'Inspect EDR kernel telemetry, parent-child process lineage (winword.exe -> powershell.exe), and suspended hollow process threads.',
    defenseFocus: 'Enable Attack Surface Reduction (ASR) rules, ETW-TI kernel sensors, and automated host network containment.',
    fastChainCommands: ['cat README.txt', 'edr-telemetry', 'objdump -d /opt/malware/beacon.bin', 'redteam-chain'],
  },
};

const AUTOCOMPLETE_COMMANDS: string[] = [
  'cat README.txt',
  'ls -la',
  'linpeas',
  'ebpf-trace',
  'mitre-map',
  'yara /opt/malware/beacon.bin',
  'sigma all',
  'sysctl -a',
  'sha256sum README.txt',
  'xxd README.txt',
  'base64 README.txt',
  'dig c2-dropper.invalid',
  'dmesg',
  'systemctl',
  'nmap 10.10.24.0/24',
  'ss -tulpn',
  'tcpdump -i eth0',
  'iptables -L',
  'kerberoast',
  'bloodhound',
  'audit-mcp',
  'defacement-audit',
  'edr-telemetry',
  'redteam-chain',
  'objdump -d /opt/malware/beacon.bin',
  'pqc-check',
  'patch all',
  'verify-defense',
  'submit RLA{',
  'hint',
  'help',
  'clear',
];

const TOOLKIT_TABS: {
  id: 'recon' | 'forensics' | 'kernel' | 'defense';
  label: string;
  commands: string[];
}[] = [
  {
    id: 'recon',
    label: 'Recon & Network',
    commands: [
      'cat README.txt',
      'ls -la',
      'nmap 10.10.24.0/24',
      'ss -tulpn',
      'dig c2-dropper.invalid',
      'tcpdump -i eth0',
      'find / -perm -4000',
    ],
  },
  {
    id: 'forensics',
    label: 'Exploit & Forensics',
    commands: [
      'linpeas',
      'kerberoast',
      'bloodhound',
      'audit-mcp',
      'defacement-audit',
      'objdump -d /opt/malware/beacon.bin',
      'sha256sum README.txt',
      'xxd README.txt',
    ],
  },
  {
    id: 'kernel',
    label: 'Kernel, YARA & eBPF',
    commands: [
      'ebpf-trace',
      'yara /opt/malware/beacon.bin',
      'sigma all',
      'sysctl -a',
      'dmesg',
      'systemctl',
      'edr-telemetry',
      'redteam-chain',
    ],
  },
  {
    id: 'defense',
    label: 'Blue-Team Defense',
    commands: [
      'mitre-map',
      'pqc-check',
      'iptables -L',
      'patch all',
      'verify-defense',
      'linpeas && mitre-map && verify-defense',
    ],
  },
];

export const RemoteTerminalStudio: React.FC<RemoteTerminalStudioProps> = ({
  initialHostId,
  initialCommand,
  initialMode,
  terminalVerbosity = 'forensic',
  autoVerifyDefense = true,
  onFlagCaptured,
  onFlagsSync,
  onLaunchLocalPairView,
}) => {
  const [studioMode, setStudioMode] = useState<'remote' | 'compiler' | 'device-bridge' | 'network-recon'>(
    initialMode || 'remote'
  );
  const [toolkitTab, setToolkitTab] = useState<'recon' | 'forensics' | 'kernel' | 'defense'>('recon');
  const [hosts, setHosts] = useState<RangeHostSummary[]>([]);
  const [activeHostId, setActiveHostId] = useState<string>(initialHostId || 'corp-web-01');
  const [loadingHosts, setLoadingHosts] = useState(true);
  const [execBusy, setExecBusy] = useState(false);

  const [cmdInput, setCmdInput] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [lines, setLines] = useState<TerminalLine[]>([
    {
      id: 'boot-1',
      type: 'system',
      text: 'Redline Remote Cyber-Range Session Initialized · C++20 Native Kernel Engine Ready.',
    },
    {
      id: 'boot-2',
      type: 'system',
      text: 'Type "help" for available commands, "cat README.txt" for host objectives, or "hint" for guided triage.',
    },
  ]);

  // C++ / Rust / Go Systems Compiler Workbench state
  const [langTab, setLangTab] = useState<'cpp' | 'rust' | 'go'>('cpp');
  const [lastExecMs, setLastExecMs] = useState<number | null>(null);
  const [lastEngineMs, setLastEngineMs] = useState<number | null>(null);
  const [batchBusy, setBatchBusy] = useState(false);

  const [cppCode, setCppCode] = useState(CPP_PRESETS[0].code);
  const [cppStdin, setCppStdin] = useState(CPP_PRESETS[0].stdin);
  const [cppSanitizers, setCppSanitizers] = useState(true);
  const [cppResult, setCppResult] = useState<{
    compiled: boolean;
    stdout: string;
    stderr: string;
    exitCode: number;
    durationMs?: number;
  } | null>(null);
  const [cppBusy, setCppBusy] = useState(false);

  const [rustCode, setRustCode] = useState(RUST_PRESETS[0].code);
  const [rustResult, setRustResult] = useState<{
    compiledClean: boolean;
    safetyScore: number;
    findings: { severity: 'HIGH' | 'MEDIUM' | 'INFO'; rule: string; message: string; line: number }[];
    simulatedOutput: string;
    borrowSummary: string;
  } | null>(null);
  const [rustBusy, setRustBusy] = useState(false);

  const [goCode, setGoCode] = useState(GO_PRESETS[0].code);
  const [goResult, setGoResult] = useState<{
    compiledClean: boolean;
    safetyScore: number;
    findings: { severity: 'HIGH' | 'MEDIUM' | 'INFO'; rule: string; message: string; line: number }[];
    simulatedOutput: string;
    concurrencySummary: string;
  } | null>(null);
  const [goBusy, setGoBusy] = useState(false);

  const termScrollRef = useRef<HTMLDivElement | null>(null);
  const sessionId = getSessionId();

  const fetchHosts = async () => {
    setLoadingHosts(true);
    try {
      const res = await fetch(`/api/range/hosts?sessionId=${encodeURIComponent(sessionId)}`);
      if (!res.ok) throw new Error('Failed to load remote hosts');
      const data = (await res.json()) as { hosts: RangeHostSummary[] };
      setHosts(data.hosts || []);
    } catch (err) {
      setLines((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          type: 'stderr',
          text: err instanceof Error ? err.message : 'Unable to reach C++ cyber-range API.',
        },
      ]);
    } finally {
      setLoadingHosts(false);
    }
  };

  useEffect(() => {
    void fetchHosts();
  }, []);

  useEffect(() => {
    if (initialHostId) {
      setActiveHostId(initialHostId);
      setStudioMode('remote');
    }
  }, [initialHostId]);

  useEffect(() => {
    if (initialCommand) {
      setCmdInput(initialCommand);
      setStudioMode('remote');
    }
  }, [initialCommand]);

  useEffect(() => {
    if (initialMode) {
      setStudioMode(initialMode);
    }
  }, [initialMode]);

  useEffect(() => {
    if (termScrollRef.current) {
      termScrollRef.current.scrollTop = termScrollRef.current.scrollHeight;
    }
  }, [lines]);

  const activeHost = hosts.find((h) => h.id === activeHostId) || hosts[0];

  const runCommand = async (rawCommand: string) => {
    const trimmed = rawCommand.trim();
    if (!trimmed) return;
    if (trimmed === 'clear') {
      setLines([]);
      setCmdInput('');
      return;
    }

    const promptPrefix = activeHost
      ? `${activeHost.user}@${activeHost.id}:${activeHost.cwd}$`
      : `operator@${activeHostId}:~$`;

    setHistory((prev) => [trimmed, ...prev.slice(0, 40)]);
    setHistoryIdx(-1);
    setCmdInput('');
    setLines((prev) => [
      ...prev,
      { id: `p-${Date.now()}`, type: 'prompt', text: `${promptPrefix} ${trimmed}` },
    ]);

    setExecBusy(true);
    const t0 = performance.now();
    try {
      const res = await fetch('/api/range/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId,
          hostId: activeHostId,
          command: trimmed,
        }),
      });
      setLastExecMs(Number((performance.now() - t0).toFixed(1)));
      const data = (await res.json()) as {
        hostId: string;
        cwd: string;
        stdout?: string;
        stderr?: string;
        engineDurationMs?: number;
        capturedFlags?: string[];
        error?: string;
      };
      if (typeof data.engineDurationMs === 'number') {
        setLastEngineMs(Number(data.engineDurationMs.toFixed(3)));
      }

      if (!res.ok || data.error) {
        setLines((prev) => [
          ...prev,
          { id: `e-${Date.now()}`, type: 'stderr', text: data.error || 'Execution error' },
        ]);
      } else {
        if (data.stdout) {
          setLines((prev) => [
            ...prev,
            { id: `o-${Date.now()}-${Math.random()}`, type: 'stdout', text: data.stdout!.trimEnd() },
          ]);
        }
        if (data.stderr) {
          setLines((prev) => [
            ...prev,
            { id: `e-${Date.now()}-${Math.random()}`, type: 'stderr', text: data.stderr!.trimEnd() },
          ]);
        }
        setHosts((prev) =>
          prev.map((h) =>
            h.id === (data.hostId || activeHostId)
              ? {
                  ...h,
                  cwd: data.cwd || h.cwd,
                  capturedFlags: data.capturedFlags || h.capturedFlags,
                }
              : h
          )
        );
        if (
          autoVerifyDefense &&
          trimmed.startsWith('patch ') &&
          !trimmed.includes('verify-defense')
        ) {
          setLines((prev) => [
            ...prev,
            {
              id: `autoverify-${Date.now()}`,
              type: 'system',
              text: `[Auto-Verify Defense Enabled] Posture hardening applied on ${activeHostId}. Run "verify-defense" or click "Patch & Verify Defense" to confirm 100/100 score.`,
            },
          ]);
        }
      }
    } catch (err) {
      setLines((prev) => [
        ...prev,
        {
          id: `net-${Date.now()}`,
          type: 'stderr',
          text: err instanceof Error ? err.message : 'Network error calling range server.',
        },
      ]);
    } finally {
      setExecBusy(false);
    }
  };

  const runBatchPipeline = async (commands: string[]) => {
    if (!commands.length) return;
    setBatchBusy(true);
    setLines((prev) => [
      ...prev,
      {
        id: `batch-start-${Date.now()}`,
        type: 'system',
        text: `[FAST C++20 PIPELINE] Executing ${commands.length} commands on ${activeHostId}...`,
      },
    ]);
    try {
      const res = await fetch('/api/range/batch-exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId,
          hostId: activeHostId,
          commands,
        }),
      });
      const data = (await res.json()) as {
        hostId: string;
        cwd: string;
        capturedFlags?: string[];
        totalDurationMs?: number;
        ipcDurationMs?: number;
        steps?: { command: string; stdout: string; stderr: string; durationMs: number; cwd: string }[];
        error?: string;
      };
      if (!res.ok || data.error) {
        setLines((prev) => [
          ...prev,
          { id: `be-${Date.now()}`, type: 'stderr', text: data.error || 'Batch pipeline failed' },
        ]);
      } else {
        if (typeof data.totalDurationMs === 'number') {
          setLastEngineMs(Number(data.totalDurationMs.toFixed(3)));
        }
        if (typeof data.ipcDurationMs === 'number') {
          setLastExecMs(data.ipcDurationMs);
        }
        const newLines: TerminalLine[] = [];
        for (const step of data.steps || []) {
          newLines.push({
            id: `bp-${Date.now()}-${Math.random()}`,
            type: 'prompt',
            text: `${activeHost?.user || 'operator'}@${activeHostId}:${step.cwd}$ ${step.command}   [${step.durationMs} ms]`,
          });
          if (step.stdout) {
            newLines.push({
              id: `bo-${Date.now()}-${Math.random()}`,
              type: 'stdout',
              text: step.stdout.trimEnd(),
            });
          }
          if (step.stderr) {
            newLines.push({
              id: `bs-${Date.now()}-${Math.random()}`,
              type: 'stderr',
              text: step.stderr.trimEnd(),
            });
          }
        }
        setLines((prev) => [...prev, ...newLines]);
        setHosts((prev) =>
          prev.map((h) =>
            h.id === (data.hostId || activeHostId)
              ? {
                  ...h,
                  cwd: data.cwd || h.cwd,
                  capturedFlags: data.capturedFlags || h.capturedFlags,
                }
              : h
          )
        );
      }
    } catch (err) {
      setLines((prev) => [
        ...prev,
        {
          id: `bnet-${Date.now()}`,
          type: 'stderr',
          text: err instanceof Error ? err.message : 'Batch execution error.',
        },
      ]);
    } finally {
      setBatchBusy(false);
    }
  };

  const handleResetHost = async () => {
    await fetch('/api/range/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId, hostId: activeHostId }),
    });
    await fetchHosts();
    setLines((prev) => [
      ...prev,
      {
        id: `rst-${Date.now()}`,
        type: 'system',
        text: `Host state for ${activeHostId} reset to clean baseline.`,
      },
    ]);
  };

  const handleCompileCpp = async () => {
    setCppBusy(true);
    try {
      const res = await fetch('/api/sandbox/compile-cpp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: cppCode, stdin: cppStdin, enableSanitizers: cppSanitizers }),
      });
      const data = await res.json();
      setCppResult(data);
    } catch (err) {
      setCppResult({
        compiled: false,
        stdout: '',
        stderr: err instanceof Error ? err.message : 'Failed to compile C++20 code.',
        exitCode: 1,
      });
    } finally {
      setCppBusy(false);
    }
  };

  const handleAuditRust = async () => {
    setRustBusy(true);
    try {
      const res = await fetch('/api/sandbox/analyze-rust', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: rustCode }),
      });
      const data = await res.json();
      setRustResult(data);
    } finally {
      setRustBusy(false);
    }
  };

  const handleAuditGo = async () => {
    setGoBusy(true);
    try {
      const res = await fetch('/api/sandbox/analyze-go', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: goCode }),
      });
      const data = await res.json();
      setGoResult(data);
    } finally {
      setGoBusy(false);
    }
  };

  const allCapturedFlags = hosts.flatMap((h) => h.capturedFlags);
  const totalFlagsCaptured = allCapturedFlags.length;
  const totalFlagsAvailable = hosts.reduce((acc, h) => acc + h.totalFlags, 0);
  const lastReportedFlagsRef = useRef<number | null>(null);

  useEffect(() => {
    if (hosts.length === 0) return;
    if (lastReportedFlagsRef.current !== totalFlagsCaptured) {
      lastReportedFlagsRef.current = totalFlagsCaptured;
      if (onFlagCaptured) onFlagCaptured(totalFlagsCaptured);
      if (onFlagsSync) onFlagsSync(allCapturedFlags, totalFlagsCaptured);
    }
  }, [hosts.length, totalFlagsCaptured, onFlagCaptured, onFlagsSync]);

  return (
    <div className="py-8 space-y-6">
      {/* Page Header & Studio Mode Switcher */}
      <div className="border-b border-zinc-200 pb-6 flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-2">
            NATIVE C++20 CYBER RANGE &amp; SYSTEMS WORKBENCH
          </p>
          <h1 className="font-display text-3xl font-bold text-[#09090B] tracking-tight">
            Remote Practice Computers &amp; C++20 / Rust / Go Workbench
          </h1>
          <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
            Execute fast recon and defense drills on 8 isolated C++20 cyber-range targets, compile C++20 natively via g++, and audit Rust &amp; Go systems security live.
          </p>
        </div>

        <div className="grid grid-cols-2 sm:inline-flex gap-1 p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0 w-full sm:w-auto">
          <button
            type="button"
            onClick={() => setStudioMode('remote')}
            className={`inline-flex items-center justify-center sm:justify-start gap-1.5 px-3 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              studioMode === 'remote'
                ? 'bg-[#09090B] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Remote Computers ({hosts.length || 8})</span>
          </button>
          <button
            type="button"
            onClick={() => setStudioMode('compiler')}
            className={`inline-flex items-center justify-center sm:justify-start gap-1.5 px-3 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              studioMode === 'compiler'
                ? 'bg-[#DC2626] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>C++20 · Rust · Go Lab</span>
          </button>
          <button
            type="button"
            onClick={() => setStudioMode('device-bridge')}
            className={`inline-flex items-center justify-center sm:justify-start gap-1.5 px-3 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              studioMode === 'device-bridge'
                ? 'bg-[#09090B] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Smartphone className="w-3.5 h-3.5" />
            <span>Device &amp; Hardware Bridge</span>
          </button>
          <button
            type="button"
            onClick={() => setStudioMode('network-recon')}
            className={`inline-flex items-center justify-center sm:justify-start gap-1.5 px-3 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              studioMode === 'network-recon'
                ? 'bg-[#DC2626] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Radar className="w-3.5 h-3.5" />
            <span>Network &amp; IP PoC</span>
          </button>
        </div>
      </div>

      {studioMode === 'network-recon' ? (
        <NetworkReconAndPocStudio
          onOpenRange={(targetHostId, initialCmd) => {
            setActiveHostId(targetHostId);
            setStudioMode('remote');
            if (initialCmd) setCmdInput(initialCmd);
          }}
          onOpenBridge={() => setStudioMode('device-bridge')}
        />
      ) : studioMode === 'device-bridge' ? (
        <DeviceBridgeStudio
          onLaunchLocalPairView={onLaunchLocalPairView}
          onPracticeHardwareRange={(targetHostId, initialCmd) => {
            setActiveHostId(targetHostId);
            setStudioMode('remote');
            if (initialCmd) {
              setCmdInput(initialCmd);
            }
            setLines((prev) => [
              ...prev,
              {
                id: `hw-${Date.now()}`,
                type: 'system',
                text: `Switched from Hardware Bus Studio -> ${targetHostId} for hardware/firmware attack & defense lab.`,
              },
            ]);
          }}
        />
      ) : studioMode === 'remote' ? (
        <div className="space-y-6">
          {/* Host Selector Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {loadingHosts && hosts.length === 0 ? (
              <div className="col-span-full p-6 bg-white border border-zinc-200 rounded-xl text-sm text-zinc-500">
                Connecting to native C++20 cyber-range targets...
              </div>
            ) : (
              hosts.map((host) => {
                const selected = host.id === activeHostId;
                const allDone = host.capturedFlags.length >= host.totalFlags && host.totalFlags > 0;
                return (
                  <button
                    key={host.id}
                    type="button"
                    onClick={() => {
                      setActiveHostId(host.id);
                      setLines((prev) => [
                        ...prev,
                        {
                          id: `sw-${Date.now()}`,
                          type: 'system',
                          text: `Switched SSH session -> ${host.user}@${host.hostname} (${host.ip}) [${host.osBanner}]`,
                        },
                      ]);
                    }}
                    className={`text-left p-4 rounded-xl border transition-colors duration-75 ${
                      selected
                        ? 'bg-[#09090B] border-[#09090B] text-white'
                        : 'bg-white border-zinc-200 text-[#09090B] hover:border-zinc-400'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-1.5">
                      <span className="inline-flex items-center gap-1.5 text-xs font-mono font-semibold text-[#DC2626]">
                        <Server className="w-3.5 h-3.5" />
                        <span>{host.ip}</span>
                      </span>
                      <span
                        className={`text-[11px] font-mono tabular-nums ${
                          allDone
                            ? selected
                              ? 'text-emerald-400'
                              : 'text-emerald-700'
                            : selected
                            ? 'text-zinc-300'
                            : 'text-zinc-500'
                        }`}
                      >
                        {host.capturedFlags.length}/{host.totalFlags} Flags
                      </span>
                    </div>
                    <p className="font-display text-sm font-bold leading-snug">{host.id}</p>
                    <p
                      className={`text-xs mt-1 line-clamp-2 ${
                        selected ? 'text-zinc-300' : 'text-zinc-600'
                      }`}
                    >
                      {host.role}
                    </p>
                  </button>
                );
              })
            )}
          </div>

          {/* Interactive Remote Terminal Window */}
          <div className="bg-white border border-zinc-200 rounded-xl overflow-hidden">
            {/* Terminal Top Control Bar */}
            <div className="bg-[#09090B] text-white px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800">
              <div className="space-y-0.5">
                <p className="text-xs font-mono text-zinc-200 font-semibold">
                  {activeHost
                    ? `${activeHost.user}@${activeHost.hostname} (${activeHost.ip}) · ${activeHost.osBanner}`
                    : `Connected to ${activeHostId}`}
                </p>
                <p className="text-[11px] font-mono text-zinc-400 tabular-nums">
                  CWD: {activeHost?.cwd || '/'} · Range Progress: {totalFlagsCaptured} /{' '}
                  {totalFlagsAvailable || 24} Flags
                  {lastEngineMs !== null ? ` · C++20 Kernel: ${lastEngineMs} ms` : ''}
                  {lastExecMs !== null ? ` · Round-Trip: ${lastExecMs} ms` : ''}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {HOST_GUIDES[activeHostId] && (
                  <button
                    type="button"
                    disabled={batchBusy || execBusy}
                    onClick={() => void runBatchPipeline(HOST_GUIDES[activeHostId].fastChainCommands)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold bg-[#DC2626] hover:bg-[#B91C1C] text-white rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap"
                  >
                    <Play className="w-3 h-3" />
                    <span>{batchBusy ? 'Running...' : 'Fast Recon Chain'}</span>
                  </button>
                )}
                <button
                  type="button"
                  disabled={batchBusy || execBusy}
                  onClick={() => void runBatchPipeline(['patch all', 'verify-defense'])}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold bg-emerald-700 hover:bg-emerald-600 text-white rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap"
                >
                  <ShieldCheck className="w-3 h-3" />
                  <span>Patch &amp; Verify Defense</span>
                </button>
                <button
                  type="button"
                  onClick={() => void runCommand('hint')}
                  className="px-3 py-1.5 text-xs font-medium bg-zinc-800 hover:bg-zinc-700 text-zinc-100 rounded-lg transition-colors whitespace-nowrap"
                >
                  Hint
                </button>
                <button
                  type="button"
                  onClick={() => void handleResetHost()}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium bg-zinc-800 hover:bg-[#DC2626] text-zinc-100 rounded-lg transition-colors whitespace-nowrap"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Reset</span>
                </button>
              </div>
            </div>

            {/* Tabbed Cyber Toolkit Command Deck */}
            <div className="bg-zinc-100 border-b border-zinc-200 px-4 py-2.5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex max-w-full overflow-x-auto p-0.5 bg-white border border-zinc-200 rounded-md">
                  {TOOLKIT_TABS.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setToolkitTab(t.id)}
                      className={`px-2.5 py-1 text-[11px] font-semibold rounded transition-colors whitespace-nowrap shrink-0 ${
                        toolkitTab === t.id
                          ? 'bg-[#09090B] text-white'
                          : 'text-zinc-600 hover:text-[#09090B]'
                      }`}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
                <span className="text-[11px] font-mono text-zinc-500">
                  Tab: Autocomplete · Chaining: cmd1 &amp;&amp; cmd2 · Mode: {terminalVerbosity}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {(TOOLKIT_TABS.find((t) => t.id === toolkitTab)?.commands || []).map((qcmd) => (
                  <button
                    key={qcmd}
                    type="button"
                    onClick={() => void runCommand(qcmd)}
                    className="px-2.5 py-1 text-[11px] font-mono bg-white border border-zinc-200 hover:border-[#09090B] text-[#09090B] rounded-md transition-colors whitespace-nowrap"
                  >
                    {qcmd}
                  </button>
                ))}
              </div>
            </div>

            {/* Terminal Output Stream */}
            <div
              ref={termScrollRef}
              aria-label="Remote terminal output"
              className="bg-[#09090B] text-zinc-100 p-5 font-mono text-xs leading-relaxed h-[360px] overflow-y-auto space-y-2"
            >
              {lines.map((line) => (
                <pre
                  key={line.id}
                  className={`whitespace-pre-wrap break-words ${
                    line.type === 'prompt'
                      ? 'text-white font-semibold'
                      : line.type === 'stderr'
                      ? 'text-red-400'
                      : line.type === 'system'
                      ? 'text-zinc-400'
                      : 'text-zinc-200'
                  }`}
                >
                  {line.text}
                </pre>
              ))}
            </div>

            {/* Command Input Bar with Tab Autocomplete */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runCommand(cmdInput);
              }}
              className="bg-[#09090B] border-t border-zinc-800 px-4 py-3 flex items-center gap-2"
            >
              <label htmlFor="remote-terminal-input" className="font-mono text-xs text-[#DC2626] font-bold shrink-0">
                {activeHost ? `${activeHost.user}@${activeHost.id}$` : 'operator$'}
              </label>
              <input
                id="remote-terminal-input"
                type="text"
                value={cmdInput}
                onChange={(e) => setCmdInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Tab') {
                    e.preventDefault();
                    const q = cmdInput.trim().toLowerCase();
                    if (!q) return;
                    const match = AUTOCOMPLETE_COMMANDS.find((c) => c.toLowerCase().startsWith(q));
                    if (match) setCmdInput(match);
                  } else if (e.key === 'ArrowUp' && history.length > 0) {
                    e.preventDefault();
                    const nextIdx = Math.min(historyIdx + 1, history.length - 1);
                    setHistoryIdx(nextIdx);
                    setCmdInput(history[nextIdx]);
                  } else if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    if (historyIdx <= 0) {
                      setHistoryIdx(-1);
                      setCmdInput('');
                    } else {
                      const nextIdx = historyIdx - 1;
                      setHistoryIdx(nextIdx);
                      setCmdInput(history[nextIdx]);
                    }
                  }
                }}
                placeholder="Enter command (Tab completes · e.g. linpeas && mitre-map, ebpf-trace, submit RLA{...})"
                className="flex-1 bg-transparent text-xs font-mono text-white placeholder:text-zinc-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={execBusy || !cmdInput.trim()}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-md disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                <Play className="w-3 h-3" />
                <span>{execBusy ? 'Running...' : 'Execute'}</span>
              </button>
            </form>

            {/* Captured Flags Strip */}
            {activeHost && activeHost.capturedFlags.length > 0 && (
              <div className="px-5 py-3 bg-emerald-50 border-t border-emerald-200 flex flex-wrap items-center gap-3 text-xs text-emerald-950">
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <Flag className="w-3.5 h-3.5 text-emerald-700" />
                  <span>Captured Flags on {activeHost.id}:</span>
                </span>
                {activeHost.capturedFlags.map((flag) => (
                  <span key={flag} className="font-mono text-[11px] font-semibold">
                    {flag}
                  </span>
                ))}
              </div>
            )}
            {/* Guided Attack-vs-Defense Practice Brief for Active Host */}
            {HOST_GUIDES[activeHostId] && (
              <div className="px-5 py-4 bg-[#FAFAFA] border-t border-zinc-200 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="space-y-1">
                  <p className="font-mono font-bold text-[#DC2626]">
                    CONTAINED OFFENSIVE AUDIT OBJECTIVE ({activeHostId})
                  </p>
                  <p className="text-zinc-700 leading-relaxed">
                    {HOST_GUIDES[activeHostId].attackFocus}
                  </p>
                </div>
                <div className="space-y-1">
                  <p className="font-mono font-bold text-emerald-700">
                    DEFENSIVE HARDENING REMEDIATION
                  </p>
                  <p className="text-zinc-700 leading-relaxed">
                    {HOST_GUIDES[activeHostId].defenseFocus}
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>
      ) : (
        /* NATIVE C++20 COMPILER, RUST & GO SYSTEMS SECURITY WORKBENCH */
        <div className="bg-white border border-zinc-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-zinc-200 flex flex-wrap items-center justify-between gap-4">
            <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
              <button
                type="button"
                onClick={() => setLangTab('cpp')}
                className={`px-3.5 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  langTab === 'cpp'
                    ? 'bg-[#09090B] text-white'
                    : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                Native C++20 Compiler (g++)
              </button>
              <button
                type="button"
                onClick={() => setLangTab('rust')}
                className={`px-3.5 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  langTab === 'rust'
                    ? 'bg-[#DC2626] text-white'
                    : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                Rust Memory-Safety Auditor
              </button>
              <button
                type="button"
                onClick={() => setLangTab('go')}
                className={`px-3.5 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  langTab === 'go'
                    ? 'bg-[#09090B] text-white'
                    : 'text-zinc-700 hover:text-[#09090B]'
                }`}
              >
                Go Concurrency &amp; TLS Auditor
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {langTab === 'cpp'
                ? CPP_PRESETS.map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setCppCode(p.code);
                        setCppStdin(p.stdin);
                        setCppResult(null);
                      }}
                      className="px-3 py-1.5 text-xs font-medium bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg transition-colors whitespace-nowrap"
                    >
                      {p.label}
                    </button>
                  ))
                : langTab === 'rust'
                ? RUST_PRESETS.map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setRustCode(p.code);
                        setRustResult(null);
                      }}
                      className="px-3 py-1.5 text-xs font-medium bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg transition-colors whitespace-nowrap"
                    >
                      {p.label}
                    </button>
                  ))
                : GO_PRESETS.map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setGoCode(p.code);
                        setGoResult(null);
                      }}
                      className="px-3 py-1.5 text-xs font-medium bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg transition-colors whitespace-nowrap"
                    >
                      {p.label}
                    </button>
                  ))}
            </div>
          </div>

          {langTab === 'cpp' ? (
            <div className="p-6 grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="cpp-editor" className="block text-xs font-semibold text-[#09090B]">
                    C++20 Source Code (Native g++ -std=c++20)
                  </label>
                  <label className="inline-flex items-center gap-2 text-xs font-mono text-zinc-700 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={cppSanitizers}
                      onChange={(e) => setCppSanitizers(e.target.checked)}
                      className="rounded border-zinc-300 accent-[#DC2626]"
                    />
                    <span>-fsanitize=address,undefined</span>
                  </label>
                </div>
                <textarea
                  id="cpp-editor"
                  rows={14}
                  value={cppCode}
                  onChange={(e) => setCppCode(e.target.value)}
                  className="w-full p-3.5 text-xs font-mono bg-[#09090B] text-zinc-100 rounded-lg border border-zinc-800 focus:outline-none"
                />
                <div className="flex flex-col sm:flex-row sm:items-center gap-3">
                  <div className="flex-1">
                    <label htmlFor="cpp-stdin" className="sr-only">
                      Program stdin
                    </label>
                    <input
                      id="cpp-stdin"
                      type="text"
                      value={cppStdin}
                      onChange={(e) => setCppStdin(e.target.value)}
                      placeholder="Optional stdin (e.g., 12 4)"
                      className="w-full px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={cppBusy}
                    onClick={() => void handleCompileCpp()}
                    className="inline-flex items-center justify-center gap-1.5 px-5 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>{cppBusy ? 'Compiling C++20...' : 'Compile & Run C++20'}</span>
                  </button>
                </div>
              </div>

              <div className="space-y-3">
                <span className="block text-xs font-semibold text-[#09090B]">
                  Native Compiler &amp; Runtime Output
                </span>
                <div className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs min-h-[300px] space-y-3 border border-zinc-800">
                  {cppResult ? (
                    <>
                      <div className="flex items-center justify-between border-b border-zinc-800 pb-2">
                        <span
                          className={`inline-flex items-center gap-1.5 font-semibold ${
                            cppResult.compiled && cppResult.exitCode === 0
                              ? 'text-emerald-400'
                              : 'text-red-400'
                          }`}
                        >
                          {cppResult.compiled && cppResult.exitCode === 0 ? (
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          ) : (
                            <ShieldAlert className="w-3.5 h-3.5" />
                          )}
                          <span>
                            {cppResult.compiled
                              ? `Compiled · Exit ${cppResult.exitCode}`
                              : 'Compilation / Sandbox Gate Failed'}
                          </span>
                        </span>
                        {typeof cppResult.durationMs === 'number' && (
                          <span className="text-zinc-400 tabular-nums">{cppResult.durationMs} ms</span>
                        )}
                      </div>
                      {cppResult.stdout && (
                        <pre className="whitespace-pre-wrap text-emerald-300">{cppResult.stdout}</pre>
                      )}
                      {cppResult.stderr && (
                        <pre className="whitespace-pre-wrap text-red-400">{cppResult.stderr}</pre>
                      )}
                    </>
                  ) : (
                    <p className="text-zinc-400">
                      Click "Compile &amp; Run C++20" to compile with g++ -std=c++20 -O2 inside a restricted sandbox and inspect binary stdout.
                    </p>
                  )}
                </div>
              </div>
            </div>
          ) : langTab === 'rust' ? (
            <div className="p-6 grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="space-y-3">
                <label htmlFor="rust-editor" className="block text-xs font-semibold text-[#09090B]">
                  Rust Crate Source (Static Memory-Safety, Unsafe FFI &amp; Panic Auditor)
                </label>
                <textarea
                  id="rust-editor"
                  rows={14}
                  value={rustCode}
                  onChange={(e) => setRustCode(e.target.value)}
                  className="w-full p-3.5 text-xs font-mono bg-[#09090B] text-zinc-100 rounded-lg border border-zinc-800 focus:outline-none"
                />
                <div className="flex items-center justify-between gap-3">
                  <span className="text-xs text-zinc-500">
                    Audits unsafe blocks, raw pointers, transmute, unwrap panics, and checked slice bounds.
                  </span>
                  <button
                    type="button"
                    disabled={rustBusy}
                    onClick={() => void handleAuditRust()}
                    className="inline-flex items-center gap-1.5 px-5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>{rustBusy ? 'Auditing...' : 'Run Rust Safety Audit'}</span>
                  </button>
                </div>
              </div>

              <div className="space-y-3">
                <span className="block text-xs font-semibold text-[#09090B]">
                  Rust Borrow &amp; Memory Safety Report
                </span>
                {rustResult ? (
                  <div className="space-y-3">
                    <div
                      className={`p-4 rounded-lg border text-xs flex items-center justify-between ${
                        rustResult.compiledClean
                          ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                          : 'bg-red-50 border-red-200 text-red-950'
                      }`}
                    >
                      <span className="font-semibold">{rustResult.borrowSummary}</span>
                      <span className="font-mono font-bold tabular-nums shrink-0">
                        Safety: {rustResult.safetyScore}/100
                      </span>
                    </div>

                    <div className="space-y-2 max-h-[160px] overflow-y-auto">
                      {rustResult.findings.map((f, idx) => (
                        <div
                          key={idx}
                          className="p-3 rounded-lg border border-zinc-200 bg-[#FAFAFA] text-xs space-y-0.5"
                        >
                          <div className="flex items-center justify-between font-mono text-[11px]">
                            <span
                              className={
                                f.severity === 'HIGH'
                                  ? 'text-[#DC2626] font-bold'
                                  : f.severity === 'MEDIUM'
                                  ? 'text-amber-700 font-bold'
                                  : 'text-emerald-700 font-bold'
                              }
                            >
                              {f.severity} · {f.rule}
                            </span>
                            <span className="text-zinc-500">Line {f.line}</span>
                          </div>
                          <p className="text-zinc-700">{f.message}</p>
                        </div>
                      ))}
                    </div>

                    <pre className="p-3.5 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs whitespace-pre-wrap">
                      {rustResult.simulatedOutput}
                    </pre>
                  </div>
                ) : (
                  <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200 text-xs text-zinc-600 min-h-[300px]">
                    Click "Run Rust Safety Audit" to check Rust code for unsafe blocks, raw pointer FFI issues, panic paths, and slice safety, or toggle presets above.
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="p-6 grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="space-y-3">
                <label htmlFor="go-editor" className="block text-xs font-semibold text-[#09090B]">
                  Go Package Source (TLS 1.3, Command Injection, SQLi &amp; Slowloris Timeout Auditor)
                </label>
                <textarea
                  id="go-editor"
                  rows={14}
                  value={goCode}
                  onChange={(e) => setGoCode(e.target.value)}
                  className="w-full p-3.5 text-xs font-mono bg-[#09090B] text-zinc-100 rounded-lg border border-zinc-800 focus:outline-none"
                />
                <div className="flex items-center justify-between gap-3">
                  <span className="text-xs text-zinc-500">
                    Audits shell exec.Command injection, InsecureSkipVerify, SQL concat, math/rand, and HTTP timeouts.
                  </span>
                  <button
                    type="button"
                    disabled={goBusy}
                    onClick={() => void handleAuditGo()}
                    className="inline-flex items-center gap-1.5 px-5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>{goBusy ? 'Auditing Go...' : 'Run Go Security Audit'}</span>
                  </button>
                </div>
              </div>

              <div className="space-y-3">
                <span className="block text-xs font-semibold text-[#09090B]">
                  Go Concurrency &amp; Cryptography Audit Report
                </span>
                {goResult ? (
                  <div className="space-y-3">
                    <div
                      className={`p-4 rounded-lg border text-xs flex items-center justify-between ${
                        goResult.compiledClean
                          ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                          : 'bg-red-50 border-red-200 text-red-950'
                      }`}
                    >
                      <span className="font-semibold">{goResult.concurrencySummary}</span>
                      <span className="font-mono font-bold tabular-nums shrink-0">
                        Safety: {goResult.safetyScore}/100
                      </span>
                    </div>

                    <div className="space-y-2 max-h-[160px] overflow-y-auto">
                      {goResult.findings.map((f, idx) => (
                        <div
                          key={idx}
                          className="p-3 rounded-lg border border-zinc-200 bg-[#FAFAFA] text-xs space-y-0.5"
                        >
                          <div className="flex items-center justify-between font-mono text-[11px]">
                            <span
                              className={
                                f.severity === 'HIGH'
                                  ? 'text-[#DC2626] font-bold'
                                  : f.severity === 'MEDIUM'
                                  ? 'text-amber-700 font-bold'
                                  : 'text-emerald-700 font-bold'
                              }
                            >
                              {f.severity} · {f.rule}
                            </span>
                            <span className="text-zinc-500">Line {f.line}</span>
                          </div>
                          <p className="text-zinc-700">{f.message}</p>
                        </div>
                      ))}
                    </div>

                    <pre className="p-3.5 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs whitespace-pre-wrap">
                      {goResult.simulatedOutput}
                    </pre>
                  </div>
                ) : (
                  <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200 text-xs text-zinc-600 min-h-[300px]">
                    Click "Run Go Security Audit" to inspect Go service code for TLS verification gaps, shell/SQL injection sinks, CSPRNG usage, and Slowloris HTTP server timeouts.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
