import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Cloud,
  LogIn,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trophy,
  Zap,
} from 'lucide-react';
import {
  AvatarPreset,
  CompetitionEntry,
  LearningProgressState,
  UserProfileData,
} from '../types/curriculum';
import { subscribeCompetitionLeaderboard } from '../firebase/client';

interface CompetitionsViewProps {
  profile: UserProfileData;
  progress: LearningProgressState;
  earnedCertsCount: number;
  remoteFlagsCount: number;
  userSignedIn: boolean;
  authReady: boolean;
  onSignIn: () => void;
  onSyncLeaderboard?: () => Promise<void> | void;
  onSolveChallenge: (challengeId: string, points: number, isWin?: boolean) => void;
  onOpenAssessments: () => void;
  onOpenRange: () => void;
  onOpenProfile: () => void;
}

interface CtfChallenge {
  id: string;
  code: string;
  category: string;
  filterGroup: 'Web & AppSec' | 'Cloud & eBPF' | 'Crypto & AD' | 'Malware & Rust';
  difficulty: 'Intermediate' | 'Advanced' | 'Expert';
  points: number;
  title: string;
  briefing: string;
  artifact: string;
  questionPrompt: string;
  acceptedAnswers: string[];
  hint: string;
}

const SEASON_CHALLENGES: CtfChallenge[] = [
  {
    id: 'ctf-defacement-hash',
    code: 'DEF-01',
    category: 'Web Defacement Forensics',
    filterGroup: 'Web & AppSec',
    difficulty: 'Intermediate',
    points: 150,
    title: 'Detect Tampered Asset Origin IP in Edge Access Logs',
    briefing:
      'An edge financial portal suffered an unauthorized banner modification. Inspect the Nginx upstream trace below and identify the internal host IP that pushed the unauthorized PUT /assets/hero.js update.',
    artifact: `2026-04-12T08:14:02Z POST /api/login 200 src=198.51.100.44
2026-04-12T08:14:19Z PUT /assets/hero.js 201 src=10.10.64.99 sha256=e99a18c428cb38d5f260853678922e03
2026-04-12T08:14:21Z GET /index.html 200 src=203.0.113.12 hash_mismatch=true`,
    questionPrompt: 'Enter the exact source IPv4 address that modified /assets/hero.js:',
    acceptedAnswers: ['10.10.64.99'],
    hint: 'Look at the PUT /assets/hero.js log line and extract the src= IPv4 value.',
  },
  {
    id: 'ctf-xor-beacon',
    code: 'BIN-02',
    category: 'Malware & XOR Triage',
    filterGroup: 'Malware & Rust',
    difficulty: 'Intermediate',
    points: 175,
    title: 'Decode Single-Byte XOR C2 Command String',
    briefing:
      'A static analyzer extracted a 4-byte XOR-obfuscated ASCII command token with key 0x55: bytes [0x20, 0x26, 0x30, 0x27]. Decode the 4-character lowercase ASCII command.',
    artifact: `cipher_bytes = [0x20, 0x26, 0x30, 0x27]
xor_key      = 0x55
// Hint: 0x20 ^ 0x55 = 0x75 ('u'), 0x26 ^ 0x55 = 0x73 ('s')`,
    questionPrompt: 'Enter the decoded 4-letter lowercase ASCII word:',
    acceptedAnswers: ['user'],
    hint: '0x30 ^ 0x55 = 0x65 (e), and 0x27 ^ 0x55 = 0x72 (r).',
  },
  {
    id: 'ctf-kerberos-etype',
    code: 'AD-03',
    category: 'Active Directory & IAM',
    filterGroup: 'Crypto & AD',
    difficulty: 'Advanced',
    points: 200,
    title: 'Identify Downgraded Kerberos TGS Encryption Type',
    briefing:
      'Windows Event ID 4769 captured a Kerberoasting sweep targeting svc_sql_prod. Identify the weak legacy Ticket Encryption Type hex code indicating RC4-HMAC downgrade.',
    artifact: `EventID: 4769 | ServiceName: svc_sql_prod
TicketOptions: 0x40810000
TicketEncryptionType: 0x17
ClientAddress: ::ffff:10.10.55.41`,
    questionPrompt: 'Enter the hex TicketEncryptionType code for RC4-HMAC:',
    acceptedAnswers: ['0x17', '17', '23'],
    hint: 'AES256 is 0x12, while RC4-HMAC is represented by 0x17.',
  },
  {
    id: 'ctf-jwt-confusion',
    code: 'APP-04',
    category: 'Application Security',
    filterGroup: 'Web & AppSec',
    difficulty: 'Advanced',
    points: 220,
    title: 'Spot Unpinned JWT Verification Algorithm Flaw',
    briefing:
      'Inspect the vulnerable Node.js verification check below and provide the exact header algorithm value that bypasses signature verification when strict algorithm pinning is absent.',
    artifact: `// Vulnerable middleware
const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
if (header.alg === 'none') {
  return decodePayload(parts[1]); // Bypass!
}`,
    questionPrompt: 'Enter the JWT header algorithm string that bypasses verification:',
    acceptedAnswers: ['none'],
    hint: 'Check the conditional checking header.alg in the snippet.',
  },
  {
    id: 'ctf-ebpf-sigkill',
    code: 'K8S-05',
    category: 'Cloud & eBPF Containment',
    filterGroup: 'Cloud & eBPF',
    difficulty: 'Advanced',
    points: 240,
    title: 'Extract Privileged Syscall Terminated by Tetragon',
    briefing:
      'A Cilium Tetragon TracingPolicy stopped an attempted container escape inside k8s-worker-03. Which Linux capability or syscall was blocked by the policy?',
    artifact: `{"process_kprobe":{"process":{"pod":{"name":"rogue-runner-7d"}},"function_name":"sys_ptrace","action":"SIGKILL"}}`,
    questionPrompt: 'Enter the blocked function_name from the Tetragon telemetry JSON:',
    acceptedAnswers: ['sys_ptrace', 'ptrace'],
    hint: 'Read the "function_name" key inside the JSON log line.',
  },
  {
    id: 'ctf-pqc-kem',
    code: 'CRY-06',
    category: 'Post-Quantum Cryptography',
    filterGroup: 'Crypto & AD',
    difficulty: 'Expert',
    points: 260,
    title: 'Select NIST FIPS 203 Standardized Key Encapsulation Algorithm',
    briefing:
      'Before migrating TLS edge gateways away from ECDHE-only handshakes, specify the canonical NIST FIPS 203 algorithm name (previously Kyber).',
    artifact: `NIST PQC Standard Roster:
- FIPS 203 : Key Encapsulation Mechanism (Lattice-based)
- FIPS 204 : ML-DSA (Dilithium)
- FIPS 205 : SLH-DSA (SPHINCS+)`,
    questionPrompt: 'Enter the official NIST FIPS 203 algorithm name (e.g., ML-KEM):',
    acceptedAnswers: ['ml-kem', 'ml-kem-768', 'ml-kem-1024', 'mlkem'],
    hint: 'It pairs with ML-DSA (FIPS 204) and stands for Module-Lattice Key Encapsulation Mechanism.',
  },
  {
    id: 'ctf-edr-byovd',
    code: 'EDR-07',
    category: 'Purple-Team Endpoint Defense',
    filterGroup: 'Cloud & eBPF',
    difficulty: 'Expert',
    points: 280,
    title: 'Identify Kernel Driver Code Integrity Mitigation',
    briefing:
      'An unauthorized signed kernel driver was dropped onto edr-win-07 to blind ETW-Ti callbacks. Identify the Windows Defender Application Control mitigation feature acronym (4 letters) enforcing kernel driver blocklists.',
    artifact: `Endpoint Audit: edr-win-07
Mitigation: Hypervisor-Protected Code Integrity (HVCI)
Driver Blocked: RTCore64.sys -> CVE-2019-16098`,
    questionPrompt: 'Enter the 4-letter acronym for Hypervisor-Protected Code Integrity:',
    acceptedAnswers: ['hvci'],
    hint: 'Look inside the parentheses on the Mitigation line.',
  },
  {
    id: 'ctf-rust-unsafe',
    code: 'SYS-08',
    category: 'Systems & Memory Safety',
    filterGroup: 'Malware & Rust',
    difficulty: 'Intermediate',
    points: 190,
    title: 'Enforce Crate-Level Safe Rust Attribute',
    briefing:
      'Supply the exact Rust crate attribute pragma that rejects all unsafe blocks at compile time.',
    artifact: `// Add crate-level safety guarantee on line 1
pub fn parse_header(buf: &[u8]) -> Option<u16> {
  Some(u16::from_be_bytes(buf.get(0..2)?.try_into().ok()?))
}`,
    questionPrompt: 'Enter the Rust attribute directive (e.g., #![forbid(unsafe_code)]):',
    acceptedAnswers: ['#! [forbid(unsafe_code)]', '#![forbid(unsafe_code)]', 'forbid(unsafe_code)'],
    hint: 'Combine #![forbid(...)] with unsafe_code.',
  },
];

interface BlitzQuestion {
  id: string;
  prompt: string;
  options: string[];
  correctIndex: number;
}

const BLITZ_ROUND_QUESTIONS: BlitzQuestion[] = [
  {
    id: 'bz-1',
    prompt: 'Which HTTP/2 anomaly enables reverse-proxy request smuggling into backend payment APIs?',
    options: [
      'Conflicting Content-Length vs Transfer-Encoding / H2.TE header translation',
      'Strict TLS 1.3 ALPN h2 negotiation with OCSP stapling',
      'HTTP Strict-Transport-Security max-age=31536000',
      'Using SameSite=Strict on session cookies',
    ],
    correctIndex: 0,
  },
  {
    id: 'bz-2',
    prompt: 'Which eBPF subsystem enforces synchronous syscall termination (SIGKILL) on anomalous pod execve?',
    options: ['XDP Ingress Queue', 'LSM / Tetragon TracingPolicy', 'iptables NAT POSTROUTING', 'systemd-resolved'],
    correctIndex: 1,
  },
  {
    id: 'bz-3',
    prompt: 'Which AEAD cipher mode provides both confidentiality and 128-bit GHASH integrity verification?',
    options: ['AES-256-ECB', 'DES-CBC', 'AES-256-GCM', 'RC4-MD5'],
    correctIndex: 2,
  },
  {
    id: 'bz-4',
    prompt: 'In Active Directory, what attack requests TGS tickets for SPNs to crack weak RC4 hashes offline?',
    options: ['ARP Spoofing', 'Kerberoasting', 'DNS Zone Transfer', 'BGP Hijacking'],
    correctIndex: 1,
  },
  {
    id: 'bz-5',
    prompt: 'Which defense eliminates SQL injection AST manipulation cleanly inside PostgreSQL queries?',
    options: [
      'Client-side Base64 encoding before concatenation',
      'Parameterized prepared statements ($1)',
      'Blacklist stripping single quotes with regex',
      'Hiding table names inside comments',
    ],
    correctIndex: 1,
  },
];

const BENCHMARK_OPERATORS: CompetitionEntry[] = [
  {
    uid: 'bench-1',
    handle: 'k_takashi',
    title: 'Principal Threat Researcher',
    avatarPreset: 'obsidian-node',
    score: 2650,
    flagsCaptured: 24,
    challengesSolved: 8,
    certsEarned: 12,
    winsCount: 9,
    updatedAt: '2026-04-12T00:00:00Z',
  },
  {
    uid: 'bench-2',
    handle: 'm_elena',
    title: 'Cloud eBPF Architect',
    avatarPreset: 'cipher-grid',
    score: 2140,
    flagsCaptured: 19,
    challengesSolved: 7,
    certsEarned: 9,
    winsCount: 6,
    updatedAt: '2026-04-12T00:00:00Z',
  },
  {
    uid: 'bench-3',
    handle: 'd_okafor',
    title: 'DFIR Incident Lead',
    avatarPreset: 'kernel-hex',
    score: 1620,
    flagsCaptured: 15,
    challengesSolved: 6,
    certsEarned: 6,
    winsCount: 4,
    updatedAt: '2026-04-12T00:00:00Z',
  },
  {
    uid: 'bench-4',
    handle: 'r_lindqvist',
    title: 'AppSec & Cryptography Engineer',
    avatarPreset: 'crimson-shield',
    score: 980,
    flagsCaptured: 9,
    challengesSolved: 4,
    certsEarned: 3,
    winsCount: 2,
    updatedAt: '2026-04-12T00:00:00Z',
  },
];

export const AvatarGlyph: React.FC<{ preset: AvatarPreset; className?: string }> = ({
  preset,
  className = 'w-8 h-8',
}) => {
  const bg =
    preset === 'crimson-shield'
      ? 'bg-[#DC2626] text-white'
      : preset === 'obsidian-node'
      ? 'bg-[#09090B] text-white'
      : preset === 'cipher-grid'
      ? 'bg-zinc-800 text-emerald-400'
      : 'bg-zinc-900 text-amber-400';
  const label =
    preset === 'crimson-shield'
      ? 'RS'
      : preset === 'obsidian-node'
      ? 'ON'
      : preset === 'cipher-grid'
      ? 'CG'
      : '0x';
  return (
    <span
      className={`inline-flex items-center justify-center rounded-lg font-mono text-xs font-bold shrink-0 ${bg} ${className}`}
      aria-hidden="true"
    >
      {label}
    </span>
  );
};

export const CompetitionsView: React.FC<CompetitionsViewProps> = ({
  profile,
  progress,
  earnedCertsCount,
  remoteFlagsCount,
  userSignedIn,
  authReady,
  onSignIn,
  onSyncLeaderboard,
  onSolveChallenge,
  onOpenAssessments,
  onOpenRange,
  onOpenProfile,
}) => {
  const [tab, setTab] = useState<'challenges' | 'blitz' | 'leaderboard'>('leaderboard');
  const [ctfFilter, setCtfFilter] = useState<'All' | CtfChallenge['filterGroup']>('All');
  const [ctfSearch, setCtfSearch] = useState('');
  const [challengeInputs, setChallengeInputs] = useState<Record<string, string>>({});
  const [challengeFeedback, setChallengeFeedback] = useState<Record<string, { ok: boolean; msg: string }>>({});
  const [shownHints, setShownHints] = useState<Record<string, boolean>>({});

  // Rapid-Fire 3-Minute Blitz State
  const [blitzActive, setBlitzActive] = useState(false);
  const [blitzRemainingSec, setBlitzRemainingSec] = useState(180);
  const [blitzAnswers, setBlitzAnswers] = useState<Record<string, number>>({});
  const [blitzResult, setBlitzResult] = useState<{ score: number; total: number; won: boolean } | null>(null);

  // Live Firestore + Multi-Session Arena Server Leaderboard State
  const [cloudEntries, setCloudEntries] = useState<CompetitionEntry[]>([]);
  const [serverEntries, setServerEntries] = useState<CompetitionEntry[]>([]);
  const [firestoreLiveOk, setFirestoreLiveOk] = useState<boolean>(false);
  const [firestoreRetryCount, setFirestoreRetryCount] = useState<number>(0);
  const [cloudPermissionFallback, setCloudPermissionFallback] = useState<boolean>(false);
  const [syncBusy, setSyncBusy] = useState<boolean>(false);
  const [syncBannerMsg, setSyncBannerMsg] = useState<string | null>(null);
  const [boardSearch, setBoardSearch] = useState<string>('');
  const [boardScope, setBoardScope] = useState<'all' | 'live'>('all');

  const solvedCount = useMemo(
    () => (progress.solvedChallenges || []).length,
    [progress.solvedChallenges]
  );
  const solvedSet = useMemo(
    () => new Set(progress.solvedChallenges || []),
    [progress.solvedChallenges]
  );
  const totalFlags = Math.max(remoteFlagsCount, (progress.capturedFlags || []).length);
  const userScore =
    (progress.competitionPoints || 0) +
    progress.completedLabs.length * 100 +
    earnedCertsCount * 150 +
    totalFlags * 50;

  const fetchServerLeaderboard = useCallback(async () => {
    try {
      const res = await fetch('/api/competitions/leaderboard');
      if (!res.ok) return;
      const data = (await res.json()) as { entries?: CompetitionEntry[] };
      if (Array.isArray(data.entries)) {
        setServerEntries(data.entries);
      }
    } catch {
      // Ignore network errors cleanly
    }
  }, []);

  const pushServerScore = useCallback(async () => {
    if (!profile.preferences.publicLeaderboard) return;
    try {
      const res = await fetch('/api/competitions/leaderboard', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          uid: profile.uid || 'local-operator',
          handle: profile.handle || 'operator',
          title: profile.title || 'Security Engineer',
          avatarPreset: profile.avatarPreset,
          score: userScore,
          flagsCaptured: totalFlags,
          challengesSolved: solvedCount,
          certsEarned: earnedCertsCount,
          winsCount: progress.winsCount || 0,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { entries?: CompetitionEntry[] };
        if (Array.isArray(data.entries)) {
          setServerEntries(data.entries);
        }
      }
    } catch {
      // Ignore transient network errors
    }
  }, [
    earnedCertsCount,
    profile.avatarPreset,
    profile.handle,
    profile.preferences.publicLeaderboard,
    profile.title,
    profile.uid,
    progress.winsCount,
    solvedCount,
    totalFlags,
    userScore,
  ]);

  // Fetch multi-session Express server standings on mount & sync current score
  useEffect(() => {
    void fetchServerLeaderboard();
    void pushServerScore();
  }, [fetchServerLeaderboard, pushServerScore]);

  // Attach Firestore real-time listener ONLY when Auth is ready & user is signed in
  useEffect(() => {
    if (!authReady || !userSignedIn) {
      setCloudEntries([]);
      setFirestoreLiveOk(false);
      setCloudPermissionFallback(false);
      return;
    }

    const unsubscribe = subscribeCompetitionLeaderboard(
      (entries) => {
        setCloudEntries(entries);
        setFirestoreLiveOk(true);
        setCloudPermissionFallback(false);
      },
      () => {
        setFirestoreLiveOk(false);
        setCloudPermissionFallback(true);
      }
    );
    return () => unsubscribe();
  }, [authReady, userSignedIn, firestoreRetryCount]);

  useEffect(() => {
    if (!blitzActive) return;
    const id = window.setInterval(() => {
      setBlitzRemainingSec((prev) => {
        if (prev <= 1) {
          setBlitzActive(false);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [blitzActive]);

  const handleManualSync = async () => {
    setSyncBusy(true);
    setSyncBannerMsg(null);
    try {
      await pushServerScore();
      if (userSignedIn && onSyncLeaderboard) {
        await onSyncLeaderboard();
        setFirestoreRetryCount((c) => c + 1);
      }
      setSyncBannerMsg(
        userSignedIn && firestoreLiveOk
          ? 'Score published to Firestore & Season Arena live standings.'
          : 'Score synchronized to live Season 1 Arena standings.'
      );
    } finally {
      setSyncBusy(false);
    }
  };

  const leaderboardRows = useMemo(() => {
    const selfUid = profile.uid || 'local-operator';
    const selfEntry: CompetitionEntry = {
      uid: selfUid,
      handle: profile.handle || 'operator',
      title: profile.title || 'Security Engineer',
      avatarPreset: profile.avatarPreset,
      score: userScore,
      flagsCaptured: totalFlags,
      challengesSolved: solvedSet.size,
      certsEarned: earnedCertsCount,
      winsCount: progress.winsCount || 0,
      updatedAt: new Date().toISOString(),
    };

    const byUid = new Map<string, CompetitionEntry & { source: 'cloud' | 'arena' | 'benchmark' | 'self' }>();
    if (boardScope === 'all') {
      for (const row of BENCHMARK_OPERATORS) {
        byUid.set(row.uid, { ...row, source: 'benchmark' });
      }
    }
    for (const row of serverEntries) {
      byUid.set(row.uid, { ...row, source: 'arena' });
    }
    for (const row of cloudEntries) {
      byUid.set(row.uid, { ...row, source: 'cloud' });
    }
    if (profile.preferences.publicLeaderboard) {
      byUid.set(selfUid, { ...selfEntry, source: firestoreLiveOk ? 'cloud' : 'self' });
    }

    const q = boardSearch.trim().toLowerCase();
    return Array.from(byUid.values())
      .filter((r) => !q || r.handle.toLowerCase().includes(q) || r.title.toLowerCase().includes(q))
      .sort((a, b) => b.score - a.score);
  }, [
    boardScope,
    boardSearch,
    cloudEntries,
    earnedCertsCount,
    firestoreLiveOk,
    profile.avatarPreset,
    profile.handle,
    profile.preferences.publicLeaderboard,
    profile.title,
    profile.uid,
    progress.winsCount,
    serverEntries,
    solvedSet.size,
    totalFlags,
    userScore,
  ]);

  const topThree = leaderboardRows.slice(0, 3);
  const userRankIndex = leaderboardRows.findIndex(
    (r) => r.uid === (profile.uid || 'local-operator')
  );

  const filteredChallenges = useMemo(() => {
    const q = ctfSearch.trim().toLowerCase();
    return SEASON_CHALLENGES.filter((ch) => {
      if (ctfFilter !== 'All' && ch.filterGroup !== ctfFilter) return false;
      if (!q) return true;
      return (
        ch.title.toLowerCase().includes(q) ||
        ch.code.toLowerCase().includes(q) ||
        ch.category.toLowerCase().includes(q)
      );
    });
  }, [ctfFilter, ctfSearch]);

  const handleSubmitChallenge = (ch: CtfChallenge) => {
    const raw = (challengeInputs[ch.id] || '').trim().toLowerCase();
    if (!raw) return;
    const ok = ch.acceptedAnswers.some((ans) => ans.toLowerCase() === raw);
    if (ok) {
      if (!solvedSet.has(ch.id)) {
        onSolveChallenge(ch.id, ch.points, false);
      }
      setChallengeFeedback((prev) => ({
        ...prev,
        [ch.id]: {
          ok: true,
          msg: `VERIFIED PASS: +${ch.points} pts awarded for ${ch.code}!`,
        },
      }));
    } else {
      setChallengeFeedback((prev) => ({
        ...prev,
        [ch.id]: {
          ok: false,
          msg: 'Incorrect artifact value. Review the log/source snippet or reveal the tactical hint.',
        },
      }));
    }
  };

  const handleSubmitBlitz = () => {
    setBlitzActive(false);
    const correct = BLITZ_ROUND_QUESTIONS.filter(
      (q) => blitzAnswers[q.id] === q.correctIndex
    ).length;
    const won = correct >= 4;
    setBlitzResult({ score: correct, total: BLITZ_ROUND_QUESTIONS.length, won });
    if (won && !solvedSet.has('blitz-season-1')) {
      onSolveChallenge('blitz-season-1', 350, true);
    } else if (won) {
      onSolveChallenge(`blitz-run-${Date.now()}`, 50, true);
    }
  };

  const formatClock = (s: number) =>
    `${Math.floor(s / 60)
      .toString()
      .padStart(2, '0')}:${(s % 60).toString().padStart(2, '0')}`;

  return (
    <div className="py-8 space-y-6">
      {/* Arena Header */}
      <div className="border-b border-zinc-200 pb-6 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1.5">
            SEASON 1 LIVE ARENA · OFFENSIVE &amp; DEFENSIVE COMPETITIONS
          </p>
          <h1 className="font-display text-3xl font-bold text-[#09090B] tracking-tight">
            Online Security Competitions &amp; Standings
          </h1>
          <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
            Solve incident forensics, eBPF policy, malware decoding, and post-quantum cryptography challenges, run timed Blitz Rounds, and climb Season 1 standings.
          </p>
        </div>

        <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0 self-start lg:self-auto">
          {(
            [
              { id: 'leaderboard', label: 'Season Leaderboard' },
              { id: 'challenges', label: `CTF Challenges (${SEASON_CHALLENGES.length})` },
              { id: 'blitz', label: '3-Min Blitz Round' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                tab === item.id
                  ? item.id === 'blitz'
                    ? 'bg-[#DC2626] text-white'
                    : 'bg-[#09090B] text-white'
                  : 'text-zinc-700 hover:text-[#09090B]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {/* Sync & Operator Status Strip */}
      <section className="rounded-xl border border-zinc-200 bg-white px-5 py-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="space-y-0.5 text-xs">
          <div className="flex flex-wrap items-center gap-2 font-semibold text-[#09090B]">
            <Cloud className={`w-4 h-4 ${firestoreLiveOk ? 'text-emerald-600' : 'text-[#DC2626]'}`} />
            <span>
              {!userSignedIn
                ? 'Season 1 Arena Server Sync Active · Sign in to bind Google Cloud identity'
                : firestoreLiveOk
                  ? `Live Firestore Cloud Leaderboard Connected (${cloudEntries.length} verified cloud operators)`
                  : cloudPermissionFallback
                    ? 'Season 1 Arena Server Sync Active (Firebase project owner rules pending in console)'
                    : 'Synchronizing Season 1 Firestore Standings...'}
            </span>
          </div>
          {syncBannerMsg && <p className="text-emerald-700 font-medium">{syncBannerMsg}</p>}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {!userSignedIn && (
            <button
              type="button"
              onClick={onSignIn}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Sign In with Google</span>
            </button>
          )}
          <button
            type="button"
            disabled={syncBusy}
            onClick={() => void handleManualSync()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncBusy ? 'animate-spin' : ''}`} />
            <span>{syncBusy ? 'Syncing...' : 'Sync Score Now'}</span>
          </button>
          <button
            type="button"
            onClick={onOpenProfile}
            className="px-3.5 py-2 text-xs font-semibold text-zinc-700 hover:text-[#09090B] border border-zinc-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Sync Settings
          </button>
        </div>
      </section>

      {/* Operator Competition Metrics Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-5 gap-px bg-zinc-200 border border-zinc-200 rounded-xl overflow-hidden">
        <div className="bg-white p-5">
          <p className="text-xs text-zinc-500 mb-1">Season Rank</p>
          <p className="font-display text-xl font-bold text-[#09090B] tabular-nums">
            {userRankIndex >= 0 ? `#${userRankIndex + 1}` : 'Hidden'}
          </p>
        </div>
        <div className="bg-white p-5">
          <p className="text-xs text-zinc-500 mb-1">Composite Score</p>
          <p className="font-display text-xl font-bold text-[#DC2626] tabular-nums">
            {userScore.toLocaleString()} XP
          </p>
        </div>
        <div className="bg-white p-5">
          <p className="text-xs text-zinc-500 mb-1">CTF Challenges Solved</p>
          <p className="font-display text-xl font-bold text-[#09090B] tabular-nums">
            {SEASON_CHALLENGES.filter((c) => solvedSet.has(c.id)).length} / {SEASON_CHALLENGES.length}
          </p>
        </div>
        <div className="bg-white p-5">
          <p className="text-xs text-zinc-500 mb-1">Matches Won · Streak</p>
          <p className="font-display text-xl font-bold text-[#09090B] tabular-nums flex items-center gap-1.5">
            <Trophy className="w-4 h-4 text-[#DC2626]" />
            <span>
              {progress.winsCount || 0} Wins · {progress.streakDays || 1}d
            </span>
          </p>
        </div>
        <div className="bg-white p-5">
          <p className="text-xs text-zinc-500 mb-1">Range Flags &amp; Certs</p>
          <p className="font-display text-xl font-bold text-[#09090B] tabular-nums">
            {totalFlags} Flags · {earnedCertsCount} Certs
          </p>
        </div>
      </section>

      {tab === 'leaderboard' && (
        <div className="space-y-6">
          {/* Top-3 Season Podium Spotlight */}
          {topThree.length > 0 && (
            <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {topThree.map((entry, idx) => {
                const isSelf = entry.uid === (profile.uid || 'local-operator');
                return (
                  <div
                    key={entry.uid}
                    className={`rounded-xl border p-5 flex items-center justify-between gap-4 ${
                      idx === 0
                        ? 'bg-[#09090B] text-white border-[#09090B]'
                        : 'bg-white text-[#09090B] border-zinc-200'
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <div className="font-mono text-lg font-bold tabular-nums shrink-0 text-[#DC2626]">
                        #{idx + 1}
                      </div>
                      <AvatarGlyph preset={entry.avatarPreset} className="w-9 h-9" />
                      <div className="min-w-0">
                        <p className="font-mono text-sm font-bold truncate">
                          @{entry.handle} {isSelf ? '(YOU)' : ''}
                        </p>
                        <p
                          className={`text-xs truncate ${
                            idx === 0 ? 'text-zinc-400' : 'text-zinc-500'
                          }`}
                        >
                          {entry.title}
                        </p>
                      </div>
                    </div>
                    <div className="text-right shrink-0 tabular-nums">
                      <p className="font-mono text-base font-bold">{entry.score.toLocaleString()} XP</p>
                      <p className={`text-[11px] ${idx === 0 ? 'text-zinc-400' : 'text-zinc-500'}`}>
                        {entry.certsEarned} certs · {entry.winsCount} wins
                      </p>
                    </div>
                  </div>
                );
              })}
            </section>
          )}

          <section className="bg-white border border-zinc-200 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-zinc-200 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Global Season 1 Standings
                </h2>
                <p className="text-xs text-zinc-600">
                  Composite XP combines C++20 range flags (50 pts), completed labs (100 pts), certificates (150 pts), and CTF challenges.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={boardSearch}
                    onChange={(e) => setBoardSearch(e.target.value)}
                    placeholder="Filter handle..."
                    className="pl-8 pr-3 py-1.5 text-xs bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                  />
                </div>
                <div className="inline-flex p-0.5 bg-zinc-100 border border-zinc-200 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setBoardScope('all')}
                    className={`px-2.5 py-1 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                      boardScope === 'all' ? 'bg-white text-[#09090B] shadow-sm' : 'text-zinc-600'
                    }`}
                  >
                    All Standings
                  </button>
                  <button
                    type="button"
                    onClick={() => setBoardScope('live')}
                    className={`px-2.5 py-1 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                      boardScope === 'live' ? 'bg-white text-[#09090B] shadow-sm' : 'text-zinc-600'
                    }`}
                  >
                    Live Operators
                  </button>
                </div>
                <button
                  type="button"
                  onClick={onOpenRange}
                  className="px-3 py-1.5 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg whitespace-nowrap shrink-0"
                >
                  Capture Flags
                </button>
                <button
                  type="button"
                  onClick={onOpenAssessments}
                  className="px-3 py-1.5 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg whitespace-nowrap shrink-0"
                >
                  Earn Certs
                </button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 bg-[#FAFAFA] text-zinc-500 font-mono">
                    <th className="py-3 px-4 font-semibold">RANK</th>
                    <th className="py-3 px-4 font-semibold">OPERATOR</th>
                    <th className="py-3 px-4 font-semibold">ROLE</th>
                    <th className="py-3 px-4 font-semibold">SYNC</th>
                    <th className="py-3 px-4 font-semibold text-right">FLAGS</th>
                    <th className="py-3 px-4 font-semibold text-right">CTF</th>
                    <th className="py-3 px-4 font-semibold text-right">CERTS</th>
                    <th className="py-3 px-4 font-semibold text-right">WINS</th>
                    <th className="py-3 px-4 font-semibold text-right">SCORE (XP)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 tabular-nums">
                  {leaderboardRows.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="py-8 text-center text-zinc-500">
                        No operators match the active filter. Clear search or switch back to All Standings.
                      </td>
                    </tr>
                  ) : (
                    leaderboardRows.map((row, idx) => {
                      const isSelf = row.uid === (profile.uid || 'local-operator');
                      return (
                        <tr
                          key={row.uid}
                          className={isSelf ? 'bg-red-50/70 font-semibold' : 'hover:bg-zinc-50'}
                        >
                          <td className="py-3 px-4 font-mono font-bold text-[#09090B]">
                            #{idx + 1}
                          </td>
                          <td className="py-3 px-4">
                            <div className="flex items-center gap-2.5">
                              <AvatarGlyph preset={row.avatarPreset} className="w-7 h-7" />
                              <span className="font-mono text-[#09090B]">
                                @{row.handle}
                                {isSelf && (
                                  <span className="ml-2 text-[11px] font-bold text-[#DC2626]">
                                    (YOU{userSignedIn ? '' : ' · LOCAL'})
                                  </span>
                                )}
                              </span>
                            </div>
                          </td>
                          <td className="py-3 px-4 text-zinc-600">{row.title}</td>
                          <td className="py-3 px-4 font-mono text-[11px] text-zinc-500">
                            {row.source === 'cloud'
                              ? 'Cloud'
                              : row.source === 'arena'
                                ? 'Arena'
                                : row.source === 'self'
                                  ? 'Session'
                                  : 'Benchmark'}
                          </td>
                          <td className="py-3 px-4 text-right font-mono">{row.flagsCaptured}</td>
                          <td className="py-3 px-4 text-right font-mono">{row.challengesSolved}</td>
                          <td className="py-3 px-4 text-right font-mono">{row.certsEarned}</td>
                          <td className="py-3 px-4 text-right font-mono">{row.winsCount}</td>
                          <td className="py-3 px-4 text-right font-mono font-bold text-[#DC2626]">
                            {row.score.toLocaleString()}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {!profile.preferences.publicLeaderboard && (
              <div className="px-6 py-3 bg-zinc-50 border-t border-zinc-200 text-xs text-zinc-600 flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-[#DC2626]" />
                  Public leaderboard visibility is currently disabled in your privacy settings.
                </span>
                <button
                  type="button"
                  onClick={onOpenProfile}
                  className="font-semibold text-[#09090B] underline"
                >
                  Enable in Settings
                </button>
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'challenges' && (
        <div className="space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5 p-1 bg-zinc-100 border border-zinc-200 rounded-lg">
              {(['All', 'Web & AppSec', 'Cloud & eBPF', 'Crypto & AD', 'Malware & Rust'] as const).map(
                (grp) => (
                  <button
                    key={grp}
                    type="button"
                    onClick={() => setCtfFilter(grp)}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                      ctfFilter === grp ? 'bg-white text-[#09090B] shadow-sm' : 'text-zinc-600'
                    }`}
                  >
                    {grp}
                  </button>
                )
              )}
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={ctfSearch}
                onChange={(e) => setCtfSearch(e.target.value)}
                placeholder="Search challenges..."
                className="pl-8 pr-3 py-2 text-xs bg-white border border-zinc-200 rounded-lg w-full sm:w-56 focus:outline-none focus:border-[#09090B]"
              />
            </div>
          </div>

          <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {filteredChallenges.map((ch) => {
              const isSolved = solvedSet.has(ch.id);
              const fb = challengeFeedback[ch.id];
              return (
                <article
                  key={ch.id}
                  className={`bg-white rounded-xl border p-6 flex flex-col justify-between space-y-4 ${
                    isSolved ? 'border-emerald-400' : 'border-zinc-200'
                  }`}
                >
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2 text-xs font-mono">
                      <span className="font-bold text-[#DC2626]">
                        {ch.code} · {ch.category}
                      </span>
                      <span className="font-semibold text-[#09090B] tabular-nums">
                        {isSolved ? (
                          <span className="inline-flex items-center gap-1 text-emerald-700">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            SOLVED (+{ch.points} pts)
                          </span>
                        ) : (
                          `${ch.difficulty} · ${ch.points} pts`
                        )}
                      </span>
                    </div>

                    <h2 className="font-display text-lg font-bold text-[#09090B]">{ch.title}</h2>
                    <p className="text-xs text-zinc-600 leading-relaxed">{ch.briefing}</p>

                    <pre className="p-3.5 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-[11px] overflow-x-auto leading-relaxed">
                      {ch.artifact}
                    </pre>

                    {shownHints[ch.id] && (
                      <p className="p-3 rounded-lg bg-zinc-100 border border-zinc-200 text-xs text-zinc-700">
                        <span className="font-semibold text-[#09090B]">Tactical Hint: </span>
                        {ch.hint}
                      </p>
                    )}
                  </div>

                  <div className="space-y-2 pt-2 border-t border-zinc-100">
                    <label htmlFor={`ctf-${ch.id}`} className="block text-xs font-semibold text-[#09090B]">
                      {ch.questionPrompt}
                    </label>
                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        id={`ctf-${ch.id}`}
                        type="text"
                        value={challengeInputs[ch.id] || ''}
                        onChange={(e) =>
                          setChallengeInputs((prev) => ({ ...prev, [ch.id]: e.target.value }))
                        }
                        placeholder="Enter verified answer..."
                        className="flex-1 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
                      />
                      <button
                        type="button"
                        onClick={() =>
                          setShownHints((prev) => ({ ...prev, [ch.id]: !prev[ch.id] }))
                        }
                        className="px-3 py-2 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg transition-colors whitespace-nowrap"
                      >
                        {shownHints[ch.id] ? 'Hide Hint' : 'Hint'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSubmitChallenge(ch)}
                        className="px-4 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors whitespace-nowrap"
                      >
                        Submit Flag
                      </button>
                    </div>
                    {fb && (
                      <p
                        className={`text-xs font-medium ${
                          fb.ok ? 'text-emerald-700' : 'text-[#DC2626]'
                        }`}
                      >
                        {fb.msg}
                      </p>
                    )}
                  </div>
                </article>
              );
            })}
          </section>
        </div>
      )}

      {tab === 'blitz' && (
        <section className="bg-white border border-zinc-200 rounded-xl p-6 sm:p-8 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-zinc-200 pb-5">
            <div>
              <p className="text-xs font-mono font-semibold text-[#DC2626]">
                TIMED HEAD-TO-HEAD BENCHMARK ROUND
              </p>
              <h2 className="font-display text-2xl font-bold text-[#09090B]">
                3-Minute Rapid-Fire Incident Defense Blitz
              </h2>
              <p className="text-xs text-zinc-600 mt-1">
                Score 4/5 or higher before the timer expires to earn a verified Season Match Win and +350 bonus XP.
              </p>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <span className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#09090B] text-white font-mono text-sm font-bold tabular-nums">
                <Clock className="w-4 h-4 text-[#DC2626]" />
                <span>{formatClock(blitzRemainingSec)}</span>
              </span>
              {!blitzActive && (
                <button
                  type="button"
                  onClick={() => {
                    setBlitzAnswers({});
                    setBlitzResult(null);
                    setBlitzRemainingSec(180);
                    setBlitzActive(true);
                  }}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{blitzResult ? 'Replay Blitz' : 'Start 3-Min Round'}</span>
                </button>
              )}
            </div>
          </div>

          {blitzResult && (
            <div
              className={`p-5 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                blitzResult.won
                  ? 'bg-emerald-50 border-emerald-300 text-emerald-950'
                  : 'bg-red-50 border-red-300 text-red-950'
              }`}
            >
              <div className="space-y-1">
                <p className="font-display text-lg font-bold tabular-nums">
                  Blitz Result: {blitzResult.score} / {blitzResult.total} Correct —{' '}
                  {blitzResult.won ? 'MATCH VICTORY RECORDED' : 'BELOW WIN THRESHOLD (4/5 REQUIRED)'}
                </p>
                <p className="text-xs">
                  {blitzResult.won
                    ? 'Your match win and XP points have been credited to your winning progress & leaderboard profile.'
                    : 'Review your answers and start another round to claim a match victory.'}
                </p>
              </div>
              <Zap className="w-7 h-7 shrink-0" />
            </div>
          )}

          <div className="space-y-4">
            {BLITZ_ROUND_QUESTIONS.map((q, idx) => (
              <div key={q.id} className="p-5 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-3">
                <p className="font-display text-sm font-bold text-[#09090B]">
                  {idx + 1}. {q.prompt}
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {q.options.map((opt, optIdx) => {
                    const selected = blitzAnswers[q.id] === optIdx;
                    let cls = 'border-zinc-200 bg-white hover:border-zinc-400';
                    if (blitzResult) {
                      if (optIdx === q.correctIndex) cls = 'border-emerald-500 bg-emerald-50';
                      else if (selected) cls = 'border-[#DC2626] bg-red-50';
                    } else if (selected) {
                      cls = 'border-[#09090B] bg-zinc-900 text-white';
                    }
                    return (
                      <button
                        key={optIdx}
                        type="button"
                        disabled={!blitzActive}
                        onClick={() => setBlitzAnswers((p) => ({ ...p, [q.id]: optIdx }))}
                        className={`text-left p-3 rounded-lg border text-xs transition-colors disabled:opacity-80 ${cls}`}
                      >
                        {opt}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>

          {blitzActive && (
            <div className="flex items-center justify-between pt-2">
              <span className="text-xs text-zinc-500 tabular-nums">
                Answered {Object.keys(blitzAnswers).length} of {BLITZ_ROUND_QUESTIONS.length}
              </span>
              <button
                type="button"
                disabled={Object.keys(blitzAnswers).length < BLITZ_ROUND_QUESTIONS.length}
                onClick={handleSubmitBlitz}
                className="inline-flex items-center gap-2 px-6 py-2.5 text-sm font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-40 transition-colors"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>Lock In Blitz Round</span>
              </button>
            </div>
          )}
        </section>
      )}
    </div>
  );
};
