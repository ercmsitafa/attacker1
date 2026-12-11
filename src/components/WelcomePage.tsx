import React, { useState } from 'react';
import {
  ArrowRight,
  Award,
  Cpu,
  Globe,
  Radar,
  ShieldCheck,
  Smartphone,
  Terminal,
} from 'lucide-react';
import { Course, LearningProgressState } from '../types/curriculum';

interface WelcomePageProps {
  courses: Course[];
  totalMatrixCount: number;
  progress: LearningProgressState;
  remoteFlagsCaptured: number;
  onEnterCatalog: () => void;
  onSelectCourse: (courseId: string) => void;
  onOpenRange: (initialMode?: 'remote' | 'compiler' | 'device-bridge') => void;
  onOpenLabs: (initialSection?: 'sandboxes' | 'intel') => void;
  onOpenPaths: () => void;
  onOpenAssessments: () => void;
  onOpenCompetitions?: () => void;
}

const FRONTIER_ROLE_TRACKS: {
  role: string;
  targetOrg: string;
  courseCode: string;
  courseId: string;
  focus: string;
}[] = [
  {
    role: 'Frontier AI Safety & Agent Guardrails',
    targetOrg: 'OpenAI · Anthropic Readiness Track',
    courseCode: 'SEC-420 · SEC-309',
    courseId: 'mcp-agentic-tool-security',
    focus: 'MCP tool poisoning mitigation, indirect prompt firewalling, RAG ACL enforcement, and runtime agent provenance.',
  },
  {
    role: 'Confidential GPU & Silicon Security',
    targetOrg: 'NVIDIA · Cloud Enclave Track',
    courseCode: 'SEC-415 · SEC-414',
    courseId: 'confidential-computing-tee-gpu',
    focus: 'H100 Confidential Computing attestation, AMD SEV-SNP / Intel TDX enclaves, NVLink tensor boundary defense, and side-channel mitigation.',
  },
  {
    role: 'Kernel, Hypervisor & Zero-Day Research',
    targetOrg: 'Google Cloud · Project Zero Track',
    courseCode: 'SEC-306 · SEC-408 · SEC-411',
    courseId: 'binary-reversing-malware-analysis',
    focus: 'ELF/PE binary reversing, QEMU/KVM hypervisor escapes, eBPF LSM kernel enforcement, and BYOVD/EDR telemetry.',
  },
  {
    role: 'Post-Quantum Cryptography & Supply Chain',
    targetOrg: 'Global Infrastructure Track',
    courseCode: 'SEC-401 · SEC-409',
    courseId: 'post-quantum-cryptography-engineering',
    focus: 'NIST ML-KEM / ML-DSA lattice migration, SLSA Level 3 Sigstore provenance, and hardware HSM root signing.',
  },
];

export const WelcomePage: React.FC<WelcomePageProps> = ({
  courses,
  totalMatrixCount,
  progress,
  remoteFlagsCaptured,
  onEnterCatalog,
  onSelectCourse,
  onOpenRange,
  onOpenLabs,
  onOpenPaths,
  onOpenAssessments,
  onOpenCompetitions,
}) => {
  const [heroImgError, setHeroImgError] = useState(false);
  const [hwImgError, setHwImgError] = useState(false);
  const [aiImgError, setAiImgError] = useState(false);

  const activeCourse =
    courses.find((c) => c.id === progress.activeCourseId) || courses[0];

  return (
    <div className="py-6 sm:py-8 lg:py-12 space-y-10 sm:space-y-14">
      {/* 1. Primary Hero Anchor */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-10 items-stretch">
        <div className="lg:col-span-6 bg-white border border-zinc-200 rounded-xl p-5 sm:p-8 lg:p-10 flex flex-col justify-between">
          <div>
            <p className="text-xs font-mono font-semibold text-[#DC2626] tracking-wide mb-3 sm:mb-4">
              REDLINE ACADEMY · SECURITY ENGINEERING PLATFORM
            </p>
            <h1
              className="font-display font-bold text-[#09090B] tracking-tight leading-[1.08] mb-4 sm:mb-5 max-w-xl"
              style={{
                fontSize: 'clamp(1.85rem, 3.8vw, 3.6rem)',
                textWrap: 'balance',
              }}
            >
              Engineer Real Cyber Defense From Silicon to Frontier AI.
            </h1>
            <p className="text-sm sm:text-base text-zinc-600 leading-relaxed max-w-xl mb-6 sm:mb-8">
              Master offensive &amp; defensive security across {courses.length} full courses,{' '}
              {totalMatrixCount.toLocaleString()} technical drill modules, live C++20 cyber-range computers,
              direct phone &amp; hardware telemetry pairing, real global CVE intelligence, and QR-signed PDF credentials built for top-tier security engineering teams.
            </p>
          </div>

          <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-3">
              <button
                type="button"
                onClick={onEnterCatalog}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-4 sm:px-5 py-3 text-xs sm:text-sm font-semibold text-white bg-[#09090B] rounded-lg hover:bg-[#DC2626] transition-colors duration-150 whitespace-nowrap shrink-0"
              >
                <span>Explore {courses.length} Courses &amp; {totalMatrixCount.toLocaleString()} Modules</span>
                <ArrowRight className="w-4 h-4 shrink-0" />
              </button>

              <button
                type="button"
                onClick={() => onOpenRange('device-bridge')}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-4 sm:px-5 py-3 text-xs sm:text-sm font-semibold text-white bg-[#DC2626] rounded-lg hover:bg-[#B91C1C] transition-colors duration-150 whitespace-nowrap shrink-0"
              >
                <Smartphone className="w-4 h-4 shrink-0" />
                <span>Connect Phone or Computer</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5 pt-1 text-xs font-semibold text-zinc-700">
              <button
                type="button"
                onClick={() => onOpenRange('remote')}
                className="inline-flex items-center gap-1.5 min-h-[32px] hover:text-[#DC2626] transition-colors whitespace-nowrap"
              >
                <Terminal className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
                <span>Open C++20 Remote Hosts</span>
              </button>
              <button
                type="button"
                onClick={() => onOpenLabs('intel')}
                className="inline-flex items-center gap-1.5 min-h-[32px] hover:text-[#DC2626] transition-colors whitespace-nowrap"
              >
                <Radar className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
                <span>Global OSV CVE &amp; Rule Engine</span>
              </button>
              <button
                type="button"
                onClick={onOpenAssessments}
                className="inline-flex items-center gap-1.5 min-h-[32px] hover:text-[#DC2626] transition-colors whitespace-nowrap"
              >
                <Award className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
                <span>QR-Signed PDF Certificates</span>
              </button>
              {onOpenCompetitions && (
                <button
                  type="button"
                  onClick={onOpenCompetitions}
                  className="inline-flex items-center gap-1.5 min-h-[32px] hover:text-[#DC2626] transition-colors whitespace-nowrap"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
                  <span>Online CTF Competitions</span>
                </button>
              )}
            </div>
          </div>
        </div>

        <div className="lg:col-span-6">
          <div className="h-full aspect-[16/10] sm:aspect-[16/9] lg:aspect-auto lg:min-h-[430px] rounded-xl overflow-hidden border border-zinc-200 bg-[#09090B] relative">
            {!heroImgError ? (
              <img
                src="/src/assets/images/welcome_security_datacenter_1796979458571.jpg"
                alt="High-security AI compute and cybersecurity engineering operations facility"
                referrerPolicy="no-referrer"
                onError={() => setHeroImgError(true)}
                className="w-full h-full object-cover"
              />
            ) : (
              <div className="w-full h-full flex items-center justify-center p-8 sm:p-10 text-white">
                <p className="font-display text-lg sm:text-xl font-bold text-center">
                  Redline Academy Security Engineering Operations
                </p>
              </div>
            )}
            <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-black/95 via-black/75 to-transparent p-4 sm:p-6 pt-12 text-white">
              <p className="text-[11px] sm:text-xs font-mono font-semibold text-white/90 mb-1">
                PRACTICE · TELEMETRY · CREDENTIAL VERIFICATION
              </p>
              <p className="text-xs sm:text-sm font-medium text-white max-w-lg line-clamp-2">
                Continue in {activeCourse.code}: {activeCourse.title} or launch any of the 20 isolated labs and 8 live C++20 targets.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* 2. Quantitative Proof Strip */}
      <section aria-label="Platform Capabilities Summary">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px bg-zinc-200 border border-zinc-200 rounded-xl overflow-hidden">
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">Curriculum Architecture</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#09090B] tabular-nums leading-snug">
              {courses.length} Courses · {totalMatrixCount.toLocaleString()} Drills
            </p>
          </div>
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">Hardware &amp; Host Integration</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#09090B] tabular-nums leading-snug">
              QR Phone · WebUSB · TLS
            </p>
          </div>
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">Global Vulnerability Intel</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#DC2626] tabular-nums leading-snug">
              Live OSV CVEs · 20 Labs
            </p>
          </div>
          <div className="bg-white p-4 sm:p-6">
            <p className="text-xs text-zinc-500 mb-1">Your Verified Progress</p>
            <p className="font-display text-base sm:text-lg xl:text-xl font-bold text-[#09090B] tabular-nums leading-snug">
              {progress.completedLessons.length} Lessons · {remoteFlagsCaptured} Flags
            </p>
          </div>
        </div>
      </section>

      {/* 3. Asymmetric Capabilities Bento Grid */}
      <section aria-labelledby="welcome-capabilities-heading" className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-zinc-200 pb-4">
          <div>
            <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1">
              CORE ENGINEERING CAPABILITIES
            </p>
            <h2
              id="welcome-capabilities-heading"
              className="font-display text-2xl sm:text-3xl font-bold text-[#09090B] tracking-tight"
            >
              Real Hardware Pairing, Live Global CVEs &amp; Systems Ranges
            </h2>
          </div>
          <button
            type="button"
            onClick={onOpenPaths}
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#09090B] hover:text-[#DC2626] transition-colors shrink-0 self-start sm:self-auto"
          >
            <span>View All 11 Career Skill Paths</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Capability Card 1: Real Device & Phone Integration */}
          <article className="lg:col-span-7 bg-white border border-zinc-200 rounded-xl overflow-hidden flex flex-col justify-between">
            <div className="grid grid-cols-1 md:grid-cols-12 items-stretch h-full">
              <div className="md:col-span-5 aspect-[16/10] md:aspect-auto md:min-h-[220px] bg-zinc-100">
                {!hwImgError ? (
                  <img
                    src="/src/assets/images/hardware_bridge_lab_1796979458584.jpg"
                    alt="Hardware cybersecurity workbench with laptop, smartphone waveform monitor, and microcontroller"
                    referrerPolicy="no-referrer"
                    onError={() => setHwImgError(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full flex items-center justify-center bg-zinc-900 text-white p-6">
                    <Cpu className="w-10 h-10 text-[#DC2626]" />
                  </div>
                )}
              </div>
              <div className="md:col-span-7 p-6 flex flex-col justify-between space-y-4">
                <div className="space-y-2">
                  <p className="text-xs font-mono text-zinc-500">
                    01. Real Computer &amp; Phone Bridge · WebUSB / UART / TLS
                  </p>
                  <h3 className="font-display text-xl font-bold text-[#09090B]">
                    Pair Your Real Phone, Computer &amp; USB Hardware
                  </h3>
                  <p className="text-sm text-zinc-600 leading-relaxed">
                    Generate a secure pairing QR code to stream live hardware sensors, WebRTC local interfaces, battery, and diagnostic checks from your phone or workstation, connect directly via WebUSB / WebSerial UART, or inspect real public host TLS 1.3 &amp; DNS security posture.
                  </p>
                </div>
                <div>
                  <button
                    type="button"
                    onClick={() => onOpenRange('device-bridge')}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
                  >
                    <Globe className="w-3.5 h-3.5" />
                    <span>Open Device &amp; IP Bridge</span>
                  </button>
                </div>
              </div>
            </div>
          </article>

          {/* Capability Card 2: Global CVE & Static Rule Engine */}
          <article className="lg:col-span-5 bg-white border border-zinc-200 rounded-xl overflow-hidden flex flex-col justify-between">
            <div className="h-44 bg-zinc-50 border-b border-zinc-200">
              {!aiImgError ? (
                <img
                  src="/src/assets/images/frontier_ai_architecture_1796979458377.jpg"
                  alt="Isometric hardware enclave and confidential compute security boundaries"
                  referrerPolicy="no-referrer"
                  onError={() => setAiImgError(true)}
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="w-full h-full flex items-center justify-center bg-zinc-900 text-white">
                  <ShieldCheck className="w-10 h-10 text-[#DC2626]" />
                </div>
              )}
            </div>
            <div className="p-6 space-y-4 flex-1 flex flex-col justify-between">
              <div className="space-y-2">
                <p className="text-xs font-mono text-zinc-500">
                  02. Live OSV Advisory Feed · YARA / Sigma / Falco / Semgrep
                </p>
                <h3 className="font-display text-xl font-bold text-[#09090B]">
                  Live CVE Database &amp; Defensive Detection Engine
                </h3>
                <p className="text-sm text-zinc-600 leading-relaxed">
                  Query real global CVEs across PyPI, npm, Crates.io, Go, and Linux packages, scan vulnerable AI runtimes or Kubernetes YAML, and emit production Semgrep, Sigma, YARA, and Falco eBPF detection rules.
                </p>
              </div>
              <div>
                <button
                  type="button"
                  onClick={() => onOpenLabs('intel')}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors"
                >
                  <Radar className="w-3.5 h-3.5" />
                  <span>Open CVE &amp; Rule Engine</span>
                </button>
              </div>
            </div>
          </article>
        </div>
      </section>

      {/* 4. Frontier Security Engineering Career Tracks */}
      <section aria-labelledby="frontier-tracks-heading" className="space-y-6">
        <div className="border-b border-zinc-200 pb-4 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <p className="text-xs font-mono font-semibold text-[#DC2626] mb-1">
              INDUSTRY-CALIBRATED ENGINEERING READINESS
            </p>
            <h2
              id="frontier-tracks-heading"
              className="font-display text-2xl sm:text-3xl font-bold text-[#09090B] tracking-tight"
            >
              Architecture Tracks Mapped to Frontier Security Roles
            </h2>
          </div>
          <p className="text-xs text-zinc-500">
            Select any track below to launch its flagship course workspace directly.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {FRONTIER_ROLE_TRACKS.map((track) => (
            <button
              key={track.courseId}
              type="button"
              onClick={() => onSelectCourse(track.courseId)}
              className="text-left bg-white border border-zinc-200 hover:border-[#09090B] rounded-xl p-6 space-y-3 transition-colors group"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                <span className="font-semibold text-[#DC2626]">{track.targetOrg}</span>
                <span className="text-zinc-500">{track.courseCode}</span>
              </div>
              <h3 className="font-display text-lg font-bold text-[#09090B] group-hover:text-[#DC2626] transition-colors flex items-center justify-between gap-2">
                <span>{track.role}</span>
                <ArrowRight className="w-4 h-4 shrink-0" />
              </h3>
              <p className="text-sm text-zinc-600 leading-relaxed">{track.focus}</p>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
};
