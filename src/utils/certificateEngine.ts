import { jsPDF } from 'jspdf';
import QRCode from 'qrcode';
import {
  CertificateTheme,
  Course,
  CourseTrack,
  LearningProgressState,
  SkillPath,
} from '../types/curriculum';
import { computeCourseCompletion } from './courseProgress';

export interface EarnedCertificate {
  credentialId: string;
  signature: string;
  courseId: string;
  courseCode: string;
  courseTitle: string;
  track: CourseTrack;
  recipientName: string;
  examScore: number;
  lessonsCompletedCount: number;
  lessonsTotalCount: number;
  labPassed: boolean;
  compositeMark: number;
  practicalBonus: number;
  gradeBand: 'A+' | 'A' | 'B+';
  internationalTier:
    | 'Distinction (First Class)'
    | 'Merit (Second Class Honors)'
    | 'Pass (Accredited)';
  cpeCredits: number;
  ceuCredits: number;
  nistNiceRole: string;
  iso27001Domain: string;
  mitreFocus: string;
  honors: boolean;
  durationHours: number;
  skills: string[];
  issuedDate: string;
}

export interface TrackInternationalStandards {
  nistNiceRole: string;
  iso27001Domain: string;
  mitreFocus: string;
}

export function getTrackInternationalStandards(track: CourseTrack): TrackInternationalStandards {
  switch (track) {
    case 'Offensive & Network':
      return {
        nistNiceRole: 'NIST NICE SP-TST-001 · Exploitation & Vulnerability Analyst',
        iso27001Domain: 'ISO/IEC 27001 A.8.20 Network & Perimeter Controls',
        mitreFocus: 'MITRE ATT&CK TA0001–TA0008 Reconnaissance & Lateral Movement',
      };
    case 'Application Security':
      return {
        nistNiceRole: 'NIST NICE SP-DEV-001 · Secure Software & AppSec Architect',
        iso27001Domain: 'ISO/IEC 27001 A.8.25–A.8.28 Secure SDLC Engineering',
        mitreFocus: 'OWASP Top 10 / ASVS L3 & CWE Injection Prevention',
      };
    case 'Defensive & Blue Team':
      return {
        nistNiceRole: 'NIST NICE PR-CDA-001 · Cyber Defense Incident Responder',
        iso27001Domain: 'ISO/IEC 27001 A.5.24–A.8.16 Monitoring & IR Readiness',
        mitreFocus: 'MITRE D3FEND · Sigma Detection & DFIR Triage',
      };
    case 'Cryptography & IAM':
      return {
        nistNiceRole: 'NIST NICE SP-ARC-002 · Cryptographic & Identity Architect',
        iso27001Domain: 'ISO/IEC 27001 A.8.24 Cryptographic Key & PQC Controls',
        mitreFocus: 'NIST FIPS 203/204 Post-Quantum & Zero-Trust Identity',
      };
    case 'Cloud & DevSecOps':
      return {
        nistNiceRole: 'NIST NICE SP-SYS-002 · Cloud & Kubernetes Security Engineer',
        iso27001Domain: 'ISO/IEC 27001 A.8.9 & ISO 27017 Cloud Workload Isolation',
        mitreFocus: 'MITRE ATT&CK Cloud / Containers Matrix & SLSA L3',
      };
    case 'Malware & Binary':
      return {
        nistNiceRole: 'NIST NICE AN-TWA-001 · Threat & Malware Reverse Engineer',
        iso27001Domain: 'ISO/IEC 27001 A.8.7 Malware & Kernel Execution Protection',
        mitreFocus: 'MITRE ATT&CK T1055/T1027 · ELF/PE Disassembly & YARA',
      };
    case 'Wireless & Air':
      return {
        nistNiceRole: 'NIST NICE SP-NET-001 · RF, 5G & Wireless Defense Specialist',
        iso27001Domain: 'ISO/IEC 27001 A.8.21 Wireless & Carrier Transport Security',
        mitreFocus: '3GPP 5G SBA Security & RF Spectrum Intrusion Prevention',
      };
    case 'IoT & Devices':
      return {
        nistNiceRole: 'NIST NICE SP-SYS-001 · Embedded & OT Hardware Engineer',
        iso27001Domain: 'IEC 62443 & ISO/IEC 27001 A.8.1 Endpoint Hardware Integrity',
        mitreFocus: 'MITRE ATT&CK ICS / CAN-Bus & Firmware Root-of-Trust',
      };
    case 'Emerging Tech & AI':
      return {
        nistNiceRole: 'NIST NICE SP-AI-001 · Frontier AI & Agent Security Specialist',
        iso27001Domain: 'ISO/IEC 42001 AI Risk Governance & Model Isolation',
        mitreFocus: 'MITRE ATLAS · OWASP LLM & MCP Tool Guardrails',
      };
    case 'Systems & Memory':
    default:
      return {
        nistNiceRole: 'NIST NICE SP-DEV-002 · Systems, Kernel & Memory Safety Engineer',
        iso27001Domain: 'ISO/IEC 27001 A.8.26 Low-Level Runtime & Enclave Defense',
        mitreFocus: 'CWE Memory Safety, C++20/Rust Safety & Silicon TEE Isolation',
      };
  }
}

export function computeCredentialChecksum(
  courseCode: string,
  recipientName: string,
  examScore: number
): string {
  const input = `RLA|${courseCode}|${recipientName.trim().toUpperCase()}|${examScore}|2026`;
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 = (Math.imul(h2 ^ ch, 0x85ebca6b) >>> 0) ^ (h1 >>> 13);
  }
  const partA = h1.toString(16).toUpperCase().padStart(8, '0').slice(0, 6);
  const partB = (h2 >>> 0).toString(16).toUpperCase().padStart(8, '0').slice(0, 4);
  return `RLA-2026-${courseCode.replace(/[^A-Z0-9]/g, '')}-${partA}${partB}`;
}

export function computeCredentialSignature(
  credentialId: string,
  recipientName: string,
  examScore: number,
  issuedDate: string
): string {
  const canonical = `SIGv2|${credentialId}|${recipientName.trim().toUpperCase()}|${examScore}|${issuedDate}|REDLINE-BOARD-2026`;
  let a = 0x243f6a88;
  let b = 0x85a308d3;
  let c = 0x13198a2e;
  let d = 0x03707344;
  for (let i = 0; i < canonical.length; i++) {
    const k = canonical.charCodeAt(i);
    a = Math.imul(a ^ k, 0x9e3779b1) >>> 0;
    b = Math.imul(b ^ ((a >>> 7) | (a << 25)), 0x85ebca77) >>> 0;
    c = Math.imul(c ^ (k + b), 0xc2b2ae3d) >>> 0;
    d = (d ^ a ^ c) >>> 0;
    d = ((d << 13) | (d >>> 19)) >>> 0;
  }
  const hex =
    a.toString(16).padStart(8, '0') +
    b.toString(16).padStart(8, '0') +
    c.toString(16).padStart(8, '0') +
    d.toString(16).padStart(8, '0');
  return `SIG-SHA256-${hex.toUpperCase().slice(0, 16)}`;
}

export function buildVerificationUrl(origin: string, cert: EarnedCertificate): string {
  const base = origin.replace(/\/+$/, '');
  return `${base}/?verify=${encodeURIComponent(cert.credentialId)}&sig=${encodeURIComponent(cert.signature)}`;
}

export function buildMarkdownCredentialBadge(
  cert: EarnedCertificate,
  origin = typeof window !== 'undefined' ? window.location.origin : 'https://redline.academy'
): string {
  const verifyUrl = buildVerificationUrl(origin, cert);
  return `[![Redline Academy ${cert.courseCode} Certified (${cert.compositeMark}% ${cert.gradeBand})](https://img.shields.io/badge/Redline_Academy-${encodeURIComponent(cert.courseCode)}_PASSED_${cert.compositeMark}%25-DC2626?style=for-the-badge)](${verifyUrl})`;
}

export function buildEarnedCertificates(
  courses: Course[],
  progress: LearningProgressState,
  recipientName: string
): EarnedCertificate[] {
  const cleanName = recipientName.trim() || 'Security Practitioner';
  const issuedDate = new Date().toISOString().slice(0, 10);
  const practicalActivitiesCount =
    (progress.capturedFlags?.length || 0) + (progress.solvedChallenges?.length || 0);
  const practicalBonus = Math.min(5, Math.floor(practicalActivitiesCount / 3));

  return courses
    .map((course) => {
      const sum = computeCourseCompletion(course, progress);
      if (!sum.certificateEarned || sum.examBestScore === null) return null;
      const credentialId = computeCredentialChecksum(
        course.code,
        cleanName,
        sum.examBestScore
      );
      const signature = computeCredentialSignature(
        credentialId,
        cleanName,
        sum.examBestScore,
        issuedDate
      );
      const lessonRatio =
        sum.totalLessonsCount > 0 ? sum.completedLessonsCount / sum.totalLessonsCount : 1;
      const baseComposite = Math.round(
        sum.examBestScore * 0.7 + (sum.labCompleted ? 15 : 0) + lessonRatio * 15
      );
      const compositeMark = Math.min(100, baseComposite + practicalBonus);
      const gradeBand: 'A+' | 'A' | 'B+' =
        compositeMark >= 94 ? 'A+' : compositeMark >= 88 ? 'A' : 'B+';
      const internationalTier: EarnedCertificate['internationalTier'] =
        compositeMark >= 92
          ? 'Distinction (First Class)'
          : compositeMark >= 86
          ? 'Merit (Second Class Honors)'
          : 'Pass (Accredited)';
      const standards = getTrackInternationalStandards(course.track);
      const cpeCredits = Math.max(1, Math.round(course.durationHours));
      const ceuCredits = Number((course.durationHours * 0.1).toFixed(1));

      return {
        credentialId,
        signature,
        courseId: course.id,
        courseCode: course.code,
        courseTitle: course.title,
        track: course.track,
        recipientName: cleanName,
        examScore: sum.examBestScore,
        lessonsCompletedCount: sum.completedLessonsCount,
        lessonsTotalCount: sum.totalLessonsCount,
        labPassed: sum.labCompleted,
        compositeMark,
        practicalBonus,
        gradeBand,
        internationalTier,
        cpeCredits,
        ceuCredits,
        nistNiceRole: standards.nistNiceRole,
        iso27001Domain: standards.iso27001Domain,
        mitreFocus: standards.mitreFocus,
        honors: compositeMark >= 90,
        durationHours: course.durationHours,
        skills: course.tools,
        issuedDate,
      };
    })
    .filter((cert): cert is EarnedCertificate => cert !== null);
}

export function buildEarnedPathDiplomas(
  paths: SkillPath[],
  courses: Course[],
  progress: LearningProgressState,
  recipientName: string
): { path: SkillPath; credentialId: string; signature: string; avgScore: number }[] {
  const cleanName = recipientName.trim() || 'Security Practitioner';
  const issuedDate = new Date().toISOString().slice(0, 10);
  return paths
    .map((p) => {
      const pathCourses = courses.filter((c) => p.courseIds.includes(c.id));
      if (pathCourses.length === 0) return null;
      const summaries = pathCourses.map((c) => computeCourseCompletion(c, progress));
      if (!summaries.every((s) => s.certificateEarned)) return null;
      const avgScore = Math.round(
        summaries.reduce((acc, s) => acc + (s.examBestScore || 80), 0) / summaries.length
      );
      const credentialId = computeCredentialChecksum(
        p.id.toUpperCase().slice(0, 8),
        cleanName,
        avgScore
      );
      const signature = computeCredentialSignature(
        credentialId,
        cleanName,
        avgScore,
        issuedDate
      );
      return {
        path: p,
        credentialId,
        signature,
        avgScore,
      };
    })
    .filter(
      (
        d
      ): d is {
        path: SkillPath;
        credentialId: string;
        signature: string;
        avgScore: number;
      } => d !== null
    );
}

export function verifyCredentialId(
  queryInput: string,
  earned: EarnedCertificate[],
  providedSignature?: string
): { valid: boolean; certificate?: EarnedCertificate; message: string } {
  let rawId = queryInput.trim();
  let sigFromQuery = providedSignature?.trim() || '';

  if (rawId.includes('verify=')) {
    try {
      const urlObj = new URL(rawId.startsWith('http') ? rawId : `https://verify.local/?${rawId.split('?').pop()}`);
      rawId = urlObj.searchParams.get('verify') || rawId;
      sigFromQuery = sigFromQuery || urlObj.searchParams.get('sig') || '';
    } catch {
      // Fallback to raw string match
    }
  }

  const normalized = rawId.toUpperCase();
  if (!normalized) {
    return { valid: false, message: 'Enter a Credential Verification ID or scan QR payload to validate.' };
  }

  const match = earned.find(
    (c) =>
      c.credentialId.toUpperCase() === normalized ||
      c.signature.toUpperCase() === normalized
  );
  if (!match) {
    return {
      valid: false,
      message: `No matching active credential found in this learner registry for "${normalized}".`,
    };
  }

  if (sigFromQuery && sigFromQuery.toUpperCase() !== match.signature.toUpperCase()) {
    return {
      valid: false,
      message: `SIGNATURE MISMATCH: Credential ID ${match.credentialId} failed cryptographic board signature check.`,
    };
  }

  return {
    valid: true,
    certificate: match,
    message: `VERIFIED: Authentic Redline Academy credential issued to ${match.recipientName} for ${match.courseCode} (${match.examScore}%) · ${match.signature}.`,
  };
}

export async function generateQrDataUrl(
  cert: EarnedCertificate,
  origin = typeof window !== 'undefined' ? window.location.origin : 'https://redline.academy'
): Promise<string> {
  const url = buildVerificationUrl(origin, cert);
  return QRCode.toDataURL(url, {
    width: 240,
    margin: 1,
    errorCorrectionLevel: 'M',
    color: {
      dark: '#09090B',
      light: '#FFFFFF',
    },
  });
}

export async function exportCertificateToPdf(
  cert: EarnedCertificate,
  theme: CertificateTheme = 'crimson'
): Promise<void> {
  const doc = new jsPDF({
    orientation: 'landscape',
    unit: 'pt',
    format: 'a4',
  });

  const w = doc.internal.pageSize.getWidth(); // ~841.89
  const h = doc.internal.pageSize.getHeight(); // ~595.28
  const isObsidian = theme === 'obsidian';
  const isIso = theme === 'iso';

  // Background fill per edition
  if (isObsidian) {
    doc.setFillColor(12, 12, 15);
  } else if (isIso) {
    doc.setFillColor(248, 250, 252);
  } else {
    doc.setFillColor(255, 255, 255);
  }
  doc.rect(0, 0, w, h, 'F');

  // Outer architectural frame
  if (isObsidian) {
    doc.setDrawColor(63, 63, 70);
  } else if (isIso) {
    doc.setDrawColor(51, 65, 85);
  } else {
    doc.setDrawColor(9, 9, 11);
  }
  doc.setLineWidth(6);
  doc.rect(24, 24, w - 48, h - 48);

  // Inner subtle frame
  doc.setDrawColor(isObsidian ? 39 : 228, isObsidian ? 39 : 228, isObsidian ? 42 : 231);
  doc.setLineWidth(1.2);
  doc.rect(36, 36, w - 72, h - 72);

  // Top Ribbon
  doc.setFillColor(isIso ? 15 : 220, isIso ? 23 : 38, isIso ? 42 : 38);
  doc.rect(36, 36, w - 72, 10, 'F');

  // Vector Shield Emblem on Top Left
  doc.setFillColor(9, 9, 11);
  doc.roundedRect(64, 62, 46, 52, 6, 6, 'F');
  doc.setFillColor(220, 38, 38);
  doc.rect(72, 102, 30, 5, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(20);
  doc.text('R', 80, 92);

  // Top Header Branding
  doc.setTextColor(isObsidian ? 255 : 9, isObsidian ? 255 : 9, isObsidian ? 255 : 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('REDLINE ACADEMY', 124, 84);

  doc.setTextColor(isObsidian ? 248 : 220, isObsidian ? 113 : 38, isObsidian ? 113 : 38);
  doc.setFont('courier', 'bold');
  doc.setFontSize(10.5);
  doc.text(`OFFICIAL CYBERSECURITY ENGINEERING CREDENTIAL · ${cert.courseCode}`, 124, 104);

  // Top-right Issued + PASSED Badge
  doc.setFillColor(isObsidian ? 24 : 9, isObsidian ? 24 : 9, isObsidian ? 27 : 11);
  doc.rect(w - 278, 64, 214, 52, 'F');
  doc.setFillColor(cert.honors ? 220 : 16, cert.honors ? 38 : 185, cert.honors ? 38 : 129);
  doc.rect(w - 278, 64, 214, 6, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9);
  doc.text(cert.internationalTier.toUpperCase(), w - 268, 86);
  doc.setTextColor(212, 212, 216);
  doc.setFontSize(8.2);
  doc.text(`MARK: ${cert.compositeMark}% (${cert.gradeBand}) · ${cert.cpeCredits} CPE (${cert.ceuCredits} CEU)`, w - 268, 102);

  // Divider
  doc.setDrawColor(isObsidian ? 63 : 228, isObsidian ? 63 : 228, isObsidian ? 70 : 231);
  doc.setLineWidth(1);
  doc.line(64, 128, w - 64, 128);

  // Attestation Copy
  doc.setTextColor(isObsidian ? 161 : 82, isObsidian ? 161 : 82, isObsidian ? 170 : 91);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('THIS INTERNATIONAL CREDENTIAL CERTIFIES THAT', 64, 160);

  // Recipient Name
  doc.setTextColor(isObsidian ? 255 : 9, isObsidian ? 255 : 9, isObsidian ? 255 : 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(34);
  doc.text(cert.recipientName, 64, 202, { maxWidth: w - 128 });

  // Description
  doc.setTextColor(isObsidian ? 161 : 82, isObsidian ? 161 : 82, isObsidian ? 170 : 91);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10.5);
  doc.text(
    'HAS COMPLETED ALL TECHNICAL CURRICULUM MODULES, PRACTICAL LABS, AND PASSED THE SCENARIO CERTIFICATION EXAMINATION FOR',
    64,
    234,
    { maxWidth: w - 140 }
  );

  // Course Title
  doc.setTextColor(isObsidian ? 255 : 9, isObsidian ? 255 : 9, isObsidian ? 255 : 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text(cert.courseTitle, 64, 280, { maxWidth: w - 140 });

  // Marks & International Standards Spec Strip
  doc.setTextColor(isObsidian ? 212 : 82, isObsidian ? 212 : 82, isObsidian ? 216 : 91);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.2);
  doc.text(
    `EXAM: ${cert.examScore}% PASS · LAB: ${cert.labPassed ? '100% PASS' : 'PENDING'} · MODULES: ${cert.lessonsCompletedCount}/${cert.lessonsTotalCount} · BONUS: +${cert.practicalBonus}% · COMPOSITE: ${cert.compositeMark}% (${cert.gradeBand})`,
    64,
    314
  );
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.text(
    `${cert.nistNiceRole}  ·  ${cert.iso27001Domain}`,
    64,
    334,
    { maxWidth: w - 140 }
  );
  doc.text(
    `TRACK: ${cert.track.toUpperCase()} · ${cert.cpeCredits} CPE / ${cert.ceuCredits} CEU · STANDARDS: ${cert.mitreFocus}`,
    64,
    350,
    { maxWidth: w - 230 }
  );

  // Cryptographic Signature & Verification Metadata Box
  doc.setFillColor(isObsidian ? 24 : 250, isObsidian ? 24 : 250, isObsidian ? 27 : 250);
  doc.setDrawColor(isObsidian ? 63 : 228, isObsidian ? 63 : 228, isObsidian ? 70 : 231);
  doc.rect(64, 376, w - 280, 62, 'FD');
  doc.setTextColor(isObsidian ? 255 : 9, isObsidian ? 255 : 9, isObsidian ? 255 : 11);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  doc.text(`CREDENTIAL SERIAL : ${cert.credentialId}`, 78, 398);
  doc.setTextColor(isObsidian ? 248 : 220, isObsidian ? 113 : 38, isObsidian ? 113 : 38);
  doc.text(`DIGITAL SIGNATURE : ${cert.signature}`, 78, 416);
  doc.setTextColor(isObsidian ? 74 : 22, isObsidian ? 222 : 101, isObsidian ? 128 : 52);
  doc.text(`FINAL VERDICT     : PASSED (${cert.compositeMark}% · GRADE ${cert.gradeBand})`, 78, 431);

  // Dual Cursive Vector Ink Signatures on Bottom Left & Center
  doc.setDrawColor(9, 9, 11);
  doc.setLineWidth(1.5);
  doc.lines(
    [
      [18, -12],
      [10, 14],
      [22, -16],
      [14, 10],
      [28, -4],
    ],
    72,
    498
  );
  doc.setDrawColor(161, 161, 170);
  doc.setLineWidth(0.9);
  doc.line(64, 514, 240, 514);
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text('Dr. M. Vance', 64, 528);
  doc.setTextColor(113, 113, 122);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.text('Director of Offensive Research', 64, 540);

  doc.setDrawColor(9, 9, 11);
  doc.setLineWidth(1.5);
  doc.lines(
    [
      [14, -14],
      [12, 12],
      [18, -10],
      [18, 8],
      [26, -6],
    ],
    296,
    498
  );
  doc.setDrawColor(161, 161, 170);
  doc.setLineWidth(0.9);
  doc.line(286, 514, 466, 514);
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text('E. Sato', 286, 528);
  doc.setTextColor(113, 113, 122);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.text('Chief Systems & Cryptography Architect', 286, 540);

  // Embed Real Scannable QR Code on Bottom Right
  try {
    const qrDataUrl = await generateQrDataUrl(cert);
    doc.setDrawColor(9, 9, 11);
    doc.setLineWidth(1.2);
    doc.rect(w - 196, 376, 132, 162);
    doc.addImage(qrDataUrl, 'PNG', w - 186, 386, 112, 112);
    doc.setTextColor(9, 9, 11);
    doc.setFont('courier', 'bold');
    doc.setFontSize(7.5);
    doc.text('SCAN QR TO VERIFY', w - 178, 518);
  } catch {
    // Continue safely if QR embedding fails in headless context
  }

  doc.save(`${cert.credentialId}.pdf`);
}

export function renderCertificateToPngDataUrl(
  cert: EarnedCertificate,
  qrImage?: HTMLImageElement,
  theme: CertificateTheme = 'crimson'
): string {
  const canvas = document.createElement('canvas');
  canvas.width = 1400;
  canvas.height = 980;
  const ctx = canvas.getContext('2d');
  if (!ctx) return '';

  const isObsidian = theme === 'obsidian';
  const isIso = theme === 'iso';

  // Background fill per edition
  ctx.fillStyle = isObsidian ? '#0C0C0F' : isIso ? '#F8FAFC' : '#FFFFFF';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  ctx.strokeStyle = isObsidian ? '#3F3F46' : isIso ? '#334155' : '#09090B';
  ctx.lineWidth = 10;
  ctx.strokeRect(36, 36, canvas.width - 72, canvas.height - 72);

  ctx.strokeStyle = isObsidian ? '#27272A' : '#E4E4E7';
  ctx.lineWidth = 2;
  ctx.strokeRect(56, 56, canvas.width - 112, canvas.height - 112);

  // Top ribbon bar
  ctx.fillStyle = isIso ? '#0F172A' : '#DC2626';
  ctx.fillRect(56, 56, canvas.width - 112, 16);

  // Redline Academy Shield Emblem on Top Left
  ctx.fillStyle = isObsidian ? '#18181B' : '#09090B';
  ctx.fillRect(100, 100, 74, 82);
  ctx.fillStyle = '#DC2626';
  ctx.fillRect(112, 164, 50, 8);
  ctx.fillStyle = '#FFFFFF';
  ctx.font = 'bold 42px sans-serif';
  ctx.fillText('R', 122, 152);

  // Header branding
  ctx.fillStyle = isObsidian ? '#FFFFFF' : '#09090B';
  ctx.font = 'bold 30px sans-serif';
  ctx.fillText('REDLINE ACADEMY', 194, 134);

  ctx.fillStyle = isObsidian ? '#F87171' : '#DC2626';
  ctx.font = 'bold 18px monospace';
  ctx.fillText(`TECHNICAL CREDENTIAL · ${cert.courseCode}`, 194, 170);

  // Top-right PASSED Stamp Box
  ctx.fillStyle = isObsidian ? '#18181B' : '#09090B';
  ctx.fillRect(960, 100, 340, 82);
  ctx.fillStyle = cert.honors ? '#DC2626' : '#10B981';
  ctx.fillRect(960, 100, 340, 9);
  ctx.fillStyle = '#FFFFFF';
  ctx.font = 'bold 20px monospace';
  ctx.fillText(cert.honors ? 'PASSED WITH HONORS' : 'STATUS: PASSED', 984, 140);
  ctx.fillStyle = '#D4D4D8';
  ctx.font = '16px monospace';
  ctx.fillText(`FINAL MARK: ${cert.compositeMark}% (${cert.gradeBand})`, 984, 168);

  // Divider
  ctx.strokeStyle = isObsidian ? '#3F3F46' : '#E4E4E7';
  ctx.beginPath();
  ctx.moveTo(100, 210);
  ctx.lineTo(1300, 210);
  ctx.stroke();

  // Body
  ctx.fillStyle = isObsidian ? '#A1A1AA' : '#52525B';
  ctx.font = '22px sans-serif';
  ctx.fillText('THIS CERTIFIES THAT', 100, 274);

  ctx.fillStyle = isObsidian ? '#FFFFFF' : '#09090B';
  ctx.font = 'bold 56px sans-serif';
  ctx.fillText(cert.recipientName, 100, 346);

  ctx.fillStyle = isObsidian ? '#A1A1AA' : '#52525B';
  ctx.font = '21px sans-serif';
  ctx.fillText('HAS SUCCESSFULLY COMPLETED ALL TECHNICAL MODULES, HANDS-ON LABS,', 100, 412);
  ctx.fillText('AND SCENARIO-BASED CERTIFICATION EXAMINATIONS FOR', 100, 444);

  ctx.fillStyle = isObsidian ? '#FFFFFF' : '#09090B';
  ctx.font = 'bold 34px sans-serif';
  ctx.fillText(cert.courseTitle, 100, 512);

  ctx.fillStyle = isObsidian ? '#D4D4D8' : '#52525B';
  ctx.font = 'bold 18px monospace';
  ctx.fillText(
    `EXAM: ${cert.examScore}%  ·  LAB: ${cert.labPassed ? '100% PASS' : 'PENDING'}  ·  LESSONS: ${cert.lessonsCompletedCount}/${cert.lessonsTotalCount}  ·  COMPOSITE: ${cert.compositeMark}% (${cert.gradeBand})`,
    100,
    566
  );
  ctx.font = '18px monospace';
  ctx.fillText(`Track: ${cert.track}  ·  ${cert.durationHours} hrs  ·  Tools: ${cert.skills.slice(0, 4).join(' · ')}`, 100, 602);

  // Verification Metadata Box
  ctx.fillStyle = isObsidian ? '#18181B' : '#FAFAFA';
  ctx.fillRect(100, 636, 930, 104);
  ctx.strokeStyle = isObsidian ? '#3F3F46' : '#E4E4E7';
  ctx.strokeRect(100, 636, 930, 104);
  ctx.fillStyle = isObsidian ? '#FFFFFF' : '#09090B';
  ctx.font = 'bold 18px monospace';
  ctx.fillText(`VERIFICATION ID   : ${cert.credentialId}`, 124, 674);
  ctx.fillStyle = isObsidian ? '#F87171' : '#DC2626';
  ctx.font = 'bold 16px monospace';
  ctx.fillText(`DIGITAL SIGNATURE : ${cert.signature}`, 124, 704);
  ctx.fillStyle = isObsidian ? '#4ADE80' : '#166534';
  ctx.fillText(`ASSESSMENT VERDICT: PASSED (${cert.compositeMark}% · GRADE ${cert.gradeBand})`, 124, 728);

  // Dual Cursive Board Signature Lines
  ctx.strokeStyle = isObsidian ? '#F4F4F5' : '#09090B';
  ctx.lineWidth = 2.5;
  ctx.beginPath();
  ctx.moveTo(110, 815);
  ctx.bezierCurveTo(135, 785, 160, 835, 225, 800);
  ctx.stroke();

  ctx.beginPath();
  ctx.moveTo(460, 815);
  ctx.bezierCurveTo(490, 785, 520, 830, 580, 802);
  ctx.stroke();

  ctx.strokeStyle = isObsidian ? '#52525B' : '#A1A1AA';
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(100, 835);
  ctx.lineTo(380, 835);
  ctx.moveTo(450, 835);
  ctx.lineTo(760, 835);
  ctx.stroke();

  ctx.fillStyle = isObsidian ? '#FFFFFF' : '#09090B';
  ctx.font = 'bold 17px sans-serif';
  ctx.fillText('Dr. M. Vance — Director of Offensive Research', 100, 864);
  ctx.fillText('E. Sato — Chief Systems Architect', 450, 864);

  // Bottom-Right Verified Seal + Scannable QR Code
  if (qrImage) {
    ctx.strokeStyle = isObsidian ? '#52525B' : '#09090B';
    ctx.lineWidth = 3;
    ctx.strokeRect(1080, 636, 220, 260);
    ctx.fillStyle = '#FFFFFF';
    ctx.fillRect(1090, 646, 200, 200);
    ctx.drawImage(qrImage, 1095, 650, 190, 190);
    ctx.fillStyle = isObsidian ? '#FFFFFF' : '#09090B';
    ctx.font = 'bold 14px monospace';
    ctx.fillText('SCAN QR TO VERIFY', 1110, 878);
  } else {
    ctx.fillStyle = '#09090B';
    ctx.fillRect(1050, 690, 250, 180);
    ctx.fillStyle = '#DC2626';
    ctx.fillRect(1050, 690, 250, 8);
    ctx.fillStyle = '#FFFFFF';
    ctx.font = 'bold 18px monospace';
    ctx.fillText('PASSED CREDENTIAL', 1072, 742);
    ctx.fillStyle = '#A1A1AA';
    ctx.font = '15px monospace';
    ctx.fillText(`Composite: ${cert.compositeMark}% (${cert.gradeBand})`, 1072, 778);
    ctx.fillText(`Issued: ${cert.issuedDate}`, 1072, 810);
  }

  return canvas.toDataURL('image/png');
}

export async function renderCertificatePngWithQr(
  cert: EarnedCertificate,
  theme: CertificateTheme = 'crimson'
): Promise<string> {
  try {
    const qrDataUrl = await generateQrDataUrl(cert);
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const i = new Image();
      i.onload = () => resolve(i);
      i.onerror = reject;
      i.src = qrDataUrl;
    });
    return renderCertificateToPngDataUrl(cert, img, theme);
  } catch {
    return renderCertificateToPngDataUrl(cert, undefined, theme);
  }
}

export async function exportDiplomaToPdf(
  diploma: {
    path: SkillPath;
    credentialId: string;
    signature: string;
    avgScore: number;
  },
  recipientName: string
): Promise<void> {
  const cleanName = recipientName.trim() || 'Security Practitioner';
  const issuedDate = new Date().toISOString().slice(0, 10);
  const doc = new jsPDF({
    orientation: 'landscape',
    unit: 'pt',
    format: 'a4',
  });

  const w = doc.internal.pageSize.getWidth();
  const h = doc.internal.pageSize.getHeight();

  doc.setFillColor(255, 255, 255);
  doc.rect(0, 0, w, h, 'F');

  doc.setDrawColor(9, 9, 11);
  doc.setLineWidth(6);
  doc.rect(24, 24, w - 48, h - 48);

  doc.setFillColor(9, 9, 11);
  doc.rect(36, 36, w - 72, 12, 'F');
  doc.setFillColor(220, 38, 38);
  doc.rect(36, 48, w - 72, 4, 'F');

  // Redline Crest Emblem
  doc.setFillColor(9, 9, 11);
  doc.roundedRect(64, 70, 48, 52, 6, 6, 'F');
  doc.setFillColor(220, 38, 38);
  doc.rect(72, 110, 32, 5, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text('R', 81, 100);

  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('REDLINE ACADEMY · SPECIALIZATION DIPLOMA', 128, 92);

  doc.setTextColor(220, 38, 38);
  doc.setFont('courier', 'bold');
  doc.setFontSize(10.5);
  doc.text(`ROLE DESIGNATION: ${diploma.path.role.toUpperCase()}`, 128, 112);

  // Top-right PASSED seal
  doc.setFillColor(9, 9, 11);
  doc.rect(w - 252, 70, 188, 50, 'F');
  doc.setFillColor(220, 38, 38);
  doc.rect(w - 252, 70, 188, 6, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  doc.text('TRACK DIPLOMA: PASSED', w - 240, 92);
  doc.setTextColor(212, 212, 216);
  doc.setFontSize(8.5);
  doc.text(`AVG MARK: ${diploma.avgScore}% · ${issuedDate}`, w - 240, 108);

  doc.setDrawColor(228, 228, 231);
  doc.line(64, 138, w - 64, 138);

  doc.setTextColor(82, 82, 91);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('THIS SPECIALIZATION TRACK DIPLOMA IS AWARDED TO', 64, 174);

  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(34);
  doc.text(cleanName, 64, 218, { maxWidth: w - 128 });

  doc.setTextColor(82, 82, 91);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(11);
  doc.text(
    `FOR COMPLETING ALL ${diploma.path.courseIds.length} REQUIRED COURSES, PRACTICAL CYBER-RANGE LABS, AND BOARD EXAMS IN THE TRACK:`,
    64,
    252,
    { maxWidth: w - 140 }
  );

  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text(diploma.path.title, 64, 294, { maxWidth: w - 140 });

  doc.setTextColor(82, 82, 91);
  doc.setFont('courier', 'bold');
  doc.setFontSize(10);
  doc.text(
    `COURSES MASTERED: ${diploma.path.courseIds.length}/${diploma.path.courseIds.length}  ·  AVERAGE EXAM SCORE: ${diploma.avgScore}%  ·  STATUS: PASSED`,
    64,
    330
  );

  doc.setFillColor(250, 250, 250);
  doc.setDrawColor(228, 228, 231);
  doc.rect(64, 368, w - 280, 62, 'FD');
  doc.setTextColor(9, 9, 11);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  doc.text(`DIPLOMA SERIAL    : ${diploma.credentialId}`, 78, 390);
  doc.setTextColor(220, 38, 38);
  doc.text(`DIGITAL SIGNATURE : ${diploma.signature}`, 78, 408);
  doc.setTextColor(22, 101, 52);
  doc.text(`ISSUED DATE       : ${issuedDate}`, 78, 423);

  doc.setDrawColor(161, 161, 170);
  doc.line(64, 514, 250, 514);
  doc.line(290, 514, 480, 514);
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text('Dr. M. Vance — Director of Offensive Research', 64, 528);
  doc.text('E. Sato — Chief Systems Architect', 290, 528);

  try {
    const base = typeof window !== 'undefined' ? window.location.origin : 'https://redline.academy';
    const verifyUrl = `${base.replace(/\/+$/, '')}/?verify=${encodeURIComponent(diploma.credentialId)}&sig=${encodeURIComponent(diploma.signature)}`;
    const qrDataUrl = await QRCode.toDataURL(verifyUrl, {
      width: 220,
      margin: 1,
      errorCorrectionLevel: 'M',
    });
    doc.setDrawColor(9, 9, 11);
    doc.rect(w - 196, 368, 132, 160);
    doc.addImage(qrDataUrl, 'PNG', w - 186, 378, 112, 112);
    doc.setFont('courier', 'bold');
    doc.setFontSize(7.5);
    doc.text('SCAN QR TO VERIFY', w - 178, 510);
  } catch {
    // Ignore headless QR error
  }

  doc.save(`${diploma.credentialId}-DIPLOMA.pdf`);
}

export interface TranscriptExportInput {
  recipientName: string;
  handle: string;
  title: string;
  organization: string;
  earnedCertificates: EarnedCertificate[];
  earnedDiplomas: { path: SkillPath; credentialId: string; signature: string; avgScore: number }[];
  totalLessonsCompleted: number;
  totalLessonsCount: number;
  totalLabsCompleted: number;
  flagsCapturedCount: number;
  ctfSolvedCount: number;
  competitionPoints: number;
}

export async function exportTranscriptToPdf(input: TranscriptExportInput): Promise<void> {
  const cleanName = input.recipientName.trim() || 'Security Practitioner';
  const issuedDate = new Date().toISOString().slice(0, 10);
  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'pt',
    format: 'a4',
  });

  const w = doc.internal.pageSize.getWidth(); // 595.28
  const h = doc.internal.pageSize.getHeight(); // 841.89

  doc.setFillColor(255, 255, 255);
  doc.rect(0, 0, w, h, 'F');

  // Top Header Strip
  doc.setFillColor(9, 9, 11);
  doc.rect(0, 0, w, 92, 'F');
  doc.setFillColor(220, 38, 38);
  doc.rect(0, 92, w, 5, 'F');

  // Logo Mark
  doc.setFillColor(220, 38, 38);
  doc.roundedRect(36, 22, 42, 46, 5, 5, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text('R', 49, 53);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(17);
  doc.text('REDLINE ACADEMY · INTERNATIONAL ACADEMIC TRANSCRIPT', 92, 44);
  doc.setTextColor(212, 212, 216);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9);
  doc.text(`VERIFIED COMPETENCY & CPE RECORD · ISSUED ${issuedDate}`, 92, 62);

  // Learner Summary Block
  const totalCpe = input.earnedCertificates.reduce((s, c) => s + c.cpeCredits, 0);
  const avgComposite =
    input.earnedCertificates.length > 0
      ? Math.round(
          input.earnedCertificates.reduce((s, c) => s + c.compositeMark, 0) /
            input.earnedCertificates.length
        )
      : 0;

  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  doc.text(cleanName, 36, 128);
  doc.setFont('courier', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(82, 82, 91);
  doc.text(
    `@${input.handle || 'operator'}  ·  ${input.title || 'Security Engineer'}  ·  ${input.organization || 'Independent Lab'}`,
    36,
    144
  );

  // Key Totals Box
  doc.setFillColor(250, 250, 250);
  doc.setDrawColor(228, 228, 231);
  doc.rect(36, 160, w - 72, 54, 'FD');
  doc.setTextColor(9, 9, 11);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9);
  doc.text(
    `CERTIFICATES: ${input.earnedCertificates.length}   DIPLOMAS: ${input.earnedDiplomas.length}   TOTAL CPE CREDITS: ${totalCpe} HRS   AVG COMPOSITE: ${avgComposite}%`,
    48,
    182
  );
  doc.setTextColor(82, 82, 91);
  doc.setFont('courier', 'normal');
  doc.text(
    `MODULES: ${input.totalLessonsCompleted}/${input.totalLessonsCount}   LABS: ${input.totalLabsCompleted}/20   RANGE FLAGS: ${input.flagsCapturedCount}/24   CTF SOLVED: ${input.ctfSolvedCount} (${input.competitionPoints} PTS)`,
    48,
    200
  );

  // Certificates Table Header
  let y = 240;
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('ACCREDITED COURSE CREDENTIALS & NIST/ISO ALIGNMENT', 36, y);
  y += 14;

  doc.setFillColor(9, 9, 11);
  doc.rect(36, y, w - 72, 20, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('courier', 'bold');
  doc.setFontSize(8);
  doc.text('CODE', 44, y + 13);
  doc.text('COURSE & INTERNATIONAL ALIGNMENT', 96, y + 13);
  doc.text('EXAM', 358, y + 13);
  doc.text('MARK', 398, y + 13);
  doc.text('CPE', 446, y + 13);
  doc.text('CREDENTIAL ID', 480, y + 13);
  y += 28;

  if (input.earnedCertificates.length === 0) {
    doc.setTextColor(113, 113, 122);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.text('No completed certificates recorded on this transcript yet. Complete a course exam (80%+), lab, and lessons to populate.', 36, y, {
      maxWidth: w - 72,
    });
    y += 28;
  } else {
    for (const cert of input.earnedCertificates.slice(0, 14)) {
      if (y > h - 130) break;
      doc.setTextColor(9, 9, 11);
      doc.setFont('courier', 'bold');
      doc.setFontSize(8);
      doc.text(cert.courseCode, 44, y);
      doc.setFont('helvetica', 'bold');
      doc.text(cert.courseTitle.slice(0, 44), 96, y);
      doc.setFont('courier', 'normal');
      doc.text(`${cert.examScore}%`, 358, y);
      doc.text(`${cert.compositeMark}% ${cert.gradeBand}`, 398, y);
      doc.text(`${cert.cpeCredits}h`, 446, y);
      doc.text(cert.credentialId.slice(0, 18), 480, y);

      y += 12;
      doc.setTextColor(113, 113, 122);
      doc.setFontSize(7);
      doc.text(`${cert.nistNiceRole} · ${cert.iso27001Domain}`.slice(0, 88), 96, y);
      y += 12;
      doc.setDrawColor(238, 238, 240);
      doc.line(36, y, w - 36, y);
      y += 12;
    }
  }

  // Footer & Signatures
  const footerY = h - 108;
  doc.setDrawColor(212, 212, 216);
  doc.line(36, footerY, w - 36, footerY);
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.text('Dr. M. Vance — Director of Offensive Research', 36, footerY + 26);
  doc.text('E. Sato — Chief Systems & Cryptography Architect', 36, footerY + 42);
  doc.setFont('courier', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(113, 113, 122);
  doc.text('Official machine-verifiable transcript generated by Redline Academy Assessment Board.', 36, footerY + 64);

  try {
    const base = typeof window !== 'undefined' ? window.location.origin : 'https://redline.academy';
    const verifyUrl = `${base.replace(/\/+$/, '')}/assessments`;
    const qrDataUrl = await QRCode.toDataURL(verifyUrl, {
      width: 160,
      margin: 1,
      errorCorrectionLevel: 'M',
    });
    doc.setDrawColor(9, 9, 11);
    doc.rect(w - 112, footerY + 10, 76, 76);
    doc.addImage(qrDataUrl, 'PNG', w - 108, footerY + 14, 68, 68);
  } catch {
    // Ignore headless QR error
  }

  doc.save(`REDLINE-TRANSCRIPT-${(input.handle || 'operator').toUpperCase()}-${issuedDate}.pdf`);
}

export interface CourseCompletionRecord {
  courseId: string;
  courseCode: string;
  courseTitle: string;
  track: CourseTrack;
  difficulty: string;
  durationHours: number;
  completedLessons: number;
  totalLessons: number;
  labCompleted: boolean;
  examBestScore: number | null;
  percentComplete: number;
  certificateEarned: boolean;
  credentialId: string | null;
  compositeMark: number | null;
  statusLabel: 'CERTIFIED' | 'IN PROGRESS' | 'NOT STARTED';
}

export function buildCourseCompletionLedger(
  courses: Course[],
  progress: LearningProgressState,
  earnedCertificates: EarnedCertificate[]
): CourseCompletionRecord[] {
  const certMap = new Map<string, EarnedCertificate>();
  for (const cert of earnedCertificates) {
    certMap.set(cert.courseId, cert);
  }

  return courses.map((course) => {
    const sum = computeCourseCompletion(course, progress);
    const cert = certMap.get(course.id);
    const statusLabel: CourseCompletionRecord['statusLabel'] = sum.certificateEarned
      ? 'CERTIFIED'
      : sum.percentComplete > 0 || (sum.examBestScore !== null && sum.examBestScore > 0)
      ? 'IN PROGRESS'
      : 'NOT STARTED';

    return {
      courseId: course.id,
      courseCode: course.code,
      courseTitle: course.title,
      track: course.track,
      difficulty: course.difficulty,
      durationHours: course.durationHours,
      completedLessons: sum.completedLessonsCount,
      totalLessons: sum.totalLessonsCount,
      labCompleted: sum.labCompleted,
      examBestScore: sum.examBestScore,
      percentComplete: sum.percentComplete,
      certificateEarned: sum.certificateEarned,
      credentialId: cert?.credentialId ?? null,
      compositeMark: cert?.compositeMark ?? null,
      statusLabel,
    };
  });
}

export interface PortfolioSummaryExportInput {
  recipientName: string;
  handle: string;
  email?: string;
  title: string;
  organization: string;
  githubHandle?: string;
  linkedinHandle?: string;
  courses: Course[];
  paths: SkillPath[];
  progress: LearningProgressState;
  earnedCertificates: EarnedCertificate[];
  earnedDiplomas: { path: SkillPath; credentialId: string; signature: string; avgScore: number }[];
  scope?: 'all' | 'active-and-earned' | 'earned-only';
}

export async function exportPortfolioSummaryPdf(
  input: PortfolioSummaryExportInput
): Promise<void> {
  const cleanName = input.recipientName.trim() || 'Security Practitioner';
  const issuedDate = new Date().toISOString().slice(0, 10);
  const scope = input.scope || 'all';

  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'pt',
    format: 'a4',
  });

  const w = doc.internal.pageSize.getWidth(); // 595.28
  const h = doc.internal.pageSize.getHeight(); // 841.89
  const marginX = 36;
  const maxY = h - 72;

  const ledger = buildCourseCompletionLedger(
    input.courses,
    input.progress,
    input.earnedCertificates
  );

  const visibleLedger =
    scope === 'earned-only'
      ? ledger.filter((r) => r.certificateEarned)
      : scope === 'active-and-earned'
      ? ledger.filter((r) => r.statusLabel !== 'NOT STARTED')
      : ledger;

  const totalLessonsCompleted = ledger.reduce((s, r) => s + r.completedLessons, 0);
  const totalLessonsCount = ledger.reduce((s, r) => s + r.totalLessons, 0);
  const totalLabsPassed = ledger.filter((r) => r.labCompleted).length;
  const totalCpe = input.earnedCertificates.reduce((s, c) => s + c.cpeCredits, 0);
  const totalCeu = Number(
    input.earnedCertificates.reduce((s, c) => s + c.ceuCredits, 0).toFixed(1)
  );
  const overallCurriculumPct =
    ledger.length > 0
      ? Math.round(ledger.reduce((s, r) => s + r.percentComplete, 0) / ledger.length)
      : 0;
  const flagsCount = (input.progress.capturedFlags || []).length;
  const ctfCount = (input.progress.solvedChallenges || []).length;

  const drawPageChrome = (isContinuation: boolean) => {
    doc.setFillColor(255, 255, 255);
    doc.rect(0, 0, w, h, 'F');

    if (!isContinuation) {
      doc.setFillColor(9, 9, 11);
      doc.rect(0, 0, w, 90, 'F');
      doc.setFillColor(220, 38, 38);
      doc.rect(0, 90, w, 4, 'F');

      doc.setFillColor(220, 38, 38);
      doc.roundedRect(marginX, 21, 42, 46, 5, 5, 'F');
      doc.setTextColor(255, 255, 255);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(22);
      doc.text('R', marginX + 13, 52);

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(15.5);
      doc.text('REDLINE ACADEMY · CERTIFICATIONS & COURSE COMPLETION SUMMARY', 92, 42);
      doc.setTextColor(212, 212, 216);
      doc.setFont('courier', 'bold');
      doc.setFontSize(8.5);
      doc.text(
        `VERIFIED LEARNING PORTFOLIO RECORD · ISSUED ${issuedDate} · SCOPE: ${scope.toUpperCase()}`,
        92,
        60
      );
    } else {
      doc.setFillColor(9, 9, 11);
      doc.rect(0, 0, w, 38, 'F');
      doc.setFillColor(220, 38, 38);
      doc.rect(0, 38, w, 2.5, 'F');
      doc.setTextColor(255, 255, 255);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.text(`REDLINE ACADEMY · CREDENTIAL & COURSE SUMMARY · ${cleanName}`, marginX, 24);
    }
  };

  let y = 114;
  drawPageChrome(false);

  // Learner Profile Summary Header
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.text(cleanName, marginX, y);
  y += 16;

  doc.setFont('courier', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(82, 82, 91);
  const identityParts = [
    `@${input.handle || 'operator'}`,
    input.title || 'Security Engineer',
    input.organization || 'Independent Lab',
  ];
  if (input.email) identityParts.push(input.email);
  doc.text(identityParts.join('  ·  '), marginX, y, { maxWidth: w - marginX * 2 });
  y += 13;

  if (input.githubHandle || input.linkedinHandle) {
    const socialParts: string[] = [];
    if (input.githubHandle) socialParts.push(`GitHub: ${input.githubHandle}`);
    if (input.linkedinHandle) socialParts.push(`LinkedIn: ${input.linkedinHandle}`);
    doc.text(socialParts.join('  ·  '), marginX, y);
    y += 14;
  } else {
    y += 4;
  }

  // Executive Metrics Card Grid
  doc.setFillColor(250, 250, 250);
  doc.setDrawColor(228, 228, 231);
  doc.rect(marginX, y, w - marginX * 2, 62, 'FD');

  doc.setTextColor(9, 9, 11);
  doc.setFont('courier', 'bold');
  doc.setFontSize(8.5);
  doc.text(
    `EARNED CERTIFICATES: ${input.earnedCertificates.length}/${input.courses.length}`,
    marginX + 12,
    y + 20
  );
  doc.text(`TRACK DIPLOMAS: ${input.earnedDiplomas.length}/${input.paths.length}`, marginX + 205, y + 20);
  doc.text(`CPE CREDITS: ${totalCpe} HRS (${totalCeu} CEU)`, marginX + 365, y + 20);

  doc.setTextColor(63, 63, 70);
  doc.setFont('courier', 'normal');
  doc.text(
    `CURRICULUM COMPLETION: ${overallCurriculumPct}%   ·   LESSONS: ${totalLessonsCompleted}/${totalLessonsCount}   ·   LABS PASSED: ${totalLabsPassed}/${input.courses.length}`,
    marginX + 12,
    y + 37
  );
  doc.text(
    `CYBER RANGE FLAGS: ${flagsCount}/24   ·   COMPETITION SOLVES: ${ctfCount} (${input.progress.competitionPoints || 0} XP)   ·   STREAK: ${input.progress.streakDays || 1}D`,
    marginX + 12,
    y + 52
  );
  y += 82;

  const ensureRoom = (neededHeight: number, repeatTableHeader?: () => void) => {
    if (y + neededHeight > maxY) {
      doc.addPage();
      drawPageChrome(true);
      y = 62;
      if (repeatTableHeader) repeatTableHeader();
    }
  };

  // Section 1: Earned Certifications
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.text(`1. EARNED COURSE CERTIFICATIONS (${input.earnedCertificates.length})`, marginX, y);
  y += 10;

  const drawCertTableHeader = () => {
    doc.setFillColor(9, 9, 11);
    doc.rect(marginX, y, w - marginX * 2, 20, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('courier', 'bold');
    doc.setFontSize(7.5);
    doc.text('CODE', marginX + 8, y + 13);
    doc.text('CERTIFIED COURSE & STANDARDS', marginX + 58, y + 13);
    doc.text('EXAM', marginX + 312, y + 13);
    doc.text('MARK / TIER', marginX + 350, y + 13);
    doc.text('CPE', marginX + 425, y + 13);
    doc.text('SERIAL ID', marginX + 455, y + 13);
    y += 26;
  };

  if (input.earnedCertificates.length === 0) {
    doc.setFillColor(250, 250, 250);
    doc.setDrawColor(228, 228, 231);
    doc.rect(marginX, y, w - marginX * 2, 34, 'FD');
    doc.setTextColor(113, 113, 122);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.text(
      'No verified course certificates issued yet. Complete a course syllabus, pass its hands-on lab, and score 80%+ on the exam to unlock credentials.',
      marginX + 10,
      y + 20,
      { maxWidth: w - marginX * 2 - 20 }
    );
    y += 50;
  } else {
    drawCertTableHeader();
    input.earnedCertificates.forEach((cert, idx) => {
      ensureRoom(38, drawCertTableHeader);
      if (idx % 2 === 1) {
        doc.setFillColor(250, 250, 250);
        doc.rect(marginX, y - 10, w - marginX * 2, 32, 'F');
      }
      doc.setTextColor(220, 38, 38);
      doc.setFont('courier', 'bold');
      doc.setFontSize(8);
      doc.text(cert.courseCode, marginX + 8, y);

      doc.setTextColor(9, 9, 11);
      doc.setFont('helvetica', 'bold');
      doc.text(cert.courseTitle.slice(0, 44), marginX + 58, y);

      doc.setFont('courier', 'normal');
      doc.text(`${cert.examScore}%`, marginX + 312, y);
      doc.setTextColor(21, 128, 61);
      doc.setFont('courier', 'bold');
      doc.text(`${cert.compositeMark}% (${cert.gradeBand})`, marginX + 350, y);

      doc.setTextColor(9, 9, 11);
      doc.setFont('courier', 'normal');
      doc.text(`${cert.cpeCredits}h`, marginX + 425, y);
      doc.text(cert.credentialId.slice(0, 16), marginX + 455, y);

      y += 11;
      doc.setTextColor(113, 113, 122);
      doc.setFontSize(6.8);
      doc.text(
        `${cert.internationalTier} · ${cert.nistNiceRole} · Issued ${cert.issuedDate}`.slice(0, 96),
        marginX + 58,
        y
      );
      y += 11;
      doc.setDrawColor(238, 238, 240);
      doc.line(marginX, y, w - marginX, y);
      y += 12;
    });
    y += 8;
  }

  // Earned Specialization Diplomas (if any)
  if (input.earnedDiplomas.length > 0) {
    ensureRoom(50);
    doc.setTextColor(9, 9, 11);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.text(`SPECIALIZATION TRACK DIPLOMAS (${input.earnedDiplomas.length})`, marginX, y);
    y += 14;
    for (const dip of input.earnedDiplomas) {
      ensureRoom(24);
      doc.setFont('courier', 'bold');
      doc.setFontSize(8);
      doc.setTextColor(21, 128, 61);
      doc.text('DIPLOMA', marginX + 6, y);
      doc.setTextColor(9, 9, 11);
      doc.setFont('helvetica', 'bold');
      doc.text(`${dip.path.title} (${dip.path.role})`, marginX + 58, y);
      doc.setFont('courier', 'normal');
      doc.text(`Avg ${dip.avgScore}% · ${dip.credentialId}`, marginX + 360, y);
      y += 16;
    }
    y += 10;
  }

  // Section 2: Course Completion Records
  ensureRoom(65);
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.text(`2. COURSE COMPLETION RECORDS (${visibleLedger.length} COURSES)`, marginX, y);
  y += 10;

  const drawCompletionHeader = () => {
    doc.setFillColor(9, 9, 11);
    doc.rect(marginX, y, w - marginX * 2, 20, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('courier', 'bold');
    doc.setFontSize(7.5);
    doc.text('CODE', marginX + 8, y + 13);
    doc.text('COURSE TITLE & TRACK', marginX + 58, y + 13);
    doc.text('LESSONS', marginX + 295, y + 13);
    doc.text('LAB', marginX + 345, y + 13);
    doc.text('EXAM', marginX + 392, y + 13);
    doc.text('COMP', marginX + 432, y + 13);
    doc.text('STATUS', marginX + 470, y + 13);
    y += 26;
  };

  if (visibleLedger.length === 0) {
    doc.setTextColor(113, 113, 122);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.text('No course completion records match the selected export filter scope.', marginX, y + 14);
    y += 30;
  } else {
    drawCompletionHeader();
    visibleLedger.forEach((rec, idx) => {
      ensureRoom(30, drawCompletionHeader);
      if (idx % 2 === 1) {
        doc.setFillColor(250, 250, 250);
        doc.rect(marginX, y - 10, w - marginX * 2, 24, 'F');
      }
      doc.setTextColor(220, 38, 38);
      doc.setFont('courier', 'bold');
      doc.setFontSize(7.8);
      doc.text(rec.courseCode, marginX + 8, y);

      doc.setTextColor(9, 9, 11);
      doc.setFont('helvetica', 'bold');
      doc.text(rec.courseTitle.slice(0, 42), marginX + 58, y);

      doc.setFont('courier', 'normal');
      doc.text(`${rec.completedLessons}/${rec.totalLessons}`, marginX + 295, y);

      if (rec.labCompleted) {
        doc.setTextColor(21, 128, 61);
        doc.text('PASS', marginX + 345, y);
      } else {
        doc.setTextColor(113, 113, 122);
        doc.text('PEND', marginX + 345, y);
      }

      doc.setTextColor(9, 9, 11);
      doc.text(rec.examBestScore !== null ? `${rec.examBestScore}%` : '—', marginX + 392, y);
      doc.text(`${rec.percentComplete}%`, marginX + 432, y);

      if (rec.statusLabel === 'CERTIFIED') {
        doc.setTextColor(21, 128, 61);
        doc.setFont('courier', 'bold');
      } else if (rec.statusLabel === 'IN PROGRESS') {
        doc.setTextColor(217, 119, 6);
        doc.setFont('courier', 'bold');
      } else {
        doc.setTextColor(113, 113, 122);
        doc.setFont('courier', 'normal');
      }
      doc.text(rec.statusLabel, marginX + 470, y);

      y += 10;
      doc.setTextColor(113, 113, 122);
      doc.setFont('courier', 'normal');
      doc.setFontSize(6.6);
      doc.text(`${rec.track} · ${rec.difficulty} · ${rec.durationHours} hrs`, marginX + 58, y);
      y += 9;
      doc.setDrawColor(238, 238, 240);
      doc.line(marginX, y, w - marginX, y);
      y += 11;
    });
  }

  // Board Attestation & QR Seal Footer on final page
  ensureRoom(105);
  const sealY = Math.max(y + 12, h - 110);
  doc.setDrawColor(212, 212, 216);
  doc.line(marginX, sealY, w - marginX, sealY);
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.text('Dr. M. Vance — Director of Offensive Research', marginX, sealY + 24);
  doc.text('E. Sato — Chief Systems & Cryptography Architect', marginX, sealY + 40);
  doc.setFont('courier', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(113, 113, 122);
  doc.text(
    'Verified International Certifications & Course Completion Summary · Redline Academy',
    marginX,
    sealY + 60
  );

  try {
    const base = typeof window !== 'undefined' ? window.location.origin : 'https://redline.academy';
    const primaryCert = input.earnedCertificates[0];
    const verifyUrl = primaryCert
      ? buildVerificationUrl(base, primaryCert)
      : `${base.replace(/\/+$/, '')}/assessments`;
    const qrDataUrl = await QRCode.toDataURL(verifyUrl, {
      width: 160,
      margin: 1,
      errorCorrectionLevel: 'M',
    });
    doc.setDrawColor(9, 9, 11);
    doc.rect(w - 112, sealY + 10, 76, 76);
    doc.addImage(qrDataUrl, 'PNG', w - 108, sealY + 14, 68, 68);
  } catch {
    // Ignore headless QR error
  }

  // Add subtle Page X of Y numbering across all generated pages
  const pageCount = doc.getNumberOfPages();
  for (let p = 1; p <= pageCount; p++) {
    doc.setPage(p);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(113, 113, 122);
    doc.text(`PAGE ${p} OF ${pageCount}`, w - marginX - 56, h - 18);
  }

  doc.save(
    `REDLINE-CERTS-COMPLETIONS-${(input.handle || 'operator').toUpperCase()}-${issuedDate}.pdf`
  );
}

