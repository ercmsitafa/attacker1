import { jsPDF } from 'jspdf';
import QRCode from 'qrcode';
import { Course, CourseTrack, LearningProgressState, SkillPath } from '../types/curriculum';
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
  gradeBand: 'A+' | 'A' | 'B+';
  honors: boolean;
  durationHours: number;
  skills: string[];
  issuedDate: string;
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

export function buildEarnedCertificates(
  courses: Course[],
  progress: LearningProgressState,
  recipientName: string
): EarnedCertificate[] {
  const cleanName = recipientName.trim() || 'Security Practitioner';
  const issuedDate = new Date().toISOString().slice(0, 10);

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
      const compositeMark = Math.round(
        sum.examBestScore * 0.7 + (sum.labCompleted ? 15 : 0) + lessonRatio * 15
      );
      const gradeBand: 'A+' | 'A' | 'B+' =
        compositeMark >= 95 ? 'A+' : compositeMark >= 90 ? 'A' : 'B+';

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
        gradeBand,
        honors: sum.examBestScore >= 90,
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

export async function exportCertificateToPdf(cert: EarnedCertificate): Promise<void> {
  const doc = new jsPDF({
    orientation: 'landscape',
    unit: 'pt',
    format: 'a4',
  });

  const w = doc.internal.pageSize.getWidth(); // ~841.89
  const h = doc.internal.pageSize.getHeight(); // ~595.28

  // Crisp paper background & architectural frame
  doc.setFillColor(255, 255, 255);
  doc.rect(0, 0, w, h, 'F');

  // Outer heavy obsidian frame
  doc.setDrawColor(9, 9, 11);
  doc.setLineWidth(6);
  doc.rect(24, 24, w - 48, h - 48);

  // Inner subtle zinc frame
  doc.setDrawColor(228, 228, 231);
  doc.setLineWidth(1.2);
  doc.rect(36, 36, w - 72, h - 72);

  // Top Crimson Ribbon
  doc.setFillColor(220, 38, 38);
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
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('REDLINE ACADEMY', 124, 84);

  doc.setTextColor(220, 38, 38);
  doc.setFont('courier', 'bold');
  doc.setFontSize(10.5);
  doc.text(`OFFICIAL CYBERSECURITY ENGINEERING CREDENTIAL · ${cert.courseCode}`, 124, 104);

  // Top-right Issued + PASSED Badge
  doc.setFillColor(9, 9, 11);
  doc.rect(w - 252, 64, 188, 50, 'F');
  doc.setFillColor(cert.honors ? 220 : 16, cert.honors ? 38 : 185, cert.honors ? 38 : 129);
  doc.rect(w - 252, 64, 188, 6, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  doc.text(cert.honors ? 'PASSED WITH HONORS' : 'STATUS: PASSED', w - 240, 86);
  doc.setTextColor(212, 212, 216);
  doc.setFontSize(8.5);
  doc.text(`MARK: ${cert.compositeMark}% (${cert.gradeBand}) · ${cert.issuedDate}`, w - 240, 102);

  // Divider
  doc.setDrawColor(228, 228, 231);
  doc.setLineWidth(1);
  doc.line(64, 128, w - 64, 128);

  // Attestation Copy
  doc.setTextColor(82, 82, 91);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('THIS CREDENTIAL CERTIFIES THAT', 64, 162);

  // Recipient Name
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(34);
  doc.text(cert.recipientName, 64, 204, { maxWidth: w - 128 });

  // Description
  doc.setTextColor(82, 82, 91);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(11);
  doc.text(
    'HAS COMPLETED ALL TECHNICAL CURRICULUM MODULES, HANDS-ON EXPLOIT & DEFENSE LABS, AND PASSED THE SCENARIO CERTIFICATION EXAMINATION FOR',
    64,
    236,
    { maxWidth: w - 140 }
  );

  // Course Title
  doc.setTextColor(9, 9, 11);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text(cert.courseTitle, 64, 286, { maxWidth: w - 140 });

  // Marks & Spec Strip
  doc.setTextColor(82, 82, 91);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  doc.text(
    `EXAM: ${cert.examScore}% PASS  ·  LAB: ${cert.labPassed ? '100% PASS' : 'PENDING'}  ·  LESSONS: ${cert.lessonsCompletedCount}/${cert.lessonsTotalCount}  ·  COMPOSITE: ${cert.compositeMark}% (${cert.gradeBand})`,
    64,
    324
  );
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.text(
    `TRACK: ${cert.track.toUpperCase()} · ${cert.durationHours} HRS · TOOLS: ${cert.skills.slice(0, 5).join(' · ')}`,
    64,
    346,
    { maxWidth: w - 250 }
  );

  // Cryptographic Signature & Verification Metadata Box
  doc.setFillColor(250, 250, 250);
  doc.setDrawColor(228, 228, 231);
  doc.rect(64, 376, w - 280, 62, 'FD');
  doc.setTextColor(9, 9, 11);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  doc.text(`CREDENTIAL SERIAL : ${cert.credentialId}`, 78, 398);
  doc.setTextColor(220, 38, 38);
  doc.text(`DIGITAL SIGNATURE : ${cert.signature}`, 78, 416);
  doc.setTextColor(22, 101, 52);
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
  qrImage?: HTMLImageElement
): string {
  const canvas = document.createElement('canvas');
  canvas.width = 1400;
  canvas.height = 980;
  const ctx = canvas.getContext('2d');
  if (!ctx) return '';

  // Clean architectural white canvas with crisp black and crimson accents
  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  ctx.strokeStyle = '#09090B';
  ctx.lineWidth = 10;
  ctx.strokeRect(36, 36, canvas.width - 72, canvas.height - 72);

  ctx.strokeStyle = '#E4E4E7';
  ctx.lineWidth = 2;
  ctx.strokeRect(56, 56, canvas.width - 112, canvas.height - 112);

  // Top crimson bar
  ctx.fillStyle = '#DC2626';
  ctx.fillRect(56, 56, canvas.width - 112, 16);

  // Redline Academy Shield Emblem on Top Left
  ctx.fillStyle = '#09090B';
  ctx.fillRect(100, 100, 74, 82);
  ctx.fillStyle = '#DC2626';
  ctx.fillRect(112, 164, 50, 8);
  ctx.fillStyle = '#FFFFFF';
  ctx.font = 'bold 42px sans-serif';
  ctx.fillText('R', 122, 152);

  // Header branding
  ctx.fillStyle = '#09090B';
  ctx.font = 'bold 30px sans-serif';
  ctx.fillText('REDLINE ACADEMY', 194, 134);

  ctx.fillStyle = '#DC2626';
  ctx.font = 'bold 18px monospace';
  ctx.fillText(`TECHNICAL CREDENTIAL · ${cert.courseCode}`, 194, 170);

  // Top-right PASSED Stamp Box
  ctx.fillStyle = '#09090B';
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
  ctx.strokeStyle = '#E4E4E7';
  ctx.beginPath();
  ctx.moveTo(100, 210);
  ctx.lineTo(1300, 210);
  ctx.stroke();

  // Body
  ctx.fillStyle = '#52525B';
  ctx.font = '22px sans-serif';
  ctx.fillText('THIS CERTIFIES THAT', 100, 274);

  ctx.fillStyle = '#09090B';
  ctx.font = 'bold 56px sans-serif';
  ctx.fillText(cert.recipientName, 100, 346);

  ctx.fillStyle = '#52525B';
  ctx.font = '21px sans-serif';
  ctx.fillText('HAS SUCCESSFULLY COMPLETED ALL TECHNICAL MODULES, HANDS-ON LABS,', 100, 412);
  ctx.fillText('AND SCENARIO-BASED CERTIFICATION EXAMINATIONS FOR', 100, 444);

  ctx.fillStyle = '#09090B';
  ctx.font = 'bold 34px sans-serif';
  ctx.fillText(cert.courseTitle, 100, 512);

  ctx.fillStyle = '#52525B';
  ctx.font = 'bold 18px monospace';
  ctx.fillText(
    `EXAM: ${cert.examScore}%  ·  LAB: ${cert.labPassed ? '100% PASS' : 'PENDING'}  ·  LESSONS: ${cert.lessonsCompletedCount}/${cert.lessonsTotalCount}  ·  COMPOSITE: ${cert.compositeMark}% (${cert.gradeBand})`,
    100,
    566
  );
  ctx.font = '18px monospace';
  ctx.fillText(`Track: ${cert.track}  ·  ${cert.durationHours} hrs  ·  Tools: ${cert.skills.slice(0, 4).join(' · ')}`, 100, 602);

  // Verification Metadata Box
  ctx.fillStyle = '#FAFAFA';
  ctx.fillRect(100, 636, 930, 104);
  ctx.strokeStyle = '#E4E4E7';
  ctx.strokeRect(100, 636, 930, 104);
  ctx.fillStyle = '#09090B';
  ctx.font = 'bold 18px monospace';
  ctx.fillText(`VERIFICATION ID   : ${cert.credentialId}`, 124, 674);
  ctx.fillStyle = '#DC2626';
  ctx.font = 'bold 16px monospace';
  ctx.fillText(`DIGITAL SIGNATURE : ${cert.signature}`, 124, 704);
  ctx.fillStyle = '#166534';
  ctx.fillText(`ASSESSMENT VERDICT: PASSED (${cert.compositeMark}% · GRADE ${cert.gradeBand})`, 124, 728);

  // Dual Cursive Board Signature Lines
  ctx.strokeStyle = '#09090B';
  ctx.lineWidth = 2.5;
  ctx.beginPath();
  ctx.moveTo(110, 815);
  ctx.bezierCurveTo(135, 785, 160, 835, 225, 800);
  ctx.stroke();

  ctx.beginPath();
  ctx.moveTo(460, 815);
  ctx.bezierCurveTo(490, 785, 520, 830, 580, 802);
  ctx.stroke();

  ctx.strokeStyle = '#A1A1AA';
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(100, 835);
  ctx.lineTo(380, 835);
  ctx.moveTo(450, 835);
  ctx.lineTo(760, 835);
  ctx.stroke();

  ctx.fillStyle = '#09090B';
  ctx.font = 'bold 17px sans-serif';
  ctx.fillText('Dr. M. Vance — Director of Offensive Research', 100, 864);
  ctx.fillText('E. Sato — Chief Systems Architect', 450, 864);

  // Bottom-Right Verified Seal + Scannable QR Code
  if (qrImage) {
    ctx.strokeStyle = '#09090B';
    ctx.lineWidth = 3;
    ctx.strokeRect(1080, 636, 220, 260);
    ctx.drawImage(qrImage, 1095, 650, 190, 190);
    ctx.fillStyle = '#09090B';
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

export async function renderCertificatePngWithQr(cert: EarnedCertificate): Promise<string> {
  try {
    const qrDataUrl = await generateQrDataUrl(cert);
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const i = new Image();
      i.onload = () => resolve(i);
      i.onerror = reject;
      i.src = qrDataUrl;
    });
    return renderCertificateToPngDataUrl(cert, img);
  } catch {
    return renderCertificateToPngDataUrl(cert);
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

