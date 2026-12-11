import test from 'node:test';
import assert from 'node:assert/strict';
import { ALL_COURSES } from '../data/curriculumIndex';
import { getCourseLessonIds } from './courseProgress';
import {
  buildEarnedCertificates,
  buildVerificationUrl,
  computeCredentialChecksum,
  computeCredentialSignature,
  getTrackInternationalStandards,
  verifyCredentialId,
} from './certificateEngine';

test('computeCredentialChecksum, signature, and QR URL generate verifiable credentials', () => {
  const targetCourse = ALL_COURSES[0];
  const lessonIds = getCourseLessonIds(targetCourse);

  const certs = buildEarnedCertificates(
    ALL_COURSES,
    {
      completedLessons: lessonIds,
      completedLabs: [targetCourse.labId],
      examScores: { [targetCourse.id]: 95 },
    },
    'Alex Mercer'
  );

  assert.equal(certs.length, 1);
  assert.equal(certs[0].courseCode, targetCourse.code);
  assert.equal(certs[0].internationalTier, 'Distinction (First Class)');
  assert.ok(certs[0].cpeCredits >= 1);
  assert.ok(certs[0].ceuCredits >= 0.1);
  assert.ok(certs[0].nistNiceRole.length > 0);
  assert.ok(certs[0].iso27001Domain.length > 0);
  assert.equal(
    certs[0].credentialId,
    computeCredentialChecksum(targetCourse.code, 'Alex Mercer', 95)
  );
  assert.ok(certs[0].signature.startsWith('SIG-SHA256-'));
  assert.equal(
    certs[0].signature,
    computeCredentialSignature(
      certs[0].credentialId,
      'Alex Mercer',
      95,
      certs[0].issuedDate
    )
  );

  const checkOk = verifyCredentialId(certs[0].credentialId, certs, certs[0].signature);
  assert.equal(checkOk.valid, true);
  assert.equal(checkOk.certificate?.recipientName, 'Alex Mercer');

  const qrUrl = buildVerificationUrl('https://redline.academy', certs[0]);
  const checkQr = verifyCredentialId(qrUrl, certs);
  assert.equal(checkQr.valid, true);

  const checkTamperedSig = verifyCredentialId(
    certs[0].credentialId,
    certs,
    'SIG-SHA256-0000000000000000'
  );
  assert.equal(checkTamperedSig.valid, false);

  const checkFail = verifyCredentialId('RLA-2026-FAKE-0000', certs);
  assert.equal(checkFail.valid, false);
});

test('practical flags and competition solves apply verified bonus capped at 100 and elevate tier', () => {
  const targetCourse = ALL_COURSES[0];
  const lessonIds = getCourseLessonIds(targetCourse);

  const certs = buildEarnedCertificates(
    ALL_COURSES,
    {
      completedLessons: lessonIds,
      completedLabs: [targetCourse.labId],
      examScores: { [targetCourse.id]: 88 },
      capturedFlags: ['FLAG-1', 'FLAG-2', 'FLAG-3'],
      solvedChallenges: ['CH-1', 'CH-2', 'CH-3'],
    },
    'Nadia Vance'
  );

  assert.equal(certs.length, 1);
  assert.equal(certs[0].practicalBonus, 2);
  assert.equal(certs[0].compositeMark, 94);
  assert.equal(certs[0].internationalTier, 'Distinction (First Class)');

  const aiStd = getTrackInternationalStandards('Emerging Tech & AI');
  assert.ok(aiStd.nistNiceRole.includes('AI'));
  assert.ok(aiStd.mitreFocus.includes('ATLAS'));
});

