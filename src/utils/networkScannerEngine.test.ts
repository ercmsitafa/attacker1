import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildExtractedIpPocCommands,
  classifyServiceFromBanner,
  deriveSubnetHosts,
  evaluateHttpPocFindings,
  isCloudMetadataIp,
} from './networkScannerEngine.ts';

test('isCloudMetadataIp strictly blocks link-local 169.254.0.0/16 and multicast ranges', () => {
  assert.equal(isCloudMetadataIp('169.254.169.254'), true);
  assert.equal(isCloudMetadataIp('::ffff:169.254.169.254'), true);
  assert.equal(isCloudMetadataIp('169.254.8.1'), true);
  assert.equal(isCloudMetadataIp('224.0.0.1'), true);
  assert.equal(isCloudMetadataIp('192.168.1.10'), false);
  assert.equal(isCloudMetadataIp('10.10.24.15'), false);
  assert.equal(isCloudMetadataIp('1.1.1.1'), false);
});

test('deriveSubnetHosts enumerates /29 and safely windows large /24 subnets to 64 usable hosts', () => {
  const small = deriveSubnetHosts('192.168.50.1/29', 64);
  assert.equal(small.valid, true);
  assert.equal(small.networkAddress, '192.168.50.0');
  assert.equal(small.broadcastAddress, '192.168.50.7');
  assert.deepEqual(small.hostIps, [
    '192.168.50.1',
    '192.168.50.2',
    '192.168.50.3',
    '192.168.50.4',
    '192.168.50.5',
    '192.168.50.6',
  ]);

  const large = deriveSubnetHosts('192.168.1.42/24', 64);
  assert.equal(large.valid, true);
  assert.equal(large.truncatedTo64, true);
  assert.equal(large.hostIps.length, 64);
  assert.equal(large.hostIps.includes('192.168.1.42'), true);

  const metadataBlocked = deriveSubnetHosts('169.254.169.254/24', 64);
  assert.equal(metadataBlocked.valid, false);
});

test('classifyServiceFromBanner and evaluateHttpPocFindings detect real service exposures and CORS/C2 findings', () => {
  assert.match(classifyServiceFromBanner(22, 'SSH-2.0-OpenSSH_9.2p1 Debian-2'), /SSH \(SSH-2\.0/);
  assert.match(classifyServiceFromBanner(6379, '-NOAUTH Authentication required.'), /Redis/);

  const findings = evaluateHttpPocFindings({
    target: '198.51.100.44',
    openPorts: [
      { port: 6379, open: true, service: 'Redis Key-Value Store', latencyMs: 12, banner: '-NOAUTH' },
      { port: 443, open: true, service: 'HTTPS', latencyMs: 14, banner: '' },
    ],
    tlsProtocol: 'TLSv1.2',
    tlsAuthorized: true,
    certDaysRemaining: 90,
    httpStatus: 200,
    corsAllowOrigin: 'https://poc-audit.example',
    corsAllowCreds: 'true',
    optionsAllow: 'GET, POST, TRACE',
    serverHeader: 'nginx/1.18.0',
    strictTransportSecurity: null,
    contentSecurityPolicy: null,
    xFrameOptions: null,
    securityTxtFound: false,
    feodoThreatMatch: { malware: 'Emotet', port: 443, status: 'online', asName: 'AS12345 Example' },
  });

  assert.ok(findings.some((f) => f.id === 'feodo-c2-match' && f.severity === 'CRITICAL'));
  assert.ok(findings.some((f) => f.id === 'exposed-port-6379' && f.severity === 'CRITICAL'));
  assert.ok(findings.some((f) => f.id === 'cors-credential-reflection' && f.severity === 'HIGH'));
  assert.ok(findings.some((f) => f.id === 'http-methods-exposed'));

  const cmds = buildExtractedIpPocCommands('198.51.100.44', [
    { port: 443, open: true, service: 'HTTPS', latencyMs: 10, banner: '' },
  ]);
  assert.match(cmds.corsPocCmd, /https:\/\/198\.51\.100\.44/);
  assert.match(cmds.tlsAuditCmd, /openssl s_client -connect 198\.51\.100\.44:443/);
});
