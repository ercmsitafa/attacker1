import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeBleGattSecurity,
  analyzeUartStreamSecurity,
  analyzeUsbDescriptorSecurity,
  evaluatePairedDeviceSecurity,
} from './hardwareSecurityAudit';

test('analyzeUsbDescriptorSecurity flags BadUSB composite HID + Mass Storage descriptors and emits USBGuard policy', () => {
  const report = analyzeUsbDescriptorSecurity({
    productName: 'Lab Audit Dongle',
    manufacturerName: 'Redline HW',
    vendorId: 0x16c0,
    productId: 0x0486,
    deviceClass: 0x00,
    interfaceClasses: [0x03, 0x08],
    endpointCount: 4,
  });

  assert.equal(report.findings.some((f) => f.severity === 'HIGH' && f.surface.includes('BadUSB'.slice(0, 0) || 'Composite HID')), true);
  assert.ok(report.generatedPolicy?.includes('allow id 16c0:0486'));
  assert.ok(report.score <= 65);
});

test('analyzeBleGattSecurity detects unauthenticated firmware/device information reads', () => {
  const report = analyzeBleGattSecurity({
    deviceName: 'SmartLock-Proto',
    deviceId: 'ble_01',
    services: ['device_information', 'battery_service'],
    readableCharacteristics: [
      { service: 'device_information', characteristic: 'firmware_revision_string', valuePreview: 'v1.0.4-dev' },
      { service: 'battery_service', characteristic: 'battery_level', valuePreview: '87%' },
    ],
    connectedGatt: true,
  });

  assert.equal(report.findings.some((f) => f.severity === 'HIGH' && f.surface.includes('Device Information')), true);
  assert.equal(report.findings.some((f) => f.severity === 'WARN' && f.surface.includes('Battery')), true);
  assert.ok(report.score < 70);
});

test('analyzeUartStreamSecurity flags U-Boot autoboot hooks, root shell, and cleartext secrets', () => {
  const findings = analyzeUartStreamSecurity([
    'U-Boot 2023.04 (Jan 10 2025)',
    'Hit any key to stop autoboot: 3',
    'wpa_passphrase=SuperSecretFactoryKey',
    'root@edge-iot:~# id',
  ]);

  assert.equal(findings.filter((f) => f.severity === 'HIGH').length, 3);
});

test('evaluatePairedDeviceSecurity flags RFC1918 WebRTC leaks on browser clients and recognizes AEAD benchmark', () => {
  const report = evaluatePairedDeviceSecurity({
    deviceName: 'Phone Sensor',
    deviceKind: 'phone',
    platform: 'iPhone',
    localIps: ['192.168.1.42'],
    hardwareSummary: {
      gpuRenderer: 'Apple GPU',
      battery: '92% (Battery)',
      aeadMbps: 640,
    },
  });

  assert.equal(report.findings.some((f) => f.severity === 'HIGH' && f.surface.includes('WebRTC')), true);
  assert.equal(report.findings.some((f) => f.severity === 'PASS' && f.surface.includes('AES-256-GCM')), true);
});
