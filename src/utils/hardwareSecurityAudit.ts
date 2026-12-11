export interface HardwareFinding {
  severity: 'PASS' | 'WARN' | 'HIGH';
  surface: string;
  attackVector: string;
  defenseControl: string;
  evidence: string;
}

export interface HardwareAuditReport {
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  findings: HardwareFinding[];
  generatedPolicy?: string;
}

export interface UsbDescriptorInput {
  productName: string;
  manufacturerName: string;
  vendorId: number;
  productId: number;
  deviceClass: number;
  interfaceClasses: number[];
  endpointCount: number;
}

export interface BleGattInput {
  deviceName: string;
  deviceId: string;
  services: string[];
  readableCharacteristics: {
    service: string;
    characteristic: string;
    valuePreview: string;
  }[];
  connectedGatt: boolean;
}

export interface PairedDeviceTelemetryInput {
  deviceName: string;
  deviceKind: 'phone' | 'computer' | 'agent' | 'hardware';
  platform: string;
  localIps: string[];
  hardwareSummary: Record<string, unknown>;
}

const RFC1918_OR_LINK_LOCAL_REGEX =
  /^(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})$/;

function scoreToGrade(score: number): HardwareAuditReport['grade'] {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

export function formatUsbHex(num: number): string {
  return num.toString(16).padStart(4, '0');
}

export function usbClassLabel(code: number): string {
  switch (code) {
    case 0x00:
      return 'Defined at Interface Level (0x00)';
    case 0x02:
      return 'CDC Communications / USB Modem (0x02)';
    case 0x03:
      return 'HID Keyboard / Mouse / FIDO (0x03)';
    case 0x08:
      return 'Mass Storage (0x08)';
    case 0x0a:
      return 'CDC-Data Serial / Bulk (0x0A)';
    case 0x0e:
      return 'USB Video / Webcam (0x0E)';
    case 0xe0:
      return 'Wireless / Bluetooth RF Controller (0xE0)';
    case 0xff:
      return 'Vendor-Specific Debug / JTAG / DFU (0xFF)';
    default:
      return `USB Class 0x${code.toString(16).padStart(2, '0').toUpperCase()}`;
  }
}

export function analyzeUsbDescriptorSecurity(input: UsbDescriptorInput): HardwareAuditReport {
  let score = 100;
  const findings: HardwareFinding[] = [];
  const allClasses = new Set<number>([
    ...(input.deviceClass !== 0 ? [input.deviceClass] : []),
    ...input.interfaceClasses,
  ]);
  const vidHex = formatUsbHex(input.vendorId);
  const pidHex = formatUsbHex(input.productId);

  if (allClasses.has(0x03) && allClasses.has(0x08)) {
    score -= 35;
    findings.push({
      severity: 'HIGH',
      surface: 'Composite HID + Mass Storage USB Descriptor',
      attackVector:
        'BadUSB / Keystroke Injection + Auto-Mount Exfiltration: a composite USB microcontroller can emulate both a trusted keyboard and storage volume simultaneously.',
      defenseControl:
        'Block composite HID+MSC devices via USBGuard policy (`reject with-interface all-of { 03:*:* 08:*:* }`) and enforce endpoint allowlisting.',
      evidence: `VID:0x${vidHex} PID:0x${pidHex} exposes interfaces [${Array.from(allClasses)
        .map((c) => `0x${c.toString(16).padStart(2, '0')}`)
        .join(', ')}]`,
    });
  } else if (allClasses.has(0x03)) {
    score -= 18;
    findings.push({
      severity: 'WARN',
      surface: 'USB HID Keyboard/Input Interface (0x03)',
      attackVector:
        'HID Spoofing / Rubber Ducky Injection: unauthenticated USB HID endpoints can inject privileged OS keystrokes as soon as enumerated by the kernel.',
      defenseControl:
        'Enforce screen-lock USB authorization (`usbguard` allowlist by VID:PID + hardware serial) and verify FIDO2/U2F attestation before trusting HID devices.',
      evidence: `${input.productName} exposes HID class 0x03 (${input.endpointCount} endpoints).`,
    });
  }

  if (allClasses.has(0x08)) {
    score -= 18;
    findings.push({
      severity: 'WARN',
      surface: 'USB Mass Storage Class (0x08)',
      attackVector:
        'Data Exfiltration & Filesystem Parser Exploits: untrusted block devices enable silent data staging and malicious partition/FAT/ext4 parser triggers.',
      defenseControl:
        'Apply kernel `usb-storage` block policy or mount removable volumes `noexec,nosuid,nodev,ro` via udev rules unless cryptographically signed.',
      evidence: `Mass Storage interface 0x08 active on VID:0x${vidHex} PID:0x${pidHex}.`,
    });
  }

  if (allClasses.has(0x02) || allClasses.has(0x0a) || allClasses.has(0xff)) {
    score -= 15;
    findings.push({
      severity: 'WARN',
      surface: 'Serial CDC / Vendor DFU & JTAG Interface',
      attackVector:
        'Firmware Tampering & Debug Interface Access: exposed CDC/Vendor endpoints permit bootloader DFU writes, SPI flash reads, or AT/UART console interaction.',
      defenseControl:
        'Verify Secure Boot firmware signatures before flashing, lock production SWD/JTAG fuses, and isolate hardware debuggers in dedicated lab VLANs.',
      evidence: `Debug/Serial class detected (${Array.from(allClasses).map(usbClassLabel).join(' · ')}).`,
    });
  }

  if (findings.length === 0) {
    findings.push({
      severity: 'PASS',
      surface: 'Standard Single-Class USB Peripheral',
      attackVector: 'No high-risk composite HID+Storage or raw vendor debug interface detected.',
      defenseControl: 'Pin exact VID:PID and serial descriptor in host USBGuard allowlist.',
      evidence: `VID:0x${vidHex} PID:0x${pidHex} · ${input.endpointCount} endpoints enumerated.`,
    });
  }

  const ifaceRule =
    input.interfaceClasses.length > 0
      ? input.interfaceClasses
          .map((c) => `${c.toString(16).padStart(2, '0')}:*:*`)
          .join(' ')
      : `${input.deviceClass.toString(16).padStart(2, '0')}:*:*`;

  const generatedPolicy = `allow id ${vidHex}:${pidHex} name "${input.productName.replace(/"/g, '')}" with-interface one-of { ${ifaceRule} }`;

  const clamped = Math.max(0, Math.min(100, score));
  return {
    score: clamped,
    grade: scoreToGrade(clamped),
    findings,
    generatedPolicy,
  };
}

export function analyzeBleGattSecurity(input: BleGattInput): HardwareAuditReport {
  let score = 100;
  const findings: HardwareFinding[] = [];

  if (!input.connectedGatt) {
    score -= 10;
    findings.push({
      severity: 'WARN',
      surface: 'BLE Advertising Identity',
      attackVector:
        'Passive BLE Beacon & MAC Fingerprinting: unencrypted advertisement packets reveal device model and persistent hardware identity unless RPA rotation is enabled.',
      defenseControl:
        'Enable Bluetooth LE Privacy 1.2+ Resolvable Private Addresses (RPA) rotating every 15 minutes with Identity Resolving Keys (IRK).',
      evidence: `Peripheral "${input.deviceName}" (${input.deviceId}) discovered; GATT server connection inactive or declined.`,
    });
  } else {
    const fwExposed = input.readableCharacteristics.some((c) =>
      /firmware|software|hardware|model|manufacturer|serial/i.test(c.characteristic)
    );
    const telemetryExposed = input.readableCharacteristics.some((c) =>
      /battery|heart|temp|device_name/i.test(c.characteristic)
    );

    if (fwExposed) {
      score -= 22;
      findings.push({
        severity: 'HIGH',
        surface: 'Unauthenticated Device Information GATT Service (0x180A)',
        attackVector:
          'Silent Firmware & Hardware CVE Fingerprinting: any nearby BLE scanner can read manufacturer, model, and firmware version without pairing or MITM PIN.',
        defenseControl:
          'Restrict sensitive Device Information / DFU OTA characteristics with `GATT_PERM_READ_ENCRYPTED_MITM` and LE Secure Connections (ECDH P-256).',
        evidence: input.readableCharacteristics
          .filter((c) => /firmware|software|hardware|model|manufacturer|serial/i.test(c.characteristic))
          .map((c) => `${c.characteristic}="${c.valuePreview}"`)
          .join(' · '),
      });
    }

    if (telemetryExposed) {
      score -= 12;
      findings.push({
        severity: 'WARN',
        surface: 'Unauthenticated Telemetry / Battery Characteristic',
        attackVector:
          'Passive Telemetry Sniffing & Tracking: unauthenticated GATT reads leak battery state and device presence over 2.4 GHz BLE channels.',
        defenseControl:
          'Require bonded encrypted link (`Just Works` avoided; use Numeric Comparison or Passkey Entry) before exposing telemetry handles.',
        evidence: input.readableCharacteristics
          .filter((c) => /battery|heart|temp|device_name/i.test(c.characteristic))
          .map((c) => `${c.characteristic}=${c.valuePreview}`)
          .join(' · '),
      });
    }

    if (input.readableCharacteristics.length === 0) {
      findings.push({
        severity: 'PASS',
        surface: 'GATT Characteristic Access Control',
        attackVector: 'Unauthenticated GATT characteristic reads were blocked or absent.',
        defenseControl: 'Maintain authenticated GATT encryption & LE Secure Connections.',
        evidence: `Connected to ${input.services.length} service(s); 0 unauthenticated characteristics exposed.`,
      });
    }
  }

  const clamped = Math.max(0, Math.min(100, score));
  return {
    score: clamped,
    grade: scoreToGrade(clamped),
    findings,
  };
}

export function analyzeUartStreamSecurity(logLines: string[]): HardwareFinding[] {
  const joined = logLines.join('\n');
  const findings: HardwareFinding[] = [];

  if (/hit any key to stop autoboot|u-boot|bootcmd=|bootargs=|init=\/bin\/sh/i.test(joined)) {
    findings.push({
      severity: 'HIGH',
      surface: 'UART Bootloader / U-Boot Console Exposure',
      attackVector:
        'Physical Boot Interrupt (`init=/bin/sh`): an attacker attaching USB-TTL RX/TX pins can interrupt autoboot and inject kernel `bootargs` for an immediate root shell.',
      defenseControl:
        'Compile U-Boot with `CONFIG_BOOTDELAY=-2`, disable interactive CLI on production SKUs, and verify FIT kernel images via hardware Secure Boot OTP fuses.',
      evidence: 'Bootloader / U-Boot / init bootarg signature observed in UART RX stream.',
    });
  }

  if (/(^|\n)\s*(root@|\/ #|bash-\d+\.\d+#)/i.test(joined)) {
    findings.push({
      severity: 'HIGH',
      surface: 'Unauthenticated UART Root Shell',
      attackVector:
        'Passwordless Serial Root Console: hardware serial RX/TX grants direct UID 0 shell access bypassing network firewalls and SSH auth.',
      defenseControl:
        'Disable UART `getty` in production `inittab`/systemd, mask UART RX in Device Tree, and lock JTAG/SWD via OTP eFuses.',
      evidence: 'Root UID 0 prompt detected on UART serial interface.',
    });
  }

  if (/(password=|psk=|wpa_passphrase=|secret=|BEGIN [A-Z ]*PRIVATE KEY|RLA\{)/i.test(joined)) {
    findings.push({
      severity: 'HIGH',
      surface: 'Cleartext Secret / Credential Leak on Serial Bus',
      attackVector:
        'Firmware Log Secret Disclosure: debug UART logging outputs hardcoded credentials, Wi-Fi PSKs, or cryptographic keys over unencrypted copper traces.',
      defenseControl:
        'Strip `LOG_DEBUG` credential prints in release builds and seal runtime keys inside hardware TPM 2.0 or ARM TrustZone Secure Element.',
      evidence: 'Sensitive secret/key pattern matched inside serial RX capture.',
    });
  }

  if (/kernel panic|call trace:|pc is at 0x/i.test(joined)) {
    findings.push({
      severity: 'WARN',
      surface: 'Kernel Pointer / Stack Trace Disclosure',
      attackVector:
        'KASLR Bypass Aid: UART kernel oops output leaks raw kernel memory addresses and register dumps.',
      defenseControl:
        'Set `kernel.kptr_restrict=2` and `kernel.dmesg_restrict=1` via sysctl and disable verbose crash dumps on physical serial consoles.',
      evidence: 'Kernel trace or pointer register dump detected in UART log.',
    });
  }

  if (findings.length === 0) {
    findings.push({
      severity: 'PASS',
      surface: 'UART / JTAG Serial Capture Hygiene',
      attackVector: 'No unauthenticated root prompts, U-Boot autoboot hooks, or cleartext credentials detected in active RX buffer.',
      defenseControl: 'Continue verifying physical serial silence across cold-boot and OTA update cycles.',
      evidence: `Scanned ${logLines.length} serial frame line(s).`,
    });
  }

  return findings;
}

export function evaluatePairedDeviceSecurity(
  device: PairedDeviceTelemetryInput
): HardwareAuditReport {
  let score = 100;
  const findings: HardwareFinding[] = [];

  const privateIps = device.localIps.filter((ip) => RFC1918_OR_LINK_LOCAL_REGEX.test(ip.trim()));
  const mdnsMasked = device.localIps.filter((ip) => ip.trim().endsWith('.local'));

  if (device.deviceKind !== 'agent' && privateIps.length > 0) {
    score -= 22;
    findings.push({
      severity: 'HIGH',
      surface: 'WebRTC ICE RFC1918 LAN IP Exposure',
      attackVector:
        'Internal Subnet Topology Leak: unmasked WebRTC ICE host candidates disclose internal private LAN IPv4 addresses to remote origins without user approval.',
      defenseControl:
        'Enable browser mDNS host-candidate obfuscation (`*.local` UUID masking) and restrict WebRTC ICE to relay/TURN (`iceTransportPolicy: "relay"`) over untrusted VPNs.',
      evidence: `Leaked RFC1918 LAN IPs: ${privateIps.join(', ')}`,
    });
  } else if (device.deviceKind === 'agent' && device.localIps.length > 0) {
    findings.push({
      severity: 'PASS',
      surface: 'Host Network Interface Inventory',
      attackVector: 'Authorized workstation agent explicitly enumerated local interfaces for host-based defensive audit.',
      defenseControl: 'Verify firewall ingress rules drop unused management ports on every discovered interface.',
      evidence: `Workstation interfaces: ${device.localIps.join(', ')}`,
    });
  } else {
    findings.push({
      severity: 'PASS',
      surface: 'WebRTC LAN IP Obfuscation',
      attackVector: 'Remote browser origins cannot harvest raw RFC1918 LAN IPv4 topology via ICE candidates.',
      defenseControl: 'Keep mDNS ICE masking enabled.',
      evidence:
        mdnsMasked.length > 0
          ? `Masked with mDNS candidates (${mdnsMasked.join(', ')})`
          : 'No unmasked private IPv4 ICE candidates exposed.',
    });
  }

  const gpu = String(device.hardwareSummary.gpuRenderer || '');
  if (gpu && gpu !== 'Unavailable' && gpu !== 'Software/Restricted') {
    score -= 10;
    findings.push({
      severity: 'WARN',
      surface: 'WebGL Unmasked Hardware GPU Fingerprint',
      attackVector:
        'Cross-Site Hardware Fingerprinting: `WEBGL_debug_renderer_info` exposes exact silicon vendor/architecture strings (`' +
        gpu.slice(0, 64) +
        '`), enabling stateless device tracking.',
      defenseControl:
        'Isolate sensitive sessions in anti-fingerprinting profiles or sandboxed containers that normalize WebGL renderer strings.',
      evidence: `GPU String: ${gpu.slice(0, 80)}`,
    });
  }

  const batteryStr = String(device.hardwareSummary.battery || '');
  if (batteryStr && batteryStr !== 'n/a') {
    score -= 6;
    findings.push({
      severity: 'WARN',
      surface: 'Battery Status & Power Side-Channel API',
      attackVector:
        'Short-Window Device Correlation: Battery percentage and charging state act as a semi-unique cross-tab correlation identifier.',
      defenseControl:
        'Use modern Safari/Firefox permission boundaries that block `navigator.getBattery()` from remote scripts.',
      evidence: `Exposed reading: ${batteryStr}`,
    });
  }

  const aeadMbps = Number(device.hardwareSummary.aeadMbps || 0);
  if (aeadMbps > 0) {
    findings.push({
      severity: 'PASS',
      surface: 'Hardware AES-256-GCM AEAD Acceleration',
      attackVector:
        'AES-NI / ARMv8 Crypto extensions support high-speed constant-time AEAD without legacy CBC padding oracle vulnerability.',
      defenseControl: 'Enforce TLS 1.3 `TLS_AES_256_GCM_SHA384` across device communications.',
      evidence: `Measured browser WebCrypto AES-256-GCM throughput: ${aeadMbps} MB/s`,
    });
  }

  const clamped = Math.max(0, Math.min(100, score));
  return {
    score: clamped,
    grade: scoreToGrade(clamped),
    findings,
  };
}
