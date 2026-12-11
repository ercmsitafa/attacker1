import React, { useEffect, useMemo, useState } from 'react';
import QRCode from 'qrcode';
import {
  Bluetooth,
  Check,
  Copy,
  Cpu,
  ExternalLink,
  Globe,
  Laptop,
  Play,
  QrCode,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  Usb,
  Wifi,
} from 'lucide-react';
import {
  analyzeBleGattSecurity,
  analyzeUartStreamSecurity,
  analyzeUsbDescriptorSecurity,
  evaluatePairedDeviceSecurity,
  formatUsbHex,
  HardwareAuditReport,
  usbClassLabel,
} from '../utils/hardwareSecurityAudit';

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

interface HostInspectResponse {
  hostname: string;
  port: number;
  resolvedIps: string[];
  httpStatus: number | null;
  tls: {
    protocol: string | null;
    cipherName: string | null;
    certSubject: string;
    certIssuer: string;
    validFrom: string;
    validTo: string;
    daysRemaining: number | null;
    authorized: boolean;
    sanCount: number;
  };
  dns: { hasSpf: boolean; hasDmarc: boolean };
  headers: Record<string, string | null>;
  posture: {
    score: number;
    grade: string;
    findings: { severity: 'PASS' | 'WARN' | 'HIGH'; control: string; detail: string }[];
  };
}

interface AuditedUsbEntry {
  productName: string;
  manufacturerName: string;
  vendorId: number;
  productId: number;
  deviceClass: number;
  interfaceClasses: number[];
  endpointCount: number;
  source: 'real-webusb' | 'hardware-lab-sample';
  report: HardwareAuditReport;
}

interface AuditedBleEntry {
  deviceName: string;
  deviceId: string;
  services: string[];
  readableCharacteristics: {
    service: string;
    characteristic: string;
    valuePreview: string;
  }[];
  source: 'real-webbluetooth' | 'hardware-lab-sample';
  report: HardwareAuditReport;
}

interface DeviceBridgeStudioProps {
  onLaunchLocalPairView?: (pairId: string, token: string) => void;
  onPracticeHardwareRange?: (hostId: string, initialCmd?: string) => void;
}

export const DeviceBridgeStudio: React.FC<DeviceBridgeStudioProps> = ({
  onLaunchLocalPairView,
  onPracticeHardwareRange,
}) => {
  const [bridgeTab, setBridgeTab] = useState<'qr-bridge' | 'hardware-bus' | 'host-audit'>('qr-bridge');

  // 1. Live QR Phone / Computer Pairing Bridge state
  const [pairId, setPairId] = useState(() => {
    try {
      const saved = sessionStorage.getItem('redline_bridge_pair_v1');
      return saved ? String(JSON.parse(saved).pairId || '') : '';
    } catch {
      return '';
    }
  });
  const [secretToken, setSecretToken] = useState(() => {
    try {
      const saved = sessionStorage.getItem('redline_bridge_pair_v1');
      return saved ? String(JSON.parse(saved).secretToken || '') : '';
    } catch {
      return '';
    }
  });
  const [qrUrlData, setQrUrlData] = useState('');
  const [bridgeBusy, setBridgeBusy] = useState(false);
  const [devices, setDevices] = useState<PairedDeviceRecord[]>([]);
  const [commands, setCommands] = useState<BridgeCommandRecord[]>([]);
  const [bridgeStatusMsg, setBridgeStatusMsg] = useState('');
  const [copiedAgent, setCopiedAgent] = useState(false);

  // 2. WebUSB / WebSerial / WebBluetooth Hardware Bus state
  const [hwLog, setHwLog] = useState<string[]>([
    'Hardware Bus Console initialized. Connect real USB hardware, serial UART adapters (ESP32/STM32/JTAG), or BLE GATT peripherals for low-level security inspection.',
  ]);
  const [serialBaud, setSerialBaud] = useState(115200);
  const [serialPortRef, setSerialPortRef] = useState<unknown>(null);
  const [serialTxCmd, setSerialTxCmd] = useState('AT+INFO');
  const [usbAudits, setUsbAudits] = useState<AuditedUsbEntry[]>([]);
  const [bleAudits, setBleAudits] = useState<AuditedBleEntry[]>([]);
  const [copiedUsbPolicy, setCopiedUsbPolicy] = useState(false);

  // 3. SSRF-Guarded Authorized Host & IP Posture Inspector state
  const [inspectTarget, setInspectTarget] = useState('cloudflare.com');
  const [inspectBusy, setInspectBusy] = useState(false);
  const [inspectResult, setInspectResult] = useState<HostInspectResponse | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);

  const pairingUrl = useMemo(() => {
    if (!pairId || !secretToken) return '';
    return `${window.location.origin}/?pair=${encodeURIComponent(pairId)}&token=${encodeURIComponent(secretToken)}`;
  }, [pairId, secretToken]);

  useEffect(() => {
    if (!pairingUrl) return;
    void QRCode.toDataURL(pairingUrl, { width: 220, margin: 1 })
      .then(setQrUrlData)
      .catch(() => {});
  }, [pairingUrl]);

  const nodeAgentScript = useMemo(() => {
    if (!pairId || !secretToken) return '';
    const origin = window.location.origin;
    return `node -e "const os=require('os');const ifs=Object.values(os.networkInterfaces()).flat().filter(x=>x&&!x.internal).map(x=>x.address);fetch('${origin}/api/device-bridge/telemetry',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pairId:'${pairId}',token:'${secretToken}',deviceId:'pc_'+os.hostname().replace(/[^a-zA-Z0-9]/g,'_'),deviceName:os.hostname(),deviceKind:'agent',platform:os.platform()+' '+os.arch()+' ('+os.release()+')',localIps:ifs,hardwareSummary:{cpuModel:os.cpus()[0]?.model,cores:os.cpus().length,totalMemGb:(os.totalmem()/1e9).toFixed(1),freeMemGb:(os.freemem()/1e9).toFixed(1),uptimeMin:Math.round(os.uptime()/60)}})}).then(r=>r.json()).then(d=>console.log('Paired to Redline Academy:',d))"`;
  }, [pairId, secretToken]);

  const uartFindings = useMemo(() => analyzeUartStreamSecurity(hwLog), [hwLog]);

  const handleCreateSession = async () => {
    setBridgeBusy(true);
    setBridgeStatusMsg('');
    try {
      const res = await fetch('/api/device-bridge/session', { method: 'POST' });
      const data = (await res.json()) as { pairId: string; secretToken: string; error?: string };
      if (!res.ok) throw new Error(data.error || 'Failed to create pairing session.');
      setPairId(data.pairId);
      setSecretToken(data.secretToken);
      try {
        sessionStorage.setItem(
          'redline_bridge_pair_v1',
          JSON.stringify({ pairId: data.pairId, secretToken: data.secretToken })
        );
      } catch {
        // Ignore storage errors
      }
      setDevices([]);
      setCommands([]);
      const url = `${window.location.origin}/?pair=${encodeURIComponent(data.pairId)}&token=${encodeURIComponent(data.secretToken)}`;
      const qrData = await QRCode.toDataURL(url, { width: 220, margin: 1 });
      setQrUrlData(qrData);
      setBridgeStatusMsg(`Session ${data.pairId} active. Scan the QR code on your phone or run the local host agent.`);
    } catch (err) {
      setBridgeStatusMsg(err instanceof Error ? err.message : 'Unable to start pairing session.');
    } finally {
      setBridgeBusy(false);
    }
  };

  const refreshBridgeStatus = async () => {
    if (!pairId || !secretToken) return;
    try {
      const res = await fetch(
        `/api/device-bridge/status?pairId=${encodeURIComponent(pairId)}&token=${encodeURIComponent(secretToken)}`
      );
      if (!res.ok) return;
      const data = (await res.json()) as {
        devices: PairedDeviceRecord[];
        commands: BridgeCommandRecord[];
      };
      setDevices(data.devices || []);
      setCommands(data.commands || []);
    } catch {
      // Transient polling silence
    }
  };

  useEffect(() => {
    if (!pairId || !secretToken) return;
    void refreshBridgeStatus();
    const timer = window.setInterval(() => {
      void refreshBridgeStatus();
    }, 2200);
    return () => window.clearInterval(timer);
  }, [pairId, secretToken]);

  const handleQueueDeviceCommand = async (
    targetDeviceId: string,
    action: BridgeCommandRecord['action']
  ) => {
    if (!pairId || !secretToken) return;
    try {
      const res = await fetch('/api/device-bridge/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pairId,
          token: secretToken,
          targetDeviceId,
          action,
        }),
      });
      if (res.ok) {
        await refreshBridgeStatus();
      }
    } catch {
      setBridgeStatusMsg('Failed to dispatch diagnostic command.');
    }
  };

  const appendHwLog = (msg: string) => {
    setHwLog((prev) => [...prev.slice(-45), `[${new Date().toLocaleTimeString()}] ${msg}`]);
  };

  const handleRequestUsb = async () => {
    const nav = navigator as unknown as {
      usb?: {
        requestDevice: (opts: { filters: unknown[] }) => Promise<{
          productName?: string;
          manufacturerName?: string;
          vendorId: number;
          productId: number;
          serialNumber?: string;
          deviceClass: number;
          configurations?: {
            interfaces?: {
              alternates?: { interfaceClass: number; endpoints?: unknown[] }[];
            }[];
          }[];
        }>;
      };
    };
    if (!nav.usb) {
      appendHwLog('WebUSB API not exposed in this browser runtime (supported in HTTPS/localhost Chromium/Edge/Android Chrome). Use "Audit BadUSB / JTAG Lab Sample" below to practice USBGuard rules.');
      return;
    }
    try {
      const dev = await nav.usb.requestDevice({ filters: [] });
      const interfaceClasses: number[] = [];
      let endpointCount = 0;
      const configs = dev.configurations || [];
      for (const cfg of configs) {
        for (const iface of cfg.interfaces || []) {
          for (const alt of iface.alternates || []) {
            if (!interfaceClasses.includes(alt.interfaceClass)) {
              interfaceClasses.push(alt.interfaceClass);
            }
            endpointCount += alt.endpoints?.length || 0;
          }
        }
      }
      const productName = dev.productName || 'USB Peripheral';
      const manufacturerName = dev.manufacturerName || 'Unknown Vendor';
      const report = analyzeUsbDescriptorSecurity({
        productName,
        manufacturerName,
        vendorId: dev.vendorId,
        productId: dev.productId,
        deviceClass: dev.deviceClass,
        interfaceClasses,
        endpointCount,
      });

      setUsbAudits((prev) => [
        {
          productName,
          manufacturerName,
          vendorId: dev.vendorId,
          productId: dev.productId,
          deviceClass: dev.deviceClass,
          interfaceClasses,
          endpointCount,
          source: 'real-webusb',
          report,
        },
        ...prev.slice(0, 3),
      ]);

      appendHwLog(
        `USB Device Audited: ${productName} (${manufacturerName}) VID:0x${formatUsbHex(dev.vendorId)} PID:0x${formatUsbHex(dev.productId)} Classes:[${interfaceClasses.map((c) => `0x${c.toString(16).padStart(2, '0')}`).join(',') || dev.deviceClass}] -> Grade ${report.grade} (${report.score}/100)`
      );
    } catch (err) {
      appendHwLog(`WebUSB selection cancelled or blocked: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleLoadUsbLabSample = () => {
    const sample = {
      productName: 'Teensy HID + MassStorage Auditor',
      manufacturerName: 'Hardware Lab Peripheral',
      vendorId: 0x16c0,
      productId: 0x0486,
      deviceClass: 0x00,
      interfaceClasses: [0x03, 0x08],
      endpointCount: 4,
    };
    const report = analyzeUsbDescriptorSecurity(sample);
    setUsbAudits((prev) => [
      { ...sample, source: 'hardware-lab-sample', report },
      ...prev.slice(0, 3),
    ]);
    appendHwLog(
      `Loaded USB Descriptor Capture: ${sample.productName} VID:0x16c0 PID:0x0486 -> BadUSB Composite Risk Grade ${report.grade}`
    );
  };

  const handleRequestSerial = async () => {
    const nav = navigator as unknown as {
      serial?: {
        requestPort: () => Promise<{
          open: (opts: { baudRate: number }) => Promise<void>;
          getInfo: () => { usbVendorId?: number; usbProductId?: number };
          writable?: WritableStream<Uint8Array>;
          readable?: ReadableStream<Uint8Array>;
        }>;
      };
    };
    if (!nav.serial) {
      appendHwLog('WebSerial UART API requires desktop Chrome/Edge over HTTPS or localhost.');
      return;
    }
    try {
      const port = await nav.serial.requestPort();
      await port.open({ baudRate: serialBaud });
      const info = port.getInfo();
      setSerialPortRef(port);
      appendHwLog(
        `UART Serial Port Opened @ ${serialBaud} baud (VID: ${info.usbVendorId ?? 'n/a'} PID: ${info.usbProductId ?? 'n/a'})`
      );
      if (port.readable) {
        const reader = port.readable.getReader();
        void (async () => {
          const dec = new TextDecoder();
          try {
            for (let i = 0; i < 64; i++) {
              const { value, done } = await reader.read();
              if (done || !value) break;
              appendHwLog(`UART RX << ${dec.decode(value).trim()}`);
            }
          } catch {
            // stream closed
          } finally {
            reader.releaseLock();
          }
        })();
      }
    } catch (err) {
      appendHwLog(`WebSerial open failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSendSerialTx = async (overrideCmd?: string) => {
    const cmd = (overrideCmd ?? serialTxCmd).trim();
    if (!cmd) return;
    const port = serialPortRef as { writable?: WritableStream<Uint8Array> } | null;
    if (!port?.writable) {
      appendHwLog(`Connect a real WebSerial UART adapter before transmitting "${cmd}".`);
      return;
    }
    try {
      const writer = port.writable.getWriter();
      const bytes = new TextEncoder().encode(`${cmd}\r\n`);
      await writer.write(bytes);
      writer.releaseLock();
      appendHwLog(`UART TX >> ${cmd}`);
    } catch (err) {
      appendHwLog(`UART TX error: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleInjectUartCaptureSample = () => {
    appendHwLog('UART RX << U-Boot 2024.01-edge-gw (SPI NOR 16MiB)');
    appendHwLog('UART RX << Hit any key to stop autoboot: 3');
    appendHwLog('UART RX << bootargs=console=ttyS0,115200 root=/dev/mtdblock3 init=/bin/sh');
    appendHwLog('UART RX << wpa_passphrase=FactoryProvisioningPSK_ChangeMe');
    appendHwLog('UART RX << root@edge-iot-gw:/# id -> uid=0(root) gid=0(root)');
  };

  const handleRequestBluetooth = async () => {
    const nav = navigator as unknown as {
      bluetooth?: {
        requestDevice: (opts: { acceptAllDevices: boolean; optionalServices: string[] }) => Promise<{
          id: string;
          name?: string;
          gatt?: {
            connect: () => Promise<{
              connected: boolean;
              getPrimaryService: (service: string) => Promise<{
                getCharacteristic: (char: string) => Promise<{
                  readValue: () => Promise<DataView>;
                }>;
              }>;
            }>;
          };
        }>;
      };
    };
    if (!nav.bluetooth) {
      appendHwLog('Web Bluetooth GATT API unavailable in this browser runtime.');
      return;
    }
    try {
      const device = await nav.bluetooth.requestDevice({
        acceptAllDevices: true,
        optionalServices: ['battery_service', 'device_information', 'generic_access'],
      });
      const devName = device.name || 'Unnamed BLE Peripheral';
      appendHwLog(`BLE Device Selected: ${devName} (ID: ${device.id}). Probing GATT characteristics...`);

      const servicesFound: string[] = [];
      const readableCharacteristics: AuditedBleEntry['readableCharacteristics'] = [];
      let connectedGatt = false;

      if (device.gatt) {
        try {
          const server = await device.gatt.connect();
          connectedGatt = Boolean(server.connected);
          try {
            const batSvc = await server.getPrimaryService('battery_service');
            servicesFound.push('battery_service');
            const batChar = await batSvc.getCharacteristic('battery_level');
            const dv = await batChar.readValue();
            const pct = dv.getUint8(0);
            readableCharacteristics.push({
              service: 'battery_service',
              characteristic: 'battery_level',
              valuePreview: `${pct}%`,
            });
            appendHwLog(`BLE GATT Read [battery_level]: ${pct}% (Unauthenticated Read)`);
          } catch {
            // Battery service absent or requires auth
          }

          try {
            const infoSvc = await server.getPrimaryService('device_information');
            servicesFound.push('device_information');
            const dec = new TextDecoder();
            for (const charName of [
              'manufacturer_name_string',
              'model_number_string',
              'firmware_revision_string',
            ]) {
              try {
                const ch = await infoSvc.getCharacteristic(charName);
                const val = dec.decode(await ch.readValue()).replace(/\0/g, '').trim();
                if (val) {
                  readableCharacteristics.push({
                    service: 'device_information',
                    characteristic: charName,
                    valuePreview: val,
                  });
                  appendHwLog(`BLE GATT Read [${charName}]: "${val}"`);
                }
              } catch {
                // Characteristic unavailable or encrypted
              }
            }
          } catch {
            // Device Information service absent
          }
        } catch (gattErr) {
          appendHwLog(`BLE GATT connect notice: ${gattErr instanceof Error ? gattErr.message : String(gattErr)}`);
        }
      }

      const report = analyzeBleGattSecurity({
        deviceName: devName,
        deviceId: device.id,
        services: servicesFound,
        readableCharacteristics,
        connectedGatt,
      });

      setBleAudits((prev) => [
        {
          deviceName: devName,
          deviceId: device.id,
          services: servicesFound,
          readableCharacteristics,
          source: 'real-webbluetooth',
          report,
        },
        ...prev.slice(0, 3),
      ]);
      appendHwLog(`BLE GATT Posture Graded: ${report.grade} (${report.score}/100)`);
    } catch (err) {
      appendHwLog(`Web Bluetooth scan closed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleInspectHost = async (targetOverride?: string) => {
    const t = (targetOverride ?? inspectTarget).trim();
    if (!t) return;
    setInspectTarget(t);
    setInspectBusy(true);
    setInspectError(null);
    try {
      const res = await fetch('/api/network/inspect-host', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: t }),
      });
      const data = (await res.json()) as HostInspectResponse & { error?: string };
      if (!res.ok) {
        setInspectResult(null);
        setInspectError(data.error || 'Host inspection failed.');
      } else {
        setInspectResult(data);
      }
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : 'Unable to reach posture inspector.');
    } finally {
      setInspectBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Sub-navigation Tabs */}
      <div className="bg-white border border-zinc-200 rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626] mb-0.5">
            REAL DEVICE &amp; HARDWARE SECURITY AUDIT BRIDGE
          </p>
          <p className="text-xs text-zinc-600">
            Pair real phones or computers via QR, audit low-level WebUSB descriptors, UART serial consoles, and BLE GATT services for attack vectors and hardening controls.
          </p>
        </div>

        <div className="inline-flex max-w-full overflow-x-auto p-1 bg-zinc-100 border border-zinc-200 rounded-lg shrink-0">
          <button
            type="button"
            onClick={() => setBridgeTab('qr-bridge')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              bridgeTab === 'qr-bridge'
                ? 'bg-[#09090B] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Smartphone className="w-3.5 h-3.5" />
            <span>QR Phone &amp; PC Bridge</span>
          </button>
          <button
            type="button"
            onClick={() => setBridgeTab('hardware-bus')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              bridgeTab === 'hardware-bus'
                ? 'bg-[#09090B] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Usb className="w-3.5 h-3.5" />
            <span>WebUSB · UART · BLE</span>
          </button>
          <button
            type="button"
            onClick={() => setBridgeTab('host-audit')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
              bridgeTab === 'host-audit'
                ? 'bg-[#DC2626] text-white'
                : 'text-zinc-700 hover:text-[#09090B]'
            }`}
          >
            <Globe className="w-3.5 h-3.5" />
            <span>Host / IP TLS Posture Audit</span>
          </button>
        </div>
      </div>

      {bridgeTab === 'qr-bridge' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left: Session Generator + QR + Local Workstation Agent */}
          <div className="lg:col-span-5 bg-white border border-zinc-200 rounded-xl p-5 sm:p-6 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Pair Real Phone or Computer
                </h2>
                <p className="text-xs text-zinc-600 mt-1">
                  Create an authenticated bridge token to run authorized hardware security audits (WebRTC LAN IP leak detection, AES-256-GCM hardware AEAD crypto benchmark, GPU/sensor fingerprinting checks, and workstation network inventory).
                </p>
              </div>
              <QrCode className="w-5 h-5 text-[#DC2626] shrink-0" />
            </div>

            <div className="flex flex-wrap gap-2.5">
              <button
                type="button"
                disabled={bridgeBusy}
                onClick={() => void handleCreateSession()}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{pairId ? 'Rotate Pairing Session' : 'Generate Pairing Session'}</span>
              </button>

              {pairId && secretToken && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      if (onLaunchLocalPairView) {
                        onLaunchLocalPairView(pairId, secretToken);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-zinc-800 rounded-lg transition-colors"
                  >
                    <Laptop className="w-3.5 h-3.5" />
                    <span>Connect This Computer Now</span>
                  </button>
                  <a
                    href={pairingUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 px-3 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 rounded-lg"
                  >
                    <span>Open Tab</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </>
              )}
            </div>

            {bridgeStatusMsg && (
              <p className="text-xs text-zinc-700 bg-zinc-50 border border-zinc-200 rounded-lg p-3">
                {bridgeStatusMsg}
              </p>
            )}

            {pairId && qrUrlData && (
              <div className="bg-[#FAFAFA] border border-zinc-200 rounded-xl p-4 flex flex-col sm:flex-row items-center gap-4">
                <img
                  src={qrUrlData}
                  alt={`QR pairing code for session ${pairId}`}
                  className="w-36 h-36 bg-white p-1.5 rounded-lg border border-zinc-200 shrink-0"
                />
                <div className="space-y-1.5 min-w-0">
                  <p className="text-xs font-mono text-[#DC2626] font-bold">
                    PAIRING PIN: {pairId}
                  </p>
                  <p className="text-xs text-zinc-600">
                    Scan with your phone camera to connect over HTTPS and inspect WebRTC LAN leaks, motion sensor exposure, and hardware AES-256-GCM acceleration.
                  </p>
                  <p className="text-[11px] font-mono text-zinc-500 break-all">
                    {pairingUrl}
                  </p>
                </div>
              </div>
            )}

            {nodeAgentScript && (
              <div className="space-y-2 pt-2 border-t border-zinc-200">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-xs font-semibold text-[#09090B]">
                    Authorized Desktop/Server Node.js Agent (Windows / macOS / Linux)
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard?.writeText(nodeAgentScript);
                      setCopiedAgent(true);
                      window.setTimeout(() => setCopiedAgent(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-[#DC2626] hover:text-[#09090B] whitespace-nowrap shrink-0"
                  >
                    {copiedAgent ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedAgent ? 'Copied' : 'Copy Command'}</span>
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-[#09090B] text-zinc-200 font-mono text-[11px] overflow-x-auto max-h-28">
                  {nodeAgentScript}
                </pre>
              </div>
            )}
          </div>

          {/* Right: Live Paired Devices & Security Audit Controls */}
          <div className="lg:col-span-7 bg-white border border-zinc-200 rounded-xl p-5 sm:p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-200 pb-3">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Connected Devices &amp; Attack/Defense Telemetry
                </h2>
                <p className="text-xs text-zinc-500">
                  {devices.length === 0
                    ? 'Waiting for a phone, browser, or workstation agent to join...'
                    : `${devices.length} authorized device(s) under live security evaluation`}
                </p>
              </div>
              <div className="flex items-center gap-2">
                {onPracticeHardwareRange && (
                  <button
                    type="button"
                    onClick={() => onPracticeHardwareRange('edge-iot-gw', 'ss -tulpn')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg transition-colors"
                  >
                    <Terminal className="w-3.5 h-3.5" />
                    <span>Open IoT Hardware Range</span>
                  </button>
                )}
                {pairId && (
                  <button
                    type="button"
                    onClick={() => void refreshBridgeStatus()}
                    className="px-3 py-1.5 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg"
                  >
                    Refresh
                  </button>
                )}
              </div>
            </div>

            {devices.length === 0 ? (
              <div className="p-8 rounded-xl bg-[#FAFAFA] border border-zinc-200 text-center space-y-2">
                <Wifi className="w-7 h-7 text-zinc-400 mx-auto" />
                <p className="font-display text-sm font-bold text-[#09090B]">
                  No Devices Connected Yet
                </p>
                <p className="text-xs text-zinc-600 max-w-md mx-auto">
                  Click "Generate Pairing Session" on the left, then click "Connect This Computer Now" or scan the QR code with your smartphone to audit live hardware telemetry and WebRTC/crypto security posture.
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                {devices.map((dev) => {
                  const posture = evaluatePairedDeviceSecurity({
                    deviceName: dev.deviceName,
                    deviceKind: dev.deviceKind,
                    platform: dev.platform,
                    localIps: dev.localIps,
                    hardwareSummary: dev.hardwareSummary,
                  });
                  return (
                    <div
                      key={dev.deviceId}
                      className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <p className="text-xs font-mono font-bold text-[#DC2626] uppercase">
                            {dev.deviceKind} · {dev.platform}
                          </p>
                          <p className="font-display text-base font-bold text-[#09090B]">
                            {dev.deviceName}
                          </p>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="px-2.5 py-1 rounded-md bg-[#09090B] text-white text-xs font-mono font-bold tabular-nums">
                            Posture {posture.grade} ({posture.score}/100)
                          </span>
                          <span className="text-[11px] font-mono text-zinc-500">
                            {new Date(dev.lastSeenMs).toLocaleTimeString()}
                          </span>
                        </div>
                      </div>

                      {dev.localIps.length > 0 && (
                        <p className="text-xs font-mono text-zinc-700 break-all">
                          Discovered Interfaces: {dev.localIps.join(' · ')}
                        </p>
                      )}

                      <pre className="p-3 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-[11px] overflow-x-auto">
                        {JSON.stringify(dev.hardwareSummary, null, 2)}
                      </pre>

                      {/* Paired Attack-vs-Defense Hardware Security Findings */}
                      <div className="grid grid-cols-1 gap-2">
                        {posture.findings.map((f, idx) => (
                          <div
                            key={idx}
                            className={`p-3 rounded-lg border text-xs space-y-1 ${
                              f.severity === 'PASS'
                                ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                                : f.severity === 'WARN'
                                ? 'bg-amber-50 border-amber-200 text-amber-950'
                                : 'bg-red-50 border-red-200 text-red-950'
                            }`}
                          >
                            <div className="flex items-center justify-between font-mono font-bold">
                              <span>{f.surface}</span>
                              <span className="inline-flex items-center gap-1">
                                {f.severity === 'PASS' ? (
                                  <ShieldCheck className="w-3.5 h-3.5" />
                                ) : (
                                  <ShieldAlert className="w-3.5 h-3.5" />
                                )}
                                <span>{f.severity}</span>
                              </span>
                            </div>
                            <p>
                              <span className="font-semibold">Attack Vector:</span> {f.attackVector}
                            </p>
                            <p>
                              <span className="font-semibold">Defensive Hardening:</span> {f.defenseControl}
                            </p>
                          </div>
                        ))}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {(
                          [
                            { action: 'webrtc-leak-audit', label: 'Audit WebRTC LAN Leaks' },
                            { action: 'aead-hardware-bench', label: 'AES-256-GCM Hardware Bench' },
                            { action: 'sensor-privacy-audit', label: 'Sensor & GPU Fingerprint Audit' },
                            { action: 'ping-latency', label: 'Measure RTT Latency' },
                            { action: 'sensor-snapshot', label: 'Snapshot Sensors / Battery' },
                            { action: 'crypto-benchmark', label: 'SHA-256 CSPRNG Bench' },
                            { action: 'port-summary', label: 'Interface Summary' },
                            { action: 'identify-flash', label: 'Identify Screen Pulse' },
                          ] as const
                        ).map((cmd) => (
                          <button
                            key={cmd.action}
                            type="button"
                            onClick={() => void handleQueueDeviceCommand(dev.deviceId, cmd.action)}
                            className="px-3 py-1.5 text-xs font-semibold bg-white border border-zinc-300 hover:border-[#09090B] text-[#09090B] rounded-lg transition-colors"
                          >
                            {cmd.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {commands.length > 0 && (
              <div className="space-y-2 border-t border-zinc-200 pt-4">
                <p className="text-xs font-semibold text-[#09090B]">
                  Remote Diagnostic Execution Log
                </p>
                <div className="space-y-1.5 max-h-44 overflow-y-auto">
                  {commands
                    .slice()
                    .reverse()
                    .map((c) => (
                      <div
                        key={c.id}
                        className="p-2.5 rounded-lg bg-[#09090B] text-zinc-200 font-mono text-[11px] flex flex-col gap-0.5"
                      >
                        <div className="flex items-center justify-between text-zinc-400">
                          <span>
                            {c.action} → {c.targetDeviceId}
                          </span>
                          <span className={c.status === 'completed' ? 'text-emerald-400' : 'text-amber-400'}>
                            {c.status.toUpperCase()}
                          </span>
                        </div>
                        {c.result && <p className="text-zinc-100">{c.result}</p>}
                      </div>
                    ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {bridgeTab === 'hardware-bus' && (
        <div className="space-y-5">
          <div className="bg-white border border-zinc-200 rounded-xl p-5 sm:p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-200 pb-4">
              <div>
                <h2 className="font-display text-lg font-bold text-[#09090B]">
                  Low-Level Hardware Bus Inspector (USB · UART/JTAG · BLE GATT)
                </h2>
                <p className="text-xs text-zinc-600 mt-0.5">
                  Directly inspect USB interface classes (BadUSB HID / Mass Storage / Vendor JTAG), serial bootloader UART streams, and Bluetooth Low Energy GATT characteristics to generate host defense policies.
                </p>
              </div>
              {onPracticeHardwareRange && (
                <button
                  type="button"
                  onClick={() => onPracticeHardwareRange('edge-iot-gw', 'pqc-check')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-[#DC2626] hover:bg-[#B91C1C] text-white rounded-lg transition-colors whitespace-nowrap"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>Practice Firmware Hardening in C++20 Range</span>
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-3">
                <div className="flex items-center gap-2 text-xs font-mono font-bold text-[#DC2626]">
                  <Usb className="w-4 h-4" />
                  <span>WEBUSB DESCRIPTOR &amp; BADUSB AUDIT</span>
                </div>
                <p className="text-xs text-zinc-600">
                  Enumerates hardware interface classes (<code className="font-mono">0x03 HID</code>, <code className="font-mono">0x08 MSC</code>, <code className="font-mono">0xFF DFU/JTAG</code>) and generates USBGuard allowlist rules.
                </p>
                <div className="space-y-2">
                  <button
                    type="button"
                    onClick={() => void handleRequestUsb()}
                    className="w-full px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
                  >
                    Inspect Real USB Device
                  </button>
                  <button
                    type="button"
                    onClick={handleLoadUsbLabSample}
                    className="w-full px-3.5 py-1.5 text-xs font-medium text-[#09090B] bg-white border border-zinc-200 hover:border-[#09090B] rounded-lg transition-colors"
                  >
                    Audit BadUSB Lab Sample (0x03+0x08)
                  </button>
                </div>
              </div>

              <div className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-3">
                <div className="flex items-center gap-2 text-xs font-mono font-bold text-[#DC2626]">
                  <Cpu className="w-4 h-4" />
                  <span>WEBSERIAL UART / JTAG CONSOLE</span>
                </div>
                <div className="flex items-center gap-2">
                  <label htmlFor="uart-baud-select" className="text-xs text-zinc-600 shrink-0">
                    Baud:
                  </label>
                  <select
                    id="uart-baud-select"
                    value={serialBaud}
                    onChange={(e) => setSerialBaud(Number(e.target.value))}
                    className="flex-1 px-2.5 py-1.5 text-xs font-mono bg-white border border-zinc-200 rounded-lg"
                  >
                    <option value={9600}>9600</option>
                    <option value={115200}>115200</option>
                    <option value={921600}>921600</option>
                  </select>
                </div>
                <div className="space-y-2">
                  <button
                    type="button"
                    onClick={() => void handleRequestSerial()}
                    className="w-full px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
                  >
                    Open Real Serial UART Port
                  </button>
                  <button
                    type="button"
                    onClick={handleInjectUartCaptureSample}
                    className="w-full px-3.5 py-1.5 text-xs font-medium text-[#09090B] bg-white border border-zinc-200 hover:border-[#09090B] rounded-lg transition-colors"
                  >
                    Analyze Sample U-Boot Leak Capture
                  </button>
                </div>
              </div>

              <div className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-3">
                <div className="flex items-center gap-2 text-xs font-mono font-bold text-[#DC2626]">
                  <Bluetooth className="w-4 h-4" />
                  <span>WEB BLUETOOTH GATT AUDITOR</span>
                </div>
                <p className="text-xs text-zinc-600">
                  Connects to nearby BLE GATT peripherals, reads unauthenticated Device Information / Battery characteristics, and flags missing LE Secure Connections.
                </p>
                <button
                  type="button"
                  onClick={() => void handleRequestBluetooth()}
                  className="w-full px-3.5 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
                >
                  Connect &amp; Audit BLE GATT Server
                </button>
              </div>
            </div>

            {/* UART TX Bar + Quick Low-Level Probes */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-mono text-zinc-500">UART Probes:</span>
                {['AT+INFO', 'printenv', 'cat /proc/cpuinfo', 'id', 'dmesg | tail -n 10'].map((probe) => (
                  <button
                    key={probe}
                    type="button"
                    onClick={() => {
                      setSerialTxCmd(probe);
                      void handleSendSerialTx(probe);
                    }}
                    className="px-2 py-1 text-[11px] font-mono bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded"
                  >
                    {probe}
                  </button>
                ))}
              </div>
              <div className="flex flex-col sm:flex-row gap-2">
                <label htmlFor="uart-tx-cmd" className="sr-only">
                  Serial UART command
                </label>
                <input
                  id="uart-tx-cmd"
                  type="text"
                  value={serialTxCmd}
                  onChange={(e) => setSerialTxCmd(e.target.value)}
                  placeholder="UART TX command (e.g., AT+INFO, printenv, bootargs)..."
                  className="flex-1 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg"
                />
                <button
                  type="button"
                  onClick={() => void handleSendSerialTx()}
                  className="px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg whitespace-nowrap"
                >
                  Transmit UART Frame
                </button>
              </div>
            </div>

            <pre className="p-4 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-xs min-h-[160px] max-h-[240px] overflow-y-auto whitespace-pre-wrap">
              {hwLog.join('\n')}
            </pre>

            {/* Live UART Security Stream Findings */}
            <div className="space-y-2">
              <p className="text-xs font-mono font-bold text-[#09090B]">
                LIVE SERIAL UART STREAM SECURITY ANALYSIS ({uartFindings.length} finding(s))
              </p>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {uartFindings.map((f, idx) => (
                  <div
                    key={idx}
                    className={`p-3.5 rounded-lg border text-xs space-y-1 ${
                      f.severity === 'PASS'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                        : f.severity === 'WARN'
                        ? 'bg-amber-50 border-amber-200 text-amber-950'
                        : 'bg-red-50 border-red-200 text-red-950'
                    }`}
                  >
                    <div className="flex items-center justify-between font-mono font-bold">
                      <span>{f.surface}</span>
                      <span>{f.severity}</span>
                    </div>
                    <p>
                      <span className="font-semibold">Attack:</span> {f.attackVector}
                    </p>
                    <p>
                      <span className="font-semibold">Defense:</span> {f.defenseControl}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Audited USB Descriptor Cards */}
          {usbAudits.length > 0 && (
            <div className="bg-white border border-zinc-200 rounded-xl p-5 sm:p-6 space-y-4">
              <h3 className="font-display text-base font-bold text-[#09090B]">
                USB Descriptor Security &amp; USBGuard Hardening Reports
              </h3>
              <div className="space-y-4">
                {usbAudits.map((entry, idx) => (
                  <div
                    key={`${entry.vendorId}-${entry.productId}-${idx}`}
                    className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-mono font-bold text-[#DC2626]">
                          VID:0x{formatUsbHex(entry.vendorId)} · PID:0x{formatUsbHex(entry.productId)} ·{' '}
                          {entry.source === 'real-webusb' ? 'REAL HARDWARE USB' : 'LAB DESCRIPTOR SAMPLE'}
                        </p>
                        <p className="font-display text-sm font-bold text-[#09090B]">
                          {entry.productName} ({entry.manufacturerName})
                        </p>
                      </div>
                      <span className="px-2.5 py-1 rounded-md bg-[#09090B] text-white text-xs font-mono font-bold">
                        Grade {entry.report.grade} ({entry.report.score}/100)
                      </span>
                    </div>
                    <p className="text-xs font-mono text-zinc-600">
                      Interfaces:{' '}
                      {entry.interfaceClasses.length
                        ? entry.interfaceClasses.map(usbClassLabel).join(' · ')
                        : usbClassLabel(entry.deviceClass)}{' '}
                      ({entry.endpointCount} endpoints)
                    </p>

                    <div className="grid grid-cols-1 gap-2">
                      {entry.report.findings.map((f, fIdx) => (
                        <div
                          key={fIdx}
                          className={`p-3 rounded-lg border text-xs space-y-1 ${
                            f.severity === 'PASS'
                              ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                              : f.severity === 'WARN'
                              ? 'bg-amber-50 border-amber-200 text-amber-950'
                              : 'bg-red-50 border-red-200 text-red-950'
                          }`}
                        >
                          <div className="flex items-center justify-between font-mono font-bold">
                            <span>{f.surface}</span>
                            <span>{f.severity}</span>
                          </div>
                          <p>
                            <span className="font-semibold">Attack Vector:</span> {f.attackVector}
                          </p>
                          <p>
                            <span className="font-semibold">Defense Control:</span> {f.defenseControl}
                          </p>
                        </div>
                      ))}
                    </div>

                    {entry.report.generatedPolicy && (
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-[#09090B]">
                            Generated Linux USBGuard Allowlist / Audit Rule:
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard?.writeText(entry.report.generatedPolicy || '');
                              setCopiedUsbPolicy(true);
                              window.setTimeout(() => setCopiedUsbPolicy(false), 1800);
                            }}
                            className="inline-flex items-center gap-1 text-xs font-semibold text-[#DC2626]"
                          >
                            {copiedUsbPolicy ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                            <span>{copiedUsbPolicy ? 'Copied Rule' : 'Copy USBGuard Rule'}</span>
                          </button>
                        </div>
                        <pre className="p-3 rounded-lg bg-[#09090B] text-emerald-300 font-mono text-[11px] overflow-x-auto">
                          {entry.report.generatedPolicy}
                        </pre>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Audited BLE GATT Cards */}
          {bleAudits.length > 0 && (
            <div className="bg-white border border-zinc-200 rounded-xl p-5 sm:p-6 space-y-4">
              <h3 className="font-display text-base font-bold text-[#09090B]">
                BLE GATT Enumeration &amp; Wireless Defense Reports
              </h3>
              <div className="space-y-4">
                {bleAudits.map((entry, idx) => (
                  <div
                    key={`${entry.deviceId}-${idx}`}
                    className="p-4 rounded-xl border border-zinc-200 bg-[#FAFAFA] space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-mono font-bold text-[#DC2626]">
                          BLE GATT · {entry.deviceId}
                        </p>
                        <p className="font-display text-sm font-bold text-[#09090B]">
                          {entry.deviceName}
                        </p>
                      </div>
                      <span className="px-2.5 py-1 rounded-md bg-[#09090B] text-white text-xs font-mono font-bold">
                        Grade {entry.report.grade} ({entry.report.score}/100)
                      </span>
                    </div>
                    <div className="grid grid-cols-1 gap-2">
                      {entry.report.findings.map((f, fIdx) => (
                        <div
                          key={fIdx}
                          className={`p-3 rounded-lg border text-xs space-y-1 ${
                            f.severity === 'PASS'
                              ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                              : f.severity === 'WARN'
                              ? 'bg-amber-50 border-amber-200 text-amber-950'
                              : 'bg-red-50 border-red-200 text-red-950'
                          }`}
                        >
                          <div className="flex items-center justify-between font-mono font-bold">
                            <span>{f.surface}</span>
                            <span>{f.severity}</span>
                          </div>
                          <p>
                            <span className="font-semibold">Attack Vector:</span> {f.attackVector}
                          </p>
                          <p>
                            <span className="font-semibold">Defense Control:</span> {f.defenseControl}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {bridgeTab === 'host-audit' && (
        <div className="bg-white border border-zinc-200 rounded-xl p-5 sm:p-6 space-y-5">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-zinc-200 pb-4">
            <div className="space-y-1">
              <h2 className="font-display text-lg font-bold text-[#09090B]">
                Authorized Public Host, IP &amp; TLS 1.3 Security Posture Inspector
              </h2>
              <p className="text-xs text-zinc-600">
                Audits real DNS resolution, X.509 certificate chain &amp; expiry, TLS cipher negotiation, HSTS/CSP headers, and DMARC/SPF records. Private LAN/loopback IPs are blocked on the cloud relay for SSRF safety—use the QR Bridge tab for local devices.
              </p>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {['cloudflare.com', 'github.com', 'openai.com', 'nvidia.com'].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => void handleInspectHost(preset)}
                  className="px-2.5 py-1 text-xs font-mono bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-md"
                >
                  {preset}
                </button>
              ))}
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleInspectHost();
            }}
            className="flex flex-col sm:flex-row gap-2.5"
          >
            <label htmlFor="host-inspect-input" className="sr-only">
              Target public domain or public IP
            </label>
            <input
              id="host-inspect-input"
              type="text"
              value={inspectTarget}
              onChange={(e) => setInspectTarget(e.target.value)}
              placeholder="Enter public domain or public IP (e.g., cloudflare.com or 1.1.1.1)"
              className="flex-1 px-3.5 py-2.5 text-sm font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
            <button
              type="submit"
              disabled={inspectBusy}
              className="inline-flex items-center justify-center gap-1.5 px-5 py-2.5 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{inspectBusy ? 'Auditing TLS & DNS...' : 'Inspect Host Posture'}</span>
            </button>
          </form>

          {inspectError && (
            <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-xs text-red-950 flex items-start gap-2.5">
              <ShieldAlert className="w-4 h-4 text-[#DC2626] shrink-0 mt-0.5" />
              <span>{inspectError}</span>
            </div>
          )}

          {inspectResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
                <div className="p-4 rounded-lg bg-[#09090B] text-white">
                  <p className="text-[11px] font-mono text-zinc-400">POSTURE GRADE</p>
                  <p className="font-display text-2xl font-bold text-white tabular-nums">
                    {inspectResult.posture.grade} ({inspectResult.posture.score}/100)
                  </p>
                </div>
                <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[11px] font-mono text-zinc-500">TLS NEGOTIATION</p>
                  <p className="font-mono text-xs font-bold text-[#09090B] mt-1">
                    {inspectResult.tls.protocol || 'None'} · {inspectResult.tls.cipherName || 'N/A'}
                  </p>
                </div>
                <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[11px] font-mono text-zinc-500">X.509 ISSUER &amp; VALIDITY</p>
                  <p className="font-mono text-xs font-bold text-[#09090B] mt-1">
                    {inspectResult.tls.certIssuer} ({inspectResult.tls.daysRemaining ?? '?'}d left)
                  </p>
                </div>
                <div className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200">
                  <p className="text-[11px] font-mono text-zinc-500">RESOLVED PUBLIC IPS</p>
                  <p className="font-mono text-xs font-bold text-[#09090B] mt-1 truncate">
                    {inspectResult.resolvedIps.join(', ')}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {inspectResult.posture.findings.map((f, idx) => (
                  <div
                    key={idx}
                    className={`p-3.5 rounded-lg border text-xs space-y-1 ${
                      f.severity === 'PASS'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
                        : f.severity === 'WARN'
                        ? 'bg-amber-50 border-amber-200 text-amber-950'
                        : 'bg-red-50 border-red-200 text-red-950'
                    }`}
                  >
                    <div className="flex items-center justify-between font-mono font-bold">
                      <span>{f.control}</span>
                      <span className="inline-flex items-center gap-1">
                        {f.severity === 'PASS' ? (
                          <ShieldCheck className="w-3.5 h-3.5" />
                        ) : (
                          <ShieldAlert className="w-3.5 h-3.5" />
                        )}
                        <span>{f.severity}</span>
                      </span>
                    </div>
                    <p>{f.detail}</p>
                  </div>
                ))}
              </div>

              <div className="p-4 rounded-xl bg-[#FAFAFA] border border-zinc-200 text-xs space-y-1.5">
                <p className="font-mono font-bold text-[#09090B]">
                  DEFENSIVE HARDENING INTERPRETATION ({inspectResult.hostname})
                </p>
                <p className="text-zinc-700 leading-relaxed">
                  Priority remediations for external perimeter posture: enforce TLS 1.3 with AEAD ciphers (AES-GCM / ChaCha20-Poly1305), enable <code className="font-mono bg-white px-1 border border-zinc-200 rounded">Strict-Transport-Security</code> (HSTS preload), deploy strict <code className="font-mono bg-white px-1 border border-zinc-200 rounded">Content-Security-Policy</code> against XSS injection, and publish DMARC (<code className="font-mono bg-white px-1 border border-zinc-200 rounded">p=reject</code>) + SPF DNS records against domain spoofing.
                </p>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
