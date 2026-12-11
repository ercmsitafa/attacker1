import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  BatteryCharging,
  Cpu,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { evaluatePairedDeviceSecurity } from '../utils/hardwareSecurityAudit';

interface CompanionDeviceModeProps {
  pairId: string;
  token: string;
  onExitCompanion: () => void;
}

async function discoverLocalWebRtcIps(): Promise<string[]> {
  if (typeof RTCPeerConnection === 'undefined') return [];
  return new Promise((resolve) => {
    const found = new Set<string>();
    try {
      const pc = new RTCPeerConnection({ iceServers: [] });
      pc.createDataChannel('redline-probe');
      pc.onicecandidate = (evt) => {
        if (!evt.candidate || !evt.candidate.candidate) return;
        const match = evt.candidate.candidate.match(/(\d+\.\d+\.\d+\.\d+|[a-f0-9-]+\.local)/i);
        if (match) found.add(match[1]);
      };
      void pc.createOffer().then((offer) => pc.setLocalDescription(offer));
      window.setTimeout(() => {
        pc.close();
        resolve(Array.from(found));
      }, 900);
    } catch {
      resolve([]);
    }
  });
}

function detectWebGlRenderer(): string {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (!gl) return 'Unavailable';
    const ext = (gl as WebGLRenderingContext).getExtension('WEBGL_debug_renderer_info');
    if (!ext) return String((gl as WebGLRenderingContext).getParameter((gl as WebGLRenderingContext).RENDERER));
    return String((gl as WebGLRenderingContext).getParameter(ext.UNMASKED_RENDERER_WEBGL));
  } catch {
    return 'Software/Restricted';
  }
}

export const CompanionDeviceMode: React.FC<CompanionDeviceModeProps> = ({
  pairId,
  token,
  onExitCompanion,
}) => {
  const [deviceId] = useState<string>(() => `dev_${Math.random().toString(36).slice(2, 8)}`);
  const isTouch = typeof window !== 'undefined' && ('ontouchstart' in window || navigator.maxTouchPoints > 1);
  const [deviceName, setDeviceName] = useState<string>(
    isTouch ? 'Mobile Companion Sensor' : 'Workstation Browser Telemetry'
  );
  const [connected, setConnected] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [flashActive, setFlashActive] = useState(false);
  const [sensorReading, setSensorReading] = useState<{ alpha?: number; beta?: number; gamma?: number }>({});
  const [lastLocalIps, setLastLocalIps] = useState<string[]>([]);
  const [lastTelemetry, setLastTelemetry] = useState<Record<string, unknown>>({});
  const [eventLog, setEventLog] = useState<string[]>([]);
  const aeadMbpsRef = useRef<number | null>(null);

  const addLog = (line: string) => {
    setEventLog((prev) => [`[${new Date().toLocaleTimeString()}] ${line}`, ...prev.slice(0, 24)]);
  };

  const requestMotionPermission = async () => {
    const dme = DeviceOrientationEvent as unknown as {
      requestPermission?: () => Promise<'granted' | 'denied'>;
    };
    if (dme && typeof dme.requestPermission === 'function') {
      try {
        const res = await dme.requestPermission();
        addLog(`iOS DeviceOrientation permission: ${res}`);
      } catch {
        addLog('Motion permission prompt declined or unsupported.');
      }
    } else {
      addLog('Hardware orientation stream listener active.');
    }
  };

  useEffect(() => {
    const onOrient = (e: DeviceOrientationEvent) => {
      setSensorReading({
        alpha: typeof e.alpha === 'number' ? Math.round(e.alpha) : undefined,
        beta: typeof e.beta === 'number' ? Math.round(e.beta) : undefined,
        gamma: typeof e.gamma === 'number' ? Math.round(e.gamma) : undefined,
      });
    };
    window.addEventListener('deviceorientation', onOrient);
    return () => window.removeEventListener('deviceorientation', onOrient);
  }, []);

  const runHardwareAeadBench = async (): Promise<{ mbps: number; elapsedMs: number }> => {
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const payload = new Uint8Array(256 * 1024);
    crypto.getRandomValues(payload.subarray(0, 65536));
    const start = performance.now();
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, payload);
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    const elapsedMs = Math.max(0.1, performance.now() - start);
    const mbps = Number((((payload.byteLength * 2) / (1024 * 1024)) / (elapsedMs / 1000)).toFixed(1));
    aeadMbpsRef.current = mbps;
    return { mbps, elapsedMs: Number(elapsedMs.toFixed(2)) };
  };

  const pushTelemetryAndHandleCommands = async () => {
    const localIps = await discoverLocalWebRtcIps();
    setLastLocalIps(localIps);
    const navAny = navigator as unknown as {
      deviceMemory?: number;
      connection?: { effectiveType?: string; downlink?: number; rtt?: number };
      getBattery?: () => Promise<{ level: number; charging: boolean }>;
    };
    let batteryInfo: { percent: number; charging: boolean } | null = null;
    if (typeof navAny.getBattery === 'function') {
      try {
        const b = await navAny.getBattery();
        batteryInfo = { percent: Math.round(b.level * 100), charging: b.charging };
      } catch {
        batteryInfo = null;
      }
    }

    const summary: Record<string, unknown> = {
      logicalCores: navigator.hardwareConcurrency || 'unknown',
      deviceMemoryGb: navAny.deviceMemory || 'browser-masked',
      gpuRenderer: detectWebGlRenderer(),
      screen: `${window.screen.width}x${window.screen.height} @${window.devicePixelRatio}x`,
      touchPoints: navigator.maxTouchPoints,
      network: navAny.connection
        ? `${navAny.connection.effectiveType || '?'} · ${navAny.connection.downlink ?? '?'}Mbps · ${navAny.connection.rtt ?? '?'}ms RTT`
        : 'standard-https',
      battery: batteryInfo ? `${batteryInfo.percent}% (${batteryInfo.charging ? 'Charging' : 'Battery'})` : 'n/a',
      orientationDeg: sensorReading,
      ...(aeadMbpsRef.current ? { aeadMbps: aeadMbpsRef.current } : {}),
    };
    setLastTelemetry(summary);

    try {
      const t0 = performance.now();
      const res = await fetch('/api/device-bridge/telemetry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pairId,
          token,
          deviceId,
          deviceName,
          deviceKind: isTouch ? 'phone' : 'computer',
          platform: navigator.platform || navigator.userAgent.slice(0, 48),
          localIps,
          hardwareSummary: summary,
        }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        error?: string;
        pendingCommands?: { id: string; action: string }[];
      };

      if (!res.ok) {
        setConnected(false);
        setStatusError(data.error || 'Pairing authorization rejected.');
        return;
      }
      setConnected(true);
      setStatusError(null);

      const pending = data.pendingCommands || [];
      for (const cmd of pending) {
        let resultText = '';
        if (cmd.action === 'ping-latency') {
          resultText = `Round-trip latency measured: ${Math.round(performance.now() - t0)} ms`;
        } else if (cmd.action === 'sensor-snapshot') {
          resultText = `Sensors & battery captured -> ${JSON.stringify({
            battery: summary.battery,
            orientation: sensorReading,
          })}`;
        } else if (cmd.action === 'identify-flash') {
          setFlashActive(true);
          window.setTimeout(() => setFlashActive(false), 1200);
          resultText = 'Visual identification flash pulse executed on device screen.';
        } else if (cmd.action === 'crypto-benchmark') {
          const cStart = performance.now();
          const buf = new Uint8Array(64 * 1024);
          crypto.getRandomValues(buf);
          await crypto.subtle.digest('SHA-256', buf);
          const dur = (performance.now() - cStart).toFixed(2);
          resultText = `Hardware WebCrypto SHA-256 over 64 KiB CSPRNG completed in ${dur} ms`;
        } else if (cmd.action === 'aead-hardware-bench') {
          const bench = await runHardwareAeadBench();
          resultText = `Hardware AES-256-GCM Encrypt+Decrypt (256 KiB x2): ${bench.mbps} MB/s in ${bench.elapsedMs} ms`;
        } else if (cmd.action === 'webrtc-leak-audit') {
          const ipv4Leaks = localIps.filter((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip));
          const mdnsCount = localIps.filter((ip) => ip.endsWith('.local')).length;
          resultText =
            ipv4Leaks.length > 0
              ? `WARN: WebRTC exposed raw RFC1918 LAN IP(s): ${ipv4Leaks.join(', ')} (Enable browser mDNS ICE obfuscation)`
              : `PASS: Raw LAN IPs masked (${mdnsCount} mDNS .local candidate(s), 0 private IPv4 leaks)`;
        } else if (cmd.action === 'sensor-privacy-audit') {
          const hasOrient =
            sensorReading.alpha !== undefined ||
            sensorReading.beta !== undefined ||
            sensorReading.gamma !== undefined;
          resultText = `Surface Audit -> GPU="${summary.gpuRenderer}" | BatteryAPI=${summary.battery !== 'n/a' ? 'EXPOSED' : 'BLOCKED'} | MotionStream=${hasOrient ? 'ACTIVE' : 'GATED'}`;
        } else if (cmd.action === 'port-summary') {
          resultText = `Authorized Telemetry Summary -> Cores: ${summary.logicalCores} | GPU: ${summary.gpuRenderer} | WebRTC IPs: ${localIps.length ? localIps.join(', ') : 'masked'} | Link: ${summary.network}`;
        } else {
          resultText = `Hardware summary reported (${summary.logicalCores} cores)`;
        }

        addLog(`Executed [${cmd.action}]: ${resultText}`);
        await fetch('/api/device-bridge/ack', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pairId,
            token,
            commandId: cmd.id,
            result: resultText,
          }),
        });
      }
    } catch (err) {
      setConnected(false);
      setStatusError(err instanceof Error ? err.message : 'Telemetry stream error.');
    }
  };

  useEffect(() => {
    void pushTelemetryAndHandleCommands();
    const id = window.setInterval(() => {
      void pushTelemetryAndHandleCommands();
    }, 3000);
    return () => window.clearInterval(id);
  }, [pairId, token, deviceName]);

  const livePosture = useMemo(
    () =>
      evaluatePairedDeviceSecurity({
        deviceName,
        deviceKind: isTouch ? 'phone' : 'computer',
        platform: typeof navigator !== 'undefined' ? navigator.platform : 'Web',
        localIps: lastLocalIps,
        hardwareSummary: lastTelemetry,
      }),
    [deviceName, isTouch, lastLocalIps, lastTelemetry]
  );

  return (
    <div
      className={`min-h-screen py-8 px-4 transition-colors duration-200 ${
        flashActive ? 'bg-[#DC2626] text-white' : 'bg-[#FAFAFA] text-[#09090B]'
      }`}
    >
      <div className="max-w-2xl mx-auto space-y-6">
        <div className="flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={onExitCompanion}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-white border border-zinc-200 rounded-lg text-[#09090B] hover:border-[#09090B]"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Return to Main Platform</span>
          </button>
          <span className="text-xs font-mono font-bold text-[#DC2626]">
            PAIRING PIN: {pairId}
          </span>
        </div>

        <div className="bg-white border border-zinc-200 rounded-xl p-6 space-y-4 text-[#09090B]">
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="text-xs font-mono font-semibold text-[#DC2626]">
                HARDWARE COMPANION TELEMETRY NODE
              </p>
              <h1 className="font-display text-2xl font-bold mt-1">
                Live Device Connection Active
              </h1>
            </div>
            <Smartphone className="w-6 h-6 text-[#DC2626] shrink-0" />
          </div>

          {statusError ? (
            <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900">
              {statusError}
            </div>
          ) : (
            <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-950 flex items-center gap-2 font-medium">
              <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0" />
              <span>
                {connected
                  ? 'Streaming hardware metrics and awaiting remote diagnostic commands from paired workstation.'
                  : 'Authenticating pairing session...'}
              </span>
            </div>
          )}

          <div className="space-y-2">
            <label htmlFor="companion-device-label" className="block text-xs font-semibold">
              Device Label Shown on Workstation
            </label>
            <input
              id="companion-device-label"
              type="text"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              className="w-full px-3 py-2 text-sm bg-[#FAFAFA] border border-zinc-200 rounded-lg"
            />
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void pushTelemetryAndHandleCommands()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg transition-colors"
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Push Telemetry Now</span>
            </button>
            <button
              type="button"
              onClick={() => void requestMotionPermission()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#09090B] bg-zinc-100 hover:bg-zinc-200 rounded-lg transition-colors"
            >
              <Radio className="w-3.5 h-3.5" />
              <span>Enable Motion / Gyro Sensors</span>
            </button>
            <button
              type="button"
              onClick={() => {
                void runHardwareAeadBench().then((b) => {
                  addLog(`Local AES-256-GCM Hardware AEAD Benchmark: ${b.mbps} MB/s (${b.elapsedMs} ms)`);
                  void pushTelemetryAndHandleCommands();
                });
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg transition-colors"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Run AES-256-GCM Hardware Bench</span>
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
              <p className="text-zinc-500 flex items-center gap-1">
                <Cpu className="w-3.5 h-3.5" />
                <span>Cores &amp; GPU</span>
              </p>
              <p className="font-mono font-bold mt-1 truncate">
                {String(lastTelemetry.logicalCores || '?')} cores · {String(lastTelemetry.gpuRenderer || '...')}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-[#FAFAFA] border border-zinc-200">
              <p className="text-zinc-500 flex items-center gap-1">
                <BatteryCharging className="w-3.5 h-3.5" />
                <span>Battery &amp; Link</span>
              </p>
              <p className="font-mono font-bold mt-1 truncate">
                {String(lastTelemetry.battery || 'n/a')} · {String(lastTelemetry.network || 'https')}
              </p>
            </div>
          </div>

          {/* Live Security Attack & Defense Posture */}
          <div className="p-4 rounded-xl bg-[#FAFAFA] border border-zinc-200 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-mono font-bold text-[#09090B]">
                LIVE HARDWARE ATTACK &amp; DEFENSE POSTURE
              </p>
              <span className="text-xs font-mono font-bold text-[#DC2626] tabular-nums">
                {livePosture.grade} · {livePosture.score}/100
              </span>
            </div>
            <div className="space-y-2">
              {livePosture.findings.map((f, i) => (
                <div
                  key={i}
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
                    <span className="font-semibold">Defense:</span> {f.defenseControl}
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <p className="text-xs font-semibold">Command Execution Feed</p>
            <pre className="p-3 rounded-lg bg-[#09090B] text-zinc-100 font-mono text-[11px] min-h-[120px] max-h-[180px] overflow-y-auto whitespace-pre-wrap">
              {eventLog.length > 0 ? eventLog.join('\n') : 'Awaiting diagnostic commands from paired workstation...'}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
};
