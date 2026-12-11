import React, { useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  BatteryCharging,
  Cpu,
  Radio,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';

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
        const match = evt.candidate.candidate.match(/(\d+\.\d+\.\d+\.\d+|[a-f0-9:]+\.local)/i);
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
  const [lastTelemetry, setLastTelemetry] = useState<Record<string, unknown>>({});
  const [eventLog, setEventLog] = useState<string[]>([]);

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

  const pushTelemetryAndHandleCommands = async () => {
    const localIps = await discoverLocalWebRtcIps();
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
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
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
