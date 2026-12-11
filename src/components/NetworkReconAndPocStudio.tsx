import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Crosshair,
  Laptop,
  Network,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wifi,
} from 'lucide-react';
import type { DiscoveredPeer, PocSecurityFinding, PortBannerProbe } from '../utils/networkScannerEngine';

export interface HostInterfaceInfo {
  name: string;
  address: string;
  netmask: string;
  cidr: string;
  mac: string;
  internal: boolean;
  isMetadataLinkLocal: boolean;
  scannableCidr: string | null;
}

export interface ArpNeighborInfo {
  ip: string;
  mac: string;
  iface: string;
  state: string;
}

export interface NetworkContextPayload {
  detectedAtIso: string;
  hostname: string;
  platform: string;
  clientObservedIp: string;
  egressGeo: {
    success?: boolean;
    ip?: string;
    city?: string;
    country?: string;
    country_code?: string;
    connection?: { asn?: number; isp?: string; org?: string };
  };
  interfaces: HostInterfaceInfo[];
  arpNeighbors: ArpNeighborInfo[];
  recommendedScanCidr: string;
  pairedPeers?: DiscoveredPeer[];
}

export interface SubnetScanPayload {
  cidr: string;
  networkAddress: string;
  broadcastAddress: string;
  scannedCount: number;
  truncatedTo64: boolean;
  peers: DiscoveredPeer[];
  durationMs: number;
}

export interface ExtractedIpPocReport {
  targetInput: string;
  resolvedIp: string;
  reversePtr: string;
  isRangeHost: boolean;
  asnSummary: string;
  geoSummary: string;
  openPorts: PortBannerProbe[];
  tls: {
    protocol: string | null;
    cipherName: string | null;
    certSubject: string;
    certIssuer: string;
    daysRemaining: number | null;
    authorized: boolean;
  };
  httpAudit: {
    httpStatus: number | null;
    corsAllowOrigin: string | null;
    corsAllowCreds: string | null;
    optionsAllow: string | null;
    serverHeader: string | null;
    strictTransportSecurity: string | null;
    contentSecurityPolicy: string | null;
    securityTxtFound: boolean;
    rawHeadersPreview: string;
  };
  findings: PocSecurityFinding[];
  pocCommands: {
    tcpBannerCmd: string;
    tlsAuditCmd: string;
    corsPocCmd: string;
    methodsPocCmd: string;
  };
}

interface NetworkReconAndPocStudioProps {
  extractedIp?: string;
  extractedContext?: string;
  extractedPort?: number;
  onOpenRange?: (hostId: string, cmd?: string) => void;
  onOpenBridge?: () => void;
}

function readSavedBridgeCredentials(): { pairId: string; secretToken: string } | null {
  try {
    const raw = sessionStorage.getItem('redline_bridge_pair_v1');
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { pairId?: string; secretToken?: string };
    if (parsed.pairId && parsed.secretToken) {
      return { pairId: parsed.pairId, secretToken: parsed.secretToken };
    }
  } catch {
    // Ignore storage read failure
  }
  return null;
}

export const NetworkReconAndPocStudio: React.FC<NetworkReconAndPocStudioProps> = ({
  extractedIp,
  extractedContext,
  extractedPort,
  onOpenRange,
  onOpenBridge,
}) => {
  const sectionRef = useRef<HTMLElement | null>(null);

  // 1. Connected Network Auto-Detection State
  const [netCtx, setNetCtx] = useState<NetworkContextPayload | null>(null);
  const [ctxBusy, setCtxBusy] = useState(true);
  const [ctxError, setCtxError] = useState<string | null>(null);
  const [webrtcIps, setWebrtcIps] = useState<string[]>([]);
  const [browserNetSummary, setBrowserNetSummary] = useState<string>('Checking Navigator Network API...');

  // Paired Physical LAN Sweep Agent
  const [bridgeCreds, setBridgeCreds] = useState<{ pairId: string; secretToken: string } | null>(() =>
    readSavedBridgeCredentials()
  );
  const [agentCreateBusy, setAgentCreateBusy] = useState(false);
  const [copiedCmdId, setCopiedCmdId] = useState<string | null>(null);

  // 2. Same-Network Subnet Peer Scanner State
  const [cidrInput, setCidrInput] = useState('10.10.0.0/24');
  const [scanBusy, setScanBusy] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<SubnetScanPayload | null>(null);

  // 3. Extracted IP PoC Verifier State
  const [pocTarget, setPocTarget] = useState(extractedIp || '10.10.24.15');
  const [pocPort, setPocPort] = useState<string>(extractedPort ? String(extractedPort) : '');
  const [pocContextLabel, setPocContextLabel] = useState(extractedContext || 'Corp Web Range Host');
  const [pocBusy, setPocBusy] = useState(false);
  const [pocError, setPocError] = useState<string | null>(null);
  const [pocReport, setPocReport] = useState<ExtractedIpPocReport | null>(null);
  const pocPanelRef = useRef<HTMLDivElement | null>(null);

  const loadNetworkContext = useCallback(async () => {
    setCtxBusy(true);
    setCtxError(null);
    try {
      const creds = bridgeCreds || readSavedBridgeCredentials();
      const qs = creds
        ? `?pairId=${encodeURIComponent(creds.pairId)}&token=${encodeURIComponent(creds.secretToken)}`
        : '';
      const res = await fetch(`/api/network/context${qs}`);
      const data = (await res.json()) as NetworkContextPayload & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Failed to detect connected network context.');
      setNetCtx(data);
      if (data.recommendedScanCidr) {
        setCidrInput((prev) => (prev ? prev : data.recommendedScanCidr));
      }
    } catch (err) {
      setCtxError(err instanceof Error ? err.message : 'Unable to auto-detect network context.');
    } finally {
      setCtxBusy(false);
    }
  }, [bridgeCreds]);

  // Auto-detect OS/Host/Egress network + WebRTC browser ICE candidates on mount
  useEffect(() => {
    void loadNetworkContext();

    // Navigator NetworkInformation API
    try {
      const navConn = (navigator as unknown as {
        connection?: { effectiveType?: string; downlink?: number; rtt?: number; type?: string };
      }).connection;
      if (navConn) {
        const parts = [
          navConn.type ? `Link: ${navConn.type.toUpperCase()}` : null,
          navConn.effectiveType ? `Profile: ${navConn.effectiveType.toUpperCase()}` : null,
          typeof navConn.downlink === 'number' ? `Downlink: ${navConn.downlink} Mbps` : null,
          typeof navConn.rtt === 'number' ? `RTT: ${navConn.rtt} ms` : null,
        ].filter(Boolean);
        setBrowserNetSummary(parts.join(' · ') || 'Browser online (limited link telemetry)');
      } else {
        setBrowserNetSummary(navigator.onLine ? 'Online (Navigator connection stats restricted)' : 'Offline');
      }
    } catch {
      setBrowserNetSummary('Online');
    }

    // Real Browser WebRTC ICE Candidate Harvester
    let closed = false;
    let pc: RTCPeerConnection | null = null;
    try {
      if (typeof RTCPeerConnection !== 'undefined') {
        pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
        const discovered = new Set<string>();
        pc.createDataChannel('net-probe');
        pc.onicecandidate = (evt) => {
          if (closed || !evt.candidate?.candidate) return;
          const ipMatches = evt.candidate.candidate.match(/(?:\d{1,3}\.){3}\d{1,3}|(?:[a-f0-9:]+:+)+[a-f0-9]+/gi);
          if (ipMatches) {
            for (const cand of ipMatches) {
              if (!cand.endsWith('.local') && !discovered.has(cand)) {
                discovered.add(cand);
                setWebrtcIps(Array.from(discovered));
              }
            }
          }
        };
        void pc
          .createOffer()
          .then((offer) => pc?.setLocalDescription(offer))
          .catch(() => {});
      }
    } catch {
      // WebRTC may be disabled in privacy hardened browsers
    }

    const closeTimer = window.setTimeout(() => {
      closed = true;
      if (pc && pc.signalingState !== 'closed') {
        try {
          pc.close();
        } catch {
          // Ignore close error
        }
      }
    }, 3200);

    return () => {
      closed = true;
      window.clearTimeout(closeTimer);
      if (pc && pc.signalingState !== 'closed') {
        try {
          pc.close();
        } catch {
          // Ignore close error
        }
      }
    };
  }, [loadNetworkContext]);

  const handleRunSubnetScan = useCallback(
    async (overrideCidr?: string) => {
      const targetCidr = (overrideCidr ?? cidrInput).trim();
      if (!targetCidr) {
        setScanError('Enter a subnet CIDR or host IP to scan.');
        return;
      }
      setScanBusy(true);
      setScanError(null);
      try {
        const creds = bridgeCreds || readSavedBridgeCredentials();
        const res = await fetch('/api/network/scan-subnet', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            cidr: targetCidr,
            pairId: creds?.pairId,
            token: creds?.secretToken,
          }),
        });
        const data = (await res.json()) as SubnetScanPayload & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Subnet sweep failed.');
        setScanResult(data);
      } catch (err) {
        setScanError(err instanceof Error ? err.message : 'Unable to execute subnet sweep.');
      } finally {
        setScanBusy(false);
      }
    },
    [bridgeCreds, cidrInput]
  );

  const handleRunPocAudit = useCallback(
    async (targetOverride?: string, portOverride?: number) => {
      const targetVal = (targetOverride ?? pocTarget).trim();
      if (!targetVal) {
        setPocError('Enter an extracted IP address or hostname to run PoC verification.');
        return;
      }
      const resolvedPort =
        portOverride !== undefined
          ? portOverride
          : pocPort.trim() && /^\d+$/.test(pocPort.trim())
          ? Number(pocPort.trim())
          : undefined;

      setPocBusy(true);
      setPocError(null);
      try {
        const res = await fetch('/api/network/poc-verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target: targetVal, port: resolvedPort }),
        });
        const data = (await res.json()) as ExtractedIpPocReport & { error?: string };
        if (!res.ok) throw new Error(data.error || 'PoC audit failed for extracted target.');
        setPocReport(data);
      } catch (err) {
        setPocReport(null);
        setPocError(err instanceof Error ? err.message : 'Unable to reach PoC verification backend.');
      } finally {
        setPocBusy(false);
      }
    },
    [pocPort, pocTarget]
  );

  const bootstrappedRef = useRef(false);
  useEffect(() => {
    if (bootstrappedRef.current) return;
    bootstrappedRef.current = true;
    void handleRunSubnetScan('10.10.0.0/24');
    if (!extractedIp) {
      void handleRunPocAudit('10.10.24.15', 443);
    }
  }, [extractedIp, handleRunPocAudit, handleRunSubnetScan]);

  // Sync whenever parent extracts a new IP from GlobalThreatMap
  const lastExtractedRef = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (!extractedIp) return;
    const key = `${extractedIp}:${extractedPort || ''}:${extractedContext || ''}`;
    if (lastExtractedRef.current === key) return;
    lastExtractedRef.current = key;
    setPocTarget(extractedIp);
    setPocPort(extractedPort ? String(extractedPort) : '');
    setPocContextLabel(extractedContext || 'Extracted Threat IP');
    void handleRunPocAudit(extractedIp, extractedPort);
    window.setTimeout(() => {
      pocPanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }, 80);
  }, [extractedContext, extractedIp, extractedPort, handleRunPocAudit]);

  const handleCreateLanAgentSession = async () => {
    setAgentCreateBusy(true);
    try {
      const res = await fetch('/api/device-bridge/session', { method: 'POST' });
      const data = (await res.json()) as { pairId: string; secretToken: string; error?: string };
      if (!res.ok) throw new Error(data.error || 'Unable to generate pairing token.');
      const next = { pairId: data.pairId, secretToken: data.secretToken };
      setBridgeCreds(next);
      try {
        sessionStorage.setItem('redline_bridge_pair_v1', JSON.stringify(next));
      } catch {
        // Ignore sessionStorage error
      }
    } finally {
      setAgentCreateBusy(false);
    }
  };

  const lanSweepAgentCommand = useMemo(() => {
    if (!bridgeCreds) return '';
    const origin = window.location.origin;
    return `node -e "const os=require('os'),net=require('net');const ifs=Object.values(os.networkInterfaces()).flat().filter(x=>x&&x.family==='IPv4'&&!x.internal);const base=ifs[0]?ifs[0].address.split('.').slice(0,3).join('.'):'';const probe=(ip,port)=>new Promise(r=>{const s=new net.Socket();s.setTimeout(220);s.on('connect',()=>{s.destroy();r(port)});s.on('timeout',()=>{s.destroy();r(null)});s.on('error',()=>r(null));s.connect(port,ip)});(async()=>{const peers=[];if(base){await Promise.all(Array.from({length:64},(_,i)=>i+1).map(async h=>{const ip=base+'.'+h;const open=(await Promise.all([22,80,443,445,8080].map(p=>probe(ip,p)))).filter(Boolean);if(open.length)peers.push({ip,hostname:'lan-'+h,ports:open,vendor:'Physical LAN Peer'})}))}const res=await fetch('${origin}/api/device-bridge/telemetry',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pairId:'${bridgeCreds.pairId}',token:'${bridgeCreds.secretToken}',deviceId:'lan_'+os.hostname().replace(/[^a-zA-Z0-9]/g,'_'),deviceName:os.hostname(),deviceKind:'agent',platform:os.platform()+' '+os.arch(),localIps:ifs.map(x=>x.address),hardwareSummary:{lanPeers:peers}})});console.log('LAN Peers Synced:',peers.length,await res.json())})()"`;
  }, [bridgeCreds]);

  const handleCopy = (id: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedCmdId(id);
    window.setTimeout(() => setCopiedCmdId((cur) => (cur === id ? null : cur)), 1800);
  };

  const allMergedPeers = useMemo(() => {
    const map = new Map<string, DiscoveredPeer>();
    for (const p of netCtx?.pairedPeers || []) {
      map.set(p.ip, p);
    }
    for (const p of scanResult?.peers || []) {
      if (!map.has(p.ip)) map.set(p.ip, p);
    }
    for (const n of netCtx?.arpNeighbors || []) {
      if (!map.has(n.ip)) {
        map.set(n.ip, {
          ip: n.ip,
          hostname: `arp-${n.ip.replace(/\./g, '-')}`,
          mac: n.mac,
          vendor: `Neighbor (${n.iface})`,
          source: 'arp-neighbor',
          latencyMs: 1.0,
          openPorts: [],
          osGuess: n.state,
          riskSummary: 'Detected via OS kernel ARP/NDP cache',
        });
      }
    }
    return Array.from(map.values());
  }, [netCtx, scanResult]);

  return (
    <section
      ref={sectionRef}
      aria-labelledby="network-recon-poc-heading"
      className="scroll-mt-20 bg-white border border-zinc-200 rounded-xl overflow-hidden"
    >
      {/* Header */}
      <div className="px-4 sm:px-6 py-4 border-b border-zinc-200 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono font-semibold text-[#DC2626]">
            REAL NETWORK AUTO-DETECTION · SAME-NETWORK PEERS · EXTRACTED IP PoC ENGINE
          </p>
          <h2 id="network-recon-poc-heading" className="font-display text-lg sm:text-xl font-bold text-[#09090B] mt-0.5">
            Live Connected Network Scanner &amp; Target IP PoC Verifier
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={ctxBusy}
            onClick={() => void loadNetworkContext()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded-lg border border-zinc-200 disabled:opacity-50 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${ctxBusy ? 'animate-spin' : ''}`} />
            <span>Re-Detect Connected Network</span>
          </button>
          {onOpenBridge && (
            <button
              type="button"
              onClick={onOpenBridge}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded-lg transition-colors whitespace-nowrap"
            >
              <Wifi className="w-3.5 h-3.5" />
              <span>Open Full Device Bridge</span>
            </button>
          )}
        </div>
      </div>

      {/* SECTION A: Real Auto-Detected Network Context */}
      <div className="p-4 sm:p-6 bg-[#FAFAFA] border-b border-zinc-200 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-mono font-bold text-[#09090B]">
            <Network className="w-4 h-4 text-[#DC2626]" />
            <span>1. AUTO-DETECTED CONNECTED NETWORK TOPOLOGY</span>
          </div>
          <span className="text-[11px] font-mono text-zinc-500">
            {netCtx ? `${netCtx.platform} · Host ${netCtx.hostname}` : 'Probing kernel & WebRTC telemetry...'}
          </span>
        </div>

        {ctxError && (
          <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800">{ctxError}</div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="p-3.5 bg-white border border-zinc-200 rounded-lg space-y-1">
            <p className="text-[11px] font-mono text-zinc-500">OBSERVED CLIENT IP</p>
            <p className="font-mono text-sm font-bold text-[#09090B] tabular-nums truncate">
              {netCtx?.clientObservedIp || '...'}
            </p>
            <p className="text-[11px] text-zinc-600 truncate">{browserNetSummary}</p>
          </div>

          <div className="p-3.5 bg-white border border-zinc-200 rounded-lg space-y-1">
            <p className="text-[11px] font-mono text-zinc-500">PUBLIC EGRESS IP &amp; ASN</p>
            <p className="font-mono text-sm font-bold text-[#09090B] tabular-nums truncate">
              {netCtx?.egressGeo?.ip || 'Resolving...'}
            </p>
            <p className="text-[11px] text-zinc-600 truncate">
              {netCtx?.egressGeo?.connection?.asn
                ? `AS${netCtx.egressGeo.connection.asn} · ${netCtx.egressGeo.city || ''}, ${netCtx.egressGeo.country_code || ''}`
                : 'Checking egress GeoIP'}
            </p>
          </div>

          <div className="p-3.5 bg-white border border-zinc-200 rounded-lg space-y-1">
            <p className="text-[11px] font-mono text-zinc-500">WEBRTC ICE CANDIDATES</p>
            <p className="font-mono text-xs font-bold text-[#09090B] tabular-nums truncate">
              {webrtcIps.length > 0 ? webrtcIps.join(', ') : 'mDNS / Browser Masked'}
            </p>
            <p className="text-[11px] text-zinc-600">
              {webrtcIps.length > 0
                ? `${webrtcIps.length} live host/STUN ICE address(es)`
                : 'STUN candidate discovery active'}
            </p>
          </div>

          <div className="p-3.5 bg-white border border-zinc-200 rounded-lg space-y-1">
            <p className="text-[11px] font-mono text-zinc-500">OS NICS &amp; ARP NEIGHBORS</p>
            <p className="font-mono text-sm font-bold text-[#09090B] tabular-nums">
              {netCtx?.interfaces.length || 0} NICs · {netCtx?.arpNeighbors.length || 0} ARP Peers
            </p>
            <p className="text-[11px] text-zinc-600 truncate">
              Recommended Segment: {netCtx?.recommendedScanCidr || '10.10.0.0/24'}
            </p>
          </div>
        </div>

        {/* Detected Interfaces + Physical Wi-Fi / LAN Peer Sweep Bridge */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-6 p-3.5 bg-white border border-zinc-200 rounded-lg space-y-2">
            <p className="text-xs font-mono font-semibold text-[#09090B]">
              Detected Kernel Interfaces (Link-Local Metadata Guarded)
            </p>
            <div className="divide-y divide-zinc-100 max-h-36 overflow-y-auto text-xs font-mono">
              {(netCtx?.interfaces || []).map((nic, idx) => (
                <div key={`${nic.name}-${nic.address}-${idx}`} className="py-1.5 flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#09090B]">
                    {nic.name} <span className="text-zinc-500">({nic.cidr})</span>
                  </span>
                  <span className="text-[11px] text-zinc-600">
                    {nic.isMetadataLinkLocal
                      ? 'Link-Local Blocked'
                      : nic.internal
                      ? 'Loopback'
                      : `MAC ${nic.mac}`}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-6 p-3.5 bg-white border border-zinc-200 rounded-lg space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-mono font-semibold text-[#09090B]">
                <Laptop className="w-3.5 h-3.5 text-[#DC2626]" />
                <span>Physical Wi-Fi / Ethernet LAN Sweep Agent</span>
              </div>
              {!bridgeCreds ? (
                <button
                  type="button"
                  disabled={agentCreateBusy}
                  onClick={() => void handleCreateLanAgentSession()}
                  className="px-2.5 py-1 text-[11px] font-semibold bg-[#DC2626] hover:bg-[#B91C1C] text-white rounded transition-colors disabled:opacity-50"
                >
                  {agentCreateBusy ? 'Generating Token...' : 'Generate 1-Line LAN Sweep Cmd'}
                </button>
              ) : (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => handleCopy('lan-agent', lanSweepAgentCommand)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold bg-[#09090B] hover:bg-[#DC2626] text-white rounded transition-colors"
                  >
                    {copiedCmdId === 'lan-agent' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedCmdId === 'lan-agent' ? 'Copied' : `Copy Agent (${bridgeCreds.pairId})`}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void loadNetworkContext()}
                    className="px-2.5 py-1 text-[11px] font-semibold bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded border border-zinc-200"
                  >
                    Sync LAN Results
                  </button>
                </div>
              )}
            </div>
            <p className="text-[11px] text-zinc-600 leading-relaxed">
              Run the authenticated Node.js agent in your local terminal to sweep every router, phone, and computer on your physical Wi-Fi subnet and stream live discovered peers into the table below.
            </p>
            {lanSweepAgentCommand && (
              <pre className="p-2.5 rounded bg-[#09090B] text-zinc-200 font-mono text-[10px] overflow-x-auto max-h-20">
                {lanSweepAgentCommand}
              </pre>
            )}
          </div>
        </div>
      </div>

      {/* SECTION B & C SPLIT: Same-Network Peer Scanner + Direct IP PoC Verifier */}
      <div className="grid grid-cols-1 xl:grid-cols-12">
        {/* SECTION B: Same-Network Subnet Peer Discovery */}
        <div className="xl:col-span-6 p-4 sm:p-6 border-b xl:border-b-0 xl:border-r border-zinc-200 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-[#09090B]">
              <Radar className="w-4 h-4 text-[#DC2626]" />
              <span>2. SAME-NETWORK SUBNET PEER SCANNER ({allMergedPeers.length} PEERS)</span>
            </div>
            {scanResult && (
              <span className="text-[11px] font-mono text-zinc-500 tabular-nums">
                {scanResult.scannedCount} probed in {scanResult.durationMs}ms
              </span>
            )}
          </div>

          {/* Presets + Scan Bar */}
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <button
              type="button"
              onClick={() => {
                const c = netCtx?.recommendedScanCidr || '10.10.0.0/24';
                setCidrInput(c);
                void handleRunSubnetScan(c);
              }}
              className="px-2.5 py-1 bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded border border-zinc-200 font-medium"
            >
              Auto-Detected ({netCtx?.recommendedScanCidr || '10.10.0.0/24'})
            </button>
            <button
              type="button"
              onClick={() => {
                setCidrInput('10.10.0.0/24');
                void handleRunSubnetScan('10.10.0.0/24');
              }}
              className="px-2.5 py-1 bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded border border-zinc-200 font-medium"
            >
              Cyber-Range (10.10.0.0/24)
            </button>
            <button
              type="button"
              onClick={() => {
                setCidrInput('1.1.1.1/32');
                void handleRunSubnetScan('1.1.1.1/32');
              }}
              className="px-2.5 py-1 bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded border border-zinc-200 font-medium"
            >
              Probe Single IP (1.1.1.1/32)
            </button>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleRunSubnetScan();
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <label htmlFor="subnet-cidr-input" className="sr-only">
              Target subnet CIDR or IP address
            </label>
            <input
              id="subnet-cidr-input"
              type="text"
              value={cidrInput}
              onChange={(e) => setCidrInput(e.target.value)}
              placeholder="e.g. 10.10.0.0/24 or 192.168.1.0/24"
              className="flex-1 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
            <button
              type="submit"
              disabled={scanBusy}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#09090B] hover:bg-[#DC2626] rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Radar className="w-3.5 h-3.5" />
              <span>{scanBusy ? 'Scanning Subnet...' : 'Scan Connected Peers'}</span>
            </button>
          </form>

          {scanError && (
            <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800">{scanError}</div>
          )}

          {/* Discovered Peers List */}
          <div className="border border-zinc-200 rounded-lg overflow-hidden divide-y divide-zinc-200 max-h-[540px] overflow-y-auto">
            {allMergedPeers.length === 0 ? (
              <div className="p-6 text-center text-xs text-zinc-500">
                No active peers found on this CIDR yet. Select Cyber-Range or pair your local LAN sweep agent above.
              </div>
            ) : (
              allMergedPeers.map((peer) => {
                const isSelected = pocTarget === peer.ip;
                return (
                  <div
                    key={`${peer.ip}-${peer.source}`}
                    className={`p-3.5 space-y-2 transition-colors ${
                      isSelected ? 'bg-red-50/40' : 'bg-white hover:bg-zinc-50'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Server className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
                        <span className="font-mono text-xs font-bold text-[#09090B] tabular-nums">
                          {peer.ip}
                        </span>
                        <span className="text-xs text-zinc-600 truncate">{peer.hostname}</span>
                      </div>
                      <span className="text-[11px] font-mono text-zinc-500 uppercase">
                        {peer.source} · {peer.latencyMs !== null ? `${peer.latencyMs}ms` : 'ARP'}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-600">
                      <span>
                        {peer.vendor} · MAC <span className="font-mono">{peer.mac}</span>
                      </span>
                      <span className="font-mono text-[#09090B]">
                        {peer.openPorts.length > 0
                          ? `Ports: ${peer.openPorts.map((p) => p.port).join(', ')}`
                          : 'ICMP / ARP Live'}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <span className="text-[11px] text-zinc-600">{peer.riskSummary}</span>
                      <button
                        type="button"
                        onClick={() => {
                          setPocTarget(peer.ip);
                          setPocPort(peer.openPorts[0]?.port ? String(peer.openPorts[0].port) : '');
                          setPocContextLabel(`Network Peer · ${peer.hostname}`);
                          void handleRunPocAudit(peer.ip, peer.openPorts[0]?.port);
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-md transition-colors whitespace-nowrap shrink-0"
                      >
                        <Crosshair className="w-3 h-3" />
                        <span>Verify IP PoC</span>
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* SECTION C: Direct Extracted IP Access & Non-Destructive PoC Verifier */}
        <div ref={pocPanelRef} className="xl:col-span-6 p-4 sm:p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-[#09090B]">
              <Crosshair className="w-4 h-4 text-[#DC2626]" />
              <span>3. EXTRACTED IP ACCESS &amp; NON-DESTRUCTIVE PoC VERIFIER</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-500 truncate max-w-[220px]">
              Context: {pocContextLabel}
            </span>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleRunPocAudit();
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <label htmlFor="poc-target-ip-input" className="sr-only">
              Extracted IP address or hostname for PoC verification
            </label>
            <input
              id="poc-target-ip-input"
              type="text"
              value={pocTarget}
              onChange={(e) => setPocTarget(e.target.value)}
              placeholder="Extracted IP or Domain (e.g. 1.1.1.1 or 10.10.24.15)"
              className="flex-1 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
            <label htmlFor="poc-port-input" className="sr-only">
              Optional port
            </label>
            <input
              id="poc-port-input"
              type="text"
              value={pocPort}
              onChange={(e) => setPocPort(e.target.value)}
              placeholder="Port"
              className="w-full sm:w-20 px-3 py-2 text-xs font-mono bg-[#FAFAFA] border border-zinc-200 rounded-lg focus:outline-none focus:border-[#09090B]"
            />
            <button
              type="submit"
              disabled={pocBusy}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>{pocBusy ? 'Probing IP...' : 'Run IP PoC Verify'}</span>
            </button>
          </form>

          {/* Quick Targets */}
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            {[
              { label: '1.1.1.1 (Live TLS/HTTPS)', target: '1.1.1.1', port: 443, ctx: 'Cloudflare Anycast Edge' },
              { label: '10.10.24.15 (JWT/CORS Host)', target: '10.10.24.15', port: 443, ctx: 'Range Corp Web' },
              { label: '10.10.40.8 (Modbus/MQTT)', target: '10.10.40.8', port: 502, ctx: 'Range IoT Gateway' },
            ].map((q) => (
              <button
                key={q.target}
                type="button"
                onClick={() => {
                  setPocTarget(q.target);
                  setPocPort(String(q.port));
                  setPocContextLabel(q.ctx);
                  void handleRunPocAudit(q.target, q.port);
                }}
                className="px-2.5 py-1 bg-zinc-100 hover:bg-zinc-200 text-[#09090B] rounded border border-zinc-200 font-medium"
              >
                {q.label}
              </button>
            ))}
          </div>

          {pocError && (
            <div className="p-3.5 bg-red-50 border border-red-200 rounded-lg text-xs text-red-900 space-y-1">
              <p className="font-semibold">Guardrail / Verification Notice</p>
              <p>{pocError}</p>
            </div>
          )}

          {pocReport ? (
            <div className="space-y-4">
              {/* Target Dossier Summary */}
              <div className="p-4 bg-[#09090B] text-white rounded-lg space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-zinc-800 pb-3">
                  <div>
                    <p className="text-[11px] font-mono text-[#DC2626] font-semibold">
                      EXTRACTED TARGET DOSSIER · {pocReport.isRangeHost ? 'ISOLATED RANGE HOST' : 'LIVE INTERNET / TCP PROBE'}
                    </p>
                    <p className="font-mono text-base font-bold tabular-nums mt-0.5">
                      {pocReport.resolvedIp}{' '}
                      {pocReport.reversePtr && (
                        <span className="text-xs font-normal text-zinc-400">({pocReport.reversePtr})</span>
                      )}
                    </p>
                  </div>
                  {pocReport.isRangeHost && onOpenRange && (
                    <button
                      type="button"
                      onClick={() => onOpenRange(pocReport.reversePtr.split('.')[0], 'nmap -sV ' + pocReport.resolvedIp)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold bg-[#DC2626] hover:bg-[#B91C1C] text-white rounded"
                    >
                      <Terminal className="w-3 h-3" />
                      <span>Open In Range</span>
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                  <div>
                    <span className="text-zinc-400">ASN / Owner:</span>{' '}
                    <span className="text-zinc-100">{pocReport.asnSummary}</span>
                  </div>
                  <div>
                    <span className="text-zinc-400">Location / Segment:</span>{' '}
                    <span className="text-zinc-100">{pocReport.geoSummary}</span>
                  </div>
                  <div>
                    <span className="text-zinc-400">TLS Handshake:</span>{' '}
                    <span className="text-zinc-100">
                      {pocReport.tls.protocol
                        ? `${pocReport.tls.protocol} (${pocReport.tls.cipherName || 'Cipher'})`
                        : 'No TLS Listener'}
                    </span>
                  </div>
                  <div>
                    <span className="text-zinc-400">X.509 Cert:</span>{' '}
                    <span className="text-zinc-100">
                      {pocReport.tls.certIssuer
                        ? `${pocReport.tls.certIssuer} (${pocReport.tls.daysRemaining ?? '?'}d left)`
                        : 'N/A'}
                    </span>
                  </div>
                </div>

                {/* Live Wire Ports */}
                <div>
                  <p className="text-[11px] font-mono text-zinc-400 mb-1.5">
                    LIVE TCP OPEN PORTS &amp; SERVICE BANNERS ({pocReport.openPorts.length})
                  </p>
                  {pocReport.openPorts.length === 0 ? (
                    <p className="text-xs text-zinc-400 font-mono">
                      No tested ports accepted direct TCP connections within timeout (firewall DROP/filtered or offline C2 IP).
                    </p>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {pocReport.openPorts.map((p) => (
                        <span
                          key={p.port}
                          className="px-2 py-1 rounded bg-zinc-900 border border-zinc-700 font-mono text-[11px] text-zinc-100"
                        >
                          TCP/{p.port} · {p.service} ({p.latencyMs}ms)
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <pre className="p-3 rounded bg-zinc-950 border border-zinc-800 text-[11px] font-mono text-zinc-300 whitespace-pre-wrap break-all overflow-x-auto max-h-40">
                  {pocReport.httpAudit.rawHeadersPreview}
                </pre>
              </div>

              {/* Prioritized Security & Exposure Findings */}
              <div className="space-y-2">
                <p className="text-xs font-mono font-bold text-[#09090B]">
                  EXTRACTED IP EXPOSURE FINDINGS ({pocReport.findings.length})
                </p>
                {pocReport.findings.length === 0 ? (
                  <div className="p-3.5 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-900 flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0" />
                    <span>No weak headers, deprecated TLS, or Feodo C2 hits flagged on responding ports.</span>
                  </div>
                ) : (
                  <div className="space-y-2 max-h-60 overflow-y-auto">
                    {pocReport.findings.map((f) => (
                      <div key={f.id} className="p-3 bg-[#FAFAFA] border border-zinc-200 rounded-lg space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs font-mono">
                          <span
                            className={`font-bold ${
                              f.severity === 'CRITICAL' || f.severity === 'HIGH'
                                ? 'text-[#DC2626]'
                                : f.severity === 'MEDIUM'
                                ? 'text-amber-700'
                                : 'text-zinc-600'
                            }`}
                          >
                            [{f.severity}]
                          </span>
                          <span className="font-display font-bold text-[#09090B] flex-1">{f.title}</span>
                        </div>
                        <p className="text-[11px] font-mono text-zinc-700">{f.evidence}</p>
                        <p className="text-[11px] text-zinc-600">Remediation: {f.remediation}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Copyable PoC Commands Bound Directly to Extracted IP */}
              <div className="space-y-2">
                <p className="text-xs font-mono font-bold text-[#09090B]">
                  DIRECT PoC VERIFICATION COMMANDS FOR {pocReport.resolvedIp}
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {(
                    [
                      { id: 'tcp', label: 'TCP Banner Grab', cmd: pocReport.pocCommands.tcpBannerCmd },
                      { id: 'tls', label: 'TLS X.509 Verify', cmd: pocReport.pocCommands.tlsAuditCmd },
                      { id: 'cors', label: 'CORS Reflection Probe', cmd: pocReport.pocCommands.corsPocCmd },
                      { id: 'opt', label: 'HTTP Methods Audit', cmd: pocReport.pocCommands.methodsPocCmd },
                    ] as const
                  ).map((item) => (
                    <div key={item.id} className="p-2.5 bg-zinc-50 border border-zinc-200 rounded-lg space-y-1">
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                        <span className="font-semibold text-[#09090B]">{item.label}</span>
                        <button
                          type="button"
                          onClick={() => handleCopy(item.id, item.cmd)}
                          className="inline-flex items-center gap-1 text-zinc-600 hover:text-[#DC2626]"
                        >
                          {copiedCmdId === item.id ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                          <span>{copiedCmdId === item.id ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <p className="text-[10px] font-mono text-zinc-700 truncate">{item.cmd}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            !pocBusy &&
            !pocError && (
              <div className="p-6 bg-[#FAFAFA] border border-zinc-200 rounded-lg text-center text-xs text-zinc-500">
                Select any threat map IOC IP, click Verify IP PoC on a subnet peer, or enter a target IP above.
              </div>
            )
          )}
        </div>
      </div>
    </section>
  );
};
