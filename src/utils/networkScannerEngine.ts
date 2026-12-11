import net from 'node:net';

export interface DerivedSubnet {
  valid: boolean;
  cidr: string;
  networkAddress: string;
  broadcastAddress: string;
  prefix: number;
  hostIps: string[];
  truncatedTo64: boolean;
  reason?: string;
}

export interface PortBannerProbe {
  port: number;
  open: boolean;
  service: string;
  latencyMs: number;
  banner: string;
}

export interface DiscoveredPeer {
  ip: string;
  hostname: string;
  mac: string;
  vendor: string;
  source: 'os-interface' | 'arp-neighbor' | 'tcp-sweep' | 'webrtc-ice' | 'lan-agent' | 'range-host';
  latencyMs: number | null;
  openPorts: PortBannerProbe[];
  osGuess: string;
  riskSummary: string;
}

export interface PocSecurityFinding {
  id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO';
  title: string;
  evidence: string;
  remediation: string;
}

export function isCloudMetadataIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  if (!ip) return true;
  if (ip.startsWith('::ffff:')) {
    return isCloudMetadataIp(ip.slice(7));
  }
  const v = net.isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 169 && b === 254) return true;
    if (a === 0 || a >= 224) return true;
    return false;
  }
  if (v === 6) {
    if (ip === '::' || ip.startsWith('fe80:') || ip.startsWith('fd00:ec2:') || ip.startsWith('ff')) {
      return true;
    }
    return false;
  }
  return true;
}

export function parseIpv4ToInt(ip: string): number | null {
  if (net.isIPv4(ip.trim()) === false) return null;
  const parts = ip.trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return (
    ((parts[0] << 24) >>> 0) +
    ((parts[1] << 16) >>> 0) +
    ((parts[2] << 8) >>> 0) +
    (parts[3] >>> 0)
  ) >>> 0;
}

export function intToIpv4(num: number): string {
  const u = num >>> 0;
  return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`;
}

export function deriveSubnetHosts(cidrOrIp: string, maxHosts = 64): DerivedSubnet {
  const raw = cidrOrIp.trim();
  const [ipPart, prefixPart] = raw.split('/');
  const baseInt = parseIpv4ToInt(ipPart || '');
  if (baseInt === null) {
    return {
      valid: false,
      cidr: raw,
      networkAddress: '',
      broadcastAddress: '',
      prefix: 24,
      hostIps: [],
      truncatedTo64: false,
      reason: 'Enter a valid IPv4 address or CIDR block (e.g., 192.168.1.0/24).',
    };
  }

  if (isCloudMetadataIp(ipPart)) {
    return {
      valid: false,
      cidr: raw,
      networkAddress: '',
      broadcastAddress: '',
      prefix: 24,
      hostIps: [],
      truncatedTo64: false,
      reason: 'Link-local metadata and reserved multicast ranges (169.254.0.0/16) are blocked.',
    };
  }

  let prefix = prefixPart !== undefined ? Number(prefixPart) : 24;
  if (!Number.isInteger(prefix) || prefix < 8 || prefix > 32) {
    return {
      valid: false,
      cidr: raw,
      networkAddress: '',
      broadcastAddress: '',
      prefix: 24,
      hostIps: [],
      truncatedTo64: false,
      reason: 'CIDR prefix must be between /8 and /32.',
    };
  }

  if (prefix === 32) {
    const single = intToIpv4(baseInt);
    return {
      valid: true,
      cidr: `${single}/32`,
      networkAddress: single,
      broadcastAddress: single,
      prefix: 32,
      hostIps: [single],
      truncatedTo64: false,
    };
  }

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const networkInt = (baseInt & mask) >>> 0;
  const broadcastInt = (networkInt | (~mask >>> 0)) >>> 0;
  const firstUsable = networkInt + 1;
  const lastUsable = broadcastInt - 1;
  const totalUsable = Math.max(0, lastUsable - firstUsable + 1);

  const clampedPrefix = totalUsable > maxHosts ? 26 : prefix;
  let windowStart = firstUsable;
  let windowEnd = lastUsable;
  let truncatedTo64 = false;

  if (totalUsable > maxHosts) {
    truncatedTo64 = true;
    const anchorOffset = Math.max(0, baseInt - firstUsable);
    const half = Math.floor(maxHosts / 2);
    const startOffset = Math.max(0, Math.min(totalUsable - maxHosts, anchorOffset - half));
    windowStart = firstUsable + startOffset;
    windowEnd = Math.min(lastUsable, windowStart + maxHosts - 1);
  }

  const hostIps: string[] = [];
  for (let addr = windowStart; addr <= windowEnd; addr++) {
    const candidate = intToIpv4(addr);
    if (!isCloudMetadataIp(candidate)) {
      hostIps.push(candidate);
    }
  }

  return {
    valid: true,
    cidr: `${intToIpv4(networkInt)}/${prefix}`,
    networkAddress: intToIpv4(networkInt),
    broadcastAddress: intToIpv4(broadcastInt),
    prefix: clampedPrefix,
    hostIps,
    truncatedTo64,
  };
}

export function classifyServiceFromBanner(port: number, rawBanner: string): string {
  const b = rawBanner.trim();
  const lower = b.toLowerCase();
  if (lower.startsWith('ssh-')) return `SSH (${b.split(/[\r\n]/)[0].slice(0, 32)})`;
  if (lower.includes('http/') || lower.includes('<html')) {
    return port === 443 || port === 8443 ? 'HTTPS / TLS Service' : 'HTTP Web Service';
  }
  if (lower.startsWith('+pong') || lower.startsWith('-err') || lower.startsWith('-noauth')) {
    return 'Redis Key-Value Store';
  }
  if (lower.includes('mysql') || lower.includes('mariadb')) return 'MySQL / MariaDB';
  if (lower.startsWith('220 ')) return 'SMTP / FTP Service';

  const portMap: Record<number, string> = {
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    111: 'RPCBind',
    139: 'NetBIOS-SSN',
    443: 'HTTPS',
    445: 'SMB / CIFS',
    3000: 'Node / Web App',
    3306: 'MySQL',
    3389: 'RDP',
    5432: 'PostgreSQL',
    5900: 'VNC',
    6379: 'Redis',
    8080: 'HTTP-Alt',
    8443: 'HTTPS-Alt',
    9200: 'Elasticsearch',
  };
  return portMap[port] || `TCP/${port}`;
}

export function evaluateHttpPocFindings(input: {
  target: string;
  openPorts: PortBannerProbe[];
  tlsProtocol: string | null;
  tlsAuthorized: boolean;
  certDaysRemaining: number | null;
  httpStatus: number | null;
  corsAllowOrigin: string | null;
  corsAllowCreds: string | null;
  optionsAllow: string | null;
  serverHeader: string | null;
  strictTransportSecurity: string | null;
  contentSecurityPolicy: string | null;
  xFrameOptions: string | null;
  securityTxtFound: boolean;
  feodoThreatMatch?: { malware: string; port: number; status: string; asName?: string } | null;
}): PocSecurityFinding[] {
  const findings: PocSecurityFinding[] = [];

  if (input.feodoThreatMatch) {
    findings.push({
      id: 'feodo-c2-match',
      severity: 'CRITICAL',
      title: `Active Botnet C2 Indicator Matched (${input.feodoThreatMatch.malware})`,
      evidence: `Target matches live Abuse.ch Feodo Tracker C2 feed on TCP/${input.feodoThreatMatch.port} (${input.feodoThreatMatch.status}, ${input.feodoThreatMatch.asName || 'Unknown AS'}).`,
      remediation: 'Block egress/ingress immediately at perimeter nftables firewall and isolate any internal endpoints communicating with this IP.',
    });
  }

  const dangerousOpen = input.openPorts.filter((p) =>
    p.open && [21, 23, 445, 3306, 3389, 5432, 6379, 9200].includes(p.port)
  );
  for (const p of dangerousOpen) {
    findings.push({
      id: `exposed-port-${p.port}`,
      severity: [23, 445, 6379, 9200].includes(p.port) ? 'CRITICAL' : 'HIGH',
      title: `Exposed Administrative / Data Service on TCP/${p.port} (${p.service})`,
      evidence: p.banner
        ? `TCP connect succeeded in ${p.latencyMs}ms with live banner: ${p.banner.slice(0, 90)}`
        : `TCP connect handshake completed in ${p.latencyMs}ms on ${input.target}:${p.port}.`,
      remediation: `Restrict TCP/${p.port} behind WireGuard/mTLS or host nftables allowlists and require authentication.`,
    });
  }

  if (
    input.corsAllowOrigin &&
    (input.corsAllowOrigin === 'https://poc-audit.example' || input.corsAllowOrigin === '*') &&
    input.corsAllowCreds?.toLowerCase() === 'true'
  ) {
    findings.push({
      id: 'cors-credential-reflection',
      severity: 'HIGH',
      title: 'CORS Arbitrary Origin Reflection with Credentials Allowed',
      evidence: `Probe with Origin: https://poc-audit.example returned Access-Control-Allow-Origin: ${input.corsAllowOrigin} with Access-Control-Allow-Credentials: true.`,
      remediation: 'Replace dynamic Origin reflection with an exact-match origin allowlist and never combine wildcard origins with Allow-Credentials.',
    });
  }

  if (input.optionsAllow && /\bTRACE\b|\bPUT\b|\bDELETE\b/i.test(input.optionsAllow)) {
    findings.push({
      id: 'http-methods-exposed',
      severity: 'MEDIUM',
      title: 'Permissive HTTP Methods Advertised via OPTIONS',
      evidence: `Allow header advertised: ${input.optionsAllow}`,
      remediation: 'Disable HTTP TRACE and unauthenticated PUT/DELETE handlers at the reverse proxy.',
    });
  }

  if (input.tlsProtocol && (input.tlsProtocol === 'TLSv1' || input.tlsProtocol === 'TLSv1.1')) {
    findings.push({
      id: 'legacy-tls-version',
      severity: 'HIGH',
      title: `Deprecated TLS Protocol Negotiated (${input.tlsProtocol})`,
      evidence: `TLS handshake accepted legacy protocol ${input.tlsProtocol}.`,
      remediation: 'Restrict minimum TLS version to TLSv1.2 / TLSv1.3 in Nginx, Envoy, or CDN configuration.',
    });
  } else if (input.httpStatus !== null && !input.tlsProtocol) {
    findings.push({
      id: 'cleartext-http',
      severity: 'MEDIUM',
      title: 'Cleartext HTTP Endpoint Responding Without TLS',
      evidence: `HTTP/${input.httpStatus} served over unencrypted TCP.`,
      remediation: 'Enforce 301 HTTPS redirect with HSTS max-age >= 31536000.',
    });
  }

  if (input.httpStatus !== null && input.tlsProtocol && !input.strictTransportSecurity) {
    findings.push({
      id: 'missing-hsts',
      severity: 'MEDIUM',
      title: 'Missing Strict-Transport-Security (HSTS) Header',
      evidence: `HTTPS returned ${input.httpStatus} without Strict-Transport-Security.`,
      remediation: 'Add Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.',
    });
  }

  if (input.httpStatus !== null && !input.contentSecurityPolicy) {
    findings.push({
      id: 'missing-csp',
      severity: 'MEDIUM',
      title: 'Missing Content-Security-Policy (CSP)',
      evidence: `HTTPS returned ${input.httpStatus} without CSP script-src controls.`,
      remediation: 'Enforce nonce-based Content-Security-Policy to neutralize XSS payloads.',
    });
  }

  if (input.serverHeader) {
    findings.push({
      id: 'server-banner-disclosure',
      severity: 'INFO',
      title: 'Server Version / Product Banner Exposed',
      evidence: `Server: ${input.serverHeader}`,
      remediation: 'Suppress detailed Server version strings (`server_tokens off;`).',
    });
  }

  if (!input.securityTxtFound && input.httpStatus !== null) {
    findings.push({
      id: 'missing-security-txt',
      severity: 'INFO',
      title: 'RFC 9116 /.well-known/security.txt Absent',
      evidence: 'No coordinated vulnerability disclosure contact file detected.',
      remediation: 'Publish signed security contact metadata at /.well-known/security.txt.',
    });
  }

  return findings;
}

export function buildExtractedIpPocCommands(targetIp: string, openPorts: PortBannerProbe[]): {
  tcpBannerCmd: string;
  tlsAuditCmd: string;
  corsPocCmd: string;
  methodsPocCmd: string;
} {
  const safeTarget = targetIp.replace(/[^a-zA-Z0-9.:_-]/g, '');
  const webPort = openPorts.find((p) => p.open && (p.port === 443 || p.port === 8443))?.port
    || openPorts.find((p) => p.open && (p.port === 80 || p.port === 8080 || p.port === 3000))?.port
    || 443;
  const scheme = webPort === 80 || webPort === 8080 || webPort === 3000 ? 'http' : 'https';
  const hostBracketed = safeTarget.includes(':') ? `[${safeTarget}]` : safeTarget;
  const urlBase = `${scheme}://${hostBracketed}${(scheme === 'https' && webPort === 443) || (scheme === 'http' && webPort === 80) ? '' : `:${webPort}`}`;

  return {
    tcpBannerCmd: `nc -zv -w 2 ${safeTarget} ${openPorts.filter((p) => p.open).map((p) => p.port).slice(0, 6).join(' ') || '22 80 443'}`,
    tlsAuditCmd: `openssl s_client -connect ${hostBracketed}:443 -servername ${safeTarget} -tls1_3 </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates`,
    corsPocCmd: `curl -ik -sS -m 4 -H "Origin: https://poc-audit.example" "${urlBase}/"`,
    methodsPocCmd: `curl -ik -sS -m 4 -X OPTIONS "${urlBase}/"`,
  };
}
