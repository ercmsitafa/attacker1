import { Course, SkillPath } from '../types/curriculum';

export const ADVANCED_EXPANSION_COURSES: Course[] = [
  {
    id: 'red-team-adversary-emulation',
    code: 'SEC-421',
    title: 'Red Team Intrusion Chains, Lateral Movement & Adversary Emulation',
    subtitle:
      'Analyze multi-stage enterprise intrusion chains—initial access telemetry, Kerberos/NTLM lateral movement, C2 opsec—and build deterministic detection countermeasures.',
    track: 'Offensive & Network',
    difficulty: 'Expert',
    durationHours: 16,
    tools: ['CALDERA', 'BloodHound', 'Impacket', 'Zeek', 'Sigma'],
    prerequisites: ['Active Directory fundamentals', 'TCP/IP & Kerberos protocol flow'],
    outcomes: [
      'Map adversary intrusion chains from initial execution to Tier-0 domain compromise across MITRE ATT&CK',
      'Detect Pass-the-Ticket, Kerberoasting, and WMI/WinRM lateral movement via Zeek & Sysmon telemetry',
      'Enforce Tier-0 silo boundaries, Protected Users, and SMB signing across enterprise subnets',
    ],
    labId: 'ad-kerberos',
    labTitle: 'Red Team Lateral Movement & AD Hardening Lab',
    labSummary: 'Audit Kerberos delegation, lateral movement telemetry, and Tier-0 ACL escalation paths.',
    modules: [
      {
        id: 'sec421-m1',
        number: '01',
        title: 'Multi-Stage Intrusion Chains & Lateral Movement Telemetry',
        objective: 'Understand how red-team operators pivot across segmented networks and how defenders break the chain.',
        lessons: [
          {
            id: 'sec421-l1',
            title: 'Lateral Movement via WinRM, WMI & SMBv3 Named Pipes',
            durationMinutes: 35,
            frameworkRef: 'MITRE ATT&CK T1021 · T1047',
            summary: 'Dissect remote execution protocols used in enterprise red-team simulations and instrument host/network sensors to catch unauthorized pivots.',
            architectureOverview: [
              'Once an initial foothold is established on a workstation, adversaries enumerate local token privileges, SMB shares, and WinRM endpoints to pivot laterally without dropping noisy binaries.',
              'Defensive telemetry combines Zeek SMB/DCE-RPC logs with Windows Security Event 4624 (Logon Type 3), Event 4648 (Explicit Credentials), and Sysmon Event 1 parent-child anomalies (wmiprvse.exe spawning cmd/powershell).',
            ],
            attackMechanics: {
              heading: 'Living-off-the-Land Lateral Execution Signals',
              points: [
                'WMI remote execution spawns payloads as children of `WmiPrvSE.exe` rather than `explorer.exe`.',
                'Unconstrained delegation caches caller TGTs inside LSASS whenever coerced via RPC printer/EFSRPC callbacks.',
              ],
              artifact: {
                title: 'Simulated Lateral Movement Telemetry Record',
                language: 'json',
                code: `{
  "eventId": 4624,
  "logonType": 3,
  "parentProcess": "WmiPrvSE.exe",
  "childProcess": "powershell.exe -NoP -NonI",
  "sourceIp": "10.10.55.41",
  "mitreTechnique": "T1047"
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'Network Segmentation, SMB Signing & Tiered Auth Policies',
              points: [
                'Block workstation-to-workstation SMB (445/tcp) and WinRM (5985/tcp) at host firewall level.',
                'Enforce Authentication Policy Silos so Tier-0 accounts never authenticate to Tier-2 workstations.',
              ],
              artifact: {
                title: 'Sigma Rule: Suspicious WmiPrvSE Child Process',
                language: 'yaml',
                code: `title: WmiPrvSE Spawning Script Interpreter
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\\WmiPrvSE.exe'
    Image|endswith:
      - '\\powershell.exe'
      - '\\cmd.exe'
  condition: selection`,
              },
            },
            knowledgeCheck: {
              question: 'Which process-lineage pattern strongly indicates remote WMI lateral movement execution?',
              options: [
                'WmiPrvSE.exe spawning powershell.exe or cmd.exe on the target host.',
                'explorer.exe launching notepad.exe interactively.',
                'systemd starting nginx on port 443.',
              ],
              correctIndex: 0,
              explanation: 'Remote WMI execution runs inside the WMI Provider Host (`WmiPrvSE.exe`), making shell child processes a high-signal indicator.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec421-q1',
        scenario: 'During a purple-team exercise, an operator pivots from WS-04 to APP-09 without dropping files on disk.',
        question: 'Which host firewall control immediately prevents lateral SMB/WinRM movement between peer workstations?',
        options: [
          'Deny inbound TCP 445 and 5985/5986 from peer workstation subnets via host-based firewall policy.',
          'Disable TLS 1.3 on external web load balancers.',
          'Increase password minimum length to 9 characters.',
        ],
        correctIndex: 0,
        explanation: 'Micro-segmenting SMB and WinRM between workstations eliminates lateral pivoting paths regardless of credential hygiene.',
        domain: 'Lateral Movement Defense',
      },
      {
        id: 'sec421-q2',
        scenario: 'A Domain Admin logs into a compromised Tier-2 support laptop via RDP.',
        question: 'Which AD control blocks credential theft from that Tier-2 machine from compromising Tier-0?',
        options: [
          'Enforce Protected Users group + Authentication Policy Silos blocking Tier-0 logons on Tier-2 endpoints.',
          'Allow RC4-HMAC encryption for backwards compatibility.',
          'Enable Unconstrained Delegation on web servers.',
        ],
        correctIndex: 0,
        explanation: 'Tier isolation + Protected Users prevents Tier-0 TGTs and NTLM hashes from ever being cached on lower-tier hosts.',
        domain: 'Active Directory Tiering',
      },
    ],
  },
  {
    id: 'web-defacement-rasp-forensics',
    code: 'SEC-422',
    title: 'Web Defacement Forensics, HTTP/2 Desync & RASP Self-Protection',
    subtitle:
      'Investigate web defacements, reverse-proxy request smuggling, and cache poisoning; deploy SHA-256 asset integrity manifests, SRI, and strict CSP nonces.',
    track: 'Application Security',
    difficulty: 'Advanced',
    durationHours: 14,
    tools: ['Envoy', 'Nginx', 'CSP/SRI', 'ModSecurity', 'OpenTelemetry'],
    prerequisites: ['HTTP/1.1 & HTTP/2 framing', 'Web application security fundamentals'],
    outcomes: [
      'Trace web defacements across CI/CD artifact tampering, edge cache poisoning, and SSTI/CMS flaws',
      'Eliminate HTTP/2-to-HTTP/1.1 CRLF desync vulnerabilities in Envoy and Nginx ingress layers',
      'Deploy immutable read-only web roots with cryptographic SRI hashes and strict nonce-based CSP',
    ],
    labId: 'api-smuggle-grpc',
    labTitle: 'HTTP/2 Smuggling & Web Integrity Defense Lab',
    labSummary: 'Neutralize proxy desync vectors, enforce strict framing, and lock web root integrity.',
    modules: [
      {
        id: 'sec422-m1',
        number: '01',
        title: 'Web Defacement Root Causes & Cryptographic Integrity Guards',
        objective: 'Prevent unauthorized HTML/JS modification at origin, CDN cache, and browser execution time.',
        lessons: [
          {
            id: 'sec422-l1',
            title: 'Preventing Edge Cache Poisoning & Web Root Tampering',
            durationMinutes: 30,
            frameworkRef: 'OWASP A03 · MITRE T1491.001',
            summary: 'Analyze how HTTP desync and writable web roots enable large-scale defacements and harden both origin and browser.',
            architectureOverview: [
              'Modern defacements rarely require defacing static disk files manually; attackers abuse unkeyed HTTP headers (X-Forwarded-Host) to poison CDN caches or inject persistent DOM scripts via stored XSS/SSTI.',
              'Defense-in-depth pairs immutable container root filesystems (`readOnlyRootFilesystem: true`) with cryptographic Subresource Integrity (`integrity="sha384-..."`) and strict nonce-based Content-Security-Policy headers.',
            ],
            attackMechanics: {
              heading: 'Unkeyed Header Cache Poisoning & Mutable Web Roots',
              points: [
                'When a CDN caches a response keyed only on URL path while origin reflects `X-Forwarded-Host` into `<script src="...">`, every subsequent visitor receives the defaced/malicious payload.',
                'Writable `/var/www` directories inside app containers allow post-exploitation persistence by overwriting `index.html`.',
              ],
              artifact: {
                title: 'Vulnerable Proxy Cache Key Configuration',
                language: 'nginx',
                code: `# VULN: proxy_cache_key omits Host/X-Forwarded-Host while app reflects it
proxy_cache_key "$scheme$request_uri";`,
              },
            },
            defenseCountermeasures: {
              heading: 'Read-Only Immutable Origins, Strict CSP & SRI Verification',
              points: [
                'Strip untrusted forwarding headers at the outer edge and pin strict `Content-Security-Policy: default-src \'self\'; script-src \'nonce-...\'; object-src \'none\'`.',
                'Monitor `/var/www` SHA-256 manifests continuously via eBPF file-integrity monitoring (FIM).',
              ],
              artifact: {
                title: 'Hardened Edge Security Header Policy',
                language: 'nginx',
                code: `add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'strict-dynamic' 'nonce-$request_id'; frame-ancestors 'none';" always;
add_header X-Content-Type-Options "nosniff" always;`,
              },
            },
            knowledgeCheck: {
              question: 'Why does `readOnlyRootFilesystem: true` paired with Subresource Integrity (SRI) sharply reduce web defacement impact?',
              options: [
                'Attackers cannot modify served HTML/JS files on disk, and browsers refuse to execute tampered external scripts whose SHA-384 digest mismatches.',
                'It automatically rewrites SQL queries into GraphQL.',
                'It disables HTTPS certificate validation.',
              ],
              correctIndex: 0,
              explanation: 'Immutable filesystems prevent on-disk tampering while SRI enforces cryptographic script integrity in the client browser.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec422-q1',
        scenario: 'Visitors suddenly see a defaced homepage served directly from your CDN edge cache, even though the origin HTML file checksum is unchanged.',
        question: 'Which vulnerability most likely caused the defacement?',
        options: [
          'Web cache poisoning via unkeyed reflected headers or HTTP/2 request smuggling.',
          'AES-256-GCM nonce truncation.',
          'JTAG debug pins left unfused on a smart meter.',
        ],
        correctIndex: 0,
        explanation: 'Unkeyed header reflection or HTTP request smuggling poisons shared CDN caches without modifying origin disk files.',
        domain: 'Edge & Cache Security',
      },
      {
        id: 'sec422-q2',
        scenario: 'You need to guarantee that a compromised third-party CDN script cannot execute modified JavaScript on your login page.',
        question: 'Which browser security mechanism enforces exact script byte integrity?',
        options: [
          'Subresource Integrity (SRI) using `integrity="sha384-..."` paired with strict CSP.',
          'Enabling HTTP/1.0 keepalive.',
          'Setting `Access-Control-Allow-Origin: *`.',
        ],
        correctIndex: 0,
        explanation: 'SRI checks the cryptographic SHA-384 digest of fetched assets prior to execution.',
        domain: 'Browser Integrity',
      },
    ],
  },
  {
    id: 'purple-team-soar-containment',
    code: 'SEC-423',
    title: 'Purple Team Threat Hunting, SOAR Playbooks & Live Containment',
    subtitle:
      'Build automated SOAR containment playbooks, hunt ETW-Ti kernel telemetry, and orchestrate sub-minute host network quarantine without breaking evidence chains.',
    track: 'Defensive & Blue Team',
    difficulty: 'Expert',
    durationHours: 15,
    tools: ['Sysmon', 'ETW-Ti', 'Velociraptor', 'OpenSearch', 'Sigma'],
    prerequisites: ['SIEM query writing', 'OS memory & process internals'],
    outcomes: [
      'Correlate ETW-Ti kernel callbacks with Sysmon telemetry to detect memory injection in milliseconds',
      'Execute evidence-preserving SOAR network isolation before acquiring volatile memory dumps',
      'Validate containment playbooks continuously through repeatable purple-team drills',
    ],
    labId: 'dfir-hunting',
    labTitle: 'Live Incident Containment & DFIR Triage Lab',
    labSummary: 'Isolate compromised endpoints via SOAR policy while preserving volatile RAM evidence.',
    modules: [
      {
        id: 'sec423-m1',
        number: '01',
        title: 'ETW-Ti Kernel Telemetry & Evidence-Preserving SOAR Isolation',
        objective: 'Contain active intrusions rapidly while preserving volatile memory and process state.',
        lessons: [
          {
            id: 'sec423-l1',
            title: 'Detecting Unbacked RWX Injection & Automating VLAN Quarantine',
            durationMinutes: 35,
            frameworkRef: 'NIST SP 800-61r3 · MITRE D3FEND',
            summary: 'Use kernel threat intelligence providers and automated SOAR containment workflows to isolate active hosts cleanly.',
            architectureOverview: [
              'Legacy antivirus hooks in user-space (`ntdll.dll`) are bypassed by direct syscalls; modern EDR sensors subscribe to `Microsoft-Windows-Threat-Intelligence` (ETW-Ti) inside the kernel to observe `NtAllocateVirtualMemory` and `NtQueueApcThread` directly.',
              'When an alert fires, SOAR playbooks must apply host network containment (allowing only the EDR/DFIR management channel) BEFORE memory acquisition—never rebooting the host, which wipes volatile keys and injected shellcode.',
            ],
            attackMechanics: {
              heading: 'User-Mode Hook Evasion & Evidence Destruction Pitfalls',
              points: [
                'Direct syscalls skip EDR userland DLL detours, leaving user-mode API monitors blind.',
                'Rebooting or terminating the target process prematurely erases unbacked RWX memory regions and C2 session keys.',
              ],
              artifact: {
                title: 'ETW-Ti Kernel Injection Telemetry Event',
                language: 'json',
                code: `{
  "provider": "Microsoft-Windows-Threat-Intelligence",
  "event": "THREATINT_ALLOCVM_REMOTE",
  "protection": "PAGE_EXECUTE_READWRITE",
  "targetImage": "svchost.exe",
  "action": "SOAR_NETWORK_QUARANTINE"
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'Order of Volatility Containment + HVCI Blocklists',
              points: [
                'Quarantine the host at the EDR/NAC layer immediately to sever C2 egress while keeping the kernel alive.',
                'Acquire RAM (`winpmem` / LiME) and Velociraptor `$MFT` / `$UsnJrnl` triage packages before remediation.',
              ],
              artifact: {
                title: 'SOAR Containment Sequence',
                language: 'yaml',
                code: `steps:
  - edr.network_isolate(host_id, allow_mgmt=true)
  - dfir.acquire_volatile_memory(host_id)
  - dfir.collect_mft_and_sysmon(host_id)`,
              },
            },
            knowledgeCheck: {
              question: 'Why must a SOAR playbook isolate the host on the network BEFORE capturing volatile memory rather than rebooting?',
              options: [
                'Rebooting destroys volatile RAM artifacts (injected payloads, decrypted keys), whereas network isolation halts C2 egress while preserving RAM.',
                'Network isolation automatically formats the SSD safely.',
                'Rebooting makes Sysmon logs immutable.',
              ],
              correctIndex: 0,
              explanation: 'Following the Order of Volatility preserves RAM evidence while cutting off active adversary command-and-control.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec423-q1',
        scenario: 'An analyst spots an unbacked RWX memory injection alert on a production server.',
        question: 'What is the correct first containment action?',
        options: [
          'Apply EDR host network isolation to sever C2 traffic, then acquire a volatile memory image.',
          'Power off and reboot the server immediately.',
          'Delete all logs in /var/log to free space.',
        ],
        correctIndex: 0,
        explanation: 'Isolating network egress stops attacker control without destroying critical volatile RAM evidence.',
        domain: 'Incident Containment',
      },
      {
        id: 'sec423-q2',
        scenario: 'Malware uses direct syscalls to bypass userland `ntdll.dll` EDR hooks.',
        question: 'Which telemetry source remains resilient against userland unhooking?',
        options: [
          'Kernel-mode ETW-Ti (`Microsoft-Windows-Threat-Intelligence`) and eBPF LSM tracepoints.',
          'Client-side JavaScript console logs.',
          'Static filename allowlists in bash history.',
        ],
        correctIndex: 0,
        explanation: 'Kernel-level ETW-Ti and eBPF tracepoints observe syscalls inside kernel space regardless of userland DLL tampering.',
        domain: 'Kernel Telemetry',
      },
    ],
  },
  {
    id: 'hardware-root-of-trust-uefi',
    code: 'SEC-424',
    title: 'Hardware Root-of-Trust, UEFI Secure Boot & Silicon Enclaves',
    subtitle:
      'Architect TPM 2.0 measured boot chains, UEFI PK/KEK/dbx revocation hygiene, SPI flash lock bits, and confidential VM attestation policies.',
    track: 'IoT & Devices',
    difficulty: 'Expert',
    durationHours: 14,
    tools: ['TPM2-Tools', 'CHIPSEC', 'UEFI EDK2', 'OpenTitan', 'SEV-SNP'],
    prerequisites: ['Embedded Linux boot flow', 'Public-key cryptography basics'],
    outcomes: [
      'Audit UEFI Secure Boot variables, DBX revocations, and SPI flash BIOS_CNTL lock registers',
      'Bind disk encryption and workload secrets strictly to TPM 2.0 PCR[0..7] measured boot policies',
      'Verify remote hardware attestation quotes before releasing KMS decryption keys',
    ],
    labId: 'iot-firmware',
    labTitle: 'Firmware Root-of-Trust & TPM Attestation Lab',
    labSummary: 'Lock JTAG/SPI debug interfaces, enforce anti-rollback, and verify measured boot posture.',
    modules: [
      {
        id: 'sec424-m1',
        number: '01',
        title: 'Measured Boot, TPM 2.0 PCR Sealing & Firmware Hardening',
        objective: 'Anchor software integrity in immutable hardware roots of trust.',
        lessons: [
          {
            id: 'sec424-l1',
            title: 'Securing UEFI SPI Flash, DBX Revocations & TPM PCR Policies',
            durationMinutes: 30,
            frameworkRef: 'NIST SP 800-193 · TCG TPM 2.0',
            summary: 'Eliminate persistent bootkit surfaces by locking SPI flash write protections and sealing secrets to verified PCR measurements.',
            architectureOverview: [
              'If an adversary can overwrite SPI flash or load an outdated signed bootloader (`dbx` missing revocation), OS-level EDR protections are undermined before the kernel even boots.',
              'Platform Firmware Resiliency (NIST SP 800-193) enforces immutable ROM boot verification, SPI `BLE`/`BIOSWE` hardware locks, and TPM 2.0 PCR[7] Secure Boot state sealing.',
            ],
            attackMechanics: {
              heading: 'Unprotected SPI Flash & Stale UEFI DBX Bootkits',
              points: [
                'Misconfigured `BIOS_CNTL` registers with `SMM_BWP=0` allow ring-0 malware to reflash SPI firmware directly.',
                'Outdated UEFI `dbx` lists leave known-vulnerable signed bootloaders (e.g., BlackLotus) exploitable.',
              ],
              artifact: {
                title: 'CHIPSEC Firmware Lock Audit Output',
                language: 'text',
                code: `[!] FAIL: BIOSWE=0 BLE=0 SMM_BWP=0 (SPI Flash unprotected against ring-0 writes)
[!] WARN: UEFI dbx missing CVE-2023-24932 bootloader revocations`,
              },
            },
            defenseCountermeasures: {
              heading: 'Hardware Lock Bits, Measured Boot & Remote Attestation',
              points: [
                'Enable `BLE=1` and `SMM_BWP=1`, lock JTAG eFuses in production silicon, and automate UEFI `dbx` updates.',
                'Seal LUKS/BitLocker keys to TPM PCR[0,2,4,7] with PIN/AuthPolicy so boot tampering immediately denies unsealing.',
              ],
              artifact: {
                title: 'TPM2 PCR Policy Unseal Verification',
                language: 'bash',
                code: `tpm2_pcrread sha256:0,2,4,7
tpm2_createpolicy --policy-pcr -l sha256:0,2,4,7 -L pcr.policy`,
              },
            },
            knowledgeCheck: {
              question: 'Why must UEFI `dbx` revocations be kept current alongside Secure Boot enabled?',
              options: [
                'Because previously signed bootloaders with known vulnerabilities remain trusted by Secure Boot until explicitly revoked in `dbx`.',
                'Because `dbx` stores Wi-Fi WPA3 pre-shared keys.',
                'Because `dbx` disables TPM PCR hashing.',
              ],
              correctIndex: 0,
              explanation: 'Secure Boot trusts any binary signed by an active `db` CA unless its hash/signer is explicitly blocked in `dbx`.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec424-q1',
        scenario: 'A firmware audit shows `SMM_BWP=0` and `BLE=0` on an enterprise fleet.',
        question: 'What risk does this hardware misconfiguration expose?',
        options: [
          'Ring-0 or compromised OS code can modify SPI flash firmware persistently across OS reinstalls.',
          'HTTP/2 header compression fails on Nginx.',
          'JWT HMAC keys rotate every 5 minutes.',
        ],
        correctIndex: 0,
        explanation: 'Without BIOS Lock Enable (`BLE`) and SMM BIOS Write Protect (`SMM_BWP`), ring-0 attackers can overwrite SPI flash.',
        domain: 'Firmware Security',
      },
      {
        id: 'sec424-q2',
        scenario: 'You want full-disk encryption keys to refuse unsealing if a bootkit alters the UEFI bootloader or Secure Boot policy.',
        question: 'Which TPM 2.0 mechanism enforces this cryptographic binding?',
        options: [
          'Sealing the disk key to TPM 2.0 PCR[0..7] values including PCR[7] Secure Boot configuration.',
          'Storing the disk key in plaintext inside `/etc/fstab`.',
          'Disabling measured boot in BIOS.',
        ],
        correctIndex: 0,
        explanation: 'TPM PCR sealing cryptographically binds secret release to exact measured firmware and Secure Boot state.',
        domain: 'TPM 2.0 Attestation',
      },
    ],
  },
];

export const ADVANCED_EXPANSION_SKILL_PATH: SkillPath = {
  id: 'purple-adversary-operations-lead',
  title: 'Purple Team Adversary Operations & Hardware Trust Lead',
  role: 'Staff Red/Blue Purple Operations Architect',
  description:
    'Combine red-team lateral movement analysis, web defacement & HTTP/2 RASP forensics, ETW-Ti SOAR containment, and UEFI/TPM 2.0 hardware root-of-trust engineering.',
  estimatedHours: 59,
  courseIds: [
    'red-team-adversary-emulation',
    'web-defacement-rasp-forensics',
    'purple-team-soar-containment',
    'hardware-root-of-trust-uefi',
  ],
  focusAreas: ['Red/Blue Intrusion Chains', 'Defacement & RASP', 'ETW-Ti & SOAR', 'UEFI & TPM 2.0'],
};
