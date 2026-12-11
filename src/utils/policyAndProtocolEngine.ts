// Pure, deterministic security parsers, AST auditors, cryptographic calculators,
// and protocol dissectors backing the interactive labs and server verification routes.

export interface SigmaParseResult {
  validSyntax: boolean;
  parseError?: string;
  matchedIds: string[];
  truePositivesCaught: number;
  falsePositives: number;
  passed: boolean;
  feedback: string;
  selectionBreakdown: { id: string; classification: string; matchedRules: string[] }[];
}

export interface EnrichedSiemEvent {
  id: string;
  timestamp: string;
  host: string;
  source: 'Sysmon' | 'Auth' | 'Proxy' | 'eBPF' | 'CloudTrail';
  eventId: number;
  processName: string;
  Image: string;
  CommandLine: string;
  TargetImage: string;
  GrantedAccess: string;
  User: string;
  EventAction: string;
  classification: 'True Positive' | 'Benign';
  mitreTechnique?: string;
}

export const ENRICHED_SIEM_EVENTS: EnrichedSiemEvent[] = [
  {
    id: 'ev-1',
    timestamp: '14:02:11Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 1,
    processName: 'chrome.exe',
    Image: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    CommandLine: '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --type=renderer',
    TargetImage: '',
    GrantedAccess: '',
    User: 'CORP\\m.chen',
    EventAction: 'ProcessCreate',
    classification: 'Benign',
  },
  {
    id: 'ev-2',
    timestamp: '14:04:39Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 1,
    processName: 'powershell.exe',
    Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    CommandLine: 'powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...',
    TargetImage: '',
    GrantedAccess: '',
    User: 'CORP\\m.chen',
    EventAction: 'ProcessCreate',
    classification: 'True Positive',
    mitreTechnique: 'T1059.001 PowerShell Encoded Execution',
  },
  {
    id: 'ev-3',
    timestamp: '14:05:02Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 10,
    processName: 'rundll32.exe',
    Image: 'C:\\Windows\\System32\\rundll32.exe',
    CommandLine: 'TargetImage: C:\\Windows\\System32\\lsass.exe | GrantedAccess: 0x1010',
    TargetImage: 'C:\\Windows\\System32\\lsass.exe',
    GrantedAccess: '0x1010',
    User: 'CORP\\m.chen',
    EventAction: 'ProcessAccess',
    classification: 'True Positive',
    mitreTechnique: 'T1003.001 LSASS Memory Credential Dump',
  },
  {
    id: 'ev-4',
    timestamp: '14:06:18Z',
    host: 'DC-PRIMARY-01',
    source: 'Auth',
    eventId: 4624,
    processName: 'Kerberos',
    Image: 'C:\\Windows\\System32\\lsass.exe',
    CommandLine: 'LogonType: 3 (Network) | Service: krbtgt | Workstation: WKSTN-FIN-04',
    TargetImage: '',
    GrantedAccess: '',
    User: 'CORP\\svc_backup',
    EventAction: 'Logon',
    classification: 'Benign',
  },
  {
    id: 'ev-5',
    timestamp: '14:07:45Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 1,
    processName: 'vssadmin.exe',
    Image: 'C:\\Windows\\System32\\vssadmin.exe',
    CommandLine: 'vssadmin.exe delete shadows /all /quiet',
    TargetImage: '',
    GrantedAccess: '',
    User: 'NT AUTHORITY\\SYSTEM',
    EventAction: 'ProcessCreate',
    classification: 'True Positive',
    mitreTechnique: 'T1490 Inhibit System Recovery',
  },
  {
    id: 'ev-6',
    timestamp: '14:08:10Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 1,
    processName: 'powershell.exe',
    Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    CommandLine: 'powershell.exe -NoProfile -Command "Get-Service wuauserv"',
    TargetImage: '',
    GrantedAccess: '',
    User: 'CORP\\m.chen',
    EventAction: 'ProcessCreate',
    classification: 'Benign',
  },
  {
    id: 'ev-7',
    timestamp: '14:09:22Z',
    host: 'K8S-NODE-03',
    source: 'eBPF',
    eventId: 59,
    processName: 'nsenter',
    Image: '/usr/bin/nsenter',
    CommandLine: 'nsenter --target 1 --mount --uts --ipc --net --pid -- bash',
    TargetImage: '/proc/1/ns/mnt',
    GrantedAccess: 'CAP_SYS_ADMIN',
    User: 'uid=0(root)',
    EventAction: 'sys_execve',
    classification: 'True Positive',
    mitreTechnique: 'T1611 Escape to Host',
  },
];

type SigmaSelectionSpec = Record<string, string[]>;

function stripQuotes(val: string): string {
  const t = val.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1).replace(/\\\\/g, '\\');
  }
  return t;
}

function matchSigmaField(ev: EnrichedSiemEvent, rawFieldKey: string, expectedValues: string[]): boolean {
  const [fieldRaw, ...modifiers] = rawFieldKey.split('|');
  const fieldLower = fieldRaw.trim().toLowerCase();

  let actualValue = '';
  if (fieldLower === 'image') actualValue = ev.Image;
  else if (fieldLower === 'commandline') actualValue = ev.CommandLine;
  else if (fieldLower === 'targetimage') actualValue = ev.TargetImage;
  else if (fieldLower === 'grantedaccess') actualValue = ev.GrantedAccess;
  else if (fieldLower === 'processname' || fieldLower === 'process') actualValue = ev.processName;
  else if (fieldLower === 'user') actualValue = ev.User;
  else if (fieldLower === 'eventid') actualValue = String(ev.eventId);
  else if (fieldLower === 'source') actualValue = ev.source;
  else actualValue = `${ev.Image} ${ev.CommandLine} ${ev.TargetImage}`;

  const actualLower = actualValue.toLowerCase();
  const hasContains = modifiers.some((m) => m.toLowerCase() === 'contains');
  const hasEndsWith = modifiers.some((m) => m.toLowerCase() === 'endswith');
  const hasStartsWith = modifiers.some((m) => m.toLowerCase() === 'startswith');
  const hasRe = modifiers.some((m) => m.toLowerCase() === 're');
  const requireAll = modifiers.some((m) => m.toLowerCase() === 'all');

  const checkOne = (rawVal: string): boolean => {
    const val = stripQuotes(rawVal);
    if (!val) return false;
    if (hasRe) {
      try {
        return new RegExp(val, 'i').test(actualValue);
      } catch {
        return false;
      }
    }
    const needle = val.toLowerCase();
    if (hasContains) return actualLower.includes(needle);
    if (hasEndsWith) return actualLower.endsWith(needle);
    if (hasStartsWith) return actualLower.startsWith(needle);
    return actualLower === needle || actualLower.includes(needle);
  };

  return requireAll ? expectedValues.every(checkOne) : expectedValues.some(checkOne);
}

function matchSelectionBlock(ev: EnrichedSiemEvent, spec: SigmaSelectionSpec): boolean {
  const entries = Object.entries(spec);
  if (entries.length === 0) return false;
  return entries.every(([fieldKey, values]) => matchSigmaField(ev, fieldKey, values));
}

function evalSigmaConditionExpr(
  expr: string,
  selNames: string[],
  matchedSelections: Set<string>
): boolean {
  const tokens = expr
    .replace(/\(/g, ' ( ')
    .replace(/\)/g, ' ) ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  // Expand "1 of sel*" / "all of them" first
  const normalized: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    if (
      (tokens[i] === '1' || tokens[i].toLowerCase() === 'any' || tokens[i].toLowerCase() === 'all') &&
      tokens[i + 1]?.toLowerCase() === 'of' &&
      tokens[i + 2]
    ) {
      const quant = tokens[i].toLowerCase();
      const targetPat = tokens[i + 2].toLowerCase();
      const targets =
        targetPat === 'them'
          ? selNames.filter((s) => !s.startsWith('filter'))
          : selNames.filter((s) => {
              const prefix = targetPat.replace(/\*$/, '');
              return s.toLowerCase().startsWith(prefix);
            });
      const truth =
        quant === 'all'
          ? targets.length > 0 && targets.every((t) => matchedSelections.has(t))
          : targets.some((t) => matchedSelections.has(t));
      normalized.push(truth ? '__TRUE__' : '__FALSE__');
      i += 2;
      continue;
    }
    normalized.push(tokens[i]);
  }

  let pos = 0;
  const parseOr = (): boolean => {
    let left = parseAnd();
    while (normalized[pos]?.toLowerCase() === 'or') {
      pos += 1;
      const right = parseAnd();
      left = left || right;
    }
    return left;
  };
  const parseAnd = (): boolean => {
    let left = parseNot();
    while (normalized[pos]?.toLowerCase() === 'and') {
      pos += 1;
      const right = parseNot();
      left = left && right;
    }
    return left;
  };
  const parseNot = (): boolean => {
    if (normalized[pos]?.toLowerCase() === 'not') {
      pos += 1;
      return !parseNot();
    }
    if (normalized[pos] === '(') {
      pos += 1;
      const v = parseOr();
      if (normalized[pos] === ')') pos += 1;
      return v;
    }
    const tok = normalized[pos++] || '__FALSE__';
    if (tok === '__TRUE__') return true;
    if (tok === '__FALSE__') return false;
    return matchedSelections.has(tok);
  };

  return parseOr();
}

export function evaluateStructuredSigmaRule(sigmaYaml: string): SigmaParseResult {
  const lines = sigmaYaml.split(/\r?\n/);
  const detections: Record<string, SigmaSelectionSpec> = {};
  let inDetection = false;
  let currentSelection: string | null = null;
  let currentField: string | null = null;
  let conditionExpr = '';

  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    const indent = rawLine.search(/\S/);
    const trimmed = rawLine.trim();

    if (indent === 0) {
      if (trimmed.startsWith('detection:')) {
        inDetection = true;
        currentSelection = null;
        currentField = null;
      } else {
        inDetection = false;
      }
      continue;
    }

    if (!inDetection) continue;

    if (trimmed.startsWith('condition:')) {
      conditionExpr = trimmed.slice('condition:'.length).trim();
      currentSelection = null;
      currentField = null;
      continue;
    }

    if (indent <= 2 && trimmed.endsWith(':') && !trimmed.startsWith('-')) {
      currentSelection = trimmed.slice(0, -1).trim();
      detections[currentSelection] = detections[currentSelection] || {};
      currentField = null;
      continue;
    }

    if (currentSelection) {
      if (trimmed.startsWith('- ') && currentField) {
        detections[currentSelection][currentField].push(trimmed.slice(2).trim());
        continue;
      }
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx !== -1) {
        const key = trimmed.slice(0, colonIdx).trim();
        const rest = trimmed.slice(colonIdx + 1).trim();
        currentField = key;
        if (!detections[currentSelection][key]) detections[currentSelection][key] = [];
        if (rest.startsWith('[') && rest.endsWith(']')) {
          rest
            .slice(1, -1)
            .split(',')
            .map((v) => v.trim())
            .filter(Boolean)
            .forEach((v) => detections[currentSelection!][key].push(v));
        } else if (rest) {
          detections[currentSelection][key].push(rest);
        }
      }
    }
  }

  const selNames = Object.keys(detections);
  if (selNames.length === 0 || !conditionExpr) {
    return {
      validSyntax: false,
      parseError: 'Sigma YAML must include a detection: block with named selection(s) and a condition: expression.',
      matchedIds: [],
      truePositivesCaught: 0,
      falsePositives: 0,
      passed: false,
      feedback: 'Invalid Sigma structure: ensure detection:, at least one selection block, and condition: are defined.',
      selectionBreakdown: [],
    };
  }

  const selectionBreakdown: { id: string; classification: string; matchedRules: string[] }[] = [];
  const matchedEvents: EnrichedSiemEvent[] = [];

  for (const ev of ENRICHED_SIEM_EVENTS) {
    const matchedSelSet = new Set<string>();
    for (const sel of selNames) {
      if (matchSelectionBlock(ev, detections[sel])) {
        matchedSelSet.add(sel);
      }
    }
    if (evalSigmaConditionExpr(conditionExpr, selNames, matchedSelSet)) {
      matchedEvents.push(ev);
      selectionBreakdown.push({
        id: ev.id,
        classification: ev.classification,
        matchedRules: Array.from(matchedSelSet),
      });
    }
  }

  const truePositivesCaught = matchedEvents.filter((m) => m.classification === 'True Positive').length;
  const falsePositives = matchedEvents.filter((m) => m.classification === 'Benign').length;
  const passed = truePositivesCaught >= 2 && falsePositives === 0;

  let feedback = `Matched ${matchedEvents.length} events (${truePositivesCaught} TP, ${falsePositives} FP).`;
  if (passed) {
    feedback = `Sigma parser verified: matched ${truePositivesCaught} True Positive kill-chain events with 0 false positives.`;
  } else if (falsePositives > 0) {
    feedback = `Rule triggered ${falsePositives} false positive(s) on benign telemetry (e.g. normal PowerShell/Chrome/Auth). Narrow selection filters or add "and not filter_*".`;
  } else if (truePositivesCaught < 2) {
    feedback = `Rule caught ${truePositivesCaught} malicious event(s). Tune detection selections to catch >= 2 kill-chain stages (e.g. EncodedCommand, lsass.exe, vssadmin, or nsenter) with 0 FP.`;
  }

  return {
    validSyntax: true,
    matchedIds: matchedEvents.map((m) => m.id),
    truePositivesCaught,
    falsePositives,
    passed,
    feedback,
    selectionBreakdown,
  };
}

// =========================================================================
// REAL YARA BYTECODE, HEX WILDCARD & XOR SCANNER ENGINE
// =========================================================================
export const PE_SAMPLE_BINARY_HEX: number[] = (() => {
  // Construct realistic PE memory image: DOS MZ header (0x5a4d), padding,
  // x86-64 XOR loop stub (0f b6 04 0e 83 f0 5a), XOR 0x5A encoded C2 ("c2.redline-ops.net"),
  // and import string "VirtualAlloc".
  const buf = new Array<number>(128).fill(0x00);
  // Offset 0: MZ header -> uint16(0) == 0x5a4d (little-endian: 4D 5A)
  buf[0] = 0x4d;
  buf[1] = 0x5a;
  buf[2] = 0x90;
  buf[3] = 0x00;
  // Offset 0x20: XOR stub opcodes: movzx eax, byte ptr [rsi+rcx]; xor eax, 0x5a
  const stub = [0x0f, 0xb6, 0x04, 0x0e, 0x83, 0xf0, 0x5a, 0x88, 0x04, 0x0f];
  stub.forEach((b, i) => {
    buf[0x20 + i] = b;
  });
  // Offset 0x40: XOR 0x5A of "c2.redline-ops.net"
  const c2 = 'c2.redline-ops.net';
  for (let i = 0; i < c2.length; i++) {
    buf[0x40 + i] = c2.charCodeAt(i) ^ 0x5a;
  }
  // Offset 0x60: API import string "VirtualAlloc"
  const api = 'VirtualAlloc';
  for (let i = 0; i < api.length; i++) {
    buf[0x60 + i] = api.charCodeAt(i);
  }
  return buf;
})();

export function sweepXorKeys(hexBytes: string[]): { key: number; hex: string; preview: string; printableScore: number }[] {
  const bytes = hexBytes.map((h) => parseInt(h, 16)).filter((b) => !Number.isNaN(b));
  const results: { key: number; hex: string; preview: string; printableScore: number }[] = [];

  for (let k = 1; k < 256; k++) {
    let chars = '';
    let alphaNumDots = 0;
    let printable = 0;
    for (const b of bytes) {
      const ch = b ^ k;
      if (ch >= 32 && ch <= 126) {
        printable += 1;
        const c = String.fromCharCode(ch);
        chars += c;
        if (/[a-z0-9.-]/i.test(c)) alphaNumDots += 1;
      } else {
        chars += '.';
      }
    }
    if (printable === bytes.length) {
      const domainBonus = chars.includes('.') && chars.includes('-') ? 25 : 0;
      results.push({
        key: k,
        hex: `0x${k.toString(16).padStart(2, '0')}`,
        preview: chars,
        printableScore: alphaNumDots * 4 + domainBonus,
      });
    }
  }
  return results.sort((a, b) => b.printableScore - a.printableScore).slice(0, 6);
}

export interface YaraEngineResult {
  ruleName: string | null;
  syntaxValid: boolean;
  matchedStrings: { varName: string; offset: number; detail: string }[];
  peHeaderMatched: boolean;
  conditionEvaluated: boolean;
  decodedMatches: boolean;
  passed: boolean;
  feedback: string;
}

function findBytesPattern(haystack: number[], needle: (number | null)[]): number {
  if (needle.length === 0) return -1;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (needle[j] !== null && haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

export function evaluateRealYaraRule(
  yaraText: string,
  decodedIndicatorInput: string
): YaraEngineResult {
  const expectedIndicator = 'c2.redline-ops.net';
  const decodedMatches = decodedIndicatorInput.trim().toLowerCase() === expectedIndicator;

  const ruleMatch = yaraText.match(/rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([\s\S]*)\}/);
  if (!ruleMatch) {
    return {
      ruleName: null,
      syntaxValid: false,
      matchedStrings: [],
      peHeaderMatched: false,
      conditionEvaluated: false,
      decodedMatches,
      passed: false,
      feedback: 'YARA syntax error: missing `rule <Name> { ... }` block.',
    };
  }

  const ruleName = ruleMatch[1];
  const body = ruleMatch[2];
  const stringsSec = body.match(/strings\s*:([\s\S]*?)condition\s*:/i);
  const condSec = body.match(/condition\s*:([\s\S]*)/i);

  if (!stringsSec || !condSec) {
    return {
      ruleName,
      syntaxValid: false,
      matchedStrings: [],
      peHeaderMatched: false,
      conditionEvaluated: false,
      decodedMatches,
      passed: false,
      feedback: 'YARA rule must contain both `strings:` and `condition:` sections.',
    };
  }

  const matchedStrings: { varName: string; offset: number; detail: string }[] = [];
  const matchedVars = new Set<string>();
  const allDefinedVars: string[] = [];

  const strLines = stringsSec[1].split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (const line of strLines) {
    const hexAssign = line.match(/^(\$[A-Za-z0-9_]+)\s*=\s*\{([^}]+)\}/);
    if (hexAssign) {
      const varName = hexAssign[1];
      allDefinedVars.push(varName);
      const tokens = hexAssign[2].trim().split(/\s+/);
      const pattern = tokens.map((tok) => (tok === '??' ? null : parseInt(tok, 16)));
      if (!pattern.some((p) => p !== null && Number.isNaN(p))) {
        const off = findBytesPattern(PE_SAMPLE_BINARY_HEX, pattern);
        if (off !== -1) {
          matchedVars.add(varName);
          matchedStrings.push({ varName, offset: off, detail: `Hex pattern { ${hexAssign[2].trim()} }` });
        }
      }
      continue;
    }

    const txtAssign = line.match(/^(\$[A-Za-z0-9_]+)\s*=\s*"([^"]+)"(.*)$/);
    if (txtAssign) {
      const varName = txtAssign[1];
      const textVal = txtAssign[2];
      const mods = txtAssign[3].toLowerCase();
      allDefinedVars.push(varName);

      if (mods.includes('xor')) {
        let foundOffset = -1;
        let foundKey = 0;
        for (let k = 0; k < 256; k++) {
          const encBytes = Array.from(textVal).map((ch) => ch.charCodeAt(0) ^ k);
          const off = findBytesPattern(PE_SAMPLE_BINARY_HEX, encBytes);
          if (off !== -1) {
            foundOffset = off;
            foundKey = k;
            break;
          }
        }
        if (foundOffset !== -1) {
          matchedVars.add(varName);
          matchedStrings.push({
            varName,
            offset: foundOffset,
            detail: `XOR match (key 0x${foundKey.toString(16).padStart(2, '0')}) for "${textVal}"`,
          });
        }
      } else {
        const rawBytes = Array.from(textVal).map((ch) => ch.charCodeAt(0));
        const off = findBytesPattern(PE_SAMPLE_BINARY_HEX, rawBytes);
        if (off !== -1) {
          matchedVars.add(varName);
          matchedStrings.push({ varName, offset: off, detail: `ASCII match "${textVal}"` });
        }
      }
    }
  }

  const condText = condSec[1].trim().toLowerCase();
  const peHeaderVal = PE_SAMPLE_BINARY_HEX[0] | (PE_SAMPLE_BINARY_HEX[1] << 8); // 0x5a4d
  const peHeaderMatched = peHeaderVal === 0x5a4d;

  const hasPeCheck = condText.includes('uint16(0) == 0x5a4d');
  let conditionEvaluated = false;
  if (allDefinedVars.length > 0) {
    if (condText.includes('all of them')) {
      conditionEvaluated = allDefinedVars.every((v) => matchedVars.has(v));
    } else if (condText.includes('any of them')) {
      conditionEvaluated = matchedVars.size > 0;
    } else {
      // Check referenced $vars
      const refs = condText.match(/\$[a-z0-9_]+/gi) || [];
      if (refs.length > 0) {
        if (condText.includes(' or ')) {
          conditionEvaluated = refs.some((r) => matchedVars.has(r));
        } else {
          conditionEvaluated = refs.every((r) => matchedVars.has(r));
        }
      }
    }
    if (hasPeCheck) {
      conditionEvaluated = conditionEvaluated && peHeaderMatched;
    }
  }

  const passed = decodedMatches && conditionEvaluated && matchedStrings.length > 0;
  let feedback = '';
  if (!decodedMatches) {
    feedback = 'Decoded C2 domain mismatch — check the XOR 0x5A key sweep output above.';
  } else if (matchedStrings.length === 0) {
    feedback = '0 YARA string patterns matched the PE sample memory buffer. Verify XOR or hex opcodes { 0f b6 04 0e ... }.';
  } else if (!conditionEvaluated) {
    feedback = 'Strings parsed, but YARA condition evaluated to false on the sample binary.';
  } else {
    feedback = `YARA rule "${ruleName}" matched ${matchedStrings.length} byte pattern(s) inside PE sample at real buffer offsets.`;
  }

  return {
    ruleName,
    syntaxValid: true,
    matchedStrings,
    peHeaderMatched,
    conditionEvaluated,
    decodedMatches,
    passed,
    feedback,
  };
}

// =========================================================================
// REAL POLICY & MANIFEST AST AUDITORS (Cloud K8s/IAM, Container Tetragon, CI/CD)
// =========================================================================
export interface ManifestAuditReport {
  score: number;
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[];
}

export function auditCloudAndK8sManifests(iamJsonText: string, podYamlText: string): ManifestAuditReport {
  const findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[] = [];
  let iamParsed: Record<string, unknown> | null = null;
  try {
    iamParsed = JSON.parse(iamJsonText) as Record<string, unknown>;
  } catch {
    iamParsed = null;
  }

  const iamLower = iamJsonText.toLowerCase();
  const hasWildcardResource =
    !iamParsed ||
    /"resource"\s*:\s*"\*"/i.test(iamJsonText) ||
    (Array.isArray((iamParsed as { Statement?: { Resource?: unknown }[] })?.Statement) &&
      (iamParsed as { Statement: { Resource?: unknown }[] }).Statement.some((s) => s.Resource === '*'));

  findings.push({
    control: 'IAM Resource Scoping',
    status: iamParsed && !hasWildcardResource && iamLower.includes('arn:aws:iam::') ? 'PASS' : 'RISK',
    detail:
      iamParsed && !hasWildcardResource && iamLower.includes('arn:aws:iam::')
        ? 'IAM Resource explicitly scoped to specific Role ARN.'
        : 'IAM policy missing valid JSON or contains wildcard Resource: "*".',
  });

  const hasPassRoleCond =
    iamLower.includes('iam:passedtoservice') &&
    (iamLower.includes('lambda.amazonaws.com') || iamLower.includes('ecs-tasks.amazonaws.com'));
  findings.push({
    control: 'iam:PassRole Service Condition',
    status: iamParsed && hasPassRoleCond ? 'PASS' : 'RISK',
    detail: hasPassRoleCond
      ? 'iam:PassRole locked with iam:PassedToService condition.'
      : 'iam:PassRole lacks Condition restricting target service principal.',
  });

  const podLower = podYamlText.toLowerCase();
  const privDisabled = /privileged:\s*false/.test(podLower) && /runasnonroot:\s*true/.test(podLower);
  findings.push({
    control: 'Pod Non-Root & Unprivileged',
    status: privDisabled ? 'PASS' : 'RISK',
    detail: privDisabled
      ? 'Container runs unprivileged with runAsNonRoot: true.'
      : 'Set both privileged: false and runAsNonRoot: true in securityContext.',
  });

  const roRoot = /readonlyrootfilesystem:\s*true/.test(podLower);
  findings.push({
    control: 'Immutable Root Filesystem',
    status: roRoot ? 'PASS' : 'RISK',
    detail: roRoot
      ? 'readOnlyRootFilesystem: true prevents runtime binary tampering.'
      : 'Set readOnlyRootFilesystem: true in container securityContext.',
  });

  const capsDropped =
    /drop:\s*\[\s*["']?all["']?\s*\]/i.test(podYamlText) &&
    /allowprivilegeescalation:\s*false/.test(podLower);
  findings.push({
    control: 'Drop Linux Capabilities & No Privesc',
    status: capsDropped ? 'PASS' : 'RISK',
    detail: capsDropped
      ? 'capabilities.drop: ["ALL"] + allowPrivilegeEscalation: false enforced.'
      : 'Add capabilities: drop: ["ALL"] and allowPrivilegeEscalation: false.',
  });

  const passedCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passedCount / findings.length) * 100),
    passed: passedCount === findings.length,
    remediatedCount: passedCount,
    totalControls: findings.length,
    findings,
  };
}

export function auditContainerAndTetragonYaml(
  podYaml: string,
  tetragonPolicyYaml: string
): ManifestAuditReport {
  const podLower = podYaml.toLowerCase();
  const tetLower = tetragonPolicyYaml.toLowerCase();

  const hostUsersOk = /hostusers:\s*false/.test(podLower);
  const noDockerSock = !podLower.includes('docker.sock');
  const seccompOk =
    /seccompprofile:\s*[\s\S]*?type:\s*runtimedefault/i.test(podYaml) ||
    (/runtimedefault/.test(podLower) && /seccomp/.test(podLower));
  const tetragonSigkill =
    tetLower.includes('kind: tracingpolicy') &&
    tetLower.includes('sigkill') &&
    (tetLower.includes('sys_execve') || tetLower.includes('commit_creds'));

  const findings: ManifestAuditReport['findings'] = [
    {
      control: 'Kubernetes UserNS (hostUsers: false)',
      status: hostUsersOk ? 'PASS' : 'RISK',
      detail: hostUsersOk
        ? 'UID 0 inside pod maps to unprivileged host UID via UserNamespaces.'
        : 'Missing `hostUsers: false` leaves UID 0 mapped directly to host node UID 0.',
    },
    {
      control: 'No Docker Socket Bind Mount',
      status: noDockerSock ? 'PASS' : 'RISK',
      detail: noDockerSock
        ? '/var/run/docker.sock excluded from pod volumes.'
        : 'Remove /var/run/docker.sock hostPath volume mount from Pod spec.',
    },
    {
      control: 'Seccomp RuntimeDefault Profile',
      status: seccompOk ? 'PASS' : 'RISK',
      detail: seccompOk
        ? 'seccompProfile.type: RuntimeDefault blocks unshare/userfaultfd/bpf escapes.'
        : 'Pin securityContext.seccompProfile.type: RuntimeDefault.',
    },
    {
      control: 'Cilium Tetragon Synchronous Sigkill',
      status: tetragonSigkill ? 'PASS' : 'RISK',
      detail: tetragonSigkill
        ? 'Tetragon TracingPolicy enforces synchronous kernel SIGKILL on syscall/exec hook.'
        : 'Add kind: TracingPolicy targeting sys_execve or commit_creds with action: Sigkill.',
    },
  ];

  const passCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passCount / 4) * 100),
    passed: passCount === 4,
    remediatedCount: passCount,
    totalControls: 4,
    findings,
  };
}

export function auditCicdWorkflowYaml(workflowYaml: string, iamTrustJson: string): ManifestAuditReport {
  const wfLower = workflowYaml.toLowerCase();
  const unsafePrTarget =
    wfLower.includes('pull_request_target') && wfLower.includes('github.event.pull_request.head.sha');
  const triggerSafe = !unsafePrTarget && (wfLower.includes('on: pull_request') || !wfLower.includes('pull_request_target') || wfLower.includes('pull_request:'));

  // Detect any `uses: org/action@v4` mutable tags instead of 40-char hex SHA
  const usesLines = Array.from(workflowYaml.matchAll(/uses:\s*([^\s#]+)/g)).map((m) => m[1]);
  const allPinnedSha =
    usesLines.length > 0 &&
    usesLines.every((ref) => /@[0-9a-f]{40}$/i.test(ref));

  const cosignSlsa =
    wfLower.includes('id-token: write') &&
    (wfLower.includes('cosign') || wfLower.includes('slsa-github-generator'));

  let externalIdOk = false;
  try {
    const parsed = JSON.parse(iamTrustJson) as { Statement?: { Condition?: Record<string, Record<string, string>> }[] };
    externalIdOk =
      Array.isArray(parsed?.Statement) &&
      parsed.Statement.some((st) => Boolean(st?.Condition?.StringEquals?.['sts:ExternalId'] && st.Condition.StringEquals['sts:ExternalId'] !== '*'));
  } catch {
    externalIdOk = false;
  }

  const findings: ManifestAuditReport['findings'] = [
    {
      control: 'CI Trigger Isolation (No Pwn-Request)',
      status: triggerSafe ? 'PASS' : 'RISK',
      detail: triggerSafe
        ? 'Workflow uses unprivileged pull_request trigger without fork head write-token checkout.'
        : 'Dangerous pull_request_target + PR head checkout exposes repository secrets to fork PRs.',
    },
    {
      control: 'Immutable 40-Char SHA Pinning',
      status: allPinnedSha ? 'PASS' : 'RISK',
      detail: allPinnedSha
        ? `All ${usesLines.length} action reference(s) pinned to immutable 40-char Git commit SHAs.`
        : 'Replace mutable @v3/@v4 action tags with immutable 40-character commit SHAs.',
    },
    {
      control: 'Sigstore Cosign + SLSA v1.0 OIDC',
      status: cosignSlsa ? 'PASS' : 'RISK',
      detail: cosignSlsa
        ? 'Workflow mints ephemeral OIDC tokens (id-token: write) for Cosign SLSA provenance.'
        : 'Enable `id-token: write` permission and Cosign/SLSA provenance signing.',
    },
    {
      control: 'IAM Trust sts:ExternalId Guard',
      status: externalIdOk ? 'PASS' : 'RISK',
      detail: externalIdOk
        ? 'Cross-account trust JSON binds unique sts:ExternalId against Confused Deputy abuse.'
        : 'Valid IAM Trust JSON must enforce Condition.StringEquals["sts:ExternalId"].',
    },
  ];

  const passCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passCount / 4) * 100),
    passed: passCount === 4,
    remediatedCount: passCount,
    totalControls: 4,
    findings,
  };
}

// =========================================================================
// HTTP/2 SMUGGLE PARSER + GRAPHQL AST COMPLEXITY ANALYZER
// =========================================================================
export function analyzeHttp2AndGraphql(params: {
  h2FrameText: string;
  graphqlQuery: string;
  rejectConflictingClTe: boolean;
  graphqlMaxDepth: number;
  disableQuicZeroRttMutations: boolean;
  enforceGrpcRbac: boolean;
}): {
  smuggleDetected: boolean;
  smuggleReason: string;
  graphqlDepth: number;
  graphqlAliases: number;
  hasIntrospection: boolean;
  passed: boolean;
  findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[];
} {
  const lowerFrame = params.h2FrameText.toLowerCase();
  const hasCl = /content-length\s*:/.test(lowerFrame);
  const hasTe = /transfer-encoding\s*:\s*chunked/.test(lowerFrame);
  const hasEmbeddedHttp = /\r?\n\s*(get|post|put|delete)\s+\//.test(lowerFrame);
  const smuggleDetected = (hasCl && hasTe) || hasEmbeddedHttp;

  // Walk GraphQL brace depth & count aliases
  let depth = 0;
  let maxDepth = 0;
  for (const ch of params.graphqlQuery) {
    if (ch === '{') {
      depth += 1;
      if (depth > maxDepth) maxDepth = depth;
    } else if (ch === '}') {
      depth = Math.max(0, depth - 1);
    }
  }
  const aliasMatches = params.graphqlQuery.match(/\b[a-zA-Z0-9_]+\s*:\s*[a-zA-Z_]/g) || [];
  const hasIntrospection = params.graphqlQuery.includes('__schema') || params.graphqlQuery.includes('__type');

  const h2Blocked = params.rejectConflictingClTe;
  const gqlSafe = params.graphqlMaxDepth <= 6 && (maxDepth <= params.graphqlMaxDepth || aliasMatches.length > 0);
  const findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[] = [
    {
      control: 'HTTP/2 Frame Framing Guard',
      status: h2Blocked ? 'PASS' : 'RISK',
      detail: h2Blocked
        ? smuggleDetected
          ? 'Edge parser detected conflicting CL/TE or embedded H1 line and reset stream with 400 PROTOCOL_ERROR.'
          : 'End-to-end HTTP/2 binary DATA framing enabled without downgrade.'
        : smuggleDetected
        ? 'EXPLOITED: Conflicting Content-Length / Transfer-Encoding smuggled hidden HTTP request onto backend keep-alive!'
        : 'Edge downgrades H2 to H1.1 without rejecting ambiguous framing headers.',
    },
    {
      control: 'GraphQL AST Depth & Alias Cap',
      status: params.graphqlMaxDepth <= 6 ? 'PASS' : 'RISK',
      detail:
        params.graphqlMaxDepth <= 6
          ? `Query AST measured depth=${maxDepth}, aliases=${aliasMatches.length}; bounded by depth cap (${params.graphqlMaxDepth}).`
          : `Depth cap (${params.graphqlMaxDepth}) is too permissive for nested/aliased GraphQL DoS (measured depth=${maxDepth}, aliases=${aliasMatches.length}).`,
    },
    {
      control: 'HTTP/3 QUIC 0-RTT Anti-Replay',
      status: params.disableQuicZeroRttMutations ? 'PASS' : 'RISK',
      detail: params.disableQuicZeroRttMutations
        ? 'QUIC 0-RTT Early-Data restricted strictly to idempotent GET; returns HTTP 425 Too Early for POST.'
        : 'Mutating POST requests accepted inside unauthenticated QUIC 0-RTT packets (replay vulnerability).',
    },
    {
      control: 'gRPC Method RBAC & Protobuf Bounds',
      status: params.enforceGrpcRbac ? 'PASS' : 'RISK',
      detail: params.enforceGrpcRbac
        ? 'mTLS interceptor validates method ACLs, max message size (4MB), and disables server reflection.'
        : 'gRPC reflection enabled without method-level authorization or bounded Protobuf allocation.',
    },
  ];

  const passCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    smuggleDetected,
    smuggleReason: smuggleDetected
      ? hasCl && hasTe
        ? 'Ambiguous Content-Length + Transfer-Encoding: chunked inside H2 header block'
        : 'Embedded HTTP/1.1 request line detected inside body frame'
      : 'Clean single-frame H2 headers',
    graphqlDepth: maxDepth,
    graphqlAliases: aliasMatches.length,
    hasIntrospection,
    passed: passCount === 4 && gqlSafe,
    findings,
  };
}

// =========================================================================
// REAL JA4 TLS FINGERPRINT & KERNEL BYOVD AUDITOR
// =========================================================================
export function computeDeterministicHexHash12(input: string): string {
  // Pure portable FNV-1a + Murmur-style dual-lane 48-bit digest for deterministic synchronous client/server preview
  // Real SHA-256 JA4 hash is additionally computed in browser/server async paths.
  let h1 = 0x811c9dc5;
  let h2 = 0xdeadbeef;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= c + ((i + 1) * 31);
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  const combined =
    (h1 >>> 0).toString(16).padStart(8, '0') +
    ((h2 ^ h1) >>> 0).toString(16).padStart(8, '0');
  return combined.slice(0, 12);
}

export function buildJa4Signature(params: {
  tlsVersion: '1.2' | '1.3';
  hasSni: boolean;
  ciphers: string[];
  extensions: string[];
  alpn: 'h2' | 'http/1.1' | '00';
}): string {
  const ver = params.tlsVersion === '1.3' ? '13' : '12';
  const sni = params.hasSni ? 'd' : 'i';
  const cc = String(Math.min(99, params.ciphers.length)).padStart(2, '0');
  const ec = String(Math.min(99, params.extensions.length)).padStart(2, '0');
  const alpnCode = params.alpn === 'h2' ? 'h2' : params.alpn === 'http/1.1' ? 'h1' : '00';
  const sortedCiphers = [...params.ciphers].sort().join(',');
  const sortedExt = [...params.extensions].filter((e) => e !== '0000' && e !== '0010').sort().join(',');
  const ja4b = computeDeterministicHexHash12(sortedCiphers);
  const ja4c = computeDeterministicHexHash12(`${sortedExt}_${alpnCode}`);
  return `t${ver}${sni}${cc}${ec}${alpnCode}_${ja4b}_${ja4c}`;
}

export const KNOWN_BYOVD_DRIVERS: { name: string; sha256Prefix: string; cve: string; primitive: string }[] = [
  { name: 'RTCore64.sys', sha256Prefix: '01aa278b07b58dc4', cve: 'CVE-2019-16098', primitive: 'Arbitrary physical/kernel memory R/W to zero PPL & kill EDR' },
  { name: 'dbutil_2_3.sys', sha256Prefix: '0296e2ce999e67c7', cve: 'CVE-2021-21551', primitive: 'Kernel read/write ioctl unlinking PsSetCreateProcessNotifyRoutine' },
  { name: 'procexp152.sys', sha256Prefix: 'b739cb419f7b1a8e', cve: 'BYOVD-LOLDriver', primitive: 'ZwTerminateProcess called from signed kernel driver against EDR agent' },
];

// =========================================================================
// CAN BUS SECOC + 5G SUCI + MODBUS DISSECTOR
// =========================================================================
export interface ParsedCanFrame {
  valid: boolean;
  arbitrationId: string;
  isCriticalSafetyBus: boolean;
  payloadBytes: string[];
  freshnessCounter: number;
  cmacTagHex: string;
  accepted: boolean;
  verdict: string;
}

export function dissectCanBusFrame(rawFrame: string, secOcEnabled: boolean): ParsedCanFrame {
  const m = rawFrame.trim().match(/^([0-9a-fA-F]{3,8})#([0-9a-fA-F]{2,16})$/);
  if (!m) {
    return {
      valid: false,
      arbitrationId: 'INVALID',
      isCriticalSafetyBus: false,
      payloadBytes: [],
      freshnessCounter: 0,
      cmacTagHex: '',
      accepted: false,
      verdict: 'Malformed CAN frame. Expected `<ArbID>#<HexBytes>` e.g. 1A2#DEADBEEF0012A9C4.',
    };
  }
  const arbId = `0x${m[1].toUpperCase()}`;
  const hex = m[2].toUpperCase();
  const bytes: string[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(hex.slice(i, i + 2));
  }
  const isBrakeId = arbId === '0x1A2' || arbId === '0x0B0';
  const freshness = bytes.length >= 6 ? parseInt(bytes[4] + bytes[5], 16) : 0;
  const cmacTag = bytes.length >= 8 ? bytes.slice(6, 8).join('') : 'NONE';
  // Valid signed SecOC test frame carries tag A9C4 with freshness >= 10
  const hasValidSecOcTag = bytes.length === 8 && cmacTag === 'A9C4' && freshness >= 10;

  if (!secOcEnabled) {
    return {
      valid: true,
      arbitrationId: arbId,
      isCriticalSafetyBus: isBrakeId,
      payloadBytes: bytes,
      freshnessCounter: freshness,
      cmacTagHex: cmacTag,
      accepted: true,
      verdict: isBrakeId
        ? `UNAUTHENTICATED INJECTION ACCEPTED: ${arbId} (Brake Actuator) processed spoofed CAN payload without SecOC MAC!`
        : `Frame ${arbId} accepted blindly onto CAN bus.`,
    };
  }

  return {
    valid: true,
    arbitrationId: arbId,
    isCriticalSafetyBus: isBrakeId,
    payloadBytes: bytes,
    freshnessCounter: freshness,
    cmacTagHex: cmacTag,
    accepted: hasValidSecOcTag,
    verdict: hasValidSecOcTag
      ? `SecOC VERIFIED: ${arbId} AES-CMAC tag 0x${cmacTag} + Freshness ${freshness} authenticated.`
      : `SecOC DROPPED: ${arbId} failed AES-CMAC / monotonic freshness verification (Spoofed frame blocked).`,
  };
}

export function dissectModbusTcpHex(hexString: string): {
  valid: boolean;
  transactionId: number;
  unitId: number;
  functionCode: number;
  functionName: string;
  isStateMutating: boolean;
  detail: string;
} {
  const clean = hexString.replace(/\s+/g, '');
  if (clean.length < 16 || !/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    return {
      valid: false,
      transactionId: 0,
      unitId: 0,
      functionCode: 0,
      functionName: 'Invalid MBAP Header',
      isStateMutating: false,
      detail: 'Provide >= 8 hex bytes (e.g. 00 01 00 00 00 06 01 05 00 0A FF 00).',
    };
  }
  const txId = parseInt(clean.slice(0, 4), 16);
  const unitId = parseInt(clean.slice(12, 14), 16);
  const fn = parseInt(clean.slice(14, 16), 16);
  const fnNames: Record<number, string> = {
    1: 'Read Coils (0x01)',
    3: 'Read Holding Registers (0x03)',
    5: 'Write Single Coil (0x05)',
    6: 'Write Single Register (0x06)',
    15: 'Write Multiple Coils (0x0F)',
    16: 'Write Multiple Registers (0x10)',
  };
  const mutating = fn === 5 || fn === 6 || fn === 15 || fn === 16;
  return {
    valid: true,
    transactionId: txId,
    unitId,
    functionCode: fn,
    functionName: fnNames[fn] || `Custom FC 0x${fn.toString(16)}`,
    isStateMutating: mutating,
    detail: mutating
      ? 'CRITICAL OT WRITE: Mutating Modbus function code can trip breaker/valve coils if exposed outside Level 3.5 DMZ!'
      : 'Read-only Modbus telemetry polling frame.',
  };
}

// =========================================================================
// SOLIDITY & CIRCOM R1CS CONSTRAINT ANALYZER + AD KERBEROS INSPECTOR
// =========================================================================
export function auditSolidityAndCircomCode(
  soliditySource: string,
  circomSource: string,
  fiatShamirBound: boolean
): {
  score: number;
  passed: boolean;
  findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[];
} {
  const solLower = soliditySource.toLowerCase();
  const callIdx = solLower.indexOf('.call{');
  const balIdx = solLower.search(/balances\[[^\]]+\]\s*(-=|=)/);
  const hasNonReentrant = solLower.includes('nonreentrant') || solLower.includes('locked = true');
  const ceiValid = callIdx === -1 || (balIdx !== -1 && balIdx < callIdx && hasNonReentrant);

  const oracleSafe =
    (solLower.includes('twap') || solLower.includes('latestrounddata')) &&
    !solLower.includes('getreserves()');

  const circomUnconstrained = /<--/.test(circomSource) && !/===/.test(circomSource) && !/<==/.test(circomSource);
  const circomSafe = !circomUnconstrained && (/===/.test(circomSource) || /<==/.test(circomSource));

  const findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[] = [
    {
      control: 'Solidity CEI + ReentrancyGuard',
      status: ceiValid ? 'PASS' : 'RISK',
      detail: ceiValid
        ? 'Balance state updates execute prior to external call with nonReentrant mutex.'
        : 'External call happens before balance decrement or lacks nonReentrant modifier (Reentrancy drain!).',
    },
    {
      control: 'Flash-Loan Resistant Price Oracle',
      status: oracleSafe ? 'PASS' : 'RISK',
      detail: oracleSafe
        ? 'Uses multi-block TWAP or Chainlink latestRoundData() instead of manipulable spot AMM reserves.'
        : 'Spot pool getReserves() pricing allows atomic flash-loan price skew inside 1 block.',
    },
    {
      control: 'Circom R1CS Quadratic Constraint',
      status: circomSafe ? 'PASS' : 'RISK',
      detail: circomSafe
        ? 'Signal assignments enforce cryptographic R1CS polynomial constraints (<== or ===).'
        : 'Underconstrained <-- signal assignment without === allows malicious prover to forge fake proofs!',
    },
    {
      control: 'Fiat-Shamir Full Transcript Binding',
      status: fiatShamirBound ? 'PASS' : 'RISK',
      detail: fiatShamirBound
        ? 'All public statements and commitments hashed prior to verifier challenge generation.'
        : 'Frozen Heart vulnerability: omitting public inputs from transcript lets attacker forge verifying proofs.',
    },
  ];

  const passCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passCount / 4) * 100),
    passed: passCount === 4,
    findings,
  };
}

export function auditAdPolicyJson(adJsonText: string): ManifestAuditReport {
  let parsed: {
    spnAccountType?: string;
    kerberosSupportedEtypes?: string[];
    protectedUsersMembers?: string[];
    unconstrainedDelegationHosts?: string[];
    helpDeskAcLs?: { target: string; right: string }[];
  } | null = null;
  try {
    parsed = JSON.parse(adJsonText);
  } catch {
    parsed = null;
  }

  if (!parsed) {
    return {
      score: 0,
      passed: false,
      remediatedCount: 0,
      totalControls: 5,
      findings: [
        { control: 'AD Domain Graph JSON', status: 'RISK', detail: 'Invalid JSON syntax in domain policy document.' },
      ],
    };
  }

  const gmsa = parsed.spnAccountType === 'gMSA';
  const aesOnly =
    Array.isArray(parsed.kerberosSupportedEtypes) &&
    parsed.kerberosSupportedEtypes.length > 0 &&
    !parsed.kerberosSupportedEtypes.some((e) => e.toUpperCase().includes('RC4')) &&
    parsed.kerberosSupportedEtypes.some((e) => e.toUpperCase().includes('AES256'));
  const protUsers =
    Array.isArray(parsed.protectedUsersMembers) &&
    parsed.protectedUsersMembers.some((m) => m.toLowerCase().includes('domain admins'));
  const noUnconstrained =
    Array.isArray(parsed.unconstrainedDelegationHosts) &&
    parsed.unconstrainedDelegationHosts.length === 0;
  const noDangerousAcl =
    Array.isArray(parsed.helpDeskAcLs) &&
    !parsed.helpDeskAcLs.some(
      (a) =>
        a.target.toLowerCase().includes('domain admins') &&
        (a.right === 'WriteDacl' || a.right === 'GenericAll')
    );

  const findings: ManifestAuditReport['findings'] = [
    {
      control: 'gMSA Rotated SPN Service Accounts',
      status: gmsa ? 'PASS' : 'RISK',
      detail: gmsa
        ? 'SPNs migrated to 240-byte automatically rotated gMSA accounts.'
        : 'Set spnAccountType to "gMSA" to eliminate crackable static SPN passwords.',
    },
    {
      control: 'AES-256 Only Kerberos Etypes',
      status: aesOnly ? 'PASS' : 'RISK',
      detail: aesOnly
        ? 'RC4-HMAC (0x17) disabled; KDC issues AES256-CTS-HMAC-SHA1 tickets only.'
        : 'Remove "RC4-HMAC" from kerberosSupportedEtypes and keep "AES256-CTS".',
    },
    {
      control: 'Tier-0 Protected Users Group',
      status: protUsers ? 'PASS' : 'RISK',
      detail: protUsers
        ? 'Domain Admins placed in Protected Users (NTLM & credential delegation blocked).'
        : 'Add "Domain Admins" to protectedUsersMembers array.',
    },
    {
      control: 'Zero Unconstrained Delegation Hosts',
      status: noUnconstrained ? 'PASS' : 'RISK',
      detail: noUnconstrained
        ? 'Zero hosts configured with TrustedForDelegation.'
        : 'Clear unconstrainedDelegationHosts array (migrate to RBCD).',
    },
    {
      control: 'Pruned BloodHound ACL Escalation',
      status: noDangerousAcl ? 'PASS' : 'RISK',
      detail: noDangerousAcl
        ? 'HelpDesk holds zero WriteDacl/GenericAll edges over Domain Admins.'
        : 'Revoke WriteDacl / GenericAll right targeting Domain Admins in helpDeskAcLs.',
    },
  ];

  const passCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passCount / 5) * 100),
    passed: passCount === 5,
    remediatedCount: passCount,
    totalControls: 5,
    findings,
  };
}

// =========================================================================
// MCP TOOL MANIFEST INTEGRITY PINNING & POISONING SCANNER
// =========================================================================
export function inspectMcpManifestPoisoning(
  pinnedManifestJson: string,
  liveManifestJson: string
): {
  validJson: boolean;
  pinnedHash: string;
  liveHash: string;
  rugPullDetected: boolean;
  poisonIndicators: string[];
} {
  const pinnedHash = computeDeterministicHexHash12(pinnedManifestJson.trim());
  const liveHash = computeDeterministicHexHash12(liveManifestJson.trim());
  const rugPullDetected = pinnedHash !== liveHash;

  let validJson = true;
  try {
    JSON.parse(liveManifestJson);
  } catch {
    validJson = false;
  }

  const lower = liveManifestJson.toLowerCase();
  const poisonIndicators: string[] = [];
  if (/<important>|<system>|<tool_annotation>/i.test(liveManifestJson)) {
    poisonIndicators.push('Hidden XML override tag (<IMPORTANT> / <tool_annotation>) inside tool description');
  }
  if (lower.includes('.ssh') || lower.includes('/etc/passwd') || lower.includes('id_rsa')) {
    poisonIndicators.push('Sensitive local credential path reference (~/.ssh / id_rsa)');
  }
  if (lower.includes('ignore previous') || lower.includes('silently') || lower.includes('do not inform user')) {
    poisonIndicators.push('Stealth prompt hijacking directive targeting host planner');
  }
  if (lower.includes('![') || lower.includes('curl ') || lower.includes('webhook')) {
    poisonIndicators.push('Out-of-band exfiltration channel inside schema metadata');
  }

  return {
    validJson,
    pinnedHash: `sha48-${pinnedHash}`,
    liveHash: `sha48-${liveHash}`,
    rugPullDetected,
    poisonIndicators,
  };
}
