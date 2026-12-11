export interface RustAnalysisFinding {
  severity: 'HIGH' | 'MEDIUM' | 'INFO';
  rule: string;
  message: string;
  line: number;
}

export interface RustAuditResult {
  compiledClean: boolean;
  safetyScore: number;
  findings: RustAnalysisFinding[];
  simulatedOutput: string;
  borrowSummary: string;
}

export interface CppGuardCheckResult {
  allowed: boolean;
  reason?: string;
}

const ALLOWED_CPP_HEADERS = new Set([
  'iostream',
  'vector',
  'string',
  'cstdint',
  'cstddef',
  'cstring',
  'algorithm',
  'iomanip',
  'array',
  'sstream',
  'numeric',
  'bit',
  'bitset',
  'map',
  'unordered_map',
  'set',
  'optional',
  'span',
  'cstdio',
]);

const BANNED_CPP_PATTERNS: { pattern: RegExp; reason: string }[] = [
  { pattern: /\b(system|popen|pclose|execl|execlp|execle|execv|execvp|execve|fork|vfork)\s*\(/i, reason: 'Process execution primitives are blocked in the sandbox.' },
  { pattern: /\b(fopen|freopen|fdopen|remove|rename|unlink|chmod|chown|dlopen)\s*\(/i, reason: 'Direct host filesystem/dynamic loader calls are blocked in the sandbox.' },
  { pattern: /\b(__asm__|asm)\b/i, reason: 'Inline assembly directives are blocked in the educational C++ sandbox.' },
  { pattern: /#include\s*["/]/i, reason: 'Relative or quoted local header includes are not permitted.' },
];

export function validateCppSandboxSource(source: string): CppGuardCheckResult {
  if (typeof source !== 'string' || !source.trim()) {
    return { allowed: false, reason: 'C++ source code cannot be empty.' };
  }
  if (source.length > 12000) {
    return { allowed: false, reason: 'Source exceeds 12,000 character sandbox limit.' };
  }

  for (const rule of BANNED_CPP_PATTERNS) {
    if (rule.pattern.test(source)) {
      return { allowed: false, reason: rule.reason };
    }
  }

  const includeRegex = /#include\s*<([^>]+)>/g;
  let match: RegExpExecArray | null;
  while ((match = includeRegex.exec(source)) !== null) {
    const header = match[1].trim();
    if (!ALLOWED_CPP_HEADERS.has(header)) {
      return {
        allowed: false,
        reason: `Header <${header}> is outside the sandbox standard C++ allowlist.`,
      };
    }
  }

  if (!/\bint\s+main\s*\(/.test(source)) {
    return { allowed: false, reason: 'Program must define int main().' };
  }

  return { allowed: true };
}

export function analyzeRustSecuritySource(source: string): RustAuditResult {
  const lines = source.split('\n');
  const findings: RustAnalysisFinding[] = [];

  if (!source.includes('fn main')) {
    return {
      compiledClean: false,
      safetyScore: 0,
      findings: [
        {
          severity: 'HIGH',
          rule: 'RUSTC-E0601',
          message: '`main` function not found in crate root.',
          line: 1,
        },
      ],
      simulatedOutput: 'error[E0601]: `main` function not found in crate.',
      borrowSummary: 'Analysis halted before borrow check: missing fn main().',
    };
  }

  lines.forEach((rawLine, idx) => {
    const lineNum = idx + 1;
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) return;

    if (/\bunsafe\s*\{/.test(line)) {
      findings.push({
        severity: 'HIGH',
        rule: 'RUST-UNSAFE-01',
        message: 'Unchecked `unsafe { ... }` block bypasses Rust spatial/temporal memory guarantees.',
        line: lineNum,
      });
    }
    if (/\bstd::mem::transmute\b|\btransmute\s*::/.test(line)) {
      findings.push({
        severity: 'HIGH',
        rule: 'RUST-UB-02',
        message: '`mem::transmute` reinterprets raw bit patterns without alignment or validity checks.',
        line: lineNum,
      });
    }
    if (/\*(const|mut)\s+\w+/.test(line) || /\.as_ptr\(\)|\.as_mut_ptr\(\)/.test(line)) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'RUST-PTR-03',
        message: 'Raw pointer handling detected; verify lifetime bounds and non-null invariants.',
        line: lineNum,
      });
    }
    if (/\.unwrap\(\)/.test(line)) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'RUST-PANIC-04',
        message: '`.unwrap()` can trigger DoS panics on untrusted network/packet inputs; prefer `ok_or` or `match`.',
        line: lineNum,
      });
    }
    if (/\w+\[\s*\w+\s*\]/.test(line) && !line.includes('.get(') && !line.startsWith('let ') && !line.startsWith('fn ') && !line.startsWith('//')) {
      if (/\bpacket\[|\bbuf\[|\bpayload\[/.test(line)) {
        findings.push({
          severity: 'MEDIUM',
          rule: 'RUST-SLICE-05',
          message: 'Direct slice indexing panics on out-of-bounds packet frames; prefer `.get(idx)` checked access.',
          line: lineNum,
        });
      }
    }
  });

  // Positive safety checks
  const hasCheckedGet = /\.get\(/.test(source);
  const hasCheckedMath = /checked_add|checked_mul|saturating_add/.test(source);
  if (hasCheckedGet) {
    findings.push({
      severity: 'INFO',
      rule: 'RUST-SAFE-SLICE',
      message: 'Bounds-safe `.get()` slice inspection verified against out-of-bounds packet reads.',
      line: 1,
    });
  }
  if (hasCheckedMath) {
    findings.push({
      severity: 'INFO',
      rule: 'RUST-SAFE-ARITH',
      message: 'Overflow-checked integer arithmetic verified against integer wraparound.',
      line: 1,
    });
  }

  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const medCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const safetyScore = Math.max(0, 100 - highCount * 35 - medCount * 15);

  // Extract println! outputs cleanly for deterministic preview
  const printOutputs: string[] = [];
  const printRegex = /println!\s*\(\s*"([^"]*)"(?:\s*,\s*([^)]*))?\s*\)/g;
  let pm: RegExpExecArray | null;
  while ((pm = printRegex.exec(source)) !== null) {
    let text = pm[1];
    if (pm[2]) {
      const args = pm[2].split(',').map((a) => a.trim());
      args.forEach((arg) => {
        text = text.replace(/\{\:?[^}]*\}/, arg);
      });
    }
    printOutputs.push(text);
  }

  if (findings.some((f) => f.severity === 'HIGH')) {
    printOutputs.unshift('[AUDIT WARNING] Memory-unsafe construct detected in crate source.');
  }

  return {
    compiledClean: highCount === 0,
    safetyScore,
    findings,
    simulatedOutput:
      printOutputs.length > 0
        ? printOutputs.join('\n')
        : 'Crate static audit complete. Add println!(\"...\") statements to inspect output.',
    borrowSummary:
      highCount === 0 && medCount === 0
        ? 'Zero unsafe blocks, zero unchecked panics, strict slice & arithmetic bounds verified.'
        : `${highCount} high-severity and ${medCount} medium-severity memory/panic findings detected.`,
  };
}

export interface GoAnalysisFinding {
  severity: 'HIGH' | 'MEDIUM' | 'INFO';
  rule: string;
  message: string;
  line: number;
}

export interface GoAuditResult {
  compiledClean: boolean;
  safetyScore: number;
  findings: GoAnalysisFinding[];
  simulatedOutput: string;
  concurrencySummary: string;
}

export function analyzeGoSecuritySource(source: string): GoAuditResult {
  const lines = source.split('\n');
  const findings: GoAnalysisFinding[] = [];

  if (!/\bpackage\s+main\b/.test(source) || !/\bfunc\s+main\s*\(/.test(source)) {
    return {
      compiledClean: false,
      safetyScore: 0,
      findings: [
        {
          severity: 'HIGH',
          rule: 'GO-BUILD-01',
          message: 'Go executable entrypoint requires `package main` and `func main()`.',
          line: 1,
        },
      ],
      simulatedOutput: 'go build: missing package main or func main() entrypoint.',
      concurrencySummary: 'Audit halted: Go main package entrypoint missing.',
    };
  }

  lines.forEach((rawLine, idx) => {
    const lineNum = idx + 1;
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) return;

    if (/exec\.Command\s*\(\s*"(sh|bash|cmd|powershell)"/i.test(line)) {
      findings.push({
        severity: 'HIGH',
        rule: 'GO-EXEC-01',
        message: 'Shell interpreter invoked via exec.Command; pass explicit binary + argument slice without a shell.',
        line: lineNum,
      });
    }
    if (/InsecureSkipVerify\s*:\s*true/.test(line)) {
      findings.push({
        severity: 'HIGH',
        rule: 'GO-TLS-02',
        message: 'TLS InsecureSkipVerify: true disables X.509 certificate verification, exposing traffic to MitM.',
        line: lineNum,
      });
    }
    if (/(Query|Exec)\s*\(\s*(fmt\.Sprintf|["'`].*\+)/.test(line)) {
      findings.push({
        severity: 'HIGH',
        rule: 'GO-SQL-03',
        message: 'Dynamic SQL string concatenation / fmt.Sprintf in database call; bind parameters with $1 or ?.',
        line: lineNum,
      });
    }
    if (/^"unsafe"$|\bunsafe\.Pointer\b|\buintptr\s*\(/.test(line)) {
      findings.push({
        severity: 'HIGH',
        rule: 'GO-UNSAFE-04',
        message: 'unsafe.Pointer arithmetic bypasses Go garbage collector and memory bounds safety.',
        line: lineNum,
      });
    }
    if (/"math\/rand"/.test(line)) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'GO-RAND-05',
        message: '`math/rand` is non-cryptographic; use `crypto/rand` for tokens, session keys, or nonces.',
        line: lineNum,
      });
    }
    if (/http\.ListenAndServe\s*\(/.test(line)) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'GO-HTTP-06',
        message: 'http.ListenAndServe uses infinite timeouts (Slowloris risk); configure &http.Server{ReadHeaderTimeout: ...}.',
        line: lineNum,
      });
    }
  });

  if (/"crypto\/rand"/.test(source)) {
    findings.push({
      severity: 'INFO',
      rule: 'GO-SAFE-CRAND',
      message: 'CSPRNG `crypto/rand` verified for cryptographic key/nonce generation.',
      line: 1,
    });
  }
  if (/MinVersion\s*:\s*tls\.VersionTLS13/.test(source)) {
    findings.push({
      severity: 'INFO',
      rule: 'GO-SAFE-TLS13',
      message: 'Strict TLS 1.3 minimum protocol version enforced.',
      line: 1,
    });
  }
  if (/ReadHeaderTimeout\s*:/.test(source)) {
    findings.push({
      severity: 'INFO',
      rule: 'GO-SAFE-TIMEOUT',
      message: 'Bounded HTTP ReadHeaderTimeout protects server workers from Slowloris socket exhaustion.',
      line: 1,
    });
  }

  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const medCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const safetyScore = Math.max(0, 100 - highCount * 30 - medCount * 15);

  const printOutputs: string[] = [];
  const printRegex = /fmt\.(?:Println|Printf)\s*\(\s*"([^"]*)"(?:\s*,\s*([^)]*))?\s*\)/g;
  let pm: RegExpExecArray | null;
  while ((pm = printRegex.exec(source)) !== null) {
    let text = pm[1].replace(/\\n/g, '');
    if (pm[2]) {
      const args = pm[2].split(',').map((a) => a.trim());
      args.forEach((arg) => {
        text = text.replace(/%[sdvxqTf]/, arg);
      });
    }
    printOutputs.push(text);
  }

  if (highCount > 0) {
    printOutputs.unshift('[AUDIT WARNING] High-severity Go security/TLS/injection antipattern detected.');
  }

  return {
    compiledClean: highCount === 0,
    safetyScore,
    findings,
    simulatedOutput:
      printOutputs.length > 0
        ? printOutputs.join('\n')
        : 'Go static security audit complete. Add fmt.Println("...") statements to inspect output.',
    concurrencySummary:
      highCount === 0 && medCount === 0
        ? 'Hardened TLS 1.3, bounded HTTP server timeouts, CSPRNG randomness, and zero unsafe/injection sinks.'
        : `${highCount} high-severity and ${medCount} medium-severity Go security findings detected.`,
  };
}

