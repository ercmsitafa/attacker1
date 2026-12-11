import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeGoSecuritySource,
  analyzeRustSecuritySource,
  validateCppSandboxSource,
} from './systemsSandbox';

test('validateCppSandboxSource allows standard memory-safe C++20 headers and blocks system/file APIs', () => {
  const safe = `
    #include <iostream>
    #include <vector>
    #include <cstdint>
    int main() {
      std::vector<uint8_t> buf{0x5a, 0x10};
      std::cout << buf.size() << std::endl;
      return 0;
    }
  `;
  assert.equal(validateCppSandboxSource(safe).allowed, true);

  const dangerousSystem = `
    #include <cstdlib>
    int main() { system("id"); return 0; }
  `;
  assert.equal(validateCppSandboxSource(dangerousSystem).allowed, false);

  const dangerousFs = `
    #include <fstream>
    int main() { return 0; }
  `;
  assert.equal(validateCppSandboxSource(dangerousFs).allowed, false);
});

test('analyzeRustSecuritySource catches unsafe blocks and validates bounds-checked Rust code', () => {
  const unsafeRust = `
    fn main() {
      let buf = [1u8, 2, 3];
      unsafe {
        let p = buf.as_ptr();
        let _x = std::mem::transmute::<*const u8, usize>(p);
      }
      println!("ran");
    }
  `;
  const unsafeRes = analyzeRustSecuritySource(unsafeRust);
  assert.equal(unsafeRes.compiledClean, false);
  assert.ok(unsafeRes.findings.some((f) => f.rule === 'RUST-UNSAFE-01'));
  assert.ok(unsafeRes.findings.some((f) => f.rule === 'RUST-UB-02'));

  const safeRust = `
    fn main() {
      let packet: [u8; 4] = [0x45, 0x00, 0x00, 0x28];
      if let Some(len) = packet.get(3).and_then(|b| b.checked_add(16)) {
        println!("Safe length: {}", len);
      }
    }
  `;
  const safeRes = analyzeRustSecuritySource(safeRust);
  assert.equal(safeRes.compiledClean, true);
  assert.equal(safeRes.safetyScore, 100);
  assert.ok(safeRes.simulatedOutput.includes('Safe length:'));
});

test('analyzeGoSecuritySource detects shell injection / InsecureSkipVerify and verifies hardened TLS 1.3 code', () => {
  const vulnGo = `
    package main
    import (
      "fmt"
      "net/http"
      "os/exec"
    )
    func main() {
      _ = tls.Config{InsecureSkipVerify: true}
      _ = exec.Command("sh", "-c", "id")
      http.ListenAndServe(":8080", nil)
      fmt.Println("Started insecure service")
    }
  `;
  const vulnRes = analyzeGoSecuritySource(vulnGo);
  assert.equal(vulnRes.compiledClean, false);
  assert.ok(vulnRes.findings.some((f) => f.rule === 'GO-EXEC-01'));
  assert.ok(vulnRes.findings.some((f) => f.rule === 'GO-TLS-02'));
  assert.ok(vulnRes.findings.some((f) => f.rule === 'GO-HTTP-06'));

  const safeGo = `
    package main
    import (
      "crypto/rand"
      "crypto/tls"
      "fmt"
      "net/http"
      "time"
    )
    func main() {
      cfg := &tls.Config{MinVersion: tls.VersionTLS13}
      srv := &http.Server{Addr: ":8443", TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second}
      fmt.Println("Hardened Go TLS 1.3 gateway ready")
      _ = srv
      _ = rand.Reader
    }
  `;
  const safeRes = analyzeGoSecuritySource(safeGo);
  assert.equal(safeRes.compiledClean, true);
  assert.equal(safeRes.safetyScore, 100);
  assert.ok(safeRes.simulatedOutput.includes('Hardened Go TLS 1.3'));
});

