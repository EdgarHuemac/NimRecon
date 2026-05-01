# NimRecon

**Nim-Specific Binary Analyzer & Artifact Extractor**

A defensive static analysis tool for examining binaries compiled with the [Nim programming language](https://nim-lang.org/). Helps malware analysts, threat intelligence teams, and EDR/SIEM developers understand, triage, and build detections against the rising wave of Nim-based malware.

> ⚠️ **For authorized analysis and research use only.**  
> This tool performs read-only static analysis. No code is executed. Use only on samples you are authorized to analyze.

---

## Why NimRecon?

Nim-compiled binaries have become increasingly common in offensive tooling and malware campaigns. They present unique challenges for analysts:

- **Nim's name mangling** makes symbols unreadable without a demangler
- **Nim's runtime** (GC, exception handling, frame management) adds noise that obscures malicious logic
- **Compile-time metaprogramming** can produce code patterns that don't match typical C/C++ malware signatures
- **Static linking** of the runtime makes import-based detection unreliable

Existing tools (CAPA, DIE, PE-bear) are excellent but are not Nim-aware. NimRecon fills this gap.

---

## Features

| Feature | Status |
|---|---|
| PE (Windows) binary parsing | ✅ MVP |
| ELF (Linux) binary parsing | ✅ MVP |
| Nim runtime detection heuristics | ✅ MVP |
| Symbol extraction & demangling | ✅ MVP |
| String artifact extraction | ✅ MVP |
| Section entropy analysis | ✅ MVP |
| Offensive pattern detection (7 categories) | ✅ MVP |
| IOC aggregation | ✅ MVP |
| YARA rule generation | ✅ MVP |
| Structured JSON report output | ✅ MVP |
| Colored CLI summary | ✅ MVP |
| ELF dynamic symbol table parsing | 🔜 v0.2 |
| PE export table parsing | 🔜 v0.2 |
| Nim version fingerprinting (precise) | 🔜 v0.2 |
| Semi-dynamic emulation mode | 🔜 v0.3 |
| Ghidra/IDA script export | 🔜 v0.3 |

---

## Installation

### Requirements

- [Nim](https://nim-lang.org/install.html) ≥ 2.0.0
- [Nimble](https://github.com/nim-lang/nimble) (included with Nim)

### Build

```bash
cd nimrecon
nimble release
```

### Quick install

```bash
nimble install
```

---

## Usage

```
nimrecon --file <binary> [options]

OPTIONS:
  --file <path>      Binary to analyze (PE or ELF)
  --output <path>    Write JSON report to file (default: stdout)
  --yara             Generate YARA rules from findings
  --verbose          Enable verbose output
  --no-color         Disable colored terminal output
  --help             Show this help
  --version          Show version
```

### Examples

```bash
# Quick triage of a suspicious PE
nimrecon --file suspicious.exe

# Full analysis with YARA rule output
nimrecon --file malware.exe --output ./reports/ --yara --verbose

# Analyze a Linux sample, write JSON
nimrecon --file implant.elf --output report.json

# Pipeline integration (stdout JSON → jq)
nimrecon --file sample.exe | jq '.patterns[] | select(.severity == "critical")'
```

---

## Output

### Terminal summary

```
  | \ | (_)_ __ ___ |  _ \ ___  ___ ___  _ __
  |  \| | | '_ ` _ \| |_) / _ \/ __/ _ \| '_ \
  | |\  | | | | | | |  _ <  __/ (_| (_) | | | |
  |_| \_|_|_| |_| |_|_| \_\___|\___\___/|_| |_|
 ...

▸ Parsing binary structure...
  [Format]  PE (Windows)
  [Size]    284 KB
  ✓ Nim binary confirmed (suspected compiler: Nim 2.0.x)

▸ Extracting Nim artifacts...
  [Symbols found]    47
  [Strings extracted] 312

▸ Analyzing section entropy...
  [.text]   5.821
  [.rdata]  7.412 ⚠ HIGH
  [.data]   3.104

▸ Detecting offensive patterns...
  ⚠ 2 high-confidence offensive pattern(s) detected
    → Process Injection Pattern [CRITICAL] (87%)
    → Direct Syscall Invocation [HIGH] (76%)

  ✓ Analysis complete in 0.43s
```

### JSON report structure

```json
{
  "tool": "NimRecon",
  "version": "0.1.0",
  "analysis": {
    "file": "malware.exe",
    "size_bytes": 290816,
    "format": "PE",
    "duration": "0.43s"
  },
  "metadata": {
    "nim_detected": true,
    "nim_version": "2.0.x (heuristic)",
    "architecture": "x64",
    "gc_type": "orc",
    "stripped": false,
    "imported_libs": ["kernel32.dll", "ntdll.dll"],
    ...
  },
  "sections": [...],
  "artifacts": [...],
  "patterns": [
    {
      "kind": "process_injection",
      "name": "Process Injection Pattern",
      "confidence": 0.87,
      "severity": "critical",
      "evidence": [
        "VirtualAllocEx: Remote memory allocation (offset 0x1A3C0)",
        "WriteProcessMemory: Remote memory write (offset 0x1A3F8)",
        "CreateRemoteThread: Remote thread creation (offset 0x1A430)"
      ]
    }
  ],
  "iocs": [...],
  "yara_rules": [...],
  "summary": {
    "total_artifacts": 359,
    "total_patterns": 3,
    "high_confidence_patterns": 2,
    "suspicious_sections": 1
  }
}
```

---

## Detection Categories

NimRecon's pattern detector covers 7 offensive technique categories:

| Category | Techniques Detected |
|---|---|
| **Direct Syscall** | NT API direct calls, DInvoke, Hell's Gate, SysWhispers |
| **Process Injection** | Classic (VAE/WPM/CRT), APC injection, thread hijacking, hollowing |
| **Reflective Loading** | Reflective DLL, manual mapping, BOF loaders, in-memory PE |
| **C2 Communication** | WinInet/WinHTTP beaconing, check-in patterns, stager references |
| **Memory Protection** | RWX allocation, shellcode staging, VirtualProtect sequences |
| **Anti-Debug / Evasion** | IsDebuggerPresent, timing checks, sandbox/VM detection |
| **Credential Access** | LSASS targeting, MiniDump, SAM access, DCSync references |

All findings are scored with a confidence percentage and severity level. They are leads for further analysis, not definitive verdicts.

---

## Architecture

```
nimrecon/
├── src/nimrecon/
│   ├── main.nim              # CLI entry point & orchestration
│   ├── types.nim             # Shared data types
│   ├── utils.nim             # Logging, byte reading, Shannon entropy
│   ├── pe_parser.nim         # PE format parser
│   ├── elf_parser.nim        # ELF format parser
│   ├── artifact_extractor.nim # Symbol demangling, string extraction, FFI detection
│   ├── pattern_detector.nim  # Offensive pattern detection engine
│   ├── entropy_analyzer.nim  # Section entropy calculation
│   ├── yara_generator.nim    # YARA rule generation
│   └── reporter.nim          # JSON report serialization
├── tests/
│   ├── test_pe_parser.nim
│   ├── test_elf_parser.nim
│   └── test_pattern_detector.nim
└── examples/
    └── sample_report.json
```

---

## Integration

### With SIEM / Threat Intel Platforms

The JSON output is designed for direct ingestion:

```bash
# Extract all IOCs to a flat list
nimrecon --file sample.exe | jq -r '.iocs[].value'

# Filter by severity
nimrecon --file sample.exe | jq '.patterns[] | select(.severity == "critical")'

# Count findings
nimrecon --file sample.exe | jq '.summary'
```

### With YARA

```bash
nimrecon --file sample.exe --yara --output ./rules/
# Generates: rules/sample_nimrecon.json (includes rendered YARA text)

# Extract YARA rule text from JSON
cat rules/sample_nimrecon.json | jq -r '.yara_rules[].rendered' > sample.yar
yara sample.yar /path/to/scan/dir
```

### With Ghidra / IDA *(planned v0.3)*

The JSON report will include symbol offset tables compatible with Ghidra's Python scripting API for automated label import.

---

## Limitations

- **Heuristic detection**: Pattern matching is probabilistic. Confidence scores are estimates — false positives and negatives are possible. Always verify findings manually.
- **Nim version detection**: Version fingerprinting is approximate. Nim doesn't embed version strings in all build configurations.
- **Packed binaries**: If the binary is packed (UPX, custom packer), most Nim artifacts will be inaccessible until unpacked. High entropy sections will still be flagged.
- **Obfuscated strings**: Compile-time encrypted strings (e.g., via `nim-strenc`) will not be recoverable in static mode.
- **No dynamic analysis**: NimRecon does not execute code. For behavioral analysis, pair it with a sandbox.

---

## Roadmap

- **v0.2**: Precise PE import table parsing, ELF symbol table (.symtab/.dynsym) extraction, improved Nim version fingerprinting
- **v0.3**: Ghidra/IDA script export, limited emulation mode for string decryption
- **v0.4**: CAPE/Any.run API integration for automated sample submission

---

## Contributing

Contributions welcome. Particularly interested in:
- Additional Nim runtime fingerprints for new Nim versions
- New offensive pattern rules (with documented evidence)
- Integration scripts for common SIEM/TIP platforms
- Test samples (legal, benign, Nim-compiled binaries for CI)

Please open an issue before submitting large PRs.

---

## License

MIT — see [LICENSE](LICENSE).

**This tool is intended for defensive security research, authorized malware analysis, and building detection capabilities. The authors are not responsible for misuse.**