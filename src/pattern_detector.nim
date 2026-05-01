# pattern_detector.nim — Detect offensive Nim patterns via static analysis
# Identifies known malware development primitives by examining artifacts,
# imports, strings, and section characteristics.
#
# Detection is heuristic and scored — not definitive attribution.
# False positives are possible; treat results as leads for further analysis.

import std/[strutils, strformat, tables, sequtils]
import ./[types, utils]

# ─── Detection rule definitions ───────────────────────────────────────────────
# Each rule is a set of evidence indicators with weights.
# Final confidence = weighted sum of matched indicators, capped at 1.0.

type
  Indicator = object
    pattern:     string    # substring to look for in artifact values
    weight:      float     # contribution to confidence
    description: string    # human-readable description of what this means

  DetectionRule = object
    kind:        PatternKind
    name:        string
    description: string
    severity:    string
    indicators:  seq[Indicator]
    threshold:   float     # minimum confidence to emit a finding

# ─── Rule table ───────────────────────────────────────────────────────────────

let RULES: seq[DetectionRule] = @[

  # ── Direct Syscall / Syscall Wrapper ─────────────────────────────────────
  DetectionRule(
    kind:     pkSyscall,
    name:     "Direct Syscall Invocation",
    severity: "high",
    description: "Binary contains indicators of direct syscall invocation, " &
                 "bypassing Win32 API hooking via ntdll dispatch.",
    threshold: 0.45,
    indicators: @[
      Indicator(pattern: "NtAllocateVirtualMemory", weight: 0.40,
                description: "Native NT memory allocation API"),
      Indicator(pattern: "NtWriteVirtualMemory",   weight: 0.40,
                description: "Native NT memory write API"),
      Indicator(pattern: "NtCreateThreadEx",       weight: 0.45,
                description: "Native NT thread creation API"),
      Indicator(pattern: "NtProtectVirtualMemory", weight: 0.35,
                description: "Native NT memory protection API"),
      Indicator(pattern: "NtOpenProcess",          weight: 0.30,
                description: "Native NT process open API"),
      Indicator(pattern: "NtQueueApcThread",       weight: 0.40,
                description: "Native NT APC queue API (injection vector)"),
      Indicator(pattern: "NtMapViewOfSection",     weight: 0.35,
                description: "Native NT section mapping"),
      Indicator(pattern: "syscall",                weight: 0.25,
                description: "Generic syscall string reference"),
      Indicator(pattern: "dinvoke",                weight: 0.50,
                description: "DInvoke library reference (D/Invoke pattern)"),
      Indicator(pattern: "HellsGate",              weight: 0.70,
                description: "Hell's Gate syscall technique"),
      Indicator(pattern: "HalosGate",              weight: 0.70,
                description: "Halos Gate syscall technique"),
      Indicator(pattern: "SysWhispers",            weight: 0.80,
                description: "SysWhispers syscall stub generator reference"),
    ]
  ),

  # ── Process Injection ─────────────────────────────────────────────────────
  DetectionRule(
    kind:     pkProcessInject,
    name:     "Process Injection Pattern",
    severity: "critical",
    description: "Binary contains API sequences and strings consistent with " &
                 "process injection techniques (classic, APC, or thread hijack).",
    threshold: 0.50,
    indicators: @[
      Indicator(pattern: "VirtualAllocEx",    weight: 0.45,
                description: "Remote memory allocation (classic injection)"),
      Indicator(pattern: "WriteProcessMemory",weight: 0.45,
                description: "Remote memory write (classic injection)"),
      Indicator(pattern: "CreateRemoteThread",weight: 0.50,
                description: "Remote thread creation (classic injection)"),
      Indicator(pattern: "OpenProcess",       weight: 0.20,
                description: "Process handle acquisition"),
      Indicator(pattern: "QueueUserAPC",      weight: 0.40,
                description: "APC-based injection"),
      Indicator(pattern: "NtQueueApcThread",  weight: 0.45,
                description: "Native APC injection"),
      Indicator(pattern: "SetThreadContext",  weight: 0.40,
                description: "Thread context hijacking"),
      Indicator(pattern: "GetThreadContext",  weight: 0.25,
                description: "Thread context read (hijack precursor)"),
      Indicator(pattern: "injection",         weight: 0.30,
                description: "Generic injection string reference"),
      Indicator(pattern: "processInject",     weight: 0.55,
                description: "Nim process injection module reference"),
      Indicator(pattern: "hollow",            weight: 0.40,
                description: "Process hollowing reference"),
      Indicator(pattern: "NtUnmapViewOfSection", weight: 0.40,
                description: "Section unmapping (process hollowing step)"),
    ]
  ),

  # ── Reflective Loading ────────────────────────────────────────────────────
  DetectionRule(
    kind:     pkReflectiveLoad,
    name:     "Reflective / In-Memory Loading",
    severity: "high",
    description: "Binary shows signs of reflective DLL/PE loading or " &
                 "in-memory module execution without touching disk.",
    threshold: 0.45,
    indicators: @[
      Indicator(pattern: "reflective",        weight: 0.50,
                description: "Reflective loading string"),
      Indicator(pattern: "ReflectiveDLL",     weight: 0.75,
                description: "ReflectiveDLLInjection reference"),
      Indicator(pattern: "LoadPE",            weight: 0.40,
                description: "In-memory PE loader reference"),
      Indicator(pattern: "MZ\x90",           weight: 0.35,
                description: "Embedded PE header (MZ) stub"),
      Indicator(pattern: "This program cannot be run",
                                              weight: 0.25,
                description: "DOS stub string (possible embedded PE)"),
      Indicator(pattern: "bofloader",         weight: 0.60,
                description: "BOF (Beacon Object File) loader"),
      Indicator(pattern: "LdrLoadDll",        weight: 0.45,
                description: "Native DLL load via Ldr"),
      Indicator(pattern: "LdrGetProcedureAddress", weight: 0.35,
                description: "Native procedure resolution"),
      Indicator(pattern: "manualMap",         weight: 0.65,
                description: "Manual PE mapping technique"),
      Indicator(pattern: "peLoader",          weight: 0.55,
                description: "Custom PE loader reference"),
    ]
  ),

  # ── C2 / Network Indicators ───────────────────────────────────────────────
  DetectionRule(
    kind:     pkC2Template,
    name:     "C2 Communication Template",
    severity: "critical",
    description: "Binary contains patterns consistent with command-and-control " &
                 "communication infrastructure (beaconing, staging, tasking).",
    threshold: 0.40,
    indicators: @[
      Indicator(pattern: "InternetOpenA",     weight: 0.30,
                description: "WinInet HTTP client open"),
      Indicator(pattern: "InternetConnectA",  weight: 0.35,
                description: "WinInet connection establishment"),
      Indicator(pattern: "HttpSendRequestA",  weight: 0.35,
                description: "WinInet HTTP request"),
      Indicator(pattern: "WinHttpOpen",       weight: 0.30,
                description: "WinHTTP client open"),
      Indicator(pattern: "WinHttpSendRequest",weight: 0.35,
                description: "WinHTTP request send"),
      Indicator(pattern: "beacon",            weight: 0.35,
                description: "Beaconing reference"),
      Indicator(pattern: "checkin",           weight: 0.25,
                description: "C2 check-in reference"),
      Indicator(pattern: "implant",           weight: 0.30,
                description: "Implant self-reference"),
      Indicator(pattern: "stager",            weight: 0.35,
                description: "Stager reference"),
      Indicator(pattern: "sleep",             weight: 0.10,
                description: "Sleep/jitter (common in beacons)"),
      Indicator(pattern: "jitter",            weight: 0.25,
                description: "C2 jitter reference"),
      Indicator(pattern: "User-Agent",        weight: 0.20,
                description: "HTTP User-Agent (web C2)"),
      Indicator(pattern: "Content-Type",      weight: 0.10,
                description: "HTTP Content-Type header"),
      Indicator(pattern: "c2",                weight: 0.20,
                description: "C2 string reference"),
    ]
  ),

  # ── Suspicious Memory Protection ──────────────────────────────────────────
  DetectionRule(
    kind:     pkMemProtect,
    name:     "Suspicious Memory Protection Sequence",
    severity: "high",
    description: "Binary requests executable memory permissions in patterns " &
                 "consistent with shellcode staging or dynamic code execution.",
    threshold: 0.40,
    indicators: @[
      Indicator(pattern: "VirtualProtect",    weight: 0.30,
                description: "Memory permission change"),
      Indicator(pattern: "PAGE_EXECUTE_READWRITE", weight: 0.50,
                description: "RWX page permission (shellcode staging)"),
      Indicator(pattern: "PAGE_EXECUTE_READ", weight: 0.25,
                description: "Execute+Read page permission"),
      Indicator(pattern: "0x40",             weight: 0.10,
                description: "Possible PAGE_EXECUTE_READWRITE constant"),
      Indicator(pattern: "NtProtectVirtualMemory", weight: 0.40,
                description: "Native memory protection change"),
      Indicator(pattern: "shellcode",         weight: 0.55,
                description: "Explicit shellcode reference"),
      Indicator(pattern: "payload",           weight: 0.30,
                description: "Generic payload reference"),
      Indicator(pattern: "execute",           weight: 0.10,
                description: "Execute reference"),
    ]
  ),

  # ── Anti-Debug / Evasion ──────────────────────────────────────────────────
  DetectionRule(
    kind:     pkAntiDebug,
    name:     "Anti-Debug / Sandbox Evasion",
    severity: "medium",
    description: "Binary contains indicators of sandbox or debugger detection, " &
                 "environment checks, or timing-based evasion.",
    threshold: 0.40,
    indicators: @[
      Indicator(pattern: "IsDebuggerPresent", weight: 0.55,
                description: "Debugger presence check"),
      Indicator(pattern: "CheckRemoteDebuggerPresent", weight: 0.60,
                description: "Remote debugger check"),
      Indicator(pattern: "NtQueryInformationProcess", weight: 0.35,
                description: "Process info query (anti-debug use)"),
      Indicator(pattern: "OutputDebugString",weight: 0.20,
                description: "Debug output (timing attack)"),
      Indicator(pattern: "GetTickCount",     weight: 0.15,
                description: "Tick count (timing evasion)"),
      Indicator(pattern: "QueryPerformanceCounter", weight: 0.20,
                description: "Performance counter (timing evasion)"),
      Indicator(pattern: "sandbox",          weight: 0.40,
                description: "Sandbox string reference"),
      Indicator(pattern: "vmware",           weight: 0.40,
                description: "VMware detection string"),
      Indicator(pattern: "vbox",             weight: 0.35,
                description: "VirtualBox detection string"),
      Indicator(pattern: "analysis",         weight: 0.10,
                description: "Analysis environment check"),
      Indicator(pattern: "COMPUTERNAME",     weight: 0.15,
                description: "Hostname enumeration (sandbox detection)"),
      Indicator(pattern: "USERNAME",         weight: 0.10,
                description: "Username enumeration (sandbox detection)"),
    ]
  ),

  # ── Credential Access ─────────────────────────────────────────────────────
  DetectionRule(
    kind:     pkCredAccess,
    name:     "Credential Access Pattern",
    severity: "critical",
    description: "Binary contains references to credential stores, LSASS, " &
                 "or memory dumping techniques associated with credential theft.",
    threshold: 0.45,
    indicators: @[
      Indicator(pattern: "lsass",            weight: 0.65,
                description: "LSASS process reference"),
      Indicator(pattern: "MiniDumpWriteDump",weight: 0.75,
                description: "Memory dump API (credential dumping)"),
      Indicator(pattern: "sekurlsa",         weight: 0.80,
                description: "Mimikatz sekurlsa module reference"),
      Indicator(pattern: "SamConnect",       weight: 0.55,
                description: "SAM database connection"),
      Indicator(pattern: "SamEnumerateUsersInDomain", weight: 0.60,
                description: "SAM user enumeration"),
      Indicator(pattern: "credential",       weight: 0.25,
                description: "Generic credential reference"),
      Indicator(pattern: "password",         weight: 0.15,
                description: "Password string (low specificity)"),
      Indicator(pattern: "NTLM",             weight: 0.30,
                description: "NTLM hash reference"),
      Indicator(pattern: "Kerberos",         weight: 0.25,
                description: "Kerberos ticket reference"),
      Indicator(pattern: "DCSync",           weight: 0.70,
                description: "DCSync attack reference"),
    ]
  ),

  # ── Shellcode Pattern ─────────────────────────────────────────────────────
  DetectionRule(
    kind:     pkShellcode,
    name:     "Embedded Shellcode Pattern",
    severity: "high",
    description: "Binary contains high-entropy blobs or string patterns " &
                 "consistent with embedded shellcode or encoded payloads.",
    threshold: 0.40,
    indicators: @[
      Indicator(pattern: "shellcode",        weight: 0.60,
                description: "Explicit shellcode reference"),
      Indicator(pattern: "buf",              weight: 0.10,
                description: "Generic buffer name"),
      Indicator(pattern: "payload",          weight: 0.25,
                description: "Payload buffer reference"),
      Indicator(pattern: "\\xfc\\xe8",      weight: 0.40,
                description: "Common x64 shellcode prologue bytes"),
      Indicator(pattern: "\\x4d\\x5a",      weight: 0.30,
                description: "MZ header in data (embedded PE)"),
      Indicator(pattern: "base64",           weight: 0.20,
                description: "Base64 encoding reference"),
      Indicator(pattern: "decode",           weight: 0.10,
                description: "Decoding routine reference"),
      Indicator(pattern: "encrypt",          weight: 0.10,
                description: "Encryption reference"),
      Indicator(pattern: "XOR",              weight: 0.15,
                description: "XOR obfuscation reference"),
    ]
  ),
]

# ─── Pattern matching engine ──────────────────────────────────────────────────

proc collectEvidence(artifacts: seq[Artifact], sections: seq[SectionInfo],
                     indicators: seq[Indicator]): tuple[score: float, evidence: seq[string]] =
  result = (0.0, @[])
  var matched: seq[string] = @[]

  # Check artifacts (strings, symbols, FFI)
  for a in artifacts:
    for ind in indicators:
      if ind.pattern in a.rawValue and ind.pattern notin matched:
        result.score += ind.weight
        result.evidence.add(fmt"{ind.pattern}: {ind.description} (offset 0x{a.offset:X})")
        matched.add(ind.pattern)

  # Check section flags (for memory-related rules)
  for sec in sections:
    if sec.suspicious:
      result.score += 0.10
      result.evidence.add(fmt"Suspicious section: {sec.name} ({sec.flags.join(\", \")})")
    if sec.entropy > 7.2:
      result.score += 0.08
      result.evidence.add(fmt"High-entropy section: {sec.name} (entropy={sec.entropy:.3f})")

  result.score = min(result.score, 1.0)

proc detectPatterns*(path: string, artifacts: seq[Artifact],
                     sections: seq[SectionInfo]): seq[DetectedPattern] =
  result = @[]

  for rule in RULES:
    let (score, evidence) = collectEvidence(artifacts, sections, rule.indicators)
    if score >= rule.threshold:
      result.add(DetectedPattern(
        kind:        rule.kind,
        name:        rule.name,
        description: rule.description,
        evidence:    evidence,
        confidence:  score,
        severity:    rule.severity
      ))

  # Sort by confidence descending
  result.sort(proc(a, b: DetectedPattern): int =
    if a.confidence > b.confidence: -1
    elif a.confidence < b.confidence: 1
    else: 0
  )
