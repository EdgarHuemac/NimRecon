# tests/test_pattern_detector.nim — Unit tests for pattern detection

import std/[unittest]
import ../src/nimrecon/[pattern_detector, artifact_extractor, types]

proc makeStrArtifact(value: string, offset: uint64 = 0): Artifact =
  Artifact(kind: akString, name: value, rawValue: value,
           demangled: value, module: "", offset: offset, confidence: 0.5)

proc makeFFIArtifact(value: string): Artifact =
  Artifact(kind: akFFI, name: value, rawValue: value,
           demangled: value, module: "ffi", offset: 0, confidence: 0.9)

suite "Pattern Detector — Syscall Detection":

  test "detects direct syscall pattern from NT API names":
    let artifacts = @[
      makeFFIArtifact("NtAllocateVirtualMemory"),
      makeFFIArtifact("NtWriteVirtualMemory"),
      makeFFIArtifact("NtCreateThreadEx"),
    ]
    let patterns = detectPatterns("", artifacts, @[])
    let syscallPats = patterns.filterIt(it.kind == pkSyscall)
    check syscallPats.len >= 1
    check syscallPats[0].confidence >= 0.50

  test "SysWhispers reference raises high-confidence finding":
    let artifacts = @[makeStrArtifact("SysWhispers3")]
    let patterns = detectPatterns("", artifacts, @[])
    let syscallPats = patterns.filterIt(it.kind == pkSyscall)
    check syscallPats.len >= 1
    check syscallPats[0].confidence >= 0.75

suite "Pattern Detector — Injection Detection":

  test "classic injection triad detected":
    let artifacts = @[
      makeFFIArtifact("VirtualAllocEx"),
      makeFFIArtifact("WriteProcessMemory"),
      makeFFIArtifact("CreateRemoteThread"),
    ]
    let patterns = detectPatterns("", artifacts, @[])
    let injPats = patterns.filterIt(it.kind == pkProcessInject)
    check injPats.len >= 1
    check injPats[0].severity == "critical"

  test "single import does not trigger injection":
    let artifacts = @[makeFFIArtifact("OpenProcess")]
    let patterns = detectPatterns("", artifacts, @[])
    let injPats = patterns.filterIt(it.kind == pkProcessInject)
    # Score of 0.20 alone should be below threshold of 0.50
    check injPats.len == 0

suite "Pattern Detector — C2 Detection":

  test "WinHTTP + beacon string triggers C2 pattern":
    let artifacts = @[
      makeFFIArtifact("WinHttpOpen"),
      makeFFIArtifact("WinHttpSendRequest"),
      makeStrArtifact("beacon"),
      makeStrArtifact("checkin"),
    ]
    let patterns = detectPatterns("", artifacts, @[])
    let c2Pats = patterns.filterIt(it.kind == pkC2Template)
    check c2Pats.len >= 1

suite "Pattern Detector — Anti-Debug Detection":

  test "IsDebuggerPresent triggers anti-debug rule":
    let artifacts = @[makeFFIArtifact("IsDebuggerPresent")]
    let patterns = detectPatterns("", artifacts, @[])
    let dbgPats = patterns.filterIt(it.kind == pkAntiDebug)
    check dbgPats.len >= 1
    check dbgPats[0].confidence >= 0.40

suite "Pattern Detector — Suspicious Sections":

  test "RWX section contributes to pattern score":
    let sections = @[
      SectionInfo(name: ".text2", virtualAddr: 0x1000, rawOffset: 0x400,
                  rawSize: 0x1000, entropy: 7.5,
                  flags: @["executable", "readable", "writable", "RWX"],
                  suspicious: true)
    ]
    let patterns = detectPatterns("", @[], sections)
    # Any rule that incorporates section checks should pick this up
    let allEvidence = patterns.mapIt(it.evidence).foldl(a & b, @[])
    check allEvidence.anyIt("RWX" in it or "high-entropy" in it)

suite "IOC Aggregation":

  test "high-confidence FFI artifact becomes IOC":
    let artifacts = @[makeFFIArtifact("LoadLibrary")]
    let iocs = aggregateIOCs(artifacts, @[])
    check iocs.anyIt(it.iocType == "import")

  test "low-confidence string does not become IOC":
    let artifacts = @[
      Artifact(kind: akString, name: "hello", rawValue: "hello",
               demangled: "hello", module: "", offset: 0, confidence: 0.1)
    ]
    let iocs = aggregateIOCs(artifacts, @[])
    check iocs.len == 0

when isMainModule:
  echo "Pattern detector tests completed"
