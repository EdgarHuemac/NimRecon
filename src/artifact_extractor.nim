# artifact_extractor.nim — Extract and demangle Nim-specific artifacts
# Handles symbol demangling (Nimfilt-style), string table reconstruction,
# runtime component identification, and FFI wrapper detection.

import std/[strutils, strformat, tables, re]
import ./[types, utils]

# ─── Nim name mangling scheme ────────────────────────────────────────────────
# Nim mangles symbols roughly as:
#   <module>_<proc>_<overload_index><type_suffix>
# With special characters replaced: '.' → '_', '@' → 'AT', etc.
# Module paths use '@' separators in some versions: @stdlib@strutils@split
#
# This is a best-effort demangler — not perfect for all versions.

const
  NIM_MANGLE_PREFIXES = [
    "stdlib_", "system_", "io_", "os_", "strutils_",
    "sequtils_", "tables_", "sets_", "math_", "times_",
    "NimMain", "nimGC", "nimAlloc", "nimDealloc",
    "nimFrame", "raiseException", "reraiseException",
    "chckRange", "chckIndex", "chckObj", "chckNil",
    "genericReset", "genericAssign", "genericCopy",
    "nimZeroMem", "nimCopyMem", "newSeq", "setLen",
    "nimSetLengthStr", "eqdestroy_", "eqcopy_",
    "@m", "@stdlib", "@system"
  ]

  # Nim runtime categories for classification
  GC_SYMBOLS = [
    "nimGC_", "GC_ref", "GC_unref", "GC_fullCollect",
    "cyclecollect", "markRoots", "sweep_", "nimAlloc",
    "nimDealloc", "nimRealloc", "rawNewObj", "newSeq",
    "nimSetLengthStr", "genericReset"
  ]

  EXCEPTION_SYMBOLS = [
    "raiseException", "reraiseException", "popCurrentException",
    "getCurrentException", "nimLeaveFinally", "nimEnsureException"
  ]

  FFI_PATTERNS = [
    "LoadLibrary", "GetProcAddress", "dlopen", "dlsym",
    "FreeLibrary", "dlclose", "LdrLoadDll", "LdrGetProcedureAddress"
  ]

  # Common offensive Nim library fingerprints
  OFFENSIVE_MODULE_HINTS = [
    "winim", "ptr_math", "syscall", "dinvoke", "unhook",
    "injection", "shellcode", "reflective", "hollow",
    "ntdll", "ntapi", "dinvoke", "bofloader"
  ]

proc isNimSymbol*(s: string): bool =
  for prefix in NIM_MANGLE_PREFIXES:
    if s.startsWith(prefix): return true
  # Nim uses @ as module separator in some mangling schemes
  if '@' in s and s.startsWith("@"): return true
  false

proc demangleNimSymbol*(mangled: string): string =
  ## Best-effort Nim symbol demangler.
  var s = mangled

  # Strip leading @ module markers
  if s.startsWith("@m"):
    s = s[2 .. ^1]
  if s.startsWith("@"):
    # @stdlib@strutils@split → stdlib.strutils.split
    s = s.replace("@", ".")
    if s.startsWith("."): s = s[1 .. ^1]
    return s

  # Replace double-underscore (overload separator) with '#'
  var parts = s.split("__")
  if parts.len >= 2:
    let procName = parts[0]
    # Drop numeric suffix (overload index)
    let overload = if parts[^1].allCharsInSet({'0'..'9'}): "_" & parts[^1] else: ""
    return procName & overload

  # Simple: underscores after known module names → dots
  for module in ["stdlib", "system", "io", "os", "strutils", "sequtils",
                 "tables", "sets", "math", "times", "net", "httpclient"]:
    if s.startsWith(module & "_"):
      let rest = s[module.len + 1 .. ^1]
      return module & "." & rest

  s  # fallback: return as-is

proc classifyRuntimeSymbol*(sym: string): string =
  for g in GC_SYMBOLS:
    if g in sym: return "GC/Memory"
  for e in EXCEPTION_SYMBOLS:
    if e in sym: return "Exception Handling"
  if sym.startsWith("NimMain"): return "Entry Point"
  if sym.startsWith("chck"): return "Bounds Checking"
  if "Frame" in sym: return "Stack Frame"
  ""

proc extractArtifacts*(path: string, sections: seq[SectionInfo],
                        verbose: bool): seq[Artifact] =
  result = @[]

  let fileSize = getFileSize(path)
  let data = readBytes(path, 0, min(fileSize, 20 * 1024 * 1024).int)

  # ─── 1. String artifact extraction ───────────────────────────────────────
  # Scan the full binary for printable strings ≥ 6 chars
  var current = ""
  var currentOffset = 0'u64
  var idx = 0

  while idx < data.len:
    let b = data[idx]
    if b >= 0x20 and b < 0x7f:
      if current.len == 0: currentOffset = uint64(idx)
      current.add(char(b))
    else:
      if current.len >= 6:
        let s = current

        # Classify string artifact
        var isNimRelated = false
        for hint in NIM_MANGLE_PREFIXES:
          if hint in s: isNimRelated = true

        var isSuspicious = false
        for ffi in FFI_PATTERNS:
          if ffi in s: isSuspicious = true

        var isOffensive = false
        for hint in OFFENSIVE_MODULE_HINTS:
          if hint in s.toLowerAscii: isOffensive = true

        let confidence = if isOffensive: 0.85
                         elif isSuspicious: 0.65
                         elif isNimRelated: 0.5
                         else: 0.2

        if isNimRelated or isSuspicious or isOffensive or s.len >= 12:
          result.add(Artifact(
            kind:       akString,
            name:       s[0 .. min(s.len - 1, 80)],
            rawValue:   s,
            demangled:  s,   # strings don't need demangling
            module:     "",
            offset:     currentOffset,
            confidence: confidence
          ))

      current = ""
    inc idx

  # ─── 2. Symbol extraction & demangling ───────────────────────────────────
  # In a non-stripped binary, symbols live in .symtab / .dynsym (ELF)
  # or the export table (PE). We use the string scan as a proxy here
  # since we already have all printable strings — filter for Nim symbols.
  var seenSymbols: seq[string] = @[]

  for art in result:
    if art.kind == akString and isNimSymbol(art.rawValue):
      let sym = art.rawValue
      if sym in seenSymbols: continue
      seenSymbols.add(sym)

      let demangled = demangleNimSymbol(sym)
      let runtimeCat = classifyRuntimeSymbol(sym)
      let artKind = if runtimeCat != "": akRuntime else: akSymbol

      var modName = ""
      # Try to extract module name from mangled symbol
      let parts = sym.split("_")
      if parts.len >= 2 and parts[0].len > 1:
        modName = parts[0]

      result.add(Artifact(
        kind:       artKind,
        name:       sym,
        rawValue:   sym,
        demangled:  demangled,
        module:     modName,
        offset:     art.offset,
        confidence: 0.8
      ))

  # ─── 3. FFI wrapper detection ─────────────────────────────────────────────
  for art in result:
    if art.kind == akString:
      for ffi in FFI_PATTERNS:
        if ffi in art.rawValue:
          result.add(Artifact(
            kind:       akFFI,
            name:       ffi,
            rawValue:   art.rawValue,
            demangled:  fmt"FFI: {ffi}",
            module:     "ffi",
            offset:     art.offset,
            confidence: 0.9
          ))
          break

  # ─── 4. Offensive module hints ────────────────────────────────────────────
  for art in result:
    if art.kind == akString:
      for hint in OFFENSIVE_MODULE_HINTS:
        if hint in art.rawValue.toLowerAscii:
          result.add(Artifact(
            kind:       akSymbol,
            name:       fmt"offensive-module-hint:{hint}",
            rawValue:   art.rawValue,
            demangled:  fmt"Possible offensive module: {hint}",
            module:     hint,
            offset:     art.offset,
            confidence: 0.75
          ))
          break

  # Deduplicate by name
  var seen: seq[string] = @[]
  var deduped: seq[Artifact] = @[]
  for a in result:
    if a.name notin seen:
      seen.add(a.name)
      deduped.add(a)
  result = deduped

proc aggregateIOCs*(artifacts: seq[Artifact],
                    patterns: seq[DetectedPattern]): seq[IOC] =
  result = @[]

  # IOCs from high-confidence artifacts
  for a in artifacts:
    if a.confidence >= 0.65:
      var iocType = case a.kind
        of akFFI:     "import"
        of akSymbol:  "symbol"
        of akRuntime: "runtime-symbol"
        of akString:  "string"

      var tags: seq[string] = @[]
      if a.kind == akFFI: tags.add("api-call")
      if "offensive" in a.name: tags.add("offensive-hint")
      if a.confidence >= 0.85: tags.add("high-confidence")

      result.add(IOC(
        iocType: iocType,
        value:   a.rawValue[0 .. min(a.rawValue.len - 1, 120)],
        source:  "artifact-extractor",
        tags:    tags
      ))

  # IOCs from detected patterns
  for p in patterns:
    if p.confidence >= 0.6:
      for ev in p.evidence:
        result.add(IOC(
          iocType: "behavior-pattern",
          value:   ev,
          source:  p.name,
          tags:    @[p.severity, $p.kind]
        ))

  # Deduplicate by value
  var seen: seq[string] = @[]
  var deduped: seq[IOC] = @[]
  for ioc in result:
    if ioc.value notin seen:
      seen.add(ioc.value)
      deduped.add(ioc)
  result = deduped
