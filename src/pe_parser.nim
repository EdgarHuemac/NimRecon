# pe_parser.nim — PE (Windows) binary format parser
# Parses headers, sections, imports, and extracts Nim-specific metadata

import std/[strutils, strformat, tables, times]
import ./[types, utils]

# PE Magic constants
const
  IMAGE_DOS_SIGNATURE    = 0x5A4D'u16   # MZ
  IMAGE_NT_SIGNATURE     = 0x00004550'u32 # PE\0\0
  IMAGE_FILE_MACHINE_I386  = 0x014C'u16
  IMAGE_FILE_MACHINE_AMD64 = 0x8664'u16
  IMAGE_FILE_MACHINE_ARM64 = 0xAA64'u16

  # Section characteristics
  IMAGE_SCN_MEM_EXECUTE  = 0x20000000'u32
  IMAGE_SCN_MEM_READ     = 0x40000000'u32
  IMAGE_SCN_MEM_WRITE    = 0x80000000'u32

  # Known Nim runtime symbol prefixes (for detection heuristics)
  NIM_SYMBOLS = [
    "NimMain", "NimMainInner", "NimMainModule",
    "nimGC_", "nimAlloc", "nimDealloc",
    "eqdestroy_", "eqcopy_", "nimZeroMem",
    "nimFrame", "popFrame", "pushFrame",
    "raiseException", "reraiseException",
    "genericReset", "genericAssign",
    "newSeq", "setLen", "nimSetLengthStr",
    "nimCopy", "nimMove",
    "@stdlib@", "@system@", "@nimbase@"
  ]

  NIM_IMPORT_HINTS = [
    "msvcrt.dll",   # Nim often links msvcrt
    "kernel32.dll",
    "ntdll.dll"
  ]

  NIM_STRING_HINTS = [
    "Nim Compiler",
    "nim_",
    "NimMain",
    "fatal.nim",
    "system.nim",
    "assertions.nim",
    "memalloc",
    "@m@s",  # Nim mangled module marker
    "reraiseException",
    "chckRange",
    "chckIndex",
    "chckObj"
  ]

type
  DOSHeader = object
    e_magic:    uint16
    e_cblp:     uint16
    e_cp:       uint16
    e_crlc:     uint16
    e_cparhdr:  uint16
    e_minalloc: uint16
    e_maxalloc: uint16
    e_ss:       uint16
    e_sp:       uint16
    e_csum:     uint16
    e_ip:       uint16
    e_cs:       uint16
    e_lfarlc:   uint16
    e_ovno:     uint16
    e_res:      array[4, uint16]
    e_oemid:    uint16
    e_oeminfo:  uint16
    e_res2:     array[10, uint16]
    e_lfanew:   uint32   # Offset to PE header

  FileHeader = object
    machine:              uint16
    numberOfSections:     uint16
    timeDateStamp:        uint32
    pointerToSymbolTable: uint32
    numberOfSymbols:      uint32
    sizeOfOptionalHeader: uint16
    characteristics:      uint16

  SectionHeader = object
    name:                 array[8, byte]
    virtualSize:          uint32
    virtualAddress:       uint32
    sizeOfRawData:        uint32
    pointerToRawData:     uint32
    pointerToRelocations: uint32
    pointerToLinenumbers: uint32
    numberOfRelocations:  uint16
    numberOfLinenumbers:  uint16
    characteristics:      uint32

proc sectionName(hdr: SectionHeader): string =
  var s = ""
  for b in hdr.name:
    if b == 0: break
    s.add(char(b))
  s

proc sectionFlags(chars: uint32): seq[string] =
  result = @[]
  if (chars and IMAGE_SCN_MEM_EXECUTE) != 0: result.add("executable")
  if (chars and IMAGE_SCN_MEM_READ)    != 0: result.add("readable")
  if (chars and IMAGE_SCN_MEM_WRITE)   != 0: result.add("writable")
  # RWX is suspicious
  if result.len == 3: result.add("RWX")

proc extractStrings(data: seq[byte], minLen: int = 5): seq[string] =
  ## Extract printable ASCII strings from a byte slice
  result = @[]
  var cur = ""
  for b in data:
    let c = char(b)
    if b >= 0x20 and b < 0x7f:
      cur.add(c)
    else:
      if cur.len >= minLen:
        result.add(cur)
      cur = ""
  if cur.len >= minLen:
    result.add(cur)

proc detectNimFromStrings(strings: seq[string]): tuple[detected: bool, version: string, gcType: string] =
  result = (false, "unknown", "unknown")
  var nimHints = 0
  for s in strings:
    for hint in NIM_STRING_HINTS:
      if hint in s:
        inc nimHints
    # Try to detect version from compiler version strings
    if "Nim Compiler" in s or "compiled by Nim" in s.toLowerAscii:
      result.detected = true
      # Try parsing "x.y.z" from version hint
      let parts = s.split(' ')
      for p in parts:
        if p.count('.') >= 1 and p[0].isDigit:
          result.version = p
    # GC detection
    if "refc" in s or "GC_ref" in s: result.gcType = "refc"
    elif "orc" in s.toLowerAscii: result.gcType = "orc"
    elif "arc" in s.toLowerAscii: result.gcType = "arc"
    elif "boehm" in s.toLowerAscii: result.gcType = "boehm"
    elif "no GC" in s or "nogc" in s.toLowerAscii: result.gcType = "none"

  if nimHints >= 3:
    result.detected = true

proc detectNimFromSymbols(symbols: seq[string]): tuple[detected: bool, gcType: string] =
  result = (false, "unknown")
  var matches = 0
  for sym in symbols:
    for hint in NIM_SYMBOLS:
      if hint in sym:
        inc matches
    if sym.startsWith("@stdlib@") or sym.startsWith("@system@"):
      result.detected = true
    if "nimGC" in sym or "GC_ref" in sym: result.gcType = "refc"
    elif "cyclecollect" in sym.toLowerAscii: result.gcType = "orc"
  if matches >= 2:
    result.detected = true

proc parsePE*(path: string): PEParseResult =
  result = PEParseResult(
    metadata: BinaryMetadata(nimDetected: false),
    sections: @[]
  )

  let data = readBytes(path, 0, min(getFileSize(path), 20 * 1024 * 1024).int)
  if data.len < 64: return

  # --- DOS header ---
  let dosMagic = readU16LE(data, 0)
  if dosMagic != IMAGE_DOS_SIGNATURE: return

  let peOffset = int(readU32LE(data, 0x3C))
  if peOffset + 24 > data.len: return

  # --- PE signature ---
  let peSig = readU32LE(data, peOffset)
  if peSig != IMAGE_NT_SIGNATURE: return

  # --- File header (at peOffset + 4) ---
  let fhOff = peOffset + 4
  let machine     = readU16LE(data, fhOff)
  let numSections = readU16LE(data, fhOff + 2)
  let timestamp   = readU32LE(data, fhOff + 4)
  let optHdrSize  = readU16LE(data, fhOff + 16)
  let chars       = readU16LE(data, fhOff + 18)

  result.metadata.architecture = case machine
    of IMAGE_FILE_MACHINE_AMD64: "x64"
    of IMAGE_FILE_MACHINE_I386:  "x86"
    of IMAGE_FILE_MACHINE_ARM64: "ARM64"
    else: fmt"unknown(0x{machine:04X})"

  result.metadata.stripped = (chars and 0x0200'u16) != 0

  # Timestamp
  let ts = fromUnix(int64(timestamp))
  result.metadata.timestamp = ts.format("yyyy-MM-dd HH:mm:ss")

  # --- Optional header ---
  let optOff = fhOff + 20
  let magic  = readU16LE(data, optOff)
  let is64   = magic == 0x020B'u16

  result.metadata.entryPoint = if is64:
    uint64(readU32LE(data, optOff + 16))
  else:
    uint64(readU32LE(data, optOff + 16))

  # Data directory count
  let ddCount = if is64: readU32LE(data, optOff + 92) else: readU32LE(data, optOff + 76)

  # --- Import directory ---
  let importDirOff = if is64: optOff + 104 + 16 else: optOff + 104  # DataDirectory[1]
  var importedLibs: seq[string] = @[]
  var importedFuncs: seq[string] = @[]

  if importDirOff + 8 <= data.len:
    let importRVA  = readU32LE(data, importDirOff)
    let importSize = readU32LE(data, importDirOff + 4)
    # Simplified: scan for printable DLL names in first 2MB
    # Full RVA→file-offset translation would need section table
    # We do a string scan as a practical heuristic
    let scanData = data[0 .. min(data.len - 1, 2 * 1024 * 1024)]
    let allStrings = extractStrings(scanData, 4)
    for s in allStrings:
      let sl = s.toLowerAscii
      if sl.endsWith(".dll"): importedLibs.add(s)
      elif sl.len < 64 and not sl.contains(' ') and importedLibs.len > 0:
        # Likely an import name following DLL names
        importedFuncs.add(s)

  result.metadata.importedLibs  = importedLibs.deduplicate()
  result.metadata.importedFuncs = importedFuncs.deduplicate()

  # Detect compiler from imports
  if importedLibs.anyIt("msvcrt" in it.toLowerAscii):
    result.metadata.compiler = "MinGW/GCC"
  elif importedLibs.anyIt("vcruntime" in it.toLowerAscii):
    result.metadata.compiler = "MSVC"

  # --- Section headers ---
  let secTableOff = optOff + int(optHdrSize)
  for i in 0 ..< int(numSections):
    let off = secTableOff + i * 40
    if off + 40 > data.len: break

    var namBytes: array[8, byte]
    for j in 0..7: namBytes[j] = data[off + j]

    let vSize  = readU32LE(data, off + 8)
    let vAddr  = readU32LE(data, off + 12)
    let rawSz  = readU32LE(data, off + 16)
    let rawOff = readU32LE(data, off + 20)
    let secChars = readU32LE(data, off + 36)

    var name = ""
    for b in namBytes:
      if b == 0: break
      name.add(char(b))

    let flags = sectionFlags(secChars)
    let suspicious = "RWX" in flags

    result.sections.add(SectionInfo(
      name:        name,
      virtualAddr: uint64(vAddr),
      rawOffset:   uint64(rawOff),
      rawSize:     uint64(rawSz),
      entropy:     0.0,   # filled later by entropy_analyzer
      flags:       flags,
      suspicious:  suspicious
    ))

  # --- Nim detection: string scan across whole binary ---
  let fullStrings = extractStrings(data, 6)
  let (nimStr, nimVer, gcFromStr) = detectNimFromStrings(fullStrings)

  let (nimSym, gcFromSym) = detectNimFromSymbols(importedFuncs & fullStrings)

  result.metadata.nimDetected = nimStr or nimSym
  result.metadata.nimVersion  = if nimVer != "unknown": nimVer else: "2.x (heuristic)"
  result.metadata.gcType      = if gcFromSym != "unknown": gcFromSym else: gcFromStr

  if result.metadata.gcType == "unknown":
    # Default: most modern Nim uses ORC
    result.metadata.gcType = "orc (assumed)"

  result.metadata.linkType = if importedLibs.len > 0: "dynamic" else: "static"
