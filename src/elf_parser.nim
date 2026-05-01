# elf_parser.nim — ELF (Linux/macOS) binary format parser

import std/[strutils, strformat]
import ./[types, utils]

# ELF constants
const
  ELFMAG        = "\x7fELF"
  ET_EXEC       = 0x02'u16
  ET_DYN        = 0x03'u16
  EM_386        = 0x03'u16
  EM_X86_64     = 0x3E'u16
  EM_AARCH64    = 0xB7'u16
  SHF_WRITE     = 0x01'u64
  SHF_ALLOC     = 0x02'u64
  SHF_EXECINSTR = 0x04'u64

  NIM_ELF_HINTS = [
    "NimMain", "nimGC_", "nimAlloc", "nimDealloc",
    "nimFrame", "raiseException", "reraiseException",
    "chckRange", "chckIndex", "genericReset",
    "@stdlib@", "@system@", "fatal.nim",
    "system.nim", "nimZeroMem", "newSeq",
    "nimSetLengthStr", "eqdestroy_", "eqcopy_"
  ]

proc sectionFlagsELF(flags: uint64): seq[string] =
  result = @[]
  if (flags and SHF_ALLOC) != 0:     result.add("allocated")
  if (flags and SHF_EXECINSTR) != 0: result.add("executable")
  if (flags and SHF_WRITE) != 0:     result.add("writable")
  if (flags and SHF_EXECINSTR) != 0 and (flags and SHF_WRITE) != 0:
    result.add("WX")  # writable+executable section — suspicious

proc extractStringsFromBytes(data: seq[byte], minLen: int = 5): seq[string] =
  result = @[]
  var cur = ""
  for b in data:
    let ch = char(b)
    if b >= 0x20 and b < 0x7f:
      cur.add(ch)
    else:
      if cur.len >= minLen: result.add(cur)
      cur = ""
  if cur.len >= minLen: result.add(cur)

proc detectNimELF(strings: seq[string]): tuple[detected: bool, version: string, gcType: string] =
  result = (false, "unknown", "unknown")
  var score = 0
  for s in strings:
    for hint in NIM_ELF_HINTS:
      if hint in s: inc score
    if "Nim Compiler" in s or s.contains("compiled with Nim"):
      result.detected = true
      let parts = s.split(' ')
      for p in parts:
        if p.len > 0 and p[0].isDigit and '.' in p:
          result.version = p
    # GC heuristics
    if "GC_ref" in s or "GC_unref" in s: result.gcType = "refc"
    elif "cyclecollect" in s.toLowerAscii or "@orc@" in s: result.gcType = "orc"
    elif "@arc@" in s: result.gcType = "arc"
    elif "boehm" in s.toLowerAscii: result.gcType = "boehm"
  if score >= 3: result.detected = true

proc parseELF*(path: string): ELFParseResult =
  result = ELFParseResult(
    metadata: BinaryMetadata(nimDetected: false),
    sections: @[]
  )

  let fileSize = getFileSize(path)
  let data = readBytes(path, 0, min(fileSize, 20 * 1024 * 1024).int)
  if data.len < 64: return

  # ELF magic
  if char(data[0]) != '\x7f' or char(data[1]) != 'E' or
     char(data[2]) != 'L'   or char(data[3]) != 'F':
    return

  let class    = data[4]  # 1 = 32-bit, 2 = 64-bit
  let endian   = data[5]  # 1 = LE, 2 = BE
  let is64     = class == 2

  if endian != 1:
    # Big-endian support not implemented for MVP — flag it
    result.metadata.architecture = "big-endian ELF (unsupported)"
    return

  let eType    = readU16LE(data, 16)
  let eMachine = readU16LE(data, 18)

  result.metadata.architecture = case eMachine
    of EM_X86_64:  "x64"
    of EM_386:     "x86"
    of EM_AARCH64: "ARM64"
    else: fmt"unknown(0x{eMachine:04X})"

  # Entry point
  result.metadata.entryPoint = if is64: readU64LE(data, 24) else: uint64(readU32LE(data, 24))

  # Section header table
  let shOff = if is64: int(readU64LE(data, 40)) else: int(readU32LE(data, 32))
  let shEntSize = if is64: int(readU16LE(data, 58)) else: int(readU16LE(data, 46))
  let shNum     = if is64: int(readU16LE(data, 60)) else: int(readU16LE(data, 48))
  let shStrIdx  = if is64: int(readU16LE(data, 62)) else: int(readU16LE(data, 50))

  # Read section name string table
  var sectionNames: seq[byte] = @[]
  if shStrIdx < shNum:
    let strShOff = shOff + shStrIdx * shEntSize
    if strShOff + shEntSize <= data.len:
      let strSecOff  = if is64: int(readU64LE(data, strShOff + 24)) else: int(readU32LE(data, strShOff + 16))
      let strSecSize = if is64: int(readU64LE(data, strShOff + 32)) else: int(readU32LE(data, strShOff + 20))
      if strSecOff + strSecSize <= data.len:
        sectionNames = data[strSecOff ..< strSecOff + strSecSize]

  proc getName(nameOff: int): string =
    if nameOff >= sectionNames.len: return ""
    result = ""
    var i = nameOff
    while i < sectionNames.len and sectionNames[i] != 0:
      result.add(char(sectionNames[i]))
      inc i

  # Parse sections
  var importedLibs: seq[string] = @[]
  var dynStrData: seq[byte] = @[]

  for i in 0 ..< shNum:
    let off = shOff + i * shEntSize
    if off + shEntSize > data.len: break

    let nameOff  = int(readU32LE(data, off))
    let shType   = readU32LE(data, off + 4)
    let shFlags  = if is64: readU64LE(data, off + 8) else: uint64(readU32LE(data, off + 8))
    let shAddr   = if is64: readU64LE(data, off + 16) else: uint64(readU32LE(data, off + 12))
    let shOffset = if is64: int(readU64LE(data, off + 24)) else: int(readU32LE(data, off + 16))
    let shSize   = if is64: int(readU64LE(data, off + 32)) else: int(readU32LE(data, off + 20))

    let secName = getName(nameOff)
    let flags   = sectionFlagsELF(shFlags)
    let suspicious = "WX" in flags

    result.sections.add(SectionInfo(
      name:        secName,
      virtualAddr: shAddr,
      rawOffset:   uint64(shOffset),
      rawSize:     uint64(shSize),
      entropy:     0.0,
      flags:       flags,
      suspicious:  suspicious
    ))

    # Capture .dynstr for library detection
    if secName == ".dynstr" and shOffset + shSize <= data.len:
      dynStrData = data[shOffset ..< shOffset + shSize]

  # Parse dynamic string table for shared library names
  if dynStrData.len > 0:
    var cur = ""
    for b in dynStrData:
      if b == 0:
        let s = cur.strip()
        if s.len > 2:
          if s.startsWith("lib") and ".so" in s: importedLibs.add(s)
        cur = ""
      else:
        cur.add(char(b))

  result.metadata.importedLibs = importedLibs.deduplicate()

  # Check if stripped (no .symtab section)
  result.metadata.stripped = not result.sections.anyIt(it.name == ".symtab")

  # Nim detection via full string scan
  let allStrings = extractStringsFromBytes(data, 6)
  let (nimDet, nimVer, gcType) = detectNimELF(allStrings)
  result.metadata.nimDetected = nimDet
  result.metadata.nimVersion  = if nimVer != "unknown": nimVer else: "2.x (heuristic)"
  result.metadata.gcType      = if gcType != "unknown": gcType else: "orc (assumed)"
  result.metadata.linkType    = if importedLibs.len > 0: "dynamic" else: "static"
  result.metadata.compiler    = "GCC/Clang (Nim backend)"
