# utils.nim — Terminal output helpers and common utilities

import std/[strformat, strutils, math]

# ANSI color codes
const
  RESET  = "\e[0m"
  BOLD   = "\e[1m"
  RED    = "\e[31m"
  YELLOW = "\e[33m"
  GREEN  = "\e[32m"
  CYAN   = "\e[36m"
  DIM    = "\e[2m"
  ORANGE = "\e[38;5;208m"

proc c(useColor: bool, code, text: string): string =
  if useColor: code & text & RESET else: text

proc logInfo*(useColor: bool, label, value: string) =
  let lbl = c(useColor, CYAN & BOLD, fmt"  [{label}]")
  echo fmt"{lbl} {value}"

proc logStep*(useColor: bool, msg: string) =
  echo c(useColor, BOLD, "\n▸ " & msg)

proc logSuccess*(useColor: bool, msg: string) =
  echo c(useColor, GREEN & BOLD, "  ✓ " & msg)

proc logWarn*(useColor: bool, msg: string) =
  echo c(useColor, YELLOW & BOLD, "  ⚠ " & msg)

proc logError*(useColor: bool, msg: string) =
  echo c(useColor, RED & BOLD, "  ✗ " & msg)

proc logFlag*(useColor: bool, name: string, confidence: float) =
  let conf = fmt"{confidence * 100:.0f}%"
  let sev = if confidence >= 0.9: c(useColor, RED & BOLD, "CRITICAL")
            elif confidence >= 0.75: c(useColor, ORANGE & BOLD, "HIGH")
            elif confidence >= 0.5: c(useColor, YELLOW, "MEDIUM")
            else: c(useColor, DIM, "LOW")
  echo fmt"    → {name} [{sev}] ({conf})"

proc formatFileSize*(size: int64): string =
  if size < 1024: fmt"{size} B"
  elif size < 1024 * 1024: fmt"{size div 1024} KB"
  else: fmt"{size div (1024*1024)} MB ({size} bytes)"

proc hexStr*(val: uint64): string =
  fmt"0x{val:016X}"

proc hexStr32*(val: uint32): string =
  fmt"0x{val:08X}"

proc readBytes*(path: string, offset: int64, count: int): seq[byte] =
  let f = open(path, fmRead)
  defer: f.close()
  f.setFilePos(offset)
  result = newSeq[byte](count)
  let read = f.readBytes(result, 0, count)
  result.setLen(read)

proc readU16LE*(data: seq[byte], offset: int): uint16 =
  uint16(data[offset]) or (uint16(data[offset+1]) shl 8)

proc readU32LE*(data: seq[byte], offset: int): uint32 =
  uint32(data[offset]) or
  (uint32(data[offset+1]) shl 8) or
  (uint32(data[offset+2]) shl 16) or
  (uint32(data[offset+3]) shl 24)

proc readU64LE*(data: seq[byte], offset: int): uint64 =
  uint64(readU32LE(data, offset)) or
  (uint64(readU32LE(data, offset + 4)) shl 32)

proc bytesToStr*(data: seq[byte]): string =
  ## Read null-terminated ASCII string from byte slice
  result = ""
  for b in data:
    if b == 0: break
    if b >= 0x20 and b < 0x7f:
      result.add(char(b))

proc isPrintable*(s: string): bool =
  for c in s:
    if ord(c) < 0x20 or ord(c) > 0x7e: return false
  true

proc shannonEntropy*(data: seq[byte]): float =
  if data.len == 0: return 0.0
  var freq: array[256, int]
  for b in data: inc freq[int(b)]
  result = 0.0
  for count in freq:
    if count > 0:
      let p = count.float / data.len.float
      result -= p * log2(p)
