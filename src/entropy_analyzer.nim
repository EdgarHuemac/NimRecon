# entropy_analyzer.nim — Section entropy analysis
# Shannon entropy helps identify packed/encrypted/compressed data blobs.
# High entropy (>7.0) in data sections is a common indicator of obfuscation.

import std/[strformat, math]
import ./[types, utils]

const
  ENTROPY_PACKED_THRESHOLD    = 7.0   # likely packed or encrypted
  ENTROPY_COMPRESSED_THRESHOLD = 6.0  # possibly compressed
  ENTROPY_NORMAL_MAX           = 5.5  # typical for code/data

proc sectionEntropy*(path: string, sec: SectionInfo): float =
  ## Calculate Shannon entropy for a binary section.
  if sec.rawSize == 0: return 0.0

  let maxRead = min(sec.rawSize, 1024 * 1024)  # cap at 1MB for large sections
  let data = readBytes(path, int64(sec.rawOffset), int(maxRead))
  if data.len == 0: return 0.0

  shannonEntropy(data)

proc entropyTag*(entropy: float): string =
  if entropy >= ENTROPY_PACKED_THRESHOLD:
    "high-entropy (packed/encrypted)"
  elif entropy >= ENTROPY_COMPRESSED_THRESHOLD:
    "medium-entropy (possibly compressed)"
  else:
    "normal"

proc entropyFlags*(entropy: float, existingFlags: seq[string]): seq[string] =
  result = existingFlags
  let tag = entropyTag(entropy)
  if "high-entropy" notin result and entropy >= ENTROPY_PACKED_THRESHOLD:
    result.add("high-entropy")
  if "medium-entropy" notin result and entropy >= ENTROPY_COMPRESSED_THRESHOLD and
     entropy < ENTROPY_PACKED_THRESHOLD:
    result.add("medium-entropy")
