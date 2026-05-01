# yara_generator.nim — Generate YARA detection rules from NimRecon findings
# Rules target static detection of Nim malware based on extracted artifacts,
# patterns, and section characteristics.

import std/[strutils, strformat, times]
import ./[types, utils]

proc sanitizeRuleName(s: string): string =
  result = ""
  for c in s:
    if c.isAlphaNumeric or c == '_': result.add(c)
    else: result.add('_')
  if result.len > 0 and result[0].isDigit:
    result = "r_" & result

proc escapeYaraStr(s: string): string =
  ## Escape a string for use in YARA string definition
  result = s
    .replace("\\", "\\\\")
    .replace("\"", "\\\"")
    .replace("\n", "\\n")
    .replace("\r", "\\r")
    .replace("\t", "\\t")
  # Strip non-printable bytes
  var clean = ""
  for c in result:
    if ord(c) >= 0x20 and ord(c) < 0x7f:
      clean.add(c)
  clean

proc renderYaraRule(rule: YaraRule): string =
  result = fmt"rule {rule.name}" & " {\n"

  # Meta
  result &= "  meta:\n"
  for (k, v) in rule.meta:
    result &= fmt"    {k} = \"{v}\"\n"

  # Strings
  if rule.strings.len > 0:
    result &= "  strings:\n"
    for (id, modifier, value) in rule.strings:
      if modifier == "hex":
        result &= fmt"    {id} = {value}\n"
      else:
        result &= fmt"    {id} = \"{value}\" {modifier}\n"

  # Condition
  result &= "  condition:\n"
  result &= fmt"    {rule.condition}\n"
  result &= "}\n"

proc generateYaraRules*(report: AnalysisReport): seq[YaraRule] =
  result = @[]
  let ts = now().format("yyyy-MM-dd")
  let baseName = sanitizeRuleName(
    report.filePath.splitPath().tail.replace(".", "_")
  )

  # ── Rule 1: Nim binary fingerprint ────────────────────────────────────────
  if report.metadata.nimDetected:
    var strDefs: seq[(string, string, string)] = @[]
    var condParts: seq[string] = @[]
    var idx = 1

    # Add Nim runtime symbol signatures
    let runtimeSigs = [
      ("NimMain",           "nocase"),
      ("NimMainInner",      "nocase"),
      ("nimGC_",            "nocase"),
      ("raiseException",    "nocase"),
      ("chckRange",         "nocase"),
      ("reraiseException",  "nocase"),
      ("nimZeroMem",        "nocase"),
      ("genericReset",      "nocase"),
    ]
    for (sig, mod) in runtimeSigs:
      let id = fmt"$nim_rt_{idx}"
      strDefs.add((id, mod, escapeYaraStr(sig)))
      condParts.add(id)
      inc idx

    let condition = if condParts.len >= 3:
      fmt"3 of ({condParts.join(\", \")})"
    else:
      condParts.join(" or ")

    result.add(YaraRule(
      name: fmt"NimRecon_{baseName}_nim_runtime",
      meta: @[
        ("description", "Nim runtime symbols detected — possible Nim-compiled binary"),
        ("author",      "NimRecon v" & report.version),
        ("date",        ts),
        ("confidence",  "medium"),
        ("reference",   "https://github.com/nim-lang/Nim"),
        ("tlp",         "WHITE"),
      ],
      strings:   strDefs,
      condition: "uint16(0) == 0x5A4D and " & condition  # PE magic + Nim strings
    ))

  # ── Rule 2: Per-pattern rules ──────────────────────────────────────────────
  for pattern in report.patterns:
    if pattern.confidence < 0.50: continue

    let ruleName = fmt"NimRecon_{baseName}_{sanitizeRuleName($pattern.kind)}"
    var strDefs: seq[(string, string, string)] = @[]
    var condParts: seq[string] = @[]
    var idx = 1

    # Build string definitions from evidence
    for ev in pattern.evidence:
      # Extract the pattern string before ':'
      let parts = ev.split(':')
      if parts.len >= 1:
        let sigStr = parts[0].strip()
        if sigStr.len >= 4 and sigStr.len <= 60:
          let id = fmt"$pat_{idx}"
          strDefs.add((id, "nocase", escapeYaraStr(sigStr)))
          condParts.add(id)
          inc idx
      if idx > 8: break  # cap at 8 strings per rule

    if strDefs.len == 0: continue

    let threshold = max(1, strDefs.len div 2)
    let condStr = if condParts.len > 1:
      fmt"{threshold} of ({condParts.join(\", \")})"
    else:
      condParts[0]

    let fullCond = "uint16(0) == 0x5A4D and " & condStr

    result.add(YaraRule(
      name: ruleName,
      meta: @[
        ("description", pattern.name & " — " & pattern.description[0..min(80, pattern.description.len-1)]),
        ("author",      "NimRecon v" & report.version),
        ("date",        ts),
        ("severity",    pattern.severity),
        ("confidence",  fmt"{pattern.confidence * 100:.0f}%"),
        ("tlp",         "WHITE"),
      ],
      strings:   strDefs,
      condition: fullCond
    ))

  # ── Rule 3: High-entropy section rule ─────────────────────────────────────
  let highEntropySections = report.sections.filterIt(it.entropy > 7.0)
  if highEntropySections.len > 0:
    result.add(YaraRule(
      name: fmt"NimRecon_{baseName}_high_entropy",
      meta: @[
        ("description", fmt"{highEntropySections.len} high-entropy section(s) detected — possible packed/encrypted payload"),
        ("author",      "NimRecon v" & report.version),
        ("date",        ts),
        ("severity",    "medium"),
        ("confidence",  "60%"),
        ("tlp",         "WHITE"),
        ("note",        "Combine with other rules; standalone entropy rules have high FP rate"),
      ],
      strings:   @[],
      condition: "uint16(0) == 0x5A4D"  # Minimal; entropy can't be expressed in YARA strings
    ))

proc renderAllRules*(rules: seq[YaraRule]): string =
  ## Render all YARA rules to a single string for file output
  result = "// Generated by NimRecon — defensive use only\n"
  result &= "// Review and tune before production deployment\n\n"
  for rule in rules:
    result &= renderYaraRule(rule) & "\n"
