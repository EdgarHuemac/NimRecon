# NimRecon - Nim-Specific Binary Analyzer & Artifact Extractor
# Defensive security tool for analyzing Nim-compiled binaries
# License: MIT | USE FOR AUTHORIZED ANALYSIS AND RESEARCH ONLY

import std/[os, json, strutils, strformat, tables, times]
import ./[pe_parser, elf_parser, artifact_extractor, pattern_detector,
          entropy_analyzer, yara_generator, reporter, types, utils]

const VERSION = "0.1.0"
const BANNER = """
  _   _ _           ____
 | \ | (_)_ __ ___ |  _ \ ___  ___ ___  _ __
 |  \| | | '_ ` _ \| |_) / _ \/ __/ _ \| '_ \
 | |\  | | | | | | |  _ <  __/ (_| (_) | | | |
 |_| \_|_|_| |_| |_|_| \_\___|\___\___/|_| |_|

 Nim Binary Analyzer v1.0 by EdgarHuemac """  [Defensive Use Only]
 ─────────────────────────────────────────────
"""

proc printHelp() =
  echo BANNER
  echo """USAGE:
  nimrecon --file <binary> [options]

OPTIONS:
  --file <path>      Binary to analyze (PE or ELF)
  --output <path>    Write JSON report to file (default: stdout)
  --yara             Generate YARA rules from findings
  --verbose          Enable verbose output
  --no-color         Disable colored terminal output
  --help             Show this help
  --version          Show version

EXAMPLES:
  nimrecon --file malware.exe --output report.json --yara
  nimrecon --file sample.elf --verbose
  nimrecon --file suspicious.exe --yara --output ./analysis/

NOTE: This tool performs STATIC analysis only by default.
      No code is executed. For research and authorized analysis only.
"""

proc parseArgs(): AnalysisConfig =
  result = AnalysisConfig(
    filePath: "",
    outputPath: "",
    generateYara: false,
    verbose: false,
    useColor: true
  )
  var i = 0
  let args = commandLineParams()
  while i < args.len:
    case args[i]
    of "--file":
      inc i
      if i < args.len: result.filePath = args[i]
    of "--output":
      inc i
      if i < args.len: result.outputPath = args[i]
    of "--yara":
      result.generateYara = true
    of "--verbose":
      result.verbose = true
    of "--no-color":
      result.useColor = false
    of "--help", "-h":
      printHelp()
      quit(0)
    of "--version", "-v":
      echo "NimRecon v" & VERSION
      quit(0)
    else:
      stderr.writeLine("Unknown argument: " & args[i])
    inc i

proc detectFormat(path: string): BinaryFormat =
  ## Detect PE vs ELF by magic bytes
  let f = open(path, fmRead)
  defer: f.close()
  var magic = newString(4)
  discard f.readChars(magic, 0, 4)
  if magic[0] == 'M' and magic[1] == 'Z':
    return bfPE
  elif magic[0] == '\x7f' and magic[1] == 'E' and magic[2] == 'L' and magic[3] == 'F':
    return bfELF
  else:
    return bfUnknown

proc runAnalysis(cfg: AnalysisConfig): AnalysisReport =
  let startTime = epochTime()
  let color = cfg.useColor

  echo BANNER

  logInfo(color, "Target", cfg.filePath)
  logInfo(color, "Size",   formatFileSize(getFileSize(cfg.filePath)))

  # --- Format detection ---
  let fmt = detectFormat(cfg.filePath)
  case fmt
  of bfPE:  logInfo(color, "Format", "PE (Windows)")
  of bfELF: logInfo(color, "Format", "ELF (Linux/macOS)")
  of bfUnknown:
    logWarn(color, "Unknown binary format — analysis may be incomplete")

  result = AnalysisReport(
    tool: "NimRecon",
    version: VERSION,
    filePath: cfg.filePath,
    fileSize: getFileSize(cfg.filePath),
    format: $fmt,
    analysisTime: "",
    metadata: BinaryMetadata(),
    artifacts: @[],
    patterns: @[],
    sections: @[],
    iocs: @[],
    yaraRules: @[]
  )

  # --- Parse binary structure ---
  logStep(color, "Parsing binary structure...")
  case fmt
  of bfPE:
    let pe = parsePE(cfg.filePath)
    result.metadata = pe.metadata
    result.sections = pe.sections
  of bfELF:
    let elf = parseELF(cfg.filePath)
    result.metadata = elf.metadata
    result.sections = elf.sections
  of bfUnknown:
    result.metadata.nimDetected = false

  if not result.metadata.nimDetected:
    logWarn(color, "No Nim runtime signatures found — may not be a Nim binary")
  else:
    logSuccess(color, fmt"Nim binary confirmed (suspected compiler: Nim {result.metadata.nimVersion})")

  # --- Artifact extraction ---
  logStep(color, "Extracting Nim artifacts...")
  result.artifacts = extractArtifacts(cfg.filePath, result.sections, cfg.verbose)
  logInfo(color, "Symbols found", $result.artifacts.filterIt(it.kind == akSymbol).len)
  logInfo(color, "Strings extracted", $result.artifacts.filterIt(it.kind == akString).len)

  # --- Entropy analysis ---
  logStep(color, "Analyzing section entropy...")
  for i, sec in result.sections.mpairs:
    sec.entropy = sectionEntropy(cfg.filePath, sec)
    if cfg.verbose:
      let flag = if sec.entropy > 7.0: " ⚠ HIGH" else: ""
      logInfo(color, fmt"  {sec.name}", fmt"{sec.entropy:.3f}{flag}")

  # --- Pattern detection ---
  logStep(color, "Detecting offensive patterns...")
  result.patterns = detectPatterns(cfg.filePath, result.artifacts, result.sections)
  let highConf = result.patterns.filterIt(it.confidence >= 0.75)
  if highConf.len > 0:
    logWarn(color, fmt"{highConf.len} high-confidence offensive pattern(s) detected")
    for p in highConf:
      logFlag(color, p.name, p.confidence)
  else:
    logSuccess(color, "No high-confidence offensive patterns detected")

  # --- IOC aggregation ---
  result.iocs = aggregateIOCs(result.artifacts, result.patterns)

  # --- YARA generation ---
  if cfg.generateYara:
    logStep(color, "Generating YARA rules...")
    result.yaraRules = generateYaraRules(result)
    logSuccess(color, fmt"{result.yaraRules.len} YARA rule(s) generated")

  result.analysisTime = fmt"{epochTime() - startTime:.2f}s"
  logSuccess(color, fmt"Analysis complete in {result.analysisTime}")

  result

proc main() =
  let cfg = parseArgs()

  if cfg.filePath == "":
    printHelp()
    quit(1)

  if not fileExists(cfg.filePath):
    stderr.writeLine("Error: file not found: " & cfg.filePath)
    quit(1)

  let report = runAnalysis(cfg)
  let jsonReport = reportToJson(report)

  if cfg.outputPath == "":
    echo "\n" & jsonReport.pretty()
  else:
    let outPath = if cfg.outputPath.endsWith(".json"): cfg.outputPath
                  else: cfg.outputPath / extractFilename(cfg.filePath) & "_nimrecon.json"
    writeFile(outPath, jsonReport.pretty())
    echo "\nReport written to: " & outPath

when isMainModule:
  main()
