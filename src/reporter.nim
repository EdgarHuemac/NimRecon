# reporter.nim — Serialize AnalysisReport to structured JSON

import std/[json, strutils]
import ./[types, yara_generator]

proc sectionToJson(s: SectionInfo): JsonNode =
  %* {
    "name":        s.name,
    "virtual_addr": toHex(s.virtualAddr.int64, 16),
    "raw_offset":   toHex(s.rawOffset.int64, 16),
    "raw_size":     s.rawSize,
    "entropy":      s.entropy,
    "flags":        s.flags,
    "suspicious":   s.suspicious
  }

proc artifactToJson(a: Artifact): JsonNode =
  %* {
    "kind":       $a.kind,
    "name":       a.name,
    "raw_value":  a.rawValue,
    "demangled":  a.demangled,
    "module":     a.module,
    "offset":     toHex(a.offset.int64, 16),
    "confidence": a.confidence
  }

proc patternToJson(p: DetectedPattern): JsonNode =
  %* {
    "kind":        $p.kind,
    "name":        p.name,
    "description": p.description,
    "confidence":  p.confidence,
    "severity":    p.severity,
    "evidence":    p.evidence
  }

proc iocToJson(ioc: IOC): JsonNode =
  %* {
    "type":   ioc.iocType,
    "value":  ioc.value,
    "source": ioc.source,
    "tags":   ioc.tags
  }

proc yaraToJson(rule: YaraRule): JsonNode =
  var meta = newJObject()
  for (k, v) in rule.meta: meta[k] = %v
  var strings = newJArray()
  for (id, mod, value) in rule.strings:
    strings.add(%* {"id": id, "modifier": mod, "value": value})
  %* {
    "name":      rule.name,
    "meta":      meta,
    "strings":   strings,
    "condition": rule.condition,
    "rendered":  renderYaraRule(rule)
  }

proc reportToJson*(report: AnalysisReport): JsonNode =
  var secs   = newJArray()
  var arts   = newJArray()
  var pats   = newJArray()
  var iocs   = newJArray()
  var yaras  = newJArray()

  for s in report.sections:  secs.add(sectionToJson(s))
  for a in report.artifacts: arts.add(artifactToJson(a))
  for p in report.patterns:  pats.add(patternToJson(p))
  for i in report.iocs:      iocs.add(iocToJson(i))
  for y in report.yaraRules: yaras.add(yaraToJson(y))

  %* {
    "tool":    report.tool,
    "version": report.version,
    "analysis": {
      "file":          report.filePath,
      "size_bytes":    report.fileSize,
      "format":        report.format,
      "duration":      report.analysisTime,
    },
    "metadata": {
      "nim_detected":    report.metadata.nimDetected,
      "nim_version":     report.metadata.nimVersion,
      "architecture":    report.metadata.architecture,
      "compiler":        report.metadata.compiler,
      "gc_type":         report.metadata.gcType,
      "exception_model": report.metadata.exceptionModel,
      "link_type":       report.metadata.linkType,
      "stripped":        report.metadata.stripped,
      "timestamp":       report.metadata.timestamp,
      "entry_point":     toHex(report.metadata.entryPoint.int64, 16),
      "imported_libs":   report.metadata.importedLibs,
      "imported_funcs":  report.metadata.importedFuncs
    },
    "sections":  secs,
    "artifacts": arts,
    "patterns":  pats,
    "iocs":      iocs,
    "yara_rules": yaras,
    "summary": {
      "total_artifacts": report.artifacts.len,
      "total_patterns":  report.patterns.len,
      "total_iocs":      report.iocs.len,
      "total_yara":      report.yaraRules.len,
      "high_confidence_patterns": report.patterns.filterIt(it.confidence >= 0.75).len,
      "suspicious_sections": report.sections.filterIt(it.suspicious).len
    }
  }
