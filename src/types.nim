# types.nim — Shared data types for NimRecon

type
  BinaryFormat* = enum
    bfUnknown = "Unknown"
    bfPE      = "PE"
    bfELF     = "ELF"

  ArtifactKind* = enum
    akSymbol  = "symbol"
    akString  = "string"
    akRuntime = "runtime"
    akFFI     = "ffi"

  PatternKind* = enum
    pkSyscall         = "direct_syscall"
    pkProcessInject   = "process_injection"
    pkReflectiveLoad  = "reflective_load"
    pkC2Template      = "c2_template"
    pkMemProtect      = "memory_protection"
    pkAntiDebug       = "anti_debug"
    pkCredAccess      = "credential_access"
    pkShellcode       = "shellcode_pattern"

  SectionInfo* = object
    name*:       string
    virtualAddr*: uint64
    rawOffset*:  uint64
    rawSize*:    uint64
    entropy*:    float
    flags*:      seq[string]   # e.g. "RWX", "executable", "high-entropy"
    suspicious*: bool

  BinaryMetadata* = object
    nimDetected*:    bool
    nimVersion*:     string     # e.g. "2.0.x" (heuristic)
    architecture*:   string     # "x86", "x64", "ARM64"
    compiler*:       string     # "MingW", "MSVC", "GCC", "Clang"
    gcType*:         string     # "refc", "orc", "arc", "boehm", "none"
    exceptionModel*: string     # "setjmp", "cpp", "goto"
    linkType*:       string     # "static", "dynamic"
    stripped*:       bool
    timestamp*:      string
    entryPoint*:     uint64
    importedLibs*:   seq[string]
    importedFuncs*:  seq[string]

  Artifact* = object
    kind*:        ArtifactKind
    name*:        string
    rawValue*:    string
    demangled*:   string
    module*:      string        # Nim module it belongs to (if recoverable)
    offset*:      uint64
    confidence*:  float         # 0.0–1.0

  DetectedPattern* = object
    kind*:        PatternKind
    name*:        string
    description*: string
    evidence*:    seq[string]   # artifact names / offsets that triggered this
    confidence*:  float
    severity*:    string        # "low", "medium", "high", "critical"

  IOC* = object
    iocType*:  string           # "import", "string", "symbol", "hash"
    value*:    string
    source*:   string           # which artifact/pattern produced it
    tags*:     seq[string]

  YaraRule* = object
    name*:     string
    meta*:     seq[(string, string)]
    strings*:  seq[(string, string, string)]  # (id, modifier, value)
    condition*: string

  AnalysisConfig* = object
    filePath*:      string
    outputPath*:    string
    generateYara*:  bool
    verbose*:       bool
    useColor*:      bool

  AnalysisReport* = object
    tool*:          string
    version*:       string
    filePath*:      string
    fileSize*:      int64
    format*:        string
    analysisTime*:  string
    metadata*:      BinaryMetadata
    artifacts*:     seq[Artifact]
    patterns*:      seq[DetectedPattern]
    sections*:      seq[SectionInfo]
    iocs*:          seq[IOC]
    yaraRules*:     seq[YaraRule]

  PEParseResult* = object
    metadata*: BinaryMetadata
    sections*: seq[SectionInfo]

  ELFParseResult* = object
    metadata*: BinaryMetadata
    sections*: seq[SectionInfo]
