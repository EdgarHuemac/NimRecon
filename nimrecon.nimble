# Package
version     = "0.1.0"
author      = "NimRecon Contributors"
description = "Nim-Specific Binary Analyzer & Artifact Extractor (Defensive)"
license     = "MIT"
srcDir      = "src"
bin         = @["nimrecon"]
binDir      = "build"

# Dependencies
requires "nim >= 2.0.0"

# Build tasks
task release, "Build optimized release binary":
  exec "nim c -d:release -d:strip --opt:speed -o:build/nimrecon src/nimrecon/main.nim"

task debug_build, "Build debug binary with symbols":
  exec "nim c -d:debug -o:build/nimrecon_dbg src/nimrecon/main.nim"

task test, "Run test suite":
  exec "nim c -r tests/test_pe_parser.nim"
  exec "nim c -r tests/test_elf_parser.nim"
  exec "nim c -r tests/test_pattern_detector.nim"
  exec "nim c -r tests/test_artifact_extractor.nim"

task docs, "Generate documentation":
  exec "nim doc --project --index:on --outdir:docs src/nimrecon/main.nim"
