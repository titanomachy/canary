import std/[os, strutils]

proc buildGitHash(): string {.compileTime.} =
  # Only inspect Canary's checkout, even when building inside another repo.
  let gitDir = currentSourcePath().parentDir.parentDir / ".git"
  let (output, code) = gorgeEx(
    "git --git-dir=" & quoteShell(gitDir) & " rev-parse --short HEAD"
  )
  let hash = output.strip()
  if code == 0 and hash.len > 0 and hash.allCharsInSet(HexDigits):
    return hash
  return "unknown"

const
  ## CLI version. Keep this in sync with the literal in canary.nimble; Nimble
  ## metadata readers require the manifest assignment to be a string literal.
  CanaryVersion* = "0.1.6"
  CanaryGitHash* = buildGitHash()
  CanaryUserAgent* = "Canary (Nim) - " & CanaryVersion & " - " & CanaryGitHash

  ## Stable CLI exit-code contract.
  ExitUp* = 0
  ExitDown* = 1
  ExitConfigError* = 2
  ExitInternalError* = 3
