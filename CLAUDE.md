# CLAUDE.md

Guidance for Claude Code (and other AI assistants) working in this repository. This file
is the hub for **AI-assisted security analysis (AI-SAST)** of `cborg`; it links to focused
reference docs kept alongside it at the repo root.

## What this project is

`cborg` is a small C++11 **CBOR** (Concise Binary Object Representation, RFC 8949)
encoder/decoder with a fluent API. It originated as an ARM mbed component
(`ARMmbed/cborg`) and is now maintained by Truepic, where it is used in **C2PA**
(content provenance) workflows. It has **zero runtime dependencies** and targets
embedded/microcontroller environments. Current version: `3.0.3` (see `module.json`, a value
inherited from upstream); the fork's own release tags are `v1.0.x` (latest `v1.0.3`), and
consumers pin those tags rather than `module.json`'s `3.0.3`.

## Code map

| Area | Path | Notes |
|------|------|-------|
| Public umbrella header | `cborg/Cbor.h` | Include this to get the API |
| Type system / enums | `cborg/CborBase.h`, `source/CborBase.cpp` | `MajorType_t`, `SimpleType_t` |
| **Decoder API** | `cborg/Cborg.h` | `find`, `at`, `getKey`, `getBytes`, `getString`, … |
| **Decoder impl** | `source/Cborg.cpp` (~1,470 lines) | **Highest-risk file** — parses untrusted bytes |
| **Header parser** | `cborg/CborgHeader.h` | `CborgHeader::decode()` — first code to touch attacker bytes |
| Encoder API | `cborg/Cbore.h` | Fluent builder |
| Encoder impl | `source/Cbore.cpp` | Writes into a caller-provided buffer |
| Tests | `test/test.cpp` | mbed-oriented, printf-based `test1()`..`test10()` |

## Building & testing (important caveats)

- There is **no build system** in this repo: no CMake, no Makefile, no CI. It is meant to
  be dropped into a larger (mbed/yotta) project.
- `test/test.cpp` is written for the mbed environment (`app_start()`,
  `YOTTA_MINAR_VERSION_STRING`) and is **not** guaranteed to compile/run standalone.
- For **analysis** purposes you can compile the sources into a standalone translation unit
  with a small harness — see [SECURITY_REVIEW.md](SECURITY_REVIEW.md) for a suggested
  command and a fuzz-harness sketch. Treat any build line as "for analysis," not the
  project's official build.

## Conventions

- C++11. Header guards `__NAME_H__`. `// clang-format off` is used selectively.
- Classes PascalCase (`Cborg`, `Cbore`, `CborgHeader`); methods camelCase (`getBytes`).
- Every source file carries the Apache-2.0 header — keep it on any new source file.
- Commit messages follow `LEN-XXXX: short description` (Jira ticket references).
- Contributions are Apache-2.0; only submit code you authored (see `README.md`).

## Security analysis (the purpose of these docs)

The point of this kit is to make a security review of `cborg` **fast, accurate, and
repeatable**. The attack surface is **decoding attacker-controlled CBOR bytes**, so
`source/Cborg.cpp` and `cborg/CborgHeader.h` are where to look first.

When asked to do a security review / SAST pass, read these in order:

1. **[SECURITY.md](SECURITY.md)** — security model, assumptions, and how to report issues.
2. **[THREAT_MODEL.md](THREAT_MODEL.md)** — trust boundaries, data flow, ranked threats.
3. **[SECURITY_REVIEW.md](SECURITY_REVIEW.md)** — step-by-step review procedure, a
   CBOR-parser-specific checklist, and how to build/fuzz to validate findings.
4. **[SECURITY_HOTSPOTS.md](SECURITY_HOTSPOTS.md)** — catalog of known risky locations with
   `file:line` anchors and the historical fix log.

**Accuracy discipline (read this).** The decoder has already survived multiple fuzzing
rounds and has real mitigations. Do **not** report a vulnerability you have not reproduced.
A tempting-but-wrong example is "unbounded tag recursion → stack overflow": in fact
`CborgHeader::decode()` does single-level, *non-recursive* tag lookahead (one inline second
header parse, no loop), and container traversal uses an explicit heap `std::list`, not
call-stack recursion. Always confirm with
a minimal CBOR input (ideally a sanitizer/fuzz run) before asserting a finding, and cite a
function name + line range rather than a bare line number (lines drift). When you confirm
something real, add it to `SECURITY_HOTSPOTS.md`.
