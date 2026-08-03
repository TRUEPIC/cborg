# Security Hotspots — `cborg`

A living catalog of security-relevant locations in `cborg`, plus the project's historical
fix log. **Line numbers drift** — each entry cites a function and an approximate range;
re-confirm against the current source (and prefer the function name). Status legend:
🟡 needs review · 🟢 mitigated / by-design · 🔴 confirmed issue.

> These entries were seeded from a code read, not a full audit. Treat 🟡 items as leads to
> verify with a reproducer (see [SECURITY_REVIEW.md](SECURITY_REVIEW.md)), **not** as
> confirmed vulnerabilities.

## Decoder — `source/Cborg.cpp`, `cborg/CborgHeader.h`

### 1. 64-bit → 32-bit truncation of length/value/tag — 🟢 by-design, watch semantics
- `cborg/CborgHeader.h`: `value` and `tag` are `uint32_t` fields (decl ~`:229`, `:233`), but
  8-byte (`minorType == 27`) headers are assembled as `uint64_t` and stored into them
  (~`:102-109`, and the post-tag copy ~`:183-190`). `getValue()` / `getTag()` return `uint32_t`.
- Effect: a CBOR length/value/tag above `2^32-1` is silently truncated. Bounded by `maxLength`
  for in-buffer reads, so not an OOB by itself, but can mislead callers that assume full
  64-bit fidelity. Verify no downstream trust decision depends on the high bits.

### 2. Map element-count doubling overflow — 🟡 verify, partially mitigated
- `units` is doubled for maps in every traversal function: `units *= 2` / `units = 2 *
  head.getValue()` at `Cborg.cpp:77`, `:125`, `:239`, `:286`, `:377`, `:430`, `:563`, `:616`,
  `:758`, `:816`, `:964`, `:1276`.
- `Cborg.cpp:758` (`getKey`) uses **signed** `int32_t units = head.getValue() * 2;` → signed
  overflow is UB; the array `at()` path (~`:906`) also uses signed `int32_t units`.
- Mitigation in the unsigned variants: `if (units > maxLength - progress || units <= 0)
  return …` at `:100`, `:261`, `:403`, `:589`, `:1234` catches absurd counts. Note `units <= 0`
  on a `uint32_t` is effectively `== 0` (dead as a negativity check).
- Verify: can a wrapped / under-counted `units` cause early or incorrect termination that
  skips validation? Are the indexed accessors (`at` / `getKey`) protected as well as the
  unsigned variants, given they rely on an `index >= units` precondition and do **not** carry
  the `units > maxLength - progress` guard?

### 3. `getBytes` / `getString` bound `offset + len > maxLength` — 🟡 verify on 32-bit
- `Cborg.cpp` `getBytes` (~`:1108-1133`, check `:1117`), `getString` (~`:1135-1160`, check
  `:1144`), `getString(std::string&)` (~`:1162-1184`, check `:1171`).
- `offset` / `len` are `std::size_t`. On a 64-bit host `offset + len` cannot wrap (inputs are
  ≤ `2^32-1`), so the check is sound. On a **32-bit `size_t`** target (the real embedded case)
  `offset + len` could wrap and pass the check → OOB read. Verify on the target width.

### 4. Indefinite-length scanning / DoS surface — 🟡 verify termination
- Indefinite items set `units = maxOf(units)` (`UINT32_MAX`) and scan to the `0xFF` break
  byte: e.g. `Cborg.cpp:79-82`, `:113-154`. Stall guards `units == maxOf(units) &&
  head.getLength() == 0` at `:126`, `:143`, `:157` (and the analogous lines in each traversal
  function) force a bail when no progress is made.
- No caller-configurable depth/size cap; nesting grows a heap `std::list`. Verify every
  container / string / byte indefinite path advances `progress` or bails, across getCBOR /
  getCBORLength / find / at / getKey.

### 5. Negative-integer conversion — 🟢 minor
- `Cborg.cpp` `getNegative` (~`:1091-1106`): `*integer = -1 - head.getValue();` with
  `head.getValue()` a `uint32_t` up to `2^32-1`. The result is computed unsigned then
  converted to `int32_t` (implementation-defined for large values). Bounded, low impact; note
  for correctness.

### 6. Unsigned value truncation — 🟢 by-design
- `Cborg.cpp` `getUnsigned` (~`:1074-1089`) returns `head.getValue()` (`uint32_t`); a 64-bit
  CBOR unsigned is truncated. Same root cause as #1.

### 7. Pointer arithmetic on `progress` — 🟢 invariant-dependent
- `return Cborg(&cbor[progress], maxLength - progress);` at `Cborg.cpp:502`, `:694`, `:782`,
  `:930` (and `Cborg object(&cbor[progress], …)` at `:1324-1377`). Relies on the loop invariant
  `progress <= maxLength`. Confirm no path advances `progress` past `maxLength` before one of
  these constructs runs.

## Encoder — `source/Cbore.cpp`

### 8. `writeBytes` underflow-dependent bound — 🟡 verify invariant
- `Cbore::writeBytes` (~`:388-399`): guard `length <= (maxLength - currentLength)` at `:390`,
  then `memcpy(&cbor[currentLength], source, length)` at `:392`. Both operands are `std::size_t`
  (`Cbore.h:169-170`); if `currentLength > maxLength` the subtraction wraps to a huge value and the guard passes →
  overflow. Verify `currentLength <= maxLength` always holds.

### 9. `writeFloat` / primitive writers without a bounds check — 🟡 verify
- `Cbore::writeFloat` (~`:401+`) writes 9 bytes via `cbor[currentLength++] = …` with **no
  `maxLength` check** visible. If the output buffer is nearly full this is an OOB write.
  Encoder input is caller-trusted, but a too-small buffer is a plausible mistake. Audit all
  `cbor[currentLength++]` writers for a guard.

## Historical fix log (recurring bug classes)

From `git log` — useful for spotting regressions and recurring patterns:

| Commit | Ticket | Theme |
|--------|--------|-------|
| `2692a1b` | LEN-5794 | Fix out-of-bounds check (bounds) |
| `771346f` | LEN-5680 | 64-bit floats + empty arrays (edge-case sizes) |
| `983c6a5` | LEN-4572 | Parsing zero-length maps (edge-case container sizes) |
| `bb9c965` | LEN-4020 | Timeout fix (resource exhaustion) |
| `3082d6b` | LEN-4004 | Detect when `Cborg` is invalid (input validation) |
| `c3789c2` | LEN-3592 | Fuzz testing round 2 (added `maxLength` to header decode) |
| `624ed26` | LEN-3592 | C2PA fuzz testing fixes |

Recurring classes: **bounds / OOB**, **resource / timeout**, **zero-length & edge-case
container sizes**, **input validation**. Any change touching the traversal loop or
`CborgHeader::decode()` should be checked against all four.
