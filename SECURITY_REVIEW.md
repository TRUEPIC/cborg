# Security Review Playbook — `cborg`

How to run a focused security / SAST pass on `cborg`. Pair this with
[THREAT_MODEL.md](THREAT_MODEL.md) (what to worry about) and
[SECURITY_HOTSPOTS.md](SECURITY_HOTSPOTS.md) (where the known risks are).

## Procedure

1. **Orient.** Read `THREAT_MODEL.md`. The attack surface is the decoder; start there, not
   in the encoder or type system.
2. **Walk the highest-risk code first**, in this order:
   - `cborg/CborgHeader.h` — `CborgHeader::decode()` (every byte read starts here).
   - `source/Cborg.cpp` — the traversal functions (`getCBOR`, `getCBORLength`, `find`×2,
     `at`, `getKey`) and the value extractors (`getBytes`, `getString`, `getUnsigned`,
     `getNegative`).
   - `source/Cbore.cpp` — encoder buffer writes (`writeBytes`, `writeFloat`, …).
3. **Apply the checklist below**, item by item, against those functions.
4. **For each suspected issue, build a reproducer** (minimal CBOR hex) and confirm under a
   sanitizer before calling it a finding (see "Validating findings").
5. **Record real findings in `SECURITY_HOTSPOTS.md`** with a function name + line range,
   severity, the reproducer, and a suggested fix.

## CBOR-parser security checklist

For each item: *where to look* → *what "good" looks like*.

- **Bounds on every read.** `CborgHeader::decode()` and every `head.decode(&cbor[progress],
  maxLength - progress)` call site → the length passed is the *remaining* length, and
  `decode()` checks `maxLength` before reading each extra byte (it guards `maxLength < 2/3/5/9`).
- **`offset + len` before buffer indexing.** `getBytes`/`getString` → the addition is done
  in a width that cannot wrap for the inputs, *and* compared against `maxLength` before
  forming `&cbor[offset]`. On 32-bit `size_t`, confirm `offset + len` cannot wrap (`len` can
  be up to `2^32-1`).
- **Element-count arithmetic.** Map traversal doubles counts (`units *= 2`, `units = 2 *
  head.getValue()`) → check for `uint32_t` wrap and, at `Cborg.cpp:758`, **signed** `int32_t`
  overflow. Confirm a wrapped count cannot bypass the loop bound.
- **Stall / progress guards.** Every traversal loop → has the
  `units == maxOf(units) && head.getLength() == 0` stall check *and*, for the unsigned
  variants, the `units > maxLength - progress || units <= 0` guard. Note `units <= 0` on a
  `uint32_t` is effectively `== 0`; verify the indexed accessors (`at`, `getKey`) are equally
  protected even though they use a different `index >= units` precondition.
- **Indefinite-length handling.** `simple == TypeIndefinite` branches → the scan for the
  `0xFF` break byte always terminates at `maxLength`; no path loops without advancing
  `progress`.
- **Truncation.** `CborgHeader` stores `value`/`tag` in `uint32_t` → trace whether a 64-bit
  CBOR length/value/tag exceeding `2^32-1` can cause a too-small cursor or a semantic
  mismatch downstream.
- **Type checks before extraction.** `getUnsigned`/`getNegative`/`getBytes`/`getString` →
  each verifies `head.getMajorType()` before using the value; callers cannot read a string as
  an int, etc.
- **Tag handling.** `CborgHeader::decode()` tags → single-level *iterative* lookahead (not
  recursion); confirm no assumption that the post-tag item exists without a `maxLength` check.
- **Encoder buffer safety.** `Cbore::writeBytes` guards with `length <= (maxLength -
  currentLength)` → confirm the `maxLength - currentLength` subtraction cannot underflow (the
  `currentLength <= maxLength` invariant holds). Check primitives like `writeFloat` that write
  bytes via `cbor[currentLength++]` for any *missing* bounds check.
- **Returned-pointer lifetime.** `getBytes`/`getString` and `find`/`at` return pointers /
  `Cborg` objects that alias the caller's buffer → they are only valid while the buffer lives;
  confirm the library introduces no use-after-free of its own.

## Validating findings

There is no project build system, so compile a standalone translation unit for analysis.
**Verify this command in the working tree before relying on it** (include paths may need
adjustment):

```bash
# From repo root. Compile the library + a harness with sanitizers.
clang++ -std=c++11 -I . -g -O1 \
  -fsanitize=address,undefined -fno-omit-frame-pointer \
  source/Cborg.cpp source/Cbore.cpp source/CborBase.cpp \
  harness.cpp -o cborg_harness
```

> Validated: the sources compile, link, and run cleanly under C++11 with both `clang++`
> and `g++`. For the **sanitized** build, `g++` worked out of the box; `clang++` may fail
> at link with a missing `libclang_rt.asan-*` archive if its compiler-rt sanitizer runtime
> isn't installed — use `g++` (its ASan/UBSan runtime is bundled) or install the runtime.

A minimal fuzz harness (for libFuzzer, add `-fsanitize=fuzzer` and omit `main`):

```cpp
#include <cstdint>
#include <cstddef>
#include "cborg/Cbor.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    Cborg dec(data, size);
    const uint8_t* p; uint32_t len;
    dec.getCBOR(&p, &len);            // full structural walk
    dec.find("x");                    // map lookup path
    dec.at(0);                        // array index path
    const char* s; uint32_t slen;
    dec.getString(&s, &slen);         // value extraction path
    return 0;
}
```

Also useful: `clang-tidy`, `cppcheck --enable=all`, and `clang --analyze` over the source
files. Cross-check any analyzer hit against the checklist above before reporting it.

## Reporting format

For each finding: **title**, **severity** (with reasoning), **location** (function + line
range), **trigger** (minimal CBOR hex), **impact**, **suggested fix**. Add confirmed
findings to `SECURITY_HOTSPOTS.md` so the next reviewer inherits them.
