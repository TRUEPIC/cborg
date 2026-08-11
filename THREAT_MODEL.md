# Threat Model — `cborg`

Scope: the `cborg` CBOR encoder/decoder library. This document describes what we are
protecting, where untrusted data crosses into the code, and the ranked categories of
things that can go wrong. It is intentionally conceptual; concrete line-level findings
live in [SECURITY_HOTSPOTS.md](SECURITY_HOTSPOTS.md).

## Assets

- **Memory safety / availability of the host process** that links `cborg`. An OOB read,
  OOB write, or unbounded loop in the decoder is a vulnerability in every consumer.
- **Correctness of decoded data.** In C2PA workflows, downstream code makes trust
  decisions based on values `cborg` extracts; silent truncation or misparsing can become a
  semantic security issue upstream.

## Trust boundary & data flow

The decoder is the boundary. Untrusted bytes flow through it like this:

```
   UNTRUSTED                          |  cborg
   ---------                          |  -----
   attacker-controlled CBOR bytes ----+--> CborgHeader::decode()        cborg/CborgHeader.h
   (const uint8_t* ptr, maxLength)    |      parse major/minor type;
                                      |      read 1/2/4/8-byte len/value
                                      |                |
                                      |                v
                                      |    Cborg traversal              source/Cborg.cpp
                                      |    getCBOR / find / at / getKey
                                      |    (unit counting + heap std::list)
                                      |                |
                                      |                v
                                      |    value extraction
                                      |    getBytes / getString / getUnsigned / getNegative
                                      |                |
   host application  <---------------+----------------+   (pointers/lengths into the buffer)
```

The **encoder** (`Cbore`, `source/Cbore.cpp`) sits on the other side: the application
supplies the data, but the output buffer is fixed-size, so the boundary there is "never
write past `maxLength`."

## Attacker model

The attacker can supply an **arbitrary byte sequence of bounded length** to the decoder and
call any decode/navigation method on it. They cannot change the API contract or the buffer
length passed by the host. They control structure, declared sizes, nesting, tags, and
content.

## Threat categories (ranked)

1. **Memory safety / out-of-bounds reads.** Every read must be gated by `maxLength`. Risk
   concentrates in header parsing and in `getBytes`/`getString`, where a declared length is
   added to an offset before indexing the buffer.
2. **Integer overflow & truncation.** Map element counts are doubled (`units *= 2`); 8-byte
   CBOR lengths/values/tags are stored in 32-bit fields; `offset + len` is computed in
   `size_t`. Overflow/truncation can defeat a bounds check or under-count elements. 32-bit
   targets are the worst case.
3. **Resource exhaustion / DoS.** Indefinite-length items set the unit counter to
   `maxOf(units)` (i.e. `UINT32_MAX` for the `uint32_t` counter) and scan to a break byte;
   deep nesting grows a heap `std::list`. There is no
   caller-set depth/size cap, so pathological inputs are bounded only by `maxLength` and
   internal stall detection.
4. **Logic / semantic confusion.** Type confusion if a value is extracted without checking
   its major type; truncated 64-bit tags/values silently changing meaning; negative-integer
   conversion (`-1 - value`).
5. **Encoder output-buffer overflow.** Lower exposure (input is caller-trusted), but a
   too-small output buffer combined with a missing or underflowing bounds check is a real
   write primitive.

## Out of scope

- Cryptographic verification (COSE / C2PA signing) — handled outside this library.
- How the embedding application uses decoded values after extraction.
- Build / supply-chain of the consuming project (`cborg` has no runtime deps of its own).
