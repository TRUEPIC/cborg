# Security Policy

`cborg` is a CBOR (RFC 8949) encoder/decoder. Its security-critical job is **safely
decoding untrusted, possibly malicious byte streams**. This document states the security
model and how to report issues. For the deeper engineering material see
[THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY_REVIEW.md](SECURITY_REVIEW.md), and
[SECURITY_HOTSPOTS.md](SECURITY_HOTSPOTS.md).

## Security model & assumptions

- **The decoder input is untrusted.** `Cborg` operates on a `(const uint8_t* buffer,
  size_t maxLength)` pair that is assumed to be fully attacker-controlled. All decoding
  must stay within `[buffer, buffer + maxLength)` for any input, including malformed and
  adversarial CBOR.
- **The encoder input is caller-controlled, but the output buffer is a boundary.** `Cbore`
  writes into a caller-provided fixed buffer; writing past `maxLength` is a memory-safety
  bug regardless of input trust.
- **No cryptography lives here.** `cborg` does not verify signatures or hashes. In C2PA
  use, COSE signing/verification happens *outside* this library; a valid signature does not
  imply the bytes handed to `cborg` are well-formed, so the decoder must remain robust on
  its own.
- **Embedded targets matter.** This library targets microcontrollers, where `size_t` is
  frequently **32-bit**. Width-dependent arithmetic (e.g. `offset + len`) can behave
  differently than on a 64-bit host; analysis should consider both.
- **No caller-configurable limits today.** There is no public knob for maximum nesting
  depth or maximum element count; robustness relies on internal bounds/stall checks plus
  the `maxLength` ceiling.

## Supported versions

| Version | Status |
|---------|--------|
| `module.json` says 3.0.3 (inherited from upstream); the fork's release tags are `v1.0.x`, latest `v1.0.3` | Maintained |
| Upstream `ARMmbed/cborg` | Original project; this repository is a Truepic fork |

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** rather than opening a public issue:

- Preferred: open a **GitHub private vulnerability report / Security Advisory** on the
  `truepic/cborg` repository (the repo "Security" tab → "Report a vulnerability").
<!-- TODO: confirm with maintainers the canonical private security contact (e.g. a
security@truepic.com address) and list it here. Do not invent one. -->

When reporting, include a minimal CBOR input (hex) that triggers the issue, the affected
function, and ideally a sanitizer (ASan/UBSan) trace. See
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) for how to produce a reproducer.
