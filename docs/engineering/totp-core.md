# Deterministic TOTP core

The shared Rust library generates RFC 6238 codes. Native callers provide
the ASCII Base32 seed as bytes, along with the Unix timestamp and TOTP
parameters. The core uses the supplied time and parameters.

Run the TOTP unit tests from the repository root:

```sh
cargo test --locked -p authenticator-bridge --lib totp
```

## Supported inputs

- HMAC-SHA1, HMAC-SHA256, and HMAC-SHA512.
- 6, 7, or 8 decimal digits.
- Any non-zero period representable by `u32`, in seconds.
- Unix timestamps from zero through `i64::MAX` seconds.
- RFC 4648 Base32 secrets, upper or lower case, with or without canonical
  padding; decoded secrets must contain 1–128 bytes.

Malformed input returns a typed, generic error. Error text does not include the
seed. The parameter record contains no secret, and the secret is passed as a
separate function argument.

## Secret lifetime and limits

Rust wraps the owned encoded buffer before validating the time and parameters.
The decoder writes into a clearing buffer from the start. A failed decode
can write part of the seed before returning an error. The output buffer
clears on drop in that case too. Dynamic truncation reads the HMAC digest
from a fixed-size clearing buffer and returns the 31-bit result. The
SHA-1, SHA-256 and SHA-512 cores used for the inner and outer HMAC states
also clear when dropped. The HMAC implementation's temporary key block
and inner digest, plus caller, FFI, decoder and compiler copies, remain
outside those guarantees. Short keys are accepted for interoperability
with existing authenticator seeds. RFC 6238 recommends a key whose length
matches the HMAC output.

## Interoperability evidence

Unit tests use all six timestamp/code examples from RFC 6238 Appendix B for
each supported algorithm. The vectors establish deterministic algorithm
compatibility; they are not a security audit.
