# ADR 0005: portable encrypted vault export

- Status: revised proposal pending cryptographic and platform review
- Date: 2026-11-19
- Depends on: [ADR 0003: local vault key hierarchy and portable recovery](0003-local-vault-key-hierarchy.md), [ADR 0004: recovery factor and portable vault journey](0004-recovery-factor-and-portable-vault-journey.md)

## Context

The accepted recovery journey requires a user-managed export that can move a
whole project-aware vault between supported platforms without a Sotto account
or service. Local device keys cannot provide that portability. The export
format must also remain implementable by future desktop and CLI clients.

The retired `SOT1` interoperability spike used a caller-supplied key and
nonce with synthetic data. Its implementation and fixtures live in Rust
test builds. [Snapshot interoperability findings](../engineering/cross-platform-encrypted-snapshot.md)

## Proposed direction

- Represent the generated 256-bit recovery secret as a 24-word English BIP-39
  mnemonic. Use the mnemonic's encoded entropy bytes as the secret input and
  the mnemonic checksum to detect transcription errors. Require full
  lowercase words and warn users to enter the phrase only in Sotto
  Authenticator and never in a cryptocurrency wallet.
- Generate a fresh 256-bit data encryption key for each export. Derive a
  separate wrapping key using HKDF-SHA-256. Extract uses the fresh random salt
  and the generated recovery entropy. Expand uses a context assigned to
  wrapping. Reserve a distinct context for each key purpose.
- Wrap the data key with AES-256-GCM and authenticate the header and salt.
  Encrypt the complete vault with AES-256-GCM under the data key and
  authenticate the header, salt and complete wrapping record, including its
  nonce and tag. Use independently generated 96-bit nonces and full tags
  for both operations.
- Select a complete cryptographic suite by the envelope version and suite
  pair. Reject unknown pairs without fallback. Generate the recovery entropy,
  salt, data key and nonces internally using the operating system's secure
  random source. Restrict fixed inputs to synthetic fixtures.
- Use strict UTF-8 JSON with duplicate member rejection and schema validation.
  Allow only space, tab, line feed and carriage return as JSON whitespace.
  Reject a leading byte order mark. Compare member names after decoding
  escapes and reject unpaired UTF-16 surrogates in escaped strings.
  Numeric fields must use the decimal token `0` or a nonzero ASCII digit
  followed by zero or more ASCII digits, within each field's schema range.
  Reject signs (including `-0`), fractions and exponents.
  Version the payload schema independently of the envelope. Keep all vault
  records and metadata encrypted. Leave the envelope unpadded for the first
  format, which exposes the format identifier and encoded vault size.
- Check the file size and public header before prompting for the phrase.
  Prompt users to check the phrase when its syntax or checksum fails. Use one
  open failure result if the wrapping record fails authentication, which can
  happen with a different phrase or a changed record. If the wrapping record
  verifies but the payload fails authentication, give a distinct result that
  lets the client tell the user the file may be damaged or incomplete.
  Authenticate and validate the entire export before preview or replacement.
- Include a vault identifier, export counter and issue date in the encrypted
  payload. Show the date and counter at preview. Require explicit confirmation
  before replacing a vault and warn if the counter is at or below the
  highest previously observed counter for that vault. Store the replacement
  and counter together. Show whether the destination is empty, contains the
  same vault, or contains a different vault. Before replacing a different
  vault, require explicit acknowledgement that its local entries will be
  replaced. Require both acknowledgements when the incoming counter also
  triggers a rollback warning. A fresh device has no local history for
  comparison, and disconnected devices can produce divergent export histories.
- Keep core secret buffers under Rust ownership with clearing on drop. Limit
  what crosses the native bridge to the inputs and preview fields each screen
  needs. Treat clearing in native UI, library and operating system copies as
  best effort.

The byte layout, payload schema, parser bounds and client integration remain
subject to review before the format is final.

### Proposed key usage and retry policy

Allow one AES-GCM encryption with the derived wrapping key and one with the
fresh data key per sealing attempt. Generate the salt, data key and both
nonces together for each attempt. Treat these inputs as single-use as soon
as sealing begins. If randomness fails, abort the attempt. If sealing fails
or is interrupted, start over with fresh inputs and a new reservation.

Retrying a write of a complete, unchanged sealed envelope copies the same
bytes and keeps its original counter. Any change to its records, encrypted
metadata or recovery material requires a fresh sealing attempt. Report a
partial write as a failed save.

The export counter tracks local history and can diverge between offline
devices. Key and nonce uniqueness relies on the random source and key
derivation. Review the collision assumptions across devices sharing a
recovery phrase and the acceptable number of attempts over its lifetime.
AES-GCM requires nonce uniqueness per key. [RFC 5116, section 5.1.1](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1.1) · [NIST SP 800-38D, section 8](https://csrc.nist.gov/pubs/sp/800/38/d/final)

## Consequences

The format remains independent of Apple Keychain and Android Keystore and
requires no hosted service. Separating the wrapping and data keys separates
the two encryption operations. Binding the wrapping record to the payload
makes a substituted wrapper fail authentication, even if it unwraps to the
same data key. Recovery rotation therefore produces a fresh export with new
random inputs. Existing files still require their original recovery phrase.

The envelope has one wrapping record. Supporting additional recovery factors
would require a separate format decision. HKDF assumes the recovery material
was generated with high entropy.
A future human-chosen passphrase would require its own password KDF decision.

## Decisions requested

The [review evidence](../engineering/portable-vault-format-review.md) records
the synthetic results and the questions that still need a decision.

Independent cryptographic and platform reviewers should assess:

1. The authenticated fields and the key and nonce lifecycle for both
   encryption operations, including after a failed export.
2. The payload schema, parser bounds and failure behaviour on supported clients.
3. The local counter lifecycle across restore, concurrent exports, and
   divergent export histories.
4. Recovery phrase display and entry, memory ownership across the native
   bridge and exclusion of deterministic inputs from release builds.

Do not implement this candidate as production export or accept real
credentials until the review is resolved, the normative format is published,
and cross-implementation vectors pass.

## References

- [BIP-39: Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) describes the computer-generated entropy encoding and mnemonic checksum used here. The decoded entropy feeds HKDF directly.
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) defines HMAC-based extract-and-expand key derivation and its context input.
- [RFC 5116: Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116.html) defines the AEAD interface and nonce uniqueness requirement.
