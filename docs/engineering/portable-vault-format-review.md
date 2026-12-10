# Portable vault format review evidence

The candidate export would let users move a project-aware vault between
devices using a file and a recovery phrase. The evidence below comes from
synthetic fixtures. The export format is provisional pending independent
cryptographic and platform review. [ADR 0005](../decisions/0005-portable-encrypted-vault-export.md)

## Evidence available

- **JSON acceptance.** The shared [payload cases](../../crates/authenticator-bridge/src/portable_vault/fixtures/payload-json-cases.json)
  record the expected handling of numeric tokens, whitespace, escaped
  duplicate names and surrogate escapes. The Rust check seals each JSON
  input before opening and validating it. The Node.js envelope check treats
  the decrypted payload as bytes.

- **Interoperability.** A standalone Node.js writer and Python reader agreed
  on all 53 synthetic cases. These included empty and populated vaults, size
  limits, malformed authenticated JSON and an alternate wrapping record for
  the same data key. The public Rust suite reproduces one empty and one
  populated envelope byte for byte and tests rejection of the alternate
  wrapper. The populated fixture uses the same ID across record types and
  includes an escaped label with a multibyte character.
  [Envelope and payload tests](../../crates/authenticator-bridge/src/portable_vault/tests.rs)
- **Bounded restore reads.** The Rust preview accepts a valid envelope at the
  provisional limit. It stops after the first byte over the limit and
  rejects read failures even after receiving a valid envelope prefix.
  The reader grows the buffer as bytes arrive, with capacity requests
  capped at the provisional envelope limit. The EOF probe uses a stack
  buffer, and an interrupted read is retried.
  It decrypts the payload within the owned read buffer and clears that
  buffer on drop. The host test verifies allocation reuse. Peak memory
  on mobile devices still needs measurement.
  [Restore reader tests](../../crates/authenticator-bridge/src/portable_vault/tests.rs)
- **Export buffer ownership.** The writer checks the JSON size before
  allocating the envelope. It serialises the payload into that buffer and
  encrypts it there. The buffer clears on failure and becomes the returned
  file bytes on success. The host test verifies that sealing reuses the
  allocation and reproduces the public fixture.
  [Envelope and payload tests](../../crates/authenticator-bridge/src/portable_vault/tests.rs)
- **Record-heavy size boundary.** The host test exports and restores a vault
  with 8 projects, 128 instances and 8,192 entries. Labels bring the encoded
  JSON to exactly 1 MiB. Confirmation restores the complete record tree and
  counter. Adding one byte to a label triggers the export size limit before
  the writer requests randomness. Mobile peak memory still needs measurement.
  [Envelope and payload tests](../../crates/authenticator-bridge/src/portable_vault/tests.rs)
- **Recovery and failed exports.** Rust matches a public BIP-39 fixture
  and reopens an export using a re-entered phrase. Phrase generation reports
  unavailable randomness and returns no words when an injected entropy read
  fails, even after writing some or all of the requested bytes. The host
  SQLite fixture injects a partial failure at each of the four export
  random reads. Each fails the export and keeps the reservation, and the
  next successful export opens with a new counter.
  [Phrase tests](../../crates/authenticator-bridge/src/portable_vault/recovery_phrase.rs) · [Durability tests](../../crates/authenticator-bridge/src/portable_vault/durability.rs)
- **Recovery phrase input.** The prototype rejects inputs over 512 bytes
  before scanning them. This includes whitespace and leaves room for every
  generated 24-word English phrase. Native input controls and paste
  behaviour still need review.
  [Phrase tests](../../crates/authenticator-bridge/src/portable_vault/recovery_phrase.rs)
- **Recovery entropy lifetime.** The preview completes the bounded read
  and framing checks before deriving entropy. It drops its parsed mnemonic
  before decryption and clears the owned entropy before decoding records.
  The caller still owns the original phrase input.
  [Restore implementation](../../crates/authenticator-bridge/src/portable_vault/restore.rs)
- **Cipher key material.** In test builds, the AES-GCM `zeroize` feature
  enables clearing for the AES round keys and the retained GHASH state.
  The Rust test requires `ZeroizeOnDrop` on the complete cipher. That
  checks the library contract at compile time. Compiler copies and
  registers remain outside this check.
  [AES-GCM feature](https://docs.rs/crate/aes-gcm/0.11.1/features#zeroize) ·
  [POLYVAL drop implementation](https://docs.rs/polyval/0.7.3/src/polyval/lib.rs.html) ·
  [Rust tests](../../crates/authenticator-bridge/src/portable_vault/tests.rs)
- **Wrapping key derivation.** The extracted key clears after expansion and
  the wrapping key clears before payload encryption or decryption. The
  SHA-256 core state used by HMAC clears on drop through the same dependency
  feature as release builds. Temporary HMAC key blocks and other library
  copies still need review.
  [Key derivation](../../crates/authenticator-bridge/src/portable_vault.rs)
- **Recovery rotation.** A host test seals a second export with a different
  phrase. Each file opens with its own phrase. After restoring the newer
  export, the older file still requires rollback acknowledgement and
  restoring it preserves the highest counter.
  [Restore tests](../../crates/authenticator-bridge/src/portable_vault/tests.rs)
- **Save retry.** A host test stages an export beside its destination. A
  partial write leaves the previous file intact. Retrying the same sealed
  bytes after reopening the counter store preserves the original counter.
  Mobile file providers and power-loss behaviour still need evidence.
  [Durability tests](../../crates/authenticator-bridge/src/portable_vault/durability.rs)
- **Restore consistency.** The host fixture preserves the highest observed
  counter after a deliberate rollback, rejects stale previews and recovers
  the previous vault and counter after an uncommitted writer exits.
  A fresh database also accepts a saved synthetic export and retains the
  restored records and counter after confirmation and reopening.
  That test saves the 8,192-entry vault as a file at the provisional envelope
  limit. Before confirmation, the destination still has no active vault or
  counter.
  The SQLite fixture also distinguishes an empty destination from a
  different active vault. A regular confirmation leaves the different
  vault and counter history intact. Replacing it with an older or equal
  export requires acknowledgement of both replacement and rollback.
  Invalid file imports into a populated database preserve its existing
  records, counter and revision after reopening.
  The host fixture finishes file reads and authentication before taking a
  database snapshot for the preview. It sees counter updates committed
  during the read and checks the snapshot again at confirmation.
  It drops the old vault's decoded records before returning the preview.
  While awaiting confirmation it retains the incoming record tree and
  the metadata needed to check the write.
  After the user confirms, the fixture seals the replacement before taking
  the write lock. A counter change after sealing still invalidates it.
  Counter lookups read only the active vault's history for reservations
  and the active and incoming histories for restore previews. The fixture
  preserves unrelated counters on disk.
  Export reservation decodes the selected vault before taking the write lock.
  The fixture reuses the SQLite read buffer when loading the active vault
  or opening an export snapshot. If the stored envelope fails authentication,
  both reads fail and the export counter stays at its previous value after
  reopening the database.
  The fixture rechecks the store and vault revision under the lock and uses
  the latest counter. If a replacement changed the revision, a new
  reservation must select the active vault again.
  [Durability tests](../../crates/authenticator-bridge/src/portable_vault/durability.rs)
- **Restore preview errors.** The Rust preview groups invalid size,
  malformed framing and invalid authenticated records as an invalid file.
  It distinguishes an unsupported version or suite, a file read error
  and an invalid phrase. Wrapping authentication failure covers both an
  unrelated phrase and a changed wrapping record. Payload authentication
  failure has its own result after the wrapping record verifies. Client
  messages still need review.
  [Preview errors](../../crates/authenticator-bridge/src/portable_vault/restore.rs)
- **Release boundary.** The mobile artefact and binding checks cover
  exclusion of the portable vault and retired snapshot fixtures. The TOTP
  bindings show where inputs can be copied across the bridge.
  [Release boundary findings](portable-vault-release-boundary.md)
- **Decoded record text.** The prototype wraps owned, decoded project and
  instance names and entry labels in clearing buffers. Those allocations
  clear on drop, including when a preview is discarded. The decoder checks
  the UTF-8 byte limit before allocating the owned record text. JSON escape
  decoding can still use parser scratch space. Scratch buffers, identifiers
  and native copies still need review.
  [Payload types](../../crates/authenticator-bridge/src/portable_vault/payload.rs)
- **Reserved export snapshots.** An export reservation owns its counter and
  issue date and shares the selected immutable project records. A later
  restore can replace the active vault while the reservation keeps the
  original records. The name and label buffers clear when their last owner
  drops.
  [Payload types](../../crates/authenticator-bridge/src/portable_vault/payload.rs) · [Reservation tests](../../crates/authenticator-bridge/src/portable_vault/tests.rs)
- **Decoded identifiers.** The parser checks the existing identifier syntax
  before creating an owned identifier. It checks sibling uniqueness during
  vault validation. Preview and counter history still retain their own
  copies of vault identifiers.
  [Payload types](../../crates/authenticator-bridge/src/portable_vault/payload.rs)

Run the published Rust checks from the repository root. The interrupted-write
test starts its own child fixture.

```sh
cargo test -p authenticator-bridge --locked portable_vault
```

Node.js built-ins check the populated vector from a public checkout. The
script authenticates both parts of the envelope and checks the plaintext.
It seals the same synthetic plaintext and fixed inputs used by Rust and
compares the full envelope byte for byte. It also verifies that a
substituted wrapping record unwraps to the same data key and the payload fails
authentication with the substituted record. Rust rejects the same input.
Both implementations also append JSON whitespace to the synthetic payload
to reach the provisional size limit and verify the sealed envelope against
the published SHA-256 digest. This exercises the file size boundary with a
compact fixture. Mobile measurements still need representative record counts.
[Populated vector](../../crates/authenticator-bridge/src/portable_vault/fixtures/populated-vault.json)

```sh
node scripts/check-portable-vault-vector.mjs
```

## Nonce collision estimate for review

Count two 96-bit nonce draws per sealing attempt across all installations
in the workload under review. Count retries that seal again, including
attempts that fail before delivery. Copying an already sealed file adds no
draws. The estimate assumes independent, uniform random draws.
[Proposed key usage and retry policy](../decisions/0005-portable-encrypted-vault-export.md#proposed-key-usage-and-retry-policy)

With `m` draws there are `m * (m - 1) / 2` pairs. Each pair has probability
`2^-96` of repeating a nonce, so the sum bounds the chance of any repeat.
For an illustrative workload of `2^31` attempts, the bound for `2^32`
draws is strictly below `2^-33`. Counting all nonce repeats makes this
conservative even if the same encryption key appears in multiple attempts.
The GCM requirement concerns repeating a nonce with the same key for
distinct input data. [NIST SP 800-38D, sections 8 and 8.3](https://csrc.nist.gov/pubs/sp/800/38/d/final)

Reviewers still need to assess the workload over the supported lifetime
and the random-source assumptions across supported platforms, including
after backup and restore. The example leaves the lifetime limit open.

## Recipient-only export probe

With the current symmetric proposal, a device that exports after local
unlock needs access to a secret that can also open files made with the same
phrase. Keeping that secret on the device makes stored exports decryptable
by anyone who obtains it. Asking for the phrase for each export avoids
retaining it and adds a recurring entry step.

A recipient-only design could keep an integrity-protected recipient public
key on the device and reserve the corresponding private key for recovery.
A macOS probe uses CryptoKit's HPKE base mode with X25519, HKDF-SHA-256 and
ChaCha20-Poly1305. The sender receives only the public key. The recipient
opens the fixture using the private key, and a different key or changed
framing or ciphertext produces an authentication failure.

A second sender with the same public key can also create a fixture that
opens. Base mode protects the payload and associated data. Sender identity
requires separate trust, particularly on a fresh installation with no
local sender history. This matters when a decrypted file can lead to
replacing an existing vault. [RFC 9180, Base mode](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1)

```sh
swift -swift-version 6 scripts/check-recovery-recipient.swift
```

The generated-key checks use an ephemeral recipient key with synthetic
payloads on macOS. Independent review still needs to settle
phrase-to-key derivation, recipient key integrity, sender trust and
cross-platform interoperability before choosing a portable suite.
[Probe source](../../scripts/check-recovery-recipient.swift)

### Trusted sender key probe

The same script also exercises HPKE Auth mode. It gives the export side a
separate sender private key and gives restore the expected sender public
key from outside the fixture. The fixture opens with that key. Restore
rejects an export made by another sender when it uses the original trusted
key, and the Auth-mode fixture fails when opened in Base mode.

The other export opens if restore accepts the other sender's claimed key.
Any sender key carried in an export therefore needs a trust decision that
is independent of the file. A fresh installation needs a way to obtain the
expected public key before claiming that it has authenticated the sender.
HPKE Auth with DHKEM also depends on the secrecy of the recipient private
key for its sender-authentication guarantee.
[RFC 9180, Auth mode](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1.3) ·
[Recipient key compromise](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.1.1)

### Detached sender signature probe

The macOS script also tests Base mode with a separate Ed25519 signing
key. The signature covers a fixed test context followed by the 32-byte
X25519 encapsulation and the complete ciphertext. The context identifies
the test suite and purpose. Restore receives the verification key
independently of the fixture and checks the signature before attempting
decryption. [RFC 9180, section 9.1.1](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.1.1) ·
[RFC 8032, Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1)

A fixture signed by the expected sender opens. A different signing key,
a substituted encapsulation and a substituted ciphertext each produce a
signature error before decryption.
[Probe source](../../scripts/check-recovery-recipient.swift)

This test uses ephemeral keys and synthetic data. Provisioning a trusted
key on a fresh installation, rotating or revoking that key, and selecting
a portable format remain open.

### Fresh-install sender thumbprint probe

The Rust test receives the presented Ed25519 public key and the expected
thumbprint URI as separate inputs. It computes a SHA-256 JWK thumbprint over
the public `crv`, `kty` and `x` fields in that order. The expected fixture
value was computed independently with Node. [RFC 7638, section 3](https://www.rfc-editor.org/rfc/rfc7638.html#section-3) ·
[RFC 8037, section 2](https://www.rfc-editor.org/rfc/rfc8037.html#section-2)

The probe accepts the SHA-256 JWK thumbprint URI prefix followed by
exactly 43 unpadded base64url characters. It rejects a different algorithm,
padding, whitespace, invalid alphabet characters, truncation and non-zero
trailing bits. [RFC 9278, section 3](https://www.rfc-editor.org/rfc/rfc9278.html#section-3)

A missing, malformed or mismatched thumbprint URI prevents the reader from
opening the synthetic export. A match permits signature verification,
and a changed signature still fails before decryption. These checks ran on
the host and an API 26 arm64 emulator. Authenticated delivery of the URI
to the new installation and the sender key lifecycle remain open.
[Rust probe](../../crates/authenticator-bridge/tests/recovery_hpke.rs)

### Sender key rotation probe

The Rust probe checks both the original and rotated sender against their
respective thumbprint URIs. Node signed the same Base fixture using the
public RFC 8032 TEST 2 key material and computed the second URI
independently. Reusing the ciphertext isolates the signer comparison.
The reader opens both signed fixtures with their matching URIs and rejects
both crossed pairings. [RFC 8032,
section 7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1)

The test passed on the host and the Android API 26 arm64 emulator.
Disabling the thumbprint comparison let the rotated signer open with the
original URI in the host test. Restoring the comparison made the test
pass again.

A recovery process that uses archived URIs would need to retain the trusted
URI that matches each backup. A thumbprint identifies the signer. Handling
compromise of a retired signing key still requires a policy for deciding
which older backups to accept and how to authenticate their recovery
records. [Rust probe](../../crates/authenticator-bridge/tests/recovery_hpke.rs)

### Archived backup digest probe

The Rust probe tests a recovery record containing a trusted sender URI and
the SHA-256 digest of one specific backup. CryptoKit sealed a second
synthetic payload for the same recipient and signed it with the same test key.
Node verified both signatures and independently computed each digest over
the complete encapsulation, ciphertext and signature.

The reader compares the digest of the supplied bytes before checking the
sender URI and signature. Each fixture opens with its own record. Both
crossed pairings fail at the digest check, even though both backups carry
valid signatures from the pinned key. Disabling the check made the wrong
backup open on the Android API 26 arm64 emulator. All seven recovery tests
passed after the check was restored.

Choosing this approach would mean retaining one independently trusted record
per backup. The digest can identify the exact saved bytes as long as that
record remains trustworthy. Delivery and retention still need review,
including recovery after losing the original device. Backup freshness and
acceptance after key compromise remain policy decisions.
[Rust probe](../../crates/authenticator-bridge/tests/recovery_hpke.rs)

### Sender authorisation from recovery words

This probe tests whether the recovery words can establish sender trust
when the original device is unavailable. At enrolment, an Ed25519
authority derived from the words signs the device's public signing key.
The device can retain that authorisation and sign exports with its own
key. A fresh reader derives the authority from the words, checks the
authorisation for the presented sender key and then checks the backup's
signature before decryption. The test uses a dedicated HKDF context for
the authority and the published HPKE recipient fixture for decryption.
[RFC 5869, section 3.2](https://www.rfc-editor.org/rfc/rfc5869.html#section-3.2)

Node independently reproduced the authority public key and enrolment
signature from the BIP-39 zero-entropy vector. Rust opened the authorised
fixture and rejected different recovery words, a substituted sender key
and a changed backup signature. All eight recovery tests passed on the
host and the Android API 26 arm64 emulator. Bypassing authorisation made
the wrong-words case open on the host. Restoring the check made it fail
before decryption as expected.

The probe uses a reusable authorisation, so a valid proof can accompany
multiple backups from the same sender. A fresh offline reader would need
additional trusted information to determine whether that sender has been
revoked or whether a backup is current. Native protection of the device
signing key, enrolment and rotation policy, and format approval remain open.
[Rust probe](../../crates/authenticator-bridge/tests/recovery_hpke.rs)

### Android Keystore sender probe

The instrumentation test generates a temporary P-256 signing key in
Android Keystore and reloads its entry by alias. The private key offers
no encoded representation to the test. The key signs a fixed test
context, a 32-byte placeholder encapsulation and synthetic ciphertext
with SHA-256 and ECDSA. The test deletes the alias and reconstructs the
verification key from its X.509 public encoding. [Android Keystore](https://developer.android.com/privacy-and-security/keystore)

On the Android 8.0.0 API 26 arm64 emulator, the public key verified the
original signature after deletion and rejected a substitution in either
signed field. Omitting the ciphertext from the signature input failed
the substitution assertion. Restoring it made the test pass again.
[Android sender test](../../apps/android/app/src/androidTest/java/dev/getsotto/authenticator/RecoverySenderKeystoreTest.kt)

This evidence covers signing and public-key verification on the emulator.
Physical hardware backing, enforcement of user authentication for backup
signing, and integration with recovery-word authorisation still need
verification.

### Android signature verification in CryptoKit

The shared P-256 fixture records the public key, signature and two
synthetic fields from the API 26 arm64 Keystore test. A temporary local
capture read those values after the test deleted the signing key.
CryptoKit imports the DER public key and signature and verifies the
same test context, encapsulation and ciphertext on macOS. The existing
Swift recovery check runs the fixture in CI.
[Public key import](https://developer.apple.com/documentation/cryptokit/p256/signing/publickey/init(derrepresentation:)) ·
[Signature import](https://developer.apple.com/documentation/cryptokit/p256/signing/ecdsasignature/init(derrepresentation:))

CryptoKit and Node both accepted the original signature and rejected
changes to each of the three signed inputs. Flipping the last byte of
the signature failed the Swift check, and restoring the fixture made it
pass. The probe covers Android-to-macOS signature verification.
Physical-device iOS signing and selection of a portable encoding remain open.
[Public fixture](../../scripts/fixtures/android-keystore-p256-sender-signature.json)

### Recovery-word authorisation of a P-256 sender

The Android fixture now carries a test Ed25519 authorisation for the exact
DER bytes of its P-256 public key. Node generated the proof from the public
BIP-39 zero-entropy vector. Rust decoded the 24 words and reproduced the
proof byte for byte. The proof uses a P-256-specific context and the same
authority derivation as the Ed25519 sender probe.

On macOS, CryptoKit derives the authority from the decoded fixture entropy.
It checks the authorisation before importing the P-256 key, then verifies
the original Android backup signature. Different recovery entropy and a
different valid P-256 public key both fail authorisation. Bypassing that
check made the wrong-entropy case fail the test. Restoring the check made
the probe pass again. [Swift probe](../../scripts/check-recovery-recipient.swift)

The probe covers the two signature checks on synthetic inputs. Native
enrolment, signing-key rotation and revocation, and the portable format
remain open.

### iOS Security framework sender probe

The simulator test seals a synthetic HPKE backup, then signs the same
P-256 test context and backup fields used by the Android probe. It creates
an ephemeral Security framework key and converts the X9.63 public key to
DER for the reader. The reader imports the public key and signature,
verifies the signature and then opens the original ciphertext with the
recovery key. [Apple signature API](https://developer.apple.com/documentation/security/seckeycreatesignature(_:_:_:_:)) ·
[Apple public-key encoding](https://developer.apple.com/documentation/security/seckeycopyexternalrepresentation(_:_:))

The iOS 26.4.1 arm64 simulator verified the original signature and rejected
a change to either signed field. Omitting ciphertext from the signed
input failed the substitution assertion. All 13 simulator tests passed
after restoration. The test exercises a software key. Secure Enclave
signing, user-presence enforcement and native enrolment still need
separate evidence.
[iOS sender test](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

### Recovery authorisation of an iOS sender

The simulator test now creates an Ed25519 authorisation for the DER
public key of its ephemeral Security framework signer. The reader
recreates the authority from the decoded public BIP-39 fixture, checks
the authorisation for that exact sender key and then verifies the P-256
backup signature before opening the synthetic HPKE ciphertext.

On the iOS 26.4.1 arm64 simulator, the original backup opened and both
signed-field substitutions failed. Different recovery entropy and a
different valid P-256 public key each failed the authorisation check.
Bypassing the check caused both rejection assertions to fail. All 13
simulator tests passed after restoring the check. The test uses a
software key. Physical-device enrolment and protected
signing, key rotation and revocation, and format approval remain open.
[iOS sender test](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

### iOS signing-key rotation probe

The simulator test seals two synthetic backups to the same recovery
recipient. Each uses a fresh Security framework signing key, and the
same recovery authority issues a separate authorisation for each
public key. The replacement backup opens with its own proof. The older
backup still opens with the original proof, and either crossed pairing
fails at authorisation before the reader opens the backup.

Bypassing authorisation let both crossed pairings return plaintext on
the iOS 26.4.1 arm64 simulator. All 14 simulator tests passed after
restoring the check.

This test models rotation with the recovery words unchanged. It shows
why an offline reader can still accept archived backups from the older
signer. Revocation after key compromise still needs separate trusted
information. [iOS sender test](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

### Signed sender revocation probe

The iOS simulator reader takes a separately supplied revocation signed
by the recovery authority. The statement binds a dedicated revocation
context to the uncompressed P-256 public point, so the check identifies
the sender independently of its public-key encoding. The reader checks
the revocation before verifying the device signature and opening the
backup.

The original backup opens before the reader receives the revocation.
With the valid statement supplied, the reader rejects the original
sender and opens the replacement backup. It also rejects statements
retargeted to a different key and enrolment proofs supplied as
revocations.

Skipping the revoked-sender comparison let the old backup open on
the iOS 26.4.1 arm64 simulator. All 15 simulator tests passed after
restoring the check.

This probe applies the revocation to the named sender even for backups
created before revocation. Delivery, freshness and the policy for
recovering archived backups still need review.
[iOS sender test](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

### Revocation checkpoint rollback probe

The iOS reader probe checks a recovery-authority signature over a
test context, checkpoint sequence and revoked P-256 public points.
The reader can also receive a trusted minimum sequence separately
from the backup and checkpoint.

A reader with no prior sequence accepts the older signed checkpoint,
which carries no revocation. A reader that already knows a newer
sequence rejects the older checkpoint and requires a checkpoint to
be present. Relabelling the older checkpoint with the newer sequence
fails signature verification. The current checkpoint still excludes
the revoked sender and allows the replacement backup.

Skipping the sequence comparison let the older checkpoint open the
backup on the iOS 26.4.1 arm64 simulator. All 16 simulator tests passed
after restoring the check.

This test models a reader that has trusted history. How the reader
obtains and durably retains that history, including after device loss,
remains open. [iOS checkpoint test](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

### Revocation history in the iOS Keychain

The iOS test fixture stores one minimum checkpoint sequence per
recovery authority in a device-only Keychain item that is accessible
while the device is unlocked, with synchronisation disabled. The
fixture verifies the authority's signature and compares the sequence
with the stored minimum before advancing it.
[Keychain accessibility](https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly) ·
[Keychain synchronisation](https://developer.apple.com/documentation/security/ksecattrsynchronizable)

A fresh Keychain lookup in the same simulator session returned the
newer sequence. An older signed checkpoint and a checkpoint with an
altered sequence both failed verification and left the record
unchanged. A lookup for a different authority found no history. The
reader rejected the older checkpoint using the sequence from
Keychain. [iOS checkpoint test](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

Omitting the Keychain update left the first sequence in place and the
older checkpoint could still open the synthetic backup. All 17
simulator tests passed after restoring the update on iOS 26.4.1 arm64.

The first probe exercises sequential writes within one simulator session.

### Overlapping revocation checkpoint writes

The follow-up probe pauses a writer after it reads the current sequence
and lets a second writer commit before the first resumes. The previous
write policy let an older checkpoint overwrite a newer one when the
item already existed. When both writers started without a record, the
second insert failed with a duplicate item.

The fixture stores the sequence as the Keychain item's generic
attribute, which it can match in the update query. The writer rereads
the sequence if the update finds no match or the insert finds an
existing item. It checks the signed checkpoint against the latest
minimum before trying again. [Keychain update queries](https://developer.apple.com/documentation/security/secitemupdate(_:_:)) ·
[Generic item attribute](https://developer.apple.com/documentation/security/ksecattrgeneric)

All four write orders passed on the iOS 26.4.1 arm64 simulator. A
stale writer was rejected when the higher sequence committed first.
When the lower sequence committed first, the higher writer retried and
advanced the record. Both results held for a new item and an existing
item. All 19 tests in the simulator scheme passed.
[iOS checkpoint tests](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

The probe controls the interleaving within one app-hosted test process.
Overlapping writes from independent processes, physical-device behaviour
and trust after device loss still need verification.

### Checkpoint readback after an iOS app relaunch

The runner builds the existing test app and launches it twice on a
disposable simulator. It gives the writer and reader the same test
Keychain namespace and checks that the two phases ran under different
process identifiers. The first launch verifies and stores sequence 2.
The second reads that sequence from Keychain and uses it to reject
sequence 1. The reader can open the same synthetic backup with sequence
1 when it applies no minimum sequence.
[iOS checkpoint tests](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

On an iOS 27.2 arm64 simulator, both phases passed in distinct app
processes. Deleting the Keychain item after the writer's successful
readback made the second launch fail because it found no sequence.
All 19 default simulator tests passed, with the two relaunch phases
skipped in the default suite and run separately through the runner.

Build the iOS Rust framework first, then pass an installed iOS runtime
identifier to the runner.

```sh
./scripts/build-rust-ios.sh
xcrun simctl list runtimes
python3 scripts/check-ios-revocation-relaunch.py com.apple.CoreSimulator.SimRuntime.iOS-27-2
```

### Checkpoint readback after a simulator restart

The restart option boots the disposable simulator before the writer,
shuts it down after the write and waits for it to finish booting
before launching the reader. Both phases use the same test Keychain
namespace.

On the iOS 27.2 arm64 simulator, the new app process recovered
sequence 2 after the restart and used it to reject the older signed
checkpoint at sequence 1. Deleting the saved item before shutdown
made the reader fail after boot because it found no sequence.
[Simulator runner](../../scripts/check-ios-revocation-relaunch.py)

```sh
python3 scripts/check-ios-revocation-relaunch.py \
  com.apple.CoreSimulator.SimRuntime.iOS-27-2 --restart-simulator
```

This checks a controlled simulator shutdown and boot. Physical-device
restart, power loss and fresh-device recovery remain open.

### Pinned checkpoint on a fresh installation

The iOS probe starts with an empty Keychain namespace. The reader
receives an expected SHA-256 digest separately from the candidate
checkpoint. The digest covers the signed transcript, including the
sequence and ordered revoked sender points. The recovery authority's
signature is checked before recording the sequence.

The test supplies an older signed checkpoint, a checkpoint signed by
the same authority at the expected sequence with a different sender
list, and the expected transcript with the wrong proof. Each leaves
history empty. The matching checkpoint supplies a minimum for
rejecting older checkpoints and identifies the revoked sender. The
replacement backup still opens.

Removing the digest check let the two other signed checkpoints seed
history. All 20 default iOS simulator tests passed on iOS 27.2 arm64
after restoring the check. The two opt-in relaunch phases were
skipped as expected.
[iOS checkpoint tests](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

The probe assumes the digest comes from a trusted source. Delivering
a current digest after device loss still needs review.

### Checkpoint identity for later iOS restores

The follow-up fixture stores the verified sequence and the digest of
its signed transcript together in Keychain. An update compares the
entire record it read before replacing it. The reader can reopen the
local history and require the retained digest when a checkpoint has
the same sequence. An older checkpoint still fails the sequence
check, and a higher verified checkpoint can advance history.

The existing fresh-recovery test supplies a second valid checkpoint
with the same sequence and a different sender list after recording
the pinned checkpoint. A later write and restore both reject the
conflict, and the original record stays intact.

Removing the digest comparison for matching sequences let the
conflicting checkpoint replace the stored record and allowed the
synthetic backup to open. After restoration, all 20 default iOS
simulator tests passed. The opt-in iOS 27.2 arm64 restart probe
recovered the record in a new app process, rejected a conflict and
opened the backup with the matching checkpoint.
[iOS checkpoint tests](../../apps/ios/KeychainTests/RecoverySenderSecurityTests.swift)

The record layout is confined to disposable test Keychain items.
Physical-device behaviour and trusted delivery after device loss
still need verification.

### Shared revocation checkpoint vector

The signed fixture uses an Ed25519 authority derived from the public
all-zero BIP-39 entropy. Its revoked sender list contains the point
from the Android Keystore fixture followed by the P-256 generator.
The signed bytes are the synthetic revocation context, one eight-byte
big-endian sequence and the two uncompressed points in that order.
The JSON represents the sequence as a decimal string so Node can
parse it as a `BigInt` without rounding.
[Checkpoint fixture](../../scripts/fixtures/recovery-revocation-checkpoint.json)

CryptoKit independently derives the authority and verifies the Node
signature. Node and CryptoKit both reject a changed sequence, an
omitted point and reversed point order. Reversing the two points in
the stored fixture failed the positive signature check in both
probes. Both passed after restoring the recorded order.

```sh
node scripts/check-recovery-revocation-checkpoint.mjs
swift -swift-version 6 -warnings-as-errors scripts/check-recovery-recipient.swift
```

These checks cover the synthetic signed byte sequence on the host.
Mobile persistence and the final recovery format remain open.

### Rust checkpoint verification

The Rust recovery tests derive the public authority from the published
24-word BIP-39 fixture and verify the same signed checkpoint as Swift
and Node. Different recovery words, a changed sequence, an omitted
point and reversed point order fail signature verification.

A separate test supplies the minimum sequence independently of the
checkpoint. A checkpoint at that sequence passes. An earlier
checkpoint with a valid signature passes without local history and
fails once the reader knows the newer sequence. Removing the sequence
comparison made the earlier checkpoint pass. Encoding the sequence
in little-endian order failed the shared signature check.
[Rust recovery tests](../../crates/authenticator-bridge/tests/recovery_hpke.rs)

All 101 Rust workspace tests passed on macOS with Rust 1.100.1, with
two child-process helpers still marked ignored. This probe takes the
minimum sequence as input.

### Checkpoint history across host processes

A test process verifies the shared checkpoint and commits its sequence
to a temporary SQLite database under the recovery authority's public
key. After the writer exits, the reader reopens the database, reads the
minimum sequence for that authority and rejects an older signed
checkpoint. A different authority has no stored sequence.

The update accepts a higher verified sequence. An older or equal
checkpoint leaves the record unchanged, and a relabelled checkpoint
fails signature verification before the write. The fixture stores
sequences as eight-byte big-endian values and tests ordering and
readback through the maximum unsigned 64-bit value.
[Rust checkpoint history tests](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_history.rs)

Removing the conditional update allowed the older checkpoint to write.
Skipping signature verification allowed the relabelled checkpoint to
write. Both changes failed the regression tests. All 103 Rust workspace
tests passed after restoration on macOS with Rust 1.100.1.

### Interrupted checkpoint update

The SQLite test starts with a committed checkpoint. A separate writer
stages a newer verified sequence in a transaction, flushes dirty pages
and exits before commit. The reader finds a rollback journal before
reopening the database and recovers the last committed sequence.
Retrying the update advances the minimum, and a subsequent reader
rejects the previously accepted checkpoint.

Committing in the child before exit made the reader recover the newer
sequence and failed the assertion for the previous minimum. All 104
Rust workspace tests passed after restoring the interruption on macOS
with Rust 1.100.1.
[Rust checkpoint history tests](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_history.rs)

The test covers process interruption with host SQLite in rollback
journal mode. Power loss, physical-device relaunch and trusted history
on a replacement device still need verification.

### Checkpoint identity across Rust reader processes

The Rust fixture stores the verified sequence and SHA-256 digest in
the same SQLite row. A writer compares the previous record and
replaces both fields in one transaction. The reader can reopen the
database after the writer exits and require the retained digest when
a signed checkpoint has the same sequence.

A different signed checkpoint at that sequence fails both the
reader's check and an attempt to save it. The original record stays
intact. An interrupted update preserves the previous pair, and a
committed retry advances both fields. Node independently reproduced
the digest stored by the Rust writer for the shared checkpoint.

Removing the conflict comparison failed the process-restart test.
Updating only the sequence failed the full-width sequence test.
All 104 Rust workspace tests passed after restoration on macOS with
the pinned Rust 1.99.0 toolchain.
[Rust checkpoint history tests](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_history.rs)

The database schema belongs to the host test fixture. Native storage
and trusted checkpoint delivery after device loss still need review.

### Checkpoint handoff from an available device

The host fixture uses separate SQLite databases for a source and a
receiving reader. The source reopens its history and signs a response
covering the receiving reader's challenge, recovery authority,
checkpoint sequence and digest. The receiving reader starts with
empty history and a separately trusted source public key.

The new history stays empty when the reader receives a response for
an earlier challenge, an untrusted source signature, a response for
another recovery authority or a modified response. It also rejects
older or conflicting checkpoint contents and an invalid checkpoint
signature. The matching checkpoint can seed history, which a later
lookup uses to reject a conflict at the recorded sequence.

Removing the challenge from the signed response or skipping the
checkpoint comparison let the wrong checkpoint seed history. All 105
Rust workspace tests passed after restoring both checks on macOS with
the pinned Rust 1.99.0 toolchain.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

The proof covers the state held by the trusted source for that
challenge.

### Source checkpoint unavailable during handoff

The host source distinguishes an authority with no checkpoint from
a failed checkpoint lookup. Both return an error before signing.
Temporarily renaming the source checkpoint table reproduced a panic
at the lookup before the fix. After the table is restored, the
source can sign a response to the same challenge and the receiver
can save it.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Single-use checkpoint handoff challenge

The host receiver holds one pending challenge in memory and generates
it from operating system randomness. A response to an abandoned
challenge fails against a fresh request. Rejected responses leave the
current request pending so a valid response can still seed SQLite
history. After the checkpoint is saved, the receiver clears the
request and rejects the same signed response.

Keeping the challenge after a successful save made replay return a
successful no-op. Clearing it before verification made the first
rejection consume the request. The test failed in both cases and
passed after restoring the receiver.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Checkpoint handoff expiry

The host receiver uses a local monotonic deadline. A correctly signed
response received at the deadline clears the pending request without
seeding SQLite history. A fresh request rejects the expired response
and accepts its own response just before its deadline. The test
supplies the receipt times directly.

Allowing a response at the exact deadline caused the fixture to save
the checkpoint. Keeping the expired request caused a repeat submission
to find it still pending. Both changes failed the test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

The one-minute window is a test value. The product timeout, timing
through mobile suspension, pairing, transport and recovery without a
trusted source still need review.

### Checkpoint handoff byte exchange

The host fixture passes a 64-byte request containing the authority
public key and challenge. The 104-byte response carries the
big-endian checkpoint sequence, digest and source signature. The
receiver verifies the response against its pending request and
trusted source key, then checks the separately supplied signed
checkpoint before seeding SQLite history.

Both readers reject truncated messages and trailing bytes. Allowing
either reader to ignore trailing bytes failed the test. A changed
digest still decodes, then fails signature verification and leaves
history empty. The genuine response can be accepted afterwards.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Signed checkpoint in a handoff response

The host fixture can now append the revoked sender count, sender
keys and recovery authority signature to the 104-byte handoff proof.
The response carries the checkpoint sequence once, in the proof.
The receiver enforces the fixture's 64-sender limit before allocating
the list and requires the complete authority signature at the end.
It verifies both signatures and checks that the signed checkpoint
matches the digest in the proof before committing history.

A truncated, extended or oversized response leaves history empty.
The receiver also rejects an invalid authority signature and a
correctly signed checkpoint with a different digest. Removing the
count limit let an oversized list reach signature verification.
Removing the digest comparison let the substituted checkpoint seed
history. Both changes failed the regression test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

The layout and sender limit belong to the host fixture. Production
transport and its limits still need review.

### Pinned source key for a checkpoint handoff

The host receiver takes a trusted thumbprint and a presented Ed25519
public key as separate inputs. It reuses the SHA-256 JWK thumbprint
from the sender probe and creates a challenge only after a match.
The matched key verifies the response for that challenge.

The test rejects a missing pin and a different source key before
starting a handoff. Trusting the presented key when the pin was
missing and skipping the thumbprint comparison each failed the test.

The pin also carries the recovery authority it covers. The receiver
checks that authority before it checks the presented source key. The
test presents the same pinned source key for a different authority
and expects the request to be rejected before challenge generation.
Removing the authority check allowed that request and failed the test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

The fixture assumes the receiver already has the trusted authority
and thumbprint together.

### Source pin readback from SQLite

The host fixture inserts the trusted thumbprint under its recovery
authority. After reopening the database, the receiver loads that
pin by authority and completes a handoff with the original source.
A different authority has no pin, and a different source key for
the recorded authority still fails the thumbprint comparison.

Removing the authority filter let another authority start a handoff.
Allowing a duplicate insert to replace the pin also failed the test.

Initial provisioning checks the stored pin and generation counter
inside the insertion transaction. A mismatch rolls back both writes.
The host test changes each stored value in turn, then verifies that
a clean retry provisions the original pin at generation one.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

Provisioning also fails when another connection holds the history
store. With a zero busy timeout, a writer holding the write lock and
a reader holding a snapshot each make provisioning return a storage
error. After the lock is released, history has no pin and no
generation counter, and a retry provisions the pin at generation one.
Ignoring the commit error made the reader case fail. The writer case
passed under both edits I tried, because SQLite refuses to begin the
write transaction before either edit has any effect, so it records the
outcome without detecting a regression in those lines.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

The fixture stores one provisioned pin per authority. Pairing, pin
rotation, native storage and recovery without a trusted source still
need review.

### Source pin recheck when saving a handoff

The receiver rechecks the stored source pin in the same SQLite write
transaction that saves the verified checkpoint. The host test removes
the pin through a second connection after the challenge is issued.
The signed response leaves history empty and closes the challenge.
Reinstating the same pin afterwards still leaves that challenge closed.

Removing the pin recheck let the response seed history after withdrawal.
Keeping the challenge open let the same response seed history after
the pin was reinstated. Both regressions failed the test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Source pin lookup failure during a handoff

The host test temporarily renames the destination's source pin
table. The receiver reports the pin as unavailable at challenge
creation and again when a signed reply arrives for a pending
challenge. Both checkpoint stores stay empty until the table becomes
readable. The same signed reply then completes the pending handoff.

Treating a failed lookup as a missing or changed pin failed the test.
A confirmed pin withdrawal still closes the pending challenge.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Source pin reinstatement during a handoff

SQLite assigns each inserted pin a generation. The receiver retains
that generation at the start of the handoff and checks it alongside
the authority and thumbprint in the transaction that saves the
checkpoint.

The test removes and reinstates the same pin before the first reply.
The old reply leaves checkpoint history empty. A fresh challenge for
the reinstated pin can complete the handoff. Comparing only the
authority and thumbprint, or allowing SQLite to reuse a deleted pin's
generation, accepted the old reply and failed the test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Database identity for a checkpoint handoff

The host fixture creates a random database identity once and stores
it in SQLite. The receiver records the identity with the source pin
and rechecks both in the transaction that saves the checkpoint.

The test reopens the original database and finds the same identity.
It then creates a new database at the same path with an identical pin
and generation. The old response leaves the replacement history empty.
A fresh handoff can seed it. Ignoring the database identity allowed
the old response to write, and replacing the identity on reopen broke
the stability check.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Retained source pin revision after restoring history

The host fixture returns a pin revision when a trusted source is
provisioned. The caller retains that revision separately from the
history database and supplies it when starting a handoff. The receiver
checks the database identity, authority, thumbprint and generation
before issuing a challenge.

The test retains a newer revision, then restores the
original SQLite snapshot. The restored database has the same identity
and thumbprint, with an older pin generation. The receiver refuses
to start a handoff. Skipping the generation comparison allowed the
restored copy to start one and failed the test.

The test also keeps a challenge from before the pin revision changed.
The receiver compares the current retained revision with the one
captured at startup before accepting the reply. A mismatch closes the
challenge and leaves the restored history empty. Skipping the check
let the old reply write. Keeping the challenge open let a later
submission succeed with the old revision.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Retained source pin revision in a separate store

The host test now writes the retained revision to a second SQLite
file. For each authority, the store accepts a newer generation for
the recorded database identity. After restoring the history snapshot
and reopening the separate store, the test verifies that the older
revision cannot overwrite the newer record. It uses the reloaded
revision at both handoff checks.

Removing the generation condition let an older write replace the
record. Using an in-memory store let the older write succeed after
reopening. Both changes failed the regression test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

The separate file must survive restoration of the history database.
Native protected storage and rollback of both stores still need review.

### Retained checkpoint when a restored source pin still matches

The host test restores a SQLite snapshot with the same source pin
revision and an older checkpoint. The receiver can issue a challenge.
At receipt the receiver reads the recovery authority's previously
verified checkpoint identity from a separate SQLite file. The same
write transaction holds that comparison and the retained update.

A successful handoff advances the retained checkpoint before
committing history. The test receives a newer checkpoint, restores
the earlier history snapshot and reopens the retained store. Rolling
back the retained update made the reopened store keep the older
checkpoint and failed the test.

The receiver rejects a signed reply below that sequence and one
with the same sequence but a different digest. Both leave the restored
history as it was. A reply matching the retained checkpoint repairs
history and consumes the challenge. Omitting the retained checkpoint
or comparing its sequence alone failed the test.

The test assumes the separate checkpoint copy survives history
restoration. Protection on mobile still needs evidence.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Retained checkpoint updates during a pending handoff

The host test signs a reply for one challenge, then completes a
second handoff on separate SQLite connections. The second handoff
advances the checkpoint in both stores. When the old reply arrives,
the first receiver checks the newer retained sequence and rejects
the reply as stale.

The first challenge stays pending. A fresh reply matching the current
checkpoint completes it without advancing history again. Removing
the retained sequence check let the stale reply consume the challenge
and failed the test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Retained checkpoints for separate recovery authorities

The host test provisions the same source key for two recovery
authorities in one destination history. After the first authority's
handoff saves its checkpoint, the second authority can start at a
lower sequence and then advance to the same sequence with a different
digest. Both stores reopen with each authority's own checkpoint.

Using the first authority's retained sequence for the second made the
second authority's initial handoff fail as stale.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Interrupted handoff checkpoint write

A child writer verifies a newer checkpoint, commits the retained
store and flushes the uncommitted history pages before exiting. The
parent checks for a non-empty history journal before reopening.
History recovers the previous checkpoint and the retained store
keeps the newer identity.

The receiver issues a fresh challenge with the same source pin. An
older signed reply fails against the retained checkpoint. A reply
matching the retained identity repairs history and survives reopening.
Committing history before exit or rolling back the retained update
failed the corresponding readback assertion.

The fixture runs in rollback journal and write-ahead logging (WAL)
modes. In WAL mode both stores leave non-empty logs after writer
exit, and skipping the history flush fails the journal assertion.
Power loss and native storage still need evidence.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Checkpoint store lock contention

A writer holding an immediate transaction on either store prevents
handoff from starting a write transaction on that store. The host
tests reproduced a `DatabaseBusy` panic for each store. The receiver
now returns an error identifying the unavailable store. Both stores
keep their previous checkpoint and the same signed reply succeeds
after the writer releases the lock.

The host tests keep a read transaction open in rollback journal
mode. SQLite lets the receiver stage both writes, then returns
`DatabaseBusy` at the commit blocked by the reader. Both commit
failures previously caused a panic. The receiver now returns an
error identifying the commit that failed.

If the retained commit fails, both stores keep their previous
checkpoint. If the history commit fails, history rolls back and the
retained store keeps the newer checkpoint. In both cases, the
challenge stays pending. After the reader releases its transaction,
the same signed reply succeeds and both databases reopen at the newer
checkpoint.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Checkpoint handoff with WAL readers

The host test opens read transactions on both stores in WAL mode
and reads the previous checkpoint from each. The receiver then
commits the newer checkpoint while both readers keep their earlier
snapshots. After ending the read transactions, both connections
read the newer checkpoint.

Switching the fixture to rollback journalling made the reader
block the retained commit and failed the test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Checkpoint write failures

The host tests use a SQLite trigger to reject the checkpoint update
after both write transactions start. Rejection in either store
previously caused a panic. The receiver now returns a write error
and both stores keep their previous checkpoint, even when history
was already staged before the retained write failed.

Removing the trigger lets the same signed reply complete the pending
handoff. Both stores reopen at the newer checkpoint.

A second trigger skips the update and SQLite reports zero changed
rows. The fixture previously reported success for either store.
Requiring exactly one changed row returns a write error, so both
stores keep their previous checkpoint and the reply can be retried.

The fixture also reads back the sequence and digest before committing
each write. A test trigger changes the stored digest after SQLite
updates the row. Both tests reproduced false success before the
readback check. With the check in place, either mismatch rolls back
the handoff and the same signed reply succeeds after the trigger is
removed.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Checkpoint reads fail during handoff

The host tests temporarily rename each checkpoint table in turn.
Reading that store previously caused a panic. The receiver now
reports which checkpoint read failed. It distinguishes a read
failure from a successful read of an empty store.

Restoring the table shows both stores still hold the previous
checkpoint. The same signed reply completes the pending handoff,
and both stores reopen at the newer checkpoint.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Interrupted source pin reinstatement

The host fixture stages reinstatement of the same source pin in a
SQLite write transaction and saves the retained revision before
committing history. A child writer flushes dirty history pages and
exits before committing. The parent finds a rollback journal before
reopening both files. The retained revision survives, history keeps
its earlier revision and the receiver refuses to issue a challenge.

Retrying can commit when the staged revision exactly matches the
retained revision. The test confirms that a new handoff can start
after the retry. Committing in the child advanced history and failed
the readback assertion. Rolling back before exit removed the journal
and failed the journal assertion.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

The host test provisions a pin for a second authority through a
separate connection before retrying. With a database-wide generation
counter, that write consumed the generation needed by the retry.
SQLite now increments a counter for each authority in the same
transaction that writes its pin. The counter survives pin deletion.
The retry matches the retained revision and preserves the second
authority's pin in both stores.

Two connections can observe the same earlier revision before one of
them completes the retry. The fixture checks the writer's expected
revision inside the history write transaction before staging any
change. The test starts a new handoff after the first retry commits,
then submits a second retry based on the earlier revision. Both
stores retain the completed revision, and the receiver accepts the
pending signed reply. The previous fixture tried to advance the
revision again and failed the test.

The host test uses SQLite rollback journal mode. Power loss still
needs review.

### Source key replacement during a handoff

The host fixture accepts a separately trusted replacement pin for
the same recovery authority. It checks the expected previous
revision before staging the change and saves the retained revision
before committing history.

The fixture reads back the staged pin before updating the retained
store. A trigger that rewrote the staged thumbprint previously let
the replacement proceed. The readback check leaves both stores at
their previous revision and the same signed message can be retried
once the trigger is removed.

The retained store also reads back its revision before committing.
When a trigger rewrites the retained thumbprint, the retained
transaction rolls back and the history transaction stays uncommitted.
The host test confirms that both stores keep the previous revision and
the same signed replacement succeeds after the trigger is removed.

The history readback also checks the separate generation counter. A
trigger that undid the counter increment previously let the new pin
proceed with an older counter. The test now checks that the failed
attempt preserves both revisions and the counter, then retries the
same signed replacement and verifies that the counter advances once.

A child writer stages the signed replacement, flushes uncommitted
history pages and exits. On reopening, SQLite recovers the previous
history pin and the retained store still holds the replacement. The
receiver refuses a handoff while the revisions differ. Retrying the
same signed message commits the exact retained revision.

The fixture runs the interruption in rollback journal and write-ahead
logging (WAL) modes. It checks the requested mode and requires a
non-empty journal before reopening history. In WAL mode, committing
before the child exits advanced the reopened history pin. Skipping
the cache flush left no non-empty WAL. Both changes failed the test.

Committing in the child failed the rollback journal assertion. Removing
the receiver's retained revision check failed the handoff start
assertion. The fixture also rejects a pin for another authority and a
retry with a different thumbprint at the retained generation. Removing
the authority check or comparing the generation alone failed those
assertions.

After replacement, the old signed reply leaves history empty and
the old key cannot start a fresh handoff. The replacement key can
complete a handoff.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Source pin generation limit

The host test starts one generation below SQLite's signed integer
limit and commits a signed replacement at that limit. The next
replacement fails. Both stores reopen with the last pin revision,
the generation counter remains at the limit, and the trusted source
can still start a handoff.

Increasing the counter by two instead of one skipped the final
generation and failed the test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Retained source pin from another history database

The host test keeps a retained pin revision from one history database
and presents a second history database that holds the same pin at a
newer generation. The retained store refuses to record the newer
revision and keeps the original. A signed replacement staged against
the second database returns no staged change, and that database
reopens with its original pin and generation counter. A handoff
started from the retained revision fails the revision check against
the second database.

The retained store rejects the foreign revision with two overlapping
checks, the database identity condition on the update and the
read-back after it. Removing either one alone left the test passing.
Removing both failed the record assertion. The staging path also has
two checks, the comparison with the previous revision and the result
of recording. Loosening the comparison alone left the test passing,
and loosening it while ignoring the recording result failed the
staging assertion. Removing the revision check at handoff start failed
the final assertion.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Retained pin store faults during replacement

The host test makes the retained pin store unavailable in two ways
while a signed replacement is staged. In one, the retained table is
renamed so it cannot be read. In the other, a second connection holds
the write lock on the retained store with a zero busy timeout, which
leaves reads working but blocks the write. In both cases staging
returns an error, and history keeps its previous pin and generation
counter. After the fault is removed, the same signed replacement is
staged at the next generation and both stores record it.

Treating a failed retained read as no retained revision made the
unreadable store case fail. Treating a failed retained write as
success made the writer lock case fail.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Single byte changes in a handoff response

The host test encodes a full handoff response and changes each byte
in turn, flipping its lowest bit. Every change is rejected and nothing
is recorded. A change in the sequence, digest or source signature fails
the source proof. A change in the sender count is an invalid response.
A change in a sender value or in the checkpoint signature fails the
checkpoint signature. The unaltered response is then accepted by the
same pending request, so the rejected attempts did not consume it.
The encoder also refuses a checkpoint whose sequence differs from the
one the source signed for.

Skipping the source proof check changed the error for the header bytes
and failed the test. Skipping only the checkpoint signature check
turned the changed sender values into a checkpoint mismatch and
accepted the changed checkpoint signature bytes, which failed the
test. Removing the encoder sequence comparison failed the encoder
assertion.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Checkpoint sequences above the signed integer limit

SQLite integers are signed, while checkpoint sequences are unsigned
and stored as eight-byte values. The host test hands off checkpoints
at sequences 2^63 - 1, 2^63 and the largest unsigned value, each from
its own source history, into a destination history and a retained
store. Each handoff advances both stores. Repeating the last
checkpoint reports no change, an older checkpoint is rejected as
stale, and a different checkpoint at the same sequence is rejected as
conflicting. Both stores reopen at the largest sequence.

Comparing the sequences as signed integers made the history comparison
report no change at 2^63, and made the retained comparison reject it
as stale. The earlier history test checks storage of these sequences
without a handoff.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Malformed source key replacement messages

The host test feeds the replacement staging step seven bad messages.
They are an empty message, a message one byte short, a message one
byte long, an authority that is not an Ed25519 public key, an altered
signature, a message that keeps the stored pin with an all-zero
signature, and a pin for a different authority. Each returns no staged
change. History, the generation counter and the retained revision stay
at the previous generation. The unaltered message is then accepted at
the next generation.

Dropping the check that a message must differ from the stored pin let
the unsigned reinstatement stage a new generation. Accepting trailing
bytes after the signature let the extended message through. Replacing
an invalid authority key with a valid one failed the test. Removing
the explicit authority comparison left the test passing, because the
authority signature check also rejects that message.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Revoked sender list at the transfer limit

The handoff response carries at most 64 revoked senders. The host
test signs a checkpoint with exactly 64 distinct synthetic sender
values and sends it through encoding and decoding. The receiver
accepts it and records the same checkpoint as the source. The values
are not validated as curve points, because the handoff only carries
their bytes. The test also changes the sender count byte to values
that disagree with the bytes that follow, one for the full list and
one either side of the count for a shorter list. Every one is
rejected and nothing is recorded until the correct response arrives.

Rejecting a count equal to the limit failed the test at encoding and
at decoding. Accepting extra bytes after the signature failed the
zero count case. Replacing a short read of the sender bytes with the
remaining bytes left the test passing, because the signature length
check rejects the same messages.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Recovery authority authorisation for a replacement key

The host fixture verifies a recovery authority signature before
staging a different source key. The signed message has a dedicated
context and binds the history database identity, recovery authority,
previous pin generation and both thumbprints.

The test rejects a missing signature, a signature from the source
key, a substituted thumbprint and authorisations for another database
or an older revision. A signature for the exact revision lets the
replacement commit. Skipping verification or omitting the database
identity, previous generation or replacement thumbprint failed the
test.

The fixture uses synthetic recovery authority keys. How a user
authorises a replacement remains open.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Replacement authorisation byte exchange

The host fixture delivers a 128-byte message containing the recovery
authority public key, replacement thumbprint and signature. The
receiver checks the exact length and verifies the signature against
its expected previous revision before staging the change.

The test rejects a truncated or extended message, a changed thumbprint
and a same-key reinstatement sent as a replacement. The valid bytes
still work when retrying after an interruption. Allowing trailing
bytes or allowing the message to request reinstatement failed the test.

The byte layout belongs to the host fixture. Production transport
remains open.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Competing signed source key replacements

Two SQLite connections read the same source pin revision. Both
replacement messages have valid recovery authority signatures for
that revision and name different replacement keys. The first writer
saves its replacement in the retained store, then rolls back the
history transaction.

The second writer rejects the different replacement and both stores
keep their existing revisions. That connection can commit a retry
with the first signed message. The two stores then agree on the
first replacement. Letting a valid signature and matching generation
stand in for a matching thumbprint failed only the new test.
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs)

### Shared source key replacement authorisation vector

The public fixture contains a synthetic authority public key, both
thumbprints, a database identity, a pin generation and the signed
replacement message. Node produced the signature and independently
verifies it with its own encoding of the signed fields. Rust decodes
the message, reproduces its bytes and verifies the signature. Swift
checks the message length and its two public fields, then rebuilds
the signed input and verifies the signature with CryptoKit.

The generation is larger than JavaScript's safe integer range and
is encoded as an eight-byte big-endian integer. Changing the byte
order made verification fail in all four implementations. Node, Swift
and Android also reject changes to the database identity, generation
or either thumbprint.

Verify runs the Node and Rust checks on the host and the Swift check
in the macOS mobile release job. The Android probe rebuilt the signed
input and verified the signature using AndroidOpenSSL on an API 37
arm64 emulator.
[Public vector](../../scripts/fixtures/recovery-source-replacement-authorisation.json) ·
[Node check](../../scripts/check-recovery-source-replacement-authorisation.mjs) ·
[Rust handoff test](../../crates/authenticator-bridge/tests/recovery_hpke/checkpoint_handoff.rs) ·
[Swift check](../../scripts/check-recovery-recipient.swift) ·
[Android probe](../../scripts/check-recovery-android.sh)

### Shared sender signature vector

The fixed signature uses the public Ed25519 test key from RFC 8032
TEST 1 and the encapsulation and ciphertext from the existing RFC 9180
Base vector. It uses the same fixed context as the generated-key probe.
The companion fixture holds the public key and signature. [RFC 8032,
section 7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1) ·
[RFC 9180, Appendix A.2.1](https://www.rfc-editor.org/rfc/rfc9180.html#appendix-A.2.1) ·
[Signature fixture](../../scripts/fixtures/hpke-base-sender-signature.json)

CryptoKit verifies the signature before opening the Base ciphertext and
matching the RFC plaintext. Node uses the same fixture and independently
checks the signature, including rejection when either signed field is
replaced with its Auth-vector counterpart. The host workflow runs the
Node check. [Node check](../../scripts/check-recovery-sender-signature.mjs)

```sh
node scripts/check-recovery-sender-signature.mjs
swift -swift-version 6 -warnings-as-errors scripts/check-recovery-recipient.swift
```

### Published vector check

The script opens the sequence-zero Base and Auth ciphertexts in RFC 9180
Appendix A.2. It supplies the published recipient key, encapsulation,
context info and associated data, along with the sender public key for
Auth mode. CryptoKit returns the expected plaintext for both cases and
rejects the Base vector when its context info changes.
[Base vector](https://www.rfc-editor.org/rfc/rfc9180.html#appendix-A.2.1) ·
[Auth vector](https://www.rfc-editor.org/rfc/rfc9180.html#appendix-A.2.3)

On an API 37 arm64 emulator, AndroidOpenSSL verified the shared Ed25519
signature and rejected each signed field substitution before attempting
decryption. The probe imports the fixture's raw public key through Java
Cryptography Architecture using the SubjectPublicKeyInfo encoding.
[RFC 8410, section 10.1](https://www.rfc-editor.org/rfc/rfc8410.html#section-10.1)

AndroidOpenSSL then opened the Base ciphertext and rejected changed
HPKE context info. The provider reported Auth mode as unsupported when
initialising the Auth recipient. The platform HPKE probe requires API 37,
and the app supports API 26 and later.
[Android HPKE API](https://developer.android.com/reference/android/crypto/hpke/Hpke) ·
[Android provider modes](https://developer.android.com/reference/android/crypto/hpke/HpkeSpi)

```sh
ANDROID_HOME=/path/to/android/sdk ./scripts/check-recovery-android.sh <adb-serial>
```

The Android probe uses the API 37 SDK, Build Tools 37.0.0 and Java 17 or
later. It runs from the emulator shell with public fixtures.
[Shared fixture](../../scripts/fixtures/hpke-x25519-chacha20.json)

### Shared Rust reader

The test-only Rust reader opens the same Base and Auth ciphertexts with
`hpke` 0.15.2. It rejects changed context info, a different sender key
and opening the Auth fixture in Base mode. For the shared signed vector,
it verifies the detached signature with `ed25519-dalek` before decryption.
A changed signature or either signed field substitution fails at the
signature check. The mobile release check excludes both crates.
[Rust library](https://docs.rs/hpke/0.15.2/hpke/)
[Ed25519 verification](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict)

All three tests passed on API 26 and API 34 arm64 emulators using the NDK's
API 26 build target. The API 26 run used the default Android 8.0.0 system
image (`system-images;android-26;default;arm64-v8a`). The test binary embeds
the public fixtures and uses the Rust libraries to verify and decrypt them.

Run the host suite from the repository root.

```sh
cargo test --locked -p authenticator-bridge --test recovery_hpke
```

For an Android run, use the SDK and NDK from the repository setup and
replace `emulator-5554` with the arm64 device's serial from `adb devices`.
Cargo NDK builds, copies and runs the test binary through ADB.

```sh
ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.1.12297006" \
  CARGO_NDK_ADB_SERIAL=emulator-5554 \
  cargo ndk -t arm64-v8a -P 26 test --locked -p authenticator-bridge --test recovery_hpke
```

Physical devices, other Android ABIs, sender key provisioning and
Sotto-specific envelope vectors remain open.

### Recipient derivation from recovery words

The synthetic Rust probe validates the 24 word indices with the existing
phrase parser. It uses the decoded 256-bit entropy as HKDF-SHA-256 input
with a fixed context reserved for the recipient probe. The resulting
32 bytes feed X25519 `DeriveKeyPair`. The probe does not use BIP-39's
wallet seed derivation. Node and OpenSSL independently reproduced the
public key for the public zero-entropy phrase.

The probe drops the first private key before sealing to the public key.
Restore revalidates the words and reconstructs the private key to open
the synthetic payload. A different valid phrase fails to open it. This
check passed on macOS and an API 34 arm64 emulator. The derivation
context and suite remain candidates. Sender trust and a versioned
recovery envelope remain open.
[RFC 9180 key derivation](https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1.3) ·
[Synthetic recipient probe](../../crates/authenticator-bridge/src/portable_vault/recovery_recipient.rs)

```sh
cargo test --locked -p authenticator-bridge derives_the_same_recipient_from_reentered_word_indices
```

### Local recipient record integrity

A synthetic local record encrypts the recipient public key with a fixture
storage key. The record purpose, vault identifier and recovery generation
are AES-GCM associated data. Export uses the expected vault identifier
and generation to open the record before it can seal with the public key.
Changed ciphertext, a different vault, a stale generation or a different
storage key fails to yield a recipient. [AEAD associated data](https://www.rfc-editor.org/rfc/rfc5116.html#section-2.1)

In the in-memory rotation test, the next export uses the new generation.
Existing exports continue to open with the words used when they were
sealed. The generation counts changes to the recovery recipient. It is
separate from the export counter. The expected generation comes from
outside the record. Replaying both the active state and its matching
recipient record is still possible in this model. Native key storage and
full-state rollback detection remain open.
[Synthetic recipient probe](../../crates/authenticator-bridge/src/portable_vault/recovery_recipient.rs)

```sh
cargo test --locked -p authenticator-bridge portable_vault::recovery_recipient
```

### Interrupted recipient rotation

In the host SQLite fixture, one transaction updates the protected recipient
and its generation in the same row. The update requires the expected
generation to match the stored one. The test flushes a staged rotation and
exits the writer process before commit. Reopening the database recovers the
old record and generation, which can still seal an export for the old
recipient. A retry commits both values, and reopening then yields a record
that seals for the new recipient. A stale retry leaves the committed row
intact. [SQLite rollback journals](https://www.sqlite.org/atomiccommit.html#hot_rollback_journals)

This test covers interruption of the host process. Native storage,
power-loss behaviour and whole-state rollback detection still need
separate evidence.
[Host rotation fixture](../../crates/authenticator-bridge/src/portable_vault/recovery_recipient/durability.rs)

```sh
cargo test --locked -p authenticator-bridge interrupted_recipient_rotation_preserves_the_old_generation_until_commit
```

### iOS Keychain recipient probe

An iOS simulator test stores a synthetic X25519 public key and its
generation as the value of one Keychain item. It checks that the item uses
the device-only, when-unlocked accessibility class and is excluded from
Keychain sync. Apple specifies that this accessibility class prevents
migration to another device. [Keychain item accessibility](https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly)

A fresh lookup supplies the public key for a synthetic HPKE export.
Updating the item replaces the key and generation together. A second
lookup seals to the new recipient and rejects a request for the old
generation. The first export still opens with the original private key.
The test ran on an iOS 26.4.1 simulator.
[Keychain recipient test](../../apps/ios/KeychainTests/RecoveryRecipientKeychainTests.swift)

The probe uses a test-only record. Physical lock and migration behaviour,
interrupted writes, concurrent rotation, app restart and integration with
the active vault still need separate evidence.

```sh
./scripts/build-rust-ios.sh
xcodebuild -project apps/ios/AuthenticatorSpike.xcodeproj \
  -scheme AuthenticatorSpike \
  -destination 'platform=iOS Simulator,id=<simulator-udid>' \
  -only-testing:VaultKeyTests/RecoveryRecipientKeychainTests test
```

### Android Keystore recipient probe

The Android instrumentation fixture stores the public key and recovery
generation as one AES-GCM record. The app-private file uses
`noBackupFilesDir` and `AtomicFile`. A disposable Android Keystore key
protects the record and binds it to the fixture's alias. Each new lookup
loads the key and authenticates the file before checking the expected
generation. [Android Keystore](https://developer.android.com/privacy-and-security/keystore) ·
[AtomicFile](https://developer.android.com/reference/android/util/AtomicFile) ·
[No-backup storage](https://developer.android.com/reference/android/content/Context#getNoBackupFilesDir())

The storage test checks the public-key bytes before and after rotation
and requires a stale generation to be rejected. A separate API 37 check
reads the stored X25519 public keys and uses them for Base-mode HPKE
exports. It checks that each export opens with its own recipient key and
that the original key fails to open the rotated export. The fixture and
runner are in the instrumentation APK. [Android recipient tests](../../apps/android/app/src/androidTest/java/dev/getsotto/authenticator/RecoveryRecipientKeystoreTest.kt)

From a checkout with one Android emulator connected, run the storage
test and, on API 37 or later, the HPKE round trip.

```sh
./scripts/build-rust-android.sh
cd apps/android
./gradlew :app:connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=dev.getsotto.authenticator.RecoveryRecipientKeystoreTest
```

The storage test passed on the API 34 arm64 emulator. Both tests passed
on the API 37 arm64 emulator after a cold boot with 4 GB of RAM.

App restart, concurrent or interrupted writes, physical device lock and
transfer, and integration with the active vault still need separate
evidence.

## Questions for independent review

1. Do the authenticated fields bind the complete wrapping record to the
   payload as intended? Are the one-use policy and collision assumptions
   appropriate across devices and repeated exports? [Nonce collision estimate](#nonce-collision-estimate-for-review)
2. Which schema and size limits are appropriate for supported mobile
   devices? How should mobile file pickers apply those limits before
   buffering, and how should clients report authenticated payload errors?
3. What should users see when local history is missing, stale or divergent?
   What mobile storage evidence is needed for atomic replacement and
   interrupted writes?
4. How should clients display and accept recovery words, and who owns each
   copy of the recovery material and decrypted records across the native
   boundary? Which clearing guarantees can each layer support?

The [production gates in ADR 0005](../decisions/0005-portable-encrypted-vault-export.md#decisions-requested)
require independent review, a published normative format and passing
cross-implementation vectors.
