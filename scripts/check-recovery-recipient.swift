// Run with Swift on macOS 14 or later. The probe uses only synthetic payloads.
import CryptoKit
import Foundation

private let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
private let probeInfo = Data("sotto recovery recipient probe".utf8)
private let framing = Data("synthetic framing".utf8)

private struct SealedFixture {
    let encapsulatedKey: Data
    var ciphertext: Data
}

private enum ProbeError: Error {
    case unexpectedPlaintext(String)
    case invalidSenderAuthorisation
    case invalidSenderSignature
}

private func seal(
    _ plaintext: Data,
    to recipient: Curve25519.KeyAgreement.PublicKey,
    authenticatedBy senderKey: Curve25519.KeyAgreement.PrivateKey? = nil
) throws -> SealedFixture {
    var sender: HPKE.Sender
    if let senderKey {
        sender = try HPKE.Sender(
            recipientKey: recipient,
            ciphersuite: suite,
            info: probeInfo,
            authenticatedBy: senderKey
        )
    } else {
        sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: suite, info: probeInfo)
    }
    return try SealedFixture(
        encapsulatedKey: sender.encapsulatedKey,
        ciphertext: sender.seal(plaintext, authenticating: framing)
    )
}

private func open(
    _ fixture: SealedFixture,
    with key: Curve25519.KeyAgreement.PrivateKey,
    framing: Data,
    info: Data = probeInfo,
    authenticatedBy trustedSender: Curve25519.KeyAgreement.PublicKey? = nil
) throws -> Data {
    var recipient: HPKE.Recipient
    if let trustedSender {
        recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: suite,
            info: info,
            encapsulatedKey: fixture.encapsulatedKey,
            authenticatedBy: trustedSender
        )
    } else {
        recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: suite,
            info: info,
            encapsulatedKey: fixture.encapsulatedKey
        )
    }
    return try recipient.open(fixture.ciphertext, authenticating: framing)
}

private func expectAuthenticationFailure(
    _ scenario: String,
    _ operation: () throws -> Data
) throws {
    do {
        _ = try operation()
    } catch CryptoKitError.authenticationFailure {
        print("Rejected \(scenario).")
        return
    }
    throw ProbeError.unexpectedPlaintext(scenario)
}

private func runProbe() throws {
    let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
    let recipient = recoveryKey.publicKey
    let original = Data("first synthetic payload".utf8)
    let sealed = try seal(original, to: recipient)
    let reopened = try open(sealed, with: recoveryKey, framing: framing)
    precondition(reopened == original)
    print("Opened the fixture sealed with only the recipient public key.")

    try expectAuthenticationFailure("a different recovery key") {
        try open(sealed, with: Curve25519.KeyAgreement.PrivateKey(), framing: framing)
    }
    try expectAuthenticationFailure("changed framing") {
        try open(sealed, with: recoveryKey, framing: Data("changed framing".utf8))
    }
    var modified = sealed
    modified.ciphertext[modified.ciphertext.index(before: modified.ciphertext.endIndex)] ^= 1
    try expectAuthenticationFailure("changed ciphertext") {
        try open(modified, with: recoveryKey, framing: framing)
    }

    // A second sender can use the same public key without the original sender.
    let otherPayload = Data("independent synthetic payload".utf8)
    let otherExport = try seal(otherPayload, to: recipient)
    let otherReopened = try open(otherExport, with: recoveryKey, framing: framing)
    precondition(otherReopened == otherPayload)
    print("Opened a second sender's fixture with the same recovery key.")

    try checkSenderTrust(recoveryKey: recoveryKey)
    try checkDetachedSenderSignature(recoveryKey: recoveryKey)
}

private func checkSenderTrust(recoveryKey: Curve25519.KeyAgreement.PrivateKey) throws {
    let senderKey = Curve25519.KeyAgreement.PrivateKey()
    let trustedSender = senderKey.publicKey
    let otherSender = Curve25519.KeyAgreement.PrivateKey()
    let payload = Data("synthetic authenticated payload".utf8)

    let sealed = try seal(payload, to: recoveryKey.publicKey, authenticatedBy: senderKey)
    let reopened = try open(sealed, with: recoveryKey, framing: framing, authenticatedBy: trustedSender)
    precondition(reopened == payload)
    print("Opened the Auth-mode fixture with an independently supplied sender key.")

    try expectAuthenticationFailure("an Auth-mode fixture opened in Base mode") {
        try open(sealed, with: recoveryKey, framing: framing)
    }
    let otherSealed = try seal(payload, to: recoveryKey.publicKey, authenticatedBy: otherSender)
    try expectAuthenticationFailure("an unexpected sender") {
        try open(otherSealed, with: recoveryKey, framing: framing, authenticatedBy: trustedSender)
    }

    // Taking the sender key from the untrusted file would let it select its own identity.
    let claimedSender = otherSender.publicKey
    let openedWithClaim = try open(otherSealed, with: recoveryKey, framing: framing, authenticatedBy: claimedSender)
    precondition(openedWithClaim == payload)
    print("Opened the other fixture when its claimed sender key was trusted.")
}

private func signatureInput(for fixture: SealedFixture) -> Data {
    // The test context fixes Base mode and the suite. X25519 uses a 32-byte encapsulation.
    Data("sotto synthetic HPKE Base signature v1".utf8) + fixture.encapsulatedKey + fixture.ciphertext
}

private func openSigned(
    _ fixture: SealedFixture,
    signature: Data,
    with recoveryKey: Curve25519.KeyAgreement.PrivateKey,
    trustedSender: Curve25519.Signing.PublicKey,
    framing inputFraming: Data = framing,
    info: Data = probeInfo
) throws -> Data {
    guard fixture.encapsulatedKey.count == 32,
          trustedSender.isValidSignature(signature, for: signatureInput(for: fixture)) else {
        throw ProbeError.invalidSenderSignature
    }
    return try open(fixture, with: recoveryKey, framing: inputFraming, info: info)
}

private func checkDetachedSenderSignature(recoveryKey: Curve25519.KeyAgreement.PrivateKey) throws {
    let sender = Curve25519.Signing.PrivateKey()
    let trustedSender = sender.publicKey
    let otherSender = Curve25519.Signing.PrivateKey()
    let payload = Data("synthetic signed recovery payload".utf8)

    let sealed = try seal(payload, to: recoveryKey.publicKey)
    let signature = try sender.signature(for: signatureInput(for: sealed))
    let reopened = try openSigned(sealed, signature: signature, with: recoveryKey, trustedSender: trustedSender)
    precondition(reopened == payload)
    print("Opened a signed Base fixture with the trusted signing key.")

    let otherSealed = try seal(payload, to: recoveryKey.publicKey)
    let otherSignature = try otherSender.signature(for: signatureInput(for: otherSealed))
    let changedEncapsulation = SealedFixture(encapsulatedKey: otherSealed.encapsulatedKey, ciphertext: sealed.ciphertext)
    let changedCiphertext = SealedFixture(encapsulatedKey: sealed.encapsulatedKey, ciphertext: otherSealed.ciphertext)
    let rejected = [
        ("a different signing key", otherSealed, otherSignature),
        ("a substituted encapsulation", changedEncapsulation, signature),
        ("a substituted signed ciphertext", changedCiphertext, signature),
    ]
    for (scenario, fixture, signature) in rejected {
        do {
            _ = try openSigned(fixture, signature: signature, with: recoveryKey, trustedSender: trustedSender)
        } catch ProbeError.invalidSenderSignature {
            print("Rejected \(scenario) before decryption.")
            continue
        }
        throw ProbeError.unexpectedPlaintext(scenario)
    }
}

private func hexBytes(_ hex: String) -> Data {
    precondition(hex.utf8.count.isMultiple(of: 2), "Expected pairs of hexadecimal digits.")
    var bytes = Data()
    var index = hex.startIndex
    while index != hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        guard let byte = UInt8(hex[index..<next], radix: 16) else {
            preconditionFailure("Invalid hex in a published fixture.")
        }
        bytes.append(byte)
        index = next
    }
    return bytes
}

private struct PublishedVectors: Decodable {
    struct Vector: Decodable {
        let skRm: String
        let pkSm: String?
        let enc: String
        let ct: String

        var fixture: SealedFixture {
            SealedFixture(encapsulatedKey: hexBytes(enc), ciphertext: hexBytes(ct))
        }
    }

    let info: String
    let aad: String
    let pt: String
    let base: Vector
    let auth: Vector
}

private struct SenderSignatureVector: Decodable {
    let publicKey: String
    let signature: String
}

private struct AndroidKeystoreSignatureVector: Decodable {
    let publicKeyDer: String
    let signatureDer: String
    let encapsulation: String
    let ciphertext: String
    let senderAuthorisation: String
}

private let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("fixtures")

private func recoveryAuthority(from entropy: Data) throws -> Curve25519.Signing.PublicKey {
    // Use the same authority derivation as the Rust recovery-word probe.
    let seed = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: entropy),
        salt: Data(),
        info: Data("org.getsotto.sotto-authenticator/recovery-sender-authority/ed25519".utf8),
        outputByteCount: 32
    )
    return try Curve25519.Signing.PrivateKey(rawRepresentation: seed.withUnsafeBytes { Data($0) }).publicKey
}

private func authorisedP256Sender(
    der: Data,
    proof: Data,
    authority: Curve25519.Signing.PublicKey
) throws -> P256.Signing.PublicKey {
    let context = Data("sotto synthetic recovery P-256 sender authorisation v1".utf8)
    guard authority.isValidSignature(proof, for: context + der) else {
        throw ProbeError.invalidSenderAuthorisation
    }
    return try P256.Signing.PublicKey(derRepresentation: der)
}

private func checkAndroidKeystoreSignature() throws {
    let url = fixtures.appendingPathComponent("android-keystore-p256-sender-signature.json")
    let vector = try JSONDecoder().decode(AndroidKeystoreSignatureVector.self, from: Data(contentsOf: url))
    // These are the decoded entropy bytes of the two public BIP-39 fixtures.
    let authority = try recoveryAuthority(from: Data(repeating: 0, count: 32))
    let otherAuthority = try recoveryAuthority(from: Data(repeating: 0xff, count: 32))
    let keyDer = hexBytes(vector.publicKeyDer)
    let proof = hexBytes(vector.senderAuthorisation)
    let key = try authorisedP256Sender(der: keyDer, proof: proof, authority: authority)
    let signature = try P256.Signing.ECDSASignature(derRepresentation: hexBytes(vector.signatureDer))
    let context = Data("sotto synthetic P-256 recovery sender v1".utf8)
    let encapsulation = hexBytes(vector.encapsulation)
    let ciphertext = hexBytes(vector.ciphertext)
    precondition(encapsulation.count == 32 && !ciphertext.isEmpty, "Invalid Android signature fixture framing.")
    precondition(
        key.isValidSignature(signature, for: context + encapsulation + ciphertext),
        "CryptoKit must verify the Android Keystore signature."
    )

    var changedEncapsulation = encapsulation
    changedEncapsulation[0] ^= 1
    var changedCiphertext = ciphertext
    changedCiphertext[0] ^= 1
    let changed = [
        ("encapsulation", context + changedEncapsulation + ciphertext),
        ("ciphertext", context + encapsulation + changedCiphertext),
        ("context", Data("different recovery context".utf8) + encapsulation + ciphertext),
    ]
    for (field, input) in changed {
        precondition(!key.isValidSignature(signature, for: input), "A changed \(field) must fail verification.")
    }
    print("Verified the Android Keystore P-256 signature and rejected three changed inputs.")

    let rejected = [
        ("different recovery entropy", keyDer, otherAuthority),
        ("a different P-256 sender key", P256.Signing.PrivateKey().publicKey.derRepresentation, authority),
    ]
    for (scenario, der, authority) in rejected {
        do {
            _ = try authorisedP256Sender(der: der, proof: proof, authority: authority)
            preconditionFailure("Sender authorisation accepted \(scenario).")
        } catch ProbeError.invalidSenderAuthorisation {
            print("Rejected sender authorisation with \(scenario).")
        }
    }
}

private struct RevocationCheckpointVector: Decodable {
    let authorityPublicKey: String
    let sequence: String
    let revokedSenders: [String]
    let signature: String
}

private func checkRevocationCheckpoint() throws {
    let url = fixtures.appendingPathComponent("recovery-revocation-checkpoint.json")
    let vector = try JSONDecoder().decode(RevocationCheckpointVector.self, from: Data(contentsOf: url))
    guard let sequence = UInt64(vector.sequence), sequence > 0 else {
        preconditionFailure("Expected a positive checkpoint sequence in the fixture.")
    }

    let authority = try recoveryAuthority(from: Data(repeating: 0, count: 32))
    precondition(authority.rawRepresentation == hexBytes(vector.authorityPublicKey), "Unexpected fixture authority.")
    let signature = hexBytes(vector.signature)
    let senders = try vector.revokedSenders.map { point in
        try P256.Signing.PublicKey(x963Representation: hexBytes(point)).x963Representation
    }
    precondition(senders.count == 2 && senders[0] != senders[1], "Expected two distinct P-256 points.")

    func verifies(_ sequence: UInt64, senders: [Data]) -> Bool {
        var transcript = Data("sotto synthetic recovery P-256 revocation checkpoint v1".utf8)
        withUnsafeBytes(of: sequence.bigEndian) { transcript.append(contentsOf: $0) }
        for sender in senders {
            transcript.append(sender)
        }
        return authority.isValidSignature(signature, for: transcript)
    }

    precondition(verifies(sequence, senders: senders), "The revocation checkpoint signature must verify.")
    precondition(!verifies(sequence - 1, senders: senders), "A changed sequence must fail.")
    precondition(!verifies(sequence, senders: [senders[0]]), "An omitted sender must fail.")
    precondition(!verifies(sequence, senders: senders.reversed()), "Reordered senders must fail.")
    print("Verified the revocation checkpoint and rejected changes to its sequence and sender list.")
}

private struct SourceReplacementAuthorisationVector: Decodable {
    let authorityPublicKey: String
    let databaseIdentity: String
    let previousGeneration: String
    let previousThumbprint: String
    let replacementThumbprint: String
    let message: String
}

private func checkSourceReplacementAuthorisation() throws {
    let url = fixtures.appendingPathComponent("recovery-source-replacement-authorisation.json")
    let vector = try JSONDecoder().decode(SourceReplacementAuthorisationVector.self, from: Data(contentsOf: url))
    guard let generation = Int64(vector.previousGeneration), generation > 0 else {
        preconditionFailure("Expected a positive source pin generation in the fixture.")
    }

    let authorityBytes = hexBytes(vector.authorityPublicKey)
    let database = hexBytes(vector.databaseIdentity)
    let previous = hexBytes(vector.previousThumbprint)
    let replacement = hexBytes(vector.replacementThumbprint)
    let message = hexBytes(vector.message)
    precondition(
        [authorityBytes, database, previous, replacement].allSatisfy { $0.count == 32 },
        "Expected 32-byte keys, database identity and thumbprints."
    )
    precondition(message.count == 128, "Expected a 128-byte source key replacement message.")
    precondition(message.prefix(32) == authorityBytes, "Unexpected authority in the message.")
    precondition(message.dropFirst(32).prefix(32) == replacement, "Unexpected replacement thumbprint in the message.")
    let signature = message.suffix(64)
    let authority = try Curve25519.Signing.PublicKey(rawRepresentation: authorityBytes)

    func verifies(database: Data, generation: Int64, previous: Data, replacement: Data) -> Bool {
        var transcript = Data("sotto synthetic checkpoint handoff source replacement v1".utf8)
        transcript.append(authorityBytes)
        transcript.append(database)
        withUnsafeBytes(of: generation.bigEndian) { transcript.append(contentsOf: $0) }
        transcript.append(previous)
        transcript.append(authorityBytes)
        transcript.append(replacement)
        return authority.isValidSignature(signature, for: transcript)
    }

    func changed(_ bytes: Data) -> Data {
        var copy = bytes
        copy[copy.startIndex] ^= 1
        return copy
    }

    precondition(
        verifies(database: database, generation: generation, previous: previous, replacement: replacement),
        "The source key replacement authorisation must verify."
    )
    precondition(
        !verifies(database: changed(database), generation: generation, previous: previous, replacement: replacement),
        "A changed database identity must fail."
    )
    precondition(
        !verifies(database: database, generation: generation - 1, previous: previous, replacement: replacement),
        "A changed generation must fail."
    )
    precondition(
        !verifies(database: database, generation: generation, previous: changed(previous), replacement: replacement),
        "A changed previous thumbprint must fail."
    )
    precondition(
        !verifies(database: database, generation: generation, previous: previous, replacement: changed(replacement)),
        "A changed replacement thumbprint must fail."
    )
    print("Verified the source key replacement authorisation with CryptoKit and rejected changes to its signed fields.")
}

private func checkPublishedVectors() throws {
    // Public RFC 9180 Appendix A.2 vectors, using the first message of each mode.
    let fixtureURL = fixtures.appendingPathComponent("hpke-x25519-chacha20.json")
    let vectors = try JSONDecoder().decode(PublishedVectors.self, from: Data(contentsOf: fixtureURL))
    let signatureURL = fixtures.appendingPathComponent("hpke-base-sender-signature.json")
    let baseSignature = try JSONDecoder().decode(SenderSignatureVector.self, from: Data(contentsOf: signatureURL))
    let info = hexBytes(vectors.info)
    let framing = hexBytes(vectors.aad)
    let expected = hexBytes(vectors.pt)
    let baseRecipient = try Curve25519.KeyAgreement.PrivateKey(
        rawRepresentation: hexBytes(vectors.base.skRm)
    )
    let base = vectors.base.fixture
    let signingKey = try Curve25519.Signing.PublicKey(rawRepresentation: hexBytes(baseSignature.publicKey))
    let basePlaintext = try openSigned(
        base,
        signature: hexBytes(baseSignature.signature),
        with: baseRecipient,
        trustedSender: signingKey,
        framing: framing,
        info: info
    )
    precondition(basePlaintext == expected)
    print("Verified the detached signature and matched the published RFC 9180 Base vector.")

    try expectAuthenticationFailure("the published Base vector with changed info") {
        try open(base, with: baseRecipient, framing: framing, info: probeInfo)
    }

    let authRecipient = try Curve25519.KeyAgreement.PrivateKey(
        rawRepresentation: hexBytes(vectors.auth.skRm)
    )
    guard let senderPublicKey = vectors.auth.pkSm else {
        preconditionFailure("The published Auth vector requires a sender public key.")
    }
    let trustedSender = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: hexBytes(senderPublicKey))
    let authPlaintext = try open(
        vectors.auth.fixture,
        with: authRecipient,
        framing: framing,
        info: info,
        authenticatedBy: trustedSender
    )
    precondition(authPlaintext == expected)
    print("Matched the published RFC 9180 Auth vector.")
}

try runProbe()
try checkPublishedVectors()
try checkAndroidKeystoreSignature()
try checkRevocationCheckpoint()
try checkSourceReplacementAuthorisation()
