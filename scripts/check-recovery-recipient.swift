// Run with Swift on macOS 14 or later. The probe uses only synthetic payloads.
import CryptoKit
import Foundation

private let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
private let info = Data("sotto recovery recipient probe".utf8)
private let framing = Data("synthetic framing".utf8)

private struct SealedFixture {
    let encapsulatedKey: Data
    var ciphertext: Data
}

private enum ProbeError: Error {
    case unexpectedPlaintext(String)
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
            info: info,
            authenticatedBy: senderKey
        )
    } else {
        sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: suite, info: info)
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

try runProbe()
