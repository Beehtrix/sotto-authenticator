import CryptoKit
import Foundation
import Security
import Testing

struct RecoverySenderSecurityTests {
    private let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
    private let info = Data("sotto synthetic iOS recovery sender".utf8)
    private let framing = Data("synthetic recovery framing".utf8)
    // The decoded entropy of the public 24-word BIP-39 fixture.
    private let entropy = Data(repeating: 0, count: 32)

    @Test func opensTheBackupFromARecoveryAuthorisedSecurityFrameworkKey() throws {
        let payload = Data("synthetic recovery payload".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        let backup = try sealAndSign(payload, to: recoveryKey.publicKey)
        let proof = try recoveryAuthority(from: entropy).signature(for: authorisationInput(backup.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey
        #expect(try open(backup, proof: proof, authority: authority, with: recoveryKey) == payload)

        var changedEncapsulation = backup
        changedEncapsulation.encapsulation[backup.encapsulation.startIndex] ^= 1
        #expect(throws: BackupVerificationError.invalidSignature) {
            try open(changedEncapsulation, proof: proof, authority: authority, with: recoveryKey)
        }

        var changedCiphertext = backup
        changedCiphertext.ciphertext[backup.ciphertext.startIndex] ^= 1
        #expect(throws: BackupVerificationError.invalidSignature) {
            try open(changedCiphertext, proof: proof, authority: authority, with: recoveryKey)
        }

        let differentAuthority = try recoveryAuthority(from: Data(repeating: 0xff, count: 32)).publicKey
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try open(backup, proof: proof, authority: differentAuthority, with: recoveryKey)
        }

        let differentSenderDer = P256.Signing.PrivateKey().publicKey.derRepresentation
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try authorisedSender(differentSenderDer, proof: proof, authority: authority)
        }
    }

    @Test func replacingTheSigningKeyRequiresANewAuthorisation() throws {
        let originalPayload = Data("before signing-key rotation".utf8)
        let replacementPayload = Data("after signing-key rotation".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        let original = try sealAndSign(originalPayload, to: recoveryKey.publicKey)
        let replacement = try sealAndSign(replacementPayload, to: recoveryKey.publicKey)
        let enrolmentKey = try recoveryAuthority(from: entropy)
        let originalProof = try enrolmentKey.signature(for: authorisationInput(original.publicKeyDer))
        let replacementProof = try enrolmentKey.signature(for: authorisationInput(replacement.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey

        let reopenedReplacement = try open(replacement, proof: replacementProof, authority: authority, with: recoveryKey)
        #expect(reopenedReplacement == replacementPayload)
        #expect(try open(original, proof: originalProof, authority: authority, with: recoveryKey) == originalPayload)
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try open(replacement, proof: originalProof, authority: authority, with: recoveryKey)
        }
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try open(original, proof: replacementProof, authority: authority, with: recoveryKey)
        }
    }

    @Test func aSignedRevocationStopsRestoreForTheNamedSender() throws {
        let originalPayload = Data("original synthetic backup".utf8)
        let replacementPayload = Data("replacement synthetic backup".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        let original = try sealAndSign(originalPayload, to: recoveryKey.publicKey)
        let replacement = try sealAndSign(replacementPayload, to: recoveryKey.publicKey)
        let enrolmentKey = try recoveryAuthority(from: entropy)
        let originalProof = try enrolmentKey.signature(for: authorisationInput(original.publicKeyDer))
        let replacementProof = try enrolmentKey.signature(for: authorisationInput(replacement.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey
        let originalSender = try P256.Signing.PublicKey(derRepresentation: original.publicKeyDer)
        let replacementSender = try P256.Signing.PublicKey(derRepresentation: replacement.publicKeyDer)
        let proof = try enrolmentKey.signature(for: revocationInput(originalSender))
        let revocation = SenderRevocation(sender: originalSender, proof: proof)

        #expect(try open(original, proof: originalProof, authority: authority, with: recoveryKey) == originalPayload)

        #expect(throws: BackupVerificationError.revokedSender) {
            try open(original, proof: originalProof, authority: authority, revocation: revocation, with: recoveryKey)
        }
        let openedReplacement = try open(
            replacement, proof: replacementProof, authority: authority,
            revocation: revocation, with: recoveryKey
        )
        #expect(openedReplacement == replacementPayload)

        let retargeted = SenderRevocation(sender: replacementSender, proof: proof)
        #expect(throws: BackupVerificationError.invalidRevocation) {
            try open(replacement, proof: replacementProof, authority: authority, revocation: retargeted, with: recoveryKey)
        }
        let wrongPurpose = SenderRevocation(sender: originalSender, proof: originalProof)
        #expect(throws: BackupVerificationError.invalidRevocation) {
            try open(original, proof: originalProof, authority: authority, revocation: wrongPurpose, with: recoveryKey)
        }
    }

    private struct SignedBackup {
        var encapsulation: Data
        var ciphertext: Data
        let publicKeyDer: Data
        let signatureDer: Data
    }

    private struct SenderRevocation {
        let sender: P256.Signing.PublicKey
        let proof: Data
    }

    private func sealAndSign(
        _ payload: Data,
        to recipient: Curve25519.KeyAgreement.PublicKey
    ) throws -> SignedBackup {
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: suite, info: info)
        let encapsulation = sender.encapsulatedKey
        let ciphertext = try sender.seal(payload, authenticating: framing)
        let (publicKeyDer, signatureDer) = try signWithDisposableKey(
            signatureInput(encapsulation: encapsulation, ciphertext: ciphertext)
        )
        return SignedBackup(
            encapsulation: encapsulation,
            ciphertext: ciphertext,
            publicKeyDer: publicKeyDer,
            signatureDer: signatureDer
        )
    }

    private func open(
        _ backup: SignedBackup,
        proof: Data,
        authority: Curve25519.Signing.PublicKey,
        revocation: SenderRevocation? = nil,
        with recipientPrivate: Curve25519.KeyAgreement.PrivateKey
    ) throws -> Data {
        let publicKey = try authorisedSender(backup.publicKeyDer, proof: proof, authority: authority)
        if let revocation {
            guard authority.isValidSignature(revocation.proof, for: revocationInput(revocation.sender)) else {
                throw BackupVerificationError.invalidRevocation
            }
            guard revocation.sender.x963Representation != publicKey.x963Representation else {
                throw BackupVerificationError.revokedSender
            }
        }
        let signature = try P256.Signing.ECDSASignature(derRepresentation: backup.signatureDer)
        guard publicKey.isValidSignature(
            signature,
            for: signatureInput(encapsulation: backup.encapsulation, ciphertext: backup.ciphertext)
        ) else {
            throw BackupVerificationError.invalidSignature
        }
        var recipient = try HPKE.Recipient(
            privateKey: recipientPrivate,
            ciphersuite: suite,
            info: info,
            encapsulatedKey: backup.encapsulation
        )
        return try recipient.open(backup.ciphertext, authenticating: framing)
    }

    private enum BackupVerificationError: Error {
        case invalidAuthorisation
        case invalidRevocation
        case revokedSender
        case invalidSignature
    }

    private func recoveryAuthority(from entropy: Data) throws -> Curve25519.Signing.PrivateKey {
        let seed = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: entropy),
            salt: Data(),
            info: Data("org.getsotto.sotto-authenticator/recovery-sender-authority/ed25519".utf8),
            outputByteCount: 32
        )
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed.withUnsafeBytes { Data($0) })
    }

    private func authorisationInput(_ publicKeyDer: Data) -> Data {
        Data("sotto synthetic recovery P-256 sender authorisation v1".utf8) + publicKeyDer
    }

    private func revocationInput(_ sender: P256.Signing.PublicKey) -> Data {
        // Bind revocation to the curve point so public-key encodings cannot change its identity.
        Data("sotto synthetic recovery P-256 sender revocation v1".utf8) + sender.x963Representation
    }

    private func authorisedSender(
        _ publicKeyDer: Data,
        proof: Data,
        authority: Curve25519.Signing.PublicKey
    ) throws -> P256.Signing.PublicKey {
        guard authority.isValidSignature(proof, for: authorisationInput(publicKeyDer)) else {
            throw BackupVerificationError.invalidAuthorisation
        }
        return try P256.Signing.PublicKey(derRepresentation: publicKeyDer)
    }

    private func signatureInput(encapsulation: Data, ciphertext: Data) -> Data {
        // Match the Android signing probe's context and fixed-size X25519 encapsulation.
        Data("sotto synthetic P-256 recovery sender v1".utf8) + encapsulation + ciphertext
    }

    private func signWithDisposableKey(_ input: Data) throws -> (publicKeyDer: Data, signatureDer: Data) {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: false,
        ]
        let privateKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try #require(SecKeyCopyPublicKey(privateKey))
        let publicBytes = try #require(SecKeyCopyExternalRepresentation(publicKey, nil))
        let encodedPublicKey = try P256.Signing.PublicKey(x963Representation: publicBytes as Data)
        let signature = try #require(SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            input as CFData,
            nil
        ))
        return (encodedPublicKey.derRepresentation, signature as Data)
    }
}
