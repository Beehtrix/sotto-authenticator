import CryptoKit
import Foundation
import Security
import Testing

struct RecoverySenderSecurityTests {
    @Test func opensTheBackupFromARecoveryAuthorisedSecurityFrameworkKey() throws {
        let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
        let info = Data("sotto synthetic iOS recovery sender".utf8)
        let framing = Data("synthetic recovery framing".utf8)
        let payload = Data("synthetic recovery payload".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        var sender = try HPKE.Sender(recipientKey: recoveryKey.publicKey, ciphersuite: suite, info: info)
        let encapsulation = sender.encapsulatedKey
        let ciphertext = try sender.seal(payload, authenticating: framing)

        let (publicKeyDer, signatureDer) = try signWithDisposableKey(
            signatureInput(encapsulation: encapsulation, ciphertext: ciphertext)
        )
        // Use the decoded entropy of the public 24-word BIP-39 fixture.
        let entropy = Data(repeating: 0, count: 32)
        let proof = try recoveryAuthority(from: entropy).signature(for: authorisationInput(publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey
        let publicKey = try authorisedSender(publicKeyDer, proof: proof, authority: authority)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: signatureDer)
        try #require(publicKey.isValidSignature(
            signature,
            for: signatureInput(encapsulation: encapsulation, ciphertext: ciphertext)
        ))

        var recipient = try HPKE.Recipient(
            privateKey: recoveryKey,
            ciphersuite: suite,
            info: info,
            encapsulatedKey: encapsulation
        )
        #expect(try recipient.open(ciphertext, authenticating: framing) == payload)

        var changedEncapsulation = encapsulation
        changedEncapsulation[changedEncapsulation.startIndex] ^= 1
        #expect(!publicKey.isValidSignature(
            signature,
            for: signatureInput(encapsulation: changedEncapsulation, ciphertext: ciphertext)
        ), "A changed encapsulation must fail signature verification.")

        var changedCiphertext = ciphertext
        changedCiphertext[changedCiphertext.startIndex] ^= 1
        #expect(!publicKey.isValidSignature(
            signature,
            for: signatureInput(encapsulation: encapsulation, ciphertext: changedCiphertext)
        ), "A changed ciphertext must fail signature verification.")

        let differentAuthority = try recoveryAuthority(from: Data(repeating: 0xff, count: 32)).publicKey
        #expect(throws: SenderAuthorisationError.invalidProof) {
            try authorisedSender(publicKeyDer, proof: proof, authority: differentAuthority)
        }

        let differentSenderDer = P256.Signing.PrivateKey().publicKey.derRepresentation
        #expect(throws: SenderAuthorisationError.invalidProof) {
            try authorisedSender(differentSenderDer, proof: proof, authority: authority)
        }
    }

    private enum SenderAuthorisationError: Error {
        case invalidProof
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

    private func authorisedSender(
        _ publicKeyDer: Data,
        proof: Data,
        authority: Curve25519.Signing.PublicKey
    ) throws -> P256.Signing.PublicKey {
        guard authority.isValidSignature(proof, for: authorisationInput(publicKeyDer)) else {
            throw SenderAuthorisationError.invalidProof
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
