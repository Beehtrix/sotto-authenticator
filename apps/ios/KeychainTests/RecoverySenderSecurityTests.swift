import CryptoKit
import Foundation
import Security
import Testing

struct RecoverySenderSecurityTests {
    @Test func verifiesASecurityFrameworkSignatureWithOnlyPublicBytes() throws {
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
        let publicKey = try P256.Signing.PublicKey(derRepresentation: publicKeyDer)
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
