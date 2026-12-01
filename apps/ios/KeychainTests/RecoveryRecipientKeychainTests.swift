import CryptoKit
import Foundation
import Security
import Testing

struct RecoveryRecipientKeychainTests {
    @Test func keychainLookupUsesTheRecipientForTheCurrentGeneration() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "dev.getsotto.test.recovery-recipient",
            kSecAttrAccount as String: UUID().uuidString,
            kSecAttrSynchronizable as String: false,
        ]
        let original = Curve25519.KeyAgreement.PrivateKey()
        var item = query
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        item[kSecValueData as String] = record(generation: 1, publicKey: original.publicKey)
        try #require(SecItemAdd(item as CFDictionary, nil) == errSecSuccess)
        defer { SecItemDelete(query as CFDictionary) }

        let first = try sealFromKeychain(query, expectedGeneration: 1)
        #expect(try open(first, with: original) == payload)

        let rotated = Curve25519.KeyAgreement.PrivateKey()
        let update = [kSecValueData as String: record(generation: 2, publicKey: rotated.publicKey)]
        try #require(SecItemUpdate(query as CFDictionary, update as CFDictionary) == errSecSuccess)

        let next = try sealFromKeychain(query, expectedGeneration: 2)
        #expect(try open(next, with: rotated) == payload)
        do {
            _ = try open(next, with: original)
            Issue.record("The original private key opened an export sealed to the rotated recipient.")
        } catch CryptoKitError.authenticationFailure {}
        #expect(try open(first, with: original) == payload)
        #expect(throws: RecordError.unexpectedGeneration) {
            try sealFromKeychain(query, expectedGeneration: 1)
        }
    }

    private enum RecordError: Error {
        case unexpectedGeneration
    }

    private struct SealedFixture {
        let encapsulatedKey: Data
        let ciphertext: Data
    }

    private let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
    private let info = Data("sotto synthetic keychain recipient probe".utf8)
    private let payload = Data("synthetic recovery payload".utf8)
    private let publicKeyByteCount = 32

    private func generationBytes(_ generation: UInt64) -> Data {
        withUnsafeBytes(of: generation.bigEndian) { Data($0) }
    }

    private func record(generation: UInt64, publicKey: Curve25519.KeyAgreement.PublicKey) -> Data {
        generationBytes(generation) + publicKey.rawRepresentation
    }

    private func sealFromKeychain(_ query: [String: Any], expectedGeneration: UInt64) throws -> SealedFixture {
        var lookup = query
        lookup[kSecReturnAttributes as String] = true
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        try #require(SecItemCopyMatching(lookup as CFDictionary, &result) == errSecSuccess)
        let attributes = try #require(result as? [String: Any])
        #expect(
            attributes[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
        )
        #expect(attributes[kSecAttrSynchronizable as String] as? Bool != true)
        let record = try #require(attributes[kSecValueData as String] as? Data)
        let expected = generationBytes(expectedGeneration)
        try #require(record.count == expected.count + publicKeyByteCount)
        guard record.prefix(expected.count) == expected else {
            throw RecordError.unexpectedGeneration
        }
        let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: record.suffix(publicKeyByteCount))
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: suite, info: info)
        return try SealedFixture(encapsulatedKey: sender.encapsulatedKey, ciphertext: sender.seal(payload))
    }

    private func open(_ fixture: SealedFixture, with key: Curve25519.KeyAgreement.PrivateKey) throws -> Data {
        var recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: suite,
            info: info,
            encapsulatedKey: fixture.encapsulatedKey
        )
        return try recipient.open(fixture.ciphertext)
    }
}
