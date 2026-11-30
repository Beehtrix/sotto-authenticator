import Foundation
import Security
import Testing
@testable import SottoAuthenticatorSpike

@MainActor
struct VaultKeyExperimentTests {
    @Test func creationPreservesAnExistingKeyWhenTheMarkerIsMissing() throws {
        try withKey { makeExperiment, query in
            let experiment = makeExperiment()
            #expect(!experiment.hasTestKey)
            experiment.createTestKey()
            #expect(experiment.hasTestKey)

            var lookup = query
            lookup[kSecReturnData as String] = true
            var result: CFTypeRef?
            try #require(SecItemCopyMatching(lookup as CFDictionary, &result) == errSecSuccess)
            #expect(result as? Data == fixtureKey)
            #expect(makeExperiment().hasTestKey)
        }
    }

    @Test func missingKeyPreservesTheEnvelopeUntilExplicitCleanup() throws {
        try withKey { makeExperiment, query in
            let experiment = makeExperiment()
            experiment.createTestKey()
            experiment.encryptFixture()
            try #require(experiment.hasEnvelope)
            try #require(SecItemDelete(query as CFDictionary) == errSecSuccess)
            experiment.decryptFixture()
            #expect(!experiment.hasTestKey)
            #expect(experiment.hasEnvelope)

            experiment.createTestKey()
            #expect(!experiment.hasTestKey)
            #expect(experiment.hasEnvelope)
            #expect(SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound)

            // A later item at this account must survive a fixture-only discard.
            var replacement = query
            replacement[kSecValueData as String] = fixtureKey
            try #require(SecItemAdd(replacement as CFDictionary, nil) == errSecSuccess)
            experiment.deleteTestKey()
            #expect(!experiment.hasEnvelope)
            #expect(SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess)
        }
    }

    @Test(arguments: [16, 24, 31, 33])
    func invalidStoredKeyLeavesTheExistingFixtureIntact(byteCount: Int) throws {
        try withKey { makeExperiment, query in
            let experiment = makeExperiment()
            experiment.createTestKey()
            experiment.encryptFixture()
            try #require(experiment.hasEnvelope)

            let invalidKey = [kSecValueData as String: Data(repeating: 0x43, count: byteCount)]
            try #require(SecItemUpdate(query as CFDictionary, invalidKey as CFDictionary) == errSecSuccess)
            experiment.encryptFixture()
            #expect(experiment.status == "The stored synthetic key is invalid.")
            experiment.decryptFixture(tampered: true)
            #expect(experiment.status == "The stored synthetic key is invalid.")
            #expect(experiment.hasTestKey)
            #expect(experiment.hasEnvelope)

            let originalKey = [kSecValueData as String: fixtureKey]
            try #require(SecItemUpdate(query as CFDictionary, originalKey as CFDictionary) == errSecSuccess)
            experiment.decryptFixture()
            #expect(experiment.status == "Protected decrypt succeeded; synthetic fixture matched.")
            experiment.decryptFixture(tampered: true)
            #expect(experiment.status == "Modified synthetic fixture rejected by AES-GCM authentication.")
        }
    }

    private var fixtureKey: Data { Data(repeating: 0x42, count: 32) }

    private func withKey(_ check: (() -> VaultKeyExperiment, [String: Any]) throws -> Void) throws {
        let service = "dev.getsotto.test." + UUID().uuidString
        let defaults = try #require(UserDefaults(suiteName: service))
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "synthetic-aes-key",
        ]
        var item = query
        item[kSecValueData as String] = fixtureKey
        try #require(SecItemAdd(item as CFDictionary, nil) == errSecSuccess)
        defer {
            SecItemDelete(query as CFDictionary)
            defaults.removePersistentDomain(forName: service)
        }
        try check({ VaultKeyExperiment(defaults: defaults, service: service) }, query)
    }
}
