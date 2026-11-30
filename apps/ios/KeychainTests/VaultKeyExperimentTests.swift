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
