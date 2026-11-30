import SwiftUI

struct ContentView: View {
    @StateObject private var experiment = ProtectedKeyExperiment()
    @StateObject private var vaultExperiment = VaultKeyExperiment()

    @State private var showingRecoveryPhrasePreview = false
    @State private var preparingDirectory = false
    @State private var directoryStatus = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
            DocumentSaveExperiment()
            Button("Preview recovery phrase protection") {
                showingRecoveryPhrasePreview = true
            }
            .sheet(isPresented: $showingRecoveryPhrasePreview) {
                RecoveryPhrasePreview()
            }
            Button("Check private vault backup setting") {
                preparingDirectory = true
                directoryStatus = ""
                Task {
                    do {
                        _ = try await Task.detached {
                            try LocalVaultDirectory.prepare()
                        }.value
                        directoryStatus = "Backup exclusion is set on the private vault directory."
                    } catch {
                        directoryStatus = "Could not prepare the private vault directory for backup exclusion."
                    }
                    preparingDirectory = false
                }
            }
            .disabled(preparingDirectory)
            if !directoryStatus.isEmpty { Text(directoryStatus) }
            Divider()

            Text("iOS protected key experiment")
                .font(.headline)
            Text("Synthetic Secure Enclave P-256 signing key. No account data or key material is displayed.")
                .multilineTextAlignment(.center)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(experiment.status)
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("protected-key-status")
            Button("Create synthetic key") {
                experiment.createTestKey()
            }
            .disabled(experiment.hasTestKey)
            Button("Authenticate and sign test challenge") {
                experiment.signTestChallenge()
            }
            .disabled(!experiment.hasTestKey)
            Button("Delete synthetic key", role: .destructive) {
                experiment.deleteTestKey()
            }
            .disabled(!experiment.hasTestKey)

            Divider()

            Text("Temporary native vault-key experiment")
                .font(.headline)
            Text("Uses a synthetic AES key protected by Keychain user presence. The key enters app memory after authentication; the encrypted fixture remains in memory only.")
                .multilineTextAlignment(.center)
                .font(.caption)
                .foregroundStyle(.secondary)
            Button("Create synthetic AES key") {
                vaultExperiment.createTestKey()
            }
            .disabled(vaultExperiment.hasTestKey || vaultExperiment.hasEnvelope)
            Button("Authenticate and encrypt fixture") {
                vaultExperiment.encryptFixture()
            }
            .disabled(!vaultExperiment.hasTestKey)
            Button("Authenticate and decrypt fixture") {
                vaultExperiment.decryptFixture()
            }
            .disabled(!vaultExperiment.hasTestKey || !vaultExperiment.hasEnvelope)
            Button("Authenticate and reject modified fixture") {
                vaultExperiment.decryptFixture(tampered: true)
            }
            .disabled(!vaultExperiment.hasTestKey || !vaultExperiment.hasEnvelope)
            Button(vaultExperiment.hasEnvelope && !vaultExperiment.hasTestKey
                   ? "Discard unreadable synthetic fixture" : "Delete synthetic AES key", role: .destructive) {
                vaultExperiment.deleteTestKey()
            }
            .disabled(!vaultExperiment.hasTestKey && !vaultExperiment.hasEnvelope)
            Text(vaultExperiment.status)
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("vault-key-status")
            }
            .padding(24)
        }
    }
}
