import SwiftUI
import UniformTypeIdentifiers

struct DocumentSaveExperiment: View {
    nonisolated private static let fixture = Data("Sotto Authenticator synthetic save fixture\n".utf8)
    @State private var showingPicker = false
    @State private var verifying = false
    @State private var status = ""

    var body: some View {
        Button("Save synthetic test document") {
            status = ""
            showingPicker = true
        }
        .disabled(showingPicker || verifying)
        .fileExporter(isPresented: $showingPicker, item: Self.fixture, contentTypes: [.data],
                      defaultFilename: "sotto-test-document.bin") { result in
            guard case let .success(destination) = result else {
                status = "Save failed."
                return
            }
            verifying = true
            status = "Checking the saved document…"
            Task {
                do {
                    try await Task.detached {
                        try VerifiedDocument.check(at: destination, against: Self.fixture)
                    }.value
                    status = "Synthetic document saved and verified."
                } catch {
                    status = "Save failed. The selected document could not be verified."
                }
                verifying = false
            }
        } onCancellation: {
            status = "Save cancelled."
        }

        if !status.isEmpty { Text(status) }
    }
}
