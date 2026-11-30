import SwiftUI
import UIKit

struct RecoveryPhrasePreview: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.isSceneCaptured) private var isSceneCaptured
    @State private var revealed = false
    @State private var screenshotNotice = false

    private var canReveal: Bool { scenePhase == .active && !isSceneCaptured }
    private var showsWords: Bool { revealed && canReveal }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Recovery phrase preview")
                    .font(.title2)
                    .accessibilityAddTraits(.isHeader)
                Text("This preview uses sample words. Keep real recovery words private and avoid photographing them.")

                if isSceneCaptured {
                    Text("Sample words are hidden while the screen is being shared or recorded.")
                }

                Button(showsWords ? "Hide sample words" : "Reveal sample words") {
                    if canReveal { revealed.toggle() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canReveal)

                if showsWords {
                    Text("sample · preview · placeholder")
                        .privacySensitive()
                }

                if screenshotNotice {
                    Text("A screenshot was taken. Screenshots can contain recovery words.")
                }

                Button("Close preview") { dismiss() }
                    .buttonStyle(.bordered)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(24)
        }
        .onChange(of: canReveal) {
            if !canReveal { revealed = false }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
            revealed = false
            screenshotNotice = true
        }
        .onDisappear { revealed = false }
    }
}
