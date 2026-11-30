import SwiftUI
import UIKit

struct RecoveryPhrasePreview: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.isSceneCaptured) private var isSceneCaptured
    @State private var revealed = false
    @State private var entering = false
    @State private var selectedIndices: [Int] = []
    @State private var entryMatches: Bool?
    @State private var screenshotNotice = false

    private let sampleWords = ["placeholder", "sample", "preview"]
    private let expectedIndices = [1, 2, 0]

    private var canShowWords: Bool { scenePhase == .active && !isSceneCaptured }
    private var showsWords: Bool { revealed && canShowWords }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(entering ? "Practise recovery phrase entry" : "Recovery phrase preview")
                    .font(.title2)
                    .accessibilityAddTraits(.isHeader)

                if isSceneCaptured {
                    Text("Sample words are hidden while the screen is being shared or recorded.")
                }

                if entering {
                    entryContent
                } else {
                    previewContent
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
        .onChange(of: canShowWords) {
            if !canShowWords { clearVisibleWords() }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
            clearVisibleWords()
            screenshotNotice = true
        }
        .onDisappear(perform: clearVisibleWords)
    }

    @ViewBuilder
    private var previewContent: some View {
        Text("This preview uses sample words. Keep real recovery words private and avoid photographing them.")
        Button(showsWords ? "Hide sample words" : "Reveal sample words") {
            if canShowWords { revealed.toggle() }
        }
        .buttonStyle(.borderedProminent)
        .disabled(!canShowWords)

        if showsWords {
            Text(expectedIndices.map { sampleWords[$0] }.joined(separator: " · "))
                .privacySensitive()
        }

        Button("Practise entering the sample words") {
            clearVisibleWords()
            entering = true
        }
        .buttonStyle(.bordered)
    }

    @ViewBuilder
    private var entryContent: some View {
        Text("Choose the sample words in the order shown in the preview. You can choose the same word more than once.")

        if canShowWords {
            Text("\(selectedIndices.count) of \(expectedIndices.count) words selected")
            if !selectedIndices.isEmpty {
                Text(selectedIndices.map { sampleWords[$0] }.joined(separator: " · "))
                    .privacySensitive()
            }

            ForEach(sampleWords.indices, id: \.self) { index in
                Button(sampleWords[index]) {
                    guard canShowWords, selectedIndices.count < expectedIndices.count else { return }
                    selectedIndices.append(index)
                    entryMatches = nil
                }
                .buttonStyle(.bordered)
                .disabled(selectedIndices.count >= expectedIndices.count)
                .accessibilityIdentifier("sample-word-\(index)")
            }

            Button("Undo last word") { selectedIndices = Array(selectedIndices.dropLast()) }
                .disabled(selectedIndices.isEmpty)

            Button("Check sample word order") {
                guard canShowWords, selectedIndices.count == expectedIndices.count else { return }
                entryMatches = selectedIndices == expectedIndices
                selectedIndices.removeAll()
            }
            .buttonStyle(.borderedProminent)
            .disabled(selectedIndices.count != expectedIndices.count)

            if let entryMatches {
                Text(entryMatches ? "The sample words match." : "The sample words differ. Try again.")
            }
        }

        Button("Back to preview") {
            clearVisibleWords()
            entering = false
        }
        .buttonStyle(.bordered)
    }

    private func clearVisibleWords() {
        revealed = false
        selectedIndices.removeAll()
        entryMatches = nil
    }
}
