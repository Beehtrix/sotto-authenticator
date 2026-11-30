import Foundation
import Testing

struct VerifiedDocumentTests {
    private let fixture = Data((0..<16_385).map { UInt8(truncatingIfNeeded: $0) })

    @Test func verifiesMultipleChunksAndEmptyFiles() throws {
        for bytes in [fixture, Data()] {
            try withSavedFile(bytes) { url in
                try VerifiedDocument.check(at: url, against: bytes)
            }
        }
    }

    @Test func rejectsTruncationTrailingBytesAndSameLengthCorruption() throws {
        var changed = fixture
        changed[8192] ^= 1
        for saved in [fixture.dropLast(), fixture + Data([0]), changed] {
            try withSavedFile(saved) { url in
                #expect(throws: CocoaError(.fileReadCorruptFile)) {
                    try VerifiedDocument.check(at: url, against: fixture)
                }
            }
        }
    }

    @Test func requiresAReadableDestination() throws {
        try withSavedFile(fixture) { url in
            try FileManager.default.removeItem(at: url)
            #expect(throws: (any Error).self) {
                try VerifiedDocument.check(at: url, against: fixture)
            }
        }
    }

    private func withSavedFile(_ bytes: Data, check: (URL) throws -> Void) throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "fixture.bin")
        try bytes.write(to: url)
        try check(url)
    }
}
