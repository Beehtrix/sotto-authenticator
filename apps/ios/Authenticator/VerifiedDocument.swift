import CryptoKit
import Foundation

enum VerifiedDocument {
    static func check(
        at destination: URL,
        against expected: Data,
        close: (FileHandle) throws -> Void = { try $0.close() }
    ) throws {
        let accessing = destination.startAccessingSecurityScopedResource()
        defer {
            if accessing { destination.stopAccessingSecurityScopedResource() }
        }

        var coordinationError: NSError?
        var result: Result<Void, Error>?
        NSFileCoordinator().coordinate(readingItemAt: destination, options: [], error: &coordinationError) { url in
            result = Result {
                let file = try FileHandle(forReadingFrom: url)
                do {
                    try verifyContents(of: file, against: expected)
                } catch {
                    try? close(file)
                    throw error
                }
                try close(file)
            }
        }
        if let coordinationError { throw coordinationError }
        guard let result else { throw CocoaError(.fileReadUnknown) }
        try result.get()
    }

    private static func verifyContents(of file: FileHandle, against expected: Data) throws {
        var remaining = expected.count
        var digest = SHA256()
        while remaining > 0 {
            guard let chunk = try file.read(upToCount: min(remaining, 8192)), !chunk.isEmpty else {
                throw CocoaError(.fileReadCorruptFile)
            }
            digest.update(data: chunk)
            remaining -= chunk.count
        }
        guard try file.read(upToCount: 1).map(\.isEmpty) ?? true,
              digest.finalize() == SHA256.hash(data: expected) else {
            throw CocoaError(.fileReadCorruptFile)
        }
    }
}
