import Foundation
import Testing

struct LocalVaultDirectoryTests {
    @Test func marksOnlyTheVaultDirectoryAndPreservesItsContentsOnReopen() throws {
        try withApplicationSupport { support in
            let sibling = support.appending(path: "unrelated-document")
            try Data([1]).write(to: sibling)
            let originalPolicy = try exclusion(at: sibling)
            let parentPolicy = try exclusion(at: support)

            var vault = try LocalVaultDirectory.prepare(in: support)
            #expect(try exclusion(at: vault) == true)
            let record = vault.appending(path: "synthetic-record")
            let bytes = Data([1, 2, 3])
            try bytes.write(to: record)

            var cleared = URLResourceValues()
            cleared.isExcludedFromBackup = false
            try vault.setResourceValues(cleared)
            #expect(try exclusion(at: vault) != true)

            let reopened = try LocalVaultDirectory.prepare(in: support)
            #expect(reopened == vault)
            #expect(try exclusion(at: reopened) == true)
            #expect(try Data(contentsOf: record) == bytes)
            #expect(try exclusion(at: sibling) == originalPolicy)
            #expect(try exclusion(at: support) == parentPolicy)
        }
    }

    @Test func preservesAConflictingFile() throws {
        try withApplicationSupport { support in
            let conflict = support.appending(path: "LocalVault")
            let bytes = Data([4, 5, 6])
            try bytes.write(to: conflict)
            #expect(throws: (any Error).self) { try LocalVaultDirectory.prepare(in: support) }
            #expect(try Data(contentsOf: conflict) == bytes)
        }
    }

    @Test func doesNotMarkASymlinkTarget() throws {
        try withApplicationSupport { support in
            let other = support.appending(path: "other")
            try FileManager.default.createDirectory(at: other, withIntermediateDirectories: false)
            let originalPolicy = try exclusion(at: other)
            let link = support.appending(path: "LocalVault")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: other)

            #expect(throws: (any Error).self) { try LocalVaultDirectory.prepare(in: support) }
            #expect(try exclusion(at: other) == originalPolicy)
            #expect(try link.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink == true)
        }
    }

    private func exclusion(at url: URL) throws -> Bool? {
        var fresh = url
        fresh.removeAllCachedResourceValues()
        return try fresh.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
    }

    private func withApplicationSupport(_ check: (URL) throws -> Void) throws {
        let support = URL.applicationSupportDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: support) }
        try check(support)
    }
}
