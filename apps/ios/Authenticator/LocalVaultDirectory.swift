import Foundation

enum LocalVaultDirectory {
    enum PreparationError: Error {
        case unexpectedItem
        case exclusionUnavailable
    }

    static func prepare(in applicationSupport: URL = .applicationSupportDirectory) throws -> URL {
        var directory = applicationSupport.appending(path: "LocalVault", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let kind = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard kind.isDirectory == true, kind.isSymbolicLink == false else {
            throw PreparationError.unexpectedItem
        }

        var policy = URLResourceValues()
        policy.isExcludedFromBackup = true
        try directory.setResourceValues(policy)
        directory.removeAllCachedResourceValues()
        guard try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true else {
            throw PreparationError.exclusionUnavailable
        }
        return directory
    }
}
