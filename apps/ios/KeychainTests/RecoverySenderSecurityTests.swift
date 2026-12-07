import CryptoKit
import Foundation
import Security
import Testing

struct RecoverySenderSecurityTests {
    private let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
    private let info = Data("sotto synthetic iOS recovery sender".utf8)
    private let framing = Data("synthetic recovery framing".utf8)
    // The decoded entropy of the public 24-word BIP-39 fixture.
    private let entropy = Data(repeating: 0, count: 32)

    @Test func opensTheBackupFromARecoveryAuthorisedSecurityFrameworkKey() throws {
        let payload = Data("synthetic recovery payload".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        let backup = try sealAndSign(payload, to: recoveryKey.publicKey)
        let proof = try recoveryAuthority(from: entropy).signature(for: authorisationInput(backup.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey
        #expect(try open(backup, proof: proof, authority: authority, with: recoveryKey) == payload)

        var changedEncapsulation = backup
        changedEncapsulation.encapsulation[backup.encapsulation.startIndex] ^= 1
        #expect(throws: BackupVerificationError.invalidSignature) {
            try open(changedEncapsulation, proof: proof, authority: authority, with: recoveryKey)
        }

        var changedCiphertext = backup
        changedCiphertext.ciphertext[backup.ciphertext.startIndex] ^= 1
        #expect(throws: BackupVerificationError.invalidSignature) {
            try open(changedCiphertext, proof: proof, authority: authority, with: recoveryKey)
        }

        let differentAuthority = try recoveryAuthority(from: Data(repeating: 0xff, count: 32)).publicKey
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try open(backup, proof: proof, authority: differentAuthority, with: recoveryKey)
        }

        let differentSenderDer = P256.Signing.PrivateKey().publicKey.derRepresentation
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try authorisedSender(differentSenderDer, proof: proof, authority: authority)
        }
    }

    @Test func replacingTheSigningKeyRequiresANewAuthorisation() throws {
        let originalPayload = Data("before signing-key rotation".utf8)
        let replacementPayload = Data("after signing-key rotation".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        let original = try sealAndSign(originalPayload, to: recoveryKey.publicKey)
        let replacement = try sealAndSign(replacementPayload, to: recoveryKey.publicKey)
        let enrolmentKey = try recoveryAuthority(from: entropy)
        let originalProof = try enrolmentKey.signature(for: authorisationInput(original.publicKeyDer))
        let replacementProof = try enrolmentKey.signature(for: authorisationInput(replacement.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey

        let reopenedReplacement = try open(replacement, proof: replacementProof, authority: authority, with: recoveryKey)
        #expect(reopenedReplacement == replacementPayload)
        #expect(try open(original, proof: originalProof, authority: authority, with: recoveryKey) == originalPayload)
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try open(replacement, proof: originalProof, authority: authority, with: recoveryKey)
        }
        #expect(throws: BackupVerificationError.invalidAuthorisation) {
            try open(original, proof: replacementProof, authority: authority, with: recoveryKey)
        }
    }

    @Test func aSignedRevocationStopsRestoreForTheNamedSender() throws {
        let originalPayload = Data("original synthetic backup".utf8)
        let replacementPayload = Data("replacement synthetic backup".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        let original = try sealAndSign(originalPayload, to: recoveryKey.publicKey)
        let replacement = try sealAndSign(replacementPayload, to: recoveryKey.publicKey)
        let enrolmentKey = try recoveryAuthority(from: entropy)
        let originalProof = try enrolmentKey.signature(for: authorisationInput(original.publicKeyDer))
        let replacementProof = try enrolmentKey.signature(for: authorisationInput(replacement.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey
        let originalSender = try P256.Signing.PublicKey(derRepresentation: original.publicKeyDer)
        let replacementSender = try P256.Signing.PublicKey(derRepresentation: replacement.publicKeyDer)
        let revocation = try signedCheckpoint(sequence: 2, revokedSenders: [originalSender], authority: enrolmentKey)

        #expect(try open(original, proof: originalProof, authority: authority, with: recoveryKey) == originalPayload)

        #expect(throws: BackupVerificationError.revokedSender) {
            try open(original, proof: originalProof, authority: authority, revocation: revocation, with: recoveryKey)
        }
        let openedReplacement = try open(
            replacement, proof: replacementProof, authority: authority,
            revocation: revocation, requiredCheckpoint: .minimumSequence(2), with: recoveryKey
        )
        #expect(openedReplacement == replacementPayload)

        let retargeted = RevocationCheckpoint(sequence: 2, revokedSenders: [replacementSender], proof: revocation.proof)
        #expect(throws: BackupVerificationError.invalidRevocation) {
            try open(replacement, proof: replacementProof, authority: authority, revocation: retargeted, with: recoveryKey)
        }
        let wrongPurpose = RevocationCheckpoint(sequence: 2, revokedSenders: [originalSender], proof: originalProof)
        #expect(throws: BackupVerificationError.invalidRevocation) {
            try open(original, proof: originalProof, authority: authority, revocation: wrongPurpose, with: recoveryKey)
        }
    }

    @Test func restoreRejectsASignedCheckpointOlderThanLocalHistory() throws {
        let payload = Data("synthetic backup before sender revocation".utf8)
        let recoveryKey = Curve25519.KeyAgreement.PrivateKey()
        let backup = try sealAndSign(payload, to: recoveryKey.publicKey)
        let enrolmentKey = try recoveryAuthority(from: entropy)
        let proof = try enrolmentKey.signature(for: authorisationInput(backup.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey
        let sender = try P256.Signing.PublicKey(derRepresentation: backup.publicKeyDer)
        let oldestAcceptedSequence: UInt64 = 2
        let older = try signedCheckpoint(sequence: 1, revokedSenders: [], authority: enrolmentKey)
        let current = try signedCheckpoint(sequence: 2, revokedSenders: [sender], authority: enrolmentKey)

        #expect(try open(backup, proof: proof, authority: authority, revocation: older, with: recoveryKey) == payload)
        #expect(throws: BackupVerificationError.staleRevocation) {
            try open(
                backup, proof: proof, authority: authority, revocation: older,
                requiredCheckpoint: .minimumSequence(oldestAcceptedSequence), with: recoveryKey
            )
        }
        #expect(throws: BackupVerificationError.missingRevocation) {
            try open(
                backup, proof: proof, authority: authority,
                requiredCheckpoint: .minimumSequence(oldestAcceptedSequence), with: recoveryKey
            )
        }
        let relabelled = RevocationCheckpoint(sequence: 2, revokedSenders: [], proof: older.proof)
        #expect(throws: BackupVerificationError.invalidRevocation) {
            try open(
                backup, proof: proof, authority: authority, revocation: relabelled,
                requiredCheckpoint: .minimumSequence(oldestAcceptedSequence), with: recoveryKey
            )
        }
        #expect(throws: BackupVerificationError.revokedSender) {
            try open(
                backup, proof: proof, authority: authority, revocation: current,
                requiredCheckpoint: .minimumSequence(oldestAcceptedSequence), with: recoveryKey
            )
        }
    }

    @Test func keychainPreservesTheLatestVerifiedCheckpoint() throws {
        let recipient = Curve25519.KeyAgreement.PrivateKey()
        let backup = try sealAndSign(Data("synthetic backup before revocation".utf8), to: recipient.publicKey)
        let enrolment = try recoveryAuthority(from: entropy)
        let proof = try enrolment.signature(for: authorisationInput(backup.publicKeyDer))
        let authority = try recoveryAuthority(from: entropy).publicKey
        let sender = try P256.Signing.PublicKey(derRepresentation: backup.publicKeyDer)
        let older = try signedCheckpoint(sequence: 1, revokedSenders: [], authority: enrolment)
        let current = try signedCheckpoint(sequence: 2, revokedSenders: [sender], authority: enrolment)
        let namespace = "dev.getsotto.test.revocation-history.\(UUID().uuidString)"
        let history = CheckpointHistory(namespace: namespace, authority: authority)
        defer { SecItemDelete(history.query as CFDictionary) }

        #expect(try history.minimumSequence() == nil)
        try remember(older, in: history)
        #expect(try history.minimumSequence() == 1)
        try remember(current, in: history)

        let reopened = CheckpointHistory(namespace: namespace, authority: authority)
        #expect(try reopened.minimumSequence() == 2)
        #expect(throws: BackupVerificationError.staleRevocation) {
            try remember(older, in: reopened)
        }
        let relabelled = RevocationCheckpoint(sequence: 3, revokedSenders: [sender], proof: current.proof)
        #expect(throws: BackupVerificationError.invalidRevocation) {
            try remember(relabelled, in: reopened)
        }
        #expect(try reopened.minimumSequence() == 2)

        let otherAuthority = try recoveryAuthority(from: Data(repeating: 0xff, count: 32)).publicKey
        #expect(try CheckpointHistory(namespace: namespace, authority: otherAuthority).minimumSequence() == nil)

        let stored = try reopened.read()
        let recorded = try #require(stored)
        #expect(recorded.digest == Data(checkpointDigest(current)))
        #expect(throws: BackupVerificationError.staleRevocation) {
            try open(
                backup, proof: proof, authority: authority, revocation: older,
                requiredCheckpoint: .recorded(recorded), with: recipient
            )
        }
    }

    @Test func freshHistoryRequiresThePinnedSignedCheckpoint() throws {
        let enrolment = try recoveryAuthority(from: entropy)
        let authority = enrolment.publicKey
        let recipient = Curve25519.KeyAgreement.PrivateKey()
        let oldPayload = Data("synthetic backup from the original sender".utf8)
        let replacementPayload = Data("synthetic backup from the replacement sender".utf8)
        let original = try sealAndSign(oldPayload, to: recipient.publicKey)
        let replacement = try sealAndSign(replacementPayload, to: recipient.publicKey)
        let originalProof = try enrolment.signature(for: authorisationInput(original.publicKeyDer))
        let replacementProof = try enrolment.signature(for: authorisationInput(replacement.publicKeyDer))
        let revokedSender = try P256.Signing.PublicKey(derRepresentation: original.publicKeyDer)
        let older = try signedCheckpoint(sequence: 1, revokedSenders: [], authority: enrolment)
        let current = try signedCheckpoint(sequence: 2, revokedSenders: [revokedSender], authority: enrolment)
        let differentAtSameSequence = try signedCheckpoint(sequence: 2, revokedSenders: [], authority: enrolment)
        let trustedDigest = checkpointDigest(current)
        let namespace = "dev.getsotto.test.revocation-bootstrap.\(UUID().uuidString)"
        let history = CheckpointHistory(namespace: namespace, authority: authority)
        defer { SecItemDelete(history.query as CFDictionary) }

        #expect(try history.minimumSequence() == nil)
        for candidate in [older, differentAtSameSequence] {
            #expect(throws: BackupVerificationError.checkpointDigestMismatch) {
                try rememberPinnedCheckpoint(candidate, matching: trustedDigest, in: history)
            }
            #expect(try history.minimumSequence() == nil)
        }

        let wrongProof = RevocationCheckpoint(
            sequence: current.sequence, revokedSenders: current.revokedSenders, proof: older.proof
        )
        #expect(throws: BackupVerificationError.invalidRevocation) {
            try rememberPinnedCheckpoint(wrongProof, matching: trustedDigest, in: history)
        }
        #expect(try history.minimumSequence() == nil)

        try rememberPinnedCheckpoint(current, matching: trustedDigest, in: history)
        let reopenedHistory = CheckpointHistory(namespace: namespace, authority: authority)
        let stored = try reopenedHistory.read()
        let recorded = try #require(stored)
        #expect(recorded.sequence == current.sequence)
        #expect(recorded.digest == Data(trustedDigest))

        try remember(current, in: reopenedHistory)
        #expect(throws: BackupVerificationError.conflictingRevocation) {
            try remember(differentAtSameSequence, in: reopenedHistory)
        }
        #expect(try reopenedHistory.read() == recorded)
        #expect(throws: BackupVerificationError.conflictingRevocation) {
            try open(
                original, proof: originalProof, authority: authority, revocation: differentAtSameSequence,
                requiredCheckpoint: .recorded(recorded), with: recipient
            )
        }
        #expect(throws: BackupVerificationError.staleRevocation) {
            try open(
                original, proof: originalProof, authority: authority, revocation: older,
                requiredCheckpoint: .recorded(recorded), with: recipient
            )
        }
        #expect(throws: BackupVerificationError.revokedSender) {
            try open(
                original, proof: originalProof, authority: authority, revocation: current,
                requiredCheckpoint: .recorded(recorded), with: recipient
            )
        }
        let reopened = try open(
            replacement, proof: replacementProof, authority: authority, revocation: current,
            requiredCheckpoint: .recorded(recorded), with: recipient
        )
        #expect(reopened == replacementPayload)
    }

    @Test(arguments: [false, true])
    func keychainRejectsALowerCheckpointAfterAnInterleavedWrite(startsWithHistory: Bool) throws {
        let enrolment = try recoveryAuthority(from: entropy)
        let namespace = "dev.getsotto.test.revocation-history.\(UUID().uuidString)"
        let history = CheckpointHistory(namespace: namespace, authority: enrolment.publicKey)
        let otherWriter = CheckpointHistory(namespace: namespace, authority: enrolment.publicKey)
        defer { SecItemDelete(history.query as CFDictionary) }

        let startingSequence: UInt64? = startsWithHistory ? 1 : nil
        if let startingSequence {
            try remember(signedCheckpoint(sequence: startingSequence, revokedSenders: [], authority: enrolment), in: history)
        }
        let lower = try signedCheckpoint(sequence: 2, revokedSenders: [], authority: enrolment)
        let higher = try signedCheckpoint(sequence: 3, revokedSenders: [], authority: enrolment)

        #expect(throws: BackupVerificationError.staleRevocation) {
            try remember(lower, in: history) { previous in
                if previous == startingSequence {
                    try remember(higher, in: otherWriter)
                }
            }
        }
        #expect(try history.minimumSequence() == 3)
    }

    @Test(arguments: [false, true])
    func keychainRetriesAHigherCheckpointAfterAnInterleavedWrite(startsWithHistory: Bool) throws {
        let enrolment = try recoveryAuthority(from: entropy)
        let namespace = "dev.getsotto.test.revocation-history.\(UUID().uuidString)"
        let history = CheckpointHistory(namespace: namespace, authority: enrolment.publicKey)
        let otherWriter = CheckpointHistory(namespace: namespace, authority: enrolment.publicKey)
        defer { SecItemDelete(history.query as CFDictionary) }

        let startingSequence: UInt64? = startsWithHistory ? 1 : nil
        if let startingSequence {
            try remember(signedCheckpoint(sequence: startingSequence, revokedSenders: [], authority: enrolment), in: history)
        }
        let lower = try signedCheckpoint(sequence: 2, revokedSenders: [], authority: enrolment)
        let higher = try signedCheckpoint(sequence: 3, revokedSenders: [], authority: enrolment)

        var observedSequences: [UInt64?] = []
        try remember(higher, in: history) { previous in
            observedSequences.append(previous)
            if previous == startingSequence {
                try remember(lower, in: otherWriter)
            }
        }
        #expect(observedSequences == [startingSequence, lower.sequence])
        #expect(try history.minimumSequence() == 3)
    }

    private static var relaunchRun: String? {
        ProcessInfo.processInfo.environment["SOTTO_REVOCATION_RELAUNCH_RUN"]
    }

    @Test(.enabled(if: RecoverySenderSecurityTests.relaunchRun != nil))
    func writesCheckpointBeforeAppRelaunch() throws {
        let enrolment = try recoveryAuthority(from: entropy)
        let history = try relaunchHistory(authority: enrolment.publicKey)
        #expect(try history.minimumSequence() == nil)
        let checkpoint = try signedCheckpoint(sequence: 2, revokedSenders: [], authority: enrolment)
        try remember(checkpoint, in: history)
        #expect(try history.minimumSequence() == 2)
        print("Sotto revocation relaunch \(#function) pid=\(ProcessInfo.processInfo.processIdentifier)")
    }

    @Test(.enabled(if: RecoverySenderSecurityTests.relaunchRun != nil))
    func readsCheckpointAfterAppRelaunch() throws {
        let enrolment = try recoveryAuthority(from: entropy)
        let authority = enrolment.publicKey
        let history = try relaunchHistory(authority: authority)
        defer { SecItemDelete(history.query as CFDictionary) }

        let stored = try history.read()
        let recorded = try #require(stored)
        #expect(recorded.sequence == 2)

        let payload = Data("synthetic backup for relaunch".utf8)
        let recipient = Curve25519.KeyAgreement.PrivateKey()
        let backup = try sealAndSign(payload, to: recipient.publicKey)
        let proof = try enrolment.signature(for: authorisationInput(backup.publicKeyDer))
        let older = try signedCheckpoint(sequence: 1, revokedSenders: [], authority: enrolment)
        #expect(try open(backup, proof: proof, authority: authority, revocation: older, with: recipient) == payload)
        #expect(throws: BackupVerificationError.staleRevocation) {
            try open(
                backup, proof: proof, authority: authority, revocation: older,
                requiredCheckpoint: .recorded(recorded), with: recipient
            )
        }
        let sender = try P256.Signing.PublicKey(derRepresentation: backup.publicKeyDer)
        let conflict = try signedCheckpoint(sequence: 2, revokedSenders: [sender], authority: enrolment)
        #expect(throws: BackupVerificationError.conflictingRevocation) {
            try open(
                backup, proof: proof, authority: authority, revocation: conflict,
                requiredCheckpoint: .recorded(recorded), with: recipient
            )
        }
        let current = try signedCheckpoint(sequence: 2, revokedSenders: [], authority: enrolment)
        #expect(try open(
            backup, proof: proof, authority: authority, revocation: current,
            requiredCheckpoint: .recorded(recorded), with: recipient
        ) == payload)
        print("Sotto revocation relaunch \(#function) pid=\(ProcessInfo.processInfo.processIdentifier)")
    }

    private func relaunchHistory(authority: Curve25519.Signing.PublicKey) throws -> CheckpointHistory {
        let run = try #require(Self.relaunchRun)
        return CheckpointHistory(namespace: "dev.getsotto.test.revocation-relaunch.\(run)", authority: authority)
    }

    private struct SignedBackup {
        var encapsulation: Data
        var ciphertext: Data
        let publicKeyDer: Data
        let signatureDer: Data
    }

    private struct RevocationCheckpoint {
        let sequence: UInt64
        let revokedSenders: [P256.Signing.PublicKey]
        let proof: Data
    }

    private struct CheckpointIdentity: Equatable {
        let sequence: UInt64
        let digest: Data

        var encoded: Data {
            withUnsafeBytes(of: sequence.bigEndian) { Data($0) } + digest
        }
    }

    private enum RequiredCheckpoint {
        case minimumSequence(UInt64)
        case recorded(CheckpointIdentity)

        var sequence: UInt64 {
            switch self {
            case .minimumSequence(let sequence): return sequence
            case .recorded(let identity): return identity.sequence
            }
        }
    }

    private struct CheckpointHistory {
        let namespace: String
        let authority: Curve25519.Signing.PublicKey

        var query: [String: Any] {
            [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: namespace,
                kSecAttrAccount as String: authority.rawRepresentation.base64EncodedString(),
                kSecAttrSynchronizable as String: false,
            ]
        }

        func minimumSequence() throws -> UInt64? {
            try read()?.sequence
        }

        func read() throws -> CheckpointIdentity? {
            var lookup = query
            lookup[kSecReturnAttributes as String] = true
            lookup[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            let status = SecItemCopyMatching(lookup as CFDictionary, &result)
            if status == errSecItemNotFound {
                return nil
            }
            try #require(status == errSecSuccess)
            let attributes = try #require(result as? [String: Any])
            let data = try #require(attributes[kSecAttrGeneric as String] as? Data)
            let sequenceByteCount = MemoryLayout<UInt64>.size
            try #require(data.count == sequenceByteCount + SHA256.Digest.byteCount)
            let sequence = data.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(as: UInt64.self)) }
            return CheckpointIdentity(sequence: sequence, digest: Data(data.dropFirst(sequenceByteCount)))
        }

        func write(_ identity: CheckpointIdentity, replacing previous: CheckpointIdentity?) throws -> Bool {
            let value = identity.encoded
            var item = query
            if let previous {
                // Match the full record so the update only replaces the checkpoint this writer read.
                item[kSecAttrGeneric as String] = previous.encoded
                let update = [kSecAttrGeneric as String: value]
                let status = SecItemUpdate(item as CFDictionary, update as CFDictionary)
                if status == errSecItemNotFound {
                    return false
                }
                try #require(status == errSecSuccess)
            } else {
                item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                item[kSecAttrGeneric as String] = value
                item[kSecValueData as String] = Data()
                let status = SecItemAdd(item as CFDictionary, nil)
                if status == errSecDuplicateItem {
                    return false
                }
                try #require(status == errSecSuccess)
            }
            return true
        }
    }

    private func remember(
        _ checkpoint: RevocationCheckpoint,
        in history: CheckpointHistory,
        beforeWrite: (UInt64?) throws -> Void = { _ in }
    ) throws {
        while true {
            let previous = try history.read()
            let verified = try verifyCheckpoint(
                checkpoint, authority: history.authority, required: previous.map { .recorded($0) }
            )
            if verified == previous {
                return
            }
            try beforeWrite(previous?.sequence)
            if try history.write(verified, replacing: previous) {
                return
            }
        }
    }

    private func rememberPinnedCheckpoint(
        _ checkpoint: RevocationCheckpoint,
        matching trustedDigest: SHA256.Digest,
        in history: CheckpointHistory
    ) throws {
        // The signed sequence alone cannot distinguish two checkpoints with different revoked senders.
        guard checkpointDigest(checkpoint) == trustedDigest else {
            throw BackupVerificationError.checkpointDigestMismatch
        }
        try remember(checkpoint, in: history)
    }

    private func checkpointDigest(_ checkpoint: RevocationCheckpoint) -> SHA256.Digest {
        SHA256.hash(data: revocationInput(sequence: checkpoint.sequence, revokedSenders: checkpoint.revokedSenders))
    }

    private func sealAndSign(
        _ payload: Data,
        to recipient: Curve25519.KeyAgreement.PublicKey
    ) throws -> SignedBackup {
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: suite, info: info)
        let encapsulation = sender.encapsulatedKey
        let ciphertext = try sender.seal(payload, authenticating: framing)
        let (publicKeyDer, signatureDer) = try signWithDisposableKey(
            signatureInput(encapsulation: encapsulation, ciphertext: ciphertext)
        )
        return SignedBackup(
            encapsulation: encapsulation,
            ciphertext: ciphertext,
            publicKeyDer: publicKeyDer,
            signatureDer: signatureDer
        )
    }

    private func open(
        _ backup: SignedBackup,
        proof: Data,
        authority: Curve25519.Signing.PublicKey,
        revocation: RevocationCheckpoint? = nil,
        requiredCheckpoint: RequiredCheckpoint? = nil,
        with recipientPrivate: Curve25519.KeyAgreement.PrivateKey
    ) throws -> Data {
        let publicKey = try authorisedSender(backup.publicKeyDer, proof: proof, authority: authority)
        if let revocation {
            _ = try verifyCheckpoint(revocation, authority: authority, required: requiredCheckpoint)
            let senderPoint = publicKey.x963Representation
            if revocation.revokedSenders.contains(where: { $0.x963Representation == senderPoint }) {
                throw BackupVerificationError.revokedSender
            }
        } else if requiredCheckpoint != nil {
            throw BackupVerificationError.missingRevocation
        }
        let signature = try P256.Signing.ECDSASignature(derRepresentation: backup.signatureDer)
        guard publicKey.isValidSignature(
            signature,
            for: signatureInput(encapsulation: backup.encapsulation, ciphertext: backup.ciphertext)
        ) else {
            throw BackupVerificationError.invalidSignature
        }
        var recipient = try HPKE.Recipient(
            privateKey: recipientPrivate,
            ciphersuite: suite,
            info: info,
            encapsulatedKey: backup.encapsulation
        )
        return try recipient.open(backup.ciphertext, authenticating: framing)
    }

    private func verifyCheckpoint(
        _ checkpoint: RevocationCheckpoint,
        authority: Curve25519.Signing.PublicKey,
        required: RequiredCheckpoint?
    ) throws -> CheckpointIdentity {
        let input = revocationInput(sequence: checkpoint.sequence, revokedSenders: checkpoint.revokedSenders)
        guard authority.isValidSignature(checkpoint.proof, for: input) else {
            throw BackupVerificationError.invalidRevocation
        }
        let identity = CheckpointIdentity(sequence: checkpoint.sequence, digest: Data(SHA256.hash(data: input)))
        if let required {
            guard identity.sequence >= required.sequence else {
                throw BackupVerificationError.staleRevocation
            }
            if case .recorded(let previous) = required, identity.sequence == previous.sequence, identity != previous {
                throw BackupVerificationError.conflictingRevocation
            }
        }
        return identity
    }

    private enum BackupVerificationError: Error {
        case invalidAuthorisation
        case invalidRevocation
        case checkpointDigestMismatch
        case missingRevocation
        case staleRevocation
        case conflictingRevocation
        case revokedSender
        case invalidSignature
    }

    private func recoveryAuthority(from entropy: Data) throws -> Curve25519.Signing.PrivateKey {
        let seed = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: entropy),
            salt: Data(),
            info: Data("org.getsotto.sotto-authenticator/recovery-sender-authority/ed25519".utf8),
            outputByteCount: 32
        )
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed.withUnsafeBytes { Data($0) })
    }

    private func authorisationInput(_ publicKeyDer: Data) -> Data {
        Data("sotto synthetic recovery P-256 sender authorisation v1".utf8) + publicKeyDer
    }

    private func signedCheckpoint(
        sequence: UInt64,
        revokedSenders: [P256.Signing.PublicKey],
        authority: Curve25519.Signing.PrivateKey
    ) throws -> RevocationCheckpoint {
        let proof = try authority.signature(for: revocationInput(sequence: sequence, revokedSenders: revokedSenders))
        return RevocationCheckpoint(sequence: sequence, revokedSenders: revokedSenders, proof: proof)
    }

    private func revocationInput(sequence: UInt64, revokedSenders: [P256.Signing.PublicKey]) -> Data {
        var input = Data("sotto synthetic recovery P-256 revocation checkpoint v1".utf8)
        input.append(withUnsafeBytes(of: sequence.bigEndian) { Data($0) })
        // Each uncompressed P-256 point has a fixed width and identifies the sender across encodings.
        for sender in revokedSenders {
            input.append(sender.x963Representation)
        }
        return input
    }

    private func authorisedSender(
        _ publicKeyDer: Data,
        proof: Data,
        authority: Curve25519.Signing.PublicKey
    ) throws -> P256.Signing.PublicKey {
        guard authority.isValidSignature(proof, for: authorisationInput(publicKeyDer)) else {
            throw BackupVerificationError.invalidAuthorisation
        }
        return try P256.Signing.PublicKey(derRepresentation: publicKeyDer)
    }

    private func signatureInput(encapsulation: Data, ciphertext: Data) -> Data {
        // Match the Android signing probe's context and fixed-size X25519 encapsulation.
        Data("sotto synthetic P-256 recovery sender v1".utf8) + encapsulation + ciphertext
    }

    private func signWithDisposableKey(_ input: Data) throws -> (publicKeyDer: Data, signatureDer: Data) {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: false,
        ]
        let privateKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try #require(SecKeyCopyPublicKey(privateKey))
        let publicBytes = try #require(SecKeyCopyExternalRepresentation(publicKey, nil))
        let encodedPublicKey = try P256.Signing.PublicKey(x963Representation: publicBytes as Data)
        let signature = try #require(SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            input as CFData,
            nil
        ))
        return (encodedPublicKey.derRepresentation, signature as Data)
    }
}
