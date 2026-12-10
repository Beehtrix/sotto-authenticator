//! Synthetic handoff from an available device with an independently trusted signing key.

use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};

use super::super::{hex, sender_thumbprint};
use super::{
    fixture_authority, run_writer, shared_revocation_checkpoint, signed_at,
    synthetic_sender_authority, CheckpointError, CheckpointHistory, CheckpointIdentity,
    CheckpointStageError, SignedRevocationCheckpoint, CHILD_DATABASE, INTERRUPTED_EXIT,
};

const HANDOFF_CONTEXT: &[u8] = b"sotto synthetic revocation checkpoint handoff v1";
const SOURCE_PIN_REPLACEMENT_CONTEXT: &[u8] =
    b"sotto synthetic checkpoint handoff source replacement v1";
const HANDOFF_REQUEST_BYTES: usize = 32 + 32;
const HANDOFF_RESPONSE_BYTES: usize = 8 + 32 + 64;
const SOURCE_PIN_REPLACEMENT_BYTES: usize = 32 + 32 + 64;
const MAX_HANDOFF_REVOKED_SENDERS: u8 = 64;
const RETAINED_PINS_FILE_NAME: &str = "retained-pins.sqlite";
const RETAINED_CHECKPOINTS_FILE_NAME: &str = "retained-checkpoints.sqlite";
const SOURCE_PIN_REPLACEMENT_FILE_NAME: &str = "replacement.bin";

struct HandoffRequest {
    authority: VerifyingKey,
    challenge: [u8; 32],
}

impl HandoffRequest {
    fn to_bytes(&self) -> [u8; HANDOFF_REQUEST_BYTES] {
        let mut bytes = [0; HANDOFF_REQUEST_BYTES];
        let (authority, challenge) = bytes.split_at_mut(32);
        authority.copy_from_slice(self.authority.as_bytes());
        challenge.copy_from_slice(&self.challenge);
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (authority, challenge) = bytes.split_first_chunk::<32>()?;
        Some(Self {
            authority: VerifyingKey::from_bytes(authority).ok()?,
            challenge: challenge.try_into().ok()?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TrustedSourcePin {
    authority: VerifyingKey,
    thumbprint: [u8; 32],
}

impl TrustedSourcePin {
    fn for_source(authority: VerifyingKey, trusted_source: &VerifyingKey) -> Self {
        Self {
            authority,
            thumbprint: sender_thumbprint(trusted_source),
        }
    }
}

struct SourcePinReplacement {
    pin: TrustedSourcePin,
    authorisation: Signature,
}

impl SourcePinReplacement {
    fn to_bytes(&self) -> [u8; SOURCE_PIN_REPLACEMENT_BYTES] {
        let mut bytes = [0; SOURCE_PIN_REPLACEMENT_BYTES];
        let (authority, rest) = bytes.split_at_mut(32);
        let (thumbprint, authorisation) = rest.split_at_mut(32);
        authority.copy_from_slice(self.pin.authority.as_bytes());
        thumbprint.copy_from_slice(&self.pin.thumbprint);
        authorisation.copy_from_slice(&self.authorisation.to_bytes());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (authority, rest) = bytes.split_first_chunk::<32>()?;
        let (thumbprint, authorisation) = rest.split_first_chunk::<32>()?;
        Some(Self {
            pin: TrustedSourcePin {
                authority: VerifyingKey::from_bytes(authority).ok()?,
                thumbprint: *thumbprint,
            },
            authorisation: Signature::from_slice(authorisation).ok()?,
        })
    }
}

#[derive(PartialEq, Eq)]
struct StoredSourcePin {
    database_identity: [u8; 32],
    generation: i64,
    pin: TrustedSourcePin,
}

impl StoredSourcePin {
    fn from_row(row: &Row<'_>, authority: VerifyingKey) -> rusqlite::Result<Self> {
        Ok(Self {
            database_identity: row.get(0)?,
            generation: row.get(1)?,
            pin: TrustedSourcePin {
                authority,
                thumbprint: row.get(2)?,
            },
        })
    }
}

struct RetainedPinRevisions(Connection);

impl RetainedPinRevisions {
    fn open(path: &Path) -> rusqlite::Result<Self> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS retained_handoff_pins (
                 authority BLOB NOT NULL PRIMARY KEY CHECK (length(authority) = 32),
                 database_identity BLOB NOT NULL CHECK (length(database_identity) = 32),
                 generation INTEGER NOT NULL,
                 thumbprint BLOB NOT NULL CHECK (length(thumbprint) = 32)
             ) STRICT;",
        )?;
        Ok(Self(connection))
    }

    fn remember(&self, revision: &StoredSourcePin) -> rusqlite::Result<bool> {
        let tx = self.0.unchecked_transaction()?;
        let changed = tx.execute(
            "INSERT INTO retained_handoff_pins (authority, database_identity, generation, thumbprint)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(authority) DO UPDATE SET
                 generation = excluded.generation,
                 thumbprint = excluded.thumbprint
             WHERE retained_handoff_pins.database_identity = excluded.database_identity
                 AND retained_handoff_pins.generation < excluded.generation",
            params![
                revision.pin.authority.as_bytes(),
                revision.database_identity,
                revision.generation,
                revision.pin.thumbprint
            ],
        )?;
        if changed != 1 || Self::read_from(&tx, revision.pin.authority)?.as_ref() != Some(revision)
        {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    fn read(&self, authority: VerifyingKey) -> rusqlite::Result<Option<StoredSourcePin>> {
        Self::read_from(&self.0, authority)
    }

    fn read_from(
        connection: &Connection,
        authority: VerifyingKey,
    ) -> rusqlite::Result<Option<StoredSourcePin>> {
        connection
            .query_row(
                "SELECT database_identity, generation, thumbprint
                 FROM retained_handoff_pins WHERE authority = ?1",
                params![authority.as_bytes()],
                |row| StoredSourcePin::from_row(row, authority),
            )
            .optional()
    }
}

#[derive(Debug, thiserror::Error)]
enum SourcePinProvisionError {
    #[error(transparent)]
    Storage(#[from] rusqlite::Error),
    #[error("the stored source pin or generation differs from the staged revision")]
    RevisionMismatch,
}

impl CheckpointHistory {
    fn provision_source_pin(
        &mut self,
        pin: &TrustedSourcePin,
    ) -> Result<StoredSourcePin, SourcePinProvisionError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored =
            Self::insert_source_pin(&tx, pin)?.ok_or(SourcePinProvisionError::RevisionMismatch)?;
        tx.commit()?;
        Ok(stored)
    }

    fn insert_source_pin(
        tx: &Transaction<'_>,
        pin: &TrustedSourcePin,
    ) -> rusqlite::Result<Option<StoredSourcePin>> {
        // Keep the generation when a pin is removed so reinstating it cannot reuse a revision.
        let generation: i64 = tx.query_row(
            "INSERT INTO trusted_handoff_source_generations (authority, generation)
             VALUES (?1, 1)
             ON CONFLICT(authority) DO UPDATE SET generation = generation + 1
             RETURNING generation",
            params![pin.authority.as_bytes()],
            |row| row.get(0),
        )?;
        let staged = tx.query_row(
            "INSERT INTO trusted_handoff_sources (authority, generation, thumbprint)
             VALUES (?1, ?2, ?3)
             RETURNING generation,
                 (SELECT identity FROM checkpoint_history_identity WHERE singleton = 1)",
            params![pin.authority.as_bytes(), generation, pin.thumbprint],
            |row| {
                Ok(StoredSourcePin {
                    generation: row.get(0)?,
                    database_identity: row.get(1)?,
                    pin: *pin,
                })
            },
        )?;
        if Self::read_source_pin(tx, pin.authority)?.as_ref() != Some(&staged)
            || Self::read_source_pin_generation(tx, pin.authority)? != Some(staged.generation)
        {
            return Ok(None);
        }
        Ok(Some(staged))
    }

    fn stage_source_pin_replacement(
        &mut self,
        previous: &StoredSourcePin,
        message: &[u8],
        retained: &RetainedPinRevisions,
    ) -> rusqlite::Result<Option<(Transaction<'_>, StoredSourcePin)>> {
        let Some(replacement) = SourcePinReplacement::from_bytes(message) else {
            return Ok(None);
        };
        if replacement.pin == previous.pin {
            return Ok(None);
        }
        self.stage_source_pin_change(
            previous,
            &replacement.pin,
            Some(&replacement.authorisation),
            retained,
        )
    }

    fn stage_source_pin_change(
        &mut self,
        previous: &StoredSourcePin,
        replacement: &TrustedSourcePin,
        authorisation: Option<&Signature>,
        retained: &RetainedPinRevisions,
    ) -> rusqlite::Result<Option<(Transaction<'_>, StoredSourcePin)>> {
        let authority = previous.pin.authority;
        if replacement.authority != authority {
            return Ok(None);
        }
        if *replacement != previous.pin {
            let Some(authorisation) = authorisation else {
                return Ok(None);
            };
            if authority
                .verify_strict(
                    &source_pin_replacement_transcript(previous, replacement),
                    authorisation,
                )
                .is_err()
            {
                return Ok(None);
            }
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::read_source_pin(&tx, authority)?.as_ref() != Some(previous) {
            return Ok(None);
        }
        tx.execute(
            "DELETE FROM trusted_handoff_sources WHERE authority = ?1",
            params![authority.as_bytes()],
        )?;
        let Some(staged) = Self::insert_source_pin(&tx, replacement)? else {
            return Ok(None);
        };

        // Save the retained revision before committing history so an interruption blocks handoff.
        match retained.read(authority)? {
            Some(current) if current == staged => {}
            Some(current) if &current == previous => {
                if !retained.remember(&staged)? {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        }
        Ok(Some((tx, staged)))
    }

    fn read_source_pin_generation(
        connection: &Connection,
        authority: VerifyingKey,
    ) -> rusqlite::Result<Option<i64>> {
        connection
            .query_row(
                "SELECT generation FROM trusted_handoff_source_generations WHERE authority = ?1",
                params![authority.as_bytes()],
                |row| row.get(0),
            )
            .optional()
    }

    fn read_source_pin(
        connection: &Connection,
        authority: VerifyingKey,
    ) -> rusqlite::Result<Option<StoredSourcePin>> {
        connection
            .query_row(
                "SELECT history.identity, source.generation, source.thumbprint
                 FROM trusted_handoff_sources AS source
                 CROSS JOIN checkpoint_history_identity AS history
                 WHERE source.authority = ?1 AND history.singleton = 1",
                params![authority.as_bytes()],
                |row| StoredSourcePin::from_row(row, authority),
            )
            .optional()
    }

    fn stage_handoff(
        &mut self,
        expected_pin: &StoredSourcePin,
        checkpoint: CheckpointIdentity,
        retained_history: Option<&mut CheckpointHistory>,
    ) -> Result<(Transaction<'_>, bool), HandoffError> {
        // Hold the write transaction across the pin check and the checkpoint write.
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| HandoffError::HistoryWriteUnavailable)?;
        let authority = &expected_pin.pin.authority;
        let pin = Self::read_source_pin(&tx, *authority)
            .map_err(|_| HandoffError::SourcePinUnavailable)?;
        if pin.as_ref() != Some(expected_pin) {
            return Err(HandoffError::SourcePinChanged);
        }

        let retained_tx = retained_history
            .map(|history| {
                history
                    .0
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|_| HandoffError::RetainedCheckpointWriteUnavailable)
            })
            .transpose()?;
        let minimum = match &retained_tx {
            Some(tx) => Self::try_read(tx, authority)
                .map_err(|_| HandoffError::RetainedCheckpointReadFailed)?,
            None => None,
        };
        if let Some(minimum) = minimum {
            if checkpoint.sequence < minimum.sequence {
                return Err(HandoffError::InvalidCheckpoint(
                    CheckpointError::StaleSequence,
                ));
            }
            checkpoint
                .check_for_conflict(minimum)
                .map_err(HandoffError::InvalidCheckpoint)?;
        }

        let stage_error = |error, read_failed, write_unavailable| match error {
            CheckpointStageError::InvalidCheckpoint(error) => {
                HandoffError::InvalidCheckpoint(error)
            }
            CheckpointStageError::Read(_) => read_failed,
            CheckpointStageError::Write(_) | CheckpointStageError::WriteMismatch => {
                write_unavailable
            }
        };
        let advanced =
            Self::stage_verified_checkpoint(&tx, authority, checkpoint).map_err(|error| {
                stage_error(
                    error,
                    HandoffError::HistoryCheckpointReadFailed,
                    HandoffError::HistoryWriteUnavailable,
                )
            })?;
        if let Some(retained_tx) = retained_tx {
            let latest = Self::try_read(&tx, authority)
                .map_err(|_| HandoffError::HistoryCheckpointReadFailed)?
                .ok_or(HandoffError::HistoryCheckpointReadFailed)?;
            Self::stage_verified_checkpoint(&retained_tx, authority, latest).map_err(|error| {
                stage_error(
                    error,
                    HandoffError::RetainedCheckpointReadFailed,
                    HandoffError::RetainedCheckpointWriteUnavailable,
                )
            })?;
            // Commit the minimum first so a history rollback cannot lose an accepted checkpoint.
            retained_tx
                .commit()
                .map_err(|_| HandoffError::RetainedCheckpointCommitFailed)?;
        }
        Ok((tx, advanced))
    }
}

struct HandoffReceiver {
    pending: Option<HandoffRequest>,
    trusted_source: VerifyingKey,
    source_pin: StoredSourcePin,
    expires_at: Instant,
}

struct CheckpointHandoff {
    checkpoint: CheckpointIdentity,
    signature: Signature,
}

#[derive(Debug)]
enum HandoffIssueError {
    MissingCheckpoint,
    CheckpointReadFailed,
}

#[derive(Debug)]
enum HandoffStartError {
    MissingSourcePin,
    SourcePinUnavailable,
    SourcePinRevisionMismatch,
    SourcePinAuthorityMismatch,
    SourceKeyMismatch,
    ChallengeUnavailable,
}

#[derive(Debug, PartialEq, Eq)]
enum HandoffError {
    NoPendingRequest,
    ExpiredRequest,
    InvalidResponse,
    InvalidSourceProof,
    SourcePinUnavailable,
    SourcePinRevisionMismatch,
    SourcePinChanged,
    CheckpointMismatch,
    InvalidCheckpoint(CheckpointError),
    RetainedCheckpointReadFailed,
    HistoryCheckpointReadFailed,
    RetainedCheckpointWriteUnavailable,
    HistoryWriteUnavailable,
    RetainedCheckpointCommitFailed,
    HistoryCommitFailed,
}

impl HandoffReceiver {
    fn start_from_history(
        history: &CheckpointHistory,
        authority: VerifyingKey,
        trusted_revision: &StoredSourcePin,
        presented_source: VerifyingKey,
        expires_at: Instant,
    ) -> Result<Self, HandoffStartError> {
        let pin = CheckpointHistory::read_source_pin(&history.0, authority)
            .map_err(|_| HandoffStartError::SourcePinUnavailable)?
            .ok_or(HandoffStartError::MissingSourcePin)?;
        if &pin != trusted_revision {
            return Err(HandoffStartError::SourcePinRevisionMismatch);
        }
        Self::start(authority, pin, presented_source, expires_at)
    }

    fn start(
        authority: VerifyingKey,
        source_pin: StoredSourcePin,
        presented_source: VerifyingKey,
        expires_at: Instant,
    ) -> Result<Self, HandoffStartError> {
        if source_pin.pin.authority != authority {
            return Err(HandoffStartError::SourcePinAuthorityMismatch);
        }
        if sender_thumbprint(&presented_source) != source_pin.pin.thumbprint {
            return Err(HandoffStartError::SourceKeyMismatch);
        }

        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| HandoffStartError::ChallengeUnavailable)?;
        Ok(Self {
            pending: Some(HandoffRequest {
                authority,
                challenge,
            }),
            trusted_source: presented_source,
            source_pin,
            expires_at,
        })
    }

    fn request(&self) -> Option<&HandoffRequest> {
        self.pending.as_ref()
    }

    fn accept_response(
        &mut self,
        response: &[u8],
        trusted_revision: &StoredSourcePin,
        received_at: Instant,
        destination: &mut CheckpointHistory,
    ) -> Result<bool, HandoffError> {
        self.accept_response_with_retained_history(
            response,
            trusted_revision,
            None,
            received_at,
            destination,
        )
    }

    fn accept_response_with_retained_history(
        &mut self,
        response: &[u8],
        trusted_revision: &StoredSourcePin,
        retained_history: Option<&mut CheckpointHistory>,
        received_at: Instant,
        destination: &mut CheckpointHistory,
    ) -> Result<bool, HandoffError> {
        let (handoff, checkpoint) = CheckpointHandoff::from_bytes_with_checkpoint(response)
            .ok_or(HandoffError::InvalidResponse)?;
        self.accept(
            &handoff,
            &checkpoint,
            trusted_revision,
            retained_history,
            received_at,
            destination,
        )
    }

    fn accept(
        &mut self,
        handoff: &CheckpointHandoff,
        candidate: &SignedRevocationCheckpoint,
        trusted_revision: &StoredSourcePin,
        retained_history: Option<&mut CheckpointHistory>,
        received_at: Instant,
        destination: &mut CheckpointHistory,
    ) -> Result<bool, HandoffError> {
        let request = self.request().ok_or(HandoffError::NoPendingRequest)?;
        if received_at >= self.expires_at {
            self.pending = None;
            return Err(HandoffError::ExpiredRequest);
        }
        if trusted_revision != &self.source_pin {
            self.pending = None;
            return Err(HandoffError::SourcePinRevisionMismatch);
        }
        let verified = handoff.verify(request, &self.trusted_source, candidate)?;
        let result = destination
            .stage_handoff(&self.source_pin, verified, retained_history)
            .and_then(|(staged, advanced)| {
                staged
                    .commit()
                    .map_err(|_| HandoffError::HistoryCommitFailed)?;
                Ok(advanced)
            });
        if matches!(&result, Ok(_) | Err(HandoffError::SourcePinChanged)) {
            self.pending = None;
        }
        result
    }
}

impl CheckpointHandoff {
    fn issue(
        request: &HandoffRequest,
        history: &CheckpointHistory,
        source: &SigningKey,
    ) -> Result<Self, HandoffIssueError> {
        let checkpoint = CheckpointHistory::try_read(&history.0, &request.authority)
            .map_err(|_| HandoffIssueError::CheckpointReadFailed)?
            .ok_or(HandoffIssueError::MissingCheckpoint)?;
        let signature = source.sign(&handoff_transcript(request, checkpoint));
        Ok(Self {
            checkpoint,
            signature,
        })
    }

    fn to_bytes(&self) -> [u8; HANDOFF_RESPONSE_BYTES] {
        let mut bytes = [0; HANDOFF_RESPONSE_BYTES];
        let (sequence, remaining) = bytes.split_at_mut(8);
        let (digest, signature) = remaining.split_at_mut(32);
        sequence.copy_from_slice(&self.checkpoint.sequence.to_be_bytes());
        digest.copy_from_slice(&self.checkpoint.digest);
        signature.copy_from_slice(&self.signature.to_bytes());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (sequence, remaining) = bytes.split_first_chunk::<8>()?;
        let (digest, signature) = remaining.split_first_chunk::<32>()?;
        Some(Self {
            checkpoint: CheckpointIdentity {
                sequence: u64::from_be_bytes(*sequence),
                digest: *digest,
            },
            signature: Signature::from_bytes(signature.try_into().ok()?),
        })
    }

    fn to_bytes_with_checkpoint(&self, checkpoint: &SignedRevocationCheckpoint) -> Option<Vec<u8>> {
        let count = u8::try_from(checkpoint.revoked_senders.len()).ok()?;
        if count > MAX_HANDOFF_REVOKED_SENDERS || checkpoint.sequence != self.checkpoint.sequence {
            return None;
        }
        let mut bytes = self.to_bytes().to_vec();
        bytes.push(count);
        bytes.extend_from_slice(checkpoint.revoked_senders.as_flattened());
        bytes.extend_from_slice(&checkpoint.signature.to_bytes());
        Some(bytes)
    }

    fn from_bytes_with_checkpoint(bytes: &[u8]) -> Option<(Self, SignedRevocationCheckpoint)> {
        let (proof, contents) = bytes.split_first_chunk::<HANDOFF_RESPONSE_BYTES>()?;
        let (&count, contents) = contents.split_first()?;
        if count > MAX_HANDOFF_REVOKED_SENDERS {
            return None;
        }
        let (sender_bytes, signature) = contents.split_at_checked(usize::from(count) * 65)?;
        let signature = Signature::from_slice(signature).ok()?;
        let (senders, _) = sender_bytes.as_chunks::<65>();
        let handoff = Self::from_bytes(proof)?;
        let checkpoint = SignedRevocationCheckpoint {
            sequence: handoff.checkpoint.sequence,
            revoked_senders: senders.to_vec(),
            signature,
        };
        Some((handoff, checkpoint))
    }

    fn verify(
        &self,
        request: &HandoffRequest,
        trusted_source: &VerifyingKey,
        candidate: &SignedRevocationCheckpoint,
    ) -> Result<CheckpointIdentity, HandoffError> {
        trusted_source
            .verify_strict(
                &handoff_transcript(request, self.checkpoint),
                &self.signature,
            )
            .map_err(|_| HandoffError::InvalidSourceProof)?;
        let verified = candidate
            .verify(&request.authority, None)
            .map_err(HandoffError::InvalidCheckpoint)?;
        if verified != self.checkpoint {
            return Err(HandoffError::CheckpointMismatch);
        }
        Ok(verified)
    }
}

fn source_pin_replacement_transcript(
    previous: &StoredSourcePin,
    replacement: &TrustedSourcePin,
) -> Vec<u8> {
    [
        SOURCE_PIN_REPLACEMENT_CONTEXT,
        previous.pin.authority.as_bytes(),
        &previous.database_identity,
        &previous.generation.to_be_bytes(),
        &previous.pin.thumbprint,
        replacement.authority.as_bytes(),
        &replacement.thumbprint,
    ]
    .concat()
}

fn handoff_transcript(request: &HandoffRequest, checkpoint: CheckpointIdentity) -> Vec<u8> {
    [
        HANDOFF_CONTEXT,
        request.authority.as_bytes(),
        &request.challenge,
        &checkpoint.sequence.to_be_bytes(),
        &checkpoint.digest,
    ]
    .concat()
}

#[test]
fn handoff_requires_an_independent_source_pin() {
    let directory = tempfile::tempdir().unwrap();
    let mut history = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let authority = fixture_authority().verifying_key();
    let trusted_source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let other_source = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let expires_at = Instant::now() + Duration::from_secs(60);

    let trusted_revision = history.provision_source_pin(&trusted_pin).unwrap();
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &history,
            authority,
            &trusted_revision,
            other_source,
            expires_at
        ),
        Err(HandoffStartError::SourceKeyMismatch)
    ));
    let receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    assert!(receiver.request().is_some());
}

#[test]
fn handoff_source_pin_belongs_to_the_requested_recovery_authority() {
    let directory = tempfile::tempdir().unwrap();
    let mut history = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let authority = fixture_authority().verifying_key();
    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    let trusted_source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = history.provision_source_pin(&trusted_pin).unwrap();
    let expires_at = Instant::now() + Duration::from_secs(60);

    let receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    assert_eq!(receiver.request().unwrap().authority, authority);
    assert!(matches!(
        HandoffReceiver::start(
            other_authority,
            trusted_revision,
            trusted_source,
            expires_at
        ),
        Err(HandoffStartError::SourcePinAuthorityMismatch)
    ));
}

#[test]
fn checkpoint_handoff_uses_the_source_pin_in_reopened_history() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let authority = fixture_authority().verifying_key();
    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let other_source = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let trusted_revision = {
        let mut history = CheckpointHistory::open(&destination_path);
        let pin = TrustedSourcePin::for_source(authority, &trusted_source);
        history.provision_source_pin(&pin).unwrap()
    };

    let mut destination = CheckpointHistory::open(&destination_path);
    let replacement = TrustedSourcePin::for_source(authority, &other_source);
    assert!(destination.provision_source_pin(&replacement).is_err());
    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &destination,
            other_authority,
            &trusted_revision,
            trusted_source,
            expires_at
        ),
        Err(HandoffStartError::MissingSourcePin)
    ));
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &destination,
            authority,
            &trusted_revision,
            other_source,
            expires_at
        ),
        Err(HandoffStartError::SourceKeyMismatch)
    ));

    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let handoff =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();
    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, received_at, &mut destination),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        origin.recorded(&authority)
    );
    assert_eq!(destination.recorded(&other_authority), None);
}

#[test]
fn handoff_can_retry_when_the_destination_source_pin_read_fails() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&destination_path);
    let mut retained =
        CheckpointHistory::open(&directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME));
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &source);
    let revision = destination.provision_source_pin(&pin).unwrap();
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));
    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    let mut receiver =
        HandoffReceiver::start_from_history(&destination, authority, &revision, source, expires_at)
            .unwrap();
    let offer =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = offer.to_bytes_with_checkpoint(&checkpoint).unwrap();

    let fault_connection = Connection::open(&destination_path).unwrap();
    fault_connection
        .execute_batch("ALTER TABLE trusted_handoff_sources RENAME TO saved_handoff_sources")
        .unwrap();
    assert!(matches!(
        HandoffReceiver::start_from_history(&destination, authority, &revision, source, expires_at),
        Err(HandoffStartError::SourcePinUnavailable)
    ));
    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &revision,
            Some(&mut retained),
            received_at,
            &mut destination
        ),
        Err(HandoffError::SourcePinUnavailable)
    );
    assert_eq!(destination.recorded(&authority), None);
    assert_eq!(retained.recorded(&authority), None);

    fault_connection
        .execute_batch("ALTER TABLE saved_handoff_sources RENAME TO trusted_handoff_sources")
        .unwrap();
    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &revision,
            Some(&mut retained),
            received_at + Duration::from_secs(1),
            &mut destination
        ),
        Ok(true)
    );
    assert!(receiver.request().is_none());
    assert_eq!(destination.recorded(&authority), Some(offer.checkpoint));
    assert_eq!(retained.recorded(&authority), Some(offer.checkpoint));
}

#[test]
fn withdrawing_a_source_pin_invalidates_a_pending_checkpoint_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&destination_path);
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&pin).unwrap();
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));

    let started_at = Instant::now();
    let expires_at = started_at + Duration::from_secs(60);
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let handoff =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();

    let mut writer = CheckpointHistory::open(&destination_path);
    let removed = writer
        .0
        .execute(
            "DELETE FROM trusted_handoff_sources WHERE authority = ?1",
            params![authority.as_bytes()],
        )
        .unwrap();
    assert_eq!(removed, 1);
    let received_at = started_at + Duration::from_secs(1);
    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, received_at, &mut destination),
        Err(HandoffError::SourcePinChanged)
    );
    assert_eq!(destination.recorded(&authority), None);

    writer.provision_source_pin(&pin).unwrap();
    let retried_at = received_at + Duration::from_secs(1);
    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, retried_at, &mut destination),
        Err(HandoffError::NoPendingRequest)
    );
    assert_eq!(destination.recorded(&authority), None);
}

#[test]
fn reinstating_a_source_pin_requires_a_new_checkpoint_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&destination_path);
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&pin).unwrap();
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));

    let started_at = Instant::now();
    let expires_at = started_at + Duration::from_secs(60);
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let old_handoff =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let old_response = old_handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();

    let mut writer = CheckpointHistory::open(&destination_path);
    let removed = writer
        .0
        .execute(
            "DELETE FROM trusted_handoff_sources WHERE authority = ?1",
            params![authority.as_bytes()],
        )
        .unwrap();
    assert_eq!(removed, 1);
    let reinstated_revision = writer.provision_source_pin(&pin).unwrap();

    let received_at = started_at + Duration::from_secs(1);
    assert_eq!(
        receiver.accept_response(
            &old_response,
            &trusted_revision,
            received_at,
            &mut destination
        ),
        Err(HandoffError::SourcePinChanged)
    );
    assert!(receiver.request().is_none());
    assert_eq!(destination.recorded(&authority), None);

    let mut fresh = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &reinstated_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let fresh_handoff =
        CheckpointHandoff::issue(fresh.request().unwrap(), &origin, &source_signer).unwrap();
    let fresh_response = fresh_handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();
    assert_eq!(
        fresh.accept_response(
            &fresh_response,
            &reinstated_revision,
            received_at + Duration::from_secs(1),
            &mut destination
        ),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        origin.recorded(&authority)
    );
}

#[test]
fn replacing_checkpoint_history_requires_a_new_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&destination_path);
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&pin).unwrap();
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));

    let started_at = Instant::now();
    let expires_at = started_at + Duration::from_secs(60);
    let mut pending = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let old_handoff =
        CheckpointHandoff::issue(pending.request().unwrap(), &origin, &source_signer).unwrap();
    let old_response = old_handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();
    drop(destination);

    let reopened = CheckpointHistory::open(&destination_path);
    let reopened_pin = CheckpointHistory::read_source_pin(&reopened.0, authority)
        .unwrap()
        .unwrap();
    assert_eq!(
        reopened_pin.database_identity,
        pending.source_pin.database_identity
    );
    drop(reopened);

    std::fs::rename(
        &destination_path,
        directory.path().join("previous-destination.sqlite"),
    )
    .unwrap();
    let mut replacement = CheckpointHistory::open(&destination_path);
    let replacement_pin = replacement.provision_source_pin(&pin).unwrap();
    assert_eq!(replacement_pin.generation, pending.source_pin.generation);
    assert!(replacement_pin.pin == pending.source_pin.pin);

    let received_at = started_at + Duration::from_secs(1);
    assert_eq!(
        pending.accept_response(
            &old_response,
            &trusted_revision,
            received_at,
            &mut replacement
        ),
        Err(HandoffError::SourcePinChanged)
    );
    assert!(pending.request().is_none());
    assert_eq!(replacement.recorded(&authority), None);

    let mut fresh = HandoffReceiver::start_from_history(
        &replacement,
        authority,
        &replacement_pin,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let fresh_handoff =
        CheckpointHandoff::issue(fresh.request().unwrap(), &origin, &source_signer).unwrap();
    let fresh_response = fresh_handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();
    assert_eq!(
        fresh.accept_response(
            &fresh_response,
            &replacement_pin,
            received_at + Duration::from_secs(1),
            &mut replacement
        ),
        Ok(true)
    );
    assert_eq!(
        replacement.recorded(&authority),
        origin.recorded(&authority)
    );
}

#[test]
fn interrupted_source_pin_reinstatement_requires_a_matching_retry() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_PINS_FILE_NAME);
    let mut destination = CheckpointHistory::open(&destination_path);
    destination
        .0
        .execute_batch("PRAGMA journal_mode = DELETE")
        .unwrap();
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let previous = destination.provision_source_pin(&pin).unwrap();
    assert!(retained.remember(&previous).unwrap());

    drop(destination);
    drop(retained);

    let writer = run_writer(
        "checkpoint_history::handoff::interrupt_source_pin_reinstatement_writer",
        &destination_path,
    );
    assert_eq!(
        writer.status.code(),
        Some(INTERRUPTED_EXIT),
        "{}\n{}",
        String::from_utf8_lossy(&writer.stdout),
        String::from_utf8_lossy(&writer.stderr)
    );
    let journal_exists = destination_path.with_extension("sqlite-journal").is_file();

    let mut destination = CheckpointHistory::open(&destination_path);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    let stored = CheckpointHistory::read_source_pin(&destination.0, authority).unwrap();
    assert!(stored.as_ref() == Some(&previous));
    assert!(
        journal_exists,
        "the interrupted history writer must leave a rollback journal"
    );
    let trusted_revision = retained
        .read(authority)
        .unwrap()
        .expect("retained revision survived");
    assert_eq!(
        trusted_revision.database_identity,
        previous.database_identity
    );
    assert!(trusted_revision.pin == previous.pin);
    assert!(trusted_revision.generation > previous.generation);
    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &destination,
            authority,
            &trusted_revision,
            trusted_source,
            expires_at
        ),
        Err(HandoffStartError::SourcePinRevisionMismatch)
    ));

    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    let other_pin = TrustedSourcePin::for_source(other_authority, &trusted_source);
    let mut other_writer = CheckpointHistory::open(&destination_path);
    let other_revision = other_writer.provision_source_pin(&other_pin).unwrap();
    assert!(retained.remember(&other_revision).unwrap());
    drop(other_writer);

    let mut stale_writer = CheckpointHistory::open(&destination_path);
    let stale_revision = CheckpointHistory::read_source_pin(&stale_writer.0, authority)
        .unwrap()
        .expect("revision before retry");
    assert!(stale_revision == previous);
    let (retry, repaired) = destination
        .stage_source_pin_change(&previous, &previous.pin, None, &retained)
        .unwrap()
        .expect("retry can reuse the retained revision");
    assert!(repaired == trusted_revision);
    retry.commit().unwrap();
    let other_stored = CheckpointHistory::read_source_pin(&destination.0, other_authority).unwrap();
    assert!(other_stored.as_ref() == Some(&other_revision));
    assert!(retained.read(other_authority).unwrap().as_ref() == Some(&other_revision));
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    assert!(
        stale_writer
            .stage_source_pin_change(&stale_revision, &stale_revision.pin, None, &retained)
            .unwrap()
            .is_none(),
        "a retry based on the earlier revision must leave the completed retry alone"
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&trusted_revision));

    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));
    let handoff =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();
    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, received_at, &mut destination),
        Ok(true)
    );
}

#[test]
#[ignore = "child process for the interrupted source pin reinstatement test"]
fn interrupt_source_pin_reinstatement_writer() {
    let path = std::env::var_os(CHILD_DATABASE).expect("fixture history path");
    let path = Path::new(&path);
    let mut destination = CheckpointHistory::open(path);
    let retained =
        RetainedPinRevisions::open(&path.with_file_name(RETAINED_PINS_FILE_NAME)).unwrap();
    let authority = fixture_authority().verifying_key();
    let previous = CheckpointHistory::read_source_pin(&destination.0, authority)
        .unwrap()
        .expect("revision before reinstatement");
    let (staged, expected) = destination
        .stage_source_pin_change(&previous, &previous.pin, None, &retained)
        .unwrap()
        .expect("staged source pin reinstatement");
    assert!(retained.read(authority).unwrap().as_ref() == Some(&expected));
    staged.cache_flush().unwrap();
    // Exit with dirty pages flushed so the parent must recover the previous history revision.
    std::process::exit(INTERRUPTED_EXIT);
}

#[test]
fn source_key_replacement_authorisation_matches_the_public_vector() {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vector {
        authority_public_key: String,
        database_identity: String,
        previous_generation: String,
        previous_thumbprint: String,
        replacement_thumbprint: String,
        message: String,
    }

    let vector: Vector = serde_json::from_str(include_str!(
        "../../../../scripts/fixtures/recovery-source-replacement-authorisation.json"
    ))
    .unwrap();
    let authority =
        VerifyingKey::from_bytes(&hex(&vector.authority_public_key).try_into().unwrap()).unwrap();
    let previous = StoredSourcePin {
        database_identity: hex(&vector.database_identity).try_into().unwrap(),
        generation: vector.previous_generation.parse().unwrap(),
        pin: TrustedSourcePin {
            authority,
            thumbprint: hex(&vector.previous_thumbprint).try_into().unwrap(),
        },
    };
    let message = hex(&vector.message);
    let replacement = SourcePinReplacement::from_bytes(&message).unwrap();
    assert_eq!(replacement.pin.authority, authority);
    assert_eq!(
        replacement.pin.thumbprint.as_slice(),
        hex(&vector.replacement_thumbprint)
    );
    assert_eq!(replacement.to_bytes().as_slice(), message);
    authority
        .verify_strict(
            &source_pin_replacement_transcript(&previous, &replacement.pin),
            &replacement.authorisation,
        )
        .unwrap();
}

#[test]
fn source_key_replacement_requires_authorisation_for_the_exact_revision() {
    let directory = tempfile::tempdir().unwrap();
    let mut destination = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let retained =
        RetainedPinRevisions::open(&directory.path().join(RETAINED_PINS_FILE_NAME)).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let new_signer = SigningKey::from_bytes(&[0x42; 32]);
    let other_signer = SigningKey::from_bytes(&[0x43; 32]);
    let original = TrustedSourcePin::for_source(authority, &source_signer.verifying_key());
    let replacement = TrustedSourcePin::for_source(authority, &new_signer.verifying_key());
    let different_pin = TrustedSourcePin::for_source(authority, &other_signer.verifying_key());
    let previous = destination.provision_source_pin(&original).unwrap();
    assert!(retained.remember(&previous).unwrap());

    let transcript = source_pin_replacement_transcript(&previous, &replacement);
    let authorisation = authority_signer.sign(&transcript);
    let source_signature = source_signer.sign(&transcript);
    let mut other_history = CheckpointHistory::open(&directory.path().join("other.sqlite"));
    let other_revision = other_history.provision_source_pin(&original).unwrap();
    let other_history_signature = authority_signer.sign(&source_pin_replacement_transcript(
        &other_revision,
        &replacement,
    ));
    let different_revision = StoredSourcePin {
        database_identity: previous.database_identity,
        generation: previous.generation,
        pin: different_pin,
    };
    let different_pin_signature = authority_signer.sign(&source_pin_replacement_transcript(
        &different_revision,
        &replacement,
    ));

    for (pin, signature, reason) in [
        (&replacement, None, "missing authority signature"),
        (
            &replacement,
            Some(&source_signature),
            "signature from the source key",
        ),
        (
            &different_pin,
            Some(&authorisation),
            "changed replacement thumbprint",
        ),
        (
            &replacement,
            Some(&other_history_signature),
            "authorisation for another history database",
        ),
        (
            &replacement,
            Some(&different_pin_signature),
            "authorisation for another previous thumbprint",
        ),
    ] {
        assert!(
            destination
                .stage_source_pin_change(&previous, pin, signature, &retained)
                .unwrap()
                .is_none(),
            "{reason} must block the source pin replacement"
        );
    }
    let (reinstatement, current) = destination
        .stage_source_pin_change(&previous, &original, None, &retained)
        .unwrap()
        .expect("staged reinstatement");
    reinstatement.commit().unwrap();
    assert!(
        destination
            .stage_source_pin_change(&current, &replacement, Some(&authorisation), &retained)
            .unwrap()
            .is_none(),
        "authorisation for the previous generation must block the source pin replacement"
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&current));

    let fresh_authorisation =
        authority_signer.sign(&source_pin_replacement_transcript(&current, &replacement));
    let (change, revised) = destination
        .stage_source_pin_change(
            &current,
            &replacement,
            Some(&fresh_authorisation),
            &retained,
        )
        .unwrap()
        .expect("authorised source pin replacement");
    change.commit().unwrap();
    assert!(revised.pin == replacement);
    assert!(retained.read(authority).unwrap().as_ref() == Some(&revised));
}

#[test]
fn replacement_preserves_the_last_source_pin_when_generations_are_exhausted() {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_PINS_FILE_NAME);
    let mut history = CheckpointHistory::open(&history_path);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let replacement_signer = SigningKey::from_bytes(&[0x42; 32]);
    let replacement_source = replacement_signer.verifying_key();
    let original_pin = TrustedSourcePin::for_source(authority, &source);
    let replacement_pin = TrustedSourcePin::for_source(authority, &replacement_source);
    history.provision_source_pin(&original_pin).unwrap();

    // Seed the last two revisions without iterating through the integer range.
    let setup = history.0.transaction().unwrap();
    let before_limit = i64::MAX - 1;
    setup
        .execute(
            "UPDATE trusted_handoff_sources SET generation = ?1 WHERE authority = ?2",
            params![before_limit, authority.as_bytes()],
        )
        .unwrap();
    setup
        .execute(
            "UPDATE trusted_handoff_source_generations SET generation = ?1 WHERE authority = ?2",
            params![before_limit, authority.as_bytes()],
        )
        .unwrap();
    setup.commit().unwrap();
    let previous = CheckpointHistory::read_source_pin(&history.0, authority)
        .unwrap()
        .unwrap();
    assert!(retained.remember(&previous).unwrap());

    let message_for = |revision: &StoredSourcePin, pin: TrustedSourcePin| {
        SourcePinReplacement {
            pin,
            authorisation: authority_signer
                .sign(&source_pin_replacement_transcript(revision, &pin)),
        }
        .to_bytes()
    };
    let (staged, last_revision) = history
        .stage_source_pin_replacement(
            &previous,
            &message_for(&previous, replacement_pin),
            &retained,
        )
        .unwrap()
        .expect("the last generation is available");
    assert_eq!(last_revision.generation, i64::MAX);
    staged.commit().unwrap();

    assert!(history
        .stage_source_pin_replacement(
            &last_revision,
            &message_for(&last_revision, original_pin),
            &retained,
        )
        .is_err());
    drop(history);
    drop(retained);
    let history = CheckpointHistory::open(&history_path);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        Some(i64::MAX)
    );
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&last_revision)
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&last_revision));

    let receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &last_revision,
        replacement_source,
        Instant::now() + Duration::from_secs(60),
    )
    .expect("the last source pin can still start a handoff");
    assert!(receiver.request().is_some());
}
#[test]
fn retained_source_pin_from_another_history_blocks_replacement_and_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let retained =
        RetainedPinRevisions::open(&directory.path().join(RETAINED_PINS_FILE_NAME)).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let replacement_source = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &source);
    let mut original = CheckpointHistory::open(&directory.path().join("original.sqlite"));
    let original_revision = original.provision_source_pin(&pin).unwrap();
    assert!(retained.remember(&original_revision).unwrap());

    // A different history database holds the same pin at a newer generation.
    let other_path = directory.path().join("other.sqlite");
    let mut other = CheckpointHistory::open(&other_path);
    other.provision_source_pin(&pin).unwrap();
    let setup = other.0.transaction().unwrap();
    let newer_generation = original_revision.generation + 4;
    setup
        .execute(
            "UPDATE trusted_handoff_sources SET generation = ?1 WHERE authority = ?2",
            params![newer_generation, authority.as_bytes()],
        )
        .unwrap();
    setup
        .execute(
            "UPDATE trusted_handoff_source_generations SET generation = ?1 WHERE authority = ?2",
            params![newer_generation, authority.as_bytes()],
        )
        .unwrap();
    setup.commit().unwrap();
    let other_revision = CheckpointHistory::read_source_pin(&other.0, authority)
        .unwrap()
        .unwrap();
    assert_ne!(
        other_revision.database_identity,
        original_revision.database_identity
    );
    assert!(other_revision.generation > original_revision.generation);
    assert!(other_revision.pin == original_revision.pin);

    assert!(!retained.remember(&other_revision).unwrap());
    assert!(retained.read(authority).unwrap().as_ref() == Some(&original_revision));

    let replacement_pin = TrustedSourcePin::for_source(authority, &replacement_source);
    let message = SourcePinReplacement {
        pin: replacement_pin,
        authorisation: authority_signer.sign(&source_pin_replacement_transcript(
            &other_revision,
            &replacement_pin,
        )),
    }
    .to_bytes();
    assert!(other
        .stage_source_pin_replacement(&other_revision, &message, &retained)
        .unwrap()
        .is_none());
    assert!(retained.read(authority).unwrap().as_ref() == Some(&original_revision));
    drop(other);

    let other = CheckpointHistory::open(&other_path);
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&other.0, authority).unwrap(),
        Some(newer_generation)
    );
    assert!(
        CheckpointHistory::read_source_pin(&other.0, authority)
            .unwrap()
            .as_ref()
            == Some(&other_revision)
    );
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &other,
            authority,
            &original_revision,
            source,
            Instant::now() + Duration::from_secs(60),
        ),
        Err(HandoffStartError::SourcePinRevisionMismatch)
    ));
}

#[test]
fn provisioning_retries_when_the_source_pin_write_differs() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("destination.sqlite");
    let mut history = CheckpointHistory::open(&path);
    let fault_connection = Connection::open(&path).unwrap();
    let authority = fixture_authority().verifying_key();
    let source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &source);

    for trigger in [
        "CREATE TRIGGER alter_initial_pin AFTER INSERT ON trusted_handoff_sources
         BEGIN UPDATE trusted_handoff_sources SET thumbprint = zeroblob(32)
         WHERE authority = NEW.authority; END;",
        "CREATE TRIGGER alter_initial_pin AFTER INSERT ON trusted_handoff_source_generations
         BEGIN UPDATE trusted_handoff_source_generations SET generation = NEW.generation + 1
         WHERE authority = NEW.authority; END;",
    ] {
        fault_connection.execute_batch(trigger).unwrap();
        assert!(
            matches!(
                history.provision_source_pin(&pin),
                Err(SourcePinProvisionError::RevisionMismatch)
            ),
            "provisioning must stop when the written pin or counter differs"
        );
        fault_connection
            .execute_batch("DROP TRIGGER alter_initial_pin")
            .unwrap();
        assert!(CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .is_none());
        assert_eq!(
            CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
            None
        );
    }

    let stored = history.provision_source_pin(&pin).unwrap();
    assert!(stored.pin == pin);
    assert_eq!(stored.generation, 1);
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        Some(stored.generation)
    );
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&stored)
    );
}
#[test]
fn provisioning_retries_when_a_writer_locks_the_history_store() {
    check_provisioning_retry_after_lock(TransactionBehavior::Immediate);
}

#[test]
fn provisioning_retries_when_a_reader_blocks_the_history_commit() {
    check_provisioning_retry_after_lock(TransactionBehavior::Deferred);
}

fn check_provisioning_retry_after_lock(lock_behavior: TransactionBehavior) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("destination.sqlite");
    let mut history = CheckpointHistory::open(&path);
    history
        .0
        .execute_batch("PRAGMA journal_mode = DELETE")
        .unwrap();
    history.0.busy_timeout(Duration::ZERO).unwrap();
    let authority = fixture_authority().verifying_key();
    let source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &source);

    // A deferred read blocks the commit, while an immediate transaction reserves the write lock.
    let mut lock_connection = CheckpointHistory::open(&path);
    let lock = lock_connection
        .0
        .transaction_with_behavior(lock_behavior)
        .unwrap();
    assert!(CheckpointHistory::read_source_pin(&lock, authority)
        .unwrap()
        .is_none());
    assert!(matches!(
        history.provision_source_pin(&pin),
        Err(SourcePinProvisionError::Storage(_))
    ));
    lock.rollback().unwrap();
    assert!(CheckpointHistory::read_source_pin(&history.0, authority)
        .unwrap()
        .is_none());
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        None
    );

    let stored = history
        .provision_source_pin(&pin)
        .expect("provisioning can be retried once the lock is released");
    assert!(stored.pin == pin);
    assert_eq!(stored.generation, 1);
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        Some(stored.generation)
    );
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&stored)
    );
}
#[test]
fn malformed_source_pin_replacement_messages_change_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let mut history = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let retained =
        RetainedPinRevisions::open(&directory.path().join(RETAINED_PINS_FILE_NAME)).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let other_authority_signer = SigningKey::from_bytes(&[0x51; 32]);
    let source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let replacement_source = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let original = TrustedSourcePin::for_source(authority, &source);
    let replacement = TrustedSourcePin::for_source(authority, &replacement_source);
    let previous = history.provision_source_pin(&original).unwrap();
    assert!(retained.remember(&previous).unwrap());
    let sign_for = |signer: &SigningKey, pin: TrustedSourcePin| {
        SourcePinReplacement {
            pin,
            authorisation: signer.sign(&source_pin_replacement_transcript(&previous, &pin)),
        }
        .to_bytes()
    };
    let valid = sign_for(&authority_signer, replacement);

    let invalid_authority = (0..=u8::MAX)
        .map(|byte| [byte; 32])
        .find(|bytes| VerifyingKey::from_bytes(bytes).is_err())
        .expect("a 32-byte value that is not an Ed25519 public key");
    let mut invalid_authority_message = valid;
    invalid_authority_message[..32].copy_from_slice(&invalid_authority);
    let mut extended = valid.to_vec();
    extended.push(0);
    let mut altered_signature = valid;
    *altered_signature.last_mut().unwrap() ^= 1;
    // A message that keeps the stored pin has no key change for the authority to approve.
    let mut unsigned_reinstatement = sign_for(&authority_signer, original);
    unsigned_reinstatement[64..].fill(0);
    let other_authority_pin =
        TrustedSourcePin::for_source(other_authority_signer.verifying_key(), &replacement_source);

    let messages: [(&str, Vec<u8>); 7] = [
        ("empty message", Vec::new()),
        ("truncated message", valid[..valid.len() - 1].to_vec()),
        ("extended message", extended),
        ("invalid authority key", invalid_authority_message.to_vec()),
        ("altered signature", altered_signature.to_vec()),
        (
            "reinstatement without authorisation",
            unsigned_reinstatement.to_vec(),
        ),
        (
            "pin for another authority",
            sign_for(&other_authority_signer, other_authority_pin).to_vec(),
        ),
    ];
    for (reason, message) in &messages {
        assert!(
            history
                .stage_source_pin_replacement(&previous, message, &retained)
                .unwrap()
                .is_none(),
            "{reason} must not stage a source pin change"
        );
        assert_eq!(
            CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
            Some(previous.generation),
            "{reason}"
        );
        assert!(
            CheckpointHistory::read_source_pin(&history.0, authority)
                .unwrap()
                .as_ref()
                == Some(&previous),
            "{reason}"
        );
        assert!(
            retained.read(authority).unwrap().as_ref() == Some(&previous),
            "{reason}"
        );
    }

    let (staged, revised) = history
        .stage_source_pin_replacement(&previous, &valid, &retained)
        .unwrap()
        .expect("the unaltered message is still accepted");
    staged.commit().unwrap();
    assert!(revised.pin == replacement);
    assert_eq!(revised.generation, previous.generation + 1);
}

#[test]
fn replacement_retries_when_the_staged_source_pin_differs() {
    check_replacement_retry_after_pin_write_mismatch(SourcePinWriteFault::HistoryPin);
}

#[test]
fn replacement_retries_when_the_retained_source_pin_differs() {
    check_replacement_retry_after_pin_write_mismatch(SourcePinWriteFault::RetainedPin);
}

#[test]
fn replacement_retries_when_the_pin_generation_counter_differs() {
    check_replacement_retry_after_pin_write_mismatch(SourcePinWriteFault::HistoryGeneration);
}

enum SourcePinWriteFault {
    HistoryPin,
    RetainedPin,
    HistoryGeneration,
}

fn check_replacement_retry_after_pin_write_mismatch(fault: SourcePinWriteFault) {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_PINS_FILE_NAME);
    let mut history = CheckpointHistory::open(&history_path);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let replacement_source = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let previous = history
        .provision_source_pin(&TrustedSourcePin::for_source(authority, &source))
        .unwrap();
    assert!(retained.remember(&previous).unwrap());
    let pin = TrustedSourcePin::for_source(authority, &replacement_source);
    let message = SourcePinReplacement {
        pin,
        authorisation: authority_signer.sign(&source_pin_replacement_transcript(&previous, &pin)),
    }
    .to_bytes();

    let (path, trigger) = match fault {
        SourcePinWriteFault::HistoryPin => (
            &history_path,
            "CREATE TRIGGER change_source_pin AFTER INSERT ON trusted_handoff_sources
             BEGIN UPDATE trusted_handoff_sources SET thumbprint = zeroblob(32)
             WHERE authority = NEW.authority; END;",
        ),
        SourcePinWriteFault::RetainedPin => (
            &retained_path,
            "CREATE TRIGGER change_source_pin AFTER UPDATE ON retained_handoff_pins
             WHEN NEW.thumbprint != zeroblob(32)
             BEGIN UPDATE retained_handoff_pins SET thumbprint = zeroblob(32)
             WHERE authority = NEW.authority; END;",
        ),
        SourcePinWriteFault::HistoryGeneration => (
            &history_path,
            "CREATE TRIGGER change_source_pin AFTER UPDATE ON trusted_handoff_source_generations
             WHEN NEW.generation > OLD.generation
             BEGIN UPDATE trusted_handoff_source_generations SET generation = OLD.generation
             WHERE authority = NEW.authority; END;",
        ),
    };
    let fault_connection = Connection::open(path).unwrap();
    fault_connection.execute_batch(trigger).unwrap();
    assert!(
        history
            .stage_source_pin_replacement(&previous, &message, &retained)
            .unwrap()
            .is_none(),
        "a source pin write mismatch must stop replacement"
    );
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        Some(previous.generation)
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&previous));
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&previous)
    );

    fault_connection
        .execute_batch("DROP TRIGGER change_source_pin")
        .unwrap();
    let (retry, stored) = history
        .stage_source_pin_replacement(&previous, &message, &retained)
        .unwrap()
        .expect("the same signed replacement can be retried");
    assert!(stored.pin == pin);
    assert_eq!(stored.generation, previous.generation + 1);
    retry.commit().unwrap();
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        Some(stored.generation)
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&stored));
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&stored)
    );
}
#[test]
fn replacement_retries_when_the_retained_pin_store_cannot_be_read() {
    check_replacement_retry_after_retained_store_fault(RetainedStoreFault::Unreadable);
}

#[test]
fn replacement_retries_when_a_writer_locks_the_retained_pin_store() {
    check_replacement_retry_after_retained_store_fault(RetainedStoreFault::WriterLock);
}

enum RetainedStoreFault {
    Unreadable,
    WriterLock,
}

fn check_replacement_retry_after_retained_store_fault(fault: RetainedStoreFault) {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_PINS_FILE_NAME);
    let mut history = CheckpointHistory::open(&history_path);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    retained
        .0
        .execute_batch("PRAGMA journal_mode = DELETE")
        .unwrap();
    retained.0.busy_timeout(Duration::ZERO).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let replacement_source = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let previous = history
        .provision_source_pin(&TrustedSourcePin::for_source(authority, &source))
        .unwrap();
    assert!(retained.remember(&previous).unwrap());
    let pin = TrustedSourcePin::for_source(authority, &replacement_source);
    let message = SourcePinReplacement {
        pin,
        authorisation: authority_signer.sign(&source_pin_replacement_transcript(&previous, &pin)),
    }
    .to_bytes();

    // Keep the fault connections open so the lock or rename lasts until the retry.
    let rename_connection = Connection::open(&retained_path).unwrap();
    let mut lock_connection = Connection::open(&retained_path).unwrap();
    lock_connection.busy_timeout(Duration::ZERO).unwrap();
    let writer_lock = match fault {
        RetainedStoreFault::Unreadable => {
            rename_connection
                .execute_batch("ALTER TABLE retained_handoff_pins RENAME TO moved_pins")
                .unwrap();
            None
        }
        RetainedStoreFault::WriterLock => Some(
            lock_connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap(),
        ),
    };
    match fault {
        RetainedStoreFault::Unreadable => assert!(retained.read(authority).is_err()),
        // A writer lock leaves the retained table readable, so only the write is blocked.
        RetainedStoreFault::WriterLock => {
            assert!(retained.read(authority).unwrap().as_ref() == Some(&previous));
        }
    }
    assert!(
        history
            .stage_source_pin_replacement(&previous, &message, &retained)
            .is_err(),
        "a retained store fault must stop the replacement"
    );
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        Some(previous.generation)
    );
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&previous)
    );

    match writer_lock {
        Some(lock) => lock.rollback().unwrap(),
        None => rename_connection
            .execute_batch("ALTER TABLE moved_pins RENAME TO retained_handoff_pins")
            .unwrap(),
    }
    assert!(retained.read(authority).unwrap().as_ref() == Some(&previous));
    let (retry, stored) = history
        .stage_source_pin_replacement(&previous, &message, &retained)
        .unwrap()
        .expect("the same signed replacement can be retried");
    assert!(stored.pin == pin);
    assert_eq!(stored.generation, previous.generation + 1);
    retry.commit().unwrap();
    assert_eq!(
        CheckpointHistory::read_source_pin_generation(&history.0, authority).unwrap(),
        Some(stored.generation)
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&stored));
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&stored)
    );
}

#[test]
fn interrupted_source_key_replacement_requires_a_matching_retry() {
    check_interrupted_source_key_replacement("delete", "sqlite-journal");
}

#[test]
fn interrupted_source_key_replacement_requires_a_matching_retry_in_wal_mode() {
    check_interrupted_source_key_replacement("wal", "sqlite-wal");
}

fn check_interrupted_source_key_replacement(journal_mode: &str, journal_extension: &str) {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_PINS_FILE_NAME);
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&destination_path);
    let active_mode = destination
        .0
        .pragma_update_and_check(None, "journal_mode", journal_mode, |row| {
            row.get::<_, String>(0)
        })
        .unwrap();
    assert_eq!(active_mode, journal_mode);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let original_signer = SigningKey::from_bytes(&[0x41; 32]);
    let original_source = original_signer.verifying_key();
    let replacement_signer = SigningKey::from_bytes(&[0x42; 32]);
    let replacement_source = replacement_signer.verifying_key();
    let original_pin = TrustedSourcePin::for_source(authority, &original_source);
    let replacement_pin = TrustedSourcePin::for_source(authority, &replacement_source);
    let previous = destination.provision_source_pin(&original_pin).unwrap();
    assert!(retained.remember(&previous).unwrap());
    let authorisation = authority_signer.sign(&source_pin_replacement_transcript(
        &previous,
        &replacement_pin,
    ));
    let message = SourcePinReplacement {
        pin: replacement_pin,
        authorisation,
    }
    .to_bytes();
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));

    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    let mut pending = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &previous,
        original_source,
        expires_at,
    )
    .unwrap();
    let original_handoff =
        CheckpointHandoff::issue(pending.request().unwrap(), &origin, &original_signer).unwrap();
    let original_response = original_handoff
        .to_bytes_with_checkpoint(&checkpoint)
        .unwrap();

    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    let other_pin = TrustedSourcePin::for_source(other_authority, &replacement_source);
    let other_message = SourcePinReplacement {
        pin: other_pin,
        authorisation: authority_signer
            .sign(&source_pin_replacement_transcript(&previous, &other_pin)),
    }
    .to_bytes();
    assert!(
        destination
            .stage_source_pin_replacement(&previous, &other_message, &retained)
            .unwrap()
            .is_none(),
        "the replacement must belong to the same recovery authority"
    );
    let mut extended = message.to_vec();
    extended.push(0);
    let mut tampered = message;
    tampered[32] ^= 1;
    let unchanged = SourcePinReplacement {
        pin: original_pin,
        authorisation,
    }
    .to_bytes();
    for (bytes, scenario) in [
        (
            &message[..message.len() - 1],
            "truncated replacement authorisation",
        ),
        (
            extended.as_slice(),
            "trailing replacement authorisation bytes",
        ),
        (tampered.as_slice(), "changed replacement thumbprint"),
        (
            unchanged.as_slice(),
            "same-key reinstatement sent as a replacement",
        ),
    ] {
        assert!(
            destination
                .stage_source_pin_replacement(&previous, bytes, &retained)
                .unwrap()
                .is_none(),
            "{scenario} must leave the pin unchanged"
        );
    }
    assert!(retained.read(authority).unwrap().as_ref() == Some(&previous));

    fs::write(
        directory.path().join(SOURCE_PIN_REPLACEMENT_FILE_NAME),
        message,
    )
    .unwrap();
    drop(destination);
    drop(retained);
    let journal_path = destination_path.with_extension(journal_extension);
    assert!(
        !journal_path.exists(),
        "the closed history must leave no journal before the writer starts"
    );
    let writer = run_writer(
        "checkpoint_history::handoff::interrupt_source_pin_replacement_writer",
        &destination_path,
    );
    assert_eq!(
        writer.status.code(),
        Some(INTERRUPTED_EXIT),
        "{}\n{}",
        String::from_utf8_lossy(&writer.stdout),
        String::from_utf8_lossy(&writer.stderr)
    );
    assert!(
        journal_path
            .metadata()
            .is_ok_and(|journal| journal.len() > 0),
        "the interrupted replacement writer must leave a non-empty {journal_mode} journal"
    );

    let mut destination = CheckpointHistory::open(&destination_path);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    let stored = CheckpointHistory::read_source_pin(&destination.0, authority).unwrap();
    assert!(
        stored.as_ref() == Some(&previous),
        "the reopened history must recover the previous source pin in {journal_mode} mode"
    );
    let trusted_revision = retained
        .read(authority)
        .unwrap()
        .expect("retained replacement pin survived");
    assert!(trusted_revision.pin == replacement_pin);
    assert_eq!(
        trusted_revision.database_identity,
        previous.database_identity
    );
    assert_eq!(trusted_revision.generation, previous.generation + 1);
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &destination,
            authority,
            &trusted_revision,
            original_source,
            expires_at
        ),
        Err(HandoffStartError::SourcePinRevisionMismatch)
    ));

    assert!(
        destination
            .stage_source_pin_change(&previous, &original_pin, None, &retained)
            .unwrap()
            .is_none(),
        "a retry must use the retained replacement thumbprint"
    );
    let (retry, repaired) = destination
        .stage_source_pin_replacement(&previous, &message, &retained)
        .unwrap()
        .expect("retry can reuse the retained replacement");
    assert!(repaired == trusted_revision);
    retry.commit().unwrap();
    assert!(retained.read(authority).unwrap().as_ref() == Some(&trusted_revision));

    assert_eq!(
        pending.accept_response(
            &original_response,
            &trusted_revision,
            received_at,
            &mut destination
        ),
        Err(HandoffError::SourcePinRevisionMismatch)
    );
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &destination,
            authority,
            &trusted_revision,
            original_source,
            expires_at
        ),
        Err(HandoffStartError::SourceKeyMismatch)
    ));
    assert_eq!(destination.recorded(&authority), None);

    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        replacement_source,
        expires_at,
    )
    .unwrap();
    let replacement_handoff =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &replacement_signer)
            .unwrap();
    let response = replacement_handoff
        .to_bytes_with_checkpoint(&checkpoint)
        .unwrap();
    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, received_at, &mut destination),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        origin.recorded(&authority)
    );
}

#[test]
#[ignore = "child process for the interrupted source key replacement test"]
fn interrupt_source_pin_replacement_writer() {
    let path = std::env::var_os(CHILD_DATABASE).expect("fixture history path");
    let path = Path::new(&path);
    let mut destination = CheckpointHistory::open(path);
    let retained =
        RetainedPinRevisions::open(&path.with_file_name(RETAINED_PINS_FILE_NAME)).unwrap();
    let message = fs::read(path.with_file_name(SOURCE_PIN_REPLACEMENT_FILE_NAME)).unwrap();
    let authority = fixture_authority().verifying_key();
    let previous = CheckpointHistory::read_source_pin(&destination.0, authority)
        .unwrap()
        .expect("revision before replacement");
    let (staged, expected) = destination
        .stage_source_pin_replacement(&previous, &message, &retained)
        .unwrap()
        .expect("staged authorised source pin replacement");
    assert!(retained.read(authority).unwrap().as_ref() == Some(&expected));
    staged.cache_flush().unwrap();
    // Leave the history transaction open so the parent exercises SQLite recovery.
    std::process::exit(INTERRUPTED_EXIT);
}

#[test]
fn restored_history_rejects_an_older_source_pin_at_handoff_start_and_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let snapshot_path = directory.path().join("snapshot.sqlite");
    let retained_path = directory.path().join(RETAINED_PINS_FILE_NAME);
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let (_, checkpoint) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &checkpoint), Ok(true));

    let mut destination = CheckpointHistory::open(&destination_path);
    let previous_revision = destination.provision_source_pin(&pin).unwrap();
    assert!(retained.remember(&previous_revision).unwrap());
    let started_at = Instant::now();
    let expires_at = started_at + Duration::from_secs(60);
    let mut pending = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &previous_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let handoff =
        CheckpointHandoff::issue(pending.request().unwrap(), &origin, &source_signer).unwrap();
    let response = handoff.to_bytes_with_checkpoint(&checkpoint).unwrap();
    drop(destination);
    std::fs::copy(&destination_path, &snapshot_path).unwrap();

    let mut destination = CheckpointHistory::open(&destination_path);
    let (reinstatement, newer_revision) = destination
        .stage_source_pin_change(&previous_revision, &previous_revision.pin, None, &retained)
        .unwrap()
        .expect("staged source pin reinstatement");
    reinstatement.commit().unwrap();
    assert_eq!(
        newer_revision.database_identity,
        previous_revision.database_identity
    );
    assert!(newer_revision.generation > previous_revision.generation);
    assert!(newer_revision.pin == previous_revision.pin);
    let receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &newer_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    assert!(receiver.request().is_some());
    drop(destination);
    drop(retained);

    std::fs::copy(&snapshot_path, &destination_path).unwrap();
    let retained = RetainedPinRevisions::open(&retained_path).unwrap();
    assert!(!retained.remember(&previous_revision).unwrap());
    let trusted_revision = retained
        .read(authority)
        .unwrap()
        .expect("retained source pin revision");
    assert!(trusted_revision == newer_revision);
    let mut restored = CheckpointHistory::open(&destination_path);
    assert!(matches!(
        HandoffReceiver::start_from_history(
            &restored,
            authority,
            &trusted_revision,
            trusted_source,
            expires_at
        ),
        Err(HandoffStartError::SourcePinRevisionMismatch)
    ));
    let received_at = started_at + Duration::from_secs(1);
    assert_eq!(
        pending.accept_response(&response, &trusted_revision, received_at, &mut restored),
        Err(HandoffError::SourcePinRevisionMismatch)
    );
    assert_eq!(
        pending.accept_response(
            &response,
            &previous_revision,
            received_at + Duration::from_secs(1),
            &mut restored
        ),
        Err(HandoffError::NoPendingRequest)
    );
    assert_eq!(restored.recorded(&authority), None);
}

#[test]
fn restored_history_checks_the_retained_checkpoint_when_the_pin_matches() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let snapshot_path = directory.path().join("snapshot.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let (_, current) = shared_revocation_checkpoint();
    let older = signed_at(&current, current.sequence - 1, &authority_signer);
    let mut conflicting = current.clone();
    conflicting.revoked_senders.pop();
    conflicting.signature = authority_signer.sign(&conflicting.transcript());

    let mut history = CheckpointHistory::open(&destination_path);
    let trusted_revision = history.provision_source_pin(&pin).unwrap();
    assert_eq!(history.remember(&authority, &older), Ok(true));
    let snapshot_checkpoint = history
        .recorded(&authority)
        .expect("checkpoint in snapshot");
    drop(history);
    fs::copy(&destination_path, &snapshot_path).unwrap();

    let mut history = CheckpointHistory::open(&destination_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    assert_eq!(retained.remember(&authority, &older), Ok(true));
    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    let mut receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    assert_eq!(origin.remember(&authority, &current), Ok(true));
    let offer =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = offer.to_bytes_with_checkpoint(&current).unwrap();
    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &trusted_revision,
            Some(&mut retained),
            received_at,
            &mut history
        ),
        Ok(true)
    );
    assert_eq!(history.recorded(&authority), Some(offer.checkpoint));
    drop(history);
    drop(retained);

    fs::copy(&snapshot_path, &destination_path).unwrap();
    let mut restored = CheckpointHistory::open(&destination_path);
    assert_eq!(restored.recorded(&authority), Some(snapshot_checkpoint));
    let mut retained = CheckpointHistory::open(&retained_path);
    let minimum = offer.checkpoint;
    assert_eq!(
        retained.recorded(&authority),
        Some(minimum),
        "the handoff must advance the retained checkpoint on disk"
    );
    let mut receiver = HandoffReceiver::start_from_history(
        &restored,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .expect("the restored source pin still matches");

    for (filename, candidate, expected, recorded) in [
        (
            "older.sqlite",
            &older,
            Err(HandoffError::InvalidCheckpoint(
                CheckpointError::StaleSequence,
            )),
            snapshot_checkpoint,
        ),
        (
            "conflicting.sqlite",
            &conflicting,
            Err(HandoffError::InvalidCheckpoint(
                CheckpointError::ConflictingCheckpoint,
            )),
            snapshot_checkpoint,
        ),
        ("current.sqlite", &current, Ok(true), minimum),
    ] {
        let mut origin = CheckpointHistory::open(&directory.path().join(filename));
        assert_eq!(origin.remember(&authority, candidate), Ok(true));
        let offer =
            CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
        let response = offer.to_bytes_with_checkpoint(candidate).unwrap();
        assert_eq!(
            receiver.accept_response_with_retained_history(
                &response,
                &trusted_revision,
                Some(&mut retained),
                received_at,
                &mut restored
            ),
            expected
        );
        assert_eq!(restored.recorded(&authority), Some(recorded));
        assert_eq!(retained.recorded(&authority), Some(minimum));
    }
    assert!(receiver.request().is_none());
    drop(restored);
    let restored = CheckpointHistory::open(&destination_path);
    assert_eq!(restored.recorded(&authority), Some(minimum));
}

#[test]
fn handoff_can_retry_when_the_source_checkpoint_read_fails() {
    let directory = tempfile::tempdir().unwrap();
    let source_path = directory.path().join("source.sqlite");
    let mut origin = CheckpointHistory::open(&source_path);
    let mut destination = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &source);
    let revision = destination.provision_source_pin(&pin).unwrap();
    let received_at = Instant::now();
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &revision,
        source,
        received_at + Duration::from_secs(60),
    )
    .unwrap();
    let request = receiver.request().unwrap();
    assert!(matches!(
        CheckpointHandoff::issue(request, &origin, &source_signer),
        Err(HandoffIssueError::MissingCheckpoint)
    ));

    let (_, current) = shared_revocation_checkpoint();
    assert_eq!(origin.remember(&authority, &current), Ok(true));
    let fault_connection = Connection::open(&source_path).unwrap();
    fault_connection
        .execute_batch("ALTER TABLE revocation_history RENAME TO saved_revocation_history")
        .unwrap();
    assert!(matches!(
        CheckpointHandoff::issue(request, &origin, &source_signer),
        Err(HandoffIssueError::CheckpointReadFailed)
    ));
    assert_eq!(destination.recorded(&authority), None);

    fault_connection
        .execute_batch("ALTER TABLE saved_revocation_history RENAME TO revocation_history")
        .unwrap();
    let offer = CheckpointHandoff::issue(request, &origin, &source_signer).unwrap();
    let response = offer.to_bytes_with_checkpoint(&current).unwrap();
    assert_eq!(
        receiver.accept_response(
            &response,
            &revision,
            received_at + Duration::from_secs(1),
            &mut destination
        ),
        Ok(true)
    );
    assert_eq!(destination.recorded(&authority), Some(offer.checkpoint));
    assert!(receiver.request().is_none());
}

#[test]
fn pending_handoff_checks_the_checkpoint_advanced_by_another_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut history = CheckpointHistory::open(&history_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &source);
    let revision = history.provision_source_pin(&pin).unwrap();
    let (_, current) = shared_revocation_checkpoint();
    let older = signed_at(&current, current.sequence - 1, &authority_signer);
    assert_eq!(history.remember(&authority, &older), Ok(true));
    assert_eq!(retained.remember(&authority, &older), Ok(true));
    assert_eq!(origin.remember(&authority, &older), Ok(true));

    let started_at = Instant::now();
    let expires_at = started_at + Duration::from_secs(60);
    let mut pending =
        HandoffReceiver::start_from_history(&history, authority, &revision, source, expires_at)
            .unwrap();
    let older_offer =
        CheckpointHandoff::issue(pending.request().unwrap(), &origin, &source_signer).unwrap();
    let older_response = older_offer.to_bytes_with_checkpoint(&older).unwrap();

    let mut other_history = CheckpointHistory::open(&history_path);
    let mut other_retained = CheckpointHistory::open(&retained_path);
    let mut other_receiver = HandoffReceiver::start_from_history(
        &other_history,
        authority,
        &revision,
        source,
        expires_at,
    )
    .unwrap();
    assert_eq!(origin.remember(&authority, &current), Ok(true));
    let newer_offer =
        CheckpointHandoff::issue(other_receiver.request().unwrap(), &origin, &source_signer)
            .unwrap();
    let newer_response = newer_offer.to_bytes_with_checkpoint(&current).unwrap();
    assert_eq!(
        other_receiver.accept_response_with_retained_history(
            &newer_response,
            &revision,
            Some(&mut other_retained),
            started_at + Duration::from_secs(1),
            &mut other_history
        ),
        Ok(true)
    );

    assert_eq!(
        pending.accept_response_with_retained_history(
            &older_response,
            &revision,
            Some(&mut retained),
            started_at + Duration::from_secs(2),
            &mut history
        ),
        Err(HandoffError::InvalidCheckpoint(
            CheckpointError::StaleSequence,
        ))
    );
    assert_eq!(history.recorded(&authority), Some(newer_offer.checkpoint));
    assert_eq!(retained.recorded(&authority), Some(newer_offer.checkpoint));

    let retry_offer =
        CheckpointHandoff::issue(pending.request().unwrap(), &origin, &source_signer).unwrap();
    let retry_response = retry_offer.to_bytes_with_checkpoint(&current).unwrap();
    assert_eq!(
        pending.accept_response_with_retained_history(
            &retry_response,
            &revision,
            Some(&mut retained),
            started_at + Duration::from_secs(3),
            &mut history
        ),
        Ok(false)
    );
    assert!(pending.request().is_none());
}

#[test]
fn handoffs_keep_retained_checkpoints_independent_across_authorities() {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut history = CheckpointHistory::open(&history_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    let authority = fixture_authority().verifying_key();
    let other_authority_signer = synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23)));
    let other_authority = other_authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let source = source_signer.verifying_key();
    let first_revision = history
        .provision_source_pin(&TrustedSourcePin::for_source(authority, &source))
        .unwrap();
    let other_revision = history
        .provision_source_pin(&TrustedSourcePin::for_source(other_authority, &source))
        .unwrap();

    let (_, current) = shared_revocation_checkpoint();
    let mut other_current = current.clone();
    other_current.revoked_senders.pop();
    let other_older = signed_at(
        &other_current,
        current.sequence - 1,
        &other_authority_signer,
    );
    let other_current = signed_at(&other_current, current.sequence, &other_authority_signer);
    let first_identity = current.verify(&authority, None).unwrap();
    let other_identity = other_current.verify(&other_authority, None).unwrap();
    assert_ne!(first_identity.digest, other_identity.digest);

    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    for (authority, revision, checkpoint) in [
        (authority, &first_revision, &current),
        (other_authority, &other_revision, &other_older),
        (other_authority, &other_revision, &other_current),
    ] {
        assert_eq!(origin.remember(&authority, checkpoint), Ok(true));
        let mut receiver =
            HandoffReceiver::start_from_history(&history, authority, revision, source, expires_at)
                .unwrap();
        let offer =
            CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
        let response = offer.to_bytes_with_checkpoint(checkpoint).unwrap();
        assert_eq!(
            receiver.accept_response_with_retained_history(
                &response,
                revision,
                Some(&mut retained),
                received_at,
                &mut history
            ),
            Ok(true)
        );
    }

    drop(history);
    drop(retained);
    let history = CheckpointHistory::open(&history_path);
    let retained = CheckpointHistory::open(&retained_path);
    for store in [&history, &retained] {
        assert_eq!(store.recorded(&authority), Some(first_identity));
        assert_eq!(store.recorded(&other_authority), Some(other_identity));
    }
}

#[test]
fn interrupted_handoff_keeps_the_retained_checkpoint_until_retry() {
    check_interrupted_checkpoint_handoff("delete", "sqlite-journal");
}

#[test]
fn interrupted_handoff_keeps_the_retained_checkpoint_in_wal_mode() {
    check_interrupted_checkpoint_handoff("wal", "sqlite-wal");
}

fn check_interrupted_checkpoint_handoff(journal_mode: &str, journal_extension: &str) {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let (_, current) = shared_revocation_checkpoint();
    let previous = signed_at(&current, current.sequence - 1, &authority_signer);
    let previous_identity = previous.verify(&authority, None).unwrap();
    let current_identity = current.verify(&authority, None).unwrap();

    let mut history = CheckpointHistory::open(&destination_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    for store in [&history, &retained] {
        let active_mode = store
            .0
            .pragma_update_and_check(None, "journal_mode", journal_mode, |row| {
                row.get::<_, String>(0)
            })
            .unwrap();
        assert_eq!(active_mode, journal_mode);
    }
    let trusted_revision = history.provision_source_pin(&pin).unwrap();
    assert_eq!(history.remember(&authority, &previous), Ok(true));
    assert_eq!(retained.remember(&authority, &previous), Ok(true));
    drop(history);
    drop(retained);
    let history_journal = destination_path.with_extension(journal_extension);
    let retained_journal = retained_path.with_extension(journal_extension);
    assert!(!history_journal.exists());
    assert!(!retained_journal.exists());

    let writer = run_writer(
        "checkpoint_history::handoff::interrupt_retained_checkpoint_handoff_writer",
        &destination_path,
    );
    assert_eq!(
        writer.status.code(),
        Some(INTERRUPTED_EXIT),
        "{}\n{}",
        String::from_utf8_lossy(&writer.stdout),
        String::from_utf8_lossy(&writer.stderr)
    );
    let history_journal_has_bytes = history_journal.metadata().is_ok_and(|file| file.len() > 0);
    let retained_journal_has_bytes = retained_journal.metadata().is_ok_and(|file| file.len() > 0);
    let mut history = CheckpointHistory::open(&destination_path);
    assert_eq!(
        history.recorded(&authority),
        Some(previous_identity),
        "history must recover the previous checkpoint after writer exit"
    );
    assert!(
        history_journal_has_bytes,
        "the interrupted checkpoint writer must leave a non-empty history journal"
    );
    let mut retained = CheckpointHistory::open(&retained_path);
    assert_eq!(
        retained.recorded(&authority),
        Some(current_identity),
        "the retained checkpoint must survive writer exit"
    );
    if journal_mode == "wal" {
        assert!(
            retained_journal_has_bytes,
            "the committed retained checkpoint must leave a non-empty WAL"
        );
    }

    let received_at = Instant::now();
    let mut receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &trusted_revision,
        trusted_source,
        received_at + Duration::from_secs(60),
    )
    .expect("the committed source pin still matches");
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    for (checkpoint, expected, recorded) in [
        (
            &previous,
            Err(HandoffError::InvalidCheckpoint(
                CheckpointError::StaleSequence,
            )),
            previous_identity,
        ),
        (&current, Ok(true), current_identity),
    ] {
        assert_eq!(origin.remember(&authority, checkpoint), Ok(true));
        let offer =
            CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
        let response = offer.to_bytes_with_checkpoint(checkpoint).unwrap();
        assert_eq!(
            receiver.accept_response_with_retained_history(
                &response,
                &trusted_revision,
                Some(&mut retained),
                received_at,
                &mut history
            ),
            expected
        );
        assert_eq!(history.recorded(&authority), Some(recorded));
        assert_eq!(retained.recorded(&authority), Some(current_identity));
    }
    assert!(receiver.request().is_none());
    drop(history);
    let history = CheckpointHistory::open(&destination_path);
    assert_eq!(history.recorded(&authority), Some(current_identity));
}

#[test]
#[ignore = "child process for the interrupted checkpoint handoff test"]
fn interrupt_retained_checkpoint_handoff_writer() {
    let path = std::env::var_os(CHILD_DATABASE).expect("fixture history path");
    let path = Path::new(&path);
    let mut history = CheckpointHistory::open(path);
    let mut retained =
        CheckpointHistory::open(&path.with_file_name(RETAINED_CHECKPOINTS_FILE_NAME));
    let authority = fixture_authority().verifying_key();
    let pin = CheckpointHistory::read_source_pin(&history.0, authority)
        .unwrap()
        .expect("committed source pin");
    let (_, current) = shared_revocation_checkpoint();
    let checkpoint = current.verify(&authority, None).unwrap();
    let (staged, advanced) = history
        .stage_handoff(&pin, checkpoint, Some(&mut retained))
        .unwrap();
    assert!(advanced);
    staged.cache_flush().unwrap();
    // Exit after saving the retained checkpoint so reopening must recover history.
    std::process::exit(INTERRUPTED_EXIT);
}

#[test]
fn handoff_commits_in_wal_mode_while_readers_hold_both_snapshots() {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut history = CheckpointHistory::open(&history_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let source = source_signer.verifying_key();
    let (_, current) = shared_revocation_checkpoint();
    let previous = signed_at(&current, current.sequence - 1, &authority_signer);
    let previous_identity = previous.verify(&authority, None).unwrap();
    let journal_mode = "wal";
    for store in [&mut history, &mut retained] {
        let active_mode = store
            .0
            .pragma_update_and_check(None, "journal_mode", journal_mode, |row| {
                row.get::<_, String>(0)
            })
            .unwrap();
        assert_eq!(active_mode, journal_mode);
        store.0.busy_timeout(Duration::ZERO).unwrap();
        assert_eq!(store.remember(&authority, &previous), Ok(true));
    }
    let revision = history
        .provision_source_pin(&TrustedSourcePin::for_source(authority, &source))
        .unwrap();
    assert_eq!(origin.remember(&authority, &current), Ok(true));

    let mut readers = [
        CheckpointHistory::open(&history_path),
        CheckpointHistory::open(&retained_path),
    ];
    let snapshots = readers
        .each_mut()
        .map(|reader| reader.0.transaction().unwrap());
    // Read each snapshot before handoff so both readers hold the earlier view.
    for snapshot in &snapshots {
        assert_eq!(
            CheckpointHistory::read(snapshot, &authority),
            Some(previous_identity)
        );
    }

    let received_at = Instant::now();
    let mut receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &revision,
        source,
        received_at + Duration::from_secs(60),
    )
    .unwrap();
    let offer =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = offer.to_bytes_with_checkpoint(&current).unwrap();
    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &revision,
            Some(&mut retained),
            received_at,
            &mut history
        ),
        Ok(true)
    );
    assert!(receiver.request().is_none());
    assert_eq!(history.recorded(&authority), Some(offer.checkpoint));
    assert_eq!(retained.recorded(&authority), Some(offer.checkpoint));

    for snapshot in snapshots {
        assert_eq!(
            CheckpointHistory::read(&snapshot, &authority),
            Some(previous_identity)
        );
        snapshot.commit().unwrap();
    }
    for reader in &readers {
        assert_eq!(reader.recorded(&authority), Some(offer.checkpoint));
    }
}

#[test]
fn handoff_can_retry_when_a_reader_blocks_the_retained_checkpoint_commit() {
    check_handoff_retry_after_store_lock(HandoffStoreLock::RetainedReader);
}

#[test]
fn handoff_can_retry_when_a_reader_blocks_the_history_commit() {
    check_handoff_retry_after_store_lock(HandoffStoreLock::HistoryReader);
}

#[test]
fn handoff_can_retry_when_a_writer_locks_the_retained_checkpoint_store() {
    check_handoff_retry_after_store_lock(HandoffStoreLock::RetainedWriter);
}

#[test]
fn handoff_can_retry_when_a_writer_locks_the_history_store() {
    check_handoff_retry_after_store_lock(HandoffStoreLock::HistoryWriter);
}

enum HandoffStoreLock {
    RetainedReader,
    HistoryReader,
    RetainedWriter,
    HistoryWriter,
}

fn check_handoff_retry_after_store_lock(store_lock: HandoffStoreLock) {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut history = CheckpointHistory::open(&history_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    for store in [&history, &retained] {
        store
            .0
            .execute_batch("PRAGMA journal_mode = DELETE")
            .unwrap();
        store.0.busy_timeout(Duration::ZERO).unwrap();
    }
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = history.provision_source_pin(&pin).unwrap();
    let (_, current) = shared_revocation_checkpoint();
    let previous = signed_at(&current, current.sequence - 1, &authority_signer);
    let previous_identity = previous.verify(&authority, None).unwrap();
    let current_identity = current.verify(&authority, None).unwrap();
    assert_eq!(history.remember(&authority, &previous), Ok(true));
    assert_eq!(retained.remember(&authority, &previous), Ok(true));
    assert_eq!(origin.remember(&authority, &current), Ok(true));

    let (locked_path, transaction, expected_error, retained_after_failure) = match store_lock {
        HandoffStoreLock::RetainedReader => (
            &retained_path,
            TransactionBehavior::Deferred,
            HandoffError::RetainedCheckpointCommitFailed,
            previous_identity,
        ),
        HandoffStoreLock::HistoryReader => (
            &history_path,
            TransactionBehavior::Deferred,
            HandoffError::HistoryCommitFailed,
            current_identity,
        ),
        HandoffStoreLock::RetainedWriter => (
            &retained_path,
            TransactionBehavior::Immediate,
            HandoffError::RetainedCheckpointWriteUnavailable,
            previous_identity,
        ),
        HandoffStoreLock::HistoryWriter => (
            &history_path,
            TransactionBehavior::Immediate,
            HandoffError::HistoryWriteUnavailable,
            previous_identity,
        ),
    };
    // A deferred read blocks commit, while an immediate transaction reserves the write lock.
    let mut lock_connection = CheckpointHistory::open(locked_path);
    let lock = lock_connection
        .0
        .transaction_with_behavior(transaction)
        .unwrap();
    assert_eq!(
        CheckpointHistory::read(&lock, &authority),
        Some(previous_identity)
    );
    let received_at = Instant::now();
    let mut receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &trusted_revision,
        trusted_source,
        received_at + Duration::from_secs(60),
    )
    .unwrap();
    let offer =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = offer.to_bytes_with_checkpoint(&current).unwrap();

    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &trusted_revision,
            Some(&mut retained),
            received_at,
            &mut history
        ),
        Err(expected_error)
    );
    assert_eq!(history.recorded(&authority), Some(previous_identity));
    assert_eq!(retained.recorded(&authority), Some(retained_after_failure));
    assert!(receiver.request().is_some());

    lock.rollback().unwrap();
    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &trusted_revision,
            Some(&mut retained),
            received_at + Duration::from_secs(1),
            &mut history
        ),
        Ok(true)
    );
    assert!(receiver.request().is_none());
    drop(history);
    drop(retained);
    let history = CheckpointHistory::open(&history_path);
    let retained = CheckpointHistory::open(&retained_path);
    assert_eq!(history.recorded(&authority), Some(offer.checkpoint));
    assert_eq!(retained.recorded(&authority), Some(offer.checkpoint));
}

#[test]
fn handoff_can_retry_when_sqlite_rejects_the_history_write() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::HistoryWrite);
}

#[test]
fn handoff_can_retry_when_sqlite_rejects_the_retained_checkpoint_write() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::RetainedWrite);
}

#[test]
fn handoff_can_retry_when_sqlite_skips_the_history_update() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::HistorySkippedWrite);
}

#[test]
fn handoff_can_retry_when_sqlite_skips_the_retained_checkpoint_update() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::RetainedSkippedWrite);
}

#[test]
fn handoff_can_retry_when_the_history_checkpoint_written_differs() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::HistoryWriteMismatch);
}

#[test]
fn handoff_can_retry_when_the_retained_checkpoint_written_differs() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::RetainedWriteMismatch);
}

#[test]
fn handoff_can_retry_when_the_history_checkpoint_read_fails() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::HistoryRead);
}

#[test]
fn handoff_can_retry_when_the_retained_checkpoint_read_fails() {
    check_handoff_retry_after_checkpoint_error(CheckpointStatementFault::RetainedRead);
}

enum CheckpointStatementFault {
    HistoryWrite,
    RetainedWrite,
    HistorySkippedWrite,
    RetainedSkippedWrite,
    HistoryWriteMismatch,
    RetainedWriteMismatch,
    HistoryRead,
    RetainedRead,
}

fn check_handoff_retry_after_checkpoint_error(fault: CheckpointStatementFault) {
    let directory = tempfile::tempdir().unwrap();
    let history_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut history = CheckpointHistory::open(&history_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let source = source_signer.verifying_key();
    let pin = TrustedSourcePin::for_source(authority, &source);
    let trusted_revision = history.provision_source_pin(&pin).unwrap();
    let (_, current) = shared_revocation_checkpoint();
    let previous = signed_at(&current, current.sequence - 1, &authority_signer);
    let previous_identity = previous.verify(&authority, None).unwrap();
    assert_eq!(history.remember(&authority, &previous), Ok(true));
    assert_eq!(retained.remember(&authority, &previous), Ok(true));
    assert_eq!(origin.remember(&authority, &current), Ok(true));

    let reject_write = (
        "CREATE TRIGGER reject_checkpoint_update BEFORE UPDATE ON revocation_history
         BEGIN SELECT RAISE(ABORT, 'fixture rejected checkpoint update'); END;",
        "DROP TRIGGER reject_checkpoint_update",
    );
    let skip_write = (
        "CREATE TRIGGER skip_checkpoint_update BEFORE UPDATE ON revocation_history
         BEGIN SELECT RAISE(IGNORE); END;",
        "DROP TRIGGER skip_checkpoint_update",
    );
    let reject_read = (
        "ALTER TABLE revocation_history RENAME TO saved_revocation_history",
        "ALTER TABLE saved_revocation_history RENAME TO revocation_history",
    );
    let change_digest = (
        "CREATE TRIGGER change_checkpoint_digest AFTER UPDATE ON revocation_history
         WHEN NEW.digest != zeroblob(32)
         BEGIN UPDATE revocation_history SET digest = zeroblob(32)
         WHERE authority = NEW.authority; END;",
        "DROP TRIGGER change_checkpoint_digest",
    );
    let (path, (inject_fault, clear_fault), expected_error) = match fault {
        CheckpointStatementFault::RetainedWrite => (
            &retained_path,
            reject_write,
            HandoffError::RetainedCheckpointWriteUnavailable,
        ),
        CheckpointStatementFault::HistoryWrite => (
            &history_path,
            reject_write,
            HandoffError::HistoryWriteUnavailable,
        ),
        CheckpointStatementFault::RetainedSkippedWrite => (
            &retained_path,
            skip_write,
            HandoffError::RetainedCheckpointWriteUnavailable,
        ),
        CheckpointStatementFault::HistorySkippedWrite => (
            &history_path,
            skip_write,
            HandoffError::HistoryWriteUnavailable,
        ),
        CheckpointStatementFault::RetainedWriteMismatch => (
            &retained_path,
            change_digest,
            HandoffError::RetainedCheckpointWriteUnavailable,
        ),
        CheckpointStatementFault::HistoryWriteMismatch => (
            &history_path,
            change_digest,
            HandoffError::HistoryWriteUnavailable,
        ),
        CheckpointStatementFault::RetainedRead => (
            &retained_path,
            reject_read,
            HandoffError::RetainedCheckpointReadFailed,
        ),
        CheckpointStatementFault::HistoryRead => (
            &history_path,
            reject_read,
            HandoffError::HistoryCheckpointReadFailed,
        ),
    };
    let fault_connection = Connection::open(path).unwrap();
    fault_connection.execute_batch(inject_fault).unwrap();
    let received_at = Instant::now();
    let mut receiver = HandoffReceiver::start_from_history(
        &history,
        authority,
        &trusted_revision,
        source,
        received_at + Duration::from_secs(60),
    )
    .unwrap();
    let offer =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = offer.to_bytes_with_checkpoint(&current).unwrap();
    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &trusted_revision,
            Some(&mut retained),
            received_at,
            &mut history
        ),
        Err(expected_error)
    );
    assert!(receiver.request().is_some());

    fault_connection.execute_batch(clear_fault).unwrap();
    assert_eq!(history.recorded(&authority), Some(previous_identity));
    assert_eq!(retained.recorded(&authority), Some(previous_identity));
    assert_eq!(
        receiver.accept_response_with_retained_history(
            &response,
            &trusted_revision,
            Some(&mut retained),
            received_at + Duration::from_secs(1),
            &mut history
        ),
        Ok(true)
    );
    assert!(receiver.request().is_none());
    drop(history);
    drop(retained);
    let history = CheckpointHistory::open(&history_path);
    let retained = CheckpointHistory::open(&retained_path);
    assert_eq!(history.recorded(&authority), Some(offer.checkpoint));
    assert_eq!(retained.recorded(&authority), Some(offer.checkpoint));
}

#[test]
fn competing_authorised_replacement_cannot_displace_the_retained_pin() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("destination.sqlite");
    let mut history = CheckpointHistory::open(&path);
    let mut competing_writer = CheckpointHistory::open(&path);
    let retained =
        RetainedPinRevisions::open(&directory.path().join(RETAINED_PINS_FILE_NAME)).unwrap();
    let authority_signer = fixture_authority();
    let authority = authority_signer.verifying_key();
    let original_source = SigningKey::from_bytes(&[0x41; 32]).verifying_key();
    let original_pin = TrustedSourcePin::for_source(authority, &original_source);
    let previous = history.provision_source_pin(&original_pin).unwrap();
    assert!(retained.remember(&previous).unwrap());
    let observed = CheckpointHistory::read_source_pin(&competing_writer.0, authority)
        .unwrap()
        .expect("competing writer observed the original pin");

    let signed_replacement = |source_key| {
        let pin = TrustedSourcePin::for_source(authority, &source_key);
        SourcePinReplacement {
            pin,
            authorisation: authority_signer
                .sign(&source_pin_replacement_transcript(&previous, &pin)),
        }
        .to_bytes()
    };
    let first_source = SigningKey::from_bytes(&[0x42; 32]).verifying_key();
    let competing_source = SigningKey::from_bytes(&[0x43; 32]).verifying_key();
    let first_message = signed_replacement(first_source);
    let competing_message = signed_replacement(competing_source);

    let (staged, first_revision) = history
        .stage_source_pin_replacement(&previous, &first_message, &retained)
        .unwrap()
        .expect("the first replacement can stage");
    staged.rollback().unwrap();

    assert!(
        competing_writer
            .stage_source_pin_replacement(&observed, &competing_message, &retained)
            .unwrap()
            .is_none(),
        "an authorisation for a different source key must leave the retained pin alone"
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&first_revision));
    assert!(
        CheckpointHistory::read_source_pin(&competing_writer.0, authority)
            .unwrap()
            .as_ref()
            == Some(&previous)
    );

    let (retry, repaired) = competing_writer
        .stage_source_pin_replacement(&observed, &first_message, &retained)
        .unwrap()
        .expect("another connection can retry the exact replacement");
    assert!(repaired == first_revision);
    retry.commit().unwrap();
    assert!(
        CheckpointHistory::read_source_pin(&history.0, authority)
            .unwrap()
            .as_ref()
            == Some(&first_revision)
    );
    assert!(retained.read(authority).unwrap().as_ref() == Some(&first_revision));
}

#[test]
fn fresh_history_requires_the_checkpoint_selected_for_its_challenge() {
    let directory = tempfile::tempdir().unwrap();
    let source_path = directory.path().join("source.sqlite");
    let destination_path = directory.path().join("destination.sqlite");
    let mut origin = CheckpointHistory::open(&source_path);
    let mut destination = CheckpointHistory::open(&destination_path);

    let (_, current) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&trusted_pin).unwrap();
    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);

    let earlier = signed_at(&current, current.sequence - 1, &signer);
    assert_eq!(origin.remember(&authority, &earlier), Ok(true));
    let (earlier_challenge, earlier_handoff) = {
        let abandoned = HandoffReceiver::start_from_history(
            &destination,
            authority,
            &trusted_revision,
            trusted_source,
            expires_at,
        )
        .unwrap();
        let request = abandoned.request().unwrap();
        let handoff = CheckpointHandoff::issue(request, &origin, &source_signer).unwrap();
        (request.challenge, handoff)
    };
    assert_eq!(origin.remember(&authority, &current), Ok(true));
    drop(origin);

    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let request = receiver.request().unwrap();
    assert_ne!(request.challenge, earlier_challenge);
    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    let different_request = HandoffRequest {
        authority: other_authority,
        challenge: request.challenge,
    };

    let origin = CheckpointHistory::open(&source_path);
    let handoff = CheckpointHandoff::issue(request, &origin, &source_signer).unwrap();
    assert!(matches!(
        CheckpointHandoff::issue(&different_request, &origin, &source_signer),
        Err(HandoffIssueError::MissingCheckpoint)
    ));
    assert_eq!(
        handoff.verify(&different_request, &trusted_source, &current),
        Err(HandoffError::InvalidSourceProof)
    );
    let other_signer = SigningKey::from_bytes(&[0x42; 32]);
    let untrusted = CheckpointHandoff::issue(request, &origin, &other_signer).unwrap();
    let tampered = CheckpointHandoff {
        checkpoint: earlier_handoff.checkpoint,
        signature: handoff.signature,
    };
    let mut conflict = current.clone();
    conflict.revoked_senders.pop();
    conflict.signature = signer.sign(&conflict.transcript());
    let mut invalid = current.clone();
    invalid.signature = earlier.signature;

    for (offer, candidate, expected_error) in [
        (&earlier_handoff, &earlier, HandoffError::InvalidSourceProof),
        (&untrusted, &current, HandoffError::InvalidSourceProof),
        (&tampered, &earlier, HandoffError::InvalidSourceProof),
        (&handoff, &earlier, HandoffError::CheckpointMismatch),
        (&handoff, &conflict, HandoffError::CheckpointMismatch),
        (
            &handoff,
            &invalid,
            HandoffError::InvalidCheckpoint(CheckpointError::InvalidSignature),
        ),
    ] {
        assert_eq!(
            receiver.accept(
                offer,
                candidate,
                &trusted_revision,
                None,
                received_at,
                &mut destination
            ),
            Err(expected_error)
        );
        assert_eq!(destination.recorded(&authority), None);
        assert_eq!(destination.recorded(&other_authority), None);
    }

    assert_eq!(
        receiver.accept(
            &handoff,
            &current,
            &trusted_revision,
            None,
            received_at,
            &mut destination
        ),
        Ok(true)
    );
    assert_eq!(
        receiver.accept(
            &handoff,
            &current,
            &trusted_revision,
            None,
            received_at,
            &mut destination
        ),
        Err(HandoffError::NoPendingRequest)
    );
    assert!(receiver.request().is_none());
    drop(destination);
    let destination = CheckpointHistory::open(&destination_path);
    let recorded = destination
        .recorded(&authority)
        .expect("handed-off checkpoint");
    assert_eq!(
        current.verify_against_history(&authority, recorded),
        Ok(recorded)
    );
    assert_eq!(
        conflict.verify_against_history(&authority, recorded),
        Err(CheckpointError::ConflictingCheckpoint)
    );
}

#[test]
fn expired_handoff_cannot_seed_checkpoint_history() {
    let directory = tempfile::tempdir().unwrap();
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let (_, current) = shared_revocation_checkpoint();
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&trusted_pin).unwrap();
    assert_eq!(origin.remember(&authority, &current), Ok(true));

    let window = Duration::from_secs(60);
    let expires_at = Instant::now() + window;
    let mut expired = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let old_handoff =
        CheckpointHandoff::issue(expired.request().unwrap(), &origin, &source_signer).unwrap();
    assert_eq!(
        expired.accept(
            &old_handoff,
            &current,
            &trusted_revision,
            None,
            expires_at,
            &mut destination
        ),
        Err(HandoffError::ExpiredRequest)
    );
    let retry_at = expires_at + Duration::from_nanos(1);
    assert_eq!(
        expired.accept(
            &old_handoff,
            &current,
            &trusted_revision,
            None,
            retry_at,
            &mut destination
        ),
        Err(HandoffError::NoPendingRequest)
    );
    assert!(expired.request().is_none());
    assert_eq!(destination.recorded(&authority), None);

    let retry_expires_at = retry_at + window;
    let mut retry = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        retry_expires_at,
    )
    .unwrap();
    assert_eq!(
        retry.accept(
            &old_handoff,
            &current,
            &trusted_revision,
            None,
            retry_at,
            &mut destination
        ),
        Err(HandoffError::InvalidSourceProof)
    );
    let fresh_handoff =
        CheckpointHandoff::issue(retry.request().unwrap(), &origin, &source_signer).unwrap();
    let just_before_expiry = retry_expires_at - Duration::from_nanos(1);
    assert_eq!(
        retry.accept(
            &fresh_handoff,
            &current,
            &trusted_revision,
            None,
            just_before_expiry,
            &mut destination
        ),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        Some(fresh_handoff.checkpoint)
    );
}

#[test]
fn checkpoint_handoff_checks_transferred_bytes_before_seeding_history() {
    let directory = tempfile::tempdir().unwrap();
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let (_, current) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&trusted_pin).unwrap();
    let candidate = signed_at(&current, 0x0102_0304_0506_0708, &signer);
    assert_eq!(origin.remember(&authority, &candidate), Ok(true));

    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let request = receiver.request().unwrap().to_bytes();
    assert!(HandoffRequest::from_bytes(&request[..request.len() - 1]).is_none());
    let mut extended_request = request.to_vec();
    extended_request.push(0);
    assert!(HandoffRequest::from_bytes(&extended_request).is_none());
    let decoded_request = HandoffRequest::from_bytes(&request).unwrap();

    let response = CheckpointHandoff::issue(&decoded_request, &origin, &source_signer)
        .unwrap()
        .to_bytes();
    assert_eq!(&response[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(CheckpointHandoff::from_bytes(&response[..response.len() - 1]).is_none());
    let mut extended_response = response.to_vec();
    extended_response.push(0);
    assert!(CheckpointHandoff::from_bytes(&extended_response).is_none());

    let mut modified_response = response;
    modified_response[8] ^= 1;
    let modified = CheckpointHandoff::from_bytes(&modified_response).unwrap();
    assert_eq!(
        receiver.accept(
            &modified,
            &candidate,
            &trusted_revision,
            None,
            received_at,
            &mut destination
        ),
        Err(HandoffError::InvalidSourceProof)
    );
    assert_eq!(destination.recorded(&authority), None);

    let handoff = CheckpointHandoff::from_bytes(&response).unwrap();
    assert_eq!(
        receiver.accept(
            &handoff,
            &candidate,
            &trusted_revision,
            None,
            received_at,
            &mut destination
        ),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        origin.recorded(&authority)
    );
}
#[test]
fn checkpoint_handoff_carries_exactly_the_maximum_revoked_senders() {
    let directory = tempfile::tempdir().unwrap();
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let (_, current) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&trusted_pin).unwrap();

    // The handoff only carries these bytes, so distinct synthetic values are enough.
    let mut full = current.clone();
    full.revoked_senders = (0..MAX_HANDOFF_REVOKED_SENDERS)
        .map(|index| {
            let mut sender = current.revoked_senders[0];
            sender[1] = index;
            sender
        })
        .collect();
    full.signature = signer.sign(&full.transcript());
    assert_eq!(
        full.revoked_senders.len(),
        usize::from(MAX_HANDOFF_REVOKED_SENDERS)
    );
    assert_eq!(origin.remember(&authority, &full), Ok(true));

    let received_at = Instant::now();
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        received_at + Duration::from_secs(60),
    )
    .unwrap();
    let handoff =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = handoff.to_bytes_with_checkpoint(&full).unwrap();
    assert_eq!(
        response.len(),
        HANDOFF_RESPONSE_BYTES + 1 + usize::from(MAX_HANDOFF_REVOKED_SENDERS) * 65 + 64
    );
    let (_, decoded) = CheckpointHandoff::from_bytes_with_checkpoint(&response).unwrap();
    assert_eq!(decoded.revoked_senders, full.revoked_senders);

    // A sender count that disagrees with the bytes that follow it must not be accepted.
    let short = handoff.to_bytes_with_checkpoint(&current).unwrap();
    let count_at = HANDOFF_RESPONSE_BYTES;
    for (message, count) in [
        (&response, 0),
        (&response, MAX_HANDOFF_REVOKED_SENDERS - 1),
        (&short, short[count_at] - 1),
        (&short, short[count_at] + 1),
    ] {
        let mut altered = message.clone();
        altered[count_at] = count;
        assert_eq!(
            receiver.accept_response(&altered, &trusted_revision, received_at, &mut destination),
            Err(HandoffError::InvalidResponse),
            "sender count {count} must not match the transferred bytes"
        );
    }
    assert_eq!(destination.recorded(&authority), None);

    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, received_at, &mut destination),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        origin.recorded(&authority)
    );
}
#[test]
fn handoff_orders_checkpoint_sequences_above_the_signed_integer_limit() {
    let directory = tempfile::tempdir().unwrap();
    let destination_path = directory.path().join("destination.sqlite");
    let retained_path = directory.path().join(RETAINED_CHECKPOINTS_FILE_NAME);
    let mut destination = CheckpointHistory::open(&destination_path);
    let mut retained = CheckpointHistory::open(&retained_path);
    let (_, current) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&trusted_pin).unwrap();

    // Each checkpoint comes from its own source history, so the source never rejects it first.
    let mut handoff = |checkpoint: &SignedRevocationCheckpoint, name: &str| {
        let mut origin = CheckpointHistory::open(&directory.path().join(name));
        assert_eq!(origin.remember(&authority, checkpoint), Ok(true));
        let received_at = Instant::now();
        let mut receiver = HandoffReceiver::start_from_history(
            &destination,
            authority,
            &trusted_revision,
            trusted_source,
            received_at + Duration::from_secs(60),
        )
        .unwrap();
        let offer =
            CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
        let response = offer.to_bytes_with_checkpoint(checkpoint).unwrap();
        receiver.accept_response_with_retained_history(
            &response,
            &trusted_revision,
            Some(&mut retained),
            received_at,
            &mut destination,
        )
    };

    let limit = i64::MAX as u64;
    let below = signed_at(&current, limit, &signer);
    let above = signed_at(&current, limit + 1, &signer);
    let highest = signed_at(&current, u64::MAX, &signer);
    let mut expected = None;
    for (checkpoint, name) in [
        (&below, "below.sqlite"),
        (&above, "above.sqlite"),
        (&highest, "highest.sqlite"),
    ] {
        assert_eq!(
            handoff(checkpoint, name),
            Ok(true),
            "sequence {}",
            checkpoint.sequence
        );
        expected = Some(checkpoint.verify(&authority, None).unwrap());
    }
    let expected = expected.unwrap();

    let mut conflicting = highest.clone();
    conflicting.revoked_senders.pop();
    conflicting.signature = signer.sign(&conflicting.transcript());
    assert_eq!(handoff(&highest, "repeat.sqlite"), Ok(false));
    assert_eq!(
        handoff(&above, "stale.sqlite"),
        Err(HandoffError::InvalidCheckpoint(
            CheckpointError::StaleSequence
        ))
    );
    assert_eq!(
        handoff(&conflicting, "conflicting.sqlite"),
        Err(HandoffError::InvalidCheckpoint(
            CheckpointError::ConflictingCheckpoint
        ))
    );
    assert_eq!(destination.recorded(&authority), Some(expected));
    assert_eq!(retained.recorded(&authority), Some(expected));
    drop(destination);
    drop(retained);
    assert_eq!(
        CheckpointHistory::open(&destination_path).recorded(&authority),
        Some(expected)
    );
    assert_eq!(
        CheckpointHistory::open(&retained_path).recorded(&authority),
        Some(expected)
    );
}
#[test]
fn handoff_rejects_every_single_byte_change_in_the_response() {
    let directory = tempfile::tempdir().unwrap();
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let (_, current) = shared_revocation_checkpoint();
    let authority = fixture_authority().verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&trusted_pin).unwrap();
    assert_eq!(origin.remember(&authority, &current), Ok(true));

    let received_at = Instant::now();
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        received_at + Duration::from_secs(60),
    )
    .unwrap();
    let handoff =
        CheckpointHandoff::issue(receiver.request().unwrap(), &origin, &source_signer).unwrap();
    let response = handoff.to_bytes_with_checkpoint(&current).unwrap();
    let count_at = HANDOFF_RESPONSE_BYTES;
    let senders_end = count_at + 1 + current.revoked_senders.len() * 65;
    assert_eq!(response.len(), senders_end + 64);

    // The encoder refuses a checkpoint that is not the one the source signed for.
    let mut other_sequence = current.clone();
    other_sequence.sequence += 1;
    assert!(handoff.to_bytes_with_checkpoint(&other_sequence).is_none());

    for index in 0..response.len() {
        let mut altered = response.clone();
        altered[index] ^= 1;
        let expected = if index < count_at {
            HandoffError::InvalidSourceProof
        } else if index == count_at {
            HandoffError::InvalidResponse
        } else {
            HandoffError::InvalidCheckpoint(CheckpointError::InvalidSignature)
        };
        assert_eq!(
            receiver.accept_response(&altered, &trusted_revision, received_at, &mut destination),
            Err(expected),
            "byte {index}"
        );
    }
    assert_eq!(destination.recorded(&authority), None);
    assert!(receiver.request().is_some());

    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, received_at, &mut destination),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        origin.recorded(&authority)
    );
}

#[test]
fn checkpoint_handoff_checks_the_signed_checkpoint_in_the_response() {
    let directory = tempfile::tempdir().unwrap();
    let mut origin = CheckpointHistory::open(&directory.path().join("source.sqlite"));
    let mut destination = CheckpointHistory::open(&directory.path().join("destination.sqlite"));
    let (_, current) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();
    let trusted_pin = TrustedSourcePin::for_source(authority, &trusted_source);
    let trusted_revision = destination.provision_source_pin(&trusted_pin).unwrap();
    assert_eq!(origin.remember(&authority, &current), Ok(true));

    let received_at = Instant::now();
    let expires_at = received_at + Duration::from_secs(60);
    let mut receiver = HandoffReceiver::start_from_history(
        &destination,
        authority,
        &trusted_revision,
        trusted_source,
        expires_at,
    )
    .unwrap();
    let request = receiver.request().unwrap().to_bytes();
    let request = HandoffRequest::from_bytes(&request).unwrap();
    let handoff = CheckpointHandoff::issue(&request, &origin, &source_signer).unwrap();
    let response = handoff.to_bytes_with_checkpoint(&current).unwrap();

    let over_limit = MAX_HANDOFF_REVOKED_SENDERS + 1;
    let mut oversized_checkpoint = current.clone();
    oversized_checkpoint
        .revoked_senders
        .resize(usize::from(over_limit), current.revoked_senders[0]);
    assert!(handoff
        .to_bytes_with_checkpoint(&oversized_checkpoint)
        .is_none());
    let mut oversized = handoff.to_bytes().to_vec();
    oversized.push(over_limit);
    oversized.extend_from_slice(oversized_checkpoint.revoked_senders.as_flattened());
    oversized.extend_from_slice(&oversized_checkpoint.signature.to_bytes());
    let mut extended = response.clone();
    extended.push(0);
    for malformed in [&response[..response.len() - 1], &extended, &oversized] {
        assert_eq!(
            receiver.accept_response(malformed, &trusted_revision, received_at, &mut destination),
            Err(HandoffError::InvalidResponse)
        );
    }

    let mut substituted = current.clone();
    substituted.revoked_senders.pop();
    let invalid_signature = handoff.to_bytes_with_checkpoint(&substituted).unwrap();
    assert_eq!(
        receiver.accept_response(
            &invalid_signature,
            &trusted_revision,
            received_at,
            &mut destination
        ),
        Err(HandoffError::InvalidCheckpoint(
            CheckpointError::InvalidSignature
        ))
    );
    substituted.signature = signer.sign(&substituted.transcript());
    let mismatched = handoff.to_bytes_with_checkpoint(&substituted).unwrap();
    assert_eq!(
        receiver.accept_response(
            &mismatched,
            &trusted_revision,
            received_at,
            &mut destination
        ),
        Err(HandoffError::CheckpointMismatch)
    );
    assert_eq!(destination.recorded(&authority), None);

    assert_eq!(
        receiver.accept_response(&response, &trusted_revision, received_at, &mut destination),
        Ok(true)
    );
    assert_eq!(
        destination.recorded(&authority),
        origin.recorded(&authority)
    );
}
