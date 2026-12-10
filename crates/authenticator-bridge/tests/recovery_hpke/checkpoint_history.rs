//! Host SQLite fixture for retaining a verified checkpoint identity across processes.

use std::{
    path::Path,
    process::{Command, Output},
};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

use super::{
    shared_revocation_checkpoint, synthetic_sender_authority, CheckpointError, CheckpointIdentity,
    SignedRevocationCheckpoint,
};

#[path = "checkpoint_handoff.rs"]
mod handoff;

const CHILD_DATABASE: &str = "SOTTO_REVOCATION_HISTORY_CHILD_DATABASE";
const INTERRUPTED_EXIT: i32 = 85;

struct CheckpointHistory(Connection);

enum CheckpointStageError {
    InvalidCheckpoint(CheckpointError),
    Read(rusqlite::Error),
    Write(rusqlite::Error),
    WriteMismatch,
}

impl CheckpointHistory {
    fn open(path: &Path) -> Self {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS revocation_history (
                     authority BLOB NOT NULL PRIMARY KEY CHECK (length(authority) = 32),
                     sequence BLOB NOT NULL CHECK (length(sequence) = 8),
                     digest BLOB NOT NULL CHECK (length(digest) = 32)
                 ) STRICT;
                 CREATE TABLE IF NOT EXISTS trusted_handoff_source_generations (
                     authority BLOB NOT NULL PRIMARY KEY CHECK (length(authority) = 32),
                     generation INTEGER NOT NULL CHECK (generation > 0)
                 ) STRICT;
                 CREATE TABLE IF NOT EXISTS trusted_handoff_sources (
                     authority BLOB NOT NULL PRIMARY KEY CHECK (length(authority) = 32),
                     generation INTEGER NOT NULL CHECK (generation > 0),
                     thumbprint BLOB NOT NULL CHECK (length(thumbprint) = 32)
                 ) STRICT;
                 CREATE TABLE IF NOT EXISTS checkpoint_history_identity (
                     singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                     identity BLOB NOT NULL CHECK (length(identity) = 32)
                 ) STRICT;
                 INSERT INTO checkpoint_history_identity (singleton, identity)
                 VALUES (1, randomblob(32)) ON CONFLICT(singleton) DO NOTHING;",
            )
            .unwrap();
        Self(connection)
    }

    fn remember(
        &mut self,
        authority: &VerifyingKey,
        checkpoint: &SignedRevocationCheckpoint,
    ) -> Result<bool, CheckpointError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let advanced = Self::stage_checkpoint(&tx, authority, checkpoint)?;
        tx.commit().unwrap();
        Ok(advanced)
    }

    fn stage_checkpoint(
        tx: &Transaction<'_>,
        authority: &VerifyingKey,
        checkpoint: &SignedRevocationCheckpoint,
    ) -> Result<bool, CheckpointError> {
        let verified = checkpoint.verify(authority, None)?;
        Self::stage_verified_checkpoint(tx, authority, verified).map_err(|error| match error {
            CheckpointStageError::InvalidCheckpoint(error) => error,
            CheckpointStageError::Read(error) => panic!("fixture checkpoint read failed: {error}"),
            CheckpointStageError::Write(error) => {
                panic!("fixture checkpoint write failed: {error}")
            }
            CheckpointStageError::WriteMismatch => {
                panic!("fixture checkpoint write did not preserve the verified identity")
            }
        })
    }

    fn stage_verified_checkpoint(
        tx: &Transaction<'_>,
        authority: &VerifyingKey,
        verified: CheckpointIdentity,
    ) -> Result<bool, CheckpointStageError> {
        // The writer holds the transaction across the comparison and update.
        if let Some(recorded) = Self::try_read(tx, authority).map_err(CheckpointStageError::Read)? {
            verified
                .check_for_conflict(recorded)
                .map_err(CheckpointStageError::InvalidCheckpoint)?;
            if verified.sequence <= recorded.sequence {
                return Ok(false);
            }
        }
        let changed_rows = tx.execute(
            "INSERT INTO revocation_history (authority, sequence, digest) VALUES (?1, ?2, ?3)
             ON CONFLICT(authority) DO UPDATE SET sequence = excluded.sequence, digest = excluded.digest",
            params![authority.as_bytes(), verified.sequence.to_be_bytes(), verified.digest],
        )
        .map_err(CheckpointStageError::Write)?;
        if changed_rows != 1 {
            return Err(CheckpointStageError::Write(
                rusqlite::Error::StatementChangedRows(changed_rows),
            ));
        }
        let written = Self::try_read(tx, authority).map_err(CheckpointStageError::Read)?;
        if written != Some(verified) {
            return Err(CheckpointStageError::WriteMismatch);
        }
        Ok(true)
    }

    fn recorded(&self, authority: &VerifyingKey) -> Option<CheckpointIdentity> {
        Self::read(&self.0, authority)
    }

    fn read(db: &Connection, authority: &VerifyingKey) -> Option<CheckpointIdentity> {
        Self::try_read(db, authority).unwrap()
    }

    fn try_read(
        db: &Connection,
        authority: &VerifyingKey,
    ) -> rusqlite::Result<Option<CheckpointIdentity>> {
        db.query_row(
            "SELECT sequence, digest FROM revocation_history WHERE authority = ?1",
            params![authority.as_bytes()],
            |row| {
                Ok(CheckpointIdentity {
                    sequence: u64::from_be_bytes(row.get(0)?),
                    digest: row.get(1)?,
                })
            },
        )
        .optional()
    }
}

fn fixture_authority() -> SigningKey {
    synthetic_sender_authority(&format!("{}art", "abandon ".repeat(23)))
}

fn signed_at(
    checkpoint: &SignedRevocationCheckpoint,
    sequence: u64,
    authority: &SigningKey,
) -> SignedRevocationCheckpoint {
    let mut revised = checkpoint.clone();
    revised.sequence = sequence;
    revised.signature = authority.sign(&revised.transcript());
    revised
}

fn run_writer(test: &str, path: &Path) -> Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", test])
        .env(CHILD_DATABASE, path)
        .output()
        .unwrap()
}

#[test]
fn committed_checkpoint_history_survives_the_writer_process() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("revocation.sqlite");
    let writer = run_writer("checkpoint_history::commit_checkpoint_in_child", &path);
    assert!(
        writer.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&writer.stdout),
        String::from_utf8_lossy(&writer.stderr)
    );

    let (_, current) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let mut history = CheckpointHistory::open(&path);
    let recorded = history.recorded(&authority).expect("committed checkpoint");
    assert_eq!(current.verify(&authority, None), Ok(recorded));
    assert_eq!(
        current.verify_against_history(&authority, recorded),
        Ok(recorded)
    );

    let older = signed_at(&current, current.sequence - 1, &signer);
    assert!(older.verify(&authority, None).is_ok());
    assert_eq!(
        older.verify_against_history(&authority, recorded),
        Err(CheckpointError::StaleSequence)
    );
    assert_eq!(history.remember(&authority, &older), Ok(false));
    assert_eq!(history.remember(&authority, &current), Ok(false));

    let mut conflict = current.clone();
    conflict.revoked_senders.pop();
    conflict.signature = signer.sign(&conflict.transcript());
    assert!(conflict.verify(&authority, None).is_ok());
    assert_eq!(
        conflict.verify_against_history(&authority, recorded),
        Err(CheckpointError::ConflictingCheckpoint)
    );
    assert_eq!(
        history.remember(&authority, &conflict),
        Err(CheckpointError::ConflictingCheckpoint)
    );

    let mut relabelled = current.clone();
    relabelled.sequence += 1;
    assert_eq!(
        history.remember(&authority, &relabelled),
        Err(CheckpointError::InvalidSignature)
    );
    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    assert_eq!(history.recorded(&other_authority), None);
    assert_eq!(history.recorded(&authority), Some(recorded));
}

#[test]
#[ignore = "child process for the committed checkpoint history test"]
fn commit_checkpoint_in_child() {
    let path = std::env::var_os(CHILD_DATABASE).expect("fixture database path");
    let mut history = CheckpointHistory::open(Path::new(&path));
    let (_, checkpoint) = shared_revocation_checkpoint();
    let authority = fixture_authority().verifying_key();
    assert_eq!(history.remember(&authority, &checkpoint), Ok(true));
}

#[test]
fn interrupted_checkpoint_update_preserves_the_committed_minimum_until_retry() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("revocation.sqlite");
    let (_, committed) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let mut history = CheckpointHistory::open(&path);
    history
        .0
        .execute_batch("PRAGMA journal_mode = DELETE")
        .unwrap();
    assert_eq!(history.remember(&authority, &committed), Ok(true));
    drop(history);

    let writer = run_writer("checkpoint_history::interrupt_checkpoint_writer", &path);
    assert_eq!(
        writer.status.code(),
        Some(INTERRUPTED_EXIT),
        "{}\n{}",
        String::from_utf8_lossy(&writer.stdout),
        String::from_utf8_lossy(&writer.stderr)
    );
    let journal_exists = path.with_extension("sqlite-journal").is_file();

    let mut history = CheckpointHistory::open(&path);
    let recorded = history.recorded(&authority).expect("committed checkpoint");
    assert_eq!(committed.verify(&authority, None), Ok(recorded));
    assert!(
        journal_exists,
        "the interrupted update must leave a rollback journal"
    );

    let retry = signed_at(&committed, committed.sequence + 1, &signer);
    assert_eq!(history.remember(&authority, &retry), Ok(true));
    drop(history);

    let reopened = CheckpointHistory::open(&path);
    let recorded = reopened.recorded(&authority).expect("retried checkpoint");
    assert_eq!(retry.verify(&authority, None), Ok(recorded));
    assert_eq!(
        committed.verify_against_history(&authority, recorded),
        Err(CheckpointError::StaleSequence)
    );
}

#[test]
#[ignore = "child process for the interrupted checkpoint update test"]
fn interrupt_checkpoint_writer() {
    let path = std::env::var_os(CHILD_DATABASE).expect("fixture database path");
    let mut history = CheckpointHistory::open(Path::new(&path));
    let (_, committed) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let pending = signed_at(&committed, committed.sequence + 1, &signer);

    let tx = history
        .0
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(
        CheckpointHistory::stage_checkpoint(&tx, &authority, &pending),
        Ok(true)
    );
    let recorded = CheckpointHistory::read(&tx, &authority).expect("staged checkpoint");
    assert_eq!(pending.verify(&authority, None), Ok(recorded));
    tx.cache_flush().unwrap();
    // Exit after flushing dirty pages so reopening must recover the previous checkpoint.
    std::process::exit(INTERRUPTED_EXIT);
}

#[test]
fn history_retains_sequences_above_the_signed_integer_limit() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("revocation.sqlite");
    let mut history = CheckpointHistory::open(&path);
    let (_, checkpoint) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let lower = signed_at(&checkpoint, i64::MAX as u64, &signer);
    let highest = signed_at(&checkpoint, u64::MAX, &signer);

    assert_eq!(history.remember(&authority, &lower), Ok(true));
    assert_eq!(history.remember(&authority, &highest), Ok(true));
    assert_eq!(history.remember(&authority, &lower), Ok(false));
    drop(history);

    let reopened = CheckpointHistory::open(&path);
    let recorded = reopened.recorded(&authority).expect("highest checkpoint");
    assert_eq!(recorded.sequence, u64::MAX);
    assert_eq!(highest.verify(&authority, None), Ok(recorded));
}
