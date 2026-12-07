//! Host SQLite fixture for retaining a verified revocation sequence across processes.

use std::{
    path::Path,
    process::{Command, Output},
};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    shared_revocation_checkpoint, synthetic_sender_authority, CheckpointError,
    SignedRevocationCheckpoint,
};

const CHILD_DATABASE: &str = "SOTTO_REVOCATION_HISTORY_CHILD_DATABASE";
const INTERRUPTED_EXIT: i32 = 85;

struct CheckpointHistory(Connection);

impl CheckpointHistory {
    fn open(path: &Path) -> Self {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS revocation_history (
                     authority BLOB NOT NULL PRIMARY KEY CHECK (length(authority) = 32),
                     sequence BLOB NOT NULL CHECK (length(sequence) = 8)
                 ) STRICT;",
            )
            .unwrap();
        Self(connection)
    }

    fn remember(
        &self,
        authority: &VerifyingKey,
        checkpoint: &SignedRevocationCheckpoint,
    ) -> Result<bool, CheckpointError> {
        checkpoint.verify(authority, None)?;
        // Fixed-width big-endian blobs preserve unsigned ordering in the comparison.
        let written = self
            .0
            .execute(
                "INSERT INTO revocation_history (authority, sequence) VALUES (?1, ?2)
                 ON CONFLICT(authority) DO UPDATE SET sequence = excluded.sequence
                 WHERE excluded.sequence > revocation_history.sequence",
                params![authority.as_bytes(), checkpoint.sequence.to_be_bytes()],
            )
            .unwrap();
        Ok(written == 1)
    }

    fn minimum_sequence(&self, authority: &VerifyingKey) -> Option<u64> {
        self.0
            .query_row(
                "SELECT sequence FROM revocation_history WHERE authority = ?1",
                params![authority.as_bytes()],
                |row| row.get::<_, [u8; 8]>(0).map(u64::from_be_bytes),
            )
            .optional()
            .unwrap()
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
    let history = CheckpointHistory::open(&path);
    let minimum = history.minimum_sequence(&authority);
    assert_eq!(minimum, Some(current.sequence));

    let older = signed_at(&current, current.sequence - 1, &signer);
    assert_eq!(older.verify(&authority, None), Ok(()));
    assert_eq!(
        older.verify(&authority, minimum),
        Err(CheckpointError::StaleSequence)
    );
    assert_eq!(history.remember(&authority, &older), Ok(false));
    assert_eq!(history.remember(&authority, &current), Ok(false));

    let mut relabelled = current.clone();
    relabelled.sequence += 1;
    assert_eq!(
        history.remember(&authority, &relabelled),
        Err(CheckpointError::InvalidSignature)
    );
    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    assert_eq!(history.minimum_sequence(&other_authority), None);
    assert_eq!(history.minimum_sequence(&authority), minimum);
}

#[test]
#[ignore = "child process for the committed checkpoint history test"]
fn commit_checkpoint_in_child() {
    let path = std::env::var_os(CHILD_DATABASE).expect("fixture database path");
    let history = CheckpointHistory::open(Path::new(&path));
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
    let history = CheckpointHistory::open(&path);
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

    let history = CheckpointHistory::open(&path);
    let minimum = history.minimum_sequence(&authority);
    assert_eq!(minimum, Some(committed.sequence));
    assert!(
        journal_exists,
        "the interrupted update must leave a rollback journal"
    );
    assert_eq!(committed.verify(&authority, minimum), Ok(()));

    let retry = signed_at(&committed, committed.sequence + 1, &signer);
    assert_eq!(history.remember(&authority, &retry), Ok(true));
    drop(history);

    let reopened = CheckpointHistory::open(&path);
    let minimum = reopened.minimum_sequence(&authority);
    assert_eq!(minimum, Some(retry.sequence));
    assert_eq!(retry.verify(&authority, minimum), Ok(()));
    assert_eq!(
        committed.verify(&authority, minimum),
        Err(CheckpointError::StaleSequence)
    );
}

#[test]
#[ignore = "child process for the interrupted checkpoint update test"]
fn interrupt_checkpoint_writer() {
    let path = std::env::var_os(CHILD_DATABASE).expect("fixture database path");
    let history = CheckpointHistory::open(Path::new(&path));
    let (_, committed) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let pending = signed_at(&committed, committed.sequence + 1, &signer);

    history.0.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(history.remember(&authority, &pending), Ok(true));
    assert_eq!(history.minimum_sequence(&authority), Some(pending.sequence));
    history.0.cache_flush().unwrap();
    // Exit after flushing dirty pages so reopening must recover the previous checkpoint.
    std::process::exit(INTERRUPTED_EXIT);
}

#[test]
fn history_retains_sequences_above_the_signed_integer_limit() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("revocation.sqlite");
    let history = CheckpointHistory::open(&path);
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
    assert_eq!(reopened.minimum_sequence(&authority), Some(u64::MAX));
}
