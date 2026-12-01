//! Host SQLite fixture for committing a synthetic recovery rotation.

use std::path::PathBuf;
use std::process::Command;

use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use zeroize::Zeroizing;

use super::super::durability::open_database;
use super::super::recovery_phrase::RecoveryPhrase;
use super::super::tests::{node_entropy, synthetic_recovery_phrase};
use super::super::{SecretKey, KEY_BYTES};
use super::{
    derive_recipient, public_fixture_indices, ProtectedRecipient, RecipientBinding,
    RecipientPrivateKey, SyntheticExport, PAYLOAD,
};

const CHILD_DATABASE: &str = "SOTTO_RECIPIENT_ROTATION_CHILD_DATABASE";
const INTERRUPTED_EXIT: i32 = 84;

fn binding(generation: u64) -> RecipientBinding {
    RecipientBinding {
        vault_id: [1; 16],
        generation,
    }
}

fn storage_key() -> SecretKey {
    SecretKey::new([0xab; KEY_BYTES])
}

fn rotated_phrase() -> RecoveryPhrase {
    let words = Zeroizing::new(synthetic_recovery_phrase(&node_entropy()));
    RecoveryPhrase::parse(&words).unwrap()
}

fn initialise(db: &Connection, record: &ProtectedRecipient) -> rusqlite::Result<()> {
    db.execute_batch(
        "PRAGMA journal_mode = DELETE;
         CREATE TABLE recipient (
             slot INTEGER PRIMARY KEY CHECK (slot = 1),
             generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation > 0),
             nonce BLOB NOT NULL,
             ciphertext BLOB NOT NULL
         );",
    )?;
    db.execute(
        "INSERT INTO recipient VALUES (1, 1, ?1, ?2)",
        params![record.nonce, record.ciphertext],
    )?;
    Ok(())
}

fn stage_rotation(
    tx: &Transaction<'_>,
    expected_generation: i64,
    record: &ProtectedRecipient,
) -> rusqlite::Result<bool> {
    let updated = tx.execute(
        "UPDATE recipient
         SET generation = generation + 1, nonce = ?1, ciphertext = ?2
         WHERE slot = 1 AND generation = ?3",
        params![record.nonce, record.ciphertext, expected_generation],
    )?;
    Ok(updated == 1)
}

fn assert_reopened_recipient(db: &Connection, generation: u64, key: &RecipientPrivateKey) {
    let (stored_generation, record) = db
        .query_row(
            "SELECT generation, nonce, ciphertext FROM recipient WHERE slot = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    ProtectedRecipient {
                        nonce: row.get(1)?,
                        ciphertext: row.get(2)?,
                    },
                ))
            },
        )
        .unwrap();
    let stored_generation = u64::try_from(stored_generation).unwrap();
    assert_eq!(stored_generation, generation);
    let envelope = SyntheticExport::seal(&record, &storage_key(), &binding(stored_generation))
        .expect("record and generation must authenticate together");
    assert_eq!(envelope.open(key).unwrap(), PAYLOAD);
}

#[test]
fn interrupted_recipient_rotation_preserves_the_old_generation_until_commit() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rotation.sqlite");
    let (original_key, original_public) =
        derive_recipient(RecoveryPhrase::from_word_indices(&public_fixture_indices()).unwrap());
    let original_record = ProtectedRecipient::seal(&original_public, &storage_key(), &binding(1));
    let db = open_database(&path).unwrap();
    initialise(&db, &original_record).unwrap();
    drop(db);

    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "portable_vault::recovery_recipient::durability::interrupt_recipient_writer",
        ])
        .env(CHILD_DATABASE, &path)
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(INTERRUPTED_EXIT),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let journal_exists = path.with_extension("sqlite-journal").is_file();

    let mut db = open_database(&path).unwrap();
    assert_reopened_recipient(&db, 1, &original_key);
    assert!(
        journal_exists,
        "the interrupted rotation must leave a rollback journal"
    );

    let (rotated_key, rotated_public) = derive_recipient(rotated_phrase());
    let rotated_record = ProtectedRecipient::seal(&rotated_public, &storage_key(), &binding(2));
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(stage_rotation(&tx, 1, &rotated_record).unwrap());
    tx.commit().unwrap();
    drop(db);

    let mut db = open_database(&path).unwrap();
    assert_reopened_recipient(&db, 2, &rotated_key);
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(!stage_rotation(&tx, 1, &rotated_record).unwrap());
    tx.commit().unwrap();
    assert_reopened_recipient(&db, 2, &rotated_key);
}

#[test]
#[ignore = "child process for the interrupted recipient rotation test"]
fn interrupt_recipient_writer() {
    let path = PathBuf::from(std::env::var_os(CHILD_DATABASE).expect("fixture database path"));
    let mut db = open_database(&path).unwrap();
    let (_, rotated_public) = derive_recipient(rotated_phrase());
    let rotated_record = ProtectedRecipient::seal(&rotated_public, &storage_key(), &binding(2));
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(stage_rotation(&tx, 1, &rotated_record).unwrap());
    tx.cache_flush().unwrap();
    // Exit before commit without running the transaction destructor.
    std::process::exit(INTERRUPTED_EXIT);
}
