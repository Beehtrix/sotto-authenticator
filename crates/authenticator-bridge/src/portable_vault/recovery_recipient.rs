//! Synthetic probes for deriving and protecting an HPKE recovery recipient.

use aes_gcm::aead::{Aead, Payload};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open,
    single_shot_seal, Deserializable, HpkeError, Kem, OpModeR, OpModeS, Serializable,
};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::recovery_phrase::RecoveryPhrase;
use super::tests::{node_entropy, synthetic_recovery_phrase};
use super::{cipher, SecretKey, KEY_BYTES, NONCE_BYTES};

mod durability;

const RECIPIENT_CONTEXT: &[u8] =
    b"org.getsotto.sotto-authenticator/recovery-recipient-probe/x25519";
const EXPORT_INFO: &[u8] = b"sotto synthetic recovery export";
const FRAMING: &[u8] = b"synthetic framing";
const PAYLOAD: &[u8] = b"synthetic recovery payload";
const LOCAL_RECIPIENT_CONTEXT: &[u8] = b"sotto synthetic local recipient record";

type RecoveryKem = X25519HkdfSha256;
type RecipientPublicKey = <RecoveryKem as Kem>::PublicKey;
type RecipientPrivateKey = <RecoveryKem as Kem>::PrivateKey;
type RecipientKeyPair = (RecipientPrivateKey, RecipientPublicKey);

struct RecipientBinding {
    vault_id: [u8; 16],
    generation: u64,
}

impl RecipientBinding {
    fn associated_data(&self) -> Vec<u8> {
        // The caller supplies both fields from the authenticated active vault.
        [
            LOCAL_RECIPIENT_CONTEXT,
            &self.vault_id,
            &self.generation.to_be_bytes(),
        ]
        .concat()
    }
}

struct ProtectedRecipient {
    nonce: [u8; NONCE_BYTES],
    ciphertext: Vec<u8>,
}

impl ProtectedRecipient {
    fn seal(
        public_key: &RecipientPublicKey,
        storage_key: &SecretKey,
        binding: &RecipientBinding,
    ) -> Self {
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).expect("fixture nonce");
        let ciphertext = cipher(storage_key)
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: public_key.to_bytes().as_slice(),
                    aad: &binding.associated_data(),
                },
            )
            .expect("seal the synthetic local recipient record");
        Self { nonce, ciphertext }
    }

    fn open(
        &self,
        storage_key: &SecretKey,
        binding: &RecipientBinding,
    ) -> Option<RecipientPublicKey> {
        let bytes = cipher(storage_key)
            .decrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &self.ciphertext,
                    aad: &binding.associated_data(),
                },
            )
            .ok()?;
        RecipientPublicKey::from_bytes(&bytes).ok()
    }
}

struct SyntheticExport {
    encapsulation: <RecoveryKem as Kem>::EncappedKey,
    ciphertext: Vec<u8>,
}

impl SyntheticExport {
    fn seal(
        record: &ProtectedRecipient,
        storage_key: &SecretKey,
        binding: &RecipientBinding,
    ) -> Option<Self> {
        let recipient = record.open(storage_key, binding)?;
        let (encapsulation, ciphertext) =
            single_shot_seal::<ChaCha20Poly1305, HkdfSha256, RecoveryKem>(
                &OpModeS::Base,
                &recipient,
                EXPORT_INFO,
                PAYLOAD,
                FRAMING,
            )
            .expect("seal the synthetic recovery payload");
        Some(Self {
            encapsulation,
            ciphertext,
        })
    }

    fn open(&self, recipient: &RecipientPrivateKey) -> Result<Vec<u8>, HpkeError> {
        single_shot_open::<ChaCha20Poly1305, HkdfSha256, RecoveryKem>(
            &OpModeR::Base,
            recipient,
            &self.encapsulation,
            EXPORT_INFO,
            &self.ciphertext,
            FRAMING,
        )
    }
}

fn derive_recipient(phrase: RecoveryPhrase) -> RecipientKeyPair {
    let entropy = phrase.entropy().expect("a 24-word recovery phrase");
    drop(phrase);
    let mut ikm = SecretKey::new([0; KEY_BYTES]);
    Hkdf::<Sha256>::new(None, &entropy[..])
        .expand(RECIPIENT_CONTEXT, &mut ikm[..])
        .expect("32 bytes is within the HKDF-SHA-256 output limit");
    RecoveryKem::derive_keypair(&ikm[..])
}

fn public_fixture_indices() -> [u16; 24] {
    // The public English BIP-39 zero-entropy vector ends with the word "art".
    let mut indices = [0; 24];
    indices[23] = 102;
    indices
}

#[test]
fn derives_the_same_recipient_from_reentered_word_indices() {
    let indices = public_fixture_indices();
    let public_key = {
        let phrase = RecoveryPhrase::from_word_indices(&indices).unwrap();
        derive_recipient(phrase).1
    };
    // Independently calculated with Node's HKDF and OpenSSL X25519.
    assert_eq!(
        HEXLOWER.encode(public_key.to_bytes().as_slice()),
        "8f9e0f155f178200919efdd184e187685cd9e5c38b2635e673e2b6bbf5c24176"
    );

    let storage_key = SecretKey::new([0xab; KEY_BYTES]);
    let binding = RecipientBinding {
        vault_id: [1; 16],
        generation: 1,
    };
    let record = ProtectedRecipient::seal(&public_key, &storage_key, &binding);
    let export = SyntheticExport::seal(&record, &storage_key, &binding).unwrap();

    let restored_phrase = RecoveryPhrase::from_word_indices(&indices).unwrap();
    let (restored_key, _) = derive_recipient(restored_phrase);
    assert_eq!(export.open(&restored_key).unwrap(), PAYLOAD);

    let other_phrase = Zeroizing::new(synthetic_recovery_phrase(&node_entropy()));
    let (other_key, _) = derive_recipient(RecoveryPhrase::parse(&other_phrase).unwrap());
    assert_eq!(export.open(&other_key), Err(HpkeError::OpenError));
}

#[test]
fn rejects_modified_or_misbound_local_recipient_records() {
    let phrase = RecoveryPhrase::from_word_indices(&public_fixture_indices()).unwrap();
    let (_, public_key) = derive_recipient(phrase);
    let storage_key = SecretKey::new([0xab; KEY_BYTES]);
    let binding = RecipientBinding {
        vault_id: [1; 16],
        generation: 1,
    };
    let mut record = ProtectedRecipient::seal(&public_key, &storage_key, &binding);

    let stored_key = record.open(&storage_key, &binding).unwrap();
    assert_eq!(stored_key.to_bytes(), public_key.to_bytes());

    // Even with the same storage key, a record for another vault fails.
    let other_vault = RecipientBinding {
        vault_id: [2; 16],
        generation: binding.generation,
    };
    assert!(record.open(&storage_key, &other_vault).is_none());
    assert!(record
        .open(&SecretKey::new([0xcd; KEY_BYTES]), &binding)
        .is_none());

    record.ciphertext[0] ^= 1;
    assert!(record.open(&storage_key, &binding).is_none());
}

#[test]
fn rotation_rejects_an_old_recipient_record_and_preserves_saved_exports() {
    let original_indices = public_fixture_indices();
    let rotated_words = Zeroizing::new(synthetic_recovery_phrase(&node_entropy()));
    let storage_key = SecretKey::new([0xab; KEY_BYTES]);
    let original = RecipientBinding {
        vault_id: [1; 16],
        generation: 1,
    };
    let rotated = RecipientBinding {
        vault_id: original.vault_id,
        generation: 2,
    };

    let original_public =
        derive_recipient(RecoveryPhrase::from_word_indices(&original_indices).unwrap()).1;
    let original_record = ProtectedRecipient::seal(&original_public, &storage_key, &original);
    let original_export = SyntheticExport::seal(&original_record, &storage_key, &original).unwrap();

    let rotated_public = derive_recipient(RecoveryPhrase::parse(&rotated_words).unwrap()).1;
    let rotated_record = ProtectedRecipient::seal(&rotated_public, &storage_key, &rotated);
    assert!(SyntheticExport::seal(&original_record, &storage_key, &rotated).is_none());
    let rotated_export = SyntheticExport::seal(&rotated_record, &storage_key, &rotated).unwrap();

    let (original_key, _) =
        derive_recipient(RecoveryPhrase::from_word_indices(&original_indices).unwrap());
    let (rotated_key, _) = derive_recipient(RecoveryPhrase::parse(&rotated_words).unwrap());
    assert_eq!(original_export.open(&original_key).unwrap(), PAYLOAD);
    assert_eq!(rotated_export.open(&rotated_key).unwrap(), PAYLOAD);
    assert_eq!(
        original_export.open(&rotated_key),
        Err(HpkeError::OpenError)
    );
    assert_eq!(
        rotated_export.open(&original_key),
        Err(HpkeError::OpenError)
    );
}
