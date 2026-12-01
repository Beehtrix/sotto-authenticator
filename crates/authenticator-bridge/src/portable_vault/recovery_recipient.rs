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

const RECIPIENT_CONTEXT: &[u8] =
    b"org.getsotto.sotto-authenticator/recovery-recipient-probe/x25519";
const EXPORT_INFO: &[u8] = b"sotto synthetic recovery export";
const FRAMING: &[u8] = b"synthetic framing";
const PAYLOAD: &[u8] = b"synthetic recovery payload";
const LOCAL_RECIPIENT_CONTEXT: &[u8] = b"sotto synthetic local recipient record";

type RecoveryKem = X25519HkdfSha256;
type RecipientPublicKey = <RecoveryKem as Kem>::PublicKey;
type RecipientKeyPair = (
    <RecoveryKem as Kem>::PrivateKey,
    <RecoveryKem as Kem>::PublicKey,
);

struct ProtectedRecipient {
    nonce: [u8; NONCE_BYTES],
    ciphertext: Vec<u8>,
}

impl ProtectedRecipient {
    fn seal(public_key: &RecipientPublicKey, storage_key: &SecretKey, vault_id: &[u8; 16]) -> Self {
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).expect("fixture nonce");
        let ciphertext = cipher(storage_key)
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: public_key.to_bytes().as_slice(),
                    aad: &local_recipient_aad(vault_id),
                },
            )
            .expect("seal the synthetic local recipient record");
        Self { nonce, ciphertext }
    }

    fn open(&self, storage_key: &SecretKey, vault_id: &[u8; 16]) -> Option<RecipientPublicKey> {
        let bytes = cipher(storage_key)
            .decrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &self.ciphertext,
                    aad: &local_recipient_aad(vault_id),
                },
            )
            .ok()?;
        RecipientPublicKey::from_bytes(&bytes).ok()
    }
}

fn local_recipient_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    // The caller supplies the active vault identity from authenticated state.
    [LOCAL_RECIPIENT_CONTEXT, vault_id].concat()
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
    let vault_id = [1; 16];
    let record = ProtectedRecipient::seal(&public_key, &storage_key, &vault_id);
    let export_recipient = record.open(&storage_key, &vault_id).unwrap();
    let (encapsulation, ciphertext) =
        single_shot_seal::<ChaCha20Poly1305, HkdfSha256, RecoveryKem>(
            &OpModeS::Base,
            &export_recipient,
            EXPORT_INFO,
            PAYLOAD,
            FRAMING,
        )
        .unwrap();

    let restored_phrase = RecoveryPhrase::from_word_indices(&indices).unwrap();
    let (restored_key, _) = derive_recipient(restored_phrase);
    assert_eq!(
        single_shot_open::<ChaCha20Poly1305, HkdfSha256, RecoveryKem>(
            &OpModeR::Base,
            &restored_key,
            &encapsulation,
            EXPORT_INFO,
            &ciphertext,
            FRAMING,
        )
        .unwrap(),
        PAYLOAD
    );

    let other_phrase = Zeroizing::new(synthetic_recovery_phrase(&node_entropy()));
    let (other_key, _) = derive_recipient(RecoveryPhrase::parse(&other_phrase).unwrap());
    assert_eq!(
        single_shot_open::<ChaCha20Poly1305, HkdfSha256, RecoveryKem>(
            &OpModeR::Base,
            &other_key,
            &encapsulation,
            EXPORT_INFO,
            &ciphertext,
            FRAMING,
        ),
        Err(HpkeError::OpenError)
    );
}

#[test]
fn rejects_modified_or_misbound_local_recipient_records() {
    let phrase = RecoveryPhrase::from_word_indices(&public_fixture_indices()).unwrap();
    let (_, public_key) = derive_recipient(phrase);
    let storage_key = SecretKey::new([0xab; KEY_BYTES]);
    let vault_id = [1; 16];
    let mut record = ProtectedRecipient::seal(&public_key, &storage_key, &vault_id);

    let stored_key = record.open(&storage_key, &vault_id).unwrap();
    assert_eq!(stored_key.to_bytes(), public_key.to_bytes());

    // Even with the same storage key, a record for another vault fails.
    assert!(record.open(&storage_key, &[2; 16]).is_none());
    assert!(record
        .open(&SecretKey::new([0xcd; KEY_BYTES]), &vault_id)
        .is_none());

    record.ciphertext[0] ^= 1;
    assert!(record.open(&storage_key, &vault_id).is_none());
}
