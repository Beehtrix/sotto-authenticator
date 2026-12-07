use bip39::{Language, Mnemonic};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open,
    Deserializable, HpkeError, Kem, OpModeR,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[path = "recovery_hpke/checkpoint_history.rs"]
mod checkpoint_history;

type RecoveryKem = X25519HkdfSha256;
const BASE_SIGNATURE_CONTEXT: &[u8] = b"sotto synthetic HPKE Base signature v1";
const RECOVERY_AUTHORITY_CONTEXT: &[u8] =
    b"org.getsotto.sotto-authenticator/recovery-sender-authority/ed25519";
const SENDER_AUTHORISATION_CONTEXT: &[u8] = b"sotto synthetic recovery sender authorisation v1";
const REVOCATION_CHECKPOINT_CONTEXT: &[u8] =
    b"sotto synthetic recovery P-256 revocation checkpoint v1";
const SENDER_THUMBPRINT_URI_PREFIX: &str = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";
// Node independently computed this SHA-256 JWK thumbprint for the public signing fixture.
const TRUSTED_SENDER_URI: &str =
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

#[derive(Debug, PartialEq)]
enum SignedOpenError {
    ArchivedBackupDigestMismatch,
    InvalidArchivedBackup,
    MissingSenderThumbprint,
    InvalidSenderThumbprintUri,
    SenderThumbprintMismatch,
    InvalidSenderAuthorisation,
    InvalidSenderSignature,
    Hpke(HpkeError),
}

struct ArchivedBackupPin<'a> {
    digest: [u8; 32],
    sender_uri: &'a str,
}

struct AuthorisedSender {
    key: VerifyingKey,
    proof: Signature,
}

#[derive(Debug, PartialEq, Eq)]
enum CheckpointError {
    InvalidSignature,
    StaleSequence,
    ConflictingCheckpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CheckpointIdentity {
    sequence: u64,
    digest: [u8; 32],
}

impl CheckpointIdentity {
    fn check_for_conflict(self, recorded: Self) -> Result<(), CheckpointError> {
        if self.sequence == recorded.sequence && self.digest != recorded.digest {
            return Err(CheckpointError::ConflictingCheckpoint);
        }
        Ok(())
    }
}

#[derive(Clone)]
struct SignedRevocationCheckpoint {
    sequence: u64,
    revoked_senders: Vec<[u8; 65]>,
    signature: Signature,
}

impl SignedRevocationCheckpoint {
    fn transcript(&self) -> Vec<u8> {
        let mut transcript = REVOCATION_CHECKPOINT_CONTEXT.to_vec();
        transcript.extend_from_slice(&self.sequence.to_be_bytes());
        for sender in &self.revoked_senders {
            transcript.extend_from_slice(sender);
        }
        transcript
    }

    fn verify(
        &self,
        authority: &VerifyingKey,
        minimum_sequence: Option<u64>,
    ) -> Result<CheckpointIdentity, CheckpointError> {
        let transcript = self.transcript();
        authority
            .verify_strict(&transcript, &self.signature)
            .map_err(|_| CheckpointError::InvalidSignature)?;
        if minimum_sequence.is_some_and(|minimum| self.sequence < minimum) {
            return Err(CheckpointError::StaleSequence);
        }
        Ok(CheckpointIdentity {
            sequence: self.sequence,
            digest: Sha256::digest(transcript).into(),
        })
    }

    fn verify_against_history(
        &self,
        authority: &VerifyingKey,
        recorded: CheckpointIdentity,
    ) -> Result<CheckpointIdentity, CheckpointError> {
        let verified = self.verify(authority, Some(recorded.sequence))?;
        verified.check_for_conflict(recorded)?;
        Ok(verified)
    }
}

#[derive(Clone, Deserialize)]
struct Vector {
    #[serde(rename = "skRm")]
    recipient_key: String,
    #[serde(rename = "pkSm")]
    sender_key: Option<String>,
    enc: String,
    ct: String,
}

impl Vector {
    fn open(
        &self,
        mode: OpModeR<RecoveryKem>,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, HpkeError> {
        let recipient_key =
            <RecoveryKem as Kem>::PrivateKey::from_bytes(&hex(&self.recipient_key))?;
        let encapsulation = <RecoveryKem as Kem>::EncappedKey::from_bytes(&hex(&self.enc))?;
        single_shot_open::<ChaCha20Poly1305, HkdfSha256, RecoveryKem>(
            &mode,
            &recipient_key,
            &encapsulation,
            info,
            &hex(&self.ct),
            aad,
        )
    }

    fn open_signed_base(
        &self,
        signer: &VerifyingKey,
        signature: &Signature,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SignedOpenError> {
        // The fixed suite uses a 32-byte X25519 encapsulation before the ciphertext.
        let encapsulation: [u8; 32] = hex(&self.enc)
            .try_into()
            .map_err(|_| SignedOpenError::InvalidSenderSignature)?;
        let transcript = [BASE_SIGNATURE_CONTEXT, &encapsulation, &hex(&self.ct)].concat();
        signer
            .verify_strict(&transcript, signature)
            .map_err(|_| SignedOpenError::InvalidSenderSignature)?;
        self.open(OpModeR::Base, info, aad)
            .map_err(SignedOpenError::Hpke)
    }

    fn open_base_with_sender_thumbprint(
        &self,
        expected_uri: Option<&str>,
        presented_signer: &VerifyingKey,
        signature: &Signature,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SignedOpenError> {
        let expected_uri = expected_uri.ok_or(SignedOpenError::MissingSenderThumbprint)?;
        let expected = decode_sender_thumbprint_uri(expected_uri)?;
        if sender_thumbprint(presented_signer) != expected {
            return Err(SignedOpenError::SenderThumbprintMismatch);
        }
        self.open_signed_base(presented_signer, signature, info, aad)
    }

    fn open_archived_base(
        &self,
        bytes: &[u8],
        pin: &ArchivedBackupPin<'_>,
        presented_signer: &VerifyingKey,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SignedOpenError> {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if digest != pin.digest {
            return Err(SignedOpenError::ArchivedBackupDigestMismatch);
        }

        // The synthetic backup holds the X25519 encapsulation, ciphertext and Ed25519 signature.
        let (sealed, signature) = bytes
            .split_last_chunk::<64>()
            .ok_or(SignedOpenError::InvalidArchivedBackup)?;
        let (encapsulation, ciphertext) = sealed
            .split_at_checked(32)
            .ok_or(SignedOpenError::InvalidArchivedBackup)?;
        let selected = Self {
            recipient_key: self.recipient_key.clone(),
            sender_key: None,
            enc: HEXLOWER.encode(encapsulation),
            ct: HEXLOWER.encode(ciphertext),
        };
        selected.open_base_with_sender_thumbprint(
            Some(pin.sender_uri),
            presented_signer,
            &Signature::from_bytes(signature),
            info,
            aad,
        )
    }

    fn open_base_with_authorised_sender(
        &self,
        authority: &VerifyingKey,
        sender: &AuthorisedSender,
        signature: &Signature,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SignedOpenError> {
        authority
            .verify_strict(&sender_authorisation_transcript(&sender.key), &sender.proof)
            .map_err(|_| SignedOpenError::InvalidSenderAuthorisation)?;
        self.open_signed_base(&sender.key, signature, info, aad)
    }
}

#[derive(Deserialize)]
struct Vectors {
    info: String,
    aad: String,
    pt: String,
    base: Vector,
    auth: Vector,
}

#[derive(Deserialize)]
struct SenderSignatureVector {
    #[serde(rename = "publicKey")]
    public_key: String,
    signature: String,
}

fn published_vectors() -> Vectors {
    serde_json::from_str(include_str!(
        "../../../scripts/fixtures/hpke-x25519-chacha20.json"
    ))
    .expect("public RFC 9180 fixture")
}

fn published_sender_signature() -> (VerifyingKey, Signature) {
    let sender: SenderSignatureVector = serde_json::from_str(include_str!(
        "../../../scripts/fixtures/hpke-base-sender-signature.json"
    ))
    .expect("public Ed25519 signature fixture");
    let signer = VerifyingKey::from_bytes(&hex(&sender.public_key).try_into().unwrap()).unwrap();
    let signature = Signature::from_slice(&hex(&sender.signature)).unwrap();
    (signer, signature)
}

fn shared_revocation_checkpoint() -> (String, SignedRevocationCheckpoint) {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RevocationVector {
        authority_public_key: String,
        sequence: String,
        revoked_senders: Vec<String>,
        signature: String,
    }

    let vector: RevocationVector = serde_json::from_str(include_str!(
        "../../../scripts/fixtures/recovery-revocation-checkpoint.json"
    ))
    .unwrap();
    let checkpoint = SignedRevocationCheckpoint {
        sequence: vector.sequence.parse().unwrap(),
        revoked_senders: vector
            .revoked_senders
            .iter()
            .map(|point| {
                let point: [u8; 65] = hex(point).try_into().unwrap();
                assert_eq!(point[0], 4, "expected an uncompressed P-256 fixture point");
                point
            })
            .collect(),
        signature: Signature::from_slice(&hex(&vector.signature)).unwrap(),
    };
    (vector.authority_public_key, checkpoint)
}

fn sender_thumbprint(key: &VerifyingKey) -> [u8; 32] {
    // RFC 7638 and RFC 8037 require these public OKP fields in lexicographic order.
    let x = BASE64URL_NOPAD.encode(&key.to_bytes());
    let canonical_jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    Sha256::digest(canonical_jwk.as_bytes()).into()
}

fn decode_sender_thumbprint_uri(uri: &str) -> Result<[u8; 32], SignedOpenError> {
    // A SHA-256 digest has 43 unpadded base64url characters in the RFC 9278 URI.
    let encoded = uri
        .strip_prefix(SENDER_THUMBPRINT_URI_PREFIX)
        .filter(|encoded| encoded.len() == 43)
        .ok_or(SignedOpenError::InvalidSenderThumbprintUri)?;
    let mut digest = [0; 32];
    BASE64URL_NOPAD
        .decode_mut(encoded.as_bytes(), &mut digest)
        .map_err(|_| SignedOpenError::InvalidSenderThumbprintUri)?;
    Ok(digest)
}

fn hex(value: &str) -> Vec<u8> {
    HEXLOWER.decode(value.as_bytes()).expect("RFC fixture hex")
}

fn synthetic_sender_authority(words: &str) -> SigningKey {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, words).unwrap();
    let (entropy, length) = mnemonic.to_entropy_array();
    let entropy = Zeroizing::new(entropy);
    assert_eq!(length, 32, "the probe uses a 24-word BIP-39 fixture");

    // Keep this signing derivation separate from the X25519 recipient derivation.
    let mut seed = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, &entropy[..length])
        .expand(RECOVERY_AUTHORITY_CONTEXT, &mut *seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}

fn sender_authorisation_transcript(sender: &VerifyingKey) -> Vec<u8> {
    [SENDER_AUTHORISATION_CONTEXT, &sender.to_bytes()].concat()
}

#[test]
fn opens_the_published_base_vector_and_rejects_changed_info() {
    let vectors = published_vectors();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    assert_eq!(
        vectors.base.open(OpModeR::Base, &info, &aad).unwrap(),
        hex(&vectors.pt)
    );
    assert_eq!(
        vectors.base.open(OpModeR::Base, b"wrong context", &aad),
        Err(HpkeError::OpenError)
    );
}

#[test]
fn opens_the_signed_base_vector_only_after_verifying_both_fields() {
    let vectors = published_vectors();
    let (trusted_signer, signature) = published_sender_signature();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    assert_eq!(
        vectors
            .base
            .open_signed_base(&trusted_signer, &signature, &info, &aad)
            .unwrap(),
        hex(&vectors.pt)
    );

    let mut changed_signature = signature.to_bytes();
    changed_signature[0] ^= 1;
    assert_eq!(
        vectors.base.open_signed_base(
            &trusted_signer,
            &Signature::from_bytes(&changed_signature),
            &info,
            &aad
        ),
        Err(SignedOpenError::InvalidSenderSignature)
    );

    let substituted = [
        Vector {
            enc: vectors.auth.enc,
            ..vectors.base.clone()
        },
        Vector {
            ct: vectors.auth.ct,
            ..vectors.base
        },
    ];
    for vector in substituted {
        assert_eq!(
            vector.open_signed_base(&trusted_signer, &signature, &info, &aad),
            Err(SignedOpenError::InvalidSenderSignature)
        );
    }
}

#[test]
fn fresh_restore_requires_an_independent_sender_thumbprint_and_valid_signature() {
    let vectors = published_vectors();
    let (presented_signer, signature) = published_sender_signature();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    let different_uri = format!(
        "{SENDER_THUMBPRINT_URI_PREFIX}{}",
        BASE64URL_NOPAD.encode(&[0; 32])
    );

    let open = |expected, signature| {
        vectors.base.open_base_with_sender_thumbprint(
            expected,
            &presented_signer,
            signature,
            &info,
            &aad,
        )
    };
    assert_eq!(
        open(None, &signature),
        Err(SignedOpenError::MissingSenderThumbprint)
    );
    assert_eq!(
        open(Some(&different_uri), &signature),
        Err(SignedOpenError::SenderThumbprintMismatch)
    );
    assert_eq!(
        open(Some(TRUSTED_SENDER_URI), &signature).unwrap(),
        hex(&vectors.pt)
    );

    let mut changed_signature = signature.to_bytes();
    changed_signature[0] ^= 1;
    assert_eq!(
        open(
            Some(TRUSTED_SENDER_URI),
            &Signature::from_bytes(&changed_signature)
        ),
        Err(SignedOpenError::InvalidSenderSignature)
    );
}

#[test]
fn fresh_restore_rejects_malformed_sender_thumbprint_uris() {
    let vectors = published_vectors();
    let (presented_signer, signature) = published_sender_signature();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    let shortened = &TRUSTED_SENDER_URI[..TRUSTED_SENDER_URI.len() - 1];
    let malformed = [
        TRUSTED_SENDER_URI.replace("sha-256", "sha-512"),
        format!("{TRUSTED_SENDER_URI}="),
        format!("{TRUSTED_SENDER_URI}\n"),
        TRUSTED_SENDER_URI.replace('_', "/"),
        shortened.to_owned(),
        // Changing the last character from k to l sets an unused trailing bit.
        format!("{shortened}l"),
    ];
    for uri in malformed {
        assert_eq!(
            vectors.base.open_base_with_sender_thumbprint(
                Some(&uri),
                &presented_signer,
                &signature,
                &info,
                &aad
            ),
            Err(SignedOpenError::InvalidSenderThumbprintUri),
            "accepted malformed thumbprint URI {uri:?}"
        );
    }
}

#[test]
fn fresh_restore_keeps_archived_sender_pins_bound_to_their_signers() {
    let vectors = published_vectors();
    let (original_signer, original_signature) = published_sender_signature();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    let plaintext = hex(&vectors.pt);

    // Node signed the same Base fixture using the public RFC 8032 TEST 2 key
    // material and computed its thumbprint independently of the Rust reader.
    let rotated_signer = VerifyingKey::from_bytes(
        &hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let rotated_signature = Signature::from_slice(&hex(concat!(
        "ff6120f2aff039b8cbdaf57f0f25d218616a07d64d963fc590133536670232763c",
        "76a9592fa3688c4ec457ee209e07a1913690cc393e41363e7a4875834cda05",
    )))
    .unwrap();
    let rotated_uri = concat!(
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:",
        "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
    );

    for (signer, signature, matching_uri, other_uri) in [
        (
            &rotated_signer,
            &rotated_signature,
            rotated_uri,
            TRUSTED_SENDER_URI,
        ),
        (
            &original_signer,
            &original_signature,
            TRUSTED_SENDER_URI,
            rotated_uri,
        ),
    ] {
        let open = |uri| {
            vectors
                .base
                .open_base_with_sender_thumbprint(Some(uri), signer, signature, &info, &aad)
        };
        assert_eq!(open(matching_uri).unwrap(), plaintext);
        assert_eq!(
            open(other_uri),
            Err(SignedOpenError::SenderThumbprintMismatch)
        );
    }
}

#[test]
fn archived_backup_digest_distinguishes_two_backups_from_the_same_signer() {
    let vectors = published_vectors();
    let (signer, signature) = published_sender_signature();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    let archived = [
        hex(&vectors.base.enc).as_slice(),
        &hex(&vectors.base.ct),
        &signature.to_bytes(),
    ]
    .concat();
    // Node computed both digests over the complete synthetic backup bytes.
    let archived_pin = ArchivedBackupPin {
        digest: hex("12836a2b885b6d91ffb15c14be728a9937330258df853d62c67a8d04df6ac1ba")
            .try_into()
            .unwrap(),
        sender_uri: TRUSTED_SENDER_URI,
    };

    // CryptoKit sealed a different payload to the same recipient and signed
    // it using the same public RFC 8032 TEST 1 key material.
    let other = hex(concat!(
        "ca468c1f08c51afa2b26c2f04167736fb94f911c94e5fd78e11f90ab418c552b",
        "67ffd241b2916fbe551113aa138121c98f38ee565401acbaef6a12958057ad2d6541d5964e8cb5",
        "ffc53ca845a4d1a678eeed91de45bec13baaacdaff78ce0424124de8cfbe256f51",
        "60fcc1b82ddf263f50297f86e6434566a0c7f094754f9c73222ff5721df60b",
    ));
    let other_pin = ArchivedBackupPin {
        digest: hex("4409f1d7ee5c8265149d7b1d3cd678ae5f65aa8da2ea64929f4883f9363cac11")
            .try_into()
            .unwrap(),
        sender_uri: TRUSTED_SENDER_URI,
    };
    let open = |bytes, pin| {
        vectors
            .base
            .open_archived_base(bytes, pin, &signer, &info, &aad)
    };

    assert_eq!(open(&archived, &archived_pin).unwrap(), hex(&vectors.pt));
    assert_eq!(
        open(&other, &other_pin).unwrap(),
        b"second synthetic backup"
    );
    assert_eq!(
        open(&other, &archived_pin),
        Err(SignedOpenError::ArchivedBackupDigestMismatch)
    );
    assert_eq!(
        open(&archived, &other_pin),
        Err(SignedOpenError::ArchivedBackupDigestMismatch)
    );
}

#[test]
fn fresh_restore_verifies_sender_authorisation_from_recovery_words() {
    let vectors = published_vectors();
    let (sender_key, signature) = published_sender_signature();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    let words = format!("{}art", "abandon ".repeat(23));
    let other_words = format!("{}vote", "zoo ".repeat(23));

    // Enrolment retains the proof. Only the public authority is needed to verify it.
    let sender = AuthorisedSender {
        key: sender_key,
        proof: synthetic_sender_authority(&words)
            .sign(&sender_authorisation_transcript(&sender_key)),
    };
    let authority = synthetic_sender_authority(&words).verifying_key();
    // Node independently produced both values from the public zero-entropy fixture.
    assert_eq!(
        HEXLOWER.encode(authority.as_bytes()),
        "b792cda3cc357e0cf2d1e1b390256acda9ebed7fc7a40379a41c99d8dad45464"
    );
    assert_eq!(
        HEXLOWER.encode(&sender.proof.to_bytes()),
        concat!(
            "7738b010faecf8c913f421cfdd137fb12f7500d008187c2644010c9e8a312b294",
            "b7ca34e03038b00412fff70e5dba71727b5a9b8b93b223264afa5eb72a1210f",
        )
    );

    let open = |authority, sender, signature| {
        vectors
            .base
            .open_base_with_authorised_sender(authority, sender, signature, &info, &aad)
    };
    assert_eq!(
        open(&authority, &sender, &signature).unwrap(),
        hex(&vectors.pt)
    );
    let other_authority = synthetic_sender_authority(&other_words).verifying_key();
    assert_eq!(
        open(&other_authority, &sender, &signature),
        Err(SignedOpenError::InvalidSenderAuthorisation)
    );
    let substituted = AuthorisedSender {
        key: other_authority,
        proof: sender.proof,
    };
    assert_eq!(
        open(&authority, &substituted, &signature),
        Err(SignedOpenError::InvalidSenderAuthorisation)
    );

    let mut changed_signature = signature.to_bytes();
    changed_signature[0] ^= 1;
    assert_eq!(
        open(
            &authority,
            &sender,
            &Signature::from_bytes(&changed_signature)
        ),
        Err(SignedOpenError::InvalidSenderSignature)
    );
}

#[test]
fn recovery_words_reproduce_the_android_p256_sender_authorisation() {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct AndroidSenderVector {
        public_key_der: String,
        sender_authorisation: String,
    }

    let vector: AndroidSenderVector = serde_json::from_str(include_str!(
        "../../../scripts/fixtures/android-keystore-p256-sender-signature.json"
    ))
    .unwrap();
    let words = format!("{}art", "abandon ".repeat(23));
    let transcript = [
        b"sotto synthetic recovery P-256 sender authorisation v1".as_slice(),
        &hex(&vector.public_key_der),
    ]
    .concat();
    let proof = synthetic_sender_authority(&words).sign(&transcript);
    assert_eq!(
        HEXLOWER.encode(&proof.to_bytes()),
        vector.sender_authorisation
    );
}

#[test]
fn verifies_the_shared_revocation_checkpoint_against_recovery_words() {
    let (expected_authority, checkpoint) = shared_revocation_checkpoint();
    let words = format!("{}art", "abandon ".repeat(23));
    let authority = synthetic_sender_authority(&words).verifying_key();
    assert_eq!(HEXLOWER.encode(authority.as_bytes()), expected_authority);
    assert!(checkpoint.verify(&authority, None).is_ok());

    let other_words = format!("{}vote", "zoo ".repeat(23));
    let other_authority = synthetic_sender_authority(&other_words).verifying_key();
    assert_eq!(
        checkpoint.verify(&other_authority, None),
        Err(CheckpointError::InvalidSignature)
    );

    let mut changed_sequence = checkpoint.clone();
    changed_sequence.sequence -= 1;
    let mut omitted_sender = checkpoint.clone();
    omitted_sender.revoked_senders.pop();
    let mut reordered_senders = checkpoint;
    reordered_senders.revoked_senders.reverse();
    for changed in [changed_sequence, omitted_sender, reordered_senders] {
        assert_eq!(
            changed.verify(&authority, None),
            Err(CheckpointError::InvalidSignature)
        );
    }
}

#[test]
fn rejects_a_signed_revocation_checkpoint_older_than_trusted_history() {
    let (_, current) = shared_revocation_checkpoint();
    let words = format!("{}art", "abandon ".repeat(23));
    let authority = synthetic_sender_authority(&words);
    let public_authority = authority.verifying_key();
    let minimum_sequence = Some(current.sequence);
    assert!(current.verify(&public_authority, minimum_sequence).is_ok());

    let mut older = current;
    older.sequence -= 1;
    older.revoked_senders.clear();
    older.signature = authority.sign(&older.transcript());
    assert!(older.verify(&public_authority, None).is_ok());
    assert_eq!(
        older.verify(&public_authority, minimum_sequence),
        Err(CheckpointError::StaleSequence)
    );
}

#[test]
fn opens_the_published_auth_vector_only_with_the_expected_sender() {
    let vectors = published_vectors();
    let info = hex(&vectors.info);
    let aad = hex(&vectors.aad);
    let expected_sender = hex(vectors.auth.sender_key.as_deref().expect("Auth sender"));
    let expected_sender = <RecoveryKem as Kem>::PublicKey::from_bytes(&expected_sender).unwrap();
    assert_eq!(
        vectors
            .auth
            .open(OpModeR::Auth(expected_sender), &info, &aad)
            .unwrap(),
        hex(&vectors.pt)
    );
    // The Base vector's encapsulation is a different, valid X25519 public key.
    let other_sender =
        <RecoveryKem as Kem>::PublicKey::from_bytes(&hex(&vectors.base.enc)).unwrap();
    assert_eq!(
        vectors.auth.open(OpModeR::Auth(other_sender), &info, &aad),
        Err(HpkeError::OpenError)
    );
    assert_eq!(
        vectors.auth.open(OpModeR::Base, &info, &aad),
        Err(HpkeError::OpenError)
    );
}
