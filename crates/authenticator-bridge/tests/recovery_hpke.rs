use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, VerifyingKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open,
    Deserializable, HpkeError, Kem, OpModeR,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

type RecoveryKem = X25519HkdfSha256;
const BASE_SIGNATURE_CONTEXT: &[u8] = b"sotto synthetic HPKE Base signature v1";
const SENDER_THUMBPRINT_URI_PREFIX: &str = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";
// Node independently computed this SHA-256 JWK thumbprint for the public signing fixture.
const TRUSTED_SENDER_URI: &str =
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

#[derive(Debug, PartialEq)]
enum SignedOpenError {
    MissingSenderThumbprint,
    InvalidSenderThumbprintUri,
    SenderThumbprintMismatch,
    InvalidSenderSignature,
    Hpke(HpkeError),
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
