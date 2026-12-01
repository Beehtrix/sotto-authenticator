use data_encoding::HEXLOWER;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open,
    Deserializable, HpkeError, Kem, OpModeR,
};
use serde::Deserialize;

type RecoveryKem = X25519HkdfSha256;

#[derive(Deserialize)]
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
}

#[derive(Deserialize)]
struct Vectors {
    info: String,
    aad: String,
    pt: String,
    base: Vector,
    auth: Vector,
}

fn published_vectors() -> Vectors {
    serde_json::from_str(include_str!(
        "../../../scripts/fixtures/hpke-x25519-chacha20.json"
    ))
    .expect("public RFC 9180 fixture")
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
