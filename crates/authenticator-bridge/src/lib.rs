use data_encoding::{BASE32, BASE32_NOPAD};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[cfg(test)]
mod portable_vault;
#[cfg(test)]
mod snapshot_fixture;

const MAX_SECRET_BYTES: usize = 128;
const MAX_BASE32_BYTES: usize = 208;

macro_rules! truncated_hmac {
    ($digest:ty, $secret:expr, $counter:expr) => {{
        let mut mac =
            Hmac::<$digest>::new_from_slice($secret).expect("HMAC accepts keys of any length");
        mac.update($counter);
        let digest = Zeroizing::new(mac.finalize().into_bytes().0);
        truncate_digest(&digest[..])
    }};
}

/// HMAC algorithm used to generate a time-based one-time password.
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum TotpAlgorithm {
    /// HMAC-SHA1, the interoperable RFC 6238 baseline.
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

/// Parameters for deterministic TOTP generation.
#[derive(Clone, Copy, Debug, uniffi::Record)]
pub struct TotpParameters {
    /// Length of the decimal code. Supported values are 6, 7, and 8.
    pub digits: u8,
    /// Duration of a time step in seconds. Must be greater than zero.
    pub period_seconds: u32,
    /// HMAC algorithm to use.
    pub algorithm: TotpAlgorithm,
}

/// Input validation failures from TOTP generation.
///
/// Error messages are deliberately generic and never include secret material.
#[derive(Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum TotpError {
    #[error("timestamp must be non-negative")]
    InvalidTimestamp,
    #[error("period must be greater than zero")]
    InvalidPeriod,
    #[error("digits must be 6, 7, or 8")]
    InvalidDigits,
    #[error("secret must not be empty")]
    EmptySecret,
    #[error("secret exceeds the supported size")]
    SecretTooLong,
    #[error("secret must be valid Base32")]
    InvalidSecretEncoding,
}

/// Generate a TOTP code for the supplied Unix timestamp.
///
/// The caller controls time; this function never reads a system clock. The
/// secret must be supplied as ASCII Base32 bytes, with or without RFC 4648
/// padding, in either case. Decoded secrets are limited to 128 bytes.
///
/// The owned encoded buffer and successfully decoded buffer clear on drop.
/// Copies made by the caller, FFI layer, decoder, compiler, or HMAC
/// implementation may remain.
#[uniffi::export]
pub fn generate_totp_code(
    secret_base32: Vec<u8>,
    unix_time_seconds: i64,
    parameters: TotpParameters,
) -> Result<String, TotpError> {
    let secret_base32 = Zeroizing::new(secret_base32);
    if unix_time_seconds < 0 {
        return Err(TotpError::InvalidTimestamp);
    }
    if parameters.period_seconds == 0 {
        return Err(TotpError::InvalidPeriod);
    }
    if !(6..=8).contains(&parameters.digits) {
        return Err(TotpError::InvalidDigits);
    }

    let secret = decode_secret(secret_base32)?;
    let counter = (unix_time_seconds as u64) / u64::from(parameters.period_seconds);
    let counter_bytes = counter.to_be_bytes();
    let binary = match parameters.algorithm {
        TotpAlgorithm::Sha1 => truncated_hmac!(Sha1, &secret, &counter_bytes),
        TotpAlgorithm::Sha256 => truncated_hmac!(Sha256, &secret, &counter_bytes),
        TotpAlgorithm::Sha512 => truncated_hmac!(Sha512, &secret, &counter_bytes),
    };

    let modulus = 10_u32.pow(u32::from(parameters.digits));
    Ok(format!(
        "{:0width$}",
        binary % modulus,
        width = usize::from(parameters.digits)
    ))
}

fn truncate_digest(digest: &[u8]) -> u32 {
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3])
}

fn decode_secret(mut normalized: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    if normalized.is_empty() {
        return Err(TotpError::EmptySecret);
    }
    if normalized.len() > MAX_BASE32_BYTES {
        return Err(TotpError::SecretTooLong);
    }

    normalized.make_ascii_uppercase();
    let decoder = if normalized.contains(&b'=') {
        &BASE32
    } else {
        &BASE32_NOPAD
    };
    let output_len = decoder
        .decode_len(normalized.len())
        .map_err(|_| TotpError::InvalidSecretEncoding)?;
    // A malformed suffix can leave decoded bytes in the output.
    let mut decoded = Zeroizing::new(vec![0; output_len]);
    let decoded_len = decoder
        .decode_mut(&normalized, &mut decoded)
        .map_err(|_| TotpError::InvalidSecretEncoding)?;
    if decoded_len == 0 {
        return Err(TotpError::EmptySecret);
    }
    if decoded_len > MAX_SECRET_BYTES {
        return Err(TotpError::SecretTooLong);
    }
    decoded.truncate(decoded_len);
    Ok(decoded)
}

/// Returns a fixed message so native clients can prove they called this Rust library.
#[uniffi::export]
pub fn platform_message() -> String {
    "Hello from the shared Rust authenticator core".to_owned()
}

#[cfg(test)]
mod tests {
    use super::platform_message;

    #[test]
    fn returns_the_native_bridge_proof_message() {
        assert_eq!(
            platform_message(),
            "Hello from the shared Rust authenticator core"
        );
    }
}

#[cfg(test)]
mod totp_tests {
    use super::{generate_totp_code, TotpAlgorithm, TotpError, TotpParameters, MAX_SECRET_BYTES};
    use data_encoding::{BASE32, BASE32_NOPAD};

    fn parameters(algorithm: TotpAlgorithm, digits: u8) -> TotpParameters {
        TotpParameters {
            digits,
            period_seconds: 30,
            algorithm,
        }
    }

    fn base32(bytes: &[u8]) -> Vec<u8> {
        BASE32_NOPAD.encode(bytes).into_bytes()
    }

    #[test]
    fn totp_hmac_hash_cores_clear_on_drop() {
        use hmac::EagerHash;
        use sha1::Sha1;
        use sha2::{Sha256, Sha512};
        use zeroize::ZeroizeOnDrop;

        fn requires_clearing_core<D: EagerHash<Core: ZeroizeOnDrop>>() {}

        requires_clearing_core::<Sha1>();
        requires_clearing_core::<Sha256>();
        requires_clearing_core::<Sha512>();
    }

    #[test]
    fn matches_rfc_6238_appendix_b_vectors() {
        let sha1_seed = b"12345678901234567890";
        let sha256_seed = b"12345678901234567890123456789012";
        let sha512_seed = b"1234567890123456789012345678901234567890123456789012345678901234";
        let vectors = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        for (timestamp, sha1, sha256, sha512) in vectors {
            assert_eq!(
                generate_totp_code(
                    base32(sha1_seed),
                    timestamp,
                    parameters(TotpAlgorithm::Sha1, 8)
                ),
                Ok(sha1.to_owned())
            );
            assert_eq!(
                generate_totp_code(
                    base32(sha256_seed),
                    timestamp,
                    parameters(TotpAlgorithm::Sha256, 8)
                ),
                Ok(sha256.to_owned())
            );
            assert_eq!(
                generate_totp_code(
                    base32(sha512_seed),
                    timestamp,
                    parameters(TotpAlgorithm::Sha512, 8)
                ),
                Ok(sha512.to_owned())
            );
        }
    }

    #[test]
    fn accepts_lowercase_unpadded_and_padded_base32() {
        let lower = base32(b"12345678901234567890").to_ascii_lowercase();
        assert_eq!(
            generate_totp_code(lower, 59, parameters(TotpAlgorithm::Sha1, 8)),
            Ok("94287082".to_owned())
        );

        let raw_seed = b"123456789012345678901";
        let padded = BASE32.encode(raw_seed);
        let unpadded = BASE32_NOPAD.encode(raw_seed);
        assert!(padded.ends_with('='));
        assert_eq!(
            generate_totp_code(padded.into_bytes(), 59, parameters(TotpAlgorithm::Sha1, 8)),
            Ok("76798304".to_owned())
        );
        assert_eq!(
            generate_totp_code(
                unpadded.into_bytes(),
                59,
                parameters(TotpAlgorithm::Sha1, 8)
            ),
            Ok("76798304".to_owned())
        );
    }

    #[test]
    fn enforces_digits_and_preserves_leading_zeroes() {
        let secret = base32(b"12345678901234567890");
        assert_eq!(
            generate_totp_code(secret.clone(), 59, parameters(TotpAlgorithm::Sha1, 6)),
            Ok("287082".to_owned())
        );
        assert_eq!(
            generate_totp_code(secret.clone(), 59, parameters(TotpAlgorithm::Sha1, 7)),
            Ok("4287082".to_owned())
        );
        // Timestamp 4500 yields codes that start with zero at widths 6 and 7,
        // so padding regressions cannot hide behind a leading nonzero digit.
        assert_eq!(
            generate_totp_code(secret.clone(), 4500, parameters(TotpAlgorithm::Sha1, 6)),
            Ok("072172".to_owned())
        );
        assert_eq!(
            generate_totp_code(secret.clone(), 4500, parameters(TotpAlgorithm::Sha1, 7)),
            Ok("0072172".to_owned())
        );
        assert_eq!(
            generate_totp_code(secret, 1_111_111_109, parameters(TotpAlgorithm::Sha1, 8)),
            Ok("07081804".to_owned())
        );
    }

    #[test]
    fn uses_explicit_timestamp_and_handles_bounds() {
        let secret = base32(b"12345678901234567890");
        let params = parameters(TotpAlgorithm::Sha1, 8);
        assert_eq!(
            generate_totp_code(secret.clone(), 30, params),
            generate_totp_code(secret.clone(), 59, params)
        );
        assert_ne!(
            generate_totp_code(secret.clone(), 59, params),
            generate_totp_code(secret.clone(), 60, params)
        );
        assert!(generate_totp_code(secret.clone(), 0, params).is_ok());
        assert_eq!(
            generate_totp_code(secret.clone(), -1, params),
            Err(TotpError::InvalidTimestamp)
        );
        assert_eq!(
            generate_totp_code(secret.clone(), i64::MAX, params)
                .unwrap()
                .len(),
            8
        );
        assert_eq!(
            generate_totp_code(
                secret,
                0,
                TotpParameters {
                    period_seconds: u32::MAX,
                    ..params
                }
            )
            .unwrap()
            .len(),
            8
        );
    }

    #[test]
    fn rolls_over_at_a_sixty_second_period() {
        // A 60-second-period authenticator must keep the same code at seconds 30
        // and 59, then switch at second 60. The existing boundary test only
        // exercises the default 30-second period, so an implementation that
        // always divided by 30 would still pass. These exact codes were verified
        // independently with Python's standard-library HMAC using the RFC 6238
        // SHA-1 seed `12345678901234567890`, eight digits, 60-second period.
        let secret = base32(b"12345678901234567890");
        let params = TotpParameters {
            period_seconds: 60,
            ..parameters(TotpAlgorithm::Sha1, 8)
        };
        assert_eq!(
            generate_totp_code(secret.clone(), 30, params),
            Ok("84755224".to_owned())
        );
        assert_eq!(
            generate_totp_code(secret.clone(), 59, params),
            Ok("84755224".to_owned())
        );
        assert_eq!(
            generate_totp_code(secret, 60, params),
            Ok("94287082".to_owned())
        );
    }

    #[test]
    fn rejects_invalid_parameters_and_secret_encodings_without_echoing_seed() {
        let params = parameters(TotpAlgorithm::Sha1, 8);
        assert_eq!(
            generate_totp_code(
                b"A".to_vec(),
                0,
                TotpParameters {
                    period_seconds: 0,
                    ..params
                }
            ),
            Err(TotpError::InvalidPeriod)
        );
        for digits in [5, 9] {
            assert_eq!(
                generate_totp_code(b"A".to_vec(), 0, parameters(TotpAlgorithm::Sha1, digits)),
                Err(TotpError::InvalidDigits)
            );
        }
        assert_eq!(
            generate_totp_code(Vec::new(), 0, params),
            Err(TotpError::EmptySecret)
        );
        for invalid in [
            b"SENSITIVE-SEED".as_slice(),
            b"A=======",
            &[0xff],
            b"ABCD\0",
            b"MZXW6YTBMZXW6YT!",
        ] {
            assert_eq!(
                generate_totp_code(invalid.to_vec(), 0, params),
                Err(TotpError::InvalidSecretEncoding)
            );
        }
        assert_eq!(
            TotpError::InvalidSecretEncoding.to_string(),
            "secret must be valid Base32"
        );
        assert!(!format!("{:?}", TotpError::InvalidSecretEncoding).contains("SENSITIVE-SEED"));
    }

    #[test]
    fn enforces_the_decoded_size_limit_with_and_without_padding() {
        let params = parameters(TotpAlgorithm::Sha1, 6);
        let at_limit = [0x5a; MAX_SECRET_BYTES];
        let code = generate_totp_code(base32(&at_limit), 0, params).unwrap();
        let padded = BASE32.encode(&at_limit).into_bytes();
        assert_eq!(generate_totp_code(padded, 0, params), Ok(code));

        let over_limit = [0x5a; MAX_SECRET_BYTES + 1];
        for encoded in [base32(&over_limit), BASE32.encode(&over_limit).into_bytes()] {
            assert_eq!(
                generate_totp_code(encoded, 0, params),
                Err(TotpError::SecretTooLong)
            );
        }
    }
}
