use aes_gcm::aead::{rand_core::RngCore, OsRng};
use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

use super::{RandomError, SecretKey, KEY_BYTES};

const WORD_COUNT: usize = 24;
const BITS_PER_WORD: u32 = 11;
// Leave room for pasted line breaks and spacing while bounding parser work.
const MAX_PHRASE_BYTES: usize = 512;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RecoveryPhraseError {
    InvalidPhrase,
    RandomnessUnavailable,
}

// bip39's zeroize feature clears the Mnemonic's retained word indices on drop.
// The wrapper owns that field and keeps the borrowed entry text out of it.
pub(super) struct RecoveryPhrase(Mnemonic);

impl RecoveryPhrase {
    pub(super) fn generate() -> Result<Self, RecoveryPhraseError> {
        Self::generate_with_entropy_source(|bytes| OsRng.try_fill_bytes(bytes))
    }

    fn generate_with_entropy_source(
        fill: impl FnOnce(&mut [u8]) -> Result<(), RandomError>,
    ) -> Result<Self, RecoveryPhraseError> {
        let mut entropy = Zeroizing::new([0; KEY_BYTES]);
        fill(&mut entropy[..]).map_err(|_| RecoveryPhraseError::RandomnessUnavailable)?;
        Ok(Self::from_entropy(&entropy))
    }

    fn from_entropy(entropy: &SecretKey) -> Self {
        Self(
            Mnemonic::from_entropy_in(Language::English, &entropy[..])
                .expect("32 bytes encode as an English BIP-39 phrase"),
        )
    }

    pub(super) fn parse(input: &str) -> Result<Self, RecoveryPhraseError> {
        // The library accepts broader whitespace and other word counts. Check
        // Sotto's ASCII grammar before the library can interpret the input.
        if input.len() > MAX_PHRASE_BYTES
            || !input
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b' ' | b'\t' | b'\r' | b'\n'))
            || input.split_ascii_whitespace().take(WORD_COUNT + 1).count() != WORD_COUNT
        {
            return Err(RecoveryPhraseError::InvalidPhrase);
        }
        Mnemonic::parse_in_normalized(Language::English, input)
            .map(Self)
            .map_err(|_| RecoveryPhraseError::InvalidPhrase)
    }

    pub(super) fn from_word_indices(indices: &[u16]) -> Result<Self, RecoveryPhraseError> {
        let indices: &[u16; WORD_COUNT] = indices
            .try_into()
            .map_err(|_| RecoveryPhraseError::InvalidPhrase)?;
        if indices
            .iter()
            .any(|&index| u32::from(index) >= 1 << BITS_PER_WORD)
        {
            return Err(RecoveryPhraseError::InvalidPhrase);
        }

        // The first 256 bits encode entropy. Re-encoding it with bip39 checks
        // the final eight checksum bits without constructing a phrase string.
        let mut entropy = Zeroizing::new([0; KEY_BYTES]);
        let mut pending = Zeroizing::new(0u32);
        let mut pending_bits = 0;
        let mut words = indices.iter().copied();
        for byte in entropy.iter_mut() {
            if pending_bits < 8 {
                let index = words.next().expect("24 words supply 256 entropy bits");
                *pending = (*pending << BITS_PER_WORD) | u32::from(index);
                pending_bits += BITS_PER_WORD;
            }
            pending_bits -= 8;
            *byte = (*pending >> pending_bits) as u8;
        }

        let phrase = Self::from_entropy(&entropy);
        if !phrase
            .0
            .word_indices()
            .eq(indices.iter().copied().map(usize::from))
        {
            return Err(RecoveryPhraseError::InvalidPhrase);
        }
        Ok(phrase)
    }

    pub(super) fn words(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.words()
    }

    pub(super) fn entropy(&self) -> Result<SecretKey, RecoveryPhraseError> {
        // The vault KDF consumes the encoded entropy, excluding the checksum.
        // BIP-39's separate wallet seed derivation is outside this path.
        let (bytes, len) = self.0.to_entropy_array();
        let bytes = Zeroizing::new(bytes);
        if len != KEY_BYTES {
            return Err(RecoveryPhraseError::InvalidPhrase);
        }
        let mut entropy = Zeroizing::new([0; KEY_BYTES]);
        entropy.copy_from_slice(&bytes[..KEY_BYTES]);
        Ok(entropy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU32;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    fn zero_entropy_phrase() -> String {
        // Public 256-bit zero entropy vector from Trezor's BIP-39 fixtures.
        format!("{}art", "abandon ".repeat(23))
    }

    #[test]
    fn mnemonic_dependency_clears_retained_word_indices() {
        fn requires_zeroise_on_drop<T: ZeroizeOnDrop>(_: &T) {}

        let mut mnemonic = Mnemonic::from_entropy(&[0xff; KEY_BYTES]).unwrap();
        requires_zeroise_on_drop(&mnemonic);
        assert!(mnemonic.word_indices().any(|index| index != 0));

        // Check the same stored field the dependency's derived Drop clears.
        mnemonic.zeroize();
        assert!(mnemonic.word_indices().eq([0; WORD_COUNT]));
    }

    #[test]
    fn matches_the_public_bip39_vector_in_both_directions() {
        let entropy = Zeroizing::new([0; KEY_BYTES]);
        let phrase = RecoveryPhrase::from_entropy(&entropy);
        let expected = zero_entropy_phrase();
        assert!(phrase.words().eq(expected.split(' ')));
        let parsed = RecoveryPhrase::parse(&expected).unwrap();
        assert_eq!(&parsed.entropy().unwrap()[..], &entropy[..]);
    }

    #[test]
    fn validates_the_public_zero_entropy_indices() {
        let mut indices = [0; WORD_COUNT];
        indices[WORD_COUNT - 1] = 102;
        let phrase = RecoveryPhrase::from_word_indices(&indices).unwrap();
        assert!(phrase.words().eq(zero_entropy_phrase().split(' ')));
        assert_eq!(&phrase.entropy().unwrap()[..], &[0; KEY_BYTES]);
    }

    #[test]
    fn rejects_an_invalid_index_count_range_or_checksum() {
        let mut out_of_range = [0; WORD_COUNT];
        out_of_range[0] = 2048;
        for invalid in [
            &[0; WORD_COUNT - 1][..],
            &[0; WORD_COUNT + 1][..],
            &out_of_range,
            &[0; WORD_COUNT],
        ] {
            assert_eq!(
                RecoveryPhrase::from_word_indices(invalid).err(),
                Some(RecoveryPhraseError::InvalidPhrase)
            );
        }
    }

    #[test]
    fn generates_24_words_with_fresh_entropy() {
        let first = RecoveryPhrase::generate().unwrap();
        let second = RecoveryPhrase::generate().unwrap();
        assert_eq!(first.words().count(), WORD_COUNT);
        assert_eq!(second.words().count(), WORD_COUNT);
        assert!(first.entropy().unwrap() != second.entropy().unwrap());
    }

    #[test]
    fn returns_no_phrase_when_the_entropy_source_fails() {
        // The source can report failure even after filling the entire buffer.
        for written in [0, KEY_BYTES - 1, KEY_BYTES] {
            let result = RecoveryPhrase::generate_with_entropy_source(|bytes| {
                assert_eq!(bytes.len(), KEY_BYTES);
                bytes[..written].fill(0xa5);
                Err(NonZeroU32::new(RandomError::CUSTOM_START).unwrap().into())
            });
            assert_eq!(
                result.err(),
                Some(RecoveryPhraseError::RandomnessUnavailable),
                "entropy source reported failure after writing {written} bytes"
            );
        }
    }

    #[test]
    fn rejects_unexpected_entropy_length_before_returning_key_material() {
        // Deliberately bypass the parser's word-count invariant.
        let phrase = RecoveryPhrase(Mnemonic::from_entropy(&[0; 16]).unwrap());
        assert_eq!(
            phrase.entropy().err(),
            Some(RecoveryPhraseError::InvalidPhrase)
        );
    }

    #[test]
    fn accepts_the_four_ascii_separators_and_leading_or_trailing_space() {
        let expected = zero_entropy_phrase();
        let mixed = format!("\r\n{} \t", expected.replace(' ', " \t\r\n"));
        let parsed = RecoveryPhrase::parse(&mixed).unwrap();
        assert!(parsed.words().eq(expected.split(' ')));
    }

    #[test]
    fn bounds_phrase_input_including_whitespace() {
        let longest_word = Language::English
            .word_list()
            .iter()
            .map(|word| word.len())
            .max()
            .unwrap();
        // All generated phrases fit with a single space between words.
        assert!(longest_word * WORD_COUNT + WORD_COUNT - 1 <= MAX_PHRASE_BYTES);

        let expected = zero_entropy_phrase();
        let mut input = format!(
            "{}{}",
            " ".repeat(MAX_PHRASE_BYTES - expected.len()),
            expected
        );
        let parsed = RecoveryPhrase::parse(&input).unwrap();
        assert!(parsed.words().eq(expected.split(' ')));
        input.push('\n');
        assert_eq!(
            RecoveryPhrase::parse(&input).err(),
            Some(RecoveryPhraseError::InvalidPhrase)
        );
    }

    #[test]
    fn rejects_wrong_counts_bad_checksum_and_nonconforming_input() {
        let valid = zero_entropy_phrase();
        let other_valid_bip39_length = format!("{}about", "abandon ".repeat(11));
        for input in [
            other_valid_bip39_length,
            "abandon ".repeat(24).trim_end().to_owned(),
            format!("{valid} abandon"),
            valid.replacen("abandon", "Abandon", 1),
            valid.replacen("abandon", "aban", 1),
            valid.replacen("abandon", "notaword", 1),
            valid.replacen(' ', "\u{a0}", 1),
            valid.replacen(' ', "\u{b}", 1),
            valid.replacen(' ', "\u{c}", 1),
        ] {
            assert_eq!(
                RecoveryPhrase::parse(&input).err(),
                Some(RecoveryPhraseError::InvalidPhrase)
            );
        }
    }
}
