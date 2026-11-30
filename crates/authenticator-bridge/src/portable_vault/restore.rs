use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::sync::Arc;

use super::payload::{SyntheticVault, MAX_JSON_INTEGER};
use super::recovery_phrase::RecoveryPhrase;
use super::{
    export_with_randomness, ExportError, ExportRandomness, FramedEnvelope, SecretKey,
    MAX_ENVELOPE_BYTES, MAX_PLAINTEXT_BYTES,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RestoreHistory {
    NoLocalHistory,
    OlderOrEqual,
    /// The counter exceeds local history, which cannot rule out an offline fork.
    HigherCounterFreshnessUnknown,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RestoreTarget {
    Empty,
    SameVault,
    DifferentVault,
}

pub(super) struct RestorePreview {
    pub(super) vault_id: String,
    pub(super) issued_at: u64,
    pub(super) export_counter: u64,
    pub(super) history: RestoreHistory,
    pub(super) target: RestoreTarget,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PreviewError {
    InvalidPhrase,
    ReadFailed,
    InvalidFile,
    UnsupportedFormat,
    CannotOpen,
    PayloadAuthenticationFailed,
}

impl From<ExportError> for PreviewError {
    fn from(error: ExportError) -> Self {
        match error {
            ExportError::InvalidSize | ExportError::InvalidHeader | ExportError::InvalidPayload => {
                Self::InvalidFile
            }
            ExportError::UnsupportedSuite => Self::UnsupportedFormat,
            // A wrong phrase and a damaged wrapping record fail at the same check.
            ExportError::WrappingAuthenticationFailed => Self::CannotOpen,
            ExportError::PayloadAuthenticationFailed => Self::PayloadAuthenticationFailed,
            // These errors come from sealing. Keep their details out of preview errors.
            ExportError::RandomnessUnavailable | ExportError::EncryptionFailed => Self::CannotOpen,
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum RestoreConfirmation {
    Replace,
    ReplaceOlderOrEqual,
    ReplaceDifferentVault,
    ReplaceDifferentVaultOlderOrEqual,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ConfirmError {
    PreviewChanged,
    RollbackAcknowledgementRequired,
    DifferentVaultAcknowledgementRequired,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReserveExportError {
    NoActiveVault,
    InvalidIssueDate,
    CounterExhausted,
}

/// A snapshot with a counter already recorded in local history. Dropping it
/// or failing to encrypt it leaves a gap, so a retry always gets a new counter.
pub(super) struct ReservedExport(SyntheticVault);

impl ReservedExport {
    pub(super) fn seal(self, entropy: &SecretKey) -> Result<Vec<u8>, ExportError> {
        self.seal_with_randomness(entropy, ExportRandomness::generate)
    }

    pub(super) fn seal_with_randomness(
        self,
        entropy: &SecretKey,
        generate: impl FnOnce() -> Result<ExportRandomness, ExportError>,
    ) -> Result<Vec<u8>, ExportError> {
        export_with_randomness(&self.0, entropy, generate)
    }
}

/// Owns the selected bytes after checking their size and public framing.
pub(super) struct UnauthenticatedExport(FramedEnvelope);

impl UnauthenticatedExport {
    pub(super) fn read(reader: impl Read) -> Result<Self, PreviewError> {
        Ok(Self(FramedEnvelope::parse(read_envelope(reader)?)?))
    }

    pub(super) fn authenticate_with_word_indices(
        self,
        indices: &[u16],
    ) -> Result<AuthenticatedExport, PreviewError> {
        self.authenticate(parse_word_indices(indices)?)
    }

    fn authenticate(self, phrase: RecoveryPhrase) -> Result<AuthenticatedExport, PreviewError> {
        let Self(mut framed) = self;
        let payload = {
            let entropy = phrase.entropy().map_err(|_| PreviewError::InvalidPhrase)?;
            drop(phrase);
            framed.decrypt(&entropy)?
        };
        Ok(AuthenticatedExport(SyntheticVault::from_bytes(
            payload,
            MAX_PLAINTEXT_BYTES,
        )?))
    }
}

/// Records from a complete export that passed authentication and schema validation.
pub(super) struct AuthenticatedExport(SyntheticVault);

impl AuthenticatedExport {
    pub(super) fn vault_id(&self) -> &str {
        &self.0.vault_id
    }

    pub(super) fn read(reader: impl Read, phrase: &str) -> Result<Self, PreviewError> {
        let phrase = RecoveryPhrase::parse(phrase).map_err(|_| PreviewError::InvalidPhrase)?;
        UnauthenticatedExport::read(reader)?.authenticate(phrase)
    }

    pub(super) fn read_from_word_indices(
        reader: impl Read,
        indices: &[u16],
    ) -> Result<Self, PreviewError> {
        let phrase = parse_word_indices(indices)?;
        UnauthenticatedExport::read(reader)?.authenticate(phrase)
    }
}

fn parse_word_indices(indices: &[u16]) -> Result<RecoveryPhrase, PreviewError> {
    RecoveryPhrase::from_word_indices(indices).map_err(|_| PreviewError::InvalidPhrase)
}

fn read_envelope(mut reader: impl Read) -> Result<Vec<u8>, PreviewError> {
    let mut envelope = Vec::new();
    let mut chunk = [0; 8 * 1024];
    loop {
        let remaining = MAX_ENVELOPE_BYTES - envelope.len();
        // Probe for EOF without extending the buffer past the file limit.
        let requested = chunk.len().min(remaining + 1);
        let bytes_read = match reader.read(&mut chunk[..requested]) {
            Ok(0) => return Ok(envelope),
            Ok(bytes_read) => bytes_read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(PreviewError::ReadFailed),
        };
        if bytes_read > remaining {
            return Err(PreviewError::InvalidFile);
        }

        let required = envelope.len() + bytes_read;
        if required > envelope.capacity() {
            // Keep geometric growth for short reads while clamping the last step.
            let capacity = (2 * envelope.capacity())
                .max(required)
                .min(MAX_ENVELOPE_BYTES);
            envelope
                .try_reserve_exact(capacity - envelope.len())
                .map_err(|_| PreviewError::ReadFailed)?;
        }
        envelope.extend_from_slice(&chunk[..bytes_read]);
    }
}

#[test]
fn restore_buffer_capacity_stays_within_the_envelope_limit() {
    for length in [super::OVERHEAD, MAX_ENVELOPE_BYTES - 1, MAX_ENVELOPE_BYTES] {
        let buffer = read_envelope(std::io::repeat(0).take(length as u64)).unwrap();
        assert_eq!(buffer.len(), length);
        assert!(
            buffer.capacity() <= MAX_ENVELOPE_BYTES,
            "{length} input bytes allocated capacity for {}",
            buffer.capacity()
        );
    }
}

#[test]
fn restore_reader_retries_an_interrupted_eof_check() {
    use std::io;

    struct InterruptedOnce(bool);

    impl Read for InterruptedOnce {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            if std::mem::replace(&mut self.0, true) {
                Ok(0)
            } else {
                Err(ErrorKind::Interrupted.into())
            }
        }
    }

    let reader = io::repeat(0)
        .take(MAX_ENVELOPE_BYTES as u64)
        .chain(InterruptedOnce(false));
    assert_eq!(read_envelope(reader).unwrap().len(), MAX_ENVELOPE_BYTES);
}

pub(super) struct RestoreState {
    active: Option<SyntheticVault>,
    highest_counters: BTreeMap<String, u64>,
    // A private generation ties the preview to this state and invalidates it
    // after a replacement, even if the replacement has the same ID and counter.
    active_generation: Arc<()>,
}

impl RestoreState {
    pub(super) fn new(
        active: Option<SyntheticVault>,
        mut highest_counters: BTreeMap<String, u64>,
    ) -> Self {
        if let Some(vault) = &active {
            record_counter(&mut highest_counters, vault);
        }
        Self {
            active,
            highest_counters,
            active_generation: Arc::new(()),
        }
    }

    pub(super) fn active(&self) -> Option<&SyntheticVault> {
        self.active.as_ref()
    }

    pub(super) fn highest_counter(&self, vault_id: &str) -> Option<u64> {
        self.highest_counters.get(vault_id).copied()
    }

    /// Reserve and snapshot under exclusive access. Encryption can happen
    /// after the caller releases that access.
    pub(super) fn reserve_export(
        &mut self,
        issued_at: u64,
    ) -> Result<ReservedExport, ReserveExportError> {
        let active = self
            .active
            .as_ref()
            .ok_or(ReserveExportError::NoActiveVault)?;
        if issued_at > MAX_JSON_INTEGER {
            return Err(ReserveExportError::InvalidIssueDate);
        }

        let counter = self
            .highest_counter(&active.vault_id)
            .unwrap_or(active.export_counter)
            .checked_add(1)
            .filter(|&counter| counter <= MAX_JSON_INTEGER)
            .ok_or(ReserveExportError::CounterExhausted)?;
        let mut snapshot = active.clone();
        snapshot.export_counter = counter;
        snapshot.issued_at = issued_at;
        record_counter(&mut self.highest_counters, &snapshot);
        Ok(ReservedExport(snapshot))
    }

    pub(super) fn prepare_restore(
        &self,
        reader: impl Read,
        phrase: &str,
    ) -> Result<PendingRestore, PreviewError> {
        Ok(self.prepare_authenticated_restore(AuthenticatedExport::read(reader, phrase)?))
    }

    pub(super) fn prepare_authenticated_restore(
        &self,
        AuthenticatedExport(vault): AuthenticatedExport,
    ) -> PendingRestore {
        let known_counter = self.highest_counter(&vault.vault_id);
        let target = match &self.active {
            None => RestoreTarget::Empty,
            Some(active) if active.vault_id == vault.vault_id => RestoreTarget::SameVault,
            Some(_) => RestoreTarget::DifferentVault,
        };
        let history = match known_counter {
            None => RestoreHistory::NoLocalHistory,
            Some(counter) if vault.export_counter <= counter => RestoreHistory::OlderOrEqual,
            Some(_) => RestoreHistory::HigherCounterFreshnessUnknown,
        };
        let preview = RestorePreview {
            vault_id: vault.vault_id.clone(),
            issued_at: vault.issued_at,
            export_counter: vault.export_counter,
            history,
            target,
        };
        PendingRestore {
            vault,
            preview,
            known_counter,
            active_generation: Arc::clone(&self.active_generation),
        }
    }
}

/// Owns the authenticated vault until confirmation. Dropping it cancels the
/// restore and leaves the active vault and counter history untouched.
pub(super) struct PendingRestore {
    vault: SyntheticVault,
    preview: RestorePreview,
    known_counter: Option<u64>,
    active_generation: Arc<()>,
}

impl PendingRestore {
    pub(super) fn preview(&self) -> &RestorePreview {
        &self.preview
    }

    /// Consume the preview. A changed state or missing acknowledgement requires
    /// the caller to prepare a fresh preview before trying again.
    pub(super) fn confirm(
        self,
        state: &mut RestoreState,
        confirmation: RestoreConfirmation,
    ) -> Result<(), ConfirmError> {
        if !Arc::ptr_eq(&state.active_generation, &self.active_generation)
            || state.highest_counter(&self.vault.vault_id) != self.known_counter
        {
            return Err(ConfirmError::PreviewChanged);
        }

        let (vault, highest) = self.into_replacement(confirmation)?;
        // Exclusive access makes this one in-memory transition. A persistent
        // implementation must commit the vault and counter in one transaction.
        state
            .highest_counters
            .insert(vault.vault_id.clone(), highest);
        state.active = Some(vault);
        state.active_generation = Arc::new(());
        Ok(())
    }

    /// Apply the confirmation choice to the previewed snapshot. The caller
    /// must recheck that snapshot against its store before applying the result.
    pub(super) fn into_replacement(
        self,
        confirmation: RestoreConfirmation,
    ) -> Result<(SyntheticVault, u64), ConfirmError> {
        if self.preview.target == RestoreTarget::DifferentVault
            && !matches!(
                confirmation,
                RestoreConfirmation::ReplaceDifferentVault
                    | RestoreConfirmation::ReplaceDifferentVaultOlderOrEqual
            )
        {
            return Err(ConfirmError::DifferentVaultAcknowledgementRequired);
        }
        if self.preview.history == RestoreHistory::OlderOrEqual
            && !matches!(
                confirmation,
                RestoreConfirmation::ReplaceOlderOrEqual
                    | RestoreConfirmation::ReplaceDifferentVaultOlderOrEqual
            )
        {
            return Err(ConfirmError::RollbackAcknowledgementRequired);
        }

        let highest = self
            .known_counter
            .unwrap_or_default()
            .max(self.vault.export_counter);
        Ok((self.vault, highest))
    }
}

fn record_counter(counters: &mut BTreeMap<String, u64>, vault: &SyntheticVault) {
    let highest = counters.entry(vault.vault_id.clone()).or_default();
    *highest = (*highest).max(vault.export_counter);
}

#[test]
fn requires_a_new_preview_when_counter_history_changes_without_a_replacement() {
    use super::{export, MAX_PLAINTEXT_BYTES};
    use zeroize::Zeroizing;

    let json = br#"{"formatVersion":1,"vaultId":"00000000000000000000000000000000","exportCounter":7,"issuedAt":0,"projects":[]}"#;
    let vault = SyntheticVault::from_bytes(json, MAX_PLAINTEXT_BYTES).unwrap();
    let entropy = Zeroizing::new([0; 32]);
    let envelope = export(&vault, &entropy).unwrap();
    // Public BIP-39 fixture for the all-zero entropy above.
    let phrase = format!("{}art", "abandon ".repeat(23));
    let mut active = vault.clone();
    active.export_counter = 6;
    let mut state = RestoreState::new(Some(active.clone()), BTreeMap::new());
    let pending = state.prepare_restore(envelope.as_slice(), &phrase).unwrap();

    drop(state.reserve_export(1).unwrap());
    assert_eq!(
        pending.confirm(&mut state, RestoreConfirmation::Replace),
        Err(ConfirmError::PreviewChanged)
    );
    assert!(state.active() == Some(&active));
    assert_eq!(state.highest_counter(&vault.vault_id), Some(7));
}
