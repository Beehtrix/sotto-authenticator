//! Synthetic handoff from an available device with an independently trusted signing key.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use super::{
    fixture_authority, shared_revocation_checkpoint, signed_at, synthetic_sender_authority,
    CheckpointError, CheckpointHistory, CheckpointIdentity, SignedRevocationCheckpoint,
};

const HANDOFF_CONTEXT: &[u8] = b"sotto synthetic revocation checkpoint handoff v1";

struct HandoffRequest {
    authority: VerifyingKey,
    challenge: [u8; 32],
}

struct HandoffReceiver {
    pending: Option<HandoffRequest>,
    trusted_source: VerifyingKey,
}

struct CheckpointHandoff {
    checkpoint: CheckpointIdentity,
    signature: Signature,
}

#[derive(Debug, PartialEq, Eq)]
enum HandoffError {
    NoPendingRequest,
    InvalidSourceProof,
    CheckpointMismatch,
    InvalidCheckpoint(CheckpointError),
}

impl HandoffReceiver {
    fn start(
        authority: VerifyingKey,
        trusted_source: VerifyingKey,
    ) -> Result<Self, getrandom::Error> {
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge)?;
        Ok(Self {
            pending: Some(HandoffRequest {
                authority,
                challenge,
            }),
            trusted_source,
        })
    }

    fn request(&self) -> Option<&HandoffRequest> {
        self.pending.as_ref()
    }

    fn accept(
        &mut self,
        handoff: &CheckpointHandoff,
        candidate: &SignedRevocationCheckpoint,
        destination: &mut CheckpointHistory,
    ) -> Result<bool, HandoffError> {
        let request = self.request().ok_or(HandoffError::NoPendingRequest)?;
        handoff.verify(request, &self.trusted_source, candidate)?;
        let advanced = destination
            .remember(&request.authority, candidate)
            .map_err(HandoffError::InvalidCheckpoint)?;
        self.pending = None;
        Ok(advanced)
    }
}

impl CheckpointHandoff {
    fn issue(
        request: &HandoffRequest,
        history: &CheckpointHistory,
        source: &SigningKey,
    ) -> Option<Self> {
        let checkpoint = history.recorded(&request.authority)?;
        let signature = source.sign(&handoff_transcript(request, checkpoint));
        Some(Self {
            checkpoint,
            signature,
        })
    }

    fn verify(
        &self,
        request: &HandoffRequest,
        trusted_source: &VerifyingKey,
        candidate: &SignedRevocationCheckpoint,
    ) -> Result<(), HandoffError> {
        trusted_source
            .verify_strict(
                &handoff_transcript(request, self.checkpoint),
                &self.signature,
            )
            .map_err(|_| HandoffError::InvalidSourceProof)?;
        let verified = candidate
            .verify(&request.authority, None)
            .map_err(HandoffError::InvalidCheckpoint)?;
        if verified != self.checkpoint {
            return Err(HandoffError::CheckpointMismatch);
        }
        Ok(())
    }
}

fn handoff_transcript(request: &HandoffRequest, checkpoint: CheckpointIdentity) -> Vec<u8> {
    [
        HANDOFF_CONTEXT,
        request.authority.as_bytes(),
        &request.challenge,
        &checkpoint.sequence.to_be_bytes(),
        &checkpoint.digest,
    ]
    .concat()
}

#[test]
fn fresh_history_requires_the_checkpoint_selected_for_its_challenge() {
    let directory = tempfile::tempdir().unwrap();
    let source_path = directory.path().join("source.sqlite");
    let destination_path = directory.path().join("destination.sqlite");
    let mut origin = CheckpointHistory::open(&source_path);
    let mut destination = CheckpointHistory::open(&destination_path);

    let (_, current) = shared_revocation_checkpoint();
    let signer = fixture_authority();
    let authority = signer.verifying_key();
    let source_signer = SigningKey::from_bytes(&[0x41; 32]);
    let trusted_source = source_signer.verifying_key();

    let earlier = signed_at(&current, current.sequence - 1, &signer);
    assert_eq!(origin.remember(&authority, &earlier), Ok(true));
    let (earlier_challenge, earlier_handoff) = {
        let abandoned = HandoffReceiver::start(authority, trusted_source).unwrap();
        let request = abandoned.request().unwrap();
        let handoff = CheckpointHandoff::issue(request, &origin, &source_signer).unwrap();
        (request.challenge, handoff)
    };
    assert_eq!(origin.remember(&authority, &current), Ok(true));
    drop(origin);

    let mut receiver = HandoffReceiver::start(authority, trusted_source).unwrap();
    let request = receiver.request().unwrap();
    assert_ne!(request.challenge, earlier_challenge);
    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    let different_request = HandoffRequest {
        authority: other_authority,
        challenge: request.challenge,
    };

    let origin = CheckpointHistory::open(&source_path);
    let handoff = CheckpointHandoff::issue(request, &origin, &source_signer).unwrap();
    assert!(CheckpointHandoff::issue(&different_request, &origin, &source_signer).is_none());
    assert_eq!(
        handoff.verify(&different_request, &trusted_source, &current),
        Err(HandoffError::InvalidSourceProof)
    );
    let other_signer = SigningKey::from_bytes(&[0x42; 32]);
    let untrusted = CheckpointHandoff::issue(request, &origin, &other_signer).unwrap();
    let tampered = CheckpointHandoff {
        checkpoint: earlier_handoff.checkpoint,
        signature: handoff.signature,
    };
    let mut conflict = current.clone();
    conflict.revoked_senders.pop();
    conflict.signature = signer.sign(&conflict.transcript());
    let mut invalid = current.clone();
    invalid.signature = earlier.signature;

    for (offer, candidate, expected_error) in [
        (&earlier_handoff, &earlier, HandoffError::InvalidSourceProof),
        (&untrusted, &current, HandoffError::InvalidSourceProof),
        (&tampered, &earlier, HandoffError::InvalidSourceProof),
        (&handoff, &earlier, HandoffError::CheckpointMismatch),
        (&handoff, &conflict, HandoffError::CheckpointMismatch),
        (
            &handoff,
            &invalid,
            HandoffError::InvalidCheckpoint(CheckpointError::InvalidSignature),
        ),
    ] {
        assert_eq!(
            receiver.accept(offer, candidate, &mut destination),
            Err(expected_error)
        );
        assert_eq!(destination.recorded(&authority), None);
        assert_eq!(destination.recorded(&other_authority), None);
    }

    assert_eq!(
        receiver.accept(&handoff, &current, &mut destination),
        Ok(true)
    );
    assert_eq!(
        receiver.accept(&handoff, &current, &mut destination),
        Err(HandoffError::NoPendingRequest)
    );
    assert!(receiver.request().is_none());
    drop(destination);
    let destination = CheckpointHistory::open(&destination_path);
    let recorded = destination
        .recorded(&authority)
        .expect("handed-off checkpoint");
    assert_eq!(
        current.verify_against_history(&authority, recorded),
        Ok(recorded)
    );
    assert_eq!(
        conflict.verify_against_history(&authority, recorded),
        Err(CheckpointError::ConflictingCheckpoint)
    );
}
