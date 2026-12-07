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

struct CheckpointHandoff {
    checkpoint: CheckpointIdentity,
    signature: Signature,
}

#[derive(Debug, PartialEq, Eq)]
enum HandoffError {
    InvalidSourceProof,
    CheckpointMismatch,
    InvalidCheckpoint(CheckpointError),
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

    fn accept(
        &self,
        request: &HandoffRequest,
        trusted_source: &VerifyingKey,
        candidate: &SignedRevocationCheckpoint,
        destination: &mut CheckpointHistory,
    ) -> Result<bool, HandoffError> {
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
        destination
            .remember(&request.authority, candidate)
            .map_err(HandoffError::InvalidCheckpoint)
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
    let earlier_request = HandoffRequest {
        authority,
        challenge: [0x10; 32],
    };
    let request = HandoffRequest {
        authority,
        challenge: [0x11; 32],
    };
    let other_authority =
        synthetic_sender_authority(&format!("{}vote", "zoo ".repeat(23))).verifying_key();
    let different_request = HandoffRequest {
        authority: other_authority,
        challenge: request.challenge,
    };

    let earlier = signed_at(&current, current.sequence - 1, &signer);
    assert_eq!(origin.remember(&authority, &earlier), Ok(true));
    let earlier_handoff =
        CheckpointHandoff::issue(&earlier_request, &origin, &source_signer).unwrap();
    assert_eq!(origin.remember(&authority, &current), Ok(true));
    drop(origin);

    let origin = CheckpointHistory::open(&source_path);
    let handoff = CheckpointHandoff::issue(&request, &origin, &source_signer).unwrap();
    assert!(CheckpointHandoff::issue(&different_request, &origin, &source_signer).is_none());
    let other_signer = SigningKey::from_bytes(&[0x42; 32]);
    let untrusted = CheckpointHandoff::issue(&request, &origin, &other_signer).unwrap();
    let tampered = CheckpointHandoff {
        checkpoint: earlier_handoff.checkpoint,
        signature: handoff.signature,
    };
    let mut conflict = current.clone();
    conflict.revoked_senders.pop();
    conflict.signature = signer.sign(&conflict.transcript());
    let mut invalid = current.clone();
    invalid.signature = earlier.signature;

    for (offer, context, candidate, expected_error) in [
        (
            &earlier_handoff,
            &request,
            &earlier,
            HandoffError::InvalidSourceProof,
        ),
        (
            &untrusted,
            &request,
            &current,
            HandoffError::InvalidSourceProof,
        ),
        (
            &handoff,
            &different_request,
            &current,
            HandoffError::InvalidSourceProof,
        ),
        (
            &tampered,
            &request,
            &earlier,
            HandoffError::InvalidSourceProof,
        ),
        (
            &handoff,
            &request,
            &earlier,
            HandoffError::CheckpointMismatch,
        ),
        (
            &handoff,
            &request,
            &conflict,
            HandoffError::CheckpointMismatch,
        ),
        (
            &handoff,
            &request,
            &invalid,
            HandoffError::InvalidCheckpoint(CheckpointError::InvalidSignature),
        ),
    ] {
        assert_eq!(
            offer.accept(context, &trusted_source, candidate, &mut destination),
            Err(expected_error)
        );
        assert_eq!(destination.recorded(&authority), None);
        assert_eq!(destination.recorded(&other_authority), None);
    }

    assert_eq!(
        handoff.accept(&request, &trusted_source, &current, &mut destination),
        Ok(true)
    );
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
