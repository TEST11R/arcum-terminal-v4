//! Signed closure for a separately held operation scope, not a worker receipt.
//! This transport object does not authorize an operation or launch a process.
use super::*;
#[cfg(target_os = "linux")]
pub mod scope;
#[cfg(target_os = "linux")]
pub mod session;
#[cfg(target_os = "linux")]
pub mod launcher;
use crate::native_delivery::LocalWorkerClosure;
use arcum_domain::{execution_authority::operation_digest, read_wire::Receipt};

#[cfg(feature = "closure-custody-review")]
#[allow(dead_code)] // pure review building block; deliberately no live adapter
mod custody;

const MAX_AGE_SECONDS: u64 = 5;
const DOMAIN: &[u8] = b"arcum-v4/independent-file-closure/v1\0";
const RETIRED_SCOPE_DOMAIN: &[u8] = b"arcum-v4/independent-file-closure/retired-scope/v1\0";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClosureMechanism {
    #[default]
    ChildExit,
    RetiredCgroup,
}

impl ClosureMechanism {
    fn is_child_exit(&self) -> bool {
        *self == Self::ChildExit
    }
}

/// Carried on the existing private evidence protocol. Its key is independent
/// of the enrolled device, lease issuer, dispatcher and Bridge. The signature
/// authenticates an actual separate scope observation, not a status field
/// populated by the destination worker.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosureEvidence {
    #[serde(default, skip_serializing_if = "ClosureMechanism::is_child_exit")]
    mechanism: ClosureMechanism,
    observed_at: u64,
    signature: Vec<u8>,
}

fn message(
    dispatch: &ReadDispatch,
    reply: &SignedReply,
    observed_at: u64,
    mechanism: ClosureMechanism,
) -> Result<Vec<u8>, DeliveryError> {
    message_from_receipt(
        dispatch,
        &reply.receipt,
        &reply.receipt_signature,
        &reply.outcome_signature,
        observed_at,
        mechanism,
    )
}

fn message_from_receipt(
    dispatch: &ReadDispatch,
    receipt: &Receipt,
    receipt_signature: &[u8],
    outcome_signature: &[u8],
    observed_at: u64,
    mechanism: ClosureMechanism,
) -> Result<Vec<u8>, DeliveryError> {
    let bytes = dispatch
        .signing_bytes()
        .map_err(|_| DeliveryError::Unconfirmed)?;
    let mut evidence = match mechanism {
        ClosureMechanism::ChildExit => DOMAIN,
        ClosureMechanism::RetiredCgroup => RETIRED_SCOPE_DOMAIN,
    }
    .to_vec();
    evidence.extend_from_slice(&operation_digest(&bytes));
    evidence.extend_from_slice(&operation_digest(&receipt.signing_bytes()));
    evidence.extend_from_slice(&operation_digest(receipt_signature));
    evidence.extend_from_slice(&operation_digest(outcome_signature));
    evidence.extend_from_slice(&observed_at.to_be_bytes());
    Ok(evidence)
}

pub(super) fn valid_key(key: &[u8; 32], other: &[[u8; 32]]) -> bool {
    *key != [0; 32]
        && !other.contains(key)
        && ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| !key.is_weak())
}

impl ClosureEvidence {
    /// Check only after verifying the signature. A signed ChildExit proof
    /// remains legal for its one-shot policy but is not a retired cgroup.
    pub fn mechanism(&self) -> ClosureMechanism {
        self.mechanism
    }

    /// Producer primitive for a trusted independent observer which owns the
    /// exact dedicated one-shot child. The existing LocalWorkerClosure checks
    /// the binding and waits for actual exit with a bounded OS wait. Neither
    /// a persistent daemon's receipt nor a peer-supplied PID can stand in for
    /// this process handle. The caller retains custody after an uncertain wait.
    pub fn observe_child(
        observer: &mut LocalWorkerClosure,
        signer: &ed25519_dalek::SigningKey,
        worker_key: &[u8; 32],
        dispatch: &ReadDispatch,
        reply: &SignedReply,
    ) -> Result<Self, DeliveryError> {
        let checked = now()?;
        if !valid_key(&signer.verifying_key().to_bytes(), &[*worker_key])
            || checked >= dispatch.lease.expires_at
            || reply.verify(dispatch, worker_key, checked).is_err()
            || !observer.independently_closed(dispatch, reply)
        {
            return Err(DeliveryError::Unconfirmed);
        }
        let observed_at = now()?;
        if observed_at < reply.receipt.observed_at || observed_at >= dispatch.lease.expires_at {
            return Err(DeliveryError::Unconfirmed);
        }
        let mechanism = ClosureMechanism::ChildExit;
        let frame = message(dispatch, reply, observed_at, mechanism)?;
        Ok(Self {
            mechanism,
            observed_at,
            signature: arcum_domain::sign_connector(signer, &frame).to_vec(),
        })
    }

    /// The owner verifies before admitting an independent closure. The
    /// worker bytes and its two signatures must also be canonical and current;
    /// a signed observer statement is not a substitute for device enrollment.
    pub(super) fn verifies_persistent(
        &self,
        key: &[u8; 32],
        worker: &[u8; 32],
        dispatch: &ReadDispatch,
        reply: &SignedReply,
        checked: u64,
    ) -> bool {
        self.mechanism == ClosureMechanism::RetiredCgroup
            && self.verifies(key, worker, dispatch, reply, checked)
    }

    fn verifies(
        &self,
        observer_key: &[u8; 32],
        worker_key: &[u8; 32],
        dispatch: &ReadDispatch,
        reply: &SignedReply,
        checked: u64,
    ) -> bool {
        if !valid_key(observer_key, &[*worker_key])
            || self.observed_at < reply.receipt.observed_at
            || self.observed_at > checked
            || checked.saturating_sub(self.observed_at) > MAX_AGE_SECONDS
            || checked >= dispatch.lease.expires_at
            || reply.verify(dispatch, worker_key, checked).is_err()
        {
            return false;
        }
        let (Ok(bytes), Ok(signature)) = (
            message(dispatch, reply, self.observed_at, self.mechanism),
            <&[u8; 64]>::try_from(self.signature.as_slice()),
        ) else {
            return false;
        };
        arcum_domain::verify_execution_outcome(observer_key, &bytes, signature).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::{
        execution_authority::{Actor, Binding, Capability, Lease},
        read_wire::{Receipt, ResultState},
    };
    use ed25519_dalek::SigningKey;
    use std::process::Command;
    use uuid::Uuid;

    pub(super) fn fixture() -> (ReadDispatch, SignedReply, SigningKey, SigningKey) {
        let id = Uuid::new_v4;
        let time = now().unwrap();
        let worker = SigningKey::from_bytes(&[42; 32]);
        let observer = SigningKey::from_bytes(&[61; 32]);
        let dispatch = ReadDispatch {
            lease: Lease {
                binding: Binding {
                    ship: id(),
                    actor_kind: Actor::Member,
                    actor: id(),
                    membership_or_delegation: id(),
                    authority_revision: 1,
                    grant: id(),
                    grant_revision: 1,
                    policy_revision: 1,
                    resource: id(),
                    resource_revision: 1,
                    connector: id(),
                    connector_generation: 3,
                    issuer: id(),
                    issuer_generation: 1,
                    tool: id(),
                    tool_version: 1,
                    adapter: id(),
                    adapter_version: 1,
                    capability: Capability::FilesRead,
                    operation_digest: [20; 32],
                    job: id(),
                },
                nonce: id(),
                issued_at: time,
                expires_at: time + 30,
            },
            operation: ReadRequest::FileRead {
                path: "arcum-v2-pilot.bin".into(),
                expected_identity: Some([9; 32]),
                offset: 0,
                length: 4,
            },
            request: id(),
            job_revision: 2,
            claimed_at: time,
        };
        let output = b"test".to_vec();
        let receipt = Receipt::new(&dispatch, ResultState::Succeeded, &output, time).unwrap();
        let reply = SignedReply {
            receipt_signature: arcum_domain::sign_connector(&worker, &receipt.signing_bytes())
                .to_vec(),
            outcome_signature: arcum_domain::sign_connector(
                &worker,
                &receipt.outcome_signing_bytes(),
            )
            .to_vec(),
            receipt,
            output,
        };
        (dispatch, reply, worker, observer)
    }

    #[test]
    fn real_child_exit_produces_separately_signed_exact_single_use_evidence() {
        let (dispatch, reply, worker, observer) = fixture();
        let worker_key = worker.verifying_key().to_bytes();
        let observer_key = observer.verifying_key().to_bytes();
        let child = Command::new("/bin/true").spawn().unwrap();
        let mut handle = LocalWorkerClosure::new(child, &dispatch, Duration::from_secs(1)).unwrap();
        let proof =
            ClosureEvidence::observe_child(&mut handle, &observer, &worker_key, &dispatch, &reply)
                .unwrap();
        let wire = serde_json::to_vec(&OwnerReply::Closure(proof)).unwrap();
        let OwnerReply::Closure(proof) = serde_json::from_slice(&wire).unwrap() else {
            panic!()
        };
        let checked = now().unwrap();
        assert_eq!(proof.mechanism(), ClosureMechanism::ChildExit);
        assert!(!proof.verifies_persistent(&observer_key, &worker_key, &dispatch, &reply, checked));
        let mut mislabeled = proof.clone();
        mislabeled.mechanism = ClosureMechanism::RetiredCgroup;
        assert!(!mislabeled.verifies(&observer_key, &worker_key, &dispatch, &reply, checked));
        assert!(proof.verifies(&observer_key, &worker_key, &dispatch, &reply, checked));
        assert!(!proof.verifies(
            &observer_key,
            &worker_key,
            &dispatch,
            &reply,
            proof.observed_at + MAX_AGE_SECONDS + 1
        ));
        assert!(!proof.verifies(
            &observer_key,
            &worker_key,
            &dispatch,
            &reply,
            proof.observed_at - 1
        ));
        let mut next = dispatch.clone();
        next.lease.nonce = Uuid::new_v4();
        assert!(!proof.verifies(&observer_key, &worker_key, &next, &reply, checked));
        let mut tampered = reply.clone();
        tampered.output[0] ^= 1;
        assert!(!proof.verifies(&observer_key, &worker_key, &dispatch, &tampered, checked));
        assert!(!proof.verifies(&worker_key, &worker_key, &dispatch, &reply, checked));
        assert!(ClosureEvidence::observe_child(
            &mut handle,
            &observer,
            &worker_key,
            &dispatch,
            &reply
        )
        .is_err());
    }

    #[test]
    fn valid_worker_receipt_cannot_close_a_running_or_failed_child() {
        let (dispatch, reply, worker, observer) = fixture();
        let worker_key = worker.verifying_key().to_bytes();
        assert!(reply.verify(&dispatch, &worker_key, now().unwrap()).is_ok());
        let child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let mut handle =
            LocalWorkerClosure::new(child, &dispatch, Duration::from_millis(25)).unwrap();
        assert!(ClosureEvidence::observe_child(
            &mut handle,
            &observer,
            &worker_key,
            &dispatch,
            &reply
        )
        .is_err());
        let mut child = handle.into_child();
        let _ = child.kill();
        child.wait().unwrap();

        let child = Command::new("/bin/false").spawn().unwrap();
        let mut handle = LocalWorkerClosure::new(child, &dispatch, Duration::from_secs(1)).unwrap();
        assert!(ClosureEvidence::observe_child(
            &mut handle,
            &observer,
            &worker_key,
            &dispatch,
            &reply
        )
        .is_err());
    }
}
