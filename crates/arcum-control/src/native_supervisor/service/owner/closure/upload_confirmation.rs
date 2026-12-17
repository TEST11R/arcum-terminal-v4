//! Reconcile two separately admitted upload jobs without performing either.
//! This is not authority, job admission, or a write-enabled V2 file backend.
use super::super::super::owner_claim::OwnerClaim;
use super::*;
use arcum_domain::{
    execution_authority::Binding,
    read_wire::ResultState,
    typed_read::{ReadRequest, UploadStep},
};
use uuid::Uuid;

const MAX_OUTCOME_BYTES: usize = 256;
const MAX_FOLLOWUP_SECONDS: u64 = 120;

pub struct UploadConfirmation<'a> {
    route: &'a RoutePin,
    witness: [u8; 32],
}

/// Locally opaque single-use continuation. Publish is still not confirmed.
/// A failed Verify does not retry either filesystem operation.
pub struct ObservedPublish {
    binding: Binding,
    request: Uuid,
    nonce: Uuid,
    destination: UploadIdentity,
    closed_at: u64,
    keys: [[u8; 32]; 4],
}

#[derive(PartialEq, Eq)]
struct UploadIdentity {
    path: String,
    upload: Uuid,
    size: u64,
    digest: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConfirmedUpload {
    pub publish_job: Uuid,
    pub verify_job: Uuid,
    pub upload: Uuid,
    pub size: u64,
    pub content_digest: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishOutcome {
    published: bool,
    size_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyOutcome {
    published: bool,
    verified: bool,
    size_bytes: u64,
}

impl UploadConfirmation<'_> {
    /// These are operator-enrolled pins, not browser or worker input.
    /// Signed production uses a retired scope, never a one-shot fallback.
    pub fn configured(
        route: &RoutePin,
        witness: [u8; 32],
    ) -> Result<UploadConfirmation<'_>, DeliveryError> {
        if !valid_key(
            &witness,
            &[route.observation_key, route.issuer_key, route.dispatch_key],
        ) {
            return Err(DeliveryError::Unconfirmed);
        }
        Ok(UploadConfirmation { route, witness })
    }

    fn keys(&self) -> [[u8; 32]; 4] {
        [
            self.route.observation_key,
            self.route.issuer_key,
            self.route.dispatch_key,
            self.witness,
        ]
    }

    fn check(
        &self,
        claim: &OwnerClaim,
        reply: &SignedReply,
        closure: &ClosureEvidence,
        checked: u64,
    ) -> Result<(), DeliveryError> {
        if reply.output.len() > MAX_OUTCOME_BYTES || reply.receipt.state != ResultState::Succeeded {
            return Err(DeliveryError::Unconfirmed);
        }
        claim.verify(self.route, AuthorityKind::Files, checked)?;
        if !closure.verifies_persistent(
            &self.witness,
            &self.route.observation_key,
            &claim.dispatch,
            reply,
            checked,
        ) {
            return Err(DeliveryError::Unconfirmed);
        }
        Ok(())
    }

    /// Only after the existing authority path has admitted, dispatched and
    /// closed Publish. Match its exact structural success payload and attest
    /// the enrolled worker and independent witness; do not grant execution.
    pub fn observe_publish(
        &self,
        claim: &OwnerClaim,
        reply: &SignedReply,
        closure: &ClosureEvidence,
    ) -> Result<ObservedPublish, DeliveryError> {
        let ReadRequest::FileUpload {
            path,
            upload,
            action:
                UploadStep::Publish {
                    size,
                    content_digest,
                },
        } = &claim.dispatch.operation
        else {
            return Err(DeliveryError::Unconfirmed);
        };
        self.check(claim, reply, closure, now()?)?;
        let status: PublishOutcome =
            serde_json::from_slice(&reply.output).map_err(|_| DeliveryError::Unconfirmed)?;
        if !status.published || status.size_bytes != *size {
            return Err(DeliveryError::Unconfirmed);
        }
        Ok(ObservedPublish {
            binding: claim.dispatch.lease.binding.clone(),
            request: claim.dispatch.request,
            nonce: claim.dispatch.lease.nonce,
            destination: UploadIdentity {
                path: path.clone(),
                upload: *upload,
                size: *size,
                digest: *content_digest,
            },
            closed_at: closure.observed_at,
            keys: self.keys(),
        })
    }

    /// Complete bounded reconciliation only with a separately admitted
    /// Verify job that reopened the durable receipt and rehashed the same
    /// published file on the enrolled worker. The caller must still recheck
    /// current native authority before disclosure. This does no disk I/O.
    pub fn confirm(
        &self,
        published: ObservedPublish,
        claim: &OwnerClaim,
        reply: &SignedReply,
        closure: &ClosureEvidence,
    ) -> Result<ConfirmedUpload, DeliveryError> {
        let ReadRequest::FileUpload {
            path,
            upload,
            action:
                UploadStep::Verify {
                    size,
                    content_digest,
                },
        } = &claim.dispatch.operation
        else {
            return Err(DeliveryError::Unconfirmed);
        };
        let checked = now()?;
        let binding = &claim.dispatch.lease.binding;
        let authority_is_same = {
            // Job and request digest change with the operation. All actual
            // grant, actor, device, generation, issuer and adapter pins remain.
            let mut normalized = binding.clone();
            normalized.job = published.binding.job;
            normalized.operation_digest = published.binding.operation_digest;
            normalized == published.binding
        };
        if self.keys() != published.keys
            || checked.saturating_sub(published.closed_at) > MAX_FOLLOWUP_SECONDS
            || checked < published.closed_at
            || claim.dispatch.claimed_at < published.closed_at
            || claim.dispatch.lease.nonce == published.nonce
            || claim.dispatch.request == published.request
            || binding.job == published.binding.job
            || binding.operation_digest == published.binding.operation_digest
            || !authority_is_same
            || path != &published.destination.path
            || *upload != published.destination.upload
            || *size != published.destination.size
            || *content_digest != published.destination.digest
        {
            return Err(DeliveryError::Unconfirmed);
        }
        self.check(claim, reply, closure, checked)?;
        let status: VerifyOutcome =
            serde_json::from_slice(&reply.output).map_err(|_| DeliveryError::Unconfirmed)?;
        if !status.published || !status.verified || status.size_bytes != *size {
            return Err(DeliveryError::Unconfirmed);
        }
        Ok(ConfirmedUpload {
            publish_job: published.binding.job,
            verify_job: binding.job,
            upload: *upload,
            size: *size,
            content_digest: *content_digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::{inventory::ResourceType, read_wire::Receipt};
    use ed25519_dalek::SigningKey;
    use std::process::Command;

    struct Lab {
        pin: RoutePin,
        issuer: SigningKey,
        dispatcher: SigningKey,
        worker: SigningKey,
        witness: SigningKey,
        publish: ReadDispatch,
        verify: ReadDispatch,
    }

    impl Lab {
        fn new() -> Self {
            let (mut publish, _, worker, witness) = super::super::tests::fixture();
            let issuer = SigningKey::from_bytes(&[9; 32]);
            let dispatcher = SigningKey::from_bytes(&[8; 32]);
            let upload = Uuid::new_v4();
            let digest = operation_digest(b"test");
            let path = "arcum-v2-upload-inert.bin".to_string();
            publish.lease.binding.capability = Capability::FilesWrite;
            publish.operation = ReadRequest::FileUpload {
                path: path.clone(),
                upload,
                action: UploadStep::Publish {
                    size: 4,
                    content_digest: digest,
                },
            };
            let mut verify = publish.clone();
            verify.lease.binding.job = Uuid::new_v4();
            verify.lease.binding.operation_digest = [22; 32];
            verify.lease.nonce = Uuid::new_v4();
            verify.request = Uuid::new_v4();
            verify.operation = ReadRequest::FileUpload {
                path,
                upload,
                action: UploadStep::Verify {
                    size: 4,
                    content_digest: digest,
                },
            };
            let binding = &publish.lease.binding;
            let pin = RoutePin {
                resource: InventoryResource {
                    id: binding.resource,
                    ship_id: binding.ship,
                    resource_type: ResourceType {
                        id: "server".into(),
                        version: 1,
                    },
                    name: "disposable-test".into(),
                    revision: binding.resource_revision,
                },
                connector: binding.connector,
                generation: binding.connector_generation,
                independent_host: [7; 32],
                observation_key: worker.verifying_key().to_bytes(),
                issuer_key: issuer.verifying_key().to_bytes(),
                dispatch_key: dispatcher.verifying_key().to_bytes(),
                channel: UnixPeerRoute::new(
                    "/unused-upload-test".into(),
                    1000,
                    Duration::from_secs(1),
                )
                .unwrap(),
            };
            Self {
                pin,
                issuer,
                dispatcher,
                worker,
                witness,
                publish,
                verify,
            }
        }

        fn configured(&self) -> UploadConfirmation<'_> {
            UploadConfirmation::configured(&self.pin, self.witness.verifying_key().to_bytes())
                .unwrap()
        }

        fn closed_fixture(
            &self,
            d: ReadDispatch,
            output: &[u8],
        ) -> (OwnerClaim, SignedReply, ClosureEvidence) {
            // Signed inert protocol statements, not a worker or SSDB fixture.
            let claim = OwnerClaim {
                lease_signature: arcum_domain::sign_connector(
                    &self.issuer,
                    &d.lease.signing_bytes(),
                )
                .to_vec(),
                dispatch_signature: arcum_domain::sign_connector(
                    &self.dispatcher,
                    &d.signing_bytes().unwrap(),
                )
                .to_vec(),
                dispatch: d,
            };
            let receipt = Receipt::new(
                &claim.dispatch,
                ResultState::Succeeded,
                output,
                now().unwrap(),
            )
            .unwrap();
            let reply = SignedReply {
                receipt_signature: arcum_domain::sign_connector(
                    &self.worker,
                    &receipt.signing_bytes(),
                )
                .to_vec(),
                outcome_signature: arcum_domain::sign_connector(
                    &self.worker,
                    &receipt.outcome_signing_bytes(),
                )
                .to_vec(),
                receipt,
                output: output.to_vec(),
            };
            // Synthetic retired-cgroup envelope exercises cryptography only.
            // The cloud cannot instantiate the real destination scope.
            let observed_at = now().unwrap();
            let mechanism = ClosureMechanism::RetiredCgroup;
            let proof = ClosureEvidence {
                observed_at,
                mechanism,
                signature: arcum_domain::sign_connector(
                    &self.witness,
                    &message(&claim.dispatch, &reply, observed_at, mechanism).unwrap(),
                )
                .to_vec(),
            };
            (claim, reply, proof)
        }

        fn observe(&self) -> ObservedPublish {
            let (claim, reply, proof) = self.closed_fixture(
                self.publish.clone(),
                br#"{"published":true,"size_bytes":4}"#,
            );
            self.configured()
                .observe_publish(&claim, &reply, &proof)
                .unwrap()
        }
    }

    #[test]
    fn separate_verify_requires_exact_current_publication() {
        let lab = Lab::new();
        let published = lab.observe();
        let (claim, reply, proof) = lab.closed_fixture(
            lab.verify.clone(),
            br#"{"published":true,"verified":true,"size_bytes":4}"#,
        );
        let result = lab
            .configured()
            .confirm(published, &claim, &reply, &proof)
            .unwrap();
        assert_eq!(result.publish_job, lab.publish.lease.binding.job);
        assert_eq!(result.verify_job, lab.verify.lease.binding.job);
        assert_eq!(result.size, 4);
        assert_eq!(result.content_digest, operation_digest(b"test"));
    }

    #[test]
    fn rejects_wrong_target_grant_digest_and_job_even_with_valid_signatures() {
        let lab = Lab::new();
        for mismatch in [
            "path", "grant", "digest", "upload", "job", "nonce", "request",
        ] {
            let published = lab.observe();
            let mut changed = lab.verify.clone();
            let ReadRequest::FileUpload {
                path,
                upload,
                action: UploadStep::Verify { content_digest, .. },
            } = &mut changed.operation
            else {
                panic!()
            };
            match mismatch {
                "grant" => changed.lease.binding.grant = Uuid::new_v4(),
                "path" => *path = "different-disposable.bin".into(),
                "digest" => *content_digest = operation_digest(b"different"),
                "upload" => *upload = Uuid::new_v4(),
                "job" => changed.lease.binding.job = lab.publish.lease.binding.job,
                "nonce" => changed.lease.nonce = lab.publish.lease.nonce,
                "request" => changed.request = lab.publish.request,
                _ => unreachable!(),
            }
            let (claim, reply, proof) = lab.closed_fixture(
                changed,
                br#"{"published":true,"verified":true,"size_bytes":4}"#,
            );
            assert!(
                lab.configured()
                    .confirm(published, &claim, &reply, &proof)
                    .is_err(),
                "{mismatch}"
            );
        }
    }

    #[test]
    fn refuses_bare_worker_result_stale_outcome_unpinned_mechanism_or_unrelated_mutation() {
        let lab = Lab::new();
        let (publish_claim, publish_reply, publish_closure) =
            lab.closed_fixture(lab.publish.clone(), br#"{"published":true,"size_bytes":4}"#);
        let (claim, reply, closure) = lab.closed_fixture(
            lab.verify.clone(),
            br#"{"published":true,"verified":true,"size_bytes":4}"#,
        );
        let cfg = lab.configured();
        assert!(cfg
            .confirm(lab.observe(), &claim, &reply, &publish_closure)
            .is_err());
        let mut published = lab.observe();
        published.closed_at -= MAX_FOLLOWUP_SECONDS + 1;
        assert!(cfg.confirm(published, &claim, &reply, &closure).is_err());
        let child = Command::new("/bin/true").spawn().unwrap();
        let mut hand =
            LocalWorkerClosure::new(child, &publish_claim.dispatch, Duration::from_secs(1))
                .unwrap();
        let legacy = ClosureEvidence::observe_child(
            &mut hand,
            &lab.witness,
            &lab.pin.observation_key,
            &publish_claim.dispatch,
            &publish_reply,
        )
        .unwrap();
        assert_eq!(legacy.mechanism(), ClosureMechanism::ChildExit);
        assert!(cfg
            .observe_publish(&publish_claim, &publish_reply, &legacy)
            .is_err());
        let mut remove = lab.publish.clone();
        remove.operation = ReadRequest::FileRemovePinned {
            path: "arcum-v2-upload-inert.bin".into(),
            expected_digest: [1; 32],
            expected_identity: [2; 32],
        };
        let (claim, reply, proof) = lab.closed_fixture(remove, br#"{"removed":true}"#);
        assert!(cfg.observe_publish(&claim, &reply, &proof).is_err());
    }

    #[test]
    fn rejects_malformed_verify_result_even_when_both_signers_are_valid() {
        let lab = Lab::new();
        for output in [
            &br#"{"published":true,"size_bytes":4}"#[..],
            &br#"{"published":true,"verified":false,"size_bytes":4}"#[..],
            &br#"{"published":true,"verified":true,"size_bytes":5}"#[..],
            &br#"{"published":false,"published":true,"verified":true,"size_bytes":4}"#[..],
        ] {
            let (claim, reply, proof) = lab.closed_fixture(lab.verify.clone(), output);
            assert!(lab
                .configured()
                .confirm(lab.observe(), &claim, &reply, &proof)
                .is_err());
        }
    }
}
