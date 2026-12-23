//! Trusted authority-service library. Do not provision its signer in a
//! connector or in any web-facing handler. The worker only gets its public key.
use crate::read_worker::{AttestedLocalAuthority, LocalAuthority, WorkerError};
use arcum_domain::{
    execution_authority::Capability,
    ship::ShipContext,
    typed_read::{OperationKind, ReadDispatch},
};
use arcum_store::ship_authority::runtime_registry::ResolvedRead;
use std::time::SystemTime;
use uuid::Uuid;

pub trait FileAttestorSigner {
    fn public_key(&self) -> [u8; 32];
    fn sign_authority(&mut self, bytes: &[u8]) -> Result<[u8; 64], WorkerError>;
}

pub struct FileAttestorPins {
    pub dispatcher_key: [u8; 32],
    pub dispatcher_expires_at: u64,
    pub worker_key: [u8; 32],
}

/// Operator-provisioned write attestor scope. Each exact grant/tool pair
/// is provisioned independently; none of these pins come from request bytes.
pub struct FileWriteAttestorPins {
    pub authority: FileAttestorPins,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub grant: Uuid,
    pub tool: Uuid,
    pub operation: OperationKind,
}

impl FileWriteAttestorPins {
    fn permits(&self, dispatch: &ReadDispatch) -> bool {
        let b = &dispatch.lease.binding;
        ![
            self.ship,
            self.resource,
            self.connector,
            self.grant,
            self.tool,
        ]
        .iter()
        .any(Uuid::is_nil)
            && self.generation != 0
            && b.ship == self.ship
            && b.resource == self.resource
            && b.connector == self.connector
            && b.connector_generation == self.generation
            && b.grant == self.grant
            && b.tool == self.tool
            && b.capability == Capability::FilesWrite
            && dispatch.operation.kind() == self.operation
            && matches!(
                self.operation,
                OperationKind::FileCreate
                    | OperationKind::DirectoryCreate
                    | OperationKind::FileMove
                    | OperationKind::FileReplace
                    | OperationKind::FileRemove
            )
    }
}

fn now() -> Result<u64, WorkerError> {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| WorkerError::Clock)
}

/// Verify a provisioned dispatcher and the exact current native claim before
/// signing current-authority evidence. This does not claim, dispatch or replay
/// any operation. The caller must resolve the authenticated member freshly.
pub fn issue_claimed_file_authority(
    resolved: &ResolvedRead,
    actor: &ShipContext,
    dispatch: &ReadDispatch,
    lease_signature: &[u8; 64],
    dispatch_signature: &[u8; 64],
    pins: &FileAttestorPins,
    signer: &mut impl FileAttestorSigner,
) -> Result<AttestedLocalAuthority, WorkerError> {
    issue_file_authority(
        resolved,
        actor,
        dispatch,
        lease_signature,
        dispatch_signature,
        pins,
        AttestationScope::Read,
        signer,
    )
}

/// Write-specific service entry point. The existing read attestor can never
/// authorize a mutation. A separately provisioned write service must pin the
/// current enrolled worker, exact Ship/resource/generation and grant/tool.
pub fn issue_claimed_file_write_authority(
    resolved: &ResolvedRead,
    actor: &ShipContext,
    dispatch: &ReadDispatch,
    lease_signature: &[u8; 64],
    dispatch_signature: &[u8; 64],
    pins: &FileWriteAttestorPins,
    signer: &mut impl FileAttestorSigner,
) -> Result<AttestedLocalAuthority, WorkerError> {
    if !pins.permits(dispatch) {
        return Err(WorkerError::Authority);
    }
    issue_file_authority(
        resolved,
        actor,
        dispatch,
        lease_signature,
        dispatch_signature,
        &pins.authority,
        AttestationScope::Write,
        signer,
    )
}

/// Independent terminal attestor pins. No grant or device is selected by
/// a caller; the exact provisioned scope must match the claimed operation.
pub struct TerminalAttestorPins {
    pub authority: FileAttestorPins,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub grant: Uuid,
    pub tool: Uuid,
}
impl TerminalAttestorPins {
    fn permits(&self, dispatch: &ReadDispatch) -> bool {
        let b = &dispatch.lease.binding;
        ![
            self.ship,
            self.resource,
            self.connector,
            self.grant,
            self.tool,
        ]
        .iter()
        .any(Uuid::is_nil)
            && self.generation != 0
            && b.ship == self.ship
            && b.resource == self.resource
            && b.connector == self.connector
            && b.connector_generation == self.generation
            && b.grant == self.grant
            && b.tool == self.tool
            && b.capability == Capability::TerminalOpen
            && dispatch.operation.kind() == OperationKind::TerminalOpen
    }
}

/// This terminal-only entry point requires the independent signer and a
/// freshly resolved authenticated member on each proof request, including
/// idle revalidation. No file permission or execution dispatch is created.
pub fn issue_claimed_terminal_authority(
    resolved: &ResolvedRead,
    actor: &ShipContext,
    dispatch: &ReadDispatch,
    lease_signature: &[u8; 64],
    dispatch_signature: &[u8; 64],
    pins: &TerminalAttestorPins,
    signer: &mut impl FileAttestorSigner,
) -> Result<AttestedLocalAuthority, WorkerError> {
    if !pins.permits(dispatch) {
        return Err(WorkerError::Authority);
    }
    issue_file_authority(
        resolved,
        actor,
        dispatch,
        lease_signature,
        dispatch_signature,
        &pins.authority,
        AttestationScope::Terminal,
        signer,
    )
}

enum AttestationScope {
    Read,
    Write,
    Terminal,
}

fn issue_file_authority(
    resolved: &ResolvedRead,
    actor: &ShipContext,
    dispatch: &ReadDispatch,
    lease_signature: &[u8; 64],
    dispatch_signature: &[u8; 64],
    pins: &FileAttestorPins,
    scope: AttestationScope,
    signer: &mut impl FileAttestorSigner,
) -> Result<AttestedLocalAuthority, WorkerError> {
    let attestor = signer.public_key();
    let issuer = resolved.lease_issuer_key();
    let keys = [attestor, issuer, pins.dispatcher_key, pins.worker_key];
    if keys.contains(&[0; 32])
        || keys.iter().enumerate().any(|(i, k)| keys[..i].contains(k))
        || now()? >= pins.dispatcher_expires_at
    {
        return Err(WorkerError::Authority);
    }
    arcum_domain::verify_execution_outcome(
        &pins.dispatcher_key,
        &dispatch
            .signing_bytes()
            .map_err(|_| WorkerError::Authority)?,
        dispatch_signature,
    )
    .map_err(|_| WorkerError::Signature)?;
    let snapshot = match scope {
        AttestationScope::Write => {
            resolved.claimed_file_write_snapshot(actor, dispatch, lease_signature, &pins.worker_key)
        }
        AttestationScope::Read => resolved.claimed_file_snapshot(actor, dispatch, lease_signature),
        AttestationScope::Terminal => {
            resolved.claimed_terminal_snapshot(actor, dispatch, lease_signature, &pins.worker_key)
        }
    }
    .map_err(|_| WorkerError::Authority)?;
    let (authority, resource, qualified_tool, tool, connection, policy, checked_at) =
        snapshot.into_parts();
    let expires_at = checked_at
        .saturating_add(5)
        .min(dispatch.lease.expires_at)
        .min(authority.valid_until)
        .min(pins.dispatcher_expires_at);
    let mut proof = AttestedLocalAuthority {
        material: LocalAuthority {
            authority,
            resource,
            qualified_tool,
            tool,
            connection,
            policy,
            dispatch_public_key: pins.dispatcher_key,
            dispatch_key_expires: pins.dispatcher_expires_at,
            checked_at,
        },
        expires_at,
        signature: [0; 64],
    };
    if now()? >= expires_at {
        return Err(WorkerError::Clock);
    }
    let bytes = proof.signing_bytes(dispatch)?;
    proof.signature = signer.sign_authority(&bytes)?;
    arcum_domain::verify_execution_outcome(&attestor, &bytes, &proof.signature)
        .map_err(|_| WorkerError::Signature)?;
    if now()? >= expires_at {
        return Err(WorkerError::Clock);
    }
    Ok(proof)
}

#[cfg(test)]
pub(crate) fn proof_test_dispatch(
    operation: arcum_domain::typed_read::ReadRequest,
) -> ReadDispatch {
    use arcum_domain::execution_authority::{Actor, Binding, Lease};
    let id = Uuid::new_v4;
    let capability = operation.capability();
    ReadDispatch {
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
                connector_generation: 1,
                issuer: id(),
                issuer_generation: 1,
                tool: id(),
                tool_version: 1,
                adapter: id(),
                adapter_version: 1,
                capability,
                operation_digest: [9; 32],
                job: id(),
            },
            nonce: id(),
            issued_at: 100,
            expires_at: 130,
        },
        operation,
        request: id(),
        job_revision: 2,
        claimed_at: 101,
    }
}

#[cfg(test)]
mod write_tests {
    use super::*;
    use arcum_domain::typed_read::ReadRequest;

    #[test]
    fn conditional_remove_dispatch_signature_binds_file_identity() {
        let remove = |identity| ReadRequest::FileRemove {
            path: "docs/a".into(),
            expected_digest: arcum_domain::execution_authority::operation_digest(b"same bytes"),
            expected_identity: identity,
        };
        let mut dispatch = proof_test_dispatch(remove(Some([4; 32])));
        let key = arcum_domain::generate_connector_key();
        let public = key.verifying_key().to_bytes();
        let signature = arcum_domain::sign_connector(&key, &dispatch.signing_bytes().unwrap());
        let verify = |dispatch: &ReadDispatch| {
            arcum_domain::verify_execution_outcome(
                &public,
                &dispatch.signing_bytes().unwrap(),
                &signature,
            )
        };
        assert!(verify(&dispatch).is_ok());
        for identity in [None, Some([5; 32])] {
            dispatch.operation = remove(identity);
            assert!(verify(&dispatch).is_err());
        }
    }

    #[test]
    fn write_attestor_requires_exact_provisioned_binding_and_kind() {
        let d = proof_test_dispatch(ReadRequest::FileCreate {
            path: "fixture".into(),
            length: 0,
            content_digest: arcum_domain::execution_authority::operation_digest(&[]),
        });
        let b = &d.lease.binding;
        let mut pins = FileWriteAttestorPins {
            authority: FileAttestorPins {
                dispatcher_key: [1; 32],
                dispatcher_expires_at: 200,
                worker_key: [2; 32],
            },
            ship: b.ship,
            resource: b.resource,
            connector: b.connector,
            generation: b.connector_generation,
            grant: b.grant,
            tool: b.tool,
            operation: OperationKind::FileCreate,
        };
        assert!(pins.permits(&d));
        let mut wrong = d.clone();
        wrong.lease.binding.grant = Uuid::new_v4();
        assert!(!pins.permits(&wrong));
        wrong = d.clone();
        wrong.lease.binding.connector_generation += 1;
        assert!(!pins.permits(&wrong));
        wrong = d.clone();
        wrong.lease.binding.resource = Uuid::new_v4();
        assert!(!pins.permits(&wrong));
        wrong = d.clone();
        wrong.lease.binding.tool = Uuid::new_v4();
        assert!(!pins.permits(&wrong));
        wrong = d.clone();
        wrong.lease.binding.capability = Capability::FilesRead;
        assert!(!pins.permits(&wrong));
        pins.operation = OperationKind::FileRemove;
        assert!(!pins.permits(&d));
        pins.operation = OperationKind::FileCreate;
        pins.ship = Uuid::nil();
        assert!(!pins.permits(&d));
    }
}
