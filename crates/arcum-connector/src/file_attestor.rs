//! Trusted authority-service library. Do not provision its signer in a
//! connector or in any web-facing handler. The worker only gets its public key.
use crate::read_worker::{AttestedLocalAuthority, LocalAuthority, WorkerError};
use arcum_domain::{ship::ShipContext, typed_read::ReadDispatch};
use arcum_store::ship_authority::runtime_registry::ResolvedRead;
use std::time::SystemTime;

pub trait FileAttestorSigner {
    fn public_key(&self) -> [u8; 32];
    fn sign_authority(&mut self, bytes: &[u8]) -> Result<[u8; 64], WorkerError>;
}

pub struct FileAttestorPins {
    pub dispatcher_key: [u8; 32],
    pub dispatcher_expires_at: u64,
    pub worker_key: [u8; 32],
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
    let (authority, resource, qualified_tool, tool, connection, policy, checked_at) = resolved
        .claimed_file_snapshot(actor, dispatch, lease_signature)
        .map_err(|_| WorkerError::Authority)?
        .into_parts();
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
