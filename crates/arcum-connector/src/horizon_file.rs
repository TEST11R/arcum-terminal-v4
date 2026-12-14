//! One authorized Horizon application stream into the existing file worker.
//! The embedding provisions every grant, device pin, authority loader and
//! signing key independently; no network field may replace those inputs.
use crate::read_worker::{self, AuthorityLoader, Device, DeviceSigner, WorkerError};
use arcum_domain::read_wire::{self, Receipt};
use mh_sdk::worker::workflow::application::{
    ApplicationRoute, ApplicationServerSession, ApplicationStreamGrant, MAX_APPLICATION_BYTES,
    MAX_APPLICATION_CHUNK,
};
use std::{
    io::Cursor,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Locally provisioned paths and identity; never deserialize this from a peer.
pub struct FileDevice {
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub public_key: [u8; 32],
    pub journal: PathBuf,
    pub file_root: Option<PathBuf>,
    pub write_root: Option<PathBuf>,
}

#[derive(Debug)]
pub enum HorizonFileError {
    Transport,
    Denied,
    Worker(WorkerError),
}

fn unix_time() -> Result<u64, HorizonFileError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| HorizonFileError::Denied)
}

fn validate_request(
    request: &[u8],
    nonce: Uuid,
    expires: u64,
    start: u64,
    checked: u64,
) -> Result<(), HorizonFileError> {
    let mut input = request;
    let signed = read_wire::receive_dispatch(&mut input).map_err(|_| HorizonFileError::Denied)?;
    if !input.is_empty()
        || checked < start
        || checked >= expires
        || signed.dispatch.lease.nonce != nonce
        || signed.dispatch.lease.expires_at <= checked
        || signed.dispatch.lease.expires_at > expires
    {
        return Err(HorizonFileError::Denied);
    }
    Ok(())
}

/// Serve exactly one locally granted route. The grant nonce and deadline must
/// come from the independently authorized destination, not the peer request.
/// The existing worker rechecks fresh authority, consumes its durable journal
/// and signs the reply. Lost delivery is uncertain and is never retried here.
pub async fn serve_once<L, S>(
    session: &mut ApplicationServerSession,
    device: FileDevice,
    nonce: Uuid,
    expires: u64,
    mut loader: L,
    mut signer: S,
) -> Result<Receipt, HorizonFileError>
where
    L: AuthorityLoader + Send + 'static,
    S: DeviceSigner + Send + 'static,
{
    let start = unix_time()?;
    let lifetime = expires
        .checked_sub(start)
        .filter(|n| *n > 0)
        .ok_or(HorizonFileError::Denied)?
        .min(15);
    if nonce.is_nil() || device.connector.is_nil() {
        return Err(HorizonFileError::Denied);
    }
    let route = ApplicationRoute::new(
        "terminal".into(),
        "file".into(),
        device.connector.simple().to_string(),
        *nonce.as_bytes(),
    )
    .map_err(|_| HorizonFileError::Denied)?;
    let grant = ApplicationStreamGrant::new(
        route,
        MAX_APPLICATION_BYTES,
        MAX_APPLICATION_BYTES,
        Duration::from_secs(lifetime),
    )
    .map_err(|_| HorizonFileError::Denied)?;
    let mut stream = session
        .accept_stream(grant)
        .await
        .map_err(|_| HorizonFileError::Transport)?;
    let mut request = Vec::new();
    let mut chunk = [0u8; MAX_APPLICATION_CHUNK];
    while let Some(n) = stream
        .split()
        .1
        .read(&mut chunk)
        .await
        .map_err(|_| HorizonFileError::Transport)?
    {
        request.extend_from_slice(&chunk[..n]);
    }
    let checked = unix_time()?;
    validate_request(&request, nonce, expires, start, checked)?;
    let (receipt, response) = tokio::task::spawn_blocking(move || {
        let request_len = request.len();
        let d = Device {
            ship: device.ship,
            resource: device.resource,
            connector: device.connector,
            generation: device.generation,
            host_identity: device.host_identity,
            public_key: device.public_key,
            journal: &device.journal,
            file_root: device.file_root.as_deref(),
            write_root: device.write_root.as_deref(),
        };
        let mut wire = Cursor::new(request);
        let receipt = read_worker::serve_one(&mut wire, &d, &mut loader, &mut signer)
            .map_err(HorizonFileError::Worker)?;
        let bytes = wire.into_inner();
        if bytes.len() < request_len || bytes.len() - request_len > MAX_APPLICATION_BYTES {
            return Err(HorizonFileError::Denied);
        }
        Ok((receipt, bytes[request_len..].to_vec()))
    })
    .await
    .map_err(|_| HorizonFileError::Transport)??;
    let completed = unix_time()?;
    if completed < checked || completed >= expires {
        return Err(HorizonFileError::Denied);
    }
    for part in response.chunks(MAX_APPLICATION_CHUNK) {
        stream
            .split()
            .0
            .write(part)
            .await
            .map_err(|_| HorizonFileError::Transport)?;
    }
    stream
        .split()
        .0
        .finish()
        .map_err(|_| HorizonFileError::Transport)?;
    stream
        .complete()
        .await
        .map_err(|_| HorizonFileError::Transport)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::{
        execution_authority::{Actor, Binding, Capability, Lease},
        read_wire::SignedDispatch,
        typed_read::{ReadDispatch, ReadRequest},
    };

    fn request(nonce: Uuid, expires: u64) -> Vec<u8> {
        let id = Uuid::new_v4;
        let operation = ReadRequest::DirectoryList {
            path: None,
            max_entries: 1,
        };
        let lease = Lease {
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
                capability: Capability::FilesRead,
                operation_digest: arcum_domain::execution_authority::operation_digest(
                    &operation.canonical_bytes().unwrap(),
                ),
                job: id(),
            },
            nonce,
            issued_at: 10,
            expires_at: expires,
        };
        let signed = SignedDispatch {
            dispatch: ReadDispatch {
                lease,
                operation,
                request: id(),
                job_revision: 2,
                claimed_at: 10,
            },
            lease_signature: vec![1; 64],
            dispatch_signature: vec![2; 64],
            payload: Vec::new(),
        };
        let mut bytes = Vec::new();
        read_wire::send_dispatch(&mut bytes, &signed).unwrap();
        bytes
    }

    #[test]
    fn route_binding_refuses_untrusted_or_stale_dispatch_before_worker() {
        let nonce = Uuid::new_v4();
        let bytes = request(nonce, 20);
        assert!(validate_request(&bytes, nonce, 20, 10, 11).is_ok());
        assert!(validate_request(&bytes, Uuid::new_v4(), 20, 10, 11).is_err());
        assert!(validate_request(&bytes, nonce, 19, 10, 11).is_err());
        assert!(validate_request(&bytes, nonce, 20, 10, 20).is_err());
        assert!(validate_request(&bytes, nonce, 30, 10, 20).is_err());
        assert!(validate_request(&bytes, nonce, 20, 10, 9).is_err());
        let mut extra = bytes;
        extra.push(0);
        assert!(validate_request(&extra, nonce, 20, 10, 11).is_err());
    }
}
