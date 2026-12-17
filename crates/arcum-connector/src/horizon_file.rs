//! One authorized Horizon application stream into the existing file worker.
//! The embedding provisions every grant, device pin, authority loader and
//! signing key independently; no network field may replace those inputs.
use crate::read_worker::{self, AuthorityLoader, Device, DeviceSigner, WorkerError};
use arcum_domain::read_wire::{self, Receipt};
use mh_sdk::worker::workflow::application::{
    ApplicationRoute, ApplicationServer, ApplicationServerSession, ApplicationStreamGrant,
    KeyProvider, MAX_APPLICATION_BYTES, MAX_APPLICATION_CHUNK,
};
use std::{
    io::Cursor,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Locally provisioned paths and identity; never deserialize this from a peer.
#[derive(Clone)]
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
    loader: L,
    signer: S,
) -> Result<Receipt, HorizonFileError>
where
    L: AuthorityLoader + Send + 'static,
    S: DeviceSigner + Send + 'static,
{
    serve_with(session, device, nonce, expires, loader, signer, local).await
}

type Execute<L,S> = fn(FileDevice, Vec<u8>, L, S) -> Result<(Receipt, Vec<u8>), HorizonFileError>;

pub(crate) fn local<L: AuthorityLoader, S: DeviceSigner>(
    device: FileDevice, request: Vec<u8>, mut loader: L, mut signer: S,
) -> Result<(Receipt, Vec<u8>), HorizonFileError> {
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
}

async fn serve_with<L: Send + 'static, S: Send + 'static>(
    session: &mut ApplicationServerSession, device: FileDevice,
    nonce: Uuid, expires: u64, loader: L, signer: S, execute: Execute<L,S>,
) -> Result<Receipt, HorizonFileError> {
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
        execute(device, request, loader, signer)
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

/// One exact work item from the independent local authority owner. The
/// receiver is private in-process provisioning, never a remote grant API.
/// Each authority loader and signer is used once and then dropped.
pub struct GrantedFileWork<L, S> {
    pub nonce: Uuid,
    pub expires: u64,
    pub loader: L,
    pub signer: S,
    pub outcome: tokio::sync::oneshot::Sender<Result<Receipt, HorizonFileError>>,
}

/// Bounded queue for an embedding's independent authority service. A full
/// queue must be handled by that owner; it does not authorize a second route.
pub const MAX_PENDING_FILE_GRANTS: usize = 8;
const MAX_FILE_SESSION_OPERATIONS: usize = 64;
const FILE_IDLE: Duration = Duration::from_secs(10);

pub fn grant_queue<L, S>() -> (
    tokio::sync::mpsc::Sender<GrantedFileWork<L, S>>,
    tokio::sync::mpsc::Receiver<GrantedFileWork<L, S>>,
) {
    tokio::sync::mpsc::channel(MAX_PENDING_FILE_GRANTS)
}

enum SessionEnd {
    Rotate,
    Stopped,
    AuthorityClosed,
}

/// Drive a persistent, independently configured ANP application listener.
/// Only the authority owner supplies a grant and its exact expiry, loader
/// and signer. Requests cannot choose a grant, device, key or file root.
/// A shutdown request stops admission of new work; it never drops an
/// in-flight blocking worker future. A refused or uncertain exchange ends
/// the service and is reported to its owner. No nonce is retried here.
pub async fn serve_until_stopped<P, L, S>(
    server: &ApplicationServer<P>,
    device: FileDevice,
    grants: tokio::sync::mpsc::Receiver<GrantedFileWork<L, S>>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<u64, HorizonFileError>
where
    P: KeyProvider + Send + Sync + 'static,
    L: AuthorityLoader + Send + 'static,
    S: DeviceSigner + Send + 'static,
{
    serve_configured(server, device, grants, stop, local).await
}

pub(crate) async fn serve_configured<P, L, S>(
    server: &ApplicationServer<P>, device: FileDevice,
    mut grants: tokio::sync::mpsc::Receiver<GrantedFileWork<L, S>>,
    mut stop: tokio::sync::watch::Receiver<bool>, execute: Execute<L,S>,
) -> Result<u64, HorizonFileError>
where
    P: KeyProvider + Send + Sync + 'static,
    L: Send + 'static,
    S: Send + 'static,
{
    if device.ship.is_nil()
        || device.resource.is_nil()
        || device.connector.is_nil()
        || device.generation == 0
        || device.host_identity == [0; 32]
        || device.public_key == [0; 32]
        || !device.journal.is_absolute()
        || device.file_root.as_ref().is_some_and(|p| !p.is_absolute())
        || device.write_root.as_ref().is_some_and(|p| !p.is_absolute())
        || (device.file_root.is_none() && device.write_root.is_none())
        || grants.max_capacity() > MAX_PENDING_FILE_GRANTS
    {
        return Err(HorizonFileError::Denied);
    }
    let mut completed = 0u64;
    loop {
        if *stop.borrow() || stop.has_changed().is_err() || grants.is_closed() && grants.is_empty() {
            return Ok(completed);
        }
        let mut session = tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() || stop.has_changed().is_err() {
                    return Ok(completed);
                }
                continue;
            }
            accepted = server.accept() => accepted.map_err(|_| HorizonFileError::Transport)?,
        };
        let result = serve_granted_session(
            &mut session, &device, &mut grants, &mut stop, &mut completed, execute,
        ).await;
        // Close only after the current serve_once future has returned. The
        // receiver is dropped on any failure, so queued work is not replayed.
        session.close();
        match result? {
            SessionEnd::Rotate => {}
            SessionEnd::Stopped | SessionEnd::AuthorityClosed => return Ok(completed),
        }
    }
}

async fn serve_granted_session<L, S>(
    session: &mut ApplicationServerSession,
    device: &FileDevice,
    grants: &mut tokio::sync::mpsc::Receiver<GrantedFileWork<L, S>>,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    completed: &mut u64, execute: Execute<L,S>,
) -> Result<SessionEnd, HorizonFileError>
where
    L: Send + 'static,
    S: Send + 'static,
{
    for _ in 0..MAX_FILE_SESSION_OPERATIONS {
        if *stop.borrow() || stop.has_changed().is_err() {
            return Ok(SessionEnd::Stopped);
        }
        let next = tokio::select! {
            biased;
            _ = stop.changed() => return Ok(SessionEnd::Stopped),
            work = tokio::time::timeout(FILE_IDLE, grants.recv()) => work,
        };
        let work = match next {
            Err(_) => return Ok(SessionEnd::Rotate),
            Ok(None) => return Ok(SessionEnd::AuthorityClosed),
            Ok(Some(work)) => work,
        };
        // A revoked local submission is not started. No retry or response
        // can transfer this work to a different nonce.
        if *stop.borrow() || stop.has_changed().is_err() {
            return Ok(SessionEnd::Stopped);
        }
        if work.outcome.is_closed() {
            return Err(HorizonFileError::Denied);
        }
        let result = serve_with(
            session, device.clone(), work.nonce, work.expires, work.loader, work.signer, execute,
        ).await;
        let success = result.is_ok();
        // A lost result receiver is uncertain to the authority owner; never
        // move on and allow it to infer that the operation was not executed.
        if work.outcome.send(result).is_err() || !success {
            return Err(HorizonFileError::Transport);
        }
        *completed = completed.checked_add(1).ok_or(HorizonFileError::Denied)?;
    }
    Ok(SessionEnd::Rotate)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use arcum_domain::{
        execution_authority::{Actor, Binding, Capability, Lease},
        read_wire::SignedDispatch,
        typed_read::{ReadDispatch, ReadRequest},
    };

    pub(crate) fn request(nonce: Uuid, expires: u64) -> Vec<u8> {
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
    fn local_grant_queue_is_bounded() {
        let (sender, receiver) = grant_queue::<(), ()>();
        assert_eq!(sender.max_capacity(), MAX_PENDING_FILE_GRANTS);
        assert_eq!(receiver.max_capacity(), MAX_PENDING_FILE_GRANTS);
        assert!(receiver.is_empty());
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
