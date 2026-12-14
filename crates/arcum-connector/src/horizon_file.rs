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
    let mut input = request.as_slice();
    let signed = read_wire::receive_dispatch(&mut input).map_err(|_| HorizonFileError::Denied)?;
    let checked = unix_time()?;
    if !input.is_empty()
        || checked < start
        || signed.dispatch.lease.nonce != nonce
        || signed.dispatch.lease.expires_at > expires
        || checked >= expires
    {
        return Err(HorizonFileError::Denied);
    }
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
