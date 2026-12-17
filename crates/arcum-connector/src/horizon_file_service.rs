//! Persistent destination executable for the existing Horizon file carrier.
//! The private control socket accepts one exact nonce from a locally pinned
//! authority owner. It is not an authorization API: each operation still
//! requires a fresh independently signed native-claim proof from the existing
//! file attestor protocol. The enrolled worker key never leaves this process.
use crate::{
    file_authority_channel::{FileAttestorPeer, OneShotProofChannel, OneShotWriteProofChannel},
    horizon_file::{self, FileDevice, GrantedFileWork},
    read_worker::{AttestedAuthorityLoader, AuthorityLoader, DeviceSigner, LocalAuthority, WorkerError},
};
use arcum_domain::{
    enrollment::ClaimReceipt, execution_authority::Capability,
    read_wire::Receipt, typed_read::ReadDispatch,
};
use ed25519_dalek::SigningKey;
use mh_sdk::worker::workflow::application::configured_application_server;
use serde::Deserialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot, watch},
};
use uuid::Uuid;

pub use arcum_domain::destination_grant::{GrantBinding, GrantReply, GrantRequest};
use arcum_domain::destination_grant::MAX_CONTROL;
const CONTROL_IO: Duration = Duration::from_secs(5);

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "destination provisioning refused")
}
fn uid() -> u32 { unsafe { libc::geteuid() } }
fn now() -> io::Result<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs()).map_err(|_| refused())
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    origin: String,
    ship: Uuid,
    resource: Uuid,
    receipt: ClaimReceipt,
    expires_at: Option<u64>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    socket: PathBuf,
    uid: u32,
    pid: u32,
}
impl Peer {
    fn valid(&self) -> io::Result<()> {
        if self.uid == 0 || self.uid == u32::MAX || self.pid == 0
            || i32::try_from(self.pid).is_err() || !self.socket.is_absolute()
        {
            return Err(refused());
        }
        Ok(())
    }
    fn matches(&self, stream: &UnixStream) -> bool {
        stream.peer_cred().is_ok_and(|p|
            p.uid() == self.uid && p.pid().and_then(|pid| u32::try_from(pid).ok()) == Some(self.pid))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    enrollment_directory: PathBuf,
    journal: PathBuf,
    file_root: Option<PathBuf>,
    write_root: Option<PathBuf>,
    host_identity: [u8; 32],
    local: SocketAddr,
    peer: SocketAddr,
    identity_directory: PathBuf,
    passphrase_file: PathBuf,
    local_pin_hex: String,
    peer_pin_hex: String,
    grant_socket: PathBuf,
    authority_uid: u32,
    authority_pid: u32,
    scoped_observer: Option<Peer>,
    attestor: Peer,
    attestor_key: [u8; 32],
}

fn canonical_directory(path: &Path, owners: &[u32]) -> io::Result<()> {
    if !path.is_absolute() || path.canonicalize()? != path { return Err(refused()); }
    for p in path.ancestors() {
        let m = fs::symlink_metadata(p)?;
        if !m.is_dir() || m.mode() & 0o022 != 0 || !owners.contains(&m.uid()) {
            return Err(refused());
        }
    }
    Ok(())
}
fn private_directory(path: &Path) -> io::Result<()> {
    canonical_directory(path, &[0, uid()])?;
    let m = fs::metadata(path)?;
    if m.uid() != uid() || m.mode() & 0o077 != 0 { return Err(refused()); }
    Ok(())
}
fn open_private(path: &Path, max: usize) -> io::Result<File> {
    canonical_directory(path.parent().ok_or_else(refused)?, &[0, uid()])?;
    if !path.is_absolute() || path.canonicalize()? != path { return Err(refused()); }
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o077 != 0
        || m.nlink() != 1 || m.len() > max as u64 {
        return Err(refused());
    }
    Ok(file)
}
fn private_bytes(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    open_private(path, max)?.take(max as u64 + 1).read_to_end(&mut result)?;
    if result.len() > max { return Err(refused()); }
    Ok(result)
}
fn enrollment(dir: &Path) -> io::Result<Enrollment> {
    private_directory(dir)?;
    let value: Enrollment = serde_json::from_slice(&private_bytes(&dir.join("enrolled.json"), 4096)?)
        .map_err(|_| refused())?;
    let checked = now()?;
    if value.ship.is_nil() || value.resource.is_nil() || value.receipt.connector.is_nil()
        || value.receipt.generation_id.is_nil() || value.receipt.generation == 0
        || value.receipt.public_key == [0; 32] || !value.receipt.ceiling.valid()
        || value.expires_at.is_none_or(|e| checked >= e)
    {
        return Err(refused());
    }
    Ok(value)
}
fn endpoint_pin(value: &str) -> io::Result<[u8; 48]> {
    if value.len() != 96 { return Err(refused()); }
    let bytes: [u8; 48] = hex::decode(value).map_err(|_| refused())?
        .try_into().map_err(|_| refused())?;
    if bytes == [0; 48] { return Err(refused()); }
    Ok(bytes)
}
fn overlaps(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}
fn capability_allowed(e: &Enrollment, capability: Capability, device: &FileDevice) -> bool {
    e.receipt.ceiling.capabilities.contains(&capability) && match capability {
        Capability::FilesRead => device.file_root.is_some(),
        Capability::FilesWrite => !e.receipt.ceiling.read_only && device.write_root.is_some(),
        _ => false,
    }
}
fn grant_expiry_valid(enrollment_expires: Option<u64>, checked: u64, expires: u64) -> bool {
    expires > checked
        && expires <= checked.saturating_add(30)
        && enrollment_expires.is_none_or(|limit| expires <= limit)
}

struct Key(Arc<SigningKey>);
impl DeviceSigner for Key {
    fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(arcum_domain::sign_connector(self.0.as_ref(), bytes))
    }
}

/// Only the configured independent proof endpoint can supply live authority.
/// The grant request is a scheduling envelope, not a signed permission.
struct Loader {
    dir: PathBuf,
    enrolled: Enrollment,
    capability: Capability,
    exact: Option<GrantBinding>,
    attestor: Peer,
    attestor_key: [u8; 32],
    handle: tokio::runtime::Handle,
}
impl AuthorityLoader for Loader {
    fn load(&mut self, dispatch: &ReadDispatch, lease: &[u8; 64], signed: &[u8; 64])
        -> Result<LocalAuthority, WorkerError>
    {
        let current = enrollment(&self.dir).map_err(|_| WorkerError::Authority)?;
        if current != self.enrolled || dispatch.lease.binding.capability != self.capability
            || self.exact.as_ref().is_some_and(|binding| !binding.matches(dispatch)) {
            return Err(WorkerError::Authority);
        }
        let path = &self.attestor.socket;
        canonical_directory(path.parent().ok_or(WorkerError::Authority)?,
            &[0, uid(), self.attestor.uid]).map_err(|_| WorkerError::Authority)?;
        let info = fs::symlink_metadata(path).map_err(|_| WorkerError::Authority)?;
        if !info.file_type().is_socket() || info.uid() != self.attestor.uid || info.mode() & 0o007 != 0 {
            return Err(WorkerError::Authority);
        }
        // read_worker invokes this loader in its existing blocking task.
        // Bound the local connect before handing it to the existing proof wire.
        let stream = self.handle.block_on(async {
            tokio::time::timeout(CONTROL_IO, UnixStream::connect(path)).await
                .map_err(|_| WorkerError::Wire)?.map_err(|_| WorkerError::Wire)
        })?;
        if !self.attestor.matches(&stream) { return Err(WorkerError::Authority); }
        let stream = stream.into_std().map_err(|_| WorkerError::Wire)?;
        let expected = FileAttestorPeer::new(self.attestor.uid, self.attestor.pid)?;
        let device_key = current.receipt.public_key;
        let result = match self.capability {
            Capability::FilesRead => AttestedAuthorityLoader::new(
                OneShotProofChannel::from_unix_peer(stream, &expected, CONTROL_IO)?,
                self.attestor_key, device_key,
            )?.load(dispatch, lease, signed),
            Capability::FilesWrite => AttestedAuthorityLoader::new(
                OneShotWriteProofChannel::from_unix_peer(stream, &expected, CONTROL_IO)?,
                self.attestor_key, device_key,
            )?.load(dispatch, lease, signed),
            _ => Err(WorkerError::Authority),
        }?;
        if enrollment(&self.dir).map_err(|_| WorkerError::Authority)? != self.enrolled {
            return Err(WorkerError::Authority);
        }
        Ok(result)
    }
}

async fn read_request(stream: &mut UnixStream) -> io::Result<GrantRequest> {
    tokio::time::timeout(CONTROL_IO, async {
        let length = stream.read_u32().await? as usize;
        if length == 0 || length > MAX_CONTROL { return Err(refused()); }
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await?;
        serde_json::from_slice(&bytes).map_err(|_| refused())
    }).await.map_err(|_| refused())?
}
async fn write_reply(stream: &mut UnixStream, value: &GrantReply, final_reply: bool) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(|_| refused())?;
    if body.is_empty() || body.len() > MAX_CONTROL { return Err(refused()); }
    tokio::time::timeout(CONTROL_IO, async {
        stream.write_u32(body.len() as u32).await?;
        stream.write_all(&body).await?;
        if final_reply { stream.shutdown().await?; }
        Ok::<(), io::Error>(())
    }).await.map_err(|_| refused())?
}

async fn reply(stream: &mut UnixStream, value: &GrantReply) -> io::Result<()> {
    write_reply(stream, value, true).await
}

// A failed acknowledgement drops the receiver; no replay.
async fn enqueue<L, S>(
    stream: &mut UnixStream,
    queue: &mpsc::Sender<GrantedFileWork<L, S>>,
    work: GrantedFileWork<L, S>,
    result: oneshot::Receiver<Result<Receipt, horizon_file::HorizonFileError>>,
    exact: Option<&GrantBinding>,
) -> io::Result<oneshot::Receiver<Result<Receipt, horizon_file::HorizonFileError>>> {
    if queue.try_send(work).is_err() {
        reply(stream, &GrantReply::RefusedOrUncertain).await?;
        return Err(refused());
    }
    if let Some(binding) = exact {
        write_reply(stream, &GrantReply::Queued(binding.clone()), false).await?;
    }
    Ok(result)
}

// Clean up only the socket created by this process; never unlink an existing
// stale or substituted socket during startup.
struct SocketGuard { path: PathBuf, dev: u64, ino: u64 }
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m|
            m.file_type().is_socket() && m.dev() == self.dev && m.ino() == self.ino)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn bind_control(path: &Path) -> io::Result<(UnixListener, SocketGuard)> {
    let parent = path.parent().ok_or_else(refused)?;
    canonical_directory(parent, &[0, uid()])?;
    let info = fs::metadata(parent)?;
    if info.uid() != uid() || info.mode() & 0o007 != 0 || path.symlink_metadata().is_ok() {
        return Err(refused());
    }
    let listener = UnixListener::bind(path)?;
    let m = fs::symlink_metadata(path)?;
    let guard = SocketGuard { path: path.into(), dev: m.dev(), ino: m.ino() };
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok((listener, guard))
}

mod scoped;
mod executor;
pub use executor::{serve_gated_read, serve_scoped_read};
#[derive(Clone)]
enum Executor {
    Local(Arc<SigningKey>),
    Scoped(Peer),
}

async fn grants(
    listener: UnixListener, owner: Peer, config: &Config, enrolled: &Enrollment,
    device: &FileDevice, executor: Executor,
    queue: mpsc::Sender<GrantedFileWork<Loader, Executor>>,
    mut stopped: watch::Receiver<bool>,
) -> io::Result<Option<UnixStream>> {
    loop {
        if *stopped.borrow() || stopped.has_changed().is_err() { return Ok(None); }
        let remaining = match enrolled.expires_at {
            Some(limit) => limit.checked_sub(now()?).filter(|n| *n > 0).ok_or_else(refused)?,
            None => 60,
        };
        let accepted = tokio::select! {
            biased;
            _ = stopped.changed() => return Ok(None),
            accepted = tokio::time::timeout(
                Duration::from_secs(remaining.min(60)), listener.accept(),
            ) => accepted,
        };
        let (mut stream, _) = match accepted {
            Ok(value) => value?,
            Err(_) => continue,
        };
        if !owner.matches(&stream) { continue; }
        let request = read_request(&mut stream).await?;
        match request {
            GrantRequest::Stop => {
                // Keep the request open until the carrier has drained.
                return Ok(Some(stream));
            }
            request => {
                let (nonce, expires, capability, exact) = match request {
                    GrantRequest::Run { nonce, expires, capability } => (nonce, expires, capability, None),
                    GrantRequest::RunConfirmed(binding) => (binding.nonce, binding.expires, binding.capability, Some(binding)),
                    GrantRequest::Stop => return Err(refused()),
                };
                let checked = now()?;
                if *stopped.borrow() || stopped.has_changed().is_err()
                    || enrollment(&config.enrollment_directory)? != *enrolled
                    || nonce.is_nil() || !grant_expiry_valid(enrolled.expires_at, checked, expires)
                    || config.scoped_observer.is_some() && (exact.is_none() || capability != Capability::FilesRead)
                    || exact.as_ref().is_some_and(|binding| !binding.valid_at(checked))
                    || !capability_allowed(enrolled, capability, device)
                {
                    reply(&mut stream, &GrantReply::RefusedOrUncertain).await?;
                    return Err(refused());
                }
                let (outcome, result) = oneshot::channel();
                let loader = Loader {
                    dir: config.enrollment_directory.clone(), enrolled: enrolled.clone(),
                    capability, exact: exact.clone(), attestor: config.attestor.clone(), attestor_key: config.attestor_key,
                    handle: tokio::runtime::Handle::current(),
                };
                let result = enqueue(&mut stream, &queue, GrantedFileWork {
                    nonce, expires, loader, signer: executor.clone(), outcome,
                }, result, exact.as_ref()).await?;
                // Never infer success or retry if the result is lost. The
                // existing carrier finishes an admitted operation on shutdown.
                // The peer might never establish the ANP session. Do not
                // let an unstarted grant keep the local owner blocked past
                // its absolute deadline. Dropping the result receiver
                // triggers the existing uncertain/no-retry carrier path.
                let wait = Duration::from_secs(expires.saturating_sub(now()?).saturating_add(2));
                match tokio::time::timeout(wait, result).await {
                    Ok(Ok(Ok(receipt))) => reply(&mut stream, &GrantReply::Completed(receipt)).await?,
                    _ => {
                        reply(&mut stream, &GrantReply::RefusedOrUncertain).await?;
                        return Err(refused());
                    }
                }
            }
        }
    }
}

/// Run the actual configured application listener and its private local
/// authority queue in one non-root destination process.
pub async fn serve(path: &Path) -> io::Result<()> {
    if uid() == 0 { return Err(refused()); }
    let config: Config = serde_json::from_slice(&private_bytes(path, 65536)?)
        .map_err(|_| refused())?;
    let enrolled = enrollment(&config.enrollment_directory)?;
    private_directory(&config.identity_directory)?;
    private_directory(&config.journal)?;
    let owner = Peer { socket: config.grant_socket.clone(), uid: config.authority_uid, pid: config.authority_pid };
    owner.valid()?;
    config.attestor.valid()?;
    if owner.uid == uid() || config.attestor.uid == uid()
        || owner.pid == std::process::id() || config.attestor.pid == std::process::id()
        || config.host_identity == [0; 32] || config.attestor_key == [0; 32]
        || config.attestor_key == enrolled.receipt.public_key
        || config.grant_socket == config.attestor.socket
        || config.file_root.is_none() && config.write_root.is_none()
    { return Err(refused()); }
    let grant_dir = config.grant_socket.parent().ok_or_else(refused)?;
    let attestor_dir = config.attestor.socket.parent().ok_or_else(refused)?;
    for root in config.file_root.iter().chain(config.write_root.iter()) {
        if !root.is_absolute() || root.canonicalize()? != *root || !root.is_dir()
            || [path, config.enrollment_directory.as_path(), config.identity_directory.as_path(),
                config.passphrase_file.as_path(), config.journal.as_path(), grant_dir, attestor_dir]
                .iter().any(|protected| overlaps(root, protected))
        { return Err(refused()); }
    }
    let executor = if let Some(peer) = &config.scoped_observer {
        scoped::validate(peer, &config, &owner)?;
        if !enrolled.receipt.ceiling.read_only { return Err(refused()); }
        Executor::Scoped(peer.clone())
    } else {
        let raw: [u8; 32] = private_bytes(&config.enrollment_directory.join("device.key"), 32)?
            .try_into().map_err(|_| refused())?;
        let key = Arc::new(SigningKey::from_bytes(&raw));
        if key.verifying_key().to_bytes() != enrolled.receipt.public_key { return Err(refused()); }
        Executor::Local(key)
    };
    let device = FileDevice {
        ship: enrolled.ship, resource: enrolled.resource, connector: enrolled.receipt.connector,
        generation: enrolled.receipt.generation, host_identity: config.host_identity,
        public_key: enrolled.receipt.public_key, journal: config.journal.clone(),
        file_root: config.file_root.clone(), write_root: config.write_root.clone(),
    };
    if device.file_root.is_some() && !capability_allowed(&enrolled, Capability::FilesRead, &device)
        || device.write_root.is_some() && !capability_allowed(&enrolled, Capability::FilesWrite, &device)
    { return Err(refused()); }
    let (control, _socket_guard) = bind_control(&config.grant_socket)?;
    let server = configured_application_server(
        config.local, config.peer, &config.identity_directory, open_private(&config.passphrase_file, 4096)?,
        endpoint_pin(&config.local_pin_hex)?, endpoint_pin(&config.peer_pin_hex)?,
    ).map_err(|_| refused())?;
    let (tx, rx) = horizon_file::grant_queue();
    let (stop, stopped) = watch::channel(false);
    let carrier = horizon_file::serve_configured(&server, device.clone(), rx, stopped.clone(), scoped::execute);
    let owner_loop = grants(control, owner, &config, &enrolled, &device, executor, tx, stopped);
    drain_owner_and_carrier(carrier, owner_loop, stop).await
}

// Retain both futures until completion. In particular, a carrier returning its
// final result must not cancel the owner's pending delivery of that result.
async fn drain_owner_and_carrier<C, O>(
    carrier: C, owner: O, stop: watch::Sender<bool>,
) -> io::Result<()>
where
    C: std::future::Future<Output = Result<u64, horizon_file::HorizonFileError>>,
    O: std::future::Future<Output = io::Result<Option<UnixStream>>>,
{
    tokio::pin!(carrier);
    tokio::pin!(owner);
    let (drained, owner_result) = tokio::select! {
        result = &mut carrier => {
            let _ = stop.send(true);
            (result, owner.await)
        }
        result = &mut owner => {
            let _ = stop.send(true);
            (carrier.await, result)
        }
    };
    let request = owner_result?;
    let result = drained.map(|_| ()).map_err(|_| refused());
    if let Some(mut stream) = request {
        let response = if result.is_ok() { GrantReply::Stopped }
            else { GrantReply::RefusedOrUncertain };
        reply(&mut stream, &response).await?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn read_grant_reply(stream: &mut UnixStream) -> GrantReply {
        let n = stream.read_u32().await.unwrap() as usize;
        assert!(n > 0 && n <= MAX_CONTROL);
        let mut body = vec![0; n];
        stream.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn confirmed_queue_acknowledges_exact_grant_before_result() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let (queue, mut pending) = mpsc::channel(1);
        let exact = GrantBinding { nonce: Uuid::new_v4(), expires: 130,
            capability: Capability::FilesRead, dispatch_digest: [1; 32] };
        let (outcome, result) = oneshot::channel();
        let work = GrantedFileWork { nonce: exact.nonce, expires: exact.expires,
            loader: (), signer: (), outcome };
        let result = enqueue(&mut server, &queue, work, result, Some(&exact)).await.unwrap();
        assert!(matches!(read_grant_reply(&mut client).await,
            GrantReply::Queued(binding) if binding == exact));
        let work = pending.try_recv().unwrap();
        assert_eq!(work.nonce, exact.nonce);
        assert!(!work.outcome.is_closed());
        let (outcome, second) = oneshot::channel();
        queue.try_send(GrantedFileWork { nonce: Uuid::new_v4(), expires: 130,
            loader: (), signer: (), outcome }).ok().unwrap();
        let (outcome, third) = oneshot::channel();
        let (mut other, mut full) = UnixStream::pair().unwrap();
        assert!(enqueue(&mut full, &queue, GrantedFileWork {
            nonce: exact.nonce, expires: exact.expires, loader: (), signer: (), outcome
        }, third, Some(&exact)).await.is_err());
        assert!(matches!(read_grant_reply(&mut other).await, GrantReply::RefusedOrUncertain));
        drop(second);
        drop(result);
        assert!(work.outcome.is_closed());
    }

    #[test]
    fn grant_expiry_accepts_perpetual_enrollment_but_never_extends_a_lease() {
        assert!(grant_expiry_valid(None, 100, 130));
        assert!(grant_expiry_valid(Some(115), 100, 115));
        assert!(!grant_expiry_valid(Some(115), 100, 116));
        assert!(!grant_expiry_valid(None, 100, 131));
        assert!(!grant_expiry_valid(None, 100, 100));
    }
    #[tokio::test]
    async fn carrier_exit_preserves_owner_result_delivery() {
        let (stop, mut stopped) = watch::channel(false);
        let delivered = std::sync::atomic::AtomicBool::new(false);
        let owner = async {
            stopped.changed().await.unwrap();
            tokio::task::yield_now().await;
            delivered.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        };
        drain_owner_and_carrier(async { Ok(1) }, owner, stop).await.unwrap();
        assert!(delivered.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn stop_acknowledgement_waits_for_drain_and_preserves_failure() {
        for success in [true, false] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let (stop, mut stopped) = watch::channel(false);
            let (release, released) = oneshot::channel();
            let carrier = async {
                stopped.changed().await.unwrap();
                released.await.unwrap();
                if success { Ok(1) } else { Err(horizon_file::HorizonFileError::Transport) }
            };
            let service = drain_owner_and_carrier(carrier, async { Ok(Some(server)) }, stop);
            let peer = async {
                // Stop acceptance alone must not produce a success response.
                assert!(tokio::time::timeout(Duration::from_millis(20), client.read_u32()).await.is_err());
                release.send(()).unwrap();
                let n = client.read_u32().await.unwrap() as usize;
                assert!(n > 0 && n <= MAX_CONTROL);
                let mut body = vec![0; n];
                client.read_exact(&mut body).await.unwrap();
                let response: GrantReply = serde_json::from_slice(&body).unwrap();
                assert_eq!(matches!(response, GrantReply::Stopped), success);
                assert_eq!(matches!(response, GrantReply::RefusedOrUncertain), !success);
            };
            let (result, ()) = tokio::join!(service, peer);
            assert_eq!(result.is_ok(), success);
        }
    }

    #[test]
    fn protected_paths_cannot_be_exported() {
        assert!(overlaps(Path::new("/data"), Path::new("/data/device/key")));
        assert!(overlaps(Path::new("/data/device/key"), Path::new("/data/device")));
        assert!(!overlaps(Path::new("/data/files"), Path::new("/data/device")));
    }
    #[test]
    fn grant_control_accepts_only_bounded_typed_requests() {
        let grant = GrantRequest::Run {
            nonce: Uuid::new_v4(), expires: 10, capability: Capability::FilesRead,
        };
        assert!(serde_json::from_slice::<GrantRequest>(&serde_json::to_vec(&grant).unwrap()).is_ok());
        assert!(serde_json::from_str::<GrantRequest>(r#"{"Run":{"nonce":"00000000-0000-0000-0000-000000000001","expires":10,"capability":"FilesRead","root":"/"}}"#).is_err());
    }
}
