//! Dedicated local executor. The caller owns confinement and lifetime.
//! A protected per-operation binding is necessary but grants no authority.
use super::*;
use crate::read_worker::{self, Device};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    enrollment_directory: PathBuf,
    journal: PathBuf,
    file_root: PathBuf,
    host_identity: [u8; 32],
    observer: Peer,
    attestor: Peer,
    attestor_key: [u8; 32],
    exact: GrantBinding,
}

struct ReadOnly(Loader);
impl AuthorityLoader for ReadOnly {
    fn load(
        &mut self,
        d: &ReadDispatch,
        lease: &[u8; 64],
        signed: &[u8; 64],
    ) -> Result<LocalAuthority, WorkerError> {
        let checked = now().map_err(|_| WorkerError::Clock)?;
        if !self
            .0
            .exact
            .as_ref()
            .is_some_and(|g| scoped::eligible(d, g, checked))
        {
            return Err(WorkerError::Authority);
        }
        self.0.load(d, lease, signed)
    }
}

/// Connect out to the pinned local observer, consume exactly one independently
/// authorized request and exit. Never bind a listener or report closure.
pub async fn serve_scoped_read(path: &Path) -> io::Result<()> {
    if uid() == 0 {
        return Err(refused());
    }
    let cfg: Operation =
        serde_json::from_slice(&private_bytes(path, 65536)?).map_err(|_| refused())?;
    let observer = &cfg.observer;
    let attestor = &cfg.attestor;
    observer.valid()?;
    attestor.valid()?;
    let checked = now()?;
    if !cfg.exact.valid_at(checked)
        || cfg.exact.capability != Capability::FilesRead
        || observer.uid == attestor.uid
        || observer.pid == attestor.pid
        || observer.socket == attestor.socket
        || [observer.uid, attestor.uid].contains(&uid())
        || [observer.pid, attestor.pid].contains(&std::process::id())
        || cfg.host_identity == [0; 32]
        || cfg.attestor_key == [0; 32]
    {
        return Err(refused());
    }
    let enrolled = enrollment(&cfg.enrollment_directory)?;
    if !grant_expiry_valid(enrolled.expires_at, checked, cfg.exact.expires)
        || !enrolled
            .receipt
            .ceiling
            .capabilities
            .contains(&Capability::FilesRead)
        || !enrolled.receipt.ceiling.read_only
        || cfg.attestor_key == enrolled.receipt.public_key
    {
        return Err(refused());
    }
    private_directory(&cfg.journal)?;
    let root = &cfg.file_root;
    if !root.is_absolute()
        || root.canonicalize()? != *root
        || !root.is_dir()
        || [
            path,
            cfg.journal.as_path(),
            cfg.enrollment_directory.as_path(),
            observer.socket.parent().ok_or_else(refused)?,
            attestor.socket.parent().ok_or_else(refused)?,
        ]
        .iter()
        .any(|p| overlaps(root, p))
    {
        return Err(refused());
    }
    scoped::verify_path(observer)?;
    let channel = tokio::time::timeout(CONTROL_IO, UnixStream::connect(&observer.socket))
        .await
        .map_err(|_| refused())??;
    if !observer.matches(&channel) || !cfg.exact.valid_at(now()?) {
        return Err(refused());
    }
    let mut stream = channel.into_std()?;
    stream.set_nonblocking(false)?;
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let raw: [u8; 32] = private_bytes(&cfg.enrollment_directory.join("device.key"), 32)?
            .try_into()
            .map_err(|_| refused())?;
        let mut key = Key(Arc::new(SigningKey::from_bytes(&raw)));
        let device = Device {
            ship: enrolled.ship,
            resource: enrolled.resource,
            connector: enrolled.receipt.connector,
            generation: enrolled.receipt.generation,
            host_identity: cfg.host_identity,
            public_key: enrolled.receipt.public_key,
            journal: &cfg.journal,
            file_root: Some(&cfg.file_root),
            write_root: None,
        };
        if key.0.verifying_key().to_bytes() != device.public_key || !cfg.exact.valid_at(now()?) {
            return Err(refused());
        }
        let mut loader = ReadOnly(Loader {
            dir: cfg.enrollment_directory,
            enrolled,
            capability: Capability::FilesRead,
            exact: Some(cfg.exact),
            attestor: cfg.attestor,
            attestor_key: cfg.attestor_key,
            handle,
        });
        read_worker::serve_unix(
            &mut stream,
            cfg.observer.uid,
            &device,
            &mut loader,
            &mut key,
        )
        .map_err(|_| refused())?;
        Ok(())
    })
    .await
    .map_err(|_| refused())?
}
