//! Bounded two-operation observer for an already delegated service. The
//! supervisor inherits two parked direct children and write-only gate pipes.
//! No provisioning, inferred grants, or retries on a partial operation.
use super::*;
use crate::native_runtime::read_private;
use arcum_domain::destination_grant::GrantBinding;
use rustix::fs::{fstatfs, FileType};
use session::ScopedObserver;
use std::{fs::File, os::unix::fs::DirBuilderExt};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    ship: uuid::Uuid,
    pin: Pin,
    owner_uid: u32,
    owner_pid: NonZeroU32,
    carrier_uid: u32,
    carrier_pid: NonZeroU32,
    executor_uid: u32,
    closure_key: [u8; 32],
    closure_key_file: PathBuf,
    evidence_socket: PathBuf,
    carrier_socket: PathBuf,
    executor_socket: PathBuf,
    observation_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    observation: HostObservation,
    signature: Vec<u8>,
}

fn accept(listener: &UnixListener, deadline: Instant) -> Result<UnixStream, DeliveryError> {
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)
                    .map_err(|_| DeliveryError::Transport)?;
                return Ok(s);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(_) => break,
        }
    }
    Err(DeliveryError::Transport)
}

fn delegated() -> io::Result<PathBuf> {
    let data = fs::read_to_string("/proc/self/cgroup")?;
    let path = data
        .trim()
        .strip_prefix("0::/")
        .and_then(|s| s.strip_suffix("/observer"))
        .ok_or_else(refused)?;
    if path.is_empty() || !path.split('/').all(|s| !matches!(s, "" | "." | "..")) {
        return Err(refused());
    }
    let root = Path::new("/sys/fs/cgroup").join(path);
    let info = root.symlink_metadata()?;
    if !info.is_dir()
        || info.uid() != uid()
        || info.mode() & 0o022 != 0
        || root.canonicalize()? != root
        || fstatfs(File::open(&root)?)?.f_type as u64 != 0x6367_7270
    {
        return Err(refused());
    }
    Ok(root.join("private-reads"))
}

fn restricted() -> io::Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:", "NoNewPrivs:"] {
        let value = status
            .lines()
            .find_map(|s| s.strip_prefix(key))
            .ok_or_else(refused)?;
        if u64::from_str_radix(value.trim(), 16).ok() != Some(u64::from(key == "NoNewPrivs:")) {
            return Err(refused());
        }
    }
    if uid() == 0 {
        return Err(refused());
    }
    Ok(())
}

fn gate(fd: impl std::os::fd::AsFd) -> io::Result<File> {
    let fd = rustix::io::dup(fd)?;
    if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::Fifo {
        return Err(refused());
    }
    Ok(File::from(fd))
}

/// An external unit must enforce a finite wall clock and KillMode=control-group.
/// Any failure ends the whole pair, without issuing a substitute proof.
pub fn serve(path: &Path, children: [u32; 2]) -> io::Result<()> {
    restricted()?;
    let cfg: Config = read_private(path, 65536)?;
    let pin = cfg.pin.route(cfg.ship)?;
    let keys = [pin.observation_key, pin.issuer_key, pin.dispatch_key];
    if children[0] == children[1]
        || cfg.owner_pid == cfg.carrier_pid
        || !valid_key(&cfg.closure_key, &keys)
        || keys.contains(&[0; 32])
        || keys.iter().collect::<HashSet<_>>().len() != 3
        || [uid(), cfg.owner_uid, cfg.carrier_uid, cfg.executor_uid]
            .into_iter()
            .filter(|v| *v != 0 && *v != u32::MAX)
            .collect::<HashSet<_>>()
            .len()
            != 4
    {
        return Err(refused());
    }
    let signer = checked_key(&cfg.closure_key_file, &cfg.closure_key)?;
    let parked = [
        scope::Child::inherited(children[0])?,
        scope::Child::inherited(children[1])?,
    ];
    let gates = [gate(io::stdin())?, gate(io::stdout())?];
    let parent = delegated()?;
    fs::DirBuilder::new().mode(0o700).create(&parent)?;
    let (owner, _owner_guard) = bind(&cfg.evidence_socket)?;
    let (carrier, _carrier_guard) = bind(&cfg.carrier_socket)?;
    let (executor, _executor_guard) = bind(&cfg.executor_socket)?;
    for listener in [&owner, &carrier, &executor] {
        listener.set_nonblocking(true)?;
    }
    let end = Instant::now() + Duration::from_secs(90);
    let mut previous = None;
    for (index, (mut child, mut pipe)) in parked.into_iter().zip(gates).enumerate() {
        let stream = accept(&owner, end).map_err(|_| refused())?;
        let snapshot: Snapshot = read_private(&cfg.observation_file, 8192)?;
        if previous == Some(snapshot.observation.id) {
            return Err(refused());
        }
        previous = Some(snapshot.observation.id);
        let fresh = FreshFileObservation {
            worker_pid: cfg.carrier_pid,
            observation: snapshot.observation,
            signature: snapshot.signature.try_into().map_err(|_| refused())?,
        };
        let witness = ScopedObserver {
            owner_uid: cfg.owner_uid,
            owner_pid: cfg.owner_pid,
            carrier_uid: cfg.carrier_uid,
            executor_uid: cfg.executor_uid,
            pin: &pin,
            signer: &signer,
        };
        witness
            .serve_peer(
                stream,
                fresh,
                File::open(&parent)?.into(),
                |claim| {
                    let d = &claim.dispatch;
                    if !matches!(
                        (index, &d.operation),
                        (0, ReadRequest::FileStat { .. }) | (1, ReadRequest::FileRead { .. })
                    ) || !matches!(child.try_wait(), Ok(None))
                    {
                        return Err(DeliveryError::Signer);
                    }
                    let binding = GrantBinding::from_dispatch(d).ok_or(DeliveryError::Signer)?;
                    let leaf = parent.join(scope::scope_name(d));
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&leaf)
                        .map_err(|_| DeliveryError::Unconfirmed)?;
                    fs::write(leaf.join("cgroup.procs"), child.id().to_string())
                        .map_err(|_| DeliveryError::Unconfirmed)?;
                    let mut bytes =
                        serde_json::to_vec(&binding).map_err(|_| DeliveryError::Signer)?;
                    bytes.push(b'\n');
                    if bytes.len() > 1024 || !binding.valid_at(now()?) {
                        return Err(DeliveryError::Signer);
                    }
                    pipe.write_all(&bytes)
                        .map_err(|_| DeliveryError::Transport)?;
                    let peer = accept(&executor, end.min(Instant::now() + MAX_IO))?;
                    Ok((child, peer))
                },
                |until| accept(&carrier, until.min(end)),
            )
            .map_err(|_| refused())?;
    }
    fs::remove_dir(parent)
}
