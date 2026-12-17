//! Linux file-operation custody. No launcher, cgroup delegation, or network
//! interface is provided here. An independent owner must supply a dedicated
//! already-confined child and a privately delegated cgroup-v2 parent fd.
use super::super::super::owner_claim::OwnerClaim;
use super::*;
use arcum_domain::typed_read::ReadRequest;
use rustix::fs::{fstat, fstatfs, openat, statat, unlinkat, AtFlags, Mode, OFlags, Stat};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, OwnedFd},
    process::Child as SpawnedChild,
    time::{Duration, Instant},
};

/// A direct child owned across an exec of the same supervisor process.
/// waitpid with an exact positive PID rejects foreign processes. No PID-only
/// liveness check or inferred success on ECHILD.
pub struct Child {
    pid: rustix::process::Pid,
    spawned: Option<SpawnedChild>,
}

impl Child {
    pub(super) fn inherited(id: u32) -> io::Result<Self> {
        let pid = rustix::process::Pid::from_raw(i32::try_from(id).map_err(|_| refused())?)
            .ok_or_else(refused)?;
        let mut child = Self { pid, spawned: None };
        if child.try_wait()?.is_some() {
            return Err(refused());
        }
        Ok(child)
    }
    pub fn id(&self) -> u32 {
        self.pid.as_raw_pid() as u32
    }
    pub fn try_wait(&mut self) -> io::Result<Option<bool>> {
        if let Some(child) = &mut self.spawned {
            return Ok(child.try_wait()?.map(|status| status.success()));
        }
        use rustix::process::{waitpid, WaitOptions};
        Ok(waitpid(Some(self.pid), WaitOptions::NOHANG)?
            .map(|(pid, status)| pid == self.pid && status.exit_status() == Some(0)))
    }
}

const CGROUP2_MAGIC: u64 = 0x6367_7270;
const PROC_MAGIC: u64 = 0x9fa0;
const MAX_WAIT: Duration = Duration::from_secs(5);

pub(in super::super) fn identified_read(dispatch: &ReadDispatch) -> bool {
    match &dispatch.operation {
        ReadRequest::FileStat { .. } => true,
        ReadRequest::FileRead {
            expected_identity: Some(identity),
            ..
        } => *identity != [0; 32],
        _ => false,
    }
}

pub(super) fn scope_name(dispatch: &ReadDispatch) -> String {
    format!("arcum-file-{}", dispatch.lease.nonce.simple())
}

fn identity(stat: &Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

fn owned_mode(stat: &Stat, uid: u32) -> bool {
    // No group/world access, even if the mount grants it elsewhere.
    stat.st_uid == uid && stat.st_mode & 0o077 == 0
}

fn bounded_text(scope: impl AsFd, name: &str, cap: u64) -> Result<String, DeliveryError> {
    let fd = openat(
        scope,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| DeliveryError::Unconfirmed)?;
    let mut content = String::new();
    File::from(fd)
        .take(cap + 1)
        .read_to_string(&mut content)
        .map_err(|_| DeliveryError::Unconfirmed)?;
    if content.len() as u64 > cap {
        return Err(DeliveryError::Unconfirmed);
    }
    Ok(content)
}

fn only_child(procs: &str, child: u32) -> bool {
    let mut pids = procs.split_ascii_whitespace();
    pids.next().and_then(|value| value.parse::<u32>().ok()) == Some(child) && pids.next().is_none()
}

fn confined_identity(status: &str, owner: u32) -> bool {
    let field = |name: &str| {
        let mut values = status.lines().filter_map(|line| line.strip_prefix(name));
        let value = values.next()?.trim();
        values.next().is_none().then_some(value)
    };
    let Some(uids) = field("Uid:") else {
        return false;
    };
    let parsed: Vec<_> = uids
        .split_ascii_whitespace()
        .map(str::parse::<u32>)
        .collect();
    let [Ok(real), Ok(effective), Ok(saved), Ok(filesystem)] = parsed.as_slice() else {
        return false;
    };
    ![0, owner, u32::MAX].contains(real)
        && real == effective
        && real == saved
        && real == filesystem
        && field("NoNewPrivs:") == Some("1")
        && ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"]
            .into_iter()
            .all(|name| {
                field(name).and_then(|value| u64::from_str_radix(value, 16).ok()) == Some(0)
            })
}

fn private_child_status(child: u32, owner: u32) -> Result<bool, DeliveryError> {
    let procfs = File::open("/proc").map_err(|_| DeliveryError::Unconfirmed)?;
    if fstatfs(&procfs)
        .map_err(|_| DeliveryError::Unconfirmed)?
        .f_type as u64
        != PROC_MAGIC
    {
        return Err(DeliveryError::Unconfirmed);
    }
    let entry = openat(
        &procfs,
        child.to_string(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| DeliveryError::Unconfirmed)?;
    Ok(confined_identity(
        &bounded_text(&entry, "status", 16_384)?,
        owner,
    ))
}

/// Exact operation scope owned by the independent destination witness.
/// Construction is deliberately not an enrollment API. Call only from the
/// trusted launcher that created this fresh exact dispatch directory, put the
/// real one-shot operation child inside before admitting work, keeps sole
/// cgroup write custody, and does not allow the child writable cgroup handles
/// or cgroup delegation elsewhere. Do not pass a persistent worker PID,
/// ordinary subprocess supplied by a peer, or attacker-selected directory.
pub struct OwnedReadScope {
    parent: OwnedFd,
    scope: OwnedFd,
    child: Child,
    id: (u64, u64),
    name: String,
    dispatch_digest: [u8; 32],
    signing_keys: [[u8; 32]; 3],
    tried: bool,
}

impl OwnedReadScope {
    /// Bind before dispatch while the real child is held at its operation
    /// gate. The caller supplies the opened dedicated parent, never a path
    /// from a Bridge request. On failure child custody is returned.
    pub fn bind(
        parent: OwnedFd,
        child: SpawnedChild,
        claim: &OwnerClaim,
        pin: &RoutePin,
    ) -> Result<Self, (DeliveryError, SpawnedChild)> {
        let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) else {
            return Err((DeliveryError::Unconfirmed, child));
        };
        Self::bind_child(
            parent,
            Child {
                pid,
                spawned: Some(child),
            },
            claim,
            pin,
        )
        .map_err(|(e, c)| (e, c.spawned.expect("spawned child retained")))
    }

    pub(super) fn bind_child(
        parent: OwnedFd,
        mut child: Child,
        claim: &OwnerClaim,
        pin: &RoutePin,
    ) -> Result<Self, (DeliveryError, Child)> {
        let dispatch = &claim.dispatch;
        let check = || -> Result<(OwnedFd, (u64, u64), String, [u8; 32]), DeliveryError> {
            let uid = rustix::process::geteuid().as_raw();
            let timestamp = now()?;
            if uid == 0
                || dispatch.lease.nonce.is_nil()
                || !identified_read(dispatch)
                || claim.verify(pin, AuthorityKind::Files, timestamp).is_err()
                || timestamp < dispatch.claimed_at
                || timestamp >= dispatch.lease.expires_at
                || fstatfs(&parent)
                    .map_err(|_| DeliveryError::Unconfirmed)?
                    .f_type as u64
                    != CGROUP2_MAGIC
                || !owned_mode(
                    &fstat(&parent).map_err(|_| DeliveryError::Unconfirmed)?,
                    uid,
                )
            {
                return Err(DeliveryError::Unconfirmed);
            }
            let name = scope_name(dispatch);
            let scope = openat(
                &parent,
                name.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|_| DeliveryError::Unconfirmed)?;
            let stat = fstat(&scope).map_err(|_| DeliveryError::Unconfirmed)?;
            if fstatfs(&scope)
                .map_err(|_| DeliveryError::Unconfirmed)?
                .f_type as u64
                != CGROUP2_MAGIC
                || !owned_mode(&stat, uid)
                || stat.st_dev
                    != fstat(&parent)
                        .map_err(|_| DeliveryError::Unconfirmed)?
                        .st_dev
                || !private_child_status(child.id(), uid)?
                || bounded_text(&scope, "cgroup.type", 64)?.trim() != "domain"
                || !bounded_text(&scope, "cgroup.stat", 4096)?
                    .lines()
                    .any(|line| line == "nr_descendants 0")
                || !only_child(&bounded_text(&scope, "cgroup.procs", 4096)?, child.id())
            {
                return Err(DeliveryError::Unconfirmed);
            }
            let frame = dispatch
                .signing_bytes()
                .map_err(|_| DeliveryError::Unconfirmed)?;
            Ok((scope, identity(&stat), name, operation_digest(&frame)))
        };
        let Ok((scope, id, name, dispatch_digest)) = check() else {
            return Err((DeliveryError::Unconfirmed, child));
        };
        if !matches!(child.try_wait(), Ok(None)) {
            return Err((DeliveryError::Unconfirmed, child));
        }
        Ok(Self {
            parent,
            scope,
            child,
            id,
            name,
            dispatch_digest,
            signing_keys: [pin.observation_key, pin.issuer_key, pin.dispatch_key],
            tried: false,
        })
    }

    /// Recover the process handle after refusal/timeout instead of ignoring
    /// the running scope. This does not remove the cgroup or retry closure.
    pub fn into_child(self) -> Child {
        self.child
    }

    fn retire(&mut self, dispatch: &ReadDispatch) -> Result<(), DeliveryError> {
        let checked = now()?;
        let frame = dispatch
            .signing_bytes()
            .map_err(|_| DeliveryError::Unconfirmed)?;
        if operation_digest(&frame) != self.dispatch_digest || checked >= dispatch.lease.expires_at
        {
            return Err(DeliveryError::Unconfirmed);
        }
        wait_clean(
            || self.child.try_wait(),
            MAX_WAIT.min(Duration::from_secs(dispatch.lease.expires_at - checked)),
        )?;
        // A clean exit is necessary but not sufficient: the kernel removes
        // only an empty leaf cgroup, so descendants cannot continue working
        // and the original scope cannot subsequently be re-entered.
        let matched = statat(&self.parent, self.name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map(|stat| self.id == identity(&stat))
            .unwrap_or(false);
        if now()? >= dispatch.lease.expires_at
            || !matched
            || fstat(&self.scope)
                .map(|stat| self.id != identity(&stat))
                .unwrap_or(true)
        {
            return Err(DeliveryError::Unconfirmed);
        }
        unlinkat(&self.parent, self.name.as_str(), AtFlags::REMOVEDIR)
            .map_err(|_| DeliveryError::Unconfirmed)?;
        Ok(())
    }
}

#[cfg(test)]
fn wait_for_clean_exit(child: &mut SpawnedChild, limit: Duration) -> Result<(), DeliveryError> {
    wait_clean(|| child.try_wait().map(|s| s.map(|s| s.success())), limit)
}

fn wait_clean(
    mut poll: impl FnMut() -> io::Result<Option<bool>>,
    limit: Duration,
) -> Result<(), DeliveryError> {
    let deadline = Instant::now() + limit;
    loop {
        if Instant::now() >= deadline {
            return Err(DeliveryError::Unconfirmed);
        }
        match poll() {
            Ok(Some(true)) if Instant::now() < deadline => return Ok(()),
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            _ => return Err(DeliveryError::Unconfirmed),
        }
    }
}

impl ClosureEvidence {
    /// Issue evidence only after the independently owned exact Linux scope
    /// has actually closed. The worker reply is necessary, not sufficient.
    pub(super) fn observe_retired_scope(
        scope: &mut OwnedReadScope,
        signer: &ed25519_dalek::SigningKey,
        dispatch: &ReadDispatch,
        reply: &SignedReply,
    ) -> Result<Self, DeliveryError> {
        if std::mem::replace(&mut scope.tried, true) {
            return Err(DeliveryError::Unconfirmed);
        }
        let checked = now()?;
        if !valid_key(&signer.verifying_key().to_bytes(), &scope.signing_keys)
            || checked >= dispatch.lease.expires_at
            || reply
                .verify(dispatch, &scope.signing_keys[0], checked)
                .is_err()
        {
            return Err(DeliveryError::Unconfirmed);
        }
        scope.retire(dispatch)?;
        let observed_at = now()?;
        if observed_at < reply.receipt.observed_at || observed_at >= dispatch.lease.expires_at {
            return Err(DeliveryError::Unconfirmed);
        }
        let mechanism = ClosureMechanism::RetiredCgroup;
        Ok(Self {
            mechanism,
            observed_at,
            signature: arcum_domain::sign_connector(
                signer,
                &message(dispatch, reply, observed_at, mechanism)?,
            )
            .to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn only_exact_pinned_reads_and_stats_are_eligible() {
        let (mut dispatch, _, _, _) = super::super::tests::fixture();
        assert!(identified_read(&dispatch));
        assert_eq!(
            scope_name(&dispatch),
            format!("arcum-file-{}", dispatch.lease.nonce.simple())
        );
        dispatch.operation = ReadRequest::FileRead {
            path: "arcum-v2-pilot.bin".into(),
            offset: 0,
            length: 4,
            expected_identity: None,
        };
        assert!(!identified_read(&dispatch));
        let ReadRequest::FileRead {
            expected_identity, ..
        } = &mut dispatch.operation
        else {
            panic!()
        };
        *expected_identity = Some([0; 32]);
        assert!(!identified_read(&dispatch));
        dispatch.operation = ReadRequest::FileStat {
            path: "arcum-v2-pilot.bin".into(),
        };
        assert!(identified_read(&dispatch));
        dispatch.operation = ReadRequest::DirectoryList {
            path: None,
            max_entries: 1,
        };
        assert!(!identified_read(&dispatch));
    }

    #[test]
    fn regular_directory_cannot_be_substituted_for_kernel_scope() {
        use arcum_domain::inventory::ResourceType;
        let (dispatch, _, worker, _) = super::super::tests::fixture();
        let issuer = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
        let dispatcher = ed25519_dalek::SigningKey::from_bytes(&[32; 32]);
        let binding = &dispatch.lease.binding;
        let pin = RoutePin {
            resource: InventoryResource {
                id: binding.resource,
                ship_id: binding.ship,
                resource_type: ResourceType {
                    id: "server".into(),
                    version: 1,
                },
                name: "scope-test".into(),
                revision: binding.resource_revision,
            },
            connector: binding.connector,
            generation: binding.connector_generation,
            independent_host: [9; 32],
            observation_key: worker.verifying_key().to_bytes(),
            issuer_key: issuer.verifying_key().to_bytes(),
            dispatch_key: dispatcher.verifying_key().to_bytes(),
            channel: UnixPeerRoute::new("/unused-scope-test".into(), 1000, Duration::from_secs(1))
                .unwrap(),
        };
        let request = |closure_mode| OwnerRequest::Fresh {
            resource: pin.resource.clone(),
            kind: AuthorityKind::Files,
            closure_mode,
        };
        assert!(session::signed_request(
            request(ClosureMode::Signed),
            &pin.resource
        ));
        assert!(!session::signed_request(
            request(ClosureMode::Legacy),
            &pin.resource
        ));
        let mut changed = pin.resource.clone();
        changed.revision += 1;
        assert!(!session::signed_request(
            request(ClosureMode::Signed),
            &changed
        ));
        let claim = OwnerClaim {
            lease_signature: arcum_domain::sign_connector(&issuer, &dispatch.lease.signing_bytes())
                .to_vec(),
            dispatch_signature: arcum_domain::sign_connector(
                &dispatcher,
                &dispatch.signing_bytes().unwrap(),
            )
            .to_vec(),
            dispatch,
        };
        assert!(claim
            .verify(&pin, AuthorityKind::Files, now().unwrap())
            .is_ok());
        let real_fd = File::open(".").unwrap().into();
        let child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let Err((DeliveryError::Unconfirmed, mut child)) =
            OwnedReadScope::bind(real_fd, child, &claim, &pin)
        else {
            panic!("ordinary cwd is not cgroup v2");
        };
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn only_clean_owned_child_exit_within_deadline_is_eligible() {
        let mut child = Command::new("/bin/true").spawn().unwrap();
        assert!(wait_for_clean_exit(&mut child, Duration::from_secs(1)).is_ok());
        let mut child = Command::new("/bin/false").spawn().unwrap();
        assert!(wait_for_clean_exit(&mut child, Duration::from_secs(1)).is_err());
        let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        assert!(wait_for_clean_exit(&mut child, Duration::from_millis(20)).is_err());
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn confined_identity_rejects_shared_ids_caps_and_duplicate_fields() {
        let status = "Name:\tworker\nUid:\t1001\t1001\t1001\t1001\nNoNewPrivs:\t1\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n";
        assert!(confined_identity(status, 1000));
        assert!(!confined_identity(status, 1001));
        assert!(!confined_identity(
            &status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            1000
        ));
        assert!(!confined_identity(
            &status.replace("CapPrm:\t0", "CapPrm:\t1"),
            1000
        ));
        assert!(!confined_identity(
            &format!("{status}Uid:\t1001\t1001\t1001\t1001\n"),
            1000
        ));
        assert!(only_child("123\n", 123));
        assert!(!only_child("123\n124\n", 123));
        assert!(!only_child("", 123));
    }
}
