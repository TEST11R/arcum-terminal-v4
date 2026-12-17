//! Private, typed Bridge-to-supervisor authority session. The web process
//! receives no signing keys. The independently provisioned service must
//! enforce native authority and own the actual worker/closure observer.
use crate::{
    native_delivery::{DeliveryError, DispatchSigner, TerminalObserver},
    native_files::unix_runtime::{AuthorityMaterial, FileAuthorityProvider, RoutePin},
    native_peer_channel::UnixPeerRoute,
    native_terminal_unix::TerminalAuthorityProvider,
};
use arcum_domain::{
    execution_authority::{self, Actor, Capability, Lease},
    inventory::InventoryResource,
    read_wire::SignedReply,
    ship::ShipContext,
    typed_read::{ReadDispatch, ReadRequest},
};
use arcum_store::ship_authority::runtime_registry::{
    observation_bytes, Catalog, HostObservation, ReadQuery, ShipRuntimeRegistry,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    num::NonZeroU32,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "horizon-lab")]
pub mod service;

const MAX_FRAME: usize = 1_048_576;
const MAX_SESSION: Duration = Duration::from_secs(125);
const MAX_IO: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorityKind {
    Files,
    Console,
}
impl AuthorityKind {
    fn permits(self, capability: Capability) -> bool {
        match self {
            Self::Files => matches!(capability, Capability::FilesRead | Capability::FilesWrite),
            Self::Console => capability == Capability::TerminalOpen,
        }
    }
}

/// Protected closure policy negotiated end to end in the local authority
/// chain. Legacy wire bytes are unchanged. A V2 client always sends Signed;
/// old or mismatched peers must refuse before any lease is considered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClosureMode {
    #[default]
    Legacy,
    Signed,
}
impl ClosureMode {
    fn is_legacy(&self) -> bool {
        *self == Self::Legacy
    }
    fn permits(self, kind: AuthorityKind) -> bool {
        self == Self::Legacy || kind == AuthorityKind::Files
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Fresh {
        resource: InventoryResource,
        kind: AuthorityKind,
        #[serde(default, skip_serializing_if = "ClosureMode::is_legacy")]
        closure_mode: ClosureMode,
    },
    Lease { lease: Lease, operation: ReadRequest },
    Dispatch(ReadDispatch),
    Bind(ReadDispatch),
    Closed { dispatch: ReadDispatch, reply: SignedReply },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Reply {
    Fresh {
        worker_pid: u32,
        observation: HostObservation,
        signature: Vec<u8>,
        issuer: [u8; 32],
        dispatcher: [u8; 32],
    },
    Signature(Vec<u8>),
    Accepted,
}

fn now() -> Result<u64, DeliveryError> {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs()).map_err(|_| DeliveryError::Clock)
}
fn send<T: Serialize>(io: &mut impl Write, value: &T) -> Result<(), DeliveryError> {
    let bytes = serde_json::to_vec(value).map_err(|_| DeliveryError::Transport)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(DeliveryError::Transport);
    }
    io.write_all(&(bytes.len() as u32).to_be_bytes()).map_err(|_| DeliveryError::Transport)?;
    io.write_all(&bytes).map_err(|_| DeliveryError::Transport)?;
    io.flush().map_err(|_| DeliveryError::Transport)
}
fn receive<T: DeserializeOwned>(io: &mut impl Read) -> Result<T, DeliveryError> {
    let mut size = [0; 4];
    io.read_exact(&mut size).map_err(|_| DeliveryError::Transport)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(DeliveryError::Transport);
    }
    let mut body = vec![0; size];
    io.read_exact(&mut body).map_err(|_| DeliveryError::Transport)?;
    serde_json::from_slice(&body).map_err(|_| DeliveryError::Transport)
}
struct Wire {
    stream: UnixStream,
    end: Instant,
}
impl Wire {
    fn new(stream: UnixStream) -> Self {
        Self { stream, end: Instant::now() + MAX_SESSION }
    }
    fn frame(&mut self) -> FrameIo<'_> {
        FrameIo { stream: &mut self.stream, end: self.end.min(Instant::now() + MAX_IO) }
    }
    fn send<T: Serialize>(&mut self, value: &T) -> Result<(), DeliveryError> {
        send(&mut self.frame(), value)
    }
    fn receive<T: DeserializeOwned>(&mut self) -> Result<T, DeliveryError> {
        receive(&mut self.frame())
    }
}

// Socket timeouts apply to individual syscalls, not read_exact/write_all.
// Recompute the remaining absolute frame budget for every partial transfer so
// a trickling peer cannot retain signing/closure custody past the deadline.
struct FrameIo<'a> { stream: &'a mut UnixStream, end: Instant }
impl FrameIo<'_> {
    fn transfer<T>(&mut self, f: impl FnOnce(&mut UnixStream) -> io::Result<T>) -> io::Result<T> {
        let remaining = self.end.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero()).ok_or(io::ErrorKind::TimedOut)?;
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.set_write_timeout(Some(remaining))?;
        let value = f(self.stream)?;
        if Instant::now() >= self.end { return Err(io::ErrorKind::TimedOut.into()); }
        Ok(value)
    }
}
impl Read for FrameIo<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.transfer(|stream| stream.read(bytes))
    }
}
impl Write for FrameIo<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.transfer(|stream| stream.write(bytes))
    }
    fn flush(&mut self) -> io::Result<()> { self.transfer(|stream| stream.flush()) }
}

type Session = Arc<Mutex<Option<Wire>>>;
fn exchange(session: &Session, request: &Request) -> Result<Reply, DeliveryError> {
    let mut locked = session.lock().map_err(|_| DeliveryError::Transport)?;
    let result = (|| {
        let wire = locked.as_mut().ok_or(DeliveryError::Transport)?;
        wire.send(request)?;
        wire.receive()
    })();
    // Do not reuse a channel whose reply might have been lost.
    if result.is_err() {
        locked.take();
    }
    result
}

/// Concrete deployment provider. Its socket and supervisor PID are configured
/// by the trusted owner, never selected by browser input. Separate authority
/// processes can serve file and console scope without exporting their keys.
pub struct SupervisorAuthorityProvider {
    route: UnixPeerRoute,
    supervisor_pid: NonZeroU32,
    closure_mode: ClosureMode,
}
impl SupervisorAuthorityProvider {
    pub fn new(route: UnixPeerRoute, supervisor_pid: NonZeroU32) -> Self {
        Self::with_closure_mode(route, supervisor_pid, ClosureMode::Legacy)
    }
    pub(crate) fn with_closure_mode(route: UnixPeerRoute, supervisor_pid: NonZeroU32, closure_mode: ClosureMode) -> Self {
        Self { route, supervisor_pid, closure_mode }
    }
    fn open(&self, resource: &InventoryResource, kind: AuthorityKind) -> Result<AuthorityMaterial, DeliveryError> {
        let session = Arc::new(Mutex::new(Some(Wire::new(
            self.route.open_pinned(Some(self.supervisor_pid))?,
        ))));
        let Reply::Fresh { worker_pid, observation, signature, issuer, dispatcher } =
            exchange(&session, &Request::Fresh {
                resource: resource.clone(), kind, closure_mode: self.closure_mode,
            })?
        else {
            return Err(DeliveryError::Signer);
        };
        if observation.ship != resource.ship_id || observation.resource != resource.id
            || issuer == [0; 32] || dispatcher == [0; 32] || issuer == dispatcher
        {
            return Err(DeliveryError::Signer);
        }
        Ok(AuthorityMaterial {
            worker_pid: NonZeroU32::new(worker_pid).ok_or(DeliveryError::Signer)?,
            observation,
            signature: signature.try_into().map_err(|_| DeliveryError::Signer)?,
            issuer: Box::new(RemoteSigner { session: session.clone(), key: issuer, issuer: true }),
            dispatch: Box::new(RemoteSigner { session: session.clone(), key: dispatcher, issuer: false }),
            observer: Box::new(RemoteObserver(session)),
        })
    }
}
impl FileAuthorityProvider for SupervisorAuthorityProvider {
    fn fresh(&self, resource: &InventoryResource) -> Result<AuthorityMaterial, DeliveryError> {
        self.open(resource, AuthorityKind::Files)
    }
}
impl TerminalAuthorityProvider for SupervisorAuthorityProvider {
    fn fresh_terminal(&self, resource: &InventoryResource) -> Result<AuthorityMaterial, DeliveryError> {
        self.open(resource, AuthorityKind::Console)
    }
}
struct RemoteSigner {
    session: Session,
    key: [u8; 32],
    issuer: bool,
}
impl RemoteSigner {
    fn request(&self, request: Request, bytes: &[u8]) -> Result<[u8; 64], DeliveryError> {
        let Reply::Signature(value) = exchange(&self.session, &request)? else {
            return Err(DeliveryError::Signer);
        };
        let signature: [u8; 64] = value.try_into().map_err(|_| DeliveryError::Signer)?;
        arcum_domain::verify_execution_outcome(&self.key, bytes, &signature)
            .map_err(|_| DeliveryError::Signer)?;
        Ok(signature)
    }
}
impl DispatchSigner for RemoteSigner {
    fn public_key(&self) -> [u8; 32] { self.key }
    fn sign(&mut self, _: &[u8]) -> Result<[u8; 64], DeliveryError> {
        // Never expose an arbitrary-byte signing oracle.
        Err(DeliveryError::Signer)
    }
    fn sign_lease(&mut self, _: &Lease) -> Result<[u8; 64], DeliveryError> {
        // Native policy resolution requires the complete typed operation.
        Err(DeliveryError::Signer)
    }
    fn sign_lease_for(&mut self, lease: &Lease, operation: &ReadRequest) -> Result<[u8; 64], DeliveryError> {
        if !self.issuer || !operation_shape_valid(lease, operation) { return Err(DeliveryError::Signer); }
        self.request(Request::Lease { lease: lease.clone(), operation: operation.clone() }, &lease.signing_bytes())
    }
    fn sign_dispatch(&mut self, dispatch: &ReadDispatch) -> Result<[u8; 64], DeliveryError> {
        if self.issuer { return Err(DeliveryError::Signer); }
        self.request(Request::Dispatch(dispatch.clone()),
            &dispatch.signing_bytes().map_err(|_| DeliveryError::Signer)?)
    }
}
struct RemoteObserver(Session);
impl TerminalObserver for RemoteObserver {
    fn bind_dispatch(&mut self, dispatch: &ReadDispatch) -> bool {
        matches!(exchange(&self.0, &Request::Bind(dispatch.clone())), Ok(Reply::Accepted))
    }
    fn independently_closed(&mut self, dispatch: &ReadDispatch, reply: &SignedReply) -> bool {
        matches!(exchange(&self.0, &Request::Closed {
            dispatch: dispatch.clone(), reply: reply.clone(),
        }), Ok(Reply::Accepted))
    }
}

/// Mandatory independent policy hooks, implemented by the authority owner.
/// A scoped socket or valid shape does not authorize a lease or a dispatch.
/// Re-resolve exact enrolled actor/grant/tool/policy and current native claim;
/// never use a client supplied snapshot as authorization.
pub trait SupervisorPolicy {
    fn authorize_lease(&self, lease: &Lease, operation: &ReadRequest,
        observation: &HostObservation, observation_signature: &[u8; 64])
        -> Result<(), DeliveryError>;
    fn authorize_claim(&self, dispatch: &ReadDispatch, lease_signature: &[u8; 64],
        observation: &HostObservation, observation_signature: &[u8; 64])
        -> Result<(), DeliveryError>;
}

// This is a structural precheck, not authority. NativeMemberPolicy must
// independently reconstruct the full typed-request digest from SSDB.
fn operation_shape_valid(lease: &Lease, operation: &ReadRequest) -> bool {
    crate::native_delivery::valid_lease_operation_shape(lease, operation)
}

/// Actual native SSDB policy verification for a supervisor session. The
/// independent account/approval owner MUST supply a fresh authenticated
/// member context for this exact lease and operation on every call. The
/// callback is not derived from the actor UUID in the request. No permissive
/// default or local fixture account is provided.
pub struct NativeMemberPolicy<'a, A> {
    pub registry: &'a ShipRuntimeRegistry,
    pub catalog: Catalog<'a>,
    pub pin: &'a RoutePin,
    pub authenticate: A,
}

impl<A> NativeMemberPolicy<'_, A>
where A: Fn(&Lease, &ReadRequest) -> Result<(ShipContext, u64), DeliveryError>
{
    fn member(&self, lease: &Lease, operation: &ReadRequest) -> Result<ShipContext, DeliveryError> {
        let b = &lease.binding;
        if b.actor_kind != Actor::Member || !operation_shape_valid(lease, operation)
            || b.ship != self.pin.resource.ship_id || b.resource != self.pin.resource.id
            || b.resource_revision != self.pin.resource.revision
            || b.connector != self.pin.connector || b.connector_generation != self.pin.generation {
            return Err(DeliveryError::Signer);
        }
        let (ctx, deadline) = (self.authenticate)(lease, operation)?;
        let checked = now()?;
        if ctx.user_id() != b.actor || ctx.ship_id() != b.ship
            || ctx.membership_id() != b.membership_or_delegation
            || ctx.membership_revision() != b.authority_revision
            || ctx.policy_revision() != b.policy_revision
            || checked >= deadline || lease.expires_at > deadline {
            return Err(DeliveryError::Signer);
        }
        Ok(ctx)
    }
}

impl<A> SupervisorPolicy for NativeMemberPolicy<'_, A>
where A: Fn(&Lease, &ReadRequest) -> Result<(ShipContext, u64), DeliveryError>
{
    fn authorize_lease(&self, lease: &Lease, operation: &ReadRequest,
        observation: &HostObservation, observation_signature: &[u8; 64])
        -> Result<(), DeliveryError> {
        let ctx = self.member(lease, operation)?;
        let b = &lease.binding;
        let resolved = self.registry.resolve_operation(&ctx, &self.catalog, &ReadQuery {
            resource: b.resource, tool: b.tool, grant: b.grant, job: b.job, operation,
            observation, observation_signature, independent_host_identity: self.pin.independent_host,
            allocation: None, now: now()?,
        })?;
        let current = resolved.prepare_member(&ctx)?;
        if current.issuer_public_key != self.pin.issuer_key {
            return Err(DeliveryError::Signer);
        }
        execution_authority::verify_exact_lease_scope(lease, &current, now()?)
            .map_err(|_| DeliveryError::Signer)
    }

    fn authorize_claim(&self, dispatch: &ReadDispatch, lease_signature: &[u8; 64],
        observation: &HostObservation, observation_signature: &[u8; 64])
        -> Result<(), DeliveryError> {
        let lease = &dispatch.lease;
        let ctx = self.member(lease, &dispatch.operation)?;
        let b = &lease.binding;
        let resolved = self.registry.resolve_operation(&ctx, &self.catalog, &ReadQuery {
            resource: b.resource, tool: b.tool, grant: b.grant, job: b.job, operation: &dispatch.operation,
            observation, observation_signature, independent_host_identity: self.pin.independent_host,
            allocation: None, now: now()?,
        })?;
        let snapshot = match b.capability {
            Capability::FilesRead => resolved.claimed_file_read_snapshot_for_worker(
                &ctx, dispatch, lease_signature, &self.pin.observation_key)?,
            Capability::FilesWrite => resolved.claimed_file_write_snapshot(
                &ctx, dispatch, lease_signature, &self.pin.observation_key)?,
            Capability::TerminalOpen => resolved.claimed_terminal_snapshot(
                &ctx, dispatch, lease_signature, &self.pin.observation_key)?,
            _ => return Err(DeliveryError::Signer),
        };
        let (current, _, _, _, _, _, _) = snapshot.into_parts();
        if current.issuer_public_key != self.pin.issuer_key {
            return Err(DeliveryError::Signer);
        }
        execution_authority::verify_exact_lease(lease, lease_signature, &current, now()?)
            .map_err(|_| DeliveryError::Signer)
    }
}

/// Concrete independent Arcum Auth approval source for the native policy.
/// The supervisor owns its own introspection service credential and a private
/// directory of exact, independently approved operations. The Bridge socket
/// never accepts credentials or an approval path. The owner may revoke an
/// approval by removing it; every policy check reads it again.
pub struct ArcumAuthMemberApproval {
    auth: Arc<crate::arcum_auth_identity::ArcumAuth>,
    approvals: ApprovalSource,
    ship: uuid::Uuid,
    runtime: tokio::runtime::Handle,
}

enum ApprovalSource {
    Directory(std::path::PathBuf),
    #[cfg(feature = "horizon-lab")]
    Pinned(service::operation_approval::PinnedApprover),
    #[cfg(feature = "horizon-lab")]
    Delegated,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedMemberOperation {
    lease: Lease,
    operation: ReadRequest,
    expires_at: u64,
    // Kept only in the independent supervisor's private approval directory.
    access_token: String,
}

impl ApprovedMemberOperation {
    fn matches(&self, lease: &Lease, operation: &ReadRequest, checked: u64) -> bool {
        self.lease == *lease && operation_shape_valid(lease, operation)
            && self.operation.canonical_bytes().is_ok_and(|approved|
                operation.canonical_bytes().is_ok_and(|requested| approved == requested))
            && lease.issued_at <= checked && checked < lease.expires_at
            && lease.expires_at <= self.expires_at
    }
}

impl ArcumAuthMemberApproval {
    /// Load only operator-owned, protected configuration. Call from the
    /// independent supervisor, with an existing Tokio runtime for introspection.
    /// A valid native grant is still required; an approval is not a grant.
    pub fn configured(
        auth_config: &std::path::Path,
        approvals: std::path::PathBuf,
        ship: uuid::Uuid,
        runtime: tokio::runtime::Handle,
    ) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let denied = || io::Error::new(io::ErrorKind::PermissionDenied,
            "independent member approval configuration refused");
        let uid = rustix::process::geteuid().as_raw();
        if uid == 0 || ship.is_nil() || !approvals.is_absolute()
            || approvals.canonicalize()? != approvals {
            return Err(denied());
        }
        for dir in approvals.ancestors() {
            let m = std::fs::symlink_metadata(dir)?;
            if !m.is_dir() || m.mode() & 0o022 != 0
                || (m.uid() != 0 && m.uid() != uid) {
                return Err(denied());
            }
        }
        let directory = std::fs::metadata(&approvals)?;
        if directory.uid() != uid || directory.mode() & 0o077 != 0 {
            return Err(denied());
        }
        Self::with_source(auth_config, ApprovalSource::Directory(approvals), ship, runtime)
    }

    fn with_source(
        auth_config: &std::path::Path,
        approvals: ApprovalSource,
        ship: uuid::Uuid,
        runtime: tokio::runtime::Handle,
    ) -> io::Result<Self> {
        if rustix::process::geteuid().is_root() || ship.is_nil() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let cfg: crate::arcum_auth_identity::Config =
            crate::native_runtime::read_private(auth_config, 65_536)?;
        // No browser router is mounted by this authority client.
        let auth = crate::arcum_auth_identity::ArcumAuth::configured(cfg, ship,
            String::new())?;
        Ok(Self { auth, approvals, ship, runtime })
    }

    fn approval(&self, lease: &Lease, operation: &ReadRequest) -> Result<ApprovedMemberOperation, DeliveryError> {
        if lease.nonce.is_nil() || lease.binding.ship != self.ship
            || lease.binding.actor_kind != Actor::Member || !operation_shape_valid(lease, operation) {
            return Err(DeliveryError::Signer);
        }
        match &self.approvals {
            ApprovalSource::Directory(directory) => {
                let path = directory.join(format!("{}.json", lease.nonce));
                crate::native_runtime::read_private(&path, 65_536)
                    .map_err(|_| DeliveryError::Signer)
            }
            #[cfg(feature = "horizon-lab")]
            ApprovalSource::Pinned(approver) => approver.get(lease, operation),
            #[cfg(feature = "horizon-lab")]
            ApprovalSource::Delegated => Err(DeliveryError::Signer),
        }
    }

    /// Synchronous supervisor worker entrypoint (outside asynchronous task
    /// execution). Never authenticate a UUID merely because the Bridge asks
    /// for it. Re-introspect the independent credential for lease and claim.
    pub fn authenticate(
        &self,
        registry: &ShipRuntimeRegistry,
        lease: &Lease,
        operation: &ReadRequest,
    ) -> Result<(ShipContext, u64), DeliveryError> {
        self.authenticate_using(registry, lease, operation, || self.approval(lease, operation))
    }

    fn authenticate_using(
        &self, registry: &ShipRuntimeRegistry, lease: &Lease, operation: &ReadRequest,
        mut source: impl FnMut() -> Result<ApprovedMemberOperation, DeliveryError>,
    ) -> Result<(ShipContext, u64), DeliveryError> {
        if lease.nonce.is_nil() || lease.binding.ship != self.ship || lease.binding.actor_kind != Actor::Member {
            return Err(DeliveryError::Signer);
        }
        let approval = source()?;
        if !approval.matches(lease, operation, now()?) {
            return Err(DeliveryError::Signer);
        }
        // serve_peer is a blocking protocol. Refuse accidental use on an
        // async executor instead of panicking or blocking its I/O driver.
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(DeliveryError::Transport);
        }
        let account = self.runtime.block_on(self.auth.authenticate(&approval.access_token))
            .map_err(|_| DeliveryError::Signer)?;
        let current = source()?;
        let checked = now()?;
        let deadline = account.expires().min(current.expires_at);
        if !current.matches(lease, operation, checked)
            || current.expires_at != approval.expires_at
            || current.access_token != approval.access_token
            || account.user() != lease.binding.actor
            || checked >= deadline || lease.expires_at > deadline {
            return Err(DeliveryError::Signer);
        }
        let ctx = registry.select_member(account.user())?;
        Ok((ctx, deadline))
    }

    /// Compose the existing native policy with real independently introspected
    /// member identity and exact protected approval. Host observation, signer
    /// custody, remote grant delivery and independent closure are still
    /// supplied by the supervisor's actual deployment providers.
    pub fn policy<'a>(
        &'a self,
        registry: &'a ShipRuntimeRegistry,
        catalog: Catalog<'a>,
        pin: &'a RoutePin,
    ) -> NativeMemberPolicy<'a, impl Fn(&Lease, &ReadRequest)
        -> Result<(ShipContext, u64), DeliveryError> + 'a> {
        NativeMemberPolicy {
            registry, catalog, pin,
            authenticate: move |lease: &Lease, operation: &ReadRequest| self.authenticate(registry, lease, operation),
        }
    }
}

fn independent_peer(supervisor_uid: u32, bridge_uid: u32) -> bool {
    supervisor_uid != 0 && bridge_uid != 0 && supervisor_uid != bridge_uid
}

/// The service accepts only one separately pinned, local non-root Bridge
/// process and one configured resource. The caller owns the listener and
/// the real independent provider. No raw signing or alternate routing API.
pub fn serve_peer(
    stream: UnixStream,
    bridge_uid: u32,
    bridge_pid: NonZeroU32,
    pin: &RoutePin,
    kind: AuthorityKind,
    closure_mode: ClosureMode,
    policy: &dyn SupervisorPolicy,
    fresh: impl FnOnce(&InventoryResource) -> Result<AuthorityMaterial, DeliveryError>,
) -> Result<(), DeliveryError> {
    let peer = rustix::net::sockopt::socket_peercred(&stream)
        .map_err(|_| DeliveryError::Transport)?;
    // A same-UID Bridge could read the supervisor's protected approval
    // credentials or signing material. Exact peer PID alone is insufficient
    // custody isolation. Require separate non-root operating identities.
    let supervisor_uid = rustix::process::geteuid().as_raw();
    if !independent_peer(supervisor_uid, bridge_uid)
        || bridge_pid.get() == std::process::id()
        || peer.uid.as_raw() != bridge_uid
        || u32::try_from(peer.pid.as_raw_pid()).ok() != Some(bridge_pid.get())
    {
        return Err(DeliveryError::Transport);
    }
    let mut wire = Wire::new(stream);
    let Request::Fresh { resource, kind: requested, closure_mode: requested_mode } = wire.receive()? else {
        return Err(DeliveryError::Signer);
    };
    if resource != pin.resource || requested != kind
        || !closure_mode.permits(kind) || closure_mode != requested_mode
    {
        return Err(DeliveryError::Signer);
    }
    let mut material = fresh(&resource)?;
    let observation = &material.observation;
    let checked = now()?;
    if observation.id.is_nil() || observation.ship != resource.ship_id
        || observation.resource != resource.id || observation.connector != pin.connector
        || observation.generation != pin.generation || observation.host_identity != pin.independent_host
        || observation.observed_at > checked || checked - observation.observed_at > 5
        || checked >= observation.expires || material.issuer.public_key() != pin.issuer_key
        || material.dispatch.public_key() != pin.dispatch_key
        || pin.issuer_key == pin.dispatch_key || pin.observation_key == pin.issuer_key
        || pin.observation_key == pin.dispatch_key
    {
        return Err(DeliveryError::Signer);
    }
    arcum_domain::verify_execution_outcome(&pin.observation_key,
        &observation_bytes(observation), &material.signature).map_err(|_| DeliveryError::Signer)?;
    wire.send(&Reply::Fresh {
        worker_pid: material.worker_pid.get(),
        observation: observation.clone(),
        signature: material.signature.to_vec(),
        issuer: pin.issuer_key,
        dispatcher: pin.dispatch_key,
    })?;
    let Request::Lease { lease, operation } = wire.receive()? else {
        return Err(DeliveryError::Signer);
    };
    let b = &lease.binding;
    let checked = now()?;
    if !operation_shape_valid(&lease, &operation) || lease.nonce.is_nil() || b.ship != resource.ship_id || b.resource != resource.id
        || b.resource_revision != resource.revision || b.connector != pin.connector
        || b.connector_generation != pin.generation || !kind.permits(b.capability)
        || lease.issued_at > checked || checked >= lease.expires_at
        || lease.expires_at > observation.expires
    {
        return Err(DeliveryError::Signer);
    }
    policy.authorize_lease(&lease, &operation, observation, &material.signature)?;
    if now()? >= lease.expires_at { return Err(DeliveryError::Clock); }
    let signature = material.issuer.sign_lease_for(&lease, &operation)?;
    arcum_domain::verify_execution_outcome(&pin.issuer_key, &lease.signing_bytes(), &signature)
        .map_err(|_| DeliveryError::Signer)?;
    wire.send(&Reply::Signature(signature.to_vec()))?;
    let Request::Dispatch(dispatch) = wire.receive()? else {
        return Err(DeliveryError::Signer);
    };
    let bytes = dispatch.signing_bytes().map_err(|_| DeliveryError::Signer)?;
    if dispatch.lease != lease || dispatch.operation != operation || now()? >= lease.expires_at {
        return Err(DeliveryError::Signer);
    }
    policy.authorize_claim(&dispatch, &signature, observation, &material.signature)?;
    if now()? >= lease.expires_at { return Err(DeliveryError::Clock); }
    let signed = material.dispatch.sign_dispatch(&dispatch)?;
    arcum_domain::verify_execution_outcome(&pin.dispatch_key, &bytes, &signed)
        .map_err(|_| DeliveryError::Signer)?;
    wire.send(&Reply::Signature(signed.to_vec()))?;
    let Request::Bind(bound) = wire.receive()? else {
        return Err(DeliveryError::Unconfirmed);
    };
    if bound != dispatch || now()? >= lease.expires_at
        || !material.observer.bind_authenticated_dispatch(&dispatch, &signature, &signed)
    {
        return Err(DeliveryError::Unconfirmed);
    }
    wire.send(&Reply::Accepted)?;
    // A Console transport currently lacks a qualified independent final
    // receipt. EOF is uncertainty; no successful close is synthesized.
    let Request::Closed { dispatch: closed, reply } = wire.receive()? else {
        return Err(DeliveryError::Unconfirmed);
    };
    if closed != dispatch || reply.verify(&dispatch, &pin.observation_key, now()?).is_err()
        || !material.observer.independently_closed(&dispatch, &reply)
    {
        return Err(DeliveryError::Unconfirmed);
    }
    wire.send(&Reply::Accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_supervisor_rejects_root_and_shared_operating_identity() {
        assert!(independent_peer(1001, 1002));
        assert!(!independent_peer(1001, 1001));
        assert!(!independent_peer(0, 1002));
        assert!(!independent_peer(1001, 0));
    }

    #[test]
    fn partial_frame_progress_cannot_extend_custody_deadline() {
        let (mut stream, mut peer) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..30 {
                if peer.write_all(b"x").is_err() { break; }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        let mut framed = FrameIo { stream: &mut stream, end: start + Duration::from_millis(50) };
        let error = framed.read_exact(&mut [0; 30]).unwrap_err();
        assert!(matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock));
        assert!(start.elapsed() < Duration::from_millis(250));
        drop(stream);
        writer.join().unwrap();
    }

    #[test]
    fn remote_signer_cannot_sign_arbitrary_bytes() {
        let session = Arc::new(Mutex::new(None));
        let mut signer = RemoteSigner { session, key: [1; 32], issuer: true };
        assert!(matches!(signer.sign(b"arbitrary"), Err(DeliveryError::Signer)));
    }
    #[test]
    fn private_frame_refuses_oversize_and_wrong_message() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(&((MAX_FRAME as u32) + 1).to_be_bytes()).unwrap();
        assert!(receive::<Request>(&mut b).is_err());
        assert!(!AuthorityKind::Files.permits(Capability::TerminalOpen));
        assert!(!AuthorityKind::Console.permits(Capability::FilesWrite));
    }
}
