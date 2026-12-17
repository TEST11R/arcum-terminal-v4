//! Browser file operations through the native exact-lease delivery path.
//! A qualified transport supplies independent host/closure evidence and distinct
//! signing custody. No fallback to the control plane filesystem.
use crate::native_delivery::{self, DeliveryError, DispatchSigner, TerminalObserver};
use arcum_domain::{
    common_authority::AllocationPin,
    execution_authority::{verify_exact_lease, Lease},
    inventory::InventoryResource,
    read_wire::ResultState,
    ship::ShipContext,
    typed_read::{OperationKind, ReadRequest},
};
use arcum_store::ship_authority::{
    leases::Phase,
    runtime_registry::{Catalog, HostObservation, ReadQuery, ShipRuntimeRegistry},
};
use std::{
    io::{Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub trait FileStream: Read + Write + Send {}
impl<T: Read + Write + Send> FileStream for T {}
pub struct Channel {
    pub observation: HostObservation,
    pub signature: [u8; 64],
    pub independent_host: [u8; 32],
    pub allocation: Option<AllocationPin>,
    pub issuer: Box<dyn DispatchSigner + Send>,
    pub dispatch: Box<dyn DispatchSigner + Send>,
    pub observer: Box<dyn TerminalObserver + Send>,
    pub stream: Box<dyn FileStream>,
}
pub trait FileRuntime: Send + Sync {
    #[cfg(feature = "mini-horizon-v2-client")]
    fn v2(&self) -> Option<&crate::native_v2::Client> {
        None
    }
    /// Readiness is a deployment signal, not authorization.
    fn available(&self, resource: &InventoryResource) -> bool;
    /// Opens a confidential, bounded channel pinned to the registered device.
    /// No caller-supplied network destination, keys or file root.
    fn open(&self, resource: &InventoryResource) -> Result<Channel, DeliveryError>;
}
struct Signer<'a>(&'a mut (dyn DispatchSigner + Send));
impl DispatchSigner for Signer<'_> {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }
    fn sign(&mut self, b: &[u8]) -> Result<[u8; 64], DeliveryError> {
        self.0.sign(b)
    }
    fn sign_lease(&mut self, lease: &Lease) -> Result<[u8; 64], DeliveryError> {
        self.0.sign_lease(lease)
    }
    fn sign_lease_for(&mut self, lease: &Lease, operation: &ReadRequest) -> Result<[u8; 64], DeliveryError> {
        self.0.sign_lease_for(lease, operation)
    }
    fn sign_dispatch(&mut self, dispatch: &arcum_domain::typed_read::ReadDispatch) -> Result<[u8; 64], DeliveryError> {
        self.0.sign_dispatch(dispatch)
    }
}
struct Observer<'a>(&'a mut (dyn TerminalObserver + Send));
impl TerminalObserver for Observer<'_> {
    fn bind_dispatch(&mut self, dispatch: &arcum_domain::typed_read::ReadDispatch) -> bool {
        self.0.bind_dispatch(dispatch)
    }

    fn independently_closed(
        &mut self,
        d: &arcum_domain::typed_read::ReadDispatch,
        r: &arcum_domain::read_wire::SignedReply,
    ) -> bool {
        self.0.independently_closed(d, r)
    }
}
fn now() -> Result<u64, DeliveryError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|x| x.as_secs())
        .map_err(|_| DeliveryError::Clock)
}

fn open_before_expiry<T>(
    expires: u64,
    clock: impl Fn() -> Result<u64, DeliveryError>,
    open: impl FnOnce() -> Result<T, DeliveryError>,
) -> Result<(T, u64), DeliveryError> {
    if clock()? >= expires {
        return Err(DeliveryError::Clock);
    }
    let channel = open()?;
    let opened_at = clock()?;
    if opened_at >= expires {
        return Err(DeliveryError::Clock);
    }
    Ok((channel, opened_at))
}
pub fn is_file_operation(k: OperationKind) -> bool {
    matches!(
        k,
        OperationKind::DirectoryList
            | OperationKind::FileStat
            | OperationKind::FileRead
            | OperationKind::FileUpload
            | OperationKind::FileCreate
            | OperationKind::DirectoryCreate
            | OperationKind::DirectoryRemove
            | OperationKind::FileMove
            | OperationKind::FileReplace
            | OperationKind::FileSetMode
            | OperationKind::FileRemove
    )
}
pub struct Request<'a> {
    pub resource: &'a InventoryResource,
    pub tool: Uuid,
    pub grant: Uuid,
    pub operation: &'a ReadRequest,
    pub payload: &'a [u8],
    pub account_expires: u64,
    pub visibility_expires: u64,
}
pub fn execute(
    runtime: &dyn FileRuntime,
    registry: &ShipRuntimeRegistry,
    catalog: &Catalog<'_>,
    ctx: &ShipContext,
    r: Request<'_>,
) -> Result<Vec<u8>, DeliveryError> {
    execute_with_job(runtime, registry, catalog, ctx, r).map(|completed| completed.bytes)
}

pub(crate) struct CompletedFile {
    pub(crate) job: Uuid,
    pub(crate) bytes: Vec<u8>,
}

/// Directory listing and file stat remain authenticated Terminal metadata.
/// It does not select the compatibility backend or approve a V2 operation.
#[cfg(feature = "mini-horizon-v2-client")]
pub(crate) fn v2_file_requires_capture(kind: OperationKind) -> Result<bool, DeliveryError> {
    match kind {
        OperationKind::DirectoryList | OperationKind::FileStat => Ok(false),
        OperationKind::FileRead => Ok(true),
        _ => Err(DeliveryError::Transport),
    }
}

pub(crate) fn execute_with_job(
    runtime: &dyn FileRuntime,
    registry: &ShipRuntimeRegistry,
    catalog: &Catalog<'_>,
    ctx: &ShipContext,
    r: Request<'_>,
) -> Result<CompletedFile, DeliveryError> {
    if r.resource.resource_type.id != "server"
        || !is_file_operation(r.operation.kind())
        || !runtime.available(r.resource)
    {
        return Err(DeliveryError::Transport);
    }
    #[cfg(feature = "mini-horizon-v2-client")]
    let (client, stat_client) = match runtime.v2() {
        Some(client) if v2_file_requires_capture(r.operation.kind())? => (Some(client), None),
        Some(client) if r.operation.kind() == OperationKind::FileStat => (None, Some(client)),
        Some(_) => (None, None),
        None => (None, None),
    };
    r.operation
        .validate_payload(r.payload)
        .map_err(|_| DeliveryError::Receipt)?;
    let access_expires = r.account_expires.min(r.visibility_expires);
    let (mut c, n) = open_before_expiry(access_expires, now, || runtime.open(r.resource))?;
    let job = Uuid::new_v4();
    let query = ReadQuery {
        resource: r.resource.id,
        tool: r.tool,
        grant: r.grant,
        job,
        operation: r.operation,
        observation: &c.observation,
        observation_signature: &c.signature,
        independent_host_identity: c.independent_host,
        allocation: c.allocation.as_ref(),
        now: n,
    };
    let resolved = registry
        .resolve_operation(ctx, catalog, &query)
        .map_err(DeliveryError::Claim)?;
    // Prepare and atomically admit on one fenced native snapshot. The
    // lease clock starts after the authority read, not before it.
    #[cfg(feature = "mini-horizon-v2-client")]
    let mut admission = None;
    #[cfg(feature = "mini-horizon-v2-client")]
    let mut stat_lease = None;
    let (_, sig) = resolved.admit_member_signed(ctx, |current, issued_at| {
        if current.issuer_public_key != c.issuer.public_key()
            || current.issuer_public_key == c.dispatch.public_key()
        {
            return Err(DeliveryError::Signer);
        }
        let expires = current
            .valid_until
            .min(issued_at.saturating_add(current.max_lease_seconds.min(30)))
            .min(access_expires);
        if expires <= issued_at || now()? >= expires {
            return Err(DeliveryError::Clock);
        }
        let lease = Lease {
            binding: current.binding.clone(),
            nonce: Uuid::new_v4(),
            issued_at,
            expires_at: expires,
        };
        arcum_domain::execution_authority::verify_exact_lease_scope(&lease, current, now()?)
            .map_err(|_| DeliveryError::Signer)?;
        #[cfg(feature = "mini-horizon-v2-client")]
        if let Some(client) = client {
            admission = Some(client.admit(&lease.binding, r.operation).ok_or(DeliveryError::Signer)?);
            if now()? >= expires {
                return Err(DeliveryError::Clock);
            }
        }
        let sig = c.issuer.sign_lease_for(&lease, r.operation)?;
        verify_exact_lease(&lease, &sig, current, now()?).map_err(|_| DeliveryError::Signer)?;
        #[cfg(feature = "mini-horizon-v2-client")]
        if stat_client.is_some() {
            stat_lease = Some((lease.binding.clone(), lease.expires_at));
        }
        Ok((lease, sig))
    })?;
    // Admission changes the native fence. Re-resolve rather than reuse the
    // snapshot; failed/uncertain dispatch remains a native job, never retried.
    let fresh = registry
        .resolve_operation(
            ctx,
            catalog,
            &ReadQuery {
                now: now()?,
                ..query
            },
        )
        .map_err(DeliveryError::Claim)?;
    let result = native_delivery::deliver_operation_member(
        &fresh,
        ctx,
        Uuid::new_v4(),
        &sig,
        &mut Signer(c.dispatch.as_mut()),
        &mut Observer(c.observer.as_mut()),
        &mut c.stream,
        r.payload,
    )?;
    if result.job.phase != Phase::Succeeded || result.reply.receipt.state != ResultState::Succeeded
    {
        return Err(DeliveryError::Receipt);
    }
    if now()? >= access_expires {
        return Err(DeliveryError::Clock);
    }
    let bytes = result.reply.output;
    #[cfg(feature = "mini-horizon-v2-client")]
    if let Some(client) = stat_client {
        let (binding, expires) = stat_lease.ok_or(DeliveryError::Receipt)?;
        let remaining = expires.checked_sub(now()?).ok_or(DeliveryError::Clock)?;
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(remaining))
            .ok_or(DeliveryError::Clock)?;
        client.remember_verified_stat(binding, r.operation, &bytes, deadline)
            .ok_or(DeliveryError::Receipt)?;
    }
    #[cfg(feature = "mini-horizon-v2-client")]
    let bytes = match (client, admission) {
        (Some(client), Some(admitted)) => client
            .capture(admitted, bytes)
            .ok_or(DeliveryError::Receipt)?,
        (None, None) => bytes,
        _ => return Err(DeliveryError::Receipt),
    };
    #[cfg(feature = "mini-horizon-v2-client")]
    if now()? >= access_expires {
        return Err(DeliveryError::Clock);
    }
    Ok(CompletedFile { job, bytes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[cfg(feature = "mini-horizon-v2-client")]
    #[test]
    fn native_v2_stat_is_metadata_but_reads_require_capture() {
        assert!(matches!(v2_file_requires_capture(OperationKind::FileStat), Ok(false)));
        assert!(matches!(v2_file_requires_capture(OperationKind::FileRead), Ok(true)));
        assert!(matches!(v2_file_requires_capture(OperationKind::DirectoryList), Ok(false)));
        for unsupported in [OperationKind::FileUpload, OperationKind::FileRemove] {
            assert!(matches!(
                v2_file_requires_capture(unsupported),
                Err(DeliveryError::Transport)
            ));
        }
    }

    #[test]
    fn file_authority_expiring_during_open_is_denied() {
        let time = Cell::new(10);
        let result = open_before_expiry(11, || Ok(time.get()), || {
            time.set(11);
            Ok(())
        });
        assert!(matches!(result, Err(DeliveryError::Clock)));
        let result = open_before_expiry::<()>(11, || Ok(time.get()), || {
            panic!("expired authority must never attempt to open a channel");
        });
        assert!(matches!(result, Err(DeliveryError::Clock)));
    }
}

/// Independently supplied authority for one exact, already provisioned channel.
/// The provider is trusted deployment code, never a browser or connector payload.
#[cfg(target_os = "linux")]
pub mod unix_runtime {
    use super::*;
    use crate::native_peer_channel::UnixPeerRoute;
    use arcum_store::ship_authority::runtime_registry::observation_bytes;
    use std::{collections::HashMap, num::NonZeroU32, sync::Arc};

    pub struct AuthorityMaterial {
        /// Fresh exact worker process identity from trusted deployment custody.
        /// This is never supplied by a browser or by the worker itself.
        pub worker_pid: NonZeroU32,
        pub observation: HostObservation,
        pub signature: [u8; 64],
        pub issuer: Box<dyn DispatchSigner + Send>,
        pub dispatch: Box<dyn DispatchSigner + Send>,
        pub observer: Box<dyn TerminalObserver + Send>,
    }

    pub trait FileAuthorityProvider: Send + Sync {
        /// Ask provisioned independent host, lease, dispatch and closure
        /// providers for current evidence. Must not trust client input.
        fn fresh(&self, resource: &InventoryResource) -> Result<AuthorityMaterial, DeliveryError>;
    }

    /// Local non-rental lab connector pin. No wildcard paths or grants.
    pub struct RoutePin {
        pub resource: InventoryResource,
        pub connector: Uuid,
        pub generation: u64,
        pub independent_host: [u8; 32],
        pub observation_key: [u8; 32],
        pub issuer_key: [u8; 32],
        pub dispatch_key: [u8; 32],
        pub channel: UnixPeerRoute,
    }

    impl RoutePin {
        /// Shared startup check for the exact brought-in enrollment. This
        /// supplies neither a grant nor a fresh operation observation.
        pub fn verify_registry(
            &self,
            registry: &ShipRuntimeRegistry,
            capabilities: &[arcum_domain::execution_authority::Capability],
        ) -> Result<(), DeliveryError> {
            use arcum_store::ship_authority::runtime_registry::RuntimeRoutePin;
            registry.verify_brought_in_runtime_route(&RuntimeRoutePin {
                resource: &self.resource,
                connector: self.connector,
                generation: self.generation,
                host_identity: self.independent_host,
                enrolled_key: self.observation_key,
                issuer_key: self.issuer_key,
                capabilities,
            }).map_err(DeliveryError::Claim)
        }
    }

    pub struct ScopedUnixFileRuntime {
        routes: HashMap<Uuid, RoutePin>,
        trust: Arc<dyn FileAuthorityProvider>,
    }

    impl ScopedUnixFileRuntime {
        pub fn new(
            pins: impl IntoIterator<Item = RoutePin>,
            trust: Arc<dyn FileAuthorityProvider>,
        ) -> Result<Self, DeliveryError> {
            let mut routes = HashMap::new();
            for p in pins {
                let keys = [p.observation_key, p.issuer_key, p.dispatch_key];
                if p.resource.id.is_nil()
                    || p.resource.ship_id.is_nil()
                    || p.resource.revision == 0
                    || p.resource.resource_type.id != "server"
                    || p.resource.resource_type.version == 0
                    || p.connector.is_nil()
                    || p.generation == 0
                    || p.independent_host == [0; 32]
                    || keys.contains(&[0; 32])
                    || keys[0] == keys[1]
                    || keys[0] == keys[2]
                    || keys[1] == keys[2]
                    || routes.len() >= crate::native_peer_channel::MAX_PINNED_ROUTES
                    || routes.insert(p.resource.id, p).is_some()
                {
                    return Err(DeliveryError::Transport);
                }
            }
            if routes.is_empty() {
                return Err(DeliveryError::Transport);
            }
            Ok(Self { routes, trust })
        }

        /// Mount only routes checked against current native enrollment.
        /// The deployment must still supply independent per-operation authority.
        pub fn new_with_registry(
            registry: &ShipRuntimeRegistry,
            pins: impl IntoIterator<Item = RoutePin>,
            trust: Arc<dyn FileAuthorityProvider>,
        ) -> Result<Self, DeliveryError> {
            use arcum_domain::execution_authority::Capability;
            let runtime = Self::new(pins, trust)?;
            for pin in runtime.routes.values() {
                pin.verify_registry(registry, &[Capability::FilesRead, Capability::FilesWrite])?;
            }
            Ok(runtime)
        }

        pub(super) fn pin(&self, r: &InventoryResource) -> Option<&RoutePin> {
            self.routes.get(&r.id).filter(|p| p.resource == *r)
        }

        // The same enrolled key verifies both the host observation and the
        // Horizon response. Do not acknowledge a reply under a different key
        // than the registry will accept when closing the job.
        #[cfg(feature = "horizon-lab")]
        pub(super) fn matches_worker_pin(
            &self,
            resource: &InventoryResource,
            connector: Uuid,
            generation: u64,
            public_key: &[u8; 32],
        ) -> bool {
            self.pin(resource).is_some_and(|pin| {
                pin.connector == connector
                    && pin.generation == generation
                    && &pin.observation_key == public_key
            })
        }

        // Validate the independently supplied evidence before constructing any
        // transport. The ANP caller does not need a deferred Unix stream.
        pub(super) fn verified_material(
            &self,
            resource: &InventoryResource,
        ) -> Result<(&RoutePin, AuthorityMaterial), DeliveryError> {
            let p = self.pin(resource).ok_or(DeliveryError::Transport)?;
            let a = self.trust.fresh(resource)?;
            let observed = &a.observation;
            let time = now()?;
            if observed.id.is_nil()
                || observed.ship != resource.ship_id
                || observed.resource != resource.id
                || observed.connector != p.connector
                || observed.generation != p.generation
                || observed.host_identity != p.independent_host
                || observed.observed_at > time
                || time - observed.observed_at > 5
                || time >= observed.expires
                || a.issuer.public_key() != p.issuer_key
                || a.dispatch.public_key() != p.dispatch_key
            {
                return Err(DeliveryError::Signer);
            }
            arcum_domain::verify_execution_outcome(
                &p.observation_key,
                &observation_bytes(observed),
                &a.signature,
            )
            .map_err(|_| DeliveryError::Signer)?;
            Ok((p, a))
        }
    }

    impl FileRuntime for ScopedUnixFileRuntime {
        fn available(&self, resource: &InventoryResource) -> bool {
            self.pin(resource).is_some()
        }

        fn open(&self, resource: &InventoryResource) -> Result<Channel, DeliveryError> {
            let (p, a) = self.verified_material(resource)?;
            Ok(Channel {
                observation: a.observation,
                signature: a.signature,
                independent_host: p.independent_host,
                allocation: None,
                issuer: a.issuer,
                dispatch: a.dispatch,
                observer: a.observer,
                stream: Box::new(p.channel.deferred(Some(a.worker_pid))),
            })
        }
    }
}

#[cfg(all(feature="horizon-lab",target_os="linux"))]
pub mod horizon;
