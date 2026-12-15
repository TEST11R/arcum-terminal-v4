//! Explicit lab transport for a single pinned Bridge resource.
//! V4 still owns admission, dispatch signatures, independent closure and receipts.
use super::*;
use mh_sdk::worker::workflow::application::{
    exchange_validated, ApplicationClient, ApplicationClientSession, ApplicationError, KeyProvider,
    OpenRoute, MAX_APPLICATION_BYTES,
};
use std::{
    collections::HashMap,
    future::Future,
    io::{self, Cursor},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ApplicationClientSession, ApplicationError>> + Send + 'a>>;
trait PinnedReconnect: Send + Sync {
    fn connect(&self) -> ConnectFuture<'_>;
}
impl<P: KeyProvider + Send + Sync + 'static> PinnedReconnect for ApplicationClient<P> {
    fn connect(&self) -> ConnectFuture<'_> {
        Box::pin(async move {
            ApplicationClient::connect(self)
                .await
                .map_err(|_| ApplicationError::Transport)
        })
    }
}
struct SessionSlot {
    session: Option<ApplicationClientSession>,
    opened: Instant,
    completed: u32,
}

pub struct LaboratoryFiles {
    pub(crate) evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    device_key: [u8; 32],
    session: Arc<Mutex<SessionSlot>>,
    reconnect: Option<Arc<dyn PinnedReconnect>>,
    handle: tokio::runtime::Handle,
}
impl LaboratoryFiles {
    fn validate_pin(
        evidence: &super::unix_runtime::ScopedUnixFileRuntime,
        resource: &InventoryResource,
        connector: Uuid,
        generation: u64,
        device_key: [u8; 32],
        handle: &tokio::runtime::Handle,
    ) -> Result<(), DeliveryError> {
        if !evidence.matches_worker_pin(resource, connector, generation, &device_key)
            || handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread
        {
            return Err(DeliveryError::Transport);
        }
        Ok(())
    }

    /// The embedding supplies the authenticated, operator-pinned ANP session.
    /// Never select a peer from a browser request.
    pub fn new(
        evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
        resource: InventoryResource,
        connector: Uuid,
        generation: u64,
        device_key: [u8; 32],
        session: ApplicationClientSession,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, DeliveryError> {
        Self::validate_pin(&evidence, &resource, connector, generation, device_key, &handle)?;
        Ok(Self {
            evidence,
            resource,
            connector,
            generation,
            device_key,
            session: Arc::new(Mutex::new(SessionSlot {
                session: Some(session),
                opened: Instant::now(),
                completed: 0,
            })),
            reconnect: None,
            handle,
        })
    }

    /// Configure one operator-pinned client. The first dial happens during
    /// dispatch, so a destination outage cannot block Bridge construction.
    pub async fn from_pinned_client<P: KeyProvider + Send + Sync + 'static>(
        evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
        resource: InventoryResource,
        connector: Uuid,
        generation: u64,
        device_key: [u8; 32],
        client: Arc<ApplicationClient<P>>,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, DeliveryError> {
        Self::configured(evidence, resource, connector, generation, device_key, client, handle)
    }

    /// Synchronous construction for trusted startup; dial only on dispatch.
    pub fn configured<P: KeyProvider + Send + Sync + 'static>(
        evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
        resource: InventoryResource,
        connector: Uuid,
        generation: u64,
        device_key: [u8; 32],
        client: Arc<ApplicationClient<P>>,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, DeliveryError> {
        Self::validate_pin(&evidence, &resource, connector, generation, device_key, &handle)?;
        Ok(Self {
            evidence,
            resource,
            connector,
            generation,
            device_key,
            session: Arc::new(Mutex::new(SessionSlot {
                session: None,
                opened: Instant::now(),
                completed: 0,
            })),
            reconnect: Some(client),
            handle,
        })
    }
}
impl FileRuntime for LaboratoryFiles {
    fn available(&self, r: &InventoryResource) -> bool {
        *r == self.resource
            && self
                .session
                .try_lock()
                .is_ok_and(|s| s.session.is_some() || self.reconnect.is_some())
    }
    fn open(&self, r: &InventoryResource) -> Result<Channel, DeliveryError> {
        if !self.available(r) {
            return Err(DeliveryError::Transport);
        }
        // Reuse the existing exact-resource and signature checks without
        // constructing a local Unix channel for an ANP-only exchange.
        let (pin, authority) = self.evidence.verified_material(r)?;
        if authority.observation.connector != self.connector
            || authority.observation.generation != self.generation
        {
            return Err(DeliveryError::Signer);
        }
        let stream = Box::new(Exchange {
            resource: r.clone(),
            connector: self.connector,
            generation: self.generation,
            device_key: self.device_key,
            expires: authority.observation.expires,
            handle: self.handle.clone(),
            session: self.session.clone(),
            reconnect: self.reconnect.clone(),
            outbound: Some(Vec::new()),
            inbound: None,
        });
        Ok(Channel {
            observation: authority.observation,
            signature: authority.signature,
            independent_host: pin.independent_host,
            allocation: None,
            issuer: authority.issuer,
            dispatch: authority.dispatch,
            observer: authority.observer,
            stream,
        })
    }
}
/// Exact resource routes supplied by the trusted startup factory for one Ship.
pub struct LaboratoryFileRoutes {
    routes: HashMap<Uuid, LaboratoryFiles>,
    registry: Option<ShipRuntimeRegistry>,
}

impl LaboratoryFileRoutes {
    pub fn new(
        ship: Uuid,
        providers: impl IntoIterator<Item = LaboratoryFiles>,
    ) -> Result<Self, DeliveryError> {
        if ship.is_nil() {
            return Err(DeliveryError::Transport);
        }
        let mut routes = HashMap::new();
        for provider in providers {
            if provider.resource.ship_id != ship
                || routes.len() >= crate::native_peer_channel::MAX_PINNED_ROUTES
                || routes.insert(provider.resource.id, provider).is_some()
            {
                return Err(DeliveryError::Transport);
            }
        }
        if routes.is_empty() {
            return Err(DeliveryError::Transport);
        }
        Ok(Self { routes, registry: None })
    }

    /// Operational composition retains the native enrollment registry so a
    /// route revoked after startup cannot begin another ANP file exchange.
    pub fn retain_registry(&mut self, registry: &ShipRuntimeRegistry) -> Result<(), DeliveryError> {
        self.verify_registry(registry)?;
        self.registry = Some(registry.clone());
        Ok(())
    }

    /// Verify each configured route against current native enrollment and
    /// binding before mounting the provider in the ordinary startup factory.
    /// This is a route identity check, not a grant or liveness observation.
    pub fn verify_registry(
        &self,
        registry: &ShipRuntimeRegistry,
    ) -> Result<(), DeliveryError> {
        use arcum_domain::execution_authority::Capability;
        for provider in self.routes.values() {
            let pin = provider.evidence.pin(&provider.resource)
                .ok_or(DeliveryError::Transport)?;
            if !provider.evidence.matches_worker_pin(
                &provider.resource, provider.connector, provider.generation, &provider.device_key,
            ) {
                return Err(DeliveryError::Transport);
            }
            pin.verify_registry(registry, &[Capability::FilesRead, Capability::FilesWrite])?;
        }
        Ok(())
    }

    fn route(&self, resource: &InventoryResource) -> Option<&LaboratoryFiles> {
        self.routes
            .get(&resource.id)
            .filter(|provider| provider.resource == *resource)
    }
}

impl FileRuntime for LaboratoryFileRoutes {
    fn available(&self, resource: &InventoryResource) -> bool {
        self.route(resource)
            .is_some_and(|provider| provider.available(resource))
    }

    fn open(&self, resource: &InventoryResource) -> Result<Channel, DeliveryError> {
        let provider = self.route(resource).ok_or(DeliveryError::Transport)?;
        if let Some(registry) = &self.registry {
            use arcum_domain::execution_authority::Capability;
            let pin = provider.evidence.pin(resource).ok_or(DeliveryError::Transport)?;
            pin.verify_registry(registry, &[Capability::FilesRead, Capability::FilesWrite])?;
        }
        provider.open(resource)
    }
}

struct Exchange {
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    device_key: [u8; 32],
    expires: u64,
    session: Arc<Mutex<SessionSlot>>,
    reconnect: Option<Arc<dyn PinnedReconnect>>,
    handle: tokio::runtime::Handle,
    outbound: Option<Vec<u8>>,
    inbound: Option<Cursor<Vec<u8>>>,
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
impl Write for Exchange {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let bytes = self.outbound.as_mut().ok_or_else(denied)?;
        if b.len() > MAX_APPLICATION_BYTES.saturating_sub(bytes.len()) {
            self.outbound = None;
            return Err(denied());
        }
        bytes.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        let bytes = self.outbound.take().ok_or_else(denied)?;
        let mut source = bytes.as_slice();
        let signed = arcum_domain::read_wire::receive_dispatch(&mut source)?;
        let d = &signed.dispatch;
        let binding = &d.lease.binding;
        if !source.is_empty()
            || binding.ship != self.resource.ship_id
            || binding.resource != self.resource.id
            || binding.resource_revision != self.resource.revision
            || binding.connector != self.connector
            || binding.connector_generation != self.generation
            || !is_file_operation(d.operation.kind())
        {
            return Err(denied());
        }
        let expires = self.expires.min(d.lease.expires_at);
        let remaining = expires
            .checked_sub(now().map_err(|_| denied())?)
            .filter(|v| *v > 0)
            .ok_or_else(denied)?;
        let dest = self.connector.simple().to_string();
        let open = OpenRoute {
            service: "terminal",
            operation: "file",
            destination: &dest,
            capability: d.lease.nonce.as_bytes(),
        }
        .frame(1)
        .map_err(|_| denied())?;
        let mut slot = self.session.try_lock().map_err(|_| denied())?;
        // Rotate before the ANP five-minute / 128-exchange limits. The caller
        // supplied session-only constructor keeps its original fail-closed behavior.
        if self.reconnect.is_some()
            && (slot.opened.elapsed() >= Duration::from_secs(240) || slot.completed >= 120)
        {
            slot.session.take();
        }
        let previous = slot.session.take();
        let previous_was_empty = previous.is_none();
        // A new session is established only before a new dispatch. An uncertain
        // exchange is never replayed, and a failed session stays retired.
        let (session, response) = self
            .handle
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(remaining), async {
                    let mut session = match previous {
                        Some(session) => session,
                        None => tokio::time::timeout(
                            Duration::from_secs(10),
                            self.reconnect
                                .as_ref()
                                .ok_or(ApplicationError::Transport)?
                                .connect(),
                        )
                        .await
                        .map_err(|_| ApplicationError::Transport)??,
                    };
                    if now().map_err(|_| ApplicationError::Denied)? >= expires {
                        return Err(ApplicationError::Denied);
                    }
                    let response = exchange_validated(&mut session, &open, &bytes, |response| {
                        let mut raw = response;
                        let reply = arcum_domain::read_wire::receive_reply(&mut raw)
                            .map_err(|_| ApplicationError::Denied)?;
                        let checked = now().map_err(|_| ApplicationError::Denied)?;
                        if !raw.is_empty() || checked >= expires {
                            return Err(ApplicationError::Denied);
                        }
                        reply
                            .verify(d, &self.device_key, checked)
                            .map(|_| ())
                            .map_err(|_| ApplicationError::Denied)
                    })
                    .await?;
                    Ok::<_, ApplicationError>((session, response))
                })
                .await
            })
            .map_err(|_| denied())?
            .map_err(|_| denied())?;
        let mut raw = response.as_slice();
        let reply = arcum_domain::read_wire::receive_reply(&mut raw)?;
        let checked = now().map_err(|_| denied())?;
        if !raw.is_empty() || checked >= expires {
            return Err(denied());
        }
        reply.receipt.matches(d, &reply.output, checked)?;
        if previous_was_empty {
            slot.opened = Instant::now();
            slot.completed = 0;
        }
        slot.completed = slot.completed.saturating_add(1);
        slot.session = Some(session);
        self.inbound = Some(Cursor::new(response));
        Ok(())
    }
}
impl Read for Exchange {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.inbound.as_mut().ok_or_else(denied)?.read(b)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod startup_route_tests {
    use super::*;
    use crate::native_files::unix_runtime::{
        AuthorityMaterial, FileAuthorityProvider, RoutePin, ScopedUnixFileRuntime,
    };
    use crate::native_peer_channel::UnixPeerRoute;
    use arcum_domain::inventory::ResourceType;

    struct NoAuthority;
    impl FileAuthorityProvider for NoAuthority {
        fn fresh(&self, _: &InventoryResource) -> Result<AuthorityMaterial, DeliveryError> {
            Err(DeliveryError::Signer)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_routes_require_exact_ship_resource_and_generation() {
        let ship = Uuid::new_v4();
        let resource = InventoryResource {
            id: Uuid::new_v4(),
            ship_id: ship,
            resource_type: ResourceType { id: "server".into(), version: 1 },
            name: "lab".into(),
            revision: 1,
        };
        let connector = Uuid::new_v4();
        let evidence = Arc::new(ScopedUnixFileRuntime::new(
            [RoutePin {
                resource: resource.clone(),
                connector,
                generation: 2,
                independent_host: [1; 32],
                observation_key: [2; 32],
                issuer_key: [3; 32],
                dispatch_key: [4; 32],
                channel: UnixPeerRoute::new(
                    "/unused-test-socket".into(),
                    1000,
                    Duration::from_secs(1),
                ).unwrap(),
            }],
            Arc::new(NoAuthority),
        ).unwrap());
        let handle = tokio::runtime::Handle::current();
        assert!(LaboratoryFiles::validate_pin(&evidence, &resource, connector, 2, [2; 32], &handle).is_ok());
        assert!(LaboratoryFiles::validate_pin(&evidence, &resource, connector, 2, [5; 32], &handle).is_err());
        assert!(LaboratoryFiles::validate_pin(&evidence, &resource, connector, 1, [2; 32], &handle).is_err());
        assert!(LaboratoryFiles::validate_pin(&evidence, &resource, Uuid::new_v4(), 2, [2; 32], &handle).is_err());
        assert!(LaboratoryFiles::validate_pin(&evidence, &resource, connector, 2, [3; 32], &handle).is_err());
        let provider = || LaboratoryFiles {
            evidence: evidence.clone(),
            resource: resource.clone(),
            connector,
            generation: 2,
            device_key: [2; 32],
            session: Arc::new(Mutex::new(SessionSlot {
                session: None, opened: Instant::now(), completed: 0,
            })),
            reconnect: None,
            handle: handle.clone(),
        };
        assert!(LaboratoryFileRoutes::new(Uuid::new_v4(), [provider()]).is_err());
        assert!(LaboratoryFileRoutes::new(ship, [provider(), provider()]).is_err());
        assert!(LaboratoryFileRoutes::new(ship, []).is_err());
        let routes = LaboratoryFileRoutes::new(ship, [provider()]).unwrap();
        assert!(routes.route(&resource).is_some());
        let mut stale = resource.clone();
        stale.revision += 1;
        assert!(routes.route(&stale).is_none());
        assert!(routes.open(&stale).is_err());
        assert!(!routes.available(&resource));
    }
}
