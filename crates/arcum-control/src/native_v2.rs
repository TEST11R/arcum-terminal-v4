//! Terminal boundary for an explicitly provisioned, persistent native V2 client.
//! Terminal still owns Ship admission, transport, verified receipt and closure.
//! The SDK never receives a path to open or a credential for the connector.
use crate::native_delivery::DeliveryError;
use crate::native_files::{Channel, FileRuntime};
use arcum_domain::{
    execution_authority::Binding as LeaseBinding, inventory::InventoryResource,
    typed_read::ReadRequest,
};
use mini_horizon_v2::{
    bindings::{BindRequest, Binding, OperationAuthority, ResourceScope},
    bootstrap::{AppVerifier, Manifest, RegistrationView},
    contracts::{AppResourceId, CapabilityId, OperationId},
    local_runtime::{LocalRuntime, NativeCapturedExactSubmission, NativeCapturedWindowSubmission},
    native_host::{HostCapacity, NativeHost},
    tasks::{SnapshotRead, SnapshotReadMode, Start, TaskState},
};
use std::{
    io,
    num::{NonZeroU64, NonZeroUsize},
    sync::{
        mpsc::{sync_channel, SyncSender},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use uuid::Uuid;

/// Supplied by trusted startup, never parsed from a File Manager request.
pub struct Deployment {
    pub manifest: Manifest,
    pub pin: RegistrationView,
    pub evidence: Vec<u8>,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: NonZeroU64,
    pub tool: Uuid,
    pub tool_version: NonZeroU64,
    pub stat_tool: Uuid,
    pub stat_tool_version: NonZeroU64,
    pub scope: AppResourceId,
    pub capability: CapabilityId,
    pub operation: OperationId,
    pub timeout: Duration,
}

// Bounded local evidence, never an authorization or a transport credential.
struct ObservedStat {
    binding: LeaseBinding,
    request: ReadRequest,
    data: StatData,
    expires: Instant,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct StatData {
    identity: [u8; 32],
    size_bytes: u64,
}

type Work = Box<dyn FnOnce(&mut LocalRuntime<'_>, &Deployment) + Send>;
pub struct Client {
    queue: SyncSender<Work>,
    route: Arc<Deployment>,
    stat: Mutex<Option<ObservedStat>>,
    memory_budget: NonZeroU64,
}

/// A ready client backed by an authoritative installed registration.
/// The protected startup factory accepts this instead of a client created
/// from a fresh local enrolment.
pub struct InstalledClient(Client);

impl InstalledClient {
    pub(crate) fn into_client(self) -> Client {
        self.0
    }
}

pub(crate) struct Admission {
    binding: Binding,
    resource: ResourceScope,
    read: SnapshotRead,
    identity: [u8; 32],
    verified_identity: [u8; 32],
    key: NonZeroU64,
    deadline: Instant,
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

impl Client {
    pub(crate) fn matches_route(
        &self,
        ship: Uuid,
        resource: Uuid,
        connector: Uuid,
        generation: u64,
    ) -> bool {
        self.route.ship == ship
            && self.route.resource == resource
            && self.route.connector == connector
            && self.route.generation.get() == generation
    }

    /// The embedding loads the existing catalogue and provider observations.
    /// Never enroll, enable or qualify a provider as a side effect of selection.
    pub fn start<A, F>(
        route: Deployment,
        authority: A,
        cpu: NonZeroUsize,
        memory_budget: NonZeroU64,
        limit: NonZeroUsize,
        configure: F,
    ) -> io::Result<Self>
    where
        A: AppVerifier + OperationAuthority + Send + 'static,
        F: FnOnce(&mut LocalRuntime<'_>) -> io::Result<()> + Send + 'static,
    {
        if route.timeout.is_zero()
            || route.timeout > Duration::from_secs(30)
            || [
                route.ship,
                route.resource,
                route.connector,
                route.tool,
                route.stat_tool,
            ]
            .iter()
            .any(Uuid::is_nil)
        {
            return Err(denied());
        }
        let route = Arc::new(route);
        let d = route.clone();
        let (queue, rx) = sync_channel::<Work>(1);
        let (ready, started) = sync_channel(1);
        std::thread::Builder::new()
            .name("terminal-v2".into())
            .spawn(move || {
                // The trusted embedding supplies this allocatable budget.
                // Host detection deliberately does not infer it from RAM.
                let mut capacity = HostCapacity::detect();
                capacity.memory_bytes = Some(memory_budget.get());
                let host = NativeHost::new(capacity, cpu);
                let mut rt = LocalRuntime::with_native_host(&authority, &authority, host, limit);
                if configure(&mut rt).is_err() {
                    return;
                }
                // Verify exact resource readiness without dispatch. Admission
                // and capture still recheck authority for every operation.
                let Ok(client) = rt.client_for_pinned_deployment(&d.manifest, &d.evidence, &d.pin)
                else {
                    return;
                };
                if client
                    .bind_resource(
                        BindRequest {
                            capability: &d.capability,
                            operation: &d.operation,
                        },
                        ResourceScope {
                            id: d.scope.clone(),
                            generation: d.generation,
                        },
                    )
                    .is_err()
                    || ready.send(()).is_err()
                {
                    return;
                }
                while let Ok(work) = rx.recv() {
                    work(&mut rt, &d);
                }
            })?;
        started.recv_timeout(route.timeout).map_err(|_| denied())?;
        Ok(Self {
            queue,
            route,
            stat: Mutex::new(None),
            memory_budget,
        })
    }

    /// Start from a current installed deployment rather than reenrolling it.
    /// Provider configuration grants nothing; exact deployment and resource
    /// authority must both pass before the runtime is marked ready.
    pub fn start_installed<A, F>(
        route: Deployment,
        authority: A,
        cpu: NonZeroUsize,
        memory_budget: NonZeroU64,
        limit: NonZeroUsize,
        configure_providers: F,
    ) -> io::Result<InstalledClient>
    where
        A: AppVerifier + OperationAuthority + Send + 'static,
        F: FnOnce(&mut LocalRuntime<'_>) -> io::Result<()> + Send + 'static,
    {
        let manifest = route.manifest.clone();
        let evidence = route.evidence.clone();
        let expected = route.pin.clone();
        Self::start(route, authority, cpu, memory_budget, limit, move |rt| {
            configure_providers(rt)?;
            rt.attach_installed_client(&evidence, manifest, &expected)
                .map_err(|_| denied())?;
            Ok(())
        })
        .map(InstalledClient)
    }

    fn call<T: Send + 'static>(
        &self,
        deadline: Instant,
        f: impl FnOnce(&mut LocalRuntime<'_>, &Deployment) -> Option<T> + Send + 'static,
    ) -> Option<T> {
        let (tx, rx) = sync_channel(1);
        self.queue
            .try_send(Box::new(move |rt, d| {
                if Instant::now() < deadline {
                    let _ = tx.send(f(rt, d));
                }
            }))
            .ok()?;
        rx.recv_timeout(deadline.checked_duration_since(Instant::now())?)
            .ok()?
    }

    /// Native delivery calls this only after authenticated metadata and
    /// independent closure pass for this exact signed operation.
    pub(crate) fn remember_verified_stat(
        &self,
        binding: LeaseBinding,
        request: &ReadRequest,
        output: &[u8],
        expires: Instant,
    ) -> Option<()> {
        if !matches!(request, ReadRequest::FileStat { .. })
            || output.len() > 4096
            || expires <= Instant::now()
            || !self.matches_route(
                binding.ship,
                binding.resource,
                binding.connector,
                binding.connector_generation,
            )
            || binding.actor_kind != arcum_domain::execution_authority::Actor::Member
            || binding.capability != arcum_domain::execution_authority::Capability::FilesRead
            || binding.tool != self.route.stat_tool
            || binding.tool_version != self.route.stat_tool_version.get()
            || binding.operation_digest
                != arcum_domain::execution_authority::operation_digest(
                    &request.canonical_bytes().ok()?,
                )
        {
            return None;
        }
        let data: StatData = serde_json::from_slice(output).ok()?;
        if data.identity == [0; 32] {
            return None;
        }
        *self.stat.lock().ok()? = Some(ObservedStat {
            binding,
            request: request.clone(),
            data,
            expires,
        });
        Some(())
    }

    fn prior_stat(&self, lease: &LeaseBinding, operation: &ReadRequest) -> Option<[u8; 32]> {
        let slot = self.stat.lock().ok()?;
        let stat = slot.as_ref()?;
        let (
            ReadRequest::FileStat { path: old_path },
            ReadRequest::FileRead {
                path,
                offset,
                length,
                ..
            },
        ) = (&stat.request, operation)
        else {
            return None;
        };
        // These operations have separate grants and jobs. Every other
        // binding field must still match the current authenticated scope.
        let mut comparable = lease.clone();
        comparable.grant = stat.binding.grant;
        comparable.grant_revision = stat.binding.grant_revision;
        comparable.operation_digest = stat.binding.operation_digest;
        comparable.job = stat.binding.job;
        // Separately configured and verified operations may use different
        // tools. The actor, device, adapter and policy still match exactly.
        comparable.tool = stat.binding.tool;
        comparable.tool_version = stat.binding.tool_version;
        if stat.expires <= Instant::now()
            || old_path != path
            || comparable != stat.binding
            || offset.checked_add(u64::from(*length))? > stat.data.size_bytes
        {
            return None;
        }
        Some(stat.data.identity)
    }

    pub(crate) fn admit(&self, lease: &LeaseBinding, op: &ReadRequest) -> Option<Admission> {
        let deadline = Instant::now().checked_add(self.route.timeout)?;
        let d = &self.route;
        if lease.actor_kind != arcum_domain::execution_authority::Actor::Member
            || lease.capability != arcum_domain::execution_authority::Capability::FilesRead
            || lease.ship != d.ship
            || lease.resource != d.resource
            || lease.connector != d.connector
            || lease.connector_generation != d.generation.get()
            || lease.tool != d.tool
            || lease.tool_version != d.tool_version.get()
            || lease.job.is_nil()
        {
            return None;
        }
        let ReadRequest::FileRead {
            offset,
            length,
            expected_identity: Some(identity),
            ..
        } = *op
        else {
            return None;
        };
        if u64::try_from(length).ok()? > self.memory_budget.get() {
            return None;
        }
        let verified_identity = self.prior_stat(lease, op)?;
        if identity == [0; 32] || verified_identity != identity {
            return None;
        }
        let read = SnapshotRead {
            offset: usize::try_from(offset).ok()?,
            length: NonZeroUsize::new(length as usize)?,
        };
        let resource = ResourceScope {
            id: d.scope.clone(),
            generation: d.generation,
        };
        self.call(deadline, move |rt, d| {
            rt.collect_expired_tasks();
            let binding = rt
                .client_for_pinned_deployment(&d.manifest, &d.evidence, &d.pin)
                .ok()?
                .bind_resource(
                    BindRequest {
                        capability: &d.capability,
                        operation: &d.operation,
                    },
                    resource.clone(),
                )
                .ok()?;
            // V2 idempotency is local to this runtime. Do not truncate a Terminal UUID.
            let key = next_key()?;
            Some(Admission {
                binding,
                resource,
                read,
                identity,
                verified_identity,
                key,
                deadline,
            })
        })
    }

    // Called only after Terminal verifies the signed reply, independent
    // dispatch closure and native job success. Never repeat the device read.
    pub(crate) fn capture(&self, a: Admission, bytes: Vec<u8>) -> Option<Vec<u8>> {
        let deadline = a.deadline;
        if bytes.len() != a.read.length.get() {
            return None;
        }
        self.call(deadline, move |rt, d| {
            let m = &d.manifest;
            let e = d.evidence.as_slice();
            rt.client_for_pinned_deployment(m, e, &d.pin)
                .ok()?
                .verify_resource_binding(&a.binding, &a.resource)
                .ok()?;
            let ticket = rt
                .submit_native_captured_exact(
                    m,
                    e,
                    NativeCapturedExactSubmission {
                        window: NativeCapturedWindowSubmission {
                            resource: &a.resource,
                            binding: a.binding,
                            idempotency: a.key,
                            read: a.read,
                            bytes: &bytes,
                            deadline,
                        },
                        expected_file_identity: a.identity,
                        verified_file_identity: a.verified_identity,
                    },
                )
                .ok()?;
            let Start::Started(attempt) = rt
                .start_native_for_resource(m, e, &a.resource, &ticket)
                .ok()?
            else {
                return None;
            };
            if rt
                .finish_native_for_resource(m, e, &a.resource, &attempt)
                .ok()?
                != TaskState::Completed
            {
                return None;
            }
            let result = rt
                .client_for_pinned_deployment(m, e, &d.pin)
                .ok()?
                .read_snapshot_output(&a.resource, &ticket)
                .ok()??;
            if result.receipt.mode
                != (SnapshotReadMode::CapturedExact {
                    file_identity: a.identity,
                })
                || result.receipt.offset != a.read.offset
                || result.receipt.requested_length != a.read.length.get()
                || result.bytes.as_ref() != bytes.as_slice()
                || Instant::now() >= deadline
            {
                return None;
            }
            Some(result.bytes.to_vec())
        })
    }
}

fn next_key() -> Option<NonZeroU64> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NonZeroU64::new(
        NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .ok()?,
    )
}

struct Files {
    transport: Arc<dyn FileRuntime>,
    client: Client,
}
impl FileRuntime for Files {
    fn available(&self, r: &InventoryResource) -> bool {
        self.client.route.resource == r.id && self.transport.available(r)
    }
    fn open(&self, r: &InventoryResource) -> Result<Channel, DeliveryError> {
        if !self.available(r) {
            return Err(DeliveryError::Transport);
        }
        self.transport.open(r)
    }
    fn v2(&self) -> Option<&Client> {
        Some(&self.client)
    }
}

pub(crate) fn mount(
    ship: Uuid,
    transport: Arc<dyn FileRuntime>,
    client: Client,
) -> io::Result<Arc<dyn FileRuntime>> {
    if ship != client.route.ship || transport.v2().is_some() {
        return Err(denied());
    }
    Ok(Arc::new(Files { transport, client }))
}

/// Select V2 in the real Bridge provisioning callback, after Arcum Auth
/// and Ship registry validation. No configuration-only or V1 fallback.
pub async fn serve<F>(path: &std::path::Path, provision: F) -> io::Result<()>
where
    F: FnOnce(
            Uuid,
            arcum_store::ship_authority::runtime_registry::ShipRuntimeRegistry,
        ) -> io::Result<(Arc<dyn FileRuntime>, Client)>
        + Send
        + 'static,
{
    crate::native_runtime::serve_native_with_arcum_auth_runtimes(path, move |ship, registry| {
        let (transport, client) = provision(ship, registry)?;
        Ok((Some(mount(ship, transport, client)?), None))
    })
    .await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use arcum_domain::execution_authority::{Actor, Capability};
    use mini_horizon_v2::bindings::{BindingError, ProviderState, Scope};
    use mini_horizon_v2::bootstrap::{BootstrapError, Requirement, VerifiedApp};
    use mini_horizon_v2::contracts::*;
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicBool, Ordering};
    struct LabRuntimeAuthority {
        live: Arc<AtomicBool>,
        verified: VerifiedApp,
        resource: ResourceScope,
        manifest: Manifest,
        operation: &'static str,
        installed: Option<RegistrationView>,
    }

    impl AppVerifier for LabRuntimeAuthority {
        fn verify(
            &self,
            evidence: &[u8],
            manifest: &Manifest,
        ) -> Result<VerifiedApp, BootstrapError> {
            if evidence == b"stage-only test identity" && manifest == &self.manifest {
                Ok(self.verified.clone())
            } else {
                Err(BootstrapError::Denied)
            }
        }
        fn installed_registration(
            &self,
            identity: &VerifiedApp,
            manifest: &Manifest,
        ) -> Result<RegistrationView, BootstrapError> {
            if identity != &self.verified || manifest != &self.manifest {
                return Err(BootstrapError::Denied);
            }
            self.installed.clone().ok_or(BootstrapError::Denied)
        }
    }
    impl OperationAuthority for LabRuntimeAuthority {
        fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
            Err(BindingError::Denied)
        }
        fn resource_grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
            if self.live.load(Ordering::SeqCst)
                && scope.client == self.verified.client
                && scope.tenant == self.verified.tenant
                && scope.operation.as_str() == self.operation
                && scope.resource.as_ref() == Some(&self.resource)
            {
                Ok(NonZeroU64::MIN)
            } else {
                Err(BindingError::Denied)
            }
        }
    }

    pub(crate) fn setup(
        stale: bool,
        live: Arc<AtomicBool>,
    ) -> io::Result<(Client, LeaseBinding, ReadRequest)> {
        setup_mode(stale, live, false)
    }

    fn setup_mode(
        stale: bool,
        live: Arc<AtomicBool>,
        installed: bool,
    ) -> io::Result<(Client, LeaseBinding, ReadRequest)> {
        let tenant = TenantId::new("fixture.tenant").unwrap();
        let app = ClientId::new("fixture.terminal").unwrap();
        let publisher = PublisherId::new("fixture.publisher").unwrap();
        let capability = CapabilityId::new("arcum.host.snapshot").unwrap();
        let read_operation = "read-slice";
        let operation = OperationId::new(read_operation).unwrap();
        let provider = ProviderId::new("arcum.host.native").unwrap();
        let version = Version {
            major: NonZeroU32::MIN,
            minor: 0,
            patch: 0,
        };
        let versions = SupportedVersions::new(NonZeroU32::MIN, 0, 0).unwrap();
        let manifest = Manifest {
            client: ClientDescriptor {
                id: app.clone(),
                publisher: publisher.clone(),
                manifest_version: version,
            },
            requirements: vec![Requirement {
                capability: capability.clone(),
                versions,
                required: true,
                operations: [operation.clone()].into(),
            }],
        };

        let id = Uuid::new_v4;
        let op = ReadRequest::FileRead {
            path: "lab.txt".into(),
            offset: 0,
            length: 4,
            expected_identity: Some([77; 32]),
        };
        let lease = LeaseBinding {
            ship: id(),
            actor_kind: Actor::Member,
            actor: id(),
            membership_or_delegation: id(),
            authority_revision: 2,
            grant: id(),
            grant_revision: 3,
            policy_revision: 4,
            resource: id(),
            resource_revision: 5,
            connector: id(),
            connector_generation: 6,
            issuer: id(),
            issuer_generation: 7,
            tool: id(),
            tool_version: 8,
            adapter: id(),
            adapter_version: 9,
            capability: Capability::FilesRead,
            operation_digest: arcum_domain::execution_authority::operation_digest(
                &op.canonical_bytes().unwrap(),
            ),
            job: id(),
        };
        let resource = ResourceScope {
            id: AppResourceId::new("fixture.endpoint").unwrap(),
            generation: NonZeroU64::new(lease.connector_generation).unwrap(),
        };
        let verified = VerifiedApp {
            tenant: tenant.clone(),
            client: app,
            publisher,
        };
        let evidence = b"stage-only test identity";
        let current = RegistrationView {
            identity: verified.clone(),
            manifest_version: version,
            manifest_fingerprint: manifest.fingerprint().unwrap(),
            deployment_revision: NonZeroU64::new(if installed { 7 } else { 1 }).unwrap(),
        };
        let mut pin = current.clone();
        if stale {
            pin.deployment_revision = NonZeroU64::new(if installed { 6 } else { 2 }).unwrap();
        }
        let authority = LabRuntimeAuthority {
            live,
            verified,
            resource: resource.clone(),
            manifest: manifest.clone(),
            operation: read_operation,
            installed: installed.then_some(current),
        };
        let route = Deployment {
            manifest: manifest.clone(),
            pin,
            evidence: evidence.to_vec(),
            ship: lease.ship,
            resource: lease.resource,
            connector: lease.connector,
            generation: resource.generation,
            tool: lease.tool,
            tool_version: NonZeroU64::new(lease.tool_version).unwrap(),
            stat_tool: id(),
            stat_tool_version: NonZeroU64::new(17).unwrap(),
            scope: resource.id,
            capability: capability.clone(),
            operation: operation.clone(),
            timeout: Duration::from_secs(3),
        };
        let configure = move |runtime: &mut LocalRuntime<'_>| -> io::Result<()> {
            let (catalogue, bindings) = runtime.configure();
            catalogue
                .register_capability(
                    &tenant,
                    CapabilityDescriptor {
                        id: capability.clone(),
                        contract_version: version,
                        dependencies: Default::default(),
                    },
                )
                .unwrap();
            catalogue
                .register_provider(
                    &tenant,
                    ProviderDescriptor {
                        id: provider.clone(),
                        implementation_version: version,
                        capability: capability.clone(),
                        supports: versions,
                    },
                )
                .unwrap();
            bindings
                .register(&tenant, &provider, [operation.clone()].into())
                .unwrap();
            bindings
                .observe(&tenant, &provider, NonZeroU64::MIN, true, true)
                .unwrap();
            bindings
                .transition(&tenant, &provider, NonZeroU64::MIN, ProviderState::Enabled)
                .unwrap();
            bindings
                .require_resources(
                    &tenant,
                    &[BindRequest {
                        capability: &capability,
                        operation: &operation,
                    }],
                )
                .unwrap();

            if !installed {
                runtime.enroll_client(evidence, manifest).unwrap();
            }
            Ok(())
        };
        let cpu = NonZeroUsize::MIN;
        let memory = NonZeroU64::new(64).unwrap();
        let max = NonZeroUsize::new(8).unwrap();
        let client = if installed {
            Client::start_installed(route, authority, cpu, memory, max, configure)?.into_client()
        } else {
            Client::start(route, authority, cpu, memory, max, configure)?
        };
        Ok((client, lease, op))
    }

    #[test]
    fn installed_terminal_startup_preserves_the_existing_revision() {
        assert!(setup_mode(false, Arc::new(AtomicBool::new(true)), true).is_ok());
        assert!(setup_mode(true, Arc::new(AtomicBool::new(true)), true).is_err());
        assert!(setup_mode(false, Arc::new(AtomicBool::new(false)), true).is_err());
    }

    #[test]
    fn startup_requires_exact_resource_authority() {
        let no_grant = Arc::new(AtomicBool::new(false));
        assert!(matches!(
            setup(false, no_grant),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn pin_and_native_custody_are_required() {
        let live = Arc::new(AtomicBool::new(true));
        assert!(setup(true, live.clone()).is_err());
        let (client, mut lease, op) = setup(false, live.clone()).unwrap();
        assert!(client.admit(&lease, &op).is_none());
        let ReadRequest::FileRead { path, .. } = &op else {
            panic!("expected FileRead fixture")
        };
        let stat = ReadRequest::FileStat { path: path.clone() };
        let mut stat_binding = lease.clone();
        stat_binding.grant = Uuid::new_v4();
        assert_ne!(client.route.stat_tool, lease.tool);
        stat_binding.tool = client.route.stat_tool;
        stat_binding.tool_version = client.route.stat_tool_version.get();
        stat_binding.job = Uuid::new_v4();
        stat_binding.operation_digest =
            arcum_domain::execution_authority::operation_digest(&stat.canonical_bytes().unwrap());
        let metadata = serde_json::to_vec(&StatData {
            identity: [77; 32],
            size_bytes: 128,
        })
        .unwrap();
        client
            .remember_verified_stat(
                stat_binding,
                &stat,
                &metadata,
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        let mut wrong = lease.clone();
        wrong.tool_version += 1;
        assert!(client.admit(&wrong, &op).is_none());
        wrong = lease.clone();
        wrong.actor = Uuid::new_v4();
        assert!(client.admit(&wrong, &op).is_none());
        wrong = lease.clone();
        wrong.connector_generation += 1;
        assert!(client.admit(&wrong, &op).is_none());
        wrong = lease.clone();
        wrong.ship = Uuid::new_v4();
        assert!(client.admit(&wrong, &op).is_none());
        let mut too_large = op.clone();
        let ReadRequest::FileRead { length, .. } = &mut too_large else {
            panic!("expected FileRead fixture")
        };
        *length = 65;
        assert!(client.admit(&lease, &too_large).is_none());
        let a = client.admit(&lease, &op).unwrap();
        assert_eq!(client.capture(a, b"safe".to_vec()).unwrap(), b"safe");
        lease.job = Uuid::new_v4();
        let b = client.admit(&lease, &op).unwrap();
        live.store(false, Ordering::SeqCst);
        assert!(client.capture(b, b"safe".to_vec()).is_none());
        assert!(client.admit(&lease, &op).is_none());
    }
}
