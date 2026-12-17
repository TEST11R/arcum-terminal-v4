//! Concrete authority for the installed V2 file client in the ordinary Bridge.
//! Browser identities never create these pins or acquire an app grant.
use super::native_v2::{Client, Deployment, InstalledClient};
use arcum_store::ship_authority::{
    runtime_registry::ShipRuntimeRegistry,
    v2_application_link::{V2ApplicationPin, V2ResourceGrantPin},
};
use mini_horizon_v2::{
    bindings::{
        BindRequest, BindingError, OperationAuthority, ProviderState, ResourceScope, Scope,
    },
    bootstrap::{
        AppVerifier, BootstrapError, Manifest, RegistrationView, Requirement, VerifiedApp,
    },
    contracts::{
        AppResourceId, CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, OperationId,
        ProviderDescriptor, ProviderId, PublisherId, SupportedVersions, TenantId, Version,
    },
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub app: V2ApplicationPin,
    pub grant: V2ResourceGrantPin,
    release_manifest: PathBuf,
    provider: String,
    contract_version: (NonZeroU32, u32, u32),
    read_tool: Uuid,
    read_tool_version: NonZeroU64,
    stat_tool: Uuid,
    stat_tool_version: NonZeroU64,
    cpu_ceiling: NonZeroUsize,
    memory_bytes: NonZeroU64,
    task_limit: NonZeroUsize,
    startup_timeout_ms: NonZeroU64,
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "V2 installed deployment refused",
    )
}

fn version((major, minor, patch): (NonZeroU32, u32, u32)) -> Version {
    Version {
        major,
        minor,
        patch,
    }
}

#[derive(Deserialize)]
struct ArtifactManifest {
    files: std::collections::BTreeMap<String, String>,
}

fn verify_local_release(path: &Path, expected: [u8; 32]) -> io::Result<()> {
    let mut manifest = Vec::new();
    crate::native_runtime::open_private(path, 65_536)?
        .take(65_537)
        .read_to_end(&mut manifest)?;
    if manifest.len() > 65_536 || Sha256::digest(&manifest).as_slice() != expected {
        return Err(refused());
    }
    let parsed: ArtifactManifest = serde_json::from_slice(&manifest).map_err(|_| refused())?;
    let fingerprint = parsed.files.get("arcum-operations").ok_or_else(refused)?;
    let mut exe = File::open(std::env::current_exe()?)?;
    if !exe.metadata()?.is_file() || exe.metadata()?.len() > 512 * 1024 * 1024 {
        return Err(refused());
    }
    let mut digest = Sha256::new();
    io::copy(&mut exe.by_ref().take(512 * 1024 * 1024 + 1), &mut digest)?;
    if hex::encode(digest.finalize()) != *fingerprint {
        return Err(refused());
    }
    Ok(())
}

struct Authority {
    registry: ShipRuntimeRegistry,
    installation: V2ApplicationPin,
    grant: V2ResourceGrantPin,
    expected: RegistrationView,
    manifest: Manifest,
    nonce: [u8; 16],
    provider: ProviderId,
    contract: Version,
    resource: ResourceScope,
    #[cfg(feature = "file-driver-enrollment-review")]
    read_tool: (Uuid, NonZeroU64),
}
impl AppVerifier for Authority {
    fn verify(&self, evidence: &[u8], manifest: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        // This process-local tag is never accepted from HTTP clients. It
        // identifies this private embedding; the actual installed record is
        // re-read below by the SDK, before admission and at later checks.
        if evidence != self.nonce || manifest != &self.manifest {
            return Err(BootstrapError::Denied);
        }
        Ok(self.expected.identity.clone())
    }

    fn installed_registration(
        &self,
        identity: &VerifiedApp,
        manifest: &Manifest,
    ) -> Result<RegistrationView, BootstrapError> {
        if identity != &self.expected.identity || manifest != &self.manifest {
            return Err(BootstrapError::Denied);
        }
        self.registry
            .read_v2_application_link(&self.installation)
            .map_err(|_| BootstrapError::Denied)?;
        Ok(self.expected.clone())
    }
}
impl OperationAuthority for Authority {
    fn grant_revision(&self, _: &Scope) -> Result<NonZeroU64, BindingError> {
        Err(BindingError::Denied)
    }

    fn resource_grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
        if scope.tenant != self.expected.identity.tenant
            || scope.client != self.expected.identity.client
            || scope.capability.as_str() != self.grant.capability
            || scope.operation.as_str() != self.grant.operation
            || scope.provider != self.provider
            || scope.contract != self.contract
            || scope.provider_generation != NonZeroU64::MIN
            || scope.resource.as_ref() != Some(&self.resource)
        {
            return Err(BindingError::Denied);
        }
        #[cfg(feature = "file-driver-enrollment-review")]
        let result = self.registry.read_v2_resource_grant_for_file_read(
            &self.installation, &self.grant, self.read_tool.0, self.read_tool.1,
        );
        #[cfg(not(feature = "file-driver-enrollment-review"))]
        let result = self.registry.read_v2_resource_grant(&self.installation, &self.grant);
        result.map_err(|_| BindingError::Denied)
    }
}

impl Config {
    pub(crate) fn start(
        self,
        ship: Uuid,
        registry: &ShipRuntimeRegistry,
    ) -> io::Result<InstalledClient> {
        if ship.is_nil()
            || self.read_tool == self.stat_tool
            || self.cpu_ceiling.get() > 32
            || self.task_limit.get() > 128
            || self.memory_bytes.get() > 512 * 1024 * 1024
        {
            return Err(refused());
        }
        let app = VerifiedApp {
            tenant: TenantId::new(&self.app.tenant).map_err(|_| refused())?,
            client: ClientId::new(&self.app.client).map_err(|_| refused())?,
            publisher: PublisherId::new(&self.app.publisher).map_err(|_| refused())?,
        };
        let capability = CapabilityId::new(&self.grant.capability).map_err(|_| refused())?;
        let operation = OperationId::new(&self.grant.operation).map_err(|_| refused())?;
        let provider = ProviderId::new(&self.provider).map_err(|_| refused())?;
        let contract_version = version(self.contract_version);
        let versions = SupportedVersions::new(
            contract_version.major,
            contract_version.minor,
            contract_version.minor,
        )
        .map_err(|_| refused())?;
        let manifest = Manifest {
            client: ClientDescriptor {
                id: app.client.clone(),
                publisher: app.publisher.clone(),
                manifest_version: version(self.app.manifest_version),
            },
            requirements: vec![Requirement {
                capability: capability.clone(),
                versions,
                required: true,
                operations: [operation.clone()].into(),
            }],
        };
        let expected = RegistrationView {
            identity: app.clone(),
            manifest_version: manifest.client.manifest_version,
            manifest_fingerprint: manifest.fingerprint().map_err(|_| refused())?,
            deployment_revision: self.app.deployment_revision,
        };
        if expected.manifest_fingerprint.as_bytes() != &self.app.manifest_fingerprint {
            return Err(refused());
        }
        // The installed scope supplies this pinned release manifest digest.
        // Local hash checks do not grant access or manufacture an installation.
        registry
            .read_v2_application_link(&self.app)
            .map_err(|_| refused())?;
        verify_local_release(&self.release_manifest, self.app.release_manifest_sha256)?;
        let resource = ResourceScope {
            id: AppResourceId::new(&self.grant.resource_scope).map_err(|_| refused())?,
            generation: self.grant.connector_generation,
        };
        let nonce = *Uuid::new_v4().as_bytes();
        let deployment = Deployment {
            manifest: manifest.clone(),
            pin: expected.clone(),
            evidence: nonce.to_vec(),
            ship,
            resource: self.grant.device,
            connector: self.grant.connector,
            generation: self.grant.connector_generation,
            tool: self.read_tool,
            tool_version: self.read_tool_version,
            stat_tool: self.stat_tool,
            stat_tool_version: self.stat_tool_version,
            scope: resource.id.clone(),
            capability: capability.clone(),
            operation: operation.clone(),
            timeout: Duration::from_millis(self.startup_timeout_ms.get()),
        };
        let authority = Authority {
            registry: registry.clone(),
            installation: self.app,
            grant: self.grant,
            expected,
            manifest,
            nonce,
            provider: provider.clone(),
            contract: contract_version,
            resource,
            #[cfg(feature = "file-driver-enrollment-review")]
            read_tool: (self.read_tool, self.read_tool_version),
        };
        Client::start_installed(
            deployment,
            authority,
            self.cpu_ceiling,
            self.memory_bytes,
            self.task_limit,
            move |runtime| {
                // This is the SDK's native captured-byte provider, not enrollment
                // or qualification of an external worker or isolated package.
                let (catalogue, bindings) = runtime.configure();
                catalogue
                    .register_capability(
                        &app.tenant,
                        CapabilityDescriptor {
                            id: capability.clone(),
                            contract_version,
                            dependencies: Default::default(),
                        },
                    )
                    .map_err(|_| refused())?;
                catalogue
                    .register_provider(
                        &app.tenant,
                        ProviderDescriptor {
                            id: provider.clone(),
                            implementation_version: contract_version,
                            capability: capability.clone(),
                            supports: versions,
                        },
                    )
                    .map_err(|_| refused())?;
                bindings
                    .register(&app.tenant, &provider, [operation.clone()].into())
                    .map_err(|_| refused())?;
                bindings
                    .observe(&app.tenant, &provider, NonZeroU64::MIN, true, true)
                    .map_err(|_| refused())?;
                bindings
                    .transition(
                        &app.tenant,
                        &provider,
                        NonZeroU64::MIN,
                        ProviderState::Enabled,
                    )
                    .map_err(|_| refused())?;
                bindings
                    .require_resources(
                        &app.tenant,
                        &[BindRequest {
                            capability: &capability,
                            operation: &operation,
                        }],
                    )
                    .map_err(|_| refused())
            },
        )
    }
}
