//! Protected ordinary Bridge startup. All destinations are operator pins,
//! not request input. The supervisor owns authority and private signing keys.
use crate::{
    native_delivery::DeliveryError,
    native_files::{horizon::LaboratoryFiles, unix_runtime::{AuthorityMaterial, RoutePin, ScopedUnixFileRuntime}},
    native_peer_channel::{UnixPeerRoute, MAX_PINNED_ROUTES},
    native_runtime::{self, ScopedConsoleProvision},
    native_supervisor::{ClosureMode, SupervisorAuthorityProvider},
    native_terminal_unix::{TerminalAuthorityProvider, TerminalRoute},
};
use arcum_domain::inventory::InventoryResource;
use arcum_store::ship_authority::runtime_registry::ShipRuntimeRegistry;
use mh_sdk::worker::workflow::application::configured_application_client;
use serde::Deserialize;
use std::{collections::{HashMap, HashSet}, io, net::SocketAddr, num::NonZeroU32,
    path::{Path, PathBuf}, sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    socket: PathBuf,
    uid: u32,
    timeout_ms: u64,
}
impl Peer {
    fn route(self) -> io::Result<UnixPeerRoute> {
        UnixPeerRoute::new(self.socket, self.uid, Duration::from_millis(self.timeout_ms))
            .map_err(refused)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Supervisor {
    peer: Peer,
    pid: NonZeroU32,
    #[serde(default)]
    closure_mode: ClosureMode,
}
impl Supervisor {
    fn provider(self, expected: ClosureMode) -> io::Result<Arc<SupervisorAuthorityProvider>> {
        if self.closure_mode != expected {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                "configured file closure mode does not match the selected backend"));
        }
        Ok(Arc::new(SupervisorAuthorityProvider::with_closure_mode(
            self.peer.route()?, self.pid, expected)))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    independent_host: [u8; 32],
    observation_key: [u8; 32],
    issuer_key: [u8; 32],
    dispatch_key: [u8; 32],
    worker_channel: Peer,
}
impl Pin {
    pub(crate) fn route(self, ship: Uuid) -> io::Result<RoutePin> {
        if self.resource.ship_id != ship { return Err(invalid()); }
        Ok(RoutePin {
            resource: self.resource,
            connector: self.connector,
            generation: self.generation,
            independent_host: self.independent_host,
            observation_key: self.observation_key,
            issuer_key: self.issuer_key,
            dispatch_key: self.dispatch_key,
            channel: self.worker_channel.route()?,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRoute {
    pin: Pin,
    supervisor: Supervisor,
    local: SocketAddr,
    peer: SocketAddr,
    server_name: String,
    identity_directory: PathBuf,
    passphrase_file: PathBuf,
    local_pin_hex: String,
    peer_pin_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleRoute {
    pin: Pin,
    supervisor: Supervisor,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[cfg(feature = "mini-horizon-v2-client")]
    #[serde(default)]
    file_backend: Backend,
    #[cfg(feature = "mini-horizon-v2-client")]
    v2_installed: Option<crate::native_v2_installed::Config>,
    files: Vec<FileRoute>,
    console: Vec<ConsoleRoute>,
}

#[cfg(feature = "mini-horizon-v2-client")]
#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Backend {
    #[default]
    Compatibility,
    NativeV2,
}

#[cfg(feature = "mini-horizon-v2-client")]
impl Config {
    fn require_backend(&self, expected: Backend) -> io::Result<()> {
        if self.file_backend != expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid native runtime provisioning")
}
fn refused(_: DeliveryError) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "native runtime provisioning refused")
}
fn endpoint_pin(hex: &str) -> io::Result<[u8; 48]> {
    if hex.len() != 96 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let bytes: [u8; 48] = hex::decode(hex).map_err(|_| invalid())?
        .try_into().map_err(|_| invalid())?;
    if bytes == [0; 48] { return Err(invalid()); }
    Ok(bytes)
}

struct ConsoleProviders(HashMap<Uuid, (InventoryResource, Arc<SupervisorAuthorityProvider>)>);
impl TerminalAuthorityProvider for ConsoleProviders {
    fn fresh_terminal(&self, resource: &InventoryResource) -> Result<AuthorityMaterial, DeliveryError> {
        let (exact, provider) = self.0.get(&resource.id).ok_or(DeliveryError::Transport)?;
        if exact != resource { return Err(DeliveryError::Transport); }
        provider.fresh_terminal(resource)
    }
}

fn provision(config: Config, ship: Uuid, registry: ShipRuntimeRegistry)
    -> io::Result<(Vec<LaboratoryFiles>, Option<ScopedConsoleProvision>)>
{
    if config.files.len() > MAX_PINNED_ROUTES || config.console.len() > MAX_PINNED_ROUTES
        || (config.files.is_empty() && config.console.is_empty()) {
        return Err(invalid());
    }
    #[cfg(feature = "mini-horizon-v2-client")]
    let file_closure = if config.file_backend == Backend::NativeV2 {
        ClosureMode::Signed
    } else {
        ClosureMode::Legacy
    };
    #[cfg(not(feature = "mini-horizon-v2-client"))]
    let file_closure = ClosureMode::Legacy;
    let mut resources = HashSet::new();
    let mut identities = HashSet::new();
    let mut endpoints = HashSet::new();
    let mut files = Vec::new();
    for file in config.files {
        let pin = file.pin.route(ship)?;
        if !resources.insert(pin.resource.id) || !endpoints.insert(file.local)
            || !file.identity_directory.is_absolute()
            || file.identity_directory.canonicalize()? != file.identity_directory
            || !identities.insert(file.identity_directory.clone())
        {
            return Err(invalid());
        }
        let resource = pin.resource.clone();
        let connector = pin.connector;
        let generation = pin.generation;
        let key = pin.observation_key;
        let evidence = Arc::new(ScopedUnixFileRuntime::new_with_registry(
            &registry, [pin], file.supervisor.provider(file_closure)?,
        ).map_err(refused)?);
        let passphrase = native_runtime::open_private(&file.passphrase_file, 4096)?;
        let client = configured_application_client(
            file.local, file.peer, file.server_name, &file.identity_directory,
            passphrase, endpoint_pin(&file.local_pin_hex)?, endpoint_pin(&file.peer_pin_hex)?,
        ).map_err(|_| invalid())?;
        files.push(LaboratoryFiles::configured(
            evidence, resource, connector, generation, key, Arc::new(client),
            tokio::runtime::Handle::try_current().map_err(|_| invalid())?,
        ).map_err(refused)?);
    }
    let mut console_routes = Vec::new();
    let mut providers = HashMap::new();
    for console in config.console {
        let pin = console.pin.route(ship)?;
        if providers.insert(pin.resource.id, (pin.resource.clone(), console.supervisor.provider(ClosureMode::Legacy)?)).is_some() {
            return Err(invalid());
        }
        let worker_key = pin.observation_key;
        console_routes.push(TerminalRoute { pin, worker_key });
    }
    let console = if console_routes.is_empty() { None } else {
        Some(ScopedConsoleProvision {
            routes: console_routes,
            authority: Arc::new(ConsoleProviders(providers)),
        })
    };
    Ok((files, console))
}

/// The ordinary launcher selects only the explicitly configured backend.
/// V2 uses the protected installed app, release, and resource pins. There
/// is no fallback if any configuration or installed authority check fails.
pub async fn serve(bridge: &Path, runtime: &Path) -> io::Result<()> {
    let config: Config = native_runtime::read_private(runtime, 1_048_576)?;
    #[cfg(feature = "mini-horizon-v2-client")]
    let config = {
        let mut config = config;
        let installed = config.v2_installed.take();
        if config.file_backend == Backend::NativeV2 {
            let installed = installed.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Mini Horizon V2 selected without protected installed deployment configuration",
                )
            })?;
            let [route] = config.files.as_slice() else { return Err(invalid()); };
            if route.supervisor.closure_mode != ClosureMode::Signed {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                    "Mini Horizon V2 requires signed independent file closure"));
            }
            if route.pin.resource.id != installed.grant.device
                || route.pin.connector != installed.grant.connector
                || route.pin.generation != installed.grant.connector_generation.get()
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let oauth_client = installed.app.oauth_client.clone();
            return serve_configured_v2(bridge, config, oauth_client, move |ship, registry| {
                installed.start(ship, registry)
            }).await;
        }
        if installed.is_some() {
            return Err(invalid());
        }
        config
    };
    native_runtime::serve_native_with_horizon_and_scoped_console(bridge, move |ship, registry| {
        provision(config, ship, registry)
    }).await
}

/// Trusted embedding entry point for the same protected sidecar used by
/// arcum-operations. The existing ANP route is transport only. Selection
/// needs both explicit configuration and a verified V2 client factory.
#[cfg(feature = "mini-horizon-v2-client")]
pub async fn serve_with_v2<F>(bridge: &Path, runtime: &Path, oauth_client: String, factory: F) -> io::Result<()>
where
    F: FnOnce(Uuid, &ShipRuntimeRegistry) -> io::Result<crate::native_v2::InstalledClient>
        + Send + 'static,
{
    let config: Config = native_runtime::read_private(runtime, 1_048_576)?;
    config.require_backend(Backend::NativeV2)?;
    if config.v2_installed.is_some() {
        return Err(invalid());
    }
    serve_configured_v2(bridge, config, oauth_client, factory).await
}

#[cfg(feature = "mini-horizon-v2-client")]
async fn serve_configured_v2<F>(bridge: &Path, config: Config, oauth_client: String, factory: F) -> io::Result<()>
where
    F: FnOnce(Uuid, &ShipRuntimeRegistry) -> io::Result<crate::native_v2::InstalledClient>
        + Send + 'static,
{
    if config.files.len() != 1 || config.console.len() > MAX_PINNED_ROUTES {
        return Err(invalid());
    }
    native_runtime::serve_native_with_v2_auth_runtimes(bridge, oauth_client, move |ship, registry| {
        let [route] = config.files.as_slice() else { return Err(invalid()); };
        let client = factory(ship, &registry)?.into_client();
        if !client.matches_route(ship, route.pin.resource.id, route.pin.connector, route.pin.generation) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (providers, console) = provision(config, ship, registry.clone())?;
        let mut routes = crate::native_files::horizon::LaboratoryFileRoutes::new(ship, providers)
            .map_err(refused)?;
        routes.retain_registry(&registry).map_err(refused)?;
        let files = crate::native_v2::mount(ship, Arc::new(routes), client)?;
        let console = console.map(|value| value.mount(&registry)).transpose()?;
        Ok((Some(files), console))
    }).await
}

#[cfg(all(test, feature = "mini-horizon-v2-client"))]
#[test]
fn native_v2_requires_explicit_matching_provisioning() {
    let legacy: Config = serde_json::from_str(r#"{"files":[],"console":[]}"#).unwrap();
    let selected: Config = serde_json::from_str(
        r#"{"files":[],"console":[],"file_backend":"native-v2"}"#,
    ).unwrap();
    assert!(legacy.require_backend(Backend::Compatibility).is_ok());
    assert!(legacy.require_backend(Backend::NativeV2).is_err());
    assert!(selected.require_backend(Backend::Compatibility).is_err());
    assert!(selected.require_backend(Backend::NativeV2).is_ok());
    assert!(serde_json::from_str::<Config>(
        r#"{"files":[],"console":[],"file_backend":"auto"}"#
    ).is_err());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_file_route_refuses_a_legacy_supervisor_pin() {
        let config = |mode: &str| serde_json::from_str::<Supervisor>(&format!(
            r#"{{"peer":{{"socket":"/run/nonexistent-fixture.sock","uid":1001,"timeout_ms":50}},"pid":2001{mode}}}"#
        )).unwrap();
        assert!(config("").provider(ClosureMode::Legacy).is_ok());
        assert!(config("").provider(ClosureMode::Signed).is_err());
        assert!(config(r#","closure_mode":"signed""#).provider(ClosureMode::Signed).is_ok());
        assert!(config(r#","closure_mode":"signed""#).provider(ClosureMode::Legacy).is_err());
    }

    #[test]
    fn pins_and_configuration_are_strict() {
        assert!(endpoint_pin(&"01".repeat(48)).is_ok());
        assert!(endpoint_pin(&"00".repeat(48)).is_err());
        assert!(endpoint_pin(&"01".repeat(47)).is_err());
        assert!(endpoint_pin(&"zz".repeat(48)).is_err());
        assert!(serde_json::from_str::<Config>(r#"{"files":[],"console":[],"fallback":true}"#).is_err());
        assert!(serde_json::from_str::<Config>(r#"{"files":[]}"#).is_err());
    }
}
