//! Native Bridge read routes. Deliberately separate from the legacy router:
//! mount only behind qualified account-authentication middleware. Account
//! identity is an in-process extension, never a header or query parameter.
use arcum_domain::{
    common_authority::{Issuer, Target},
    execution_authority::{operation_digest, operation_hasher, Capability},
    inventory::{RelationRule, ResourceType},
    ship::{ShipContext, ShipRole},
    typed_read::{
        OperationKind, ReadRequest, ReadTool, UploadStep, MAX_FILE_CREATE, MAX_UPLOAD_BYTES,
        MAX_UPLOAD_CHUNK,
    },
};
use arcum_store::{
    commercial::ship::ShipCommercial,
    ship_authority::{
        leases::JobSummary,
        runtime_registry::{Catalog, ShipRuntimeRegistry},
        workspace::Workspace,
    },
    StoreError,
};
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::{
    collections::HashSet,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Construct only after independent account identity verification. The
/// legacy tenant bearer must not be converted into this extension.
#[derive(Clone, Copy)]
pub struct VerifiedAccount {
    user: Uuid,
    expires: u64,
    session_pin: Option<[u8; 32]>,
}
impl VerifiedAccount {
    pub(crate) fn with_session_pin(mut self, pin: [u8; 32]) -> Self {
        self.session_pin = Some(pin);
        self
    }
    pub(crate) fn user(&self) -> Uuid {
        self.user
    }
    pub(crate) fn expires(&self) -> u64 {
        self.expires
    }
    pub fn from_authenticated_account(user: Uuid, expires: u64) -> Option<Self> {
        if user.is_nil() || expires == 0 {
            None
        } else {
            Some(Self {
                user,
                expires,
                session_pin: None,
            })
        }
    }
}
pub struct BridgeCatalog {
    pub types: HashSet<ResourceType>,
    pub relations: HashSet<RelationRule>,
    pub tools: Vec<ReadTool>,
    pub issuers: Vec<Issuer>,
}
type FileProvider = Arc<dyn crate::native_files::FileRuntime>;

#[derive(Clone, Copy)]
enum FileTransfer {
    Bounded { remove: bool },
    Streamed { remove: bool },
}

enum FileBackend {
    Compatibility(arcum_infra::Compatibility<FileProvider>),
    #[cfg(feature = "mini-horizon-v2-client")]
    NativeV2(FileProvider),
}

impl FileBackend {
    fn select(runtime: FileProvider) -> std::io::Result<Self> {
        #[cfg(feature = "mini-horizon-v2-client")]
        if runtime.v2().is_some() {
            return Ok(Self::NativeV2(runtime));
        }
        arcum_infra::Compatibility::select(
            arcum_infra::RuntimePath::V4Compatibility,
            arcum_infra::v1::VERSION,
            runtime,
        )
        .map(Self::Compatibility)
        .map_err(|_| std::io::ErrorKind::Unsupported.into())
    }

    fn supports(&self, operation: arcum_domain::typed_read::OperationKind) -> bool {
        match self {
            Self::Compatibility(_) => crate::native_files::is_file_operation(operation),
            #[cfg(feature = "mini-horizon-v2-client")]
            Self::NativeV2(_) => crate::native_files::v2_file_requires_capture(operation).is_ok(),
        }
    }

    /// A transfer must support both its source and destination before
    /// running any source job. This is a backend capability gate only; the
    /// independently scoped fresh grants and closure still apply to every step.
    fn require_transfer(&self, transfer: FileTransfer) -> Result<(), StatusCode> {
        use OperationKind::{FileCreate, FileRead, FileRemove, FileStat, FileUpload};
        let (publication, needs_stat, needs_remove) = match transfer {
            FileTransfer::Bounded { remove } => (FileCreate, remove, remove),
            FileTransfer::Streamed { remove } => (FileUpload, true, remove),
        };
        if self.supports(FileRead)
            && self.supports(publication)
            && (!needs_stat || self.supports(FileStat))
            && (!needs_remove || self.supports(FileRemove))
        {
            Ok(())
        } else {
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
    }

    fn provider(&self) -> &FileProvider {
        match self {
            Self::Compatibility(runtime) => runtime.provider(),
            #[cfg(feature = "mini-horizon-v2-client")]
            Self::NativeV2(runtime) => runtime,
        }
    }
}

struct FileAccess {
    runtime: FileBackend,
    origin: String,
    quota: Arc<OperationQuota>,
}

pub(crate) fn read_file_limits<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<OperationLimits, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct FileLimits {
        total: usize,
        per_user: usize,
        per_resource: usize,
    }
    let limits = FileLimits::deserialize(input)?;
    Ok(OperationLimits {
        total: limits.total,
        per_user: limits.per_user,
        per_resource: limits.per_resource,
    })
}

pub(crate) fn default_file_limits() -> OperationLimits {
    OperationLimits {
        total: 4,
        per_user: 4,
        per_resource: 4,
    }
}

pub struct NativeBridge {
    registry: ShipRuntimeRegistry,
    catalog: BridgeCatalog,
    commercial: Option<ShipCommercial>,
    observations: Option<Arc<crate::native_observation::Hub>>,
    files: Option<FileAccess>,
    terminals: Option<Arc<TerminalAccess>>,
    install_tokens: Option<(
        arcum_store::ship_authority::enrollment::ShipEnrollmentStore,
        String,
    )>,
}
impl NativeBridge {
    pub fn new(registry: ShipRuntimeRegistry, catalog: BridgeCatalog) -> Self {
        Self {
            registry,
            catalog,
            commercial: None,
            observations: None,
            files: None,
            terminals: None,
            install_tokens: None,
        }
    }
    pub fn with_commercial(mut self, commercial: ShipCommercial) -> Self {
        self.commercial = Some(commercial);
        self
    }
    pub(crate) fn with_observations(
        mut self,
        hub: Option<Arc<crate::native_observation::Hub>>,
    ) -> Self {
        self.observations = hub;
        self
    }
    pub(crate) fn with_install_tokens(
        mut self,
        store: arcum_store::ship_authority::enrollment::ShipEnrollmentStore,
        origin: String,
    ) -> Self {
        self.install_tokens = Some((store, origin));
        self
    }
    /// Mount only a separately provisioned FileRuntime at this listener's
    /// configured HTTPS origin. Enrollment issuance is separate authority.
    pub fn with_file_runtime(
        self,
        runtime: Arc<dyn crate::native_files::FileRuntime>,
        origin: String,
    ) -> std::io::Result<Self> {
        self.with_file_runtime_limits(runtime, origin, default_file_limits())
    }

    pub(crate) fn with_file_runtime_limits(
        mut self,
        runtime: Arc<dyn crate::native_files::FileRuntime>,
        origin: String,
        limits: OperationLimits,
    ) -> std::io::Result<Self> {
        if !limits.valid_file() || !crate::native_runtime::valid_origin(&origin) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let runtime = FileBackend::select(runtime)?;
        self.files = Some(FileAccess {
            runtime,
            origin,
            quota: Arc::new(OperationQuota {
                limits,
                counts: Default::default(),
            }),
        });
        Ok(self)
    }
    /// Attach a pinned laboratory ANP channel to the V4 file admission path.
    /// This does not promote the Mini Horizon production provider.
    #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
    pub fn with_laboratory_file_session(
        self,
        authority: Arc<crate::native_files::unix_runtime::ScopedUnixFileRuntime>,
        resource: arcum_domain::inventory::InventoryResource,
        connector: Uuid,
        generation: u64,
        device_key: [u8; 32],
        session: mh_sdk::worker::workflow::application::ApplicationClientSession,
        handle: tokio::runtime::Handle,
        origin: String,
    ) -> std::io::Result<Self> {
        let provider = crate::native_files::horizon::LaboratoryFiles::new(
            authority, resource, connector, generation, device_key, session, handle,
        )
        .map_err(|_| std::io::ErrorKind::InvalidInput)?;
        self.with_file_runtime(Arc::new(provider), origin)
    }

    /// Attach a reconnecting laboratory ANP client pinned by trusted embedding code.
    /// This constructor does not provision authority or enable production access.
    #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
    pub async fn with_laboratory_file_client<P>(
        self,
        authority: Arc<crate::native_files::unix_runtime::ScopedUnixFileRuntime>,
        resource: arcum_domain::inventory::InventoryResource,
        connector: Uuid,
        generation: u64,
        device_key: [u8; 32],
        client: Arc<mh_sdk::worker::workflow::application::ApplicationClient<P>>,
        handle: tokio::runtime::Handle,
        origin: String,
    ) -> std::io::Result<Self>
    where
        P: mh_sdk::worker::workflow::application::KeyProvider + Send + Sync + 'static,
    {
        let provider = crate::native_files::horizon::LaboratoryFiles::from_pinned_client(
            authority, resource, connector, generation, device_key, client, handle,
        )
        .await
        .map_err(|_| std::io::ErrorKind::InvalidInput)?;
        self.with_file_runtime(Arc::new(provider), origin)
    }

    pub fn with_terminal_runtime(
        self,
        runtime: Arc<dyn crate::native_terminal::TerminalRuntime>,
        origin: String,
    ) -> std::io::Result<Self> {
        self.with_terminal_runtime_limits(runtime, origin, OperationLimits::default())
    }

    pub(crate) fn with_terminal_runtime_limits(
        mut self,
        runtime: Arc<dyn crate::native_terminal::TerminalRuntime>,
        origin: String,
        limits: OperationLimits,
    ) -> std::io::Result<Self> {
        if !crate::native_runtime::valid_origin(&origin) || !limits.valid() {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        self.terminals = Some(Arc::new(TerminalAccess {
            runtime,
            origin,
            quota: Arc::new(OperationQuota {
                limits,
                counts: Default::default(),
            }),
            sessions: std::sync::Mutex::new(std::collections::HashMap::new()),
        }));
        Ok(self)
    }
    fn catalog(&self) -> Catalog<'_> {
        Catalog {
            types: &self.catalog.types,
            relations: &self.catalog.relations,
            tools: &self.catalog.tools,
            issuers: &self.catalog.issuers,
        }
    }
    /// No legacy fallback. Missing verified account extension fails closed.
    pub fn router(self) -> Router {
        Router::new()
            .route("/v4/bridge", get(bridge_page))
            .route("/v4/console-assets/{name}", get(terminal_asset))
            .route(
                "/v4/ship/console/open",
                post(terminal_open).layer(axum::extract::DefaultBodyLimit::max(1024)),
            )
            .route(
                "/v4/ship/console/exchange",
                post(terminal_exchange).layer(axum::extract::DefaultBodyLimit::max(65536)),
            )
            .route(
                "/v4/ship/console/close",
                post(terminal_close).layer(axum::extract::DefaultBodyLimit::max(512)),
            )
            .route("/v4/bridge.js", get(bridge_script))
            .route("/v4/bridge.css", get(bridge_style))
            .route("/v4/server-files.js", get(file_script))
            .route("/v4/file-sha256.mjs", get(file_hash_script))
            .route(
                "/v4/ship/files",
                post(files).layer(axum::extract::DefaultBodyLimit::max(16384)),
            )
            .route(
                "/v4/ship/files/copy",
                post(copy_file).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/v4/ship/files/copy-stream",
                post(copy_file_stream).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/v4/ship/files/move",
                post(move_resource_file).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/v4/ship/files/move-stream",
                post(move_file_stream).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route("/v4/ship/bootstrap", get(bootstrap))
            .route("/v4/ship/grants", get(grants))
            .route(
                "/v4/ship/install-token",
                post(install_token).layer(axum::extract::DefaultBodyLimit::max(1024)),
            )
            .route(
                "/v4/ship/install-token/revoke",
                post(revoke_install_token).layer(axum::extract::DefaultBodyLimit::max(256)),
            )
            .route("/v4/ship/jobs", get(jobs))
            .route("/v4/ship", get(ship))
            .route("/v4/ship/inventory", get(inventory))
            .route("/v4/ship/workspace", get(workspace))
            .route("/v4/terminal/orders", get(orders))
            .with_state(Arc::new(self))
    }
}
#[derive(Serialize)]
struct ShipView {
    ship: Uuid,
    role: ShipRole,
    mode: &'static str,
    membership_revision: u64,
    policy_revision: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryQuery {
    grant: Uuid,
}
fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|x| x.as_secs())
}
fn account(extension: Option<Extension<VerifiedAccount>>) -> Result<VerifiedAccount, StatusCode> {
    let Extension(a) = extension.ok_or(StatusCode::UNAUTHORIZED)?;
    if now().is_none_or(|n| n >= a.expires) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(a)
}
fn status(e: StoreError) -> StatusCode {
    match e {
        StoreError::Missing | StoreError::Denied => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
fn private<T: Serialize>(data: T) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(data)).into_response()
}
async fn ship(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let (ctx, mode) = state
            .registry
            .member_operating_mode(a.user)
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(ShipView {
            ship: ctx.ship_id(),
            role: ctx.role(),
            mode,
            membership_revision: ctx.membership_revision(),
            policy_revision: ctx.policy_revision(),
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
async fn inventory(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Query(q): Query<InventoryQuery>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    if q.grant.is_nil() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let result = tokio::task::spawn_blocking(move || {
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let view = state
            .registry
            .inventory_projection_for_member(a.user, &state.catalog(), q.grant, n)
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(view)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

#[derive(Serialize)]
struct GrantView {
    id: Uuid,
    target: Target,
    capability: Capability,
    expires: u64,
}
#[derive(Serialize)]
struct GrantsView {
    ship: Uuid,
    fence: u64,
    grants: Vec<GrantView>,
}
#[derive(Serialize)]
struct JobsView {
    ship: Uuid,
    fence: u64,
    jobs: Vec<JobSummary>,
}
#[derive(Serialize)]
struct BootstrapView {
    #[serde(flatten)]
    ship: ShipView,
    fence: u64,
    grants: Vec<GrantView>,
}
async fn bootstrap(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let started = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if started >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let (ctx, mode, grants, fence) = state
            .registry
            .member_bootstrap(a.user, started)
            .map_err(status)?;
        let ended = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if ended >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(BootstrapView {
            ship: ShipView {
                ship: ctx.ship_id(),
                role: ctx.role(),
                mode,
                membership_revision: ctx.membership_revision(),
                policy_revision: ctx.policy_revision(),
            },
            fence,
            grants: grants
                .into_iter()
                .filter(|g| ended < g.expires)
                .map(|g| GrantView {
                    id: g.id,
                    target: g.target,
                    capability: g.capability,
                    expires: g.expires,
                })
                .collect(),
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
async fn grants(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let (grants, fence, ship) = state
            .registry
            .access_store()
            .own_grants_for_member(a.user, n)
            .map_err(status)?;
        let ended = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if ended >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let grants = grants
            .into_iter()
            .filter(|g| ended < g.expires)
            .map(|g| GrantView {
                id: g.id,
                target: g.target,
                capability: g.capability,
                expires: g.expires,
            })
            .collect();
        Ok::<_, StatusCode>(GrantsView {
            ship,
            fence,
            grants,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
async fn jobs(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let (jobs, fence) = state
            .registry
            .lease_store()
            .own_jobs(&ctx)
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(JobsView {
            ship: ctx.ship_id(),
            fence,
            jobs,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
fn asset(content_type: &'static str, body: impl IntoResponse) -> Response {
    ([(header::CONTENT_TYPE,content_type),
        (header::CACHE_CONTROL,"private, no-store"),
        (header::CONTENT_SECURITY_POLICY,"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
        (header::X_CONTENT_TYPE_OPTIONS,"nosniff"),
        (header::REFERRER_POLICY,"same-origin")],body).into_response()
}
async fn bridge_page(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/html; charset=utf-8",
        include_str!("native_bridge_assets/bridge.html")
            .replace("{{PRODUCT_VERSION}}", env!("CARGO_PKG_VERSION")),
    ))
}
async fn bridge_script(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/javascript; charset=utf-8",
        include_str!("native_bridge_assets/bridge.js"),
    ))
}
async fn bridge_style(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/css; charset=utf-8",
        include_str!("native_bridge_assets/bridge.css"),
    ))
}

/// Authority candidates describe eligibility, not whether a provider is installed.
fn project_provider_readiness(
    tools: &mut [arcum_store::ship_authority::workspace::ToolView],
    files: Option<&FileBackend>,
    console_available: bool,
) -> (bool, bool) {
    use arcum_domain::typed_read::OperationKind;
    use arcum_store::ship_authority::workspace::Availability;
    let (mut file_manager, mut terminal_ready) = (false, false);
    for tool in tools.iter_mut() {
        if !matches!(tool.availability, Availability::Candidate) {
            continue;
        }
        if crate::native_files::is_file_operation(tool.operation) {
            if files.is_some_and(|backend| backend.supports(tool.operation)) {
                file_manager = true;
            } else {
                tool.availability = Availability::ProviderUnavailable;
            }
        } else if tool.operation == OperationKind::TerminalOpen {
            if console_available {
                terminal_ready = true;
            } else {
                tool.availability = Availability::ProviderUnavailable;
            }
        }
    }
    (file_manager, terminal_ready)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceQuery {
    grant: Uuid,
    resource: Uuid,
}
async fn workspace(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Query(q): Query<WorkspaceQuery>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    if q.grant.is_nil() || q.resource.is_nil() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let result = tokio::task::spawn_blocking(move || {
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let mut v = state
            .registry
            .workspace_for_member(a.user, &state.catalog(), q.grant, q.resource, n)
            .map_err(status)?;
        let ended = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if ended >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if ended >= v.visibility_expires
            || v.tools
                .iter()
                .any(|t| t.valid_until.is_some_and(|e| ended >= e))
        {
            return Err(StatusCode::CONFLICT);
        }
        let observation = state.observations.as_ref().and_then(|hub| {
            use arcum_infra::v1::{DeviceScope, Telemetry};
            let server = v.server.as_ref()?;
            let scope = DeviceScope {
                ship: v.resource.ship_id.as_u128().try_into().ok()?,
                resource: v.resource.id.as_u128().try_into().ok()?,
                device: server.connector?.as_u128().try_into().ok()?,
                generation: server.generation?.try_into().ok()?,
            };
            hub.telemetry_at(ended).latest_sample(scope).ok().flatten()
        });
        #[derive(Serialize)]
        struct View {
            #[serde(flatten)]
            workspace: arcum_store::ship_authority::workspace::Workspace,
            observation: Option<crate::native_observation::Sample>,
            file_manager: bool,
            terminal_ready: bool,
        }
        #[cfg(feature = "file-driver-enrollment-review")]
        {
            capture_file_driver_availability(
                &state.registry, &mut v, ended,
            )?;
        }
        let files = state
            .files
            .as_ref()
            .filter(|files| files.runtime.provider().available(&v.resource))
            .map(|files| &files.runtime);
        let console_available = state
            .terminals
            .as_ref()
            .is_some_and(|t| t.runtime.available(&v.resource));
        let (file_manager, terminal_ready) =
            project_provider_readiness(&mut v.tools, files, console_available);
        Ok::<_, StatusCode>(View {
            file_manager,
            terminal_ready,
            workspace: v,
            observation,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

#[derive(Serialize)]
struct OrdersView {
    ship: Uuid,
    orders: Vec<arcum_store::commercial::ship::orders::OrderSummary>,
}
async fn orders(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let c = state
            .commercial
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let orders = c.own_orders(&ctx).map_err(status)?;
        // Revalidate membership after crossing the distinct commercial RACK.
        if state.registry.select_member(a.user).map_err(status)? != ctx {
            return Err(StatusCode::CONFLICT);
        }
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(OrdersView {
            ship: ctx.ship_id(),
            orders,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallTokenRequest {
    resource: Option<Uuid>,
    read: bool,
    write: bool,
    expires_at: u64,
    #[cfg(feature = "file-driver-enrollment-review")]
    file_driver: Option<arcum_store::ship_authority::file_driver_enrollment::FileDriverScope>,
}
#[cfg(test)]
#[test]
fn install_driver_scope_requires_explicit_typed_field() {
    let default = serde_json::from_str::<InstallTokenRequest>(
        r#"{"resource":null,"read":true,"write":true,"expires_at":200}"#,
    ).unwrap();
    assert!(default.read && default.write);
    #[cfg(feature = "file-driver-enrollment-review")]
    {
        use arcum_store::ship_authority::file_driver_enrollment::FileDriverScope;
        assert!(default.file_driver.is_none());
        let opted_in = serde_json::from_str::<InstallTokenRequest>(
            r#"{"resource":null,"read":true,"write":false,"expires_at":200,"file_driver":"read_only"}"#,
        ).unwrap();
        assert_eq!(opted_in.file_driver, Some(FileDriverScope::ReadOnly));
    }
    #[cfg(not(feature = "file-driver-enrollment-review"))]
    assert!(serde_json::from_str::<InstallTokenRequest>(
        r#"{"resource":null,"read":true,"write":false,"expires_at":200,"file_driver":"read_only"}"#,
    ).is_err());
    assert!(serde_json::from_str::<InstallTokenRequest>(
        r#"{"resource":null,"read":true,"write":true,"expires_at":200,"file_driver":"root"}"#,
    ).is_err());
    assert!(serde_json::from_str::<InstallTokenRequest>(
        r#"{"resource":null,"read":true,"write":true,"expires_at":200,"file_driver":true,"sudo":true}"#,
    ).is_err());
}

async fn install_token(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<InstallTokenRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let (store, origin) = s
        .install_tokens
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().and_then(|v| v.to_str().ok()) != Some(origin.as_str())
        || origins.next().is_some()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = store.clone();
    let result = tokio::task::spawn_blocking(move || {
        let ctx = s.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        #[cfg(feature = "file-driver-enrollment-review")]
        let token = match q.file_driver {
            Some(scope) => store.issue_install_with_file_driver(
                &ctx, q.resource, q.read, q.write, scope, q.expires_at, n,
            ),
            None => store.issue_install(&ctx, q.resource, q.read, q.write, q.expires_at, n),
        }.map_err(status)?;
        #[cfg(not(feature = "file-driver-enrollment-review"))]
        let token = store.issue_install(&ctx, q.resource, q.read, q.write, q.expires_at, n)
            .map_err(status)?;
        let (id, _) = arcum_domain::parse_token(&token).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        Ok::<_, StatusCode>(serde_json::json!({"token":token,"id":id,"expires_at":q.expires_at}))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeInstallTokenRequest {
    id: Uuid,
}

async fn revoke_install_token(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<RevokeInstallTokenRequest>,
) -> Result<StatusCode, StatusCode> {
    let a = account(auth)?;
    let (store, origin) = s
        .install_tokens
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !crate::native_runtime::origin_matches(&headers, origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = store.clone();
    tokio::task::spawn_blocking(move || {
        let ctx = s.registry.select_member(a.user).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        store.revoke_install(&ctx, q.id).map_err(status)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

async fn file_script(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/javascript; charset=utf-8",
        include_str!("native_bridge_assets/server-files.js"),
    ))
}
async fn file_hash_script(
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/javascript; charset=utf-8",
        include_str!("native_bridge_assets/sha256.mjs"),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBody {
    resource: Uuid,
    visibility: Uuid,
    tool: Uuid,
    grant: Uuid,
    operation: arcum_domain::typed_read::ReadRequest,
    #[serde(default)]
    payload: Vec<u8>,
}
fn same_file_origin(headers: &HeaderMap, expected: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    origins.next().and_then(|v| v.to_str().ok()) == Some(expected) && origins.next().is_none()
}

fn file_device(
    workspace: &arcum_store::ship_authority::workspace::Workspace,
) -> Option<(Uuid, u64)> {
    let server = workspace.server.as_ref()?;
    Some((server.connector?, server.generation?))
}

fn file_tool_version(
    workspace: &arcum_store::ship_authority::workspace::Workspace,
    request: &FileBody,
    checked: u64,
) -> Option<u64> {
    use arcum_store::ship_authority::workspace::Availability;
    if checked >= workspace.visibility_expires
        || workspace
            .server
            .as_ref()
            .and_then(|server| server.expires_at)
            .is_some_and(|expires| checked >= expires)
    {
        return None;
    }
    workspace.tools.iter().find_map(|tool| {
        (tool.id == request.tool
            && tool.operation == request.operation.kind()
            && tool.grants.contains(&request.grant)
            && matches!(tool.availability, Availability::Candidate)
            && tool.valid_until.is_some_and(|expires| checked < expires))
        .then_some(tool.version)
    })
}

#[cfg(feature = "file-driver-enrollment-review")]
fn capture_file_driver_availability(
    registry: &arcum_store::ship_authority::runtime_registry::ShipRuntimeRegistry,
    workspace: &mut Workspace,
    checked: u64,
) -> Result<(), StatusCode> {
    use arcum_store::ship_authority::workspace::Availability;
    if !workspace.tools.iter().any(|t|
        matches!(t.availability, Availability::Candidate)
            && crate::native_files::is_file_operation(t.operation))
    {
        return Ok(());
    }
    let driver = registry.workspace_file_driver_authorization(workspace, checked).map_err(status)?;
    for tool in &mut workspace.tools {
        if matches!(tool.availability, Availability::Candidate)
            && crate::native_files::is_file_operation(tool.operation)
            && !driver.as_ref().is_some_and(|p| p.allows(tool.capability))
        {
            tool.availability = Availability::ProviderUnavailable;
        }
    }
    Ok(())
}

struct FileAuthorization {
    context: ShipContext,
    workspace: Workspace,
    device: (Uuid, u64),
    tool_version: u64,
    #[cfg(feature = "file-driver-enrollment-review")]
    driver: arcum_store::ship_authority::file_driver_enrollment::FileDriverAuthorization,
}

fn authorize_file(
    bridge: &NativeBridge,
    account: VerifiedAccount,
    request: &FileBody,
    unavailable: StatusCode,
) -> Result<FileAuthorization, StatusCode> {
    let started = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if started >= account.expires {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (context, workspace) = bridge
        .registry
        .workspace_with_member(
            account.user,
            &bridge.catalog(),
            request.visibility,
            request.resource,
            started,
        )
        .map_err(status)?;
    let checked = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if checked >= account.expires {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let tool_version = file_tool_version(&workspace, request, checked).ok_or(unavailable)?;
    let device = file_device(&workspace).ok_or(unavailable)?;
    #[cfg(feature = "file-driver-enrollment-review")]
    let driver = bridge.registry.workspace_file_driver_authorization(&workspace, checked)
        .map_err(status)?
        .filter(|driver| driver.allows(request.operation.capability()))
        .ok_or(unavailable)?;
    Ok(FileAuthorization {
        context,
        workspace,
        device,
        tool_version,
        #[cfg(feature = "file-driver-enrollment-review")]
        driver,
    })
}

impl FileAuthorization {
    fn matches(&self, other: &Self) -> bool {
        #[cfg(feature = "file-driver-enrollment-review")]
        if self.driver != other.driver {
            return false;
        }
        self.context == other.context
            && self.workspace.resource == other.workspace.resource
            && self.device == other.device
            && self.tool_version == other.tool_version
    }
}

fn run_file(
    bridge: &NativeBridge,
    account: VerifiedAccount,
    request: &FileBody,
    before: &FileAuthorization,
) -> Result<crate::native_files::CompletedFile, StatusCode> {
    let runtime = bridge
        .files
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let output = crate::native_files::execute_with_job(
        runtime.runtime.provider().as_ref(),
        &bridge.registry,
        &bridge.catalog(),
        &before.context,
        crate::native_files::Request {
            resource: &before.workspace.resource,
            tool: request.tool,
            grant: request.grant,
            operation: &request.operation,
            payload: &request.payload,
            account_expires: account.expires,
            visibility_expires: before.workspace.visibility_expires,
        },
    )
    .map_err(|error| match error {
        crate::native_delivery::DeliveryError::Claim(error) => status(error),
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    // A completed native operation does not authorize disclosure by itself.
    let after = authorize_file(bridge, account, request, StatusCode::CONFLICT)?;
    if !before.matches(&after) {
        return Err(StatusCode::CONFLICT);
    }
    Ok(output)
}

fn admit_file_worker(
    bridge: &NativeBridge,
    headers: &HeaderMap,
    user: Uuid,
    resource: Uuid,
    destination: Option<Uuid>,
) -> Result<OperationSlot, StatusCode> {
    let mount = bridge
        .files
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(headers, &mount.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    mount
        .quota
        .try_reserve_pair(user, resource, destination)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

async fn files(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<FileBody>,
) -> Result<Response, StatusCode> {
    let account = account(auth)?;
    let permit = admit_file_worker(&bridge, &headers, account.user, request.resource, None)?;
    let completed = tokio::task::spawn_blocking(move || {
        // Keep the slot until native processing ends, even if HTTP disconnects.
        let _permit = permit;
        let before = authorize_file(&bridge, account, &request, StatusCode::FORBIDDEN)?;
        run_file(&bridge, account, &request, &before)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(serde_json::json!({"bytes":completed.bytes})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyFileBody {
    source: CopyEndpoint,
    destination: CopyEndpoint,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyEndpoint {
    resource: Uuid,
    visibility: Uuid,
    tool: Uuid,
    grant: Uuid,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileGrant {
    tool: Uuid,
    grant: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveFileBody {
    source: CopyEndpoint,
    destination: CopyEndpoint,
    stat: FileGrant,
    remove: FileGrant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamCopyBody {
    source: CopyEndpoint,
    destination: CopyEndpoint,
    stat: FileGrant,
    upload: Uuid,
    #[serde(default)]
    resume: bool,
    remove: Option<FileGrant>,
    chunk_bytes: Option<u32>,
    /// Folder recovery pins the preflight file identity across browser restarts.
    expected_source_identity: Option<[u8; 32]>,
}

#[derive(Deserialize)]
struct StageProgress {
    received: u64,
    staged: bool,
    // An authenticated hint, not a final publication receipt. The publish
    // operation must still verify the exact destination and source digest.
    #[serde(default)]
    published_size: Option<u64>,
}

#[derive(Deserialize)]
struct PublishedCopy {
    published: bool,
    size_bytes: u64,
}

#[derive(Deserialize)]
struct MoveSourceStat {
    identity: [u8; 32],
    size_bytes: u64,
}

impl CopyEndpoint {
    fn request(&self, operation: ReadRequest, payload: Vec<u8>) -> FileBody {
        FileBody {
            resource: self.resource,
            visibility: self.visibility,
            tool: self.tool,
            grant: self.grant,
            operation,
            payload,
        }
    }

    fn request_with_grant(&self, grant: FileGrant, operation: ReadRequest) -> FileBody {
        let mut request = self.request(operation, Vec::new());
        request.tool = grant.tool;
        request.grant = grant.grant;
        request
    }
}

async fn copy_file(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<CopyFileBody>,
) -> Result<Response, StatusCode> {
    transfer_file(bridge, account(auth)?, headers, request, None).await
}

fn relay_chunks(
    size: u64,
    staged: u64,
    chunk_bytes: u32,
    mut read: impl FnMut(u64, u32) -> Result<Vec<u8>, StatusCode>,
    mut append: impl FnMut(u64, Vec<u8>) -> Result<(), StatusCode>,
) -> Result<[u8; 32], StatusCode> {
    if !(1..=MAX_UPLOAD_CHUNK).contains(&chunk_bytes) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if staged > size {
        return Err(StatusCode::CONFLICT);
    }
    let mut digest = operation_hasher();
    let mut offset = 0;
    while offset < size {
        // Rehash the entire pinned source, but do not retransmit a staged
        // prefix. Split at the exact recovery offset even if chunk size changed.
        // Publish independently hashes the whole stage before rename.
        let end = if offset < staged { staged } else { size };
        let length = (end - offset).min(u64::from(chunk_bytes)) as u32;
        let bytes = read(offset, length)?;
        if bytes.len() != length as usize {
            return Err(StatusCode::CONFLICT);
        }
        digest.update(&bytes);
        if offset >= staged {
            append(offset, bytes)?;
        }
        offset += u64::from(length);
    }
    Ok(digest.finalize().into())
}

async fn copy_file_stream(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<StreamCopyBody>,
) -> Result<Response, StatusCode> {
    if request.remove.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    transfer_file_stream(bridge, account(auth)?, headers, request).await
}

async fn move_file_stream(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<StreamCopyBody>,
) -> Result<Response, StatusCode> {
    if request.remove.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    transfer_file_stream(bridge, account(auth)?, headers, request).await
}

async fn transfer_file_stream(
    bridge: Arc<NativeBridge>,
    account: VerifiedAccount,
    headers: HeaderMap,
    request: StreamCopyBody,
) -> Result<Response, StatusCode> {
    let permit = admit_file_worker(
        &bridge,
        &headers,
        account.user,
        request.source.resource,
        Some(request.destination.resource),
    )?;
    let chunk_bytes = request.chunk_bytes.unwrap_or(MAX_FILE_CREATE);
    if request.source.resource == request.destination.resource
        || request.upload.is_nil()
        || !(1..=MAX_UPLOAD_CHUNK).contains(&chunk_bytes)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    bridge
        .files
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .runtime
        .require_transfer(FileTransfer::Streamed {
            remove: request.remove.is_some(),
        })?;
    let response = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let destination = |action, payload| {
            request.destination.request(
                ReadRequest::FileUpload {
                    path: request.destination.path.clone(),
                    upload: request.upload,
                    action,
                },
                payload,
            )
        };
        let source = |offset, length, expected_identity| {
            request.source.request(
                ReadRequest::FileRead {
                    path: request.source.path.clone(),
                    offset,
                    length,
                    expected_identity,
                },
                Vec::new(),
            )
        };
        let stat = request.source.request_with_grant(
            request.stat,
            ReadRequest::FileStat {
                path: request.source.path.clone(),
            },
        );
        let stage = destination(UploadStep::Status, Vec::new());
        let read_probe = source(0, 1, None);
        for request in [&stage, &stat, &read_probe] {
            request
                .operation
                .validate_payload(&request.payload)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
        }
        let destination_before = authorize_file(&bridge, account, &stage, StatusCode::FORBIDDEN)?;
        let source_before = authorize_file(&bridge, account, &read_probe, StatusCode::FORBIDDEN)?;
        let stat_before = authorize_file(&bridge, account, &stat, StatusCode::FORBIDDEN)?;
        if destination_before.context != source_before.context
            || stat_before.context != source_before.context
            || stat_before.workspace.resource != source_before.workspace.resource
            || stat_before.device != source_before.device
        {
            return Err(StatusCode::CONFLICT);
        }
        let run_current = |request: &FileBody, expected: &FileAuthorization| {
            let current = authorize_file(&bridge, account, request, StatusCode::FORBIDDEN)?;
            if !expected.matches(&current) {
                return Err(StatusCode::CONFLICT);
            }
            run_file(&bridge, account, request, &current)
        };
        let stat_reply = run_current(&stat, &stat_before)?;
        let snapshot: MoveSourceStat = serde_json::from_slice(&stat_reply.bytes)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if snapshot.identity == [0; 32] {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if request
            .expected_source_identity
            .is_some_and(|expected| expected != snapshot.identity)
        {
            return Err(StatusCode::CONFLICT);
        }
        if snapshot.size_bytes > MAX_UPLOAD_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let removal = if let Some(grant) = request.remove {
            let operation = ReadRequest::FileRemovePinned {
                path: request.source.path.clone(),
                expected_digest: operation_digest(&[]),
                expected_identity: snapshot.identity,
            };
            let remove = request.source.request_with_grant(grant, operation);
            let before = authorize_file(&bridge, account, &remove, StatusCode::FORBIDDEN)?;
            if before.context != source_before.context
                || before.workspace.resource != source_before.workspace.resource
                || before.device != source_before.device
            {
                return Err(StatusCode::CONFLICT);
            }
            Some((remove, before))
        } else {
            None
        };
        let stage_reply = run_current(&stage, &destination_before)?;
        let stage_progress: StageProgress = serde_json::from_slice(&stage_reply.bytes)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let staged_bytes = if let Some(published_size) = stage_progress.published_size {
            if !request.resume
                || stage_progress.staged
                || stage_progress.received != 0
                || published_size != snapshot.size_bytes
            {
                return Err(StatusCode::CONFLICT);
            }
            // Rehash the original pinned source without resending bytes.
            // Publish must reconcile the exact durable receipt, not overwrite.
            published_size
        } else {
            if (!stage_progress.staged && stage_progress.received != 0)
                || stage_progress.staged != request.resume
                || stage_progress.received > snapshot.size_bytes
            {
                return Err(StatusCode::CONFLICT);
            }
            stage_progress.received
        };
        let digest = relay_chunks(
            snapshot.size_bytes,
            staged_bytes,
            chunk_bytes,
            |offset, length| {
                run_current(
                    &source(offset, length, Some(snapshot.identity)),
                    &source_before,
                )
                .map(|reply| reply.bytes)
            },
            |offset, bytes| {
                let length = bytes.len() as u32;
                let append = destination(
                    UploadStep::Append {
                        offset,
                        length,
                        content_digest: operation_digest(&bytes),
                    },
                    bytes,
                );
                let result = run_current(&append, &destination_before)?;
                let progress: StageProgress = serde_json::from_slice(&result.bytes)
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                let expected = stage_progress.received.max(offset + u64::from(length));
                if !progress.staged
                    || progress.published_size.is_some()
                    || progress.received != expected
                {
                    return Err(StatusCode::CONFLICT);
                }
                Ok(())
            },
        )?;
        let publish = destination(
            UploadStep::Publish {
                size: snapshot.size_bytes,
                content_digest: digest,
            },
            Vec::new(),
        );
        let result = run_current(&publish, &destination_before)?;
        let publication: PublishedCopy =
            serde_json::from_slice(&result.bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !publication.published || publication.size_bytes != snapshot.size_bytes {
            return Err(StatusCode::CONFLICT);
        }
        let mut response = serde_json::json!({
            "copied_bytes": snapshot.size_bytes,
            "upload": request.upload,
            "source_job": stat_reply.job,
            "destination_job": result.job,
        });
        if let Some((mut remove, before)) = removal {
            remove.operation = ReadRequest::FileRemovePinned {
                path: request.source.path,
                expected_digest: digest,
                expected_identity: snapshot.identity,
            };
            let removed = (|| {
                let current = authorize_file(&bridge, account, &remove, StatusCode::FORBIDDEN)?;
                if !before.matches(&current) {
                    return Err(StatusCode::CONFLICT);
                }
                remove_after_destination_recheck(
                    || {
                        let current =
                            authorize_file(&bridge, account, &publish, StatusCode::CONFLICT)?;
                        if !destination_before.matches(&current) {
                            return Err(StatusCode::CONFLICT);
                        }
                        // Reconcile the destination's original publication
                        // identity under fresh authority immediately before
                        // removing the exact pinned source. Older workers
                        // without durable receipts cannot confirm this move.
                        let reply = run_current(&stage, &destination_before)?;
                        let confirmed: StageProgress = serde_json::from_slice(&reply.bytes)
                            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                        if confirmed.staged
                            || confirmed.received != 0
                            || confirmed.published_size != Some(snapshot.size_bytes)
                        {
                            return Err(StatusCode::CONFLICT);
                        }
                        Ok(())
                    },
                    || run_file(&bridge, account, &remove, &current).ok(),
                )
            })()
            .ok()
            .flatten();
            response["source_removal"] = serde_json::json!(if removed.is_some() {
                "confirmed"
            } else {
                "unconfirmed"
            });
            if let Some(removed) = removed {
                response["removal_job"] = serde_json::json!(removed.job);
            }
        }
        Ok(response)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(response))
}

#[cfg(test)]
#[test]
fn file_relay_resumes_without_resending_staged_bytes() {
    let source = b"verified contents";
    for staged in [0, 1, 4, 7, source.len()] {
        let mut destination = source[..staged].to_vec();
        let digest = relay_chunks(
            source.len() as u64,
            staged as u64,
            4,
            |offset, length| {
                let start = offset as usize;
                Ok(source[start..start + length as usize].to_vec())
            },
            |offset, bytes| {
                assert_eq!(offset as usize, destination.len());
                assert!(!bytes.is_empty() && bytes.len() <= 4);
                destination.extend(bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(destination, source);
        assert_eq!(digest, operation_digest(source));
        if staged > 0 {
            destination[0] ^= 1;
            assert_ne!(digest, operation_digest(&destination));
        }
    }
    assert_eq!(
        relay_chunks(1, 2, 4, |_, _| unreachable!(), |_, _| unreachable!()),
        Err(StatusCode::CONFLICT)
    );
    assert_eq!(
        relay_chunks(0, 0, 4, |_, _| unreachable!(), |_, _| unreachable!()).unwrap(),
        operation_digest(&[])
    );
}

#[cfg(test)]
#[test]
fn file_relay_hashes_each_bounded_range_before_publication() {
    let bytes = vec![0x9c; MAX_UPLOAD_CHUNK as usize + 13];
    let mut received = Vec::new();
    let digest = relay_chunks(
        bytes.len() as u64,
        0,
        MAX_UPLOAD_CHUNK,
        |offset, length| Ok(bytes[offset as usize..offset as usize + length as usize].to_vec()),
        |offset, chunk| {
            assert_eq!(received.len(), offset as usize);
            assert!(chunk.len() <= MAX_UPLOAD_CHUNK as usize);
            received.extend(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(received, bytes);
    assert_eq!(digest, operation_digest(&bytes));
    assert_eq!(
        relay_chunks(
            2,
            0,
            MAX_FILE_CREATE,
            |_, _| Ok(vec![0]),
            |_, _| panic!("short source range must not be staged")
        ),
        Err(StatusCode::CONFLICT)
    );
}

async fn move_resource_file(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<MoveFileBody>,
) -> Result<Response, StatusCode> {
    transfer_file(
        bridge,
        account(auth)?,
        headers,
        CopyFileBody {
            source: request.source,
            destination: request.destination,
        },
        Some((request.stat, request.remove)),
    )
    .await
}

// Separate the destination recheck from source dispatch so a failed
// recheck cannot accidentally become an unconfirmed removal attempt.
fn remove_after_destination_recheck<T>(
    recheck: impl FnOnce() -> Result<(), StatusCode>,
    remove: impl FnOnce() -> Option<T>,
) -> Result<Option<T>, StatusCode> {
    recheck()?;
    Ok(remove())
}

#[cfg(test)]
#[test]
fn move_removal_requires_fresh_destination_before_dispatch() {
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::CONFLICT,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        assert_eq!(
            remove_after_destination_recheck(
                || Err(status),
                || -> Option<()> { panic!("source removal dispatched after destination denial") }
            ),
            Err(status)
        );
    }
    let checked = std::cell::Cell::new(false);
    assert_eq!(
        remove_after_destination_recheck(
            || {
                checked.set(true);
                Ok(())
            },
            || {
                assert!(checked.get());
                Some(7)
            },
        ),
        Ok(Some(7))
    );
    assert_eq!(
        remove_after_destination_recheck(|| Ok(()), || None::<()>),
        Ok(None)
    );
}

async fn transfer_file(
    bridge: Arc<NativeBridge>,
    account: VerifiedAccount,
    headers: HeaderMap,
    request: CopyFileBody,
    move_grants: Option<(FileGrant, FileGrant)>,
) -> Result<Response, StatusCode> {
    let permit = admit_file_worker(
        &bridge,
        &headers,
        account.user,
        request.source.resource,
        Some(request.destination.resource),
    )?;
    if request.source.resource == request.destination.resource {
        return Err(StatusCode::BAD_REQUEST);
    }
    bridge
        .files
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .runtime
        .require_transfer(FileTransfer::Bounded {
            remove: move_grants.is_some(),
        })?;
    let response = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let source = request.source.request(
            ReadRequest::FileRead {
                path: request.source.path.clone(),
                offset: 0,
                length: MAX_FILE_CREATE + 1,
                expected_identity: None,
            },
            Vec::new(),
        );
        let create = |payload: Vec<u8>| {
            request.destination.request(
                ReadRequest::FileCreate {
                    path: request.destination.path.clone(),
                    length: payload.len() as u32,
                    content_digest: operation_digest(&payload),
                },
                payload,
            )
        };
        let empty = create(Vec::new());
        for request in [&source, &empty] {
            request
                .operation
                .validate_payload(&request.payload)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
        }
        let destination_before = authorize_file(&bridge, account, &empty, StatusCode::FORBIDDEN)?;
        let source_before = authorize_file(&bridge, account, &source, StatusCode::FORBIDDEN)?;
        if source_before.context != destination_before.context {
            return Err(StatusCode::CONFLICT);
        }

        let removal = if let Some((stat_grant, remove_grant)) = move_grants {
            let stat = request.source.request_with_grant(
                stat_grant,
                ReadRequest::FileStat {
                    path: request.source.path.clone(),
                },
            );
            let stat_before = authorize_file(&bridge, account, &stat, StatusCode::FORBIDDEN)?;
            if stat_before.context != source_before.context
                || stat_before.device != source_before.device
                || stat_before.workspace.resource != source_before.workspace.resource
            {
                return Err(StatusCode::CONFLICT);
            }
            let stat = run_file(&bridge, account, &stat, &stat_before)?;
            let snapshot: MoveSourceStat =
                serde_json::from_slice(&stat.bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if snapshot.identity == [0; 32] {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            if snapshot.size_bytes > u64::from(MAX_FILE_CREATE) {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let remove = request.source.request_with_grant(
                remove_grant,
                ReadRequest::FileRemove {
                    path: request.source.path.clone(),
                    expected_digest: operation_digest(&[]),
                    expected_identity: Some(snapshot.identity),
                },
            );
            let remove_before = authorize_file(&bridge, account, &remove, StatusCode::FORBIDDEN)?;
            if remove_before.context != source_before.context
                || remove_before.device != source_before.device
                || remove_before.workspace.resource != source_before.workspace.resource
            {
                return Err(StatusCode::CONFLICT);
            }
            Some((remove, remove_before, snapshot))
        } else {
            None
        };

        let read = run_file(&bridge, account, &source, &source_before)?;
        if read.bytes.len() > MAX_FILE_CREATE as usize {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if removal
            .as_ref()
            .is_some_and(|(_, _, snapshot)| snapshot.size_bytes != read.bytes.len() as u64)
        {
            return Err(StatusCode::CONFLICT);
        }
        let destination = create(read.bytes);
        let destination_current =
            authorize_file(&bridge, account, &destination, StatusCode::FORBIDDEN)?;
        if !destination_before.matches(&destination_current) {
            return Err(StatusCode::CONFLICT);
        }
        let written = run_file(&bridge, account, &destination, &destination_current)?;
        let mut response = serde_json::json!({
            "copied_bytes": destination.payload.len(),
            "source_job": read.job,
            "destination_job": written.job,
        });
        if let Some((mut removal, original, snapshot)) = removal {
            removal.operation = ReadRequest::FileRemove {
                path: request.source.path,
                expected_digest: operation_digest(&destination.payload),
                expected_identity: Some(snapshot.identity),
            };
            let current = authorize_file(&bridge, account, &removal, StatusCode::FORBIDDEN);
            let removed = match current {
                Ok(current) if original.matches(&current) => {
                    // Source authorization may have taken long enough for the
                    // destination binding or grant to change. Refuse removal
                    // before dispatch if that authority no longer matches.
                    remove_after_destination_recheck(
                        || {
                            let guard = authorize_file(
                                &bridge,
                                account,
                                &destination,
                                StatusCode::CONFLICT,
                            )?;
                            if !destination_current.matches(&guard) {
                                return Err(StatusCode::CONFLICT);
                            }
                            Ok(())
                        },
                        || run_file(&bridge, account, &removal, &current).ok(),
                    )?
                }
                _ => None,
            };
            let destination_after =
                authorize_file(&bridge, account, &destination, StatusCode::CONFLICT)?;
            if !destination_current.matches(&destination_after) {
                return Err(StatusCode::CONFLICT);
            }
            response["source_removal"] = serde_json::json!(if removed.is_some() {
                "confirmed"
            } else {
                "unconfirmed"
            });
            if let Some(completed) = removed {
                response["removal_job"] = serde_json::json!(completed.job);
            }
        }
        Ok::<_, StatusCode>(response)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(response))
}

#[cfg(test)]
#[test]
fn file_runtime_origin_is_exact_and_single() {
    use axum::http::HeaderValue;
    let expected = "https://lab.example:8443";
    assert!(crate::native_runtime::valid_origin(expected));
    let mut hs = HeaderMap::new();
    assert!(!same_file_origin(&hs, expected));
    hs.insert(header::ORIGIN, HeaderValue::from_static("null"));
    assert!(!same_file_origin(&hs, expected));
    hs.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://other.example:8443"),
    );
    assert!(!same_file_origin(&hs, expected));
    hs.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://lab.example:8443"),
    );
    assert!(same_file_origin(&hs, expected));
    hs.append(
        header::ORIGIN,
        HeaderValue::from_static("https://lab.example:8443"),
    );
    assert!(!same_file_origin(&hs, expected));
}

#[cfg(test)]
#[test]
fn file_output_requires_current_exact_tool_and_device() {
    use arcum_domain::{
        execution_authority::Capability,
        inventory::{InventoryResource, ResourceType},
        typed_read::{ReadKind, ReadRequest},
    };
    use arcum_store::ship_authority::{
        server::ServerView,
        workspace::{Availability, ToolView, Workspace},
    };

    let mut request = FileBody {
        resource: Uuid::new_v4(),
        visibility: Uuid::new_v4(),
        tool: Uuid::new_v4(),
        grant: Uuid::new_v4(),
        operation: ReadRequest::DirectoryList {
            path: None,
            max_entries: 8,
        },
        payload: Vec::new(),
    };
    let connector = Uuid::new_v4();
    let mut view = Workspace {
        resource: InventoryResource {
            id: request.resource,
            ship_id: Uuid::new_v4(),
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
            name: "fixture".into(),
            revision: 1,
        },
        fence: 4,
        origin: "brought_in",
        mode: "ready",
        visibility_expires: 200,
        tools: vec![ToolView {
            id: request.tool,
            version: 2,
            operation: ReadKind::DirectoryList,
            capability: Capability::FilesRead,
            grants: vec![request.grant],
            availability: Availability::Candidate,
            valid_until: Some(190),
        }],
        server: Some(ServerView {
            enrollment: "enrolled",
            binding: "bound",
            generation: Some(7),
            connector: Some(connector),
            expires_at: Some(210),
            capabilities: Vec::new(),
            details: None,
            signal: "fixture",
        }),
    };
    assert_eq!(file_device(&view), Some((connector, 7)));
    assert_eq!(file_tool_version(&view, &request, 189), Some(2));
    assert_eq!(file_tool_version(&view, &request, 190), None);
    request.operation = ReadRequest::FileStat {
        path: "fixture".into(),
    };
    assert_eq!(file_tool_version(&view, &request, 189), None);
    request.operation = ReadRequest::DirectoryList {
        path: None,
        max_entries: 8,
    };
    view.server.as_mut().unwrap().expires_at = Some(189);
    assert_eq!(file_tool_version(&view, &request, 189), None);
    view.server.as_mut().unwrap().connector = Some(Uuid::new_v4());
    assert_ne!(file_device(&view), Some((connector, 7)));
}

// Bounded browser sessions; only trusted runtime composition can mount them.
#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct OperationLimits {
    total: usize,
    per_user: usize,
    per_resource: usize,
}

impl Default for OperationLimits {
    fn default() -> Self {
        Self {
            total: 8,
            per_user: 8,
            per_resource: 8,
        }
    }
}

impl OperationLimits {
    pub(crate) fn valid_file(self) -> bool {
        self.valid() && self.total <= 64
    }

    pub(crate) fn valid(self) -> bool {
        (1..=1024).contains(&self.total)
            && (1..=self.total).contains(&self.per_user)
            && (1..=self.total).contains(&self.per_resource)
    }
}

#[derive(Default)]
struct OperationCounts {
    total: usize,
    users: std::collections::HashMap<Uuid, usize>,
    resources: std::collections::HashMap<Uuid, usize>,
}

struct OperationQuota {
    limits: OperationLimits,
    counts: std::sync::Mutex<OperationCounts>,
}

impl OperationQuota {
    fn try_reserve(self: &Arc<Self>, user: Uuid, resource: Uuid) -> Option<OperationSlot> {
        self.try_reserve_pair(user, resource, None)
    }

    // Charge one operation and both distinct resources under the same lock.
    fn try_reserve_pair(
        self: &Arc<Self>,
        user: Uuid,
        resource: Uuid,
        destination: Option<Uuid>,
    ) -> Option<OperationSlot> {
        let destination = destination.filter(|id| *id != resource);
        let mut counts = self.counts.lock().ok()?;
        if destination.is_some_and(|id| {
            counts.resources.get(&id).copied().unwrap_or(0) >= self.limits.per_resource
        }) {
            return None;
        }
        if counts.total >= self.limits.total
            || counts.users.get(&user).copied().unwrap_or(0) >= self.limits.per_user
            || counts.resources.get(&resource).copied().unwrap_or(0) >= self.limits.per_resource
        {
            return None;
        }
        counts.total += 1;
        *counts.users.entry(user).or_default() += 1;
        *counts.resources.entry(resource).or_default() += 1;
        if let Some(id) = destination {
            *counts.resources.entry(id).or_default() += 1;
        }
        Some(OperationSlot {
            destination,
            quota: self.clone(),
            user,
            resource,
        })
    }
}

struct OperationSlot {
    destination: Option<Uuid>,
    quota: Arc<OperationQuota>,
    user: Uuid,
    resource: Uuid,
}

impl OperationSlot {
    fn open<T: Send + 'static>(
        self,
        open: impl FnOnce() -> Result<T, StatusCode> + Send + 'static,
    ) -> tokio::task::JoinHandle<Result<(T, Self), StatusCode>> {
        tokio::task::spawn_blocking(move || open().map(|session| (session, self)))
    }
}

impl Drop for OperationSlot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.quota.counts.lock() {
            if let Some(id) = self.destination {
                release_operation_count(counts.resources.entry(id));
            }
            counts.total -= 1;
            release_operation_count(counts.users.entry(self.user));
            release_operation_count(counts.resources.entry(self.resource));
        }
    }
}

fn release_operation_count(entry: std::collections::hash_map::Entry<'_, Uuid, usize>) {
    if let std::collections::hash_map::Entry::Occupied(mut count) = entry {
        if *count.get() == 1 {
            count.remove();
        } else {
            *count.get_mut() -= 1;
        }
    }
}
#[cfg(test)]
mod terminal_quota_tests {
    use super::*;

    #[test]
    fn file_pair_admission_is_atomic_and_releases_both_endpoints() {
        let limits = OperationLimits {
            total: 20,
            per_user: 2,
            per_resource: 1,
        };
        assert!(limits.valid_file());
        assert!(!OperationLimits {
            total: 65,
            ..limits
        }
        .valid_file());
        let quota = Arc::new(OperationQuota {
            limits,
            counts: Default::default(),
        });
        let (user, a, b, c) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let pair = quota.try_reserve_pair(user, a, Some(b)).unwrap();
        assert!(quota.try_reserve_pair(user, c, Some(b)).is_none());
        assert!(quota.try_reserve(user, b).is_none());
        let other = quota.try_reserve(user, c).unwrap();
        assert!(quota.try_reserve(user, Uuid::new_v4()).is_none());
        drop((pair, other));
        assert!(quota.try_reserve_pair(user, b, Some(a)).is_some());
        let counts = quota.counts.lock().unwrap();
        assert!(counts.resources.is_empty() && counts.users.is_empty() && counts.total == 0);
    }

    #[test]
    fn abandoned_open_holds_slot_until_worker_exits() {
        let quota = Arc::new(OperationQuota {
            limits: OperationLimits {
                total: 1,
                per_user: 1,
                per_resource: 1,
            },
            counts: Default::default(),
        });
        let user = Uuid::new_v4();
        let resource = Uuid::new_v4();
        let (started, worker_started) = std::sync::mpsc::channel();
        let (finish, worker_finish) = std::sync::mpsc::channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        runtime.block_on(async {
            let open = quota.try_reserve(user, resource).unwrap().open(move || {
                started.send(()).unwrap();
                worker_finish.recv().unwrap();
                Ok(())
            });
            worker_started.recv().unwrap();
            drop(open);
            let still_reserved = quota.try_reserve(user, resource).is_none();
            finish.send(()).unwrap();
            assert!(still_reserved);
        });
        drop(runtime);
        assert!(quota.try_reserve(user, resource).is_some());
    }

    #[test]
    fn overlapping_exchange_is_refused_until_the_admitted_worker_exits() {
        let slot = Arc::new(tokio::sync::Semaphore::new(1));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (started, worker_started) = std::sync::mpsc::channel();
        let (resume, worker_resume) = std::sync::mpsc::channel();
        runtime.block_on(async {
            let permit = reserve_terminal_exchange(&slot).unwrap();
            let work = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                started.send(()).unwrap();
                worker_resume.recv().unwrap();
            });
            worker_started.recv().unwrap();
            let competing = reserve_terminal_exchange(&slot);
            resume.send(()).unwrap();
            assert!(matches!(competing, Err(StatusCode::CONFLICT)));
            work.await.unwrap();
            assert!(reserve_terminal_exchange(&slot).is_ok());
        });
    }

    #[test]
    fn terminal_diagnostics_omit_engine_error_contents() {
        use crate::native_delivery::DeliveryError;

        let error = DeliveryError::Claim(StoreError::Engine("private diagnostic".into()));
        assert_eq!(terminal_failure_category(&error), "authority_engine");
        assert_eq!(terminal_error(error), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            terminal_failure_category(&DeliveryError::Transport),
            "transport"
        );
    }

    #[test]
    fn response_requires_live_entry_after_worker_returns() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let cancelled = AtomicBool::new(false);
        assert!(terminal_live(&cancelled, 10, Some(9)));
        assert!(!terminal_live(&cancelled, 10, Some(10)));
        assert!(!terminal_live(&cancelled, 10, None));
        cancelled.store(true, Ordering::Release);
        assert!(!terminal_live(&cancelled, 10, Some(9)));
    }

    #[test]
    fn enforces_each_limit_and_releases_slots() {
        let quota = Arc::new(OperationQuota {
            limits: OperationLimits {
                total: 2,
                per_user: 1,
                per_resource: 1,
            },
            counts: Default::default(),
        });
        let owner = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let target = Uuid::new_v4();
        let other = Uuid::new_v4();

        let first = quota.try_reserve(owner, target).unwrap();
        assert!(quota.try_reserve(owner, other).is_none());
        assert!(quota.try_reserve(peer, target).is_none());
        let second = quota.try_reserve(peer, other).unwrap();
        assert!(quota.try_reserve(Uuid::new_v4(), Uuid::new_v4()).is_none());

        drop(first);
        assert!(quota.try_reserve(owner, target).is_some());
        drop(second);
        let counts = quota.counts.lock().unwrap();
        assert_eq!(counts.total, 0);
        assert!(counts.users.is_empty());
        assert!(counts.resources.is_empty());
    }
}

struct TerminalEntry {
    owner: Uuid,
    account_expires: u64,
    session_pin: [u8; 32],
    expires: u64,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    session: std::sync::Mutex<crate::native_terminal::Session>,
    exchange_slot: Arc<tokio::sync::Semaphore>,
    _slot: OperationSlot,
}
struct TerminalAccess {
    runtime: Arc<dyn crate::native_terminal::TerminalRuntime>,
    origin: String,
    quota: Arc<OperationQuota>,
    sessions: std::sync::Mutex<std::collections::HashMap<Uuid, Arc<TerminalEntry>>>,
}
impl TerminalAccess {
    fn remove(&self, id: Uuid) {
        if let Ok(mut sessions) = self.sessions.lock() {
            if let Some(entry) = sessions.remove(&id) {
                entry
                    .cancelled
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
    }
}
fn terminal_error(e: crate::native_delivery::DeliveryError) -> StatusCode {
    match e {
        crate::native_delivery::DeliveryError::Claim(e) => status(e),
        crate::native_delivery::DeliveryError::Clock => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
// Keep engine error contents, credentials and resource identifiers out of logs.
fn terminal_failure_category(error: &crate::native_delivery::DeliveryError) -> &'static str {
    use crate::native_delivery::DeliveryError;
    match error {
        DeliveryError::Claim(StoreError::Engine(_)) => "authority_engine",
        DeliveryError::Claim(_) => "authority",
        DeliveryError::Clock => "deadline",
        DeliveryError::Signer => "signer",
        DeliveryError::Transport => "transport",
        DeliveryError::Receipt => "receipt",
        DeliveryError::Unconfirmed => "unconfirmed",
        DeliveryError::Commit(_) => "commit",
    }
}

fn terminal_open_error(error: crate::native_delivery::DeliveryError) -> StatusCode {
    let category = terminal_failure_category(&error);
    let status = terminal_error(error);
    if status == StatusCode::SERVICE_UNAVAILABLE {
        eprintln!("native console open unavailable: {category}");
    }
    status
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleOpen {
    resource: Uuid,
    visibility: Uuid,
    tool: Uuid,
    grant: Uuid,
    cols: u16,
    rows: u16,
}
async fn terminal_open(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<ConsoleOpen>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let session_pin = a.session_pin.ok_or(StatusCode::FORBIDDEN)?;
    let t = s.terminals.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(&headers, &t.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    if [q.resource, q.visibility, q.tool, q.grant]
        .iter()
        .any(Uuid::is_nil)
        || !(1..=500).contains(&q.cols)
        || !(1..=200).contains(&q.rows)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let slot = t
        .quota
        .try_reserve(a.user, q.resource)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let runtime = t.runtime.clone();
    let (session, slot) = slot
        .open(move || {
            crate::native_terminal::Session::open(
                runtime.as_ref(),
                &s.registry,
                &s.catalog(),
                crate::native_terminal::OpenRequest {
                    user: a.user,
                    account_expires: a.expires,
                    resource: q.resource,
                    visibility: q.visibility,
                    tool: q.tool,
                    grant: q.grant,
                    cols: q.cols,
                    rows: q.rows,
                },
            )
            .map_err(terminal_open_error)
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    let id = Uuid::new_v4();
    let expires = session.expires();
    let delay = expires
        .checked_sub(now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?)
        .filter(|x| *x > 0)
        .ok_or(StatusCode::CONFLICT)?;
    let cancelled = session.cancel_handle();
    let entry = Arc::new(TerminalEntry {
        owner: a.user,
        account_expires: a.expires,
        session_pin,
        expires,
        cancelled,
        session: std::sync::Mutex::new(session),
        exchange_slot: Arc::new(tokio::sync::Semaphore::new(1)),
        _slot: slot,
    });
    {
        let mut sessions = t
            .sessions
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if sessions.contains_key(&id) {
            return Err(StatusCode::CONFLICT);
        }
        sessions.insert(id, entry);
    }
    let weak = Arc::downgrade(&t);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        if let Some(t) = weak.upgrade() {
            t.remove(id);
        }
    });
    Ok(private(serde_json::json!({"session":id,"expires":expires})))
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ConsoleInput {
    Input { bytes: Vec<u8> },
    Resize { cols: u16, rows: u16 },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleExchange {
    session: Uuid,
    input: Option<ConsoleInput>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleClose {
    session: Uuid,
}
fn terminal_entry(
    t: &TerminalAccess,
    a: VerifiedAccount,
    id: Uuid,
) -> Result<Arc<TerminalEntry>, StatusCode> {
    let entry = t
        .sessions
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .get(&id)
        .cloned()
        .ok_or(StatusCode::CONFLICT)?;
    if entry.owner != a.user
        || entry.account_expires != a.expires
        || a.session_pin != Some(entry.session_pin)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if !terminal_live(&entry.cancelled, entry.expires, now()) {
        t.remove(id);
        return Err(StatusCode::CONFLICT);
    }
    Ok(entry)
}
fn terminal_live(
    cancelled: &std::sync::atomic::AtomicBool,
    expires: u64,
    checked_at: Option<u64>,
) -> bool {
    checked_at.is_some_and(|time| time < expires)
        && !cancelled.load(std::sync::atomic::Ordering::Acquire)
}

fn reserve_terminal_exchange(
    slot: &Arc<tokio::sync::Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
    Arc::clone(slot)
        .try_acquire_owned()
        .map_err(|_| StatusCode::CONFLICT)
}

async fn terminal_exchange(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<ConsoleExchange>,
) -> Result<Response, StatusCode> {
    use arcum_domain::terminal_wire::{Direction, Frame};
    let a = account(auth)?;
    let t = s.terminals.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(&headers, &t.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    let entry = terminal_entry(&t, a, q.session)?;
    // Admit at most one exchange before queuing native work. A competing
    // client request must not tear down the admitted exchange or its PTY.
    let exchange_slot = reserve_terminal_exchange(&entry.exchange_slot)?;
    let input = q.input.map(|v| match v {
        ConsoleInput::Input { bytes } => Frame::Input(bytes),
        ConsoleInput::Resize { cols, rows } => Frame::Resize { cols, rows },
    });
    if input
        .as_ref()
        .is_some_and(|v| v.validate(Direction::ToConnector).is_err())
    {
        t.remove(q.session);
        return Err(StatusCode::BAD_REQUEST);
    }
    let worker_entry = Arc::clone(&entry);
    let result = tokio::task::spawn_blocking(move || {
        let _exchange_slot = exchange_slot;
        let mut session = worker_entry
            .session
            .try_lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if worker_entry
            .cancelled
            .load(std::sync::atomic::Ordering::Acquire)
        {
            session.close();
            return Err(StatusCode::CONFLICT);
        }
        session
            .exchange(&s.registry, &s.catalog(), a.user, a.expires, input.as_ref())
            .map_err(terminal_error)
    })
    .await;
    // A concurrent close can remove the entry after the worker's final proof.
    // Check the same entry again before releasing its buffered output.
    if matches!(&result, Ok(Ok(Some(Frame::Output(_)) | None)))
        && !terminal_live(&entry.cancelled, entry.expires, now())
    {
        t.remove(q.session);
        return Err(StatusCode::CONFLICT);
    }
    match result {
        Ok(Ok(Some(Frame::Output(bytes)))) => {
            Ok(private(serde_json::json!({"bytes":bytes,"closed":false})))
        }
        Ok(Ok(None)) => Ok(private(serde_json::json!({"bytes":[],"closed":false}))),
        Ok(Ok(Some(Frame::Closed))) => {
            t.remove(q.session);
            Ok(private(serde_json::json!({"bytes":[],"closed":true})))
        }
        Ok(Err(e)) => {
            t.remove(q.session);
            Err(e)
        }
        _ => {
            t.remove(q.session);
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}
async fn terminal_close(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<ConsoleClose>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let t = s
        .terminals
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(&headers, &t.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    let entry = terminal_entry(t, a, q.session)?;
    t.remove(q.session);
    if let Ok(mut session) = entry.session.try_lock() {
        session.close();
    }
    // This is a local disconnect, not a confirmed native job completion.
    Ok(private(serde_json::json!({"disconnected":true})))
}
async fn terminal_asset(
    auth: Option<Extension<VerifiedAccount>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<Response, StatusCode> {
    account(auth)?;
    let (mime, body) = match name.as_str() {
        "xterm.css" => (
            "text/css; charset=utf-8",
            include_str!("native_bridge_assets/console/xterm.css"),
        ),
        "xterm.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/xterm.mjs"),
        ),
        "addon-fit.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/addon-fit.mjs"),
        ),
        "terminal.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/terminal.mjs"),
        ),
        "terminal-wire.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/terminal-wire.mjs"),
        ),
        "terminal-client.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/terminal-client.mjs"),
        ),
        "xterm.LICENSE" => (
            "text/plain; charset=utf-8",
            include_str!("native_bridge_assets/console/xterm.LICENSE"),
        ),
        "addon-fit.LICENSE" => (
            "text/plain; charset=utf-8",
            include_str!("native_bridge_assets/console/addon-fit.LICENSE"),
        ),
        _ => return Err(StatusCode::NOT_FOUND),
    };
    Ok(asset(mime, body))
}

#[cfg(test)]
fn ready_tool(
    operation: arcum_domain::typed_read::OperationKind,
    capability: Capability,
) -> arcum_store::ship_authority::workspace::ToolView {
    use arcum_store::ship_authority::workspace::{Availability, ToolView};
    ToolView {
        id: Uuid::new_v4(),
        version: 1,
        operation,
        capability,
        grants: vec![Uuid::new_v4()],
        availability: Availability::Candidate,
        valid_until: Some(200),
    }
}

#[cfg(test)]
#[test]
fn readiness_does_not_advertise_missing_providers() {
    use arcum_domain::typed_read::OperationKind;
    let mut tools = [
        ready_tool(OperationKind::TerminalOpen, Capability::TerminalOpen),
        ready_tool(OperationKind::FileRead, Capability::FilesRead),
        ready_tool(OperationKind::ServiceStatus, Capability::InventoryRead),
    ];
    assert_eq!(
        project_provider_readiness(&mut tools, None, false),
        (false, false)
    );
    let wire = serde_json::to_value(tools).unwrap();
    assert_eq!(wire[0]["availability"], "provider_unavailable");
    assert_eq!(wire[1]["availability"], "provider_unavailable");
    assert_eq!(wire[2]["availability"], "candidate");
}

#[cfg(all(test, feature = "mini-horizon-v2-client"))]
mod native_v2_selector {
    use super::{project_provider_readiness, ready_tool, Capability, FileBackend, FileTransfer};
    use crate::native_files::{Channel, FileRuntime};
    use crate::native_v2::{mount, tests::setup};
    use arcum_domain::inventory::InventoryResource;
    use std::sync::{atomic::AtomicBool, Arc};

    struct InertRoute(bool);
    impl FileRuntime for InertRoute {
        fn available(&self, _: &InventoryResource) -> bool { self.0 }
        fn open(&self, _: &InventoryResource) -> Result<Channel, crate::native_delivery::DeliveryError> {
            panic!("selector must never open a channel")
        }
    }

    #[test]
    fn explicit_v2_does_not_select_compatibility() {
        let provider = Arc::new(InertRoute(false));
        assert!(matches!(FileBackend::select(provider.clone()), Ok(FileBackend::Compatibility(_))));
        let (client, _, _) = setup(false, Arc::new(AtomicBool::new(true))).unwrap();
        assert!(mount(uuid::Uuid::new_v4(), provider.clone(), client).is_err());
        let (client, lease, _) = setup(false, Arc::new(AtomicBool::new(true))).unwrap();
        let ship = lease.ship;
        let files = mount(ship, provider, client).unwrap();
        assert!(matches!(FileBackend::select(files), Ok(FileBackend::NativeV2(_))));
    }

    #[test]
    fn read_only_v2_refuses_every_transfer_before_any_source_job() {
        use super::{OperationKind, StatusCode};
        let provider = Arc::new(InertRoute(true)); // open() panics if selection or preflight dispatches.
        let compatibility = FileBackend::select(provider.clone()).unwrap();
        let (client, lease, _) = setup(false, Arc::new(AtomicBool::new(true))).unwrap();
        let native = FileBackend::select(mount(lease.ship, provider, client).unwrap()).unwrap();
        assert!(matches!(native, FileBackend::NativeV2(_)));
        assert!(native.supports(OperationKind::FileRead));
        assert!(native.supports(OperationKind::FileStat));
        for remove in [false, true] {
            for transfer in [
                FileTransfer::Bounded { remove },
                FileTransfer::Streamed { remove },
            ] {
                assert_eq!(
                    native.require_transfer(transfer),
                    Err(StatusCode::SERVICE_UNAVAILABLE),
                );
                // Existing compatibility transfer entrypoints keep their
                // separate operation authorizations and typed closure checks.
                assert_eq!(compatibility.require_transfer(transfer), Ok(()));
            }
        }
    }

    #[test]
    fn v2_readiness_distinguishes_supported_files_and_an_explicit_console() {
        use arcum_domain::typed_read::OperationKind;
        use arcum_store::ship_authority::workspace::Availability;
        let (client, lease, _) = setup(false, Arc::new(AtomicBool::new(true))).unwrap();
        let files = mount(lease.ship, Arc::new(InertRoute(true)), client).unwrap();
        let backend = FileBackend::select(files).unwrap();
        let write = ready_tool(OperationKind::FileUpload, Capability::FilesWrite);
        let console = ready_tool(OperationKind::TerminalOpen, Capability::TerminalOpen);
        let mut tools = [write.clone(), console.clone()];
        assert_eq!(
            project_provider_readiness(&mut tools, Some(&backend), false),
            (false, false)
        );
        assert!(tools
            .iter()
            .all(|tool| matches!(tool.availability, Availability::ProviderUnavailable)));

        let mut denied_read = ready_tool(OperationKind::FileRead, Capability::FilesRead);
        denied_read.grants.clear();
        denied_read.availability = Availability::NoGrant;
        let mut tools = [
            write,
            console,
            ready_tool(OperationKind::DirectoryList, Capability::FilesRead),
            ready_tool(OperationKind::FileStat, Capability::FilesRead),
            ready_tool(OperationKind::FileRead, Capability::FilesRead),
            denied_read,
        ];
        // An independently provisioned Console stays independent from the V2 file lane.
        assert_eq!(
            project_provider_readiness(&mut tools, Some(&backend), true),
            (true, true)
        );
        assert!(matches!(tools[0].availability, Availability::ProviderUnavailable));
        assert!(tools[1..5]
            .iter()
            .all(|tool| matches!(tool.availability, Availability::Candidate)));
        assert!(matches!(tools[5].availability, Availability::NoGrant));
    }
}
