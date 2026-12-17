//! Explicit native Bridge listener. A trusted local session issuer provisions
//! opaque account sessions, or Arcum Auth verifies a bound account bearer.
//! The reverse proxy must provide HTTPS. Only loopback binding is supported.
use crate::native_bridge::{BridgeCatalog, NativeBridge, VerifiedAccount};
use arcum_domain::{
    common_authority::Issuer,
    inventory::{RelationKind, RelationRule, ResourceType},
    same_hash, token_hash,
    typed_read::ReadTool,
};
use arcum_infra::v1::Identity;
use arcum_store::{
    commercial::ship::ShipCommercial,
    mapper::{Purpose, RackRoute},
    route_registry::RouteRegistry,
    ship_authority::runtime_registry::ShipRuntimeRegistry,
    StoreError,
};
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Router,
};
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    source: ResourceType,
    target: ResourceType,
    kind: RelationKind,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    bind: SocketAddr,
    https_origin: String,
    route: RackRoute,
    connection: PathBuf,
    sessions: Option<PathBuf>,
    arcum_auth: Option<crate::arcum_auth_identity::Config>,
    types: Vec<ResourceType>,
    relations: Vec<Rule>,
    tools: Vec<ReadTool>,
    issuers: Vec<Issuer>,
    commercial: Option<CommercialConfig>,
    observation_master: Option<Uuid>,
    #[serde(default)]
    required_runtimes: RequiredRuntimes,
    #[serde(default)]
    terminal_limits: crate::native_bridge::OperationLimits,
    #[serde(
        default = "crate::native_bridge::default_file_limits",
        deserialize_with = "crate::native_bridge::read_file_limits"
    )]
    file_limits: crate::native_bridge::OperationLimits,
}
/// Startup requirements express operator policy only; they never create a provider.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RequiredRuntimes {
    files: bool,
    console: bool,
}

impl RequiredRuntimes {
    fn validate(&self, has_files: bool, has_console: bool) -> io::Result<()> {
        let missing = match (self.files && !has_files, self.console && !has_console) {
            (false, false) => return Ok(()),
            (true, false) => "File Manager",
            (false, true) => "Console",
            (true, true) => "File Manager and Console",
        };
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("required native Bridge runtime not attached: {missing}"),
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommercialConfig {
    route: RackRoute,
    connection: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRecord {
    user: Uuid,
    ship: Uuid,
    hash: [u8; 32],
    expires: u64,
    active: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionFile {
    sessions: Vec<SessionRecord>,
}
enum AccountMode {
    Local(Arc<Auth>),
    External(Arc<crate::arcum_auth_identity::ArcumAuth>),
}

struct ExternalBrowserAuth {
    authority: Arc<crate::arcum_auth_identity::ArcumAuth>,
    registry: ShipRuntimeRegistry,
    login_slots: Arc<tokio::sync::Semaphore>,
}

struct Auth {
    path: PathBuf,
    ship: Uuid,
    origin: String,
    registry: ShipRuntimeRegistry,
    slots: Arc<tokio::sync::Semaphore>,
    login_slots: Arc<tokio::sync::Semaphore>,
}
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native Bridge configuration",
    )
}
/// The trusted operator must own/control the full directory chain. Reject
/// symlinks, writable parents, non-private files and replacement during open.
pub(crate) fn open_private(path: &Path, max: u64) -> io::Result<File> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err(bad());
    }
    let parent = path.parent().ok_or_else(bad)?;
    let uid = rustix::process::geteuid().as_raw();
    for dir in parent.ancestors() {
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.mode() & 0o022 != 0 || (m.uid() != 0 && m.uid() != uid) {
            return Err(bad());
        }
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != uid || m.mode() & 0o077 != 0 || m.len() > max {
        return Err(bad());
    }
    let f = File::open(path)?;
    let actual = f.metadata()?;
    if actual.dev() != m.dev()
        || actual.ino() != m.ino()
        || actual.mode() & 0o077 != 0
        || actual.uid() != uid
        || actual.nlink() != 1
    {
        return Err(bad());
    }
    if actual.len() > max { return Err(bad()); }
    Ok(f)
}
pub(crate) fn read_private<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> io::Result<T> {
    let mut bytes = Vec::new();
    open_private(path, max)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(bad());
    }
    serde_json::from_slice(&bytes).map_err(|_| bad())
}
pub(crate) fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|n| n.as_secs())
}
fn parse_account_token(token: &str) -> Option<[u8; 32]> {
    let mut raw = [0; 32];
    hex::decode_to_slice(token, &mut raw).ok()?;
    (raw != [0; 32]).then_some(raw)
}

pub(crate) fn credential(req: &Request) -> Option<[u8; 32]> {
    let mut tokens = Vec::new();
    for h in req.headers().get_all(header::AUTHORIZATION) {
        tokens.push(h.to_str().ok()?.strip_prefix("Bearer ")?);
    }
    for h in req.headers().get_all(header::COOKIE) {
        for cookie in h.to_str().ok()?.split(';') {
            if let Some((k, v)) = cookie.trim().split_once('=') {
                if k == "__Host-arcum-v4" {
                    tokens.push(v);
                }
            }
        }
    }
    if tokens.len() != 1 {
        return None;
    }
    parse_account_token(tokens[0])
}

impl Identity for Auth {
    type Evidence = [u8; 32];
    type Subject = Option<VerifiedAccount>;
    type Error = io::Error;

    fn verify_identity(&self, raw: &Self::Evidence) -> Result<Self::Subject, Self::Error> {
        let file: SessionFile = read_private(&self.path, 262144)?;
        if file.sessions.len() > 1024 {
            return Err(bad());
        }
        let now = now().ok_or_else(bad)?;
        let hash = token_hash(raw);
        let mut found = None;
        let mut hashes = HashSet::new();
        for s in file.sessions {
            if s.user.is_nil()
                || s.ship != self.ship
                || s.hash == [0; 32]
                || s.expires == 0
                || !hashes.insert(s.hash)
            {
                return Err(bad());
            }
            if same_hash(&s.hash, &hash) && s.active && now < s.expires {
                found = VerifiedAccount::from_authenticated_account(s.user, s.expires)
                    .map(|account| account.with_session_pin(hash));
            }
        }
        Ok(found)
    }
}
async fn authenticate(State(auth): State<Arc<Auth>>, mut req: Request, next: Next) -> Response {
    let Some(raw) = credential(&req) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(permit) = auth.slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth.verify_identity(&raw)
    })
    .await;
    match result {
        Ok(Ok(Some(account))) => {
            req.extensions_mut().insert(account);
            let mut response = next.run(req).await;
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("private, no-store"),
            );
            response
        }
        Ok(Ok(None)) => StatusCode::UNAUTHORIZED.into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
pub(crate) fn valid_origin(origin: &str) -> bool {
    let Some(host) = origin.strip_prefix("https://") else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}
pub(crate) fn origin_matches(headers: &HeaderMap, origin: &str) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    values.next().and_then(|h| h.to_str().ok()) == Some(origin) && values.next().is_none()
}
fn public_response(body: impl IntoResponse) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "private, no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'sha256-JOuaoxYP5y0LQiWeCiQ9gGlClqJMUgXzcLt8jF8/MaI='; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            ),
            (header::REFERRER_POLICY, "same-origin"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}
fn login_document() -> &'static str {
    r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Arcum Terminal — Bridge</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font:15px/1.6 system-ui,sans-serif;background:radial-gradient(ellipse at 70% 15%,#222665,#090c20 65%);color:#b9f3fa}main{width:min(90vw,440px);border:1px solid #365c9f;border-radius:16px;padding:32px;background:linear-gradient(140deg,#111d44,#20194d);box-shadow:0 0 60px #22367466}.brand{color:#4af2df;letter-spacing:.14em;font-size:12px;font-weight:800}h1{font-size:32px;margin:12px 0}p,label{color:#abc2ed}input{width:100%;display:block;margin:8px 0 18px;padding:12px;border:1px solid #5375b9;border-radius:8px;background:#0d1738;color:#b9f3fa;font:inherit}button{width:100%;border:0;border-radius:8px;padding:12px;background:#4af2df;color:#09243a;font:inherit;font-weight:750;cursor:pointer}small{display:block;margin-top:18px;color:#cca0ff}input:focus-visible,button:focus-visible{outline:2px solid #cca0ff;outline-offset:3px}</style><main><div class="brand">△ ARCUM TERMINAL / V4</div><h1>Enter your Bridge</h1><p>Sign in to your real Ship account using the access token issued by your operator.</p><form method="post" action="/v4/session"><label>Account access token<input name="token" type="password" minlength="64" maxlength="64" required autocomplete="off"></label><button type="submit">Open Bridge ↗</button></form><small>Native account authentication · Private Ship workspace</small></main></html>"#
}
async fn login_page() -> Response {
    public_response(login_document())
}

/// Generic messages only: never display credential values, native identities
/// or internal engine diagnostics to an unauthenticated browser.
fn login_failure(status: StatusCode) -> Response {
    login_failure_page(login_document(), status)
}

fn login_failure_page(document: &str, status: StatusCode) -> Response {
    let message = match status {
        StatusCode::FORBIDDEN => "This sign-in is not authorized for the current Ship.",
        StatusCode::SERVICE_UNAVAILABLE => "The native authority service is temporarily unavailable. Your access token was not reset. Try signing in again.",
        _ => "Sign-in was not accepted. Check your account access token and try again.",
    };
    let html = document.replace(
        "<form method=\"post\"",
        &format!("<p role=\"alert\">{message}</p><form method=\"post\""),
    );
    let mut response = public_response(html);
    *response.status_mut() = status;
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("3"));
    }
    response
}

fn membership_login_status(error: &StoreError) -> StatusCode {
    match error {
        StoreError::Missing | StoreError::Denied => StatusCode::FORBIDDEN,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

// Only the read-only member selection can be repeated, once, under the same
// bounded login permit. Every attempt performs a fresh native read and fence
// check; explicit membership denial is never retried. No mutating operation
// is retried and no cached membership can authorize a login.
fn select_login_member(
    mut check: impl FnMut() -> Result<(), StoreError>,
    pause: impl FnOnce(),
) -> Result<(), StoreError> {
    let start = Instant::now();
    match check() {
        Err(StoreError::Engine(_)) | Err(StoreError::Conflict)
            if start.elapsed() < Duration::from_secs(6) =>
        {
            pause();
            check()
        }
        result => result,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
}
async fn login(
    State(auth): State<Arc<Auth>>,
    headers: HeaderMap,
    Form(login): Form<Login>,
) -> Response {
    if !origin_matches(&headers, &auth.origin) {
        return login_failure(StatusCode::UNAUTHORIZED);
    }
    let Some(raw) = parse_account_token(&login.token) else {
        return login_failure(StatusCode::UNAUTHORIZED);
    };
    let Ok(permit) = auth.slots.clone().try_acquire_owned() else {
        return login_failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(login_permit) = auth.login_slots.clone().try_acquire_owned() else {
        return login_failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    let result = tokio::task::spawn_blocking(move || {
        let (_permit, _login_permit) = (permit, login_permit);
        let a = auth
            .verify_identity(&raw)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        select_login_member(
            || auth.registry.select_member(a.user()).map(|_| ()),
            || std::thread::sleep(Duration::from_millis(500)),
        )
        .map_err(|e| membership_login_status(&e))?;
        // Re-read the private session after the native fence check; a token
        // revoked or replaced while that check ran cannot acquire a cookie.
        let current = auth
            .verify_identity(&raw)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if current.user() != a.user() || current.expires() != a.expires() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(current)
    })
    .await;
    let a = match result {
        Ok(Ok(account)) => account,
        Ok(Err(status)) => return login_failure(status),
        Err(_) => return login_failure(StatusCode::SERVICE_UNAVAILABLE),
    };
    session_response(&login.token, a.expires(), login_failure)
}

fn external_login_document() -> String {
    login_document()
        .replace(
            "minlength=\"64\" maxlength=\"64\"",
            "minlength=\"67\" maxlength=\"67\"",
        )
        .replace(
            "account using the access token issued by your operator",
            "account using your Arcum Auth access token",
        )
}

async fn external_login_page() -> Response {
    public_response(external_login_document())
}

async fn external_login(
    State(state): State<Arc<ExternalBrowserAuth>>,
    headers: HeaderMap,
    Form(login): Form<Login>,
) -> Response {
    let failure = |status| login_failure_page(&external_login_document(), status);
    if !origin_matches(&headers, &state.authority.browser_origin) {
        return failure(StatusCode::UNAUTHORIZED);
    }
    let Ok(permit) = state.login_slots.clone().try_acquire_owned() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    let account = match state.authority.authenticate(&login.token).await {
        Ok(account) => account,
        Err(status) => return failure(status),
    };
    let registry = state.registry.clone();
    let member = tokio::task::spawn_blocking(move || {
        let result = select_login_member(
            || registry.select_member(account.user()).map(|_| ()),
            || std::thread::sleep(Duration::from_millis(500)),
        );
        (result, permit)
    })
    .await;
    let _permit = match member {
        Ok((Ok(()), permit)) => permit,
        Ok((Err(error), _)) => return failure(membership_login_status(&error)),
        Err(_) => return failure(StatusCode::SERVICE_UNAVAILABLE),
    };
    let current = match state.authority.authenticate(&login.token).await {
        Ok(current)
            if (current.user(), current.expires()) == (account.user(), account.expires()) =>
        {
            current
        }
        Ok(_) => return failure(StatusCode::UNAUTHORIZED),
        Err(status) => return failure(status),
    };
    session_response(&login.token, current.expires(), failure)
}

fn session_response(
    token: &str,
    expires: u64,
    failure: impl Fn(StatusCode) -> Response,
) -> Response {
    let Some(n) = now() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    if n >= expires {
        return failure(StatusCode::UNAUTHORIZED);
    }
    let cookie = format!(
        "__Host-arcum-v4={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        token,
        (expires - n).min(30 * 24 * 60 * 60)
    );
    let Ok(value) = HeaderValue::from_str(&cookie) else {
        return failure(StatusCode::UNAUTHORIZED);
    };
    let mut value = value;
    value.set_sensitive(true);
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/v4/bridge"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
    )
        .into_response();
    response.headers_mut().insert(header::SET_COOKIE, value);
    response
}
async fn signout(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    if !origin_matches(&headers, &auth.origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    clear_session()
}

async fn external_signout(
    State(state): State<Arc<ExternalBrowserAuth>>,
    headers: HeaderMap,
) -> Response {
    if !origin_matches(&headers, &state.authority.browser_origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    clear_session()
}

fn clear_session() -> Response {
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/"),
            (header::CACHE_CONTROL, "private, no-store"),
            (
                header::SET_COOKIE,
                "__Host-arcum-v4=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
            ),
        ],
    )
        .into_response()
}
async fn liveness() -> Response {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::HeaderName::from_static("x-arcum-version"),
                env!("CARGO_PKG_VERSION"),
            ),
        ],
        "native-bridge process alive",
    )
        .into_response()
}
type MountedRuntimes = (
    Option<Arc<dyn crate::native_files::FileRuntime>>,
    Option<Arc<dyn crate::native_terminal::TerminalRuntime>>,
);
type RuntimeProvisioner =
    Box<dyn FnOnce(Uuid, ShipRuntimeRegistry) -> io::Result<MountedRuntimes> + Send>;

enum RuntimeStartup {
    Attached(MountedRuntimes),
    Provision(RuntimeProvisioner),
    #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client"))]
    ProvisionV2 { oauth_client: String, provision: RuntimeProvisioner },
}

fn external_runtime_auth_required() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Bridge runtime provisioning requires configured external Arcum Auth",
    )
}

impl RuntimeStartup {
    fn resolve(
        self,
        external: Option<(Uuid, &ShipRuntimeRegistry)>,
        required: &RequiredRuntimes,
    ) -> io::Result<MountedRuntimes> {
        let mounted = match self {
            Self::Attached(mounted) => mounted,
            #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client"))]
            Self::ProvisionV2 { provision, .. } => {
                let (ship, registry) = external.ok_or_else(external_runtime_auth_required)?;
                provision(ship, registry.clone())?
            }
            Self::Provision(provision) => {
                let (ship, registry) = external.ok_or_else(external_runtime_auth_required)?;
                provision(ship, registry.clone())?
            }
        };
        required.validate(mounted.0.is_some(), mounted.1.is_some())?;
        Ok(mounted)
    }
}

pub async fn serve_native(path: &Path) -> io::Result<()> {
    serve_native_inner(path, RuntimeStartup::Attached((None, None))).await
}

/// Entry point for a trusted deployment composition to mount a previously
/// qualified FileRuntime. The ordinary binary still fails closed on Files;
/// configuration JSON cannot construct channel or signer implementations.
pub async fn serve_native_with_file_runtime(
    path: &Path,
    runtime: Arc<dyn crate::native_files::FileRuntime>,
) -> io::Result<()> {
    serve_native_inner(path, RuntimeStartup::Attached((Some(runtime), None))).await
}

pub async fn serve_native_with_runtimes(
    path: &Path,
    files: Arc<dyn crate::native_files::FileRuntime>,
    terminals: Arc<dyn crate::native_terminal::TerminalRuntime>,
) -> io::Result<()> {
    serve_native_inner(
        path,
        RuntimeStartup::Attached((Some(files), Some(terminals))),
    )
    .await
}

/// Construct providers with the same Ship ID and scoped SSDB registry used
/// by the Bridge, only after external Arcum Auth configuration is accepted.
/// No account credentials are passed to the factory. Only trusted deployment
/// code supplies it, and a failure prevents the listener from opening.
pub async fn serve_native_with_arcum_auth_runtimes<F>(path: &Path, provision: F) -> io::Result<()>
where
    F: FnOnce(Uuid, ShipRuntimeRegistry) -> io::Result<(
            Option<Arc<dyn crate::native_files::FileRuntime>>,
            Option<Arc<dyn crate::native_terminal::TerminalRuntime>>,
        )> + Send
        + 'static,
{
    serve_native_inner(path, RuntimeStartup::Provision(Box::new(provision))).await
}

#[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client"))]
pub(crate) async fn serve_native_with_v2_auth_runtimes<F>(path: &Path, oauth_client: String, provision: F) -> io::Result<()>
where
    F: FnOnce(Uuid, ShipRuntimeRegistry) -> io::Result<MountedRuntimes> + Send + 'static,
{
    serve_native_inner(path, RuntimeStartup::ProvisionV2 { oauth_client, provision: Box::new(provision) }).await
}

/// Mount the explicitly provisioned Horizon file routes for the same Ship
/// whose external Arcum Auth and registry passed native startup checks.
/// Console requires its own streaming provider; this does not open release gates.
#[cfg(all(feature = "horizon-lab", target_os = "linux"))]
pub async fn serve_native_with_horizon_runtimes<F>(path: &Path, provision: F) -> io::Result<()>
where
    F: FnOnce(Uuid, ShipRuntimeRegistry) -> io::Result<(
            Vec<crate::native_files::horizon::LaboratoryFiles>,
            Option<Arc<dyn crate::native_terminal::TerminalRuntime>>,
        )> + Send
        + 'static,
{
    serve_native_with_arcum_auth_runtimes(path, move |ship, registry| {
        let (providers, console) = provision(ship, registry.clone())?;
        let files = if providers.is_empty() {
            None
        } else {
            let mut routes = crate::native_files::horizon::LaboratoryFileRoutes::new(ship, providers)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid Horizon file routes")
                })?;
            routes.retain_registry(&registry).map_err(|_| {
                io::Error::new(io::ErrorKind::PermissionDenied, "Horizon route not enrolled")
            })?;
            Some(Arc::new(routes) as Arc<dyn crate::native_files::FileRuntime>)
        };
        Ok((files, console))
    })
    .await
}

/// Trusted Console provisioning through the existing exact Unix peer carrier.
/// No browser field can select a socket, worker, signer or process identity.
#[cfg(target_os = "linux")]
pub struct ScopedConsoleProvision {
    pub routes: Vec<crate::native_terminal_unix::TerminalRoute>,
    pub authority: Arc<dyn crate::native_terminal_unix::TerminalAuthorityProvider>,
}
#[cfg(target_os = "linux")]
impl ScopedConsoleProvision {
    pub(crate) fn mount(
        self,
        registry: &ShipRuntimeRegistry,
    ) -> io::Result<Arc<dyn crate::native_terminal::TerminalRuntime>> {
        let runtime = crate::native_terminal_unix::ScopedUnixTerminalRuntime::new_with_registry(
            registry, self.routes, self.authority,
        ).map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "Console route not enrolled"))?;
        Ok(Arc::new(runtime))
    }
}

/// Mount both exact, native-enrolled runtime sets through the same existing
/// external-Auth startup path. The Console carrier remains Unix-local to its
/// independently provisioned supervisor; this is not a qualified remote PTY.
#[cfg(all(feature = "horizon-lab", target_os = "linux"))]
pub async fn serve_native_with_horizon_and_scoped_console<F>(path: &Path, provision: F) -> io::Result<()>
where
    F: FnOnce(Uuid, ShipRuntimeRegistry) -> io::Result<(
            Vec<crate::native_files::horizon::LaboratoryFiles>,
            Option<ScopedConsoleProvision>,
        )> + Send + 'static,
{
    serve_native_with_horizon_runtimes(path, move |ship, registry| {
        let (files, console) = provision(ship, registry.clone())?;
        let console = console.map(|value| value.mount(&registry)).transpose()?;
        Ok((files, console))
    }).await
}

async fn serve_native_inner(path: &Path, runtime_startup: RuntimeStartup) -> io::Result<()> {
    let cfg: Config = read_private(path, 262144)?;
    match &runtime_startup {
        RuntimeStartup::Attached((files, terminals)) => cfg
            .required_runtimes
            .validate(files.is_some(), terminals.is_some())?,
        RuntimeStartup::Provision(_) if cfg.arcum_auth.is_none() || cfg.sessions.is_some() => {
            return Err(external_runtime_auth_required());
        }
        RuntimeStartup::Provision(_) => {}
        #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client"))]
        RuntimeStartup::ProvisionV2 { oauth_client, .. } => {
            if cfg.sessions.is_some()
                || !cfg.arcum_auth.as_ref().is_some_and(|auth| auth.matches_oauth_client(oauth_client))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "V2 startup requires an exact external OAuth client association",
                ));
            }
        }
    }
    if !valid_origin(&cfg.https_origin)
        || !cfg.bind.ip().is_loopback()
        || cfg.bind.port() == 0
        || cfg.route.scope.purpose != Purpose::TenantAuthority
        || cfg.types.is_empty()
        || cfg.types.len() > 128
        || cfg.relations.len() > 256
        || cfg.tools.len() > 256
        || cfg.issuers.len() > 32
        || !cfg.terminal_limits.valid()
        || !cfg.file_limits.valid_file()
    {
        return Err(bad());
    }
    let scope = cfg.route.scope;
    let types: HashSet<_> = cfg.types.iter().cloned().collect();
    if types.len() != cfg.types.len()
        || types
            .iter()
            .any(|t| t.id.is_empty() || t.id.len() > 64 || t.version == 0)
    {
        return Err(bad());
    }
    let relations: HashSet<_> = cfg
        .relations
        .into_iter()
        .map(|r| RelationRule {
            source: r.source,
            target: r.target,
            kind: r.kind,
        })
        .collect();
    if relations
        .iter()
        .any(|r| !types.contains(&r.source) || !types.contains(&r.target))
    {
        return Err(bad());
    }
    let mut ids = HashSet::new();
    for tool in &cfg.tools {
        if !types.contains(&tool.resource_type)
            || tool.id.is_nil()
            || !ids.insert(tool.id)
            || tool.version == 0
            || tool.adapter.is_nil()
            || tool.adapter_version == 0
        {
            return Err(bad());
        }
    }
    ids.clear();
    for issuer in &cfg.issuers {
        if issuer.ship != scope.tenant
            || issuer.id.is_nil()
            || !ids.insert(issuer.id)
            || issuer.generation == 0
            || issuer.public_key == [0; 32]
        {
            return Err(bad());
        }
    }
    let mut descriptors = vec![cfg.route];
    if let Some(c) = &cfg.commercial {
        if c.route.scope.tenant != scope.tenant
            || c.route.scope.policy_revision != scope.policy_revision
            || c.route.scope.purpose != Purpose::ShipCommercial
        {
            return Err(bad());
        }
        descriptors.push(c.route);
    }
    let routes = if cfg.commercial.is_some() {
        RouteRegistry::validate_commercial_lab(descriptors)
    } else {
        RouteRegistry::validate(descriptors)
    }
    .map_err(|_| bad())?;
    let commercial = cfg
        .commercial
        .as_ref()
        .map(|c| ShipCommercial::open(&routes, c.route.scope, &c.connection))
        .transpose()
        .map_err(|_| bad())?;
    let registry = ShipRuntimeRegistry::open(&routes, scope, &cfg.connection).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "configured Ship authority store is unavailable")
    })?;
    let enrollment = arcum_store::ship_authority::enrollment::ShipEnrollmentStore::open(
        &routes,
        scope,
        &cfg.connection,
    )
    .map_err(|_| bad())?;
    let install_origin = cfg.https_origin.clone();
    let auth_mode = match (cfg.sessions, cfg.arcum_auth) {
        (Some(path), None) => {
            let auth = Arc::new(Auth {
                path,
                ship: scope.tenant,
                origin: cfg.https_origin,
                registry: registry.clone(),
                slots: Arc::new(tokio::sync::Semaphore::new(16)),
                login_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            });
            // Validate the protected session store before opening the listener.
            auth.verify_identity(&[0; 32])?;
            AccountMode::Local(auth)
        }
        (None, Some(config)) => {
            AccountMode::External(crate::arcum_auth_identity::ArcumAuth::configured(
                config,
                scope.tenant,
                cfg.https_origin,
            )?)
        }
        _ => return Err(bad()),
    };
    let external = match &auth_mode {
        AccountMode::External(_) => Some((scope.tenant, &registry)),
        AccountMode::Local(_) => None,
    };
    let (file_runtime, terminal_runtime) =
        runtime_startup.resolve(external, &cfg.required_runtimes)?;
    let observations = cfg
        .observation_master
        .map(|master| {
            if master.is_nil() {
                return Err(bad());
            }
            Ok::<_, io::Error>(crate::native_observation::Hub::new(
                registry.clone(),
                master,
                types.clone(),
            ))
        })
        .transpose()?;
    let bridge = NativeBridge::new(
        registry.clone(),
        BridgeCatalog {
            types,
            relations,
            tools: cfg.tools,
            issuers: cfg.issuers,
        },
    );
    let bridge = match commercial {
        Some(c) => bridge.with_commercial(c),
        None => bridge,
    };
    let bridge = match file_runtime {
        Some(runtime) => {
            bridge.with_file_runtime_limits(runtime, install_origin.clone(), cfg.file_limits)?
        }
        None => bridge,
    };
    let bridge = match terminal_runtime {
        Some(runtime) => bridge.with_terminal_runtime_limits(
            runtime,
            install_origin.clone(),
            cfg.terminal_limits,
        )?,
        None => bridge,
    };
    let bridge = bridge
        .with_observations(observations.clone())
        .with_install_tokens(enrollment.clone(), install_origin);
    let bridge = bridge.router();
    let public = Router::new().route("/health", get(liveness));
    let (bridge, public) = match auth_mode {
        AccountMode::Local(auth) => (
            bridge.layer(middleware::from_fn_with_state(auth.clone(), authenticate)),
            public.merge(
                Router::new()
                    .route("/", get(login_page))
                    .route(
                        "/v4/session",
                        get(login_page)
                            .post(login)
                            .layer(DefaultBodyLimit::max(512)),
                    )
                    .route("/v4/signout", post(signout))
                    .with_state(auth),
            ),
        ),
        AccountMode::External(auth) => {
            let browser = Arc::new(ExternalBrowserAuth {
                authority: auth.clone(),
                registry,
                login_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            });
            (
                bridge.layer(middleware::from_fn_with_state(
                    auth,
                    crate::arcum_auth_identity::authenticate,
                )),
                public.merge(
                    Router::new()
                        .route("/", get(external_login_page))
                        .route(
                            "/v4/session",
                            get(external_login_page)
                                .post(external_login)
                                .layer(DefaultBodyLimit::max(512)),
                        )
                        .route("/v4/signout", post(external_signout))
                        .with_state(browser),
                ),
            )
        }
    };
    let app = bridge
        .merge(public)
        .merge(crate::native_enrollment::router(enrollment));
    let app = match observations {
        Some(h) => app.merge(h.router()),
        None => app,
    };
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    axum::serve(listener, app).await
}

#[cfg(test)]
mod runtime_requirement_tests {
    use super::*;

    #[test]
    fn read_only_startup_does_not_require_providers_by_default() {
        let required: RequiredRuntimes = serde_json::from_str("{}").unwrap();
        assert!(required.validate(false, false).is_ok());
    }

    #[test]
    fn required_providers_must_each_be_attached() {
        let required: RequiredRuntimes =
            serde_json::from_str(r#"{"files":true,"console":true}"#).unwrap();
        for (files, console, expected) in [
            (false, false, "File Manager and Console"),
            (false, true, "File Manager"),
            (true, false, "Console"),
        ] {
            let error = required.validate(files, console).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                format!("required native Bridge runtime not attached: {expected}")
            );
        }
        assert!(required.validate(true, true).is_ok());
    }

    #[test]
    fn unconfigured_external_authority_cannot_run_the_provider_factory() {
        let startup = RuntimeStartup::Provision(Box::new(|_, _| {
            panic!("must not provision without the external authority and scoped registry")
        }));
        let result = startup.resolve(None, &RequiredRuntimes::default());
        assert!(matches!(
            result,
            Err(ref err) if err.to_string() == external_runtime_auth_required().to_string()
        ));
    }

    #[test]
    fn requiring_files_does_not_enable_or_require_console() {
        let required: RequiredRuntimes = serde_json::from_str(r#"{"files":true}"#).unwrap();
        assert!(required.validate(true, false).is_ok());
        assert!(required.validate(false, true).is_err());
        assert!(serde_json::from_str::<RequiredRuntimes>(r#"{"file":true}"#).is_err());
    }
}

#[cfg(test)]
mod login_reliability_tests {
    use super::*;

    #[test]
    fn native_identity_uses_one_exact_nonzero_account_token() {
        let token = "AB".repeat(32);
        assert_eq!(parse_account_token(&token), Some([0xab; 32]));
        assert_eq!(parse_account_token(&"00".repeat(32)), None);
        assert_eq!(parse_account_token(&"ab".repeat(31)), None);
        assert_eq!(parse_account_token(&"xy".repeat(32)), None);

        let mut request = Request::new(axum::body::Body::empty());
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        assert_eq!(credential(&request), Some([0xab; 32]));
        request.headers_mut().insert(
            header::COOKIE,
            format!("__Host-arcum-v4={token}").parse().unwrap(),
        );
        assert_eq!(credential(&request), None);
    }

    #[test]
    fn explicit_denial_is_not_a_service_outage_or_retried() {
        let mut attempts = 0;
        let result = select_login_member(
            || {
                attempts += 1;
                Err(StoreError::Denied)
            },
            || panic!("must not retry explicit denial"),
        );
        assert!(matches!(result, Err(StoreError::Denied)));
        assert_eq!(attempts, 1);
        assert_eq!(
            membership_login_status(&StoreError::Denied),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn transient_read_failure_has_one_fresh_attempt_and_still_fails_closed() {
        let mut attempts = 0;
        let result = select_login_member(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(StoreError::Engine("unavailable".into()))
                } else {
                    Ok(())
                }
            },
            || {},
        );
        assert!(result.is_ok());
        assert_eq!(attempts, 2);
        let mut attempts = 0;
        let result = select_login_member(
            || {
                attempts += 1;
                Err(StoreError::Engine("unavailable".into()))
            },
            || {},
        );
        assert!(matches!(result, Err(StoreError::Engine(_))));
        assert_eq!(attempts, 2);
    }

    #[tokio::test]
    async fn login_error_has_private_accessible_html_and_retry_hint() {
        for (status, message) in [
            (StatusCode::UNAUTHORIZED, "Sign-in was not accepted"),
            (StatusCode::FORBIDDEN, "not authorized for the current Ship"),
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable"),
        ] {
            let response = login_failure(status);
            assert_eq!(response.status(), status);
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "private, no-store"
            );
            assert!(response.headers().get(header::SET_COOKIE).is_none());
            assert_eq!(
                response.headers().get(header::RETRY_AFTER).is_some(),
                status == StatusCode::SERVICE_UNAVAILABLE
            );
            let body = axum::body::to_bytes(response.into_body(), 16384)
                .await
                .unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(html.contains(message));
            assert!(html.contains("role=\"alert\""));
            assert!(html.contains("action=\"/v4/session\""));
        }
    }
}

#[cfg(test)]
mod enrollment_only_config_tests;
