//! Independent native Administration listener (lab-only).
//! No Bridge membership or legacy platform token is accepted. The trusted
//! operator session file binds an account to exact native grant IDs; grant
//! signatures and revisions are checked on each data request.
use crate::native_runtime::{now, read_private, valid_origin};
use arcum_domain::{
    administration::{Action, Grant, Module},
    same_hash, token_hash,
};
use arcum_store::{
    commercial::{
        accounting::Ledger,
        administration::{AdminAuthority, AuditStore, Cases, EvidenceStore, Permit},
        capacity::CapacityWriter,
    },
    mapper::{Purpose, RackRoute},
    route_registry::RouteRegistry,
    StoreError,
};
use axum::{
    extract::{DefaultBodyLimit, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    route: RackRoute,
    connection: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    bind: SocketAddr,
    https_origin: String,
    authority: Source,
    issuer: [u8; 32],
    sessions: PathBuf,
    sources: Vec<Source>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    operator: Uuid,
    hash: [u8; 32],
    expires: u64,
    active: bool,
    grants: Vec<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sessions {
    sessions: Vec<Session>,
}
enum Data {
    Provider(Uuid, CapacityWriter),
    Evidence(EvidenceStore),
    Cases(Cases),
    Accounting(Ledger),
    Audit(AuditStore),
}
struct Admin {
    auth: AdminAuthority,
    sources: Vec<Data>,
    sessions: PathBuf,
    origin: String,
    slots: Arc<tokio::sync::Semaphore>,
}
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native Administration configuration",
    )
}
fn status(e: StoreError) -> StatusCode {
    match e {
        StoreError::Denied => StatusCode::FORBIDDEN,
        StoreError::Missing => StatusCode::NOT_FOUND,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
fn parse_token(token: &str) -> Option<Vec<u8>> {
    if token.len() != 64 {
        return None;
    }
    let raw = hex::decode(token).ok()?;
    if raw.len() != 32 || raw.iter().all(|b| *b == 0) {
        return None;
    }
    Some(raw)
}
fn credential(headers: &HeaderMap) -> Option<Vec<u8>> {
    let mut tokens = Vec::new();
    for h in headers.get_all(header::AUTHORIZATION) {
        tokens.push(h.to_str().ok()?.strip_prefix("Bearer ")?.to_owned());
    }
    for h in headers.get_all(header::COOKIE) {
        for cookie in h.to_str().ok()?.split(';') {
            if let Some((k, v)) = cookie.trim().split_once('=') {
                if k == "__Host-arcum-admin-v4" {
                    tokens.push(v.to_owned());
                }
            }
        }
    }
    if tokens.len() != 1 {
        return None;
    }
    parse_token(&tokens[0])
}
fn sessions(path: &Path) -> io::Result<Sessions> {
    let file: Sessions = read_private(path, 262144)?;
    let mut hashes = HashSet::new();
    if file.sessions.len() > 1024 {
        return Err(bad());
    }
    for s in &file.sessions {
        let unique: HashSet<_> = s.grants.iter().collect();
        if s.operator.is_nil()
            || s.hash == [0; 32]
            || !hashes.insert(s.hash)
            || s.expires == 0
            || s.grants.len() > 64
            || unique.len() != s.grants.len()
            || s.grants.iter().any(|g| g.is_nil())
        {
            return Err(bad());
        }
    }
    Ok(file)
}
fn authenticate(state: &Admin, raw: &[u8], n: u64) -> Result<Session, StatusCode> {
    let hash = token_hash(raw);
    let file = sessions(&state.sessions).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    file.sessions
        .into_iter()
        .find(|s| same_hash(&s.hash, &hash) && s.active && n < s.expires)
        .ok_or(StatusCode::UNAUTHORIZED)
}
fn current_session(
    state: &Admin,
    raw: &[u8],
    previous: &Session,
    n: u64,
) -> Result<(), StatusCode> {
    let s = authenticate(state, raw, n)?;
    if s.operator != previous.operator
        || s.expires != previous.expires
        || s.grants != previous.grants
    {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}
fn origin(headers: &HeaderMap, state: &Admin) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    values.next().and_then(|h| h.to_str().ok()) == Some(state.origin.as_str())
        && values.next().is_none()
}
fn private<T: Serialize>(value: T) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(value)).into_response()
}
fn asset(mime: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE,mime),(header::CACHE_CONTROL,"private, no-store"),
        (header::CONTENT_SECURITY_POLICY,"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
        (header::REFERRER_POLICY,"no-referrer"),(header::X_CONTENT_TYPE_OPTIONS,"nosniff")],body).into_response()
}
async fn login_page() -> Response {
    asset(
        "text/html; charset=utf-8",
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Arcum Administration</title><h1>Platform Administration</h1><p>Separate operator session required.</p><form method="post" action="/v4/admin/session"><label>Operator token <input name="token" type="password" required minlength="64" maxlength="64" autocomplete="off"></label><button>Sign in</button></form></html>"#,
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
}
async fn login(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
    Form(login): Form<Login>,
) -> Response {
    if !origin(&headers, &state) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(raw) = parse_token(&login.token) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s = authenticate(&state, &raw, n)?;
        let snapshot = state
            .auth
            .read_grant_snapshot(s.operator, &s.grants, n, true)
            .map_err(status)?;
        let end = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state, &raw, &s, end)?;
        let grants = snapshot.finish(end).map_err(status)?;
        let emitted = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        login_ttl(&s, &grants, emitted)
    })
    .await;
    let ttl = match result {
        Ok(Ok(ttl)) => ttl,
        Ok(Err(e)) => return e.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let cookie = format!(
        "__Host-arcum-admin-v4={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        login.token,
        ttl.min(3600)
    );
    let Ok(value) = HeaderValue::from_str(&cookie) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/v4/admin"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
    )
        .into_response();
    response.headers_mut().insert(header::SET_COOKIE, value);
    response
}
fn login_ttl(session: &Session, grants: &[Grant], now: u64) -> Result<u64, StatusCode> {
    if now >= session.expires {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !grants.iter().any(|g| now < g.expires) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(session.expires - now)
}
async fn signout(State(state): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    if !origin(&headers, &state) {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/"),
            (header::CACHE_CONTROL, "private, no-store"),
            (
                header::SET_COOKIE,
                "__Host-arcum-admin-v4=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
            ),
        ],
    )
        .into_response()
}
async fn page() -> Response {
    asset(
        "text/html; charset=utf-8",
        include_str!("native_admin_assets/admin.html"),
    )
}
async fn script() -> Response {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("native_admin_assets/admin.js"),
    )
}
async fn style() -> Response {
    asset(
        "text/css; charset=utf-8",
        include_str!("native_admin_assets/admin.css"),
    )
}
#[derive(Serialize)]
struct GrantView {
    id: Uuid,
    module: Module,
    subject: Uuid,
    object: Uuid,
    expires: u64,
}
impl GrantView {
    fn from_session(grant: &Grant, session_expires: u64) -> Self {
        Self {
            id: grant.id,
            module: grant.module,
            subject: grant.subject,
            object: grant.object,
            expires: grant.expires.min(session_expires),
        }
    }
}
fn grant_views(
    session: &Session,
    grants: &[Grant],
    now: u64,
) -> Result<Vec<GrantView>, StatusCode> {
    if now >= session.expires {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(grants
        .iter()
        .filter(|g| now < g.expires)
        .map(|g| GrantView::from_session(g, session.expires))
        .collect())
}
async fn modules(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let raw = credential(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let view = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s = authenticate(&state, &raw, n)?;
        let snapshot = state
            .auth
            .read_grant_snapshot(s.operator, &s.grants, n, false)
            .map_err(status)?;
        let end = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state, &raw, &s, end)?;
        let grants = snapshot.finish(end).map_err(status)?;
        let emitted = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        grant_views(&s, &grants, emitted)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(view))
}
fn source(state: &Admin, p: &Permit, n: u64) -> Result<Value, StoreError> {
    let g = p.grant();
    let to_json = |r: Result<Value, serde_json::Error>| r.map_err(|_| StoreError::Decode);
    if g.module == Module::ShipManager {
        return to_json(serde_json::to_value(state.auth.read_directory(p, n)?));
    }
    for data in &state.sources {
        let value = match (g.module, data) {
            (Module::ProviderManager, Data::Provider(id, s)) if *id == g.subject => {
                serde_json::to_value(s.admin_pool(&state.auth, p, n)?)
            }
            (Module::Verification, Data::Evidence(s)) => {
                serde_json::to_value(s.read_verification(&state.auth, p, n)?)
            }
            (Module::Metering, Data::Evidence(s)) => {
                serde_json::to_value(s.read_metering(&state.auth, p, n)?)
            }
            (Module::AntiCheat, Data::Cases(s)) => {
                serde_json::to_value(s.read_signal(&state.auth, p, n)?)
            }
            (Module::Disputes, Data::Cases(s)) => {
                let d = s.read_dispute(&state.auth, p, n)?;
                Ok(
                    json!({"id":d.id,"claimant":d.claimant_scope,"respondent":d.respondent_scope,"invoice":d.invoice,
                    "currency":d.currency,"contested_minor":d.contested_minor.to_string(),"state":d.state,
                    "reviewer":d.reviewer,"decision":d.decision,"revision":d.revision}),
                )
            }
            (Module::Billing, Data::Accounting(s)) => {
                serde_json::to_value(s.admin_billing(&state.auth, p, n)?)
            }
            (Module::Settlement, Data::Accounting(s)) => {
                serde_json::to_value(s.admin_settlement(&state.auth, p, n)?)
            }
            (Module::Audit, Data::Audit(s)) => serde_json::to_value(s.read(&state.auth, p, n)?),
            _ => continue,
        };
        return to_json(value);
    }
    Err(StoreError::Contract)
}
fn record_expiry(session: &Session, grant: &Grant, now: u64) -> Result<u64, StatusCode> {
    if now >= session.expires {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if now >= grant.expires {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(grant.expires.min(session.expires))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordQuery {
    grant: Uuid,
}
async fn record(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
    Query(q): Query<RecordQuery>,
) -> Result<Response, StatusCode> {
    let raw = credential(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let view=tokio::task::spawn_blocking(move||{
        let _slot=slot;let n=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s=authenticate(&state,&raw,n)?;
        if !s.grants.contains(&q.grant){return Err(StatusCode::FORBIDDEN);}
        let p=state.auth.authorize(s.operator,q.grant,n).map_err(status)?;
        if p.grant().action!=Action::Read{return Err(StatusCode::FORBIDDEN);}
        let value=source(&state,&p,n).map_err(status)?;
        let end=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state,&raw,&s,end)?;
        state.auth.revalidate(&p,end).map_err(status)?;
        let g=p.grant();
        let emitted=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let expires=record_expiry(&s,g,emitted)?;
        Ok::<_,StatusCode>(json!({"grant":g.id,"module":g.module,"subject":g.subject,"object":g.object,"expires":expires,"record":value}))
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(view))
}
fn authority(cfg: &Config) -> io::Result<(AdminAuthority, RouteRegistry)> {
    let scope = cfg.authority.route.scope;
    if scope.purpose != Purpose::Platform || cfg.sources.len() > 32 {
        return Err(bad());
    }
    let mut routes = vec![cfg.authority.route];
    for s in &cfg.sources {
        let k = s.route.scope;
        if !matches!(
            k.purpose,
            Purpose::ProviderCapacity
                | Purpose::PlatformVerification
                | Purpose::PlatformCases
                | Purpose::PlatformAccounting
                | Purpose::Audit
        ) || (k.purpose != Purpose::ProviderCapacity
            && (k.tenant != scope.tenant || k.policy_revision != scope.policy_revision))
        {
            return Err(bad());
        }
        routes.push(s.route);
    }
    let registry = RouteRegistry::validate_admin_lab(routes).map_err(|_| bad())?;
    let auth = AdminAuthority::open(&registry, scope, &cfg.authority.connection, cfg.issuer)
        .map_err(|_| bad())?;
    Ok((auth, registry))
}
/// Operator-only local import of a signed exact grant (or next revocation).
/// This is not an HTTP mutation endpoint; no private signing key is loaded.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantDocument {
    grant: Grant,
    signature: Vec<u8>,
}
pub fn import_grant(config: &Path, document: &Path) -> io::Result<()> {
    let cfg: Config = read_private(config, 262144)?;
    let (auth, _) = authority(&cfg)?;
    let d: GrantDocument = read_private(document, 16384)?;
    let sig = d.signature.as_slice().try_into().map_err(|_| bad())?;
    auth.install_grant(d.grant, sig, now().ok_or_else(bad)?)
        .map_err(|_| bad())
}
pub async fn serve_native_admin(path: &Path) -> io::Result<()> {
    let cfg: Config = read_private(path, 262144)?;
    if !cfg.bind.ip().is_loopback() || cfg.bind.port() == 0 || !valid_origin(&cfg.https_origin) {
        return Err(bad());
    }
    sessions(&cfg.sessions)?;
    let (auth, registry) = authority(&cfg)?;
    let mut sources = Vec::new();
    for s in cfg.sources {
        let k = s.route.scope;
        let d = match k.purpose {
            Purpose::ProviderCapacity => Data::Provider(
                k.tenant,
                CapacityWriter::open(&registry, k, &s.connection).map_err(|_| bad())?,
            ),
            Purpose::PlatformVerification => {
                Data::Evidence(EvidenceStore::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            Purpose::PlatformCases => {
                Data::Cases(Cases::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            Purpose::PlatformAccounting => {
                Data::Accounting(Ledger::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            Purpose::Audit => {
                Data::Audit(AuditStore::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            _ => return Err(bad()),
        };
        sources.push(d);
    }
    let state = Arc::new(Admin {
        auth,
        sources,
        sessions: cfg.sessions,
        origin: cfg.https_origin,
        slots: Arc::new(tokio::sync::Semaphore::new(8)),
    });
    let app = Router::new()
        .route("/", get(login_page))
        .route(
            "/v4/admin/session",
            post(login).layer(DefaultBodyLimit::max(512)),
        )
        .route("/v4/admin/signout", post(signout))
        .route("/v4/admin", get(page))
        .route("/v4/admin.js", get(script))
        .route("/v4/admin.css", get(style))
        .route("/v4/admin/modules", get(modules))
        .route("/v4/admin/record", get(record))
        .with_state(state);
    axum::serve(tokio::net::TcpListener::bind(cfg.bind).await?, app).await
}

#[cfg(test)]
mod grant_view_tests {
    use super::*;

    #[test]
    fn listed_grant_expires_at_earlier_of_grant_and_session() {
        let g = Grant {
            id: Uuid::from_u128(1),
            operator: Uuid::from_u128(2),
            platform: Uuid::from_u128(3),
            module: Module::Audit,
            action: Action::Read,
            subject: Uuid::from_u128(4),
            object: Uuid::from_u128(5),
            revision: 1,
            policy_revision: 1,
            expires: 100,
            active: true,
        };
        for (session, expected) in [(50, 50), (100, 100), (120, 100)] {
            let view = GrantView::from_session(&g, session);
            assert_eq!(view.expires, expected);
            assert_eq!(view.id, g.id);
            assert_eq!(view.module, g.module);
            assert_eq!(view.subject, g.subject);
            assert_eq!(view.object, g.object);
        }
    }

    #[test]
    fn post_fence_expiry_prevents_login_or_stale_list() {
        let s = Session {
            operator: Uuid::from_u128(2),
            hash: [1; 32],
            expires: 120,
            active: true,
            grants: vec![Uuid::from_u128(1), Uuid::from_u128(6)],
        };
        let first = Grant {
            id: s.grants[0],
            operator: s.operator,
            platform: Uuid::from_u128(3),
            module: Module::Audit,
            action: Action::Read,
            subject: Uuid::from_u128(4),
            object: Uuid::from_u128(5),
            revision: 1,
            policy_revision: 1,
            expires: 100,
            active: true,
        };
        let second = Grant {
            id: s.grants[1],
            expires: 150,
            ..first.clone()
        };
        assert_eq!(login_ttl(&s, std::slice::from_ref(&first), 99), Ok(21));
        assert_eq!(
            login_ttl(&s, std::slice::from_ref(&first), 100),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            login_ttl(&s, std::slice::from_ref(&second), 120),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(record_expiry(&s, &first, 99), Ok(100));
        assert_eq!(record_expiry(&s, &first, 100), Err(StatusCode::FORBIDDEN));
        assert_eq!(record_expiry(&s, &second, 119), Ok(120));
        assert_eq!(
            record_expiry(&s, &second, 120),
            Err(StatusCode::UNAUTHORIZED)
        );
        let views = grant_views(&s, &[first, second], 100).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].id, s.grants[1]);
        assert_eq!(views[0].expires, 120);
        assert!(matches!(
            grant_views(&s, &[], 120),
            Err(StatusCode::UNAUTHORIZED)
        ));
    }
}
