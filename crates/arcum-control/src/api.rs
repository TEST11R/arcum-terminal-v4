//! Authenticated panel routes. Every mutation goes through `Directory`.
//! No in-memory success path: a missing SSDB connection is HTTP 503.

use std::time::{SystemTime, UNIX_EPOCH};

use arcum_domain::{
    authorize, format_token, known_capability, parse_token, random_secret, same_hash, token_hash,
    AuthzError, Panel, Principal, Role,
};
use arcum_store::{
    Directory, Record, StoreError, CLASS_AUDIT, CLASS_PRINCIPAL, CLASS_SERVER, CLASS_SESSION,
    CLASS_TENANT,
};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::AppState;

const SESSION_SECS: u64 = 8 * 60 * 60;

pub(crate) type Reply = (StatusCode, Json<Value>);

#[derive(Deserialize)]
pub struct LoginBody {
    token: String,
}

#[derive(Deserialize)]
pub struct TenantBody {
    name: String,
}

#[derive(Deserialize)]
pub struct ServerBody {
    name: String,
    capabilities: Vec<String>,
}

pub async fn login(
    State(state): State<std::sync::Arc<AppState>>,
    Json(body): Json<LoginBody>,
) -> Reply {
    let (Some(store), Some(expected)) = (state.store.clone(), state.platform_token.clone()) else {
        return unavailable();
    };
    if body.token.is_empty()
        || !same_hash(
            &token_hash(body.token.as_bytes()),
            &token_hash(expected.as_bytes()),
        )
    {
        return unauthorized();
    }
    block(move || issue_platform_session(&store)).await
}

pub async fn create_tenant(
    State(state): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<TenantBody>,
) -> Reply {
    if state.panel != Panel::Platform {
        return forbidden("panel.boundary");
    }
    let Some(store) = state.store.clone() else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    if let Err(error) = authorize(&actor, Panel::Platform, Uuid::nil(), true) {
        return authz(error);
    }
    if body.name.trim().is_empty() || body.name.len() > 80 {
        return bad("name");
    }
    let name = body.name.trim().to_string();
    let actor_id = actor.id;
    block(move || provision_tenant(&store, &name, actor_id)).await
}

pub async fn list_tenants(
    State(state): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
) -> Reply {
    if state.panel != Panel::Platform {
        return forbidden("panel.boundary");
    }
    let Some(store) = state.store.clone() else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    if let Err(error) = authorize(&actor, Panel::Platform, Uuid::nil(), false) {
        return authz(error);
    }
    block(move || {
        let rows = store.list(Uuid::nil(), CLASS_TENANT).map_err(store_status)?;
        let tenants: Vec<Value> = rows
            .into_iter()
            .map(|row| json!({"id": row.id, "name": row.body.get("name").and_then(Value::as_str).unwrap_or("")}))
            .collect();
        Ok(json!({"tenants": tenants}))
    })
    .await
}

pub async fn create_server(
    State(state): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ServerBody>,
) -> Reply {
    if state.panel != Panel::Operations {
        return forbidden("panel.boundary");
    }
    let Some(store) = state.store.clone() else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    let Some(tenant_id) = actor.tenant_id else {
        return forbidden("panel.boundary");
    };
    if let Err(error) = authorize(&actor, Panel::Operations, tenant_id, true) {
        return authz(error);
    }
    if body.name.trim().is_empty() || body.name.len() > 80 || body.capabilities.is_empty() {
        return bad("server");
    }
    if body.capabilities.iter().any(|item| !known_capability(item)) {
        return bad("capability");
    }
    let name = body.name.trim().to_string();
    let capabilities = body.capabilities.clone();
    let actor_id = actor.id;
    block(move || {
        let id = Uuid::new_v4();
        store
            .put_many(&[
                Record::new(
                    CLASS_SERVER,
                    id,
                    Some(tenant_id),
                    json!({"name": name, "capabilities": capabilities, "revoked": false}),
                ),
                audit_record(Some(tenant_id), actor_id, "server.create", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "name": name}))
    })
    .await
}

pub async fn list_servers(
    State(state): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
) -> Reply {
    if state.panel != Panel::Operations {
        return forbidden("panel.boundary");
    }
    let Some(store) = state.store.clone() else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    let Some(tenant_id) = actor.tenant_id else {
        return forbidden("panel.boundary");
    };
    if let Err(error) = authorize(&actor, Panel::Operations, tenant_id, false) {
        return authz(error);
    }
    block(move || {
        let rows = store.list(tenant_id, CLASS_SERVER).map_err(store_status)?;
        let servers: Vec<Value> = rows
            .into_iter()
            .map(|row| {
                json!({
                    "id": row.id,
                    "name": row.body.get("name").and_then(Value::as_str).unwrap_or(""),
                    "revoked": row.body.get("revoked").and_then(Value::as_bool).unwrap_or(true),
                })
            })
            .collect();
        Ok(json!({"servers": servers}))
    })
    .await
}

fn issue_platform_session(store: &Directory) -> Result<Value, Reply> {
    let expires = session_expiry(SystemTime::now()).ok_or_else(unavailable)?;
    let existing = store
        .list(Uuid::nil(), CLASS_PRINCIPAL)
        .map_err(store_status)?;
    let principal_id = existing
        .iter()
        .find(|row| row.body.get("role").and_then(Value::as_str) == Some("PlatformAdmin"))
        .map(|row| row.id)
        .unwrap_or_else(Uuid::new_v4);
    let secret = random_secret();
    let session_id = Uuid::new_v4();
    let mut records = Vec::new();
    if existing.iter().all(|row| row.id != principal_id) {
        records.push(Record::new(
            CLASS_PRINCIPAL,
            principal_id,
            None,
            json!({"role": "PlatformAdmin", "name": "platform"}),
        ));
    }
    records.push(Record::new(
        CLASS_SESSION,
        session_id,
        None,
        json!({
            "principal": principal_id,
            "hash": hex::encode(token_hash(&secret)),
            "role": "PlatformAdmin",
            "expires": expires,
        }),
    ));
    records.push(audit_record(
        None,
        principal_id,
        "session.issue",
        &session_id.to_string(),
    ));
    store.put_many(&records).map_err(store_status)?;
    Ok(json!({"token": format_token(session_id, &secret), "expires": expires}))
}

fn provision_tenant(store: &Directory, name: &str, actor: Uuid) -> Result<Value, Reply> {
    let expires = session_expiry(SystemTime::now()).ok_or_else(unavailable)?;
    let tenant_id = Uuid::new_v4();
    let principal_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let secret = random_secret();
    store
        .put_many(&[
            Record::new(CLASS_TENANT, tenant_id, None, json!({"name": name})),
            Record::new(
                CLASS_PRINCIPAL,
                principal_id,
                Some(tenant_id),
                json!({"role": "TenantOwner", "name": "owner"}),
            ),
            Record::new(
                CLASS_SESSION,
                session_id,
                Some(tenant_id),
                json!({
                    "principal": principal_id,
                    "hash": hex::encode(token_hash(&secret)),
                    "role": "TenantOwner",
                    "expires": expires,
                }),
            ),
            audit_record(None, actor, "tenant.create", &tenant_id.to_string()),
        ])
        .map_err(store_status)?;
    Ok(json!({
        "tenant_id": tenant_id,
        "owner_token": format_token(session_id, &secret),
        "expires": expires,
    }))
}

pub async fn tenant_session(
    State(state): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    no_store(tenant_session_inner(state, headers).await)
}

async fn tenant_session_inner(state: std::sync::Arc<AppState>, headers: HeaderMap) -> Reply {
    let Some(token) = bearer(&headers) else {
        return unauthorized();
    };
    if state.panel != Panel::Operations {
        return forbidden("panel.boundary");
    }
    let Some(store) = state.store.clone() else {
        return unavailable();
    };
    let token = token.to_string();
    block(move || {
        let session = load_verified_session(&store, &token).map_err(map_session)?;
        let (tenant_id, role) = match (session.principal.tenant_id, session.principal.role) {
            (Some(tenant), Role::TenantOwner) if !tenant.is_nil() => (tenant, "TenantOwner"),
            (Some(tenant), Role::TenantViewer) if !tenant.is_nil() => (tenant, "TenantViewer"),
            _ => return Err(forbidden("panel.boundary")),
        };
        Ok(json!({"role": role, "tenant_id": tenant_id, "expires": session.expires}))
    })
    .await
}

pub async fn tenant_revoke_session(
    State(state): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let Some((id, secret)) = bearer(&headers).and_then(parse_token) else {
        return no_store(unauthorized());
    };
    if state.panel != Panel::Operations {
        return no_store(forbidden("panel.boundary"));
    }
    match body {
        Ok(bytes) if bytes.is_empty() => {}
        Ok(_) => return no_store(bad("body")),
        Err(rejection) => return no_store(rejection.status()),
    }
    let Some(store) = state.store.clone() else {
        return no_store(unavailable());
    };
    let shared_demo = state
        .demo_auth
        .as_ref()
        .is_some_and(|demo| demo.protects_session(id));
    no_store(
        block(move || {
            let observed = store
                .load(CLASS_SESSION, id)
                .map_err(store_status)?
                .ok_or_else(unauthorized)?;
            if observed.id != id || observed.class != CLASS_SESSION || observed.tombstone {
                return Err(unauthorized());
            }
            let session = verify_session_record(&observed, &secret, SystemTime::now())
                .map_err(map_session)?;
            let actor = session.principal;
            let Some(tenant) = actor.tenant_id.filter(|id| !id.is_nil()) else {
                return Err(forbidden("panel.boundary"));
            };
            if !matches!(actor.role, Role::TenantOwner | Role::TenantViewer) || shared_demo {
                return Err(forbidden("session.revoke"));
            }
            let attempt = audit_record(
                Some(tenant),
                actor.id,
                "session.revoke.attempt",
                "current-session",
            );
            store.put(&attempt).map_err(store_status)?;
            match store.remove_observed_session(&observed) {
                Ok(()) => {}
                Err(StoreError::Missing | StoreError::Conflict) => {
                    return Err((
                        StatusCode::CONFLICT,
                        Json(json!({"error":"session-changed"})),
                    ));
                }
                Err(error) => return Err(store_status(error)),
            }
            let audit_recorded = store
                .put(&audit_record(
                    Some(tenant),
                    actor.id,
                    "session.revoke.complete",
                    &attempt.id.to_string(),
                ))
                .is_ok();
            Ok(json!({"revoked": true, "audit_recorded": audit_recorded}))
        })
        .await,
    )
}

pub async fn tenant_audit(
    State(state): State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    no_store(tenant_audit_inner(state, headers).await)
}

async fn tenant_audit_inner(state: std::sync::Arc<AppState>, headers: HeaderMap) -> Reply {
    if bearer(&headers).is_none() {
        return unauthorized();
    }
    if state.panel != Panel::Operations {
        return forbidden("panel.boundary");
    }
    let Some(store) = state.store.as_ref() else {
        return unavailable();
    };
    let actor = match load_actor(store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    let Some(tenant_id) = actor.tenant_id.filter(|id| !id.is_nil()) else {
        return forbidden("panel.boundary");
    };
    if actor.role != Role::TenantOwner {
        return forbidden("panel.boundary");
    }
    let store = store.clone();
    block(move || crate::work::tenant_audit_projection(&store, tenant_id)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicServerBody {
    name: String,
}

pub async fn tenant_create_server(
    state: State<std::sync::Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<PublicServerBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if bearer(&headers).is_none() {
        return no_store(unauthorized());
    }
    if state.panel != Panel::Operations {
        return no_store(forbidden("panel.boundary"));
    }
    match body {
        Ok(Json(body)) => no_store(
            create_server(
                state,
                headers,
                Json(ServerBody {
                    name: body.name,
                    capabilities: vec!["inventory.read".into()],
                }),
            )
            .await,
        ),
        Err(rejection) => no_store(rejection.status()),
    }
}

fn no_store(reply: impl IntoResponse) -> Response {
    let mut response = reply.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
}

pub(crate) async fn load_actor(store: &Directory, headers: &HeaderMap) -> Result<Principal, Reply> {
    let header = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let Some(token) = header.strip_prefix("Bearer ") else {
        return Err(unauthorized());
    };
    let store = store.clone();
    let token = token.to_string();
    let loaded = tokio::task::spawn_blocking(move || session_principal(&store, &token))
        .await
        .map_err(|_| unavailable())?;
    loaded.map_err(map_session)
}

pub(crate) enum SessionFault {
    Unauthorized,
    Unavailable,
}

pub(crate) fn session_principal(store: &Directory, token: &str) -> Result<Principal, SessionFault> {
    load_verified_session(store, token).map(|session| session.principal)
}

struct VerifiedSession {
    principal: Principal,
    expires: u64,
}

fn load_verified_session(store: &Directory, token: &str) -> Result<VerifiedSession, SessionFault> {
    let Some((session_id, secret)) = parse_token(token) else {
        return Err(SessionFault::Unauthorized);
    };
    let loaded = store
        .load(CLASS_SESSION, session_id)
        .map_err(|_| SessionFault::Unavailable)?;
    let Some(record) = loaded else {
        return Err(SessionFault::Unauthorized);
    };
    verify_session_record(&record, &secret, SystemTime::now())
}

fn verify_session_record(
    record: &Record,
    secret: &[u8; 32],
    current: SystemTime,
) -> Result<VerifiedSession, SessionFault> {
    let hash = record
        .body
        .get("hash")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Ok(decoded) = hex::decode(hash) else {
        return Err(SessionFault::Unauthorized);
    };
    if decoded.len() != 32 {
        return Err(SessionFault::Unauthorized);
    }
    let mut stored = [0u8; 32];
    stored.copy_from_slice(&decoded);
    if !same_hash(&stored, &token_hash(secret)) {
        return Err(SessionFault::Unauthorized);
    }
    let expires = record
        .body
        .get("expires")
        .and_then(Value::as_u64)
        .ok_or(SessionFault::Unauthorized)?;
    let now = session_clock(current).ok_or(SessionFault::Unavailable)?;
    if now >= expires {
        return Err(SessionFault::Unauthorized);
    }
    let role = match record
        .body
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "PlatformAdmin" => Role::PlatformAdmin,
        "PlatformAuditor" => Role::PlatformAuditor,
        "TenantOwner" => Role::TenantOwner,
        "TenantViewer" => Role::TenantViewer,
        _ => return Err(SessionFault::Unauthorized),
    };
    let principal_id = record
        .body
        .get("principal")
        .and_then(Value::as_str)
        .and_then(|text| Uuid::parse_str(text).ok())
        .ok_or(SessionFault::Unauthorized)?;
    Ok(VerifiedSession {
        principal: Principal {
            id: principal_id,
            tenant_id: record.tenant_id,
            role,
        },
        expires,
    })
}

fn session_clock(current: SystemTime) -> Option<u64> {
    current
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
        .filter(|seconds| *seconds != 0)
}

fn session_expiry(current: SystemTime) -> Option<u64> {
    session_clock(current)?.checked_add(SESSION_SECS)
}

pub(crate) fn audit_record(
    tenant: Option<Uuid>,
    actor: Uuid,
    action: &str,
    target: &str,
) -> Record {
    Record::new(
        CLASS_AUDIT,
        Uuid::new_v4(),
        tenant,
        json!({
            "actor": actor,
            "action": action,
            "target": target,
            "at": now(),
        }),
    )
}

pub(crate) fn map_session(fault: SessionFault) -> Reply {
    match fault {
        SessionFault::Unauthorized => unauthorized(),
        SessionFault::Unavailable => unavailable(),
    }
}

pub(crate) async fn block(run: impl FnOnce() -> Result<Value, Reply> + Send + 'static) -> Reply {
    match tokio::task::spawn_blocking(run).await {
        Ok(Ok(body)) => (StatusCode::OK, Json(body)),
        Ok(Err(reply)) => reply,
        Err(_) => unavailable(),
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn store_status(error: StoreError) -> Reply {
    match error {
        StoreError::Missing => (StatusCode::NOT_FOUND, Json(json!({"error": "missing"}))),
        StoreError::Denied => forbidden("tenant.boundary"),
        StoreError::Limit => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "limit"})),
        ),
        _ => unavailable(),
    }
}

pub(crate) fn unavailable() -> Reply {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": "ssdb-unavailable"})),
    )
}

pub(crate) fn unauthorized() -> Reply {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
}

pub(crate) fn forbidden(reason: &str) -> Reply {
    (StatusCode::FORBIDDEN, Json(json!({"error": reason})))
}

pub(crate) fn bad(reason: &str) -> Reply {
    (StatusCode::BAD_REQUEST, Json(json!({"error": reason})))
}

fn authz(error: AuthzError) -> Reply {
    match error {
        AuthzError::TenantIsolation => forbidden("tenant.boundary"),
        AuthzError::Permission(name) => forbidden(name),
        _ => unauthorized(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bearer_session_expiry_is_exclusive_and_malformed_expiry_denies() {
        let secret = [7; 32];
        let owner = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        let mut record = Record::new(
            CLASS_SESSION,
            Uuid::new_v4(),
            Some(tenant),
            json!({
                "principal": owner,
                "hash": hex::encode(token_hash(&secret)),
                "role": "TenantOwner",
                "expires": 100,
            }),
        );
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        let before = verify_session_record(&record, &secret, at(99))
            .ok()
            .unwrap();
        assert_eq!(before.principal.id, owner);
        assert_eq!(before.principal.tenant_id, Some(tenant));
        assert_eq!(before.principal.role, Role::TenantOwner);
        for seconds in [100, 101] {
            assert!(matches!(
                verify_session_record(&record, &secret, at(seconds)),
                Err(SessionFault::Unauthorized)
            ));
        }
        assert!(matches!(
            verify_session_record(&record, &secret, UNIX_EPOCH),
            Err(SessionFault::Unavailable)
        ));
        assert_eq!(session_expiry(at(100)), Some(100 + SESSION_SECS));
        assert_eq!(session_expiry(UNIX_EPOCH), None);
        for malformed in [Value::Null, json!("100"), json!(0), json!(-1)] {
            record.body["expires"] = malformed;
            assert!(matches!(
                verify_session_record(&record, &secret, at(99)),
                Err(SessionFault::Unauthorized)
            ));
        }
        record.body.as_object_mut().unwrap().remove("expires");
        assert!(matches!(
            verify_session_record(&record, &secret, at(99)),
            Err(SessionFault::Unauthorized)
        ));
    }
}
