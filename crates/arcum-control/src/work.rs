//! Panel operations stored in native tables.
//!
//! A commit cannot cross tables. Enrollment, audit, and the record they describe
//! are separate batches. File bytes stay on the connector root; SSDB stores the
//! audit. Upgrade acceptance writes a journal and, when a file root is set, a
//! sibling copy. It does not replace the running binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arcum_domain::lifecycle::enable_module;
use arcum_domain::{
    authorize, format_token, issue_enrollment, known_capability, random_secret, token_hash,
    AuthzError, ModuleClass, ModuleRecord, Panel, Principal, Role, ServerRecord,
};
use arcum_fleet::{
    approve_diagnostic, deploy, next_script, open_terminal, preview, terminal_alive, write_file,
    FleetError, ScriptRevision, TerminalLease,
};
use arcum_store::{
    Directory, Record, StoreError, CLASS_ARTIFACT, CLASS_AUDIT, CLASS_DEPLOYMENT, CLASS_ENROLLMENT,
    CLASS_INVOICE, CLASS_JOB, CLASS_MODULE, CLASS_MONITOR, CLASS_PRINCIPAL, CLASS_SCRIPT,
    CLASS_SERVER, CLASS_SESSION, CLASS_SUBSCRIPTION,
};
use arcum_updater::{
    accept_release, backup_tree, restore_signed_release, stage_file, SignedRelease,
};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::{
    audit_record, bad, block, forbidden, load_actor, map_session, now, session_principal,
    store_status, unauthorized, unavailable, Reply,
};
use crate::mcp_call;
use crate::AppState;

const SESSION_SECS: u64 = 8 * 60 * 60;

#[derive(Deserialize)]
pub struct UserBody {
    role: String,
    name: String,
}

#[derive(Deserialize)]
pub struct CapabilityBody {
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
pub struct ServerIdBody {
    server_id: Uuid,
}

#[derive(Deserialize)]
pub struct IdBody {
    id: Uuid,
}

#[derive(Deserialize)]
pub struct FileBody {
    server_id: Uuid,
    path: String,
    content: Option<String>,
}

#[derive(Deserialize)]
pub struct ScriptBody {
    name: String,
    body: String,
}

#[derive(Deserialize)]
pub struct DeployBody {
    server_id: Uuid,
    script_id: Uuid,
}

#[derive(Deserialize)]
pub struct ModuleBody {
    class: String,
    name: String,
    version: String,
}

#[derive(Deserialize)]
pub struct MonitorBody {
    server_id: Uuid,
    metric: String,
    value: i64,
}

#[derive(Deserialize)]
pub struct FleetBody {
    server_id: Uuid,
    kind: String,
}

#[derive(Deserialize)]
pub struct ApproveBody {
    job_id: Uuid,
    token: String,
}

#[derive(Deserialize)]
pub struct McpBody {
    method: String,
    server_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct ArtifactBody {
    name: String,
    digest: String,
    size: i64,
}

#[derive(Deserialize)]
pub struct SubscriptionBody {
    tenant_id: Uuid,
    plan: String,
    seats: i64,
    renews: i64,
}

#[derive(Deserialize)]
pub struct UpgradeBody {
    version: String,
    payload_hex: String,
    signature_hex: String,
}

pub async fn create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UserBody>,
) -> Reply {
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
    if !matches!(body.role.as_str(), "TenantOwner" | "TenantViewer") {
        return bad("role");
    }
    let name = body.name.trim();
    if name.is_empty() || name.len() > 80 {
        return bad("name");
    }
    let role_name = body.role.clone();
    let name = name.to_string();
    block(move || issue_user(&store, tenant_id, actor.id, &role_name, &name)).await
}

pub async fn issue_connector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CapabilityBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    if body.capabilities.is_empty() || body.capabilities.iter().any(|item| !known_capability(item))
    {
        return bad("capability");
    }
    let capabilities = body.capabilities.clone();
    block(move || {
        let secret = random_secret();
        let issued = issue_enrollment(tenant_id, &secret, now(), capabilities.clone());
        let token = format_token(issued.id, &secret);
        store
            .put_many(&[
                Record::new(
                    CLASS_ENROLLMENT,
                    issued.id,
                    Some(tenant_id),
                    json!({
                        "hash": hex::encode(issued.token_hash),
                        "expires": issued.expires_unix,
                        "spent": false,
                        "capabilities": capabilities,
                    }),
                ),
                audit_record(
                    Some(tenant_id),
                    actor.id,
                    "enrollment.issue",
                    &issued.id.to_string(),
                ),
            ])
            .map_err(store_status)?;
        Ok(json!({"enrollment_id": issued.id, "token": token, "expires": issued.expires_unix}))
    })
    .await
}

pub async fn open_terminal_route(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ServerIdBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let server_id = body.server_id;
    block(move || {
        let server = load_server(&store, server_id, tenant_id)?;
        let open_count = open_terminals(&store, tenant_id, now()).map_err(store_status)?;
        let lease = open_terminal(&server, open_count, now()).map_err(fleet_status)?;
        let id = Uuid::new_v4();
        store
            .put_many(&[
                job_row(
                    id,
                    tenant_id,
                    server.id,
                    "terminal",
                    "open",
                    actor.id,
                    0,
                    lease.opened_unix,
                    lease.last_input_unix,
                ),
                audit_record(Some(tenant_id), actor.id, "terminal.open", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({
            "id": id,
            "opened": lease.opened_unix,
            "idle_limit": arcum_fleet::TERMINAL_IDLE_SECS,
            "pty": "agent",
        }))
    })
    .await
}

pub async fn touch_terminal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let id = body.id;
    block(move || {
        let Some(mut row) = store
            .get(CLASS_JOB, id, Some(tenant_id))
            .map_err(store_status)?
        else {
            return Err(store_status(StoreError::Missing));
        };
        if row.body["kind"] != "terminal" {
            return Err(bad("terminal"));
        }
        let alive = row_alive(&row, now());
        if !alive {
            row.body["state"] = json!("closed");
            store.put(&row).map_err(store_status)?;
            return Err(unauthorized());
        }
        let seen = now();
        row.body["seen"] = json!(seen);
        store
            .put_many(&[
                row,
                audit_record(Some(tenant_id), actor.id, "terminal.touch", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "seen": seen}))
    })
    .await
}

pub async fn read_path(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<FileBody>,
) -> Reply {
    let Some(root) = state.files_root.clone() else {
        return unavailable();
    };
    let (store, _actor, tenant_id) = match reader(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let server_id = body.server_id;
    let path = body.path;
    block(move || {
        let server = load_server(&store, server_id, tenant_id)?;
        arcum_fleet::read_file(&server, &path).map_err(fleet_status)?;
        let full = place(&root, &path, false).map_err(|_| bad("path"))?;
        let bytes = fs::read(&full).map_err(|_| store_status(StoreError::Missing))?;
        let text = String::from_utf8_lossy(&bytes);
        let text = text.chars().take(4_000).collect::<String>();
        Ok(json!({"path": path, "content": text}))
    })
    .await
}

pub async fn write_path(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<FileBody>,
) -> Reply {
    let Some(root) = state.files_root.clone() else {
        return unavailable();
    };
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let Some(content) = body.content else {
        return bad("content");
    };
    if content.len() > 4_000 {
        return bad("content");
    }
    let server_id = body.server_id;
    let path = body.path;
    block(move || {
        let server = load_server(&store, server_id, tenant_id)?;
        write_file(&server, &path).map_err(fleet_status)?;
        let full = place(&root, &path, true).map_err(|_| bad("path"))?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|_| unavailable())?;
        }
        fs::write(&full, &content).map_err(|_| unavailable())?;
        store
            .put(&audit_record(
                Some(tenant_id),
                actor.id,
                "files.write",
                &path,
            ))
            .map_err(store_status)?;
        Ok(json!({"path": path, "bytes": content.len()}))
    })
    .await
}

pub async fn create_script(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ScriptBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    if body.body.len() > 4_000 {
        return bad("script");
    }
    let name = body.name.clone();
    let script_body = body.body.clone();
    block(move || {
        let digest = hex::encode(Sha256::digest(script_body.as_bytes()));
        let previous = store
            .list(tenant_id, CLASS_SCRIPT)
            .map_err(store_status)?
            .into_iter()
            .filter(|row| row.body["name"] == name)
            .max_by_key(|row| row.body["revision"].as_i64().unwrap_or(0))
            .map(|row| ScriptRevision {
                name: name.clone(),
                revision: row.body["revision"].as_u64().unwrap_or(0),
                body_sha256_hex: row.body["digest"].as_str().unwrap_or("").to_string(),
            });
        let next = next_script(previous.as_ref(), &name, &digest).map_err(fleet_status)?;
        let id = Uuid::new_v4();
        store
            .put_many(&[
                Record::new(
                    CLASS_SCRIPT,
                    id,
                    Some(tenant_id),
                    json!({
                        "name": next.name,
                        "revision": next.revision,
                        "digest": next.body_sha256_hex,
                        "body": script_body,
                    }),
                ),
                audit_record(Some(tenant_id), actor.id, "script.write", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "revision": next.revision, "digest": digest}))
    })
    .await
}

pub async fn create_deployment(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DeployBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let server_id = body.server_id;
    let script_id = body.script_id;
    block(move || {
        let server = load_server(&store, server_id, tenant_id)?;
        let Some(script) = store
            .get(CLASS_SCRIPT, script_id, Some(tenant_id))
            .map_err(store_status)?
        else {
            return Err(store_status(StoreError::Missing));
        };
        let revision = ScriptRevision {
            name: script.body["name"].as_str().unwrap_or("").to_string(),
            revision: script.body["revision"].as_u64().unwrap_or(0),
            body_sha256_hex: script.body["digest"].as_str().unwrap_or("").to_string(),
        };
        deploy(&server, &revision).map_err(fleet_status)?;
        let id = Uuid::new_v4();
        let job_id = Uuid::new_v4();
        store
            .put_many(&[
                Record::new(
                    CLASS_DEPLOYMENT,
                    id,
                    Some(tenant_id),
                    json!({
                        "script": script_id,
                        "revision": revision.revision,
                        "state": "queued",
                        "detail": "not executed on a remote host",
                    }),
                ),
                job_row(
                    job_id,
                    tenant_id,
                    server.id,
                    "deploy",
                    "queued",
                    actor.id,
                    0,
                    now(),
                    now(),
                ),
                audit_record(Some(tenant_id), actor.id, "deploy.queue", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "state": "queued", "executed": false}))
    })
    .await
}

pub async fn install_module(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ModuleBody>,
) -> Reply {
    let (store, actor) = match any_actor(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let class = match parse_class(&body.class) {
        Some(class) => class,
        None => return bad("class"),
    };
    if body.name.trim().is_empty() || body.version.trim().is_empty() {
        return bad("module");
    }
    let name = body.name.trim().to_string();
    let version = body.version.trim().to_string();
    let class_name = body.class.clone();
    block(move || {
        let tenant_id = module_tenant(&actor, class)?;
        let id = Uuid::new_v4();
        let module = ModuleRecord {
            id,
            tenant_id,
            class,
            name: name.clone(),
            version: version.clone(),
            enabled: false,
        };
        enable_module(&actor, &module).map_err(authz)?;
        store
            .put_many(&[
                Record::new(
                    CLASS_MODULE,
                    id,
                    tenant_id,
                    json!({"class": class_name, "name": name, "version": version, "enabled": true}),
                ),
                audit_record(tenant_id, actor.id, "module.install", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "enabled": true}))
    })
    .await
}

pub async fn uninstall_module(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
) -> Reply {
    let (store, actor) = match any_actor(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let id = body.id;
    block(move || {
        let Some(mut row) = store.load(CLASS_MODULE, id).map_err(store_status)? else {
            return Err(store_status(StoreError::Missing));
        };
        if actor.tenant_id.is_some() && row.tenant_id != actor.tenant_id {
            return Err(forbidden("tenant.boundary"));
        }
        let module = module_from(&row).ok_or_else(|| bad("module"))?;
        enable_module(&actor, &module).map_err(authz)?;
        row.body["enabled"] = json!(false);
        store
            .put_many(&[
                row,
                audit_record(
                    module.tenant_id,
                    actor.id,
                    "module.uninstall",
                    &id.to_string(),
                ),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "enabled": false, "removed": false}))
    })
    .await
}

pub async fn create_monitor(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<MonitorBody>,
) -> Reply {
    let (store, _actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    if body.metric.trim().is_empty() || body.metric.len() > 80 {
        return bad("metric");
    }
    let server_id = body.server_id;
    let metric = body.metric.trim().to_string();
    let value = body.value;
    block(move || {
        let _server = load_server(&store, server_id, tenant_id)?;
        let id = Uuid::new_v4();
        let at = now();
        store
            .put(&Record::new(
                CLASS_MONITOR,
                id,
                Some(tenant_id),
                json!({"server": server_id, "metric": metric, "value": value, "at": at}),
            ))
            .map_err(store_status)?;
        Ok(json!({"id": id, "at": at}))
    })
    .await
}

pub async fn create_fleet(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<FleetBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let server_id = body.server_id;
    let kind = body.kind.clone();
    block(move || {
        let server = load_server(&store, server_id, tenant_id)?;
        let plan = preview(&actor, &[server.clone()], &kind).map_err(fleet_status)?;
        let id = Uuid::new_v4();
        store
            .put_many(&[
                job_row(
                    id,
                    plan.tenant_id,
                    server.id,
                    &plan.kind,
                    "pending",
                    actor.id,
                    0,
                    now(),
                    now(),
                ),
                audit_record(Some(tenant_id), actor.id, "fleet.preview", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "state": "pending", "kind": plan.kind}))
    })
    .await
}

pub async fn approve_fleet(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ApproveBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let job_id = body.job_id;
    let token = body.token;
    block(move || {
        let approver = session_principal(&store, &token).map_err(map_session)?;
        let Some(mut row) = store
            .get(CLASS_JOB, job_id, Some(tenant_id))
            .map_err(store_status)?
        else {
            return Err(store_status(StoreError::Missing));
        };
        if row.body["kind"] != "diagnostic" || row.body["state"] != "pending" {
            return Err(bad("job"));
        }
        let expected = actor.id.to_string();
        if row.body["actor"].as_str() != Some(expected.as_str()) {
            return Err(bad("job"));
        }
        approve_diagnostic(&actor, &approver, tenant_id).map_err(fleet_status)?;
        row.body["state"] = json!("approved");
        store
            .put_many(&[
                row,
                audit_record(
                    Some(tenant_id),
                    approver.id,
                    "fleet.approve",
                    &job_id.to_string(),
                ),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": job_id, "state": "approved"}))
    })
    .await
}

pub async fn mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<McpBody>,
) -> Reply {
    let (store, _actor, tenant_id) = match reader(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let method = body.method.clone();
    let server_id = body.server_id;
    block(move || match method.as_str() {
        "list_servers" => {
            let rows = store.list(tenant_id, CLASS_SERVER).map_err(store_status)?;
            let servers: Vec<Value> = rows
                .into_iter()
                .map(|row| json!({"id": row.id, "name": row.body["name"], "status": "enrolled"}))
                .collect();
            Ok(json!({"result": {"servers": servers}}))
        }
        "get_server_status" => {
            let Some(id) = server_id else {
                return Ok(mcp_call("get_server_status", true, false));
            };
            let known = store
                .get(CLASS_SERVER, id, Some(tenant_id))
                .map_err(store_status)?
                .is_some();
            Ok(mcp_call("get_server_status", true, known))
        }
        other => Ok(mcp_call(other, true, false)),
    })
    .await
}

pub async fn list_audit(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Reply {
    let (store, actor) = match any_actor(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    if let Err(error) = authorize(
        &actor,
        state.panel,
        actor.tenant_id.unwrap_or(Uuid::nil()),
        false,
    ) {
        return authz(error);
    }
    let tenant = actor.tenant_id.unwrap_or(Uuid::nil());
    block(move || tenant_audit_projection(&store, tenant)).await
}

pub(crate) fn tenant_audit_projection(store: &Directory, tenant: Uuid) -> Result<Value, Reply> {
    let rows = store.list(tenant, CLASS_AUDIT).map_err(store_status)?;
    let audit: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id,
                "action": row.body["action"],
                "target": row.body["target"],
                "at": row.body["at"],
            })
        })
        .collect();
    Ok(json!({"audit": audit}))
}

pub async fn create_artifact(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ArtifactBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    if body.name.trim().is_empty() || body.digest.len() != 64 || body.size < 0 {
        return bad("artifact");
    }
    let name = body.name.trim().to_string();
    let digest = body.digest.clone();
    let size = body.size;
    block(move || {
        let id = Uuid::new_v4();
        store
            .put_many(&[
                Record::new(
                    CLASS_ARTIFACT,
                    id,
                    Some(tenant_id),
                    json!({"name": name, "digest": digest, "size": size}),
                ),
                audit_record(
                    Some(tenant_id),
                    actor.id,
                    "artifact.create",
                    &id.to_string(),
                ),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id}))
    })
    .await
}

pub async fn create_subscription(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SubscriptionBody>,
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
    if body.plan.trim().is_empty() || body.seats < 1 {
        return bad("subscription");
    }
    let tenant_id = body.tenant_id;
    let plan = body.plan.trim().to_string();
    let seats = body.seats;
    let renews = body.renews;
    let actor_id = actor.id;
    block(move || {
        let id = Uuid::new_v4();
        store
            .put_many(&[
                Record::new(
                    CLASS_SUBSCRIPTION,
                    id,
                    Some(tenant_id),
                    json!({"plan": plan, "seats": seats, "renews": renews}),
                ),
                audit_record(
                    Some(tenant_id),
                    actor_id,
                    "subscription.create",
                    &id.to_string(),
                ),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id}))
    })
    .await
}

#[derive(Deserialize)]
pub struct InvoiceBody {
    tenant_id: Uuid,
    subscription: String,
    amount: i64,
    due: i64,
}

#[derive(Deserialize)]
pub struct StageBody {
    path: String,
    version: String,
    payload_hex: String,
    signature_hex: String,
}

impl StageBody {
    fn into_signed_release(self) -> Result<(String, SignedRelease), Reply> {
        let payload = hex::decode(self.payload_hex).map_err(|_| bad("payload"))?;
        let mut signature = [0u8; 64];
        hex::decode_to_slice(self.signature_hex, &mut signature).map_err(|_| bad("signature"))?;
        Ok((
            self.path,
            SignedRelease {
                version: self.version,
                payload,
                signature,
            },
        ))
    }
}

pub async fn create_invoice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<InvoiceBody>,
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
    if body.subscription.trim().is_empty() || body.amount < 1 {
        return bad("invoice");
    }
    let tenant_id = body.tenant_id;
    let subscription = body.subscription.trim().to_string();
    let amount = body.amount;
    let due = body.due;
    let actor_id = actor.id;
    block(move || {
        let id = Uuid::new_v4();
        store
            .put_many(&[
                Record::new(
                    CLASS_INVOICE,
                    id,
                    Some(tenant_id),
                    json!({
                        "subscription": subscription,
                        "amount": amount,
                        "status": "open",
                        "due": due,
                    }),
                ),
                audit_record(Some(tenant_id), actor_id, "invoice.create", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "status": "open", "captured": false}))
    })
    .await
}

pub async fn capture_invoice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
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
    let _ = actor;
    let id = body.id;
    block(move || {
        let Some(row) = store.load(CLASS_INVOICE, id).map_err(store_status)? else {
            return Err(store_status(StoreError::Missing));
        };
        Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "provider",
                "id": id,
                "status": row.body["status"],
                "captured": false,
            })),
        ))
    })
    .await
}

pub async fn void_invoice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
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
    let id = body.id;
    let actor_id = actor.id;
    block(move || {
        let Some(mut row) = store.load(CLASS_INVOICE, id).map_err(store_status)? else {
            return Err(store_status(StoreError::Missing));
        };
        if row.body["status"] != "open" {
            return Err(bad("invoice"));
        }
        row.body["status"] = json!("void");
        store
            .put_many(&[
                row,
                audit_record(None, actor_id, "invoice.void", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "status": "void", "captured": false}))
    })
    .await
}

pub async fn stage_release(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<StageBody>,
) -> Reply {
    if state.panel != Panel::Platform {
        return forbidden("panel.boundary");
    }
    let (Some(store), Some(public), Some(root)) = (
        state.store.clone(),
        state.release_public,
        state.files_root.clone(),
    ) else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    if let Err(error) = authorize(&actor, Panel::Platform, Uuid::nil(), true) {
        return authz(error);
    }
    let installed = state.installed.clone();
    let actor_id = actor.id;
    block(move || {
        let (path, release) = body.into_signed_release()?;
        accept_release(&installed, &public, &release).map_err(|_| bad("release"))?;
        let bytes = stage_file(&root, &path, &release.payload).map_err(|_| bad("path"))?;
        store
            .put(&audit_record(None, actor_id, "stage.file", &path))
            .map_err(store_status)?;
        Ok(json!({
            "path": path,
            "written": true,
            "bytes": bytes,
            "process_replaced": false,
        }))
    })
    .await
}

pub async fn restore_stage(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<StageBody>,
) -> Reply {
    if state.panel != Panel::Platform {
        return forbidden("panel.boundary");
    }
    let (Some(store), Some(root), Some(public)) = (
        state.store.clone(),
        state.files_root.clone(),
        state.release_public,
    ) else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    if let Err(error) = authorize(&actor, Panel::Platform, Uuid::nil(), true) {
        return authz(error);
    }
    let installed = state.installed.clone();
    let actor_id = actor.id;
    block(move || {
        let (path, release) = body.into_signed_release()?;
        restore_signed_release(&root, &path, &installed, &public, &release)
            .map_err(|_| bad("release"))?;
        store
            .put(&audit_record(None, actor_id, "stage.restore", &path))
            .map_err(store_status)?;
        Ok(json!({
            "path": path,
            "restored": true,
            "process_replaced": false,
        }))
    })
    .await
}

pub async fn upgrade(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UpgradeBody>,
) -> Reply {
    if state.panel != Panel::Platform {
        return forbidden("panel.boundary");
    }
    let (Some(store), Some(public)) = (state.store.clone(), state.release_public) else {
        return unavailable();
    };
    let actor = match load_actor(&store, &headers).await {
        Ok(actor) => actor,
        Err(reply) => return reply,
    };
    if let Err(error) = authorize(&actor, Panel::Platform, Uuid::nil(), true) {
        return authz(error);
    }
    let installed = state.installed.clone();
    let files_root = state.files_root.clone();
    let version = body.version.clone();
    let payload_hex = body.payload_hex.clone();
    let signature_hex = body.signature_hex.clone();
    block(move || {
        let payload = hex::decode(&payload_hex).map_err(|_| bad("payload"))?;
        let signature_bytes = hex::decode(&signature_hex).map_err(|_| bad("signature"))?;
        if signature_bytes.len() != 64 {
            return Err(bad("signature"));
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&signature_bytes);
        let release = SignedRelease {
            version: version.clone(),
            payload: payload.clone(),
            signature,
        };
        accept_release(&installed, &public, &release).map_err(|_| bad("release"))?;
        let mut detail = format!("journal {version}");
        let mut copied = false;
        if let Some(root) = files_root {
            let dest = root.with_file_name(format!(
                "arcum-upgrade-{}-{}",
                Uuid::new_v4(),
                version.replace('.', "-")
            ));
            backup_tree(&root, &dest).map_err(|_| unavailable())?;
            detail = format!("journal {version} backup={}", dest.display());
            copied = true;
        }
        let digest = hex::encode(Sha256::digest(&payload));
        let artifact = Uuid::new_v4();
        let deployment = Uuid::new_v4();
        store
            .put_many(&[
                Record::new(
                    CLASS_ARTIFACT,
                    artifact,
                    None,
                    json!({"name": version, "digest": digest, "size": payload.len() as i64}),
                ),
                Record::new(
                    CLASS_DEPLOYMENT,
                    deployment,
                    None,
                    json!({"script": artifact, "revision": 1, "state": "accepted", "detail": detail}),
                ),
                audit_record(None, actor.id, "upgrade.accept", &deployment.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({
            "id": deployment,
            "state": "accepted",
            "applied": false,
            "backup": copied,
        }))
    })
    .await
}

pub async fn rollback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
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
    let id = body.id;
    block(move || {
        let Some(mut row) = store
            .get(CLASS_DEPLOYMENT, id, None)
            .map_err(store_status)?
        else {
            return Err(store_status(StoreError::Missing));
        };
        if !matches!(row.body["state"].as_str(), Some("accepted" | "installed")) {
            return Err(bad("deployment"));
        }
        row.body["state"] = json!("cancelled");
        row.body["detail"] = json!("release acceptance cancelled without changing installed bytes");
        store
            .put_many(&[
                row,
                audit_record(None, actor.id, "upgrade.rollback", &id.to_string()),
            ])
            .map_err(store_status)?;
        Ok(json!({"id": id, "state": "cancelled", "restored": false}))
    })
    .await
}

#[derive(Deserialize)]
pub struct KeyBody {
    id: Uuid,
    public_key: String,
}

#[derive(Deserialize)]
pub struct RangeBody {
    minimum: i64,
    maximum: i64,
    limit: u8,
    after_value: Option<i64>,
    after_row: Option<u64>,
}

#[derive(Deserialize)]
pub struct PageBody {
    class: String,
    after: Option<u64>,
    limit: u8,
}

pub async fn revoke_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let id = body.id;
    block(move || {
        let row = observed_server(&store, id, tenant_id)?;
        if server_record(&row).ok_or_else(|| bad("server"))?.revoked {
            return Ok(json!({"id": id, "revoked": true, "already_revoked": true}));
        }
        store.put(&audit_record(Some(tenant_id), actor.id, "server.revoke.request", &id.to_string()))
            .map_err(store_status)?;
        store.revoke_observed_server(&row).map_err(server_change_error)?;
        let audit_recorded = store.put(&audit_record(Some(tenant_id), actor.id, "server.revoke", &id.to_string())).is_ok();
        Ok(json!({"id": id, "revoked": true, "already_revoked": false, "audit_recorded": audit_recorded}))
    })
    .await
}

pub async fn rotate_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<KeyBody>,
) -> Reply {
    let (store, actor, tenant_id) = match owner(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let Ok(bytes) = hex::decode(&body.public_key) else {
        return bad("public_key");
    };
    let Ok(key): Result<[u8; 32], _> = bytes.try_into() else {
        return bad("public_key");
    };
    let id = body.id;
    block(move || {
        let row = observed_server(&store, id, tenant_id)?;
        if server_record(&row).ok_or_else(|| bad("server"))?.revoked {
            return Err(bad("revoked"));
        }
        store
            .put(&audit_record(
                Some(tenant_id),
                actor.id,
                "server.rotate.request",
                &id.to_string(),
            ))
            .map_err(store_status)?;
        store
            .rotate_observed_server(&row, key)
            .map_err(server_change_error)?;
        let audit_recorded = store
            .put(&audit_record(
                Some(tenant_id),
                actor.id,
                "server.rotate",
                &id.to_string(),
            ))
            .is_ok();
        Ok(json!({"id": id, "rotated": true, "audit_recorded": audit_recorded}))
    })
    .await
}

pub async fn monitor_range(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<RangeBody>,
) -> Reply {
    let (store, _actor, tenant_id) = match reader(&state, &headers).await {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let after = match (body.after_value, body.after_row) {
        (None, None) => None,
        (Some(value), Some(row)) => Some((value, row)),
        _ => return bad("cursor"),
    };
    let minimum = body.minimum;
    let maximum = body.maximum;
    let limit = body.limit;
    block(move || {
        let page = store
            .integer_page(
                CLASS_MONITOR,
                "at",
                minimum,
                maximum,
                limit,
                after,
                Some(Some(tenant_id)),
            )
            .map_err(store_status)?;
        let rows: Vec<Value> = page
            .records
            .iter()
            .map(|row| {
                json!({
                    "id": row.id,
                    "server": row.body["server"],
                    "metric": row.body["metric"],
                    "value": row.body["value"],
                    "at": row.body["at"],
                })
            })
            .collect();
        Ok(json!({
            "rows": rows,
            "more": page.more,
            "after_value": page.after.map(|item| item.0),
            "after_row": page.after.map(|item| item.1),
            "filtered_after_index": true,
        }))
    })
    .await
}

pub async fn project_class(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PageBody>,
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
    let class = match body.class.as_str() {
        "servers" => CLASS_SERVER,
        "monitoring" => CLASS_MONITOR,
        "audit" => CLASS_AUDIT,
        _ => return bad("class"),
    };
    let after = body.after;
    let limit = body.limit;
    block(move || {
        let page = store
            .project_page(class, after, limit)
            .map_err(store_status)?;
        let rows: Vec<Value> = page
            .records
            .iter()
            .map(|row| json!({"id": row.id, "tenant": row.tenant_id}))
            .collect();
        Ok(json!({
            "rows": rows,
            "next_after": page.next_after,
            "tenant_filter": false,
        }))
    })
    .await
}

async fn owner(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Directory, Principal, Uuid), Reply> {
    if state.panel != Panel::Operations {
        return Err(forbidden("panel.boundary"));
    }
    let Some(store) = state.store.clone() else {
        return Err(unavailable());
    };
    let actor = load_actor(&store, headers).await?;
    let Some(tenant_id) = actor.tenant_id else {
        return Err(forbidden("panel.boundary"));
    };
    authorize(&actor, Panel::Operations, tenant_id, true).map_err(authz)?;
    Ok((store, actor, tenant_id))
}

async fn reader(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Directory, Principal, Uuid), Reply> {
    if state.panel != Panel::Operations {
        return Err(forbidden("panel.boundary"));
    }
    let Some(store) = state.store.clone() else {
        return Err(unavailable());
    };
    let actor = load_actor(&store, headers).await?;
    let Some(tenant_id) = actor.tenant_id else {
        return Err(forbidden("panel.boundary"));
    };
    authorize(&actor, Panel::Operations, tenant_id, false).map_err(authz)?;
    Ok((store, actor, tenant_id))
}

async fn any_actor(state: &AppState, headers: &HeaderMap) -> Result<(Directory, Principal), Reply> {
    let Some(store) = state.store.clone() else {
        return Err(unavailable());
    };
    let actor = load_actor(&store, headers).await?;
    Ok((store, actor))
}

fn issue_user(
    store: &Directory,
    tenant_id: Uuid,
    actor: Uuid,
    role_name: &str,
    name: &str,
) -> Result<Value, Reply> {
    let principal_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let secret = random_secret();
    let expires = now().saturating_add(SESSION_SECS);
    store
        .put_many(&[
            Record::new(
                CLASS_PRINCIPAL,
                principal_id,
                Some(tenant_id),
                json!({"role": role_name, "name": name}),
            ),
            Record::new(
                CLASS_SESSION,
                session_id,
                Some(tenant_id),
                json!({
                    "principal": principal_id,
                    "hash": hex::encode(token_hash(&secret)),
                    "role": role_name,
                    "expires": expires,
                }),
            ),
            audit_record(
                Some(tenant_id),
                actor,
                "user.create",
                &principal_id.to_string(),
            ),
        ])
        .map_err(store_status)?;
    Ok(json!({
        "principal_id": principal_id,
        "token": format_token(session_id, &secret),
        "expires": expires,
    }))
}

fn server_change_error(error: StoreError) -> Reply {
    match error {
        StoreError::Conflict => (
            StatusCode::CONFLICT,
            Json(json!({"error": "server.changed"})),
        ),
        other => store_status(other),
    }
}

fn observed_server(store: &Directory, id: Uuid, tenant: Uuid) -> Result<Record, Reply> {
    match store.get(CLASS_SERVER, id, Some(tenant)) {
        Ok(Some(row)) => Ok(row),
        Ok(None) | Err(StoreError::Missing | StoreError::Denied) => {
            Err(store_status(StoreError::Missing))
        }
        Err(error) => Err(store_status(error)),
    }
}

fn load_server(store: &Directory, id: Uuid, tenant: Uuid) -> Result<ServerRecord, Reply> {
    let Some(row) = store
        .get(CLASS_SERVER, id, Some(tenant))
        .map_err(store_status)?
    else {
        return Err((StatusCode::NOT_FOUND, Json(json!({"error": "missing"}))));
    };
    server_record(&row).ok_or_else(|| bad("server"))
}

fn server_record(row: &Record) -> Option<ServerRecord> {
    let tenant_id = row.tenant_id?;
    let name = row.body.get("name")?.as_str()?.to_string();
    let capabilities = row
        .body
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let revoked = row
        .body
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut key = [0u8; 32];
    if let Some(text) = row.body.get("public_key").and_then(Value::as_str) {
        if !text.is_empty() {
            let bytes = hex::decode(text).ok()?;
            if bytes.len() != 32 {
                return None;
            }
            key.copy_from_slice(&bytes);
        }
    }
    Some(ServerRecord {
        id: row.id,
        tenant_id,
        name,
        connector_public_key: key,
        capabilities,
        revoked,
    })
}

fn open_terminals(store: &Directory, tenant: Uuid, now: u64) -> Result<usize, StoreError> {
    let rows = store.list(tenant, CLASS_JOB)?;
    Ok(rows.iter().filter(|row| row_alive(row, now)).count())
}

fn row_alive(row: &Record, now: u64) -> bool {
    if row.body["kind"] != "terminal" || row.body["state"] != "open" {
        return false;
    }
    let opened = row.body["opened"].as_u64().unwrap_or(0);
    let seen = row.body["seen"].as_u64().unwrap_or(opened);
    terminal_alive(
        &TerminalLease {
            server_id: row.id,
            opened_unix: opened,
            last_input_unix: seen,
        },
        now,
    )
}

fn job_row(
    id: Uuid,
    tenant: Uuid,
    server: Uuid,
    kind: &str,
    state: &str,
    actor: Uuid,
    attempt: i64,
    opened: u64,
    seen: u64,
) -> Record {
    Record::new(
        CLASS_JOB,
        id,
        Some(tenant),
        json!({
            "server": server,
            "kind": kind,
            "state": state,
            "actor": actor,
            "attempt": attempt,
            "opened": opened,
            "seen": seen,
        }),
    )
}

fn place(root: &Path, rel: &str, create: bool) -> Result<PathBuf, ()> {
    if rel.is_empty()
        || rel.contains('\0')
        || rel.starts_with('/')
        || rel.split('/').any(|part| part.is_empty() || part == "..")
    {
        return Err(());
    }
    fs::create_dir_all(root).map_err(|_| ())?;
    let full = root.join(rel);
    let parent = full.parent().ok_or(())?;
    if create {
        fs::create_dir_all(parent).map_err(|_| ())?;
    }
    let root = root.canonicalize().map_err(|_| ())?;
    let parent = parent.canonicalize().map_err(|_| ())?;
    if parent.starts_with(&root) {
        Ok(full)
    } else {
        Err(())
    }
}

fn parse_class(name: &str) -> Option<ModuleClass> {
    match name {
        "Administrative" => Some(ModuleClass::Administrative),
        "UserLevel" => Some(ModuleClass::UserLevel),
        "UserNative" => Some(ModuleClass::UserNative),
        _ => None,
    }
}

fn module_tenant(actor: &Principal, class: ModuleClass) -> Result<Option<Uuid>, Reply> {
    match class {
        ModuleClass::Administrative => {
            if actor.role != Role::PlatformAdmin {
                return Err(forbidden("module.admin"));
            }
            Ok(None)
        }
        ModuleClass::UserLevel | ModuleClass::UserNative => {
            let Some(tenant) = actor.tenant_id else {
                return Err(forbidden("tenant.boundary"));
            };
            if actor.role != Role::TenantOwner {
                return Err(forbidden("tenant.boundary"));
            }
            Ok(Some(tenant))
        }
    }
}

fn module_from(row: &Record) -> Option<ModuleRecord> {
    Some(ModuleRecord {
        id: row.id,
        tenant_id: row.tenant_id,
        class: parse_class(row.body.get("class")?.as_str()?)?,
        name: row.body.get("name")?.as_str()?.to_string(),
        version: row.body.get("version")?.as_str()?.to_string(),
        enabled: row
            .body
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn fleet_status(error: FleetError) -> Reply {
    match error {
        FleetError::Authz(inner) => authz(inner),
        FleetError::Rejected(reason) => bad(reason),
    }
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

    #[test]
    fn file_place_rejects_escape() {
        let root = std::env::temp_dir().join(format!("arcum-place-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("nested")).unwrap();
        assert!(place(&root, "nested/a.txt", true).is_ok());
        assert!(place(&root, "../outside", true).is_err());
        assert!(place(&root, "/etc/passwd", false).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
