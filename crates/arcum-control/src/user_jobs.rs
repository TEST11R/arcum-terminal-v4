//! Tenant-owner history for bounded, typed job records.
//! Reading these events does not execute jobs, revive leases, or expose payloads.

use std::{cmp::Reverse, collections::BTreeMap, sync::Arc};

use arcum_domain::{Panel, Role};
use arcum_store::{Directory, Record, StoreError, CLASS_JOB, CLASS_SERVER};
use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    api::{block, forbidden, load_actor, now, store_status, unauthorized, unavailable, Reply},
    AppState,
};

const MAX_JOBS: u16 = 32;

pub async fn history(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut response = history_inner(state, headers).await.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn history_inner(state: Arc<AppState>, headers: HeaderMap) -> Reply {
    if !headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|value| !value.is_empty())
    {
        return unauthorized();
    }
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
    let Some(tenant) = actor.tenant_id.filter(|id| !id.is_nil()) else {
        return forbidden("panel.boundary");
    };
    if actor.role != Role::TenantOwner {
        return forbidden("panel.boundary");
    }
    block(move || read_history(&store, tenant)).await
}

fn read_history(store: &Directory, tenant: Uuid) -> Result<Value, Reply> {
    let observed = now();
    if observed == 0 {
        return Err(unavailable());
    }
    // Native typed tenant match fails when the limit would be exceeded; no
    // cross-tenant scan and no silent partial success on an overfull tenant.
    let rows = store
        .list_capped(tenant, CLASS_JOB, MAX_JOBS)
        .map_err(store_status)?;
    let mut servers = BTreeMap::new();
    let mut jobs = Vec::new();
    for row in &rows {
        let Some(mut job) = project_job(row, tenant, observed) else {
            continue;
        };
        if let Some(id) = job.server_id {
            let valid = if let Some(valid) = servers.get(&id) {
                *valid
            } else {
                let valid = match store.get(CLASS_SERVER, id, Some(tenant)) {
                    Ok(record) => server_owned(record.as_ref(), tenant, id),
                    Err(StoreError::Denied | StoreError::Missing) => false,
                    Err(error) => return Err(store_status(error)),
                };
                servers.insert(id, valid);
                valid
            };
            if !valid {
                job.server_id = None;
            }
        }
        jobs.push(job);
    }
    jobs.sort_by_key(|job| (Reverse(job.updated_at.or(job.opened_at)), job.id));
    Ok(json!({"jobs": jobs}))
}

fn server_owned(record: Option<&Record>, tenant: Uuid, id: Uuid) -> bool {
    record.is_some_and(|row| {
        !row.tombstone && row.class == CLASS_SERVER && row.id == id && row.tenant_id == Some(tenant)
    })
}

#[derive(Debug, Serialize)]
struct JobView {
    id: Uuid,
    server_id: Option<Uuid>,
    kind: &'static str,
    state: &'static str,
    opened_at: Option<u64>,
    updated_at: Option<u64>,
}

fn project_job(row: &Record, tenant: Uuid, observed: u64) -> Option<JobView> {
    if row.tombstone
        || row.class != CLASS_JOB
        || row.id.is_nil()
        || row.tenant_id != Some(tenant)
        || tenant.is_nil()
    {
        return None;
    }
    let (kind, state) = match (
        row.body.get("kind")?.as_str()?,
        row.body.get("state")?.as_str()?,
    ) {
        ("terminal", "open") => ("terminal", "open"),
        ("terminal", "closed") => ("terminal", "closed"),
        ("deploy", "queued") => ("deploy", "queued"),
        ("diagnostic", "pending") => ("diagnostic", "pending"),
        ("diagnostic", "approved") => ("diagnostic", "approved"),
        _ => return None,
    };
    let timestamp = |field: &str| {
        row.body
            .get(field)
            .and_then(Value::as_u64)
            .filter(|&time| time > 0 && time <= observed)
    };
    let opened_at = timestamp("opened");
    let updated_at =
        timestamp("seen").filter(|&seen| opened_at.is_none_or(|opened| seen >= opened));
    Some(JobView {
        id: row.id,
        server_id: row
            .body
            .get("server")
            .and_then(Value::as_str)
            .and_then(|text| Uuid::parse_str(text).ok())
            .filter(|id| !id.is_nil()),
        kind,
        state,
        opened_at,
        updated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_only_known_records_and_redacts_non_public_columns() {
        let tenant = Uuid::new_v4();
        let server = Uuid::new_v4();
        let id = Uuid::new_v4();
        let make = |tenant, kind, state| {
            Record::new(
                CLASS_JOB,
                id,
                Some(tenant),
                json!({
                    "server":server,"kind":kind,"state":state,"opened":10,"seen":11,
                    "actor":Uuid::new_v4(),"command":"private","output":"private","secret":"private",
                    "authorization":"private","args":["private"],"attempt":19,"payload":"private"
                }),
            )
        };
        assert!(project_job(&make(Uuid::new_v4(), "deploy", "queued"), tenant, 12).is_none());
        assert!(project_job(&make(tenant, "invented", "approved"), tenant, 12).is_none());
        assert!(project_job(&make(tenant, "deploy", "running"), tenant, 12).is_none());
        assert_eq!(
            json!(project_job(&make(tenant, "deploy", "queued"), tenant, 12).unwrap()),
            json!({"id":id,"server_id":server,"kind":"deploy","state":"queued","opened_at":10,"updated_at":11})
        );
        assert_eq!(
            json!(project_job(&make(tenant, "terminal", "open"), tenant, 8).unwrap()),
            json!({"id":id,"server_id":server,"kind":"terminal","state":"open","opened_at":null,"updated_at":null})
        );
    }

    #[test]
    fn server_ids_require_actual_same_tenant_records() {
        let tenant = Uuid::new_v4();
        let id = Uuid::new_v4();
        let active = Record::new(CLASS_SERVER, id, Some(tenant), json!({}));
        let other = Record::new(CLASS_SERVER, id, Some(Uuid::new_v4()), json!({}));
        let wrong_class = Record::new(CLASS_JOB, id, Some(tenant), json!({}));
        assert!(server_owned(Some(&active), tenant, id));
        assert!(!server_owned(Some(&other), tenant, id));
        assert!(!server_owned(Some(&active), tenant, Uuid::new_v4()));
        assert!(!server_owned(Some(&wrong_class), tenant, id));
        assert!(!server_owned(None, tenant, id));
    }

    #[tokio::test]
    async fn route_rejects_missing_token_and_wrong_panel_without_caching() {
        use axum::{
            body::Body,
            http::{Request, StatusCode},
            routing::get,
            Router,
        };
        use tower::ServiceExt;

        for (panel, bearer, status) in [
            (Panel::Operations, None, StatusCode::UNAUTHORIZED),
            (Panel::Operations, Some("Bearer "), StatusCode::UNAUTHORIZED),
            (
                Panel::Platform,
                Some("Bearer present"),
                StatusCode::FORBIDDEN,
            ),
            (
                Panel::Operations,
                Some("Bearer present"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let route = Router::new()
                .route("/v1/user/jobs", get(history))
                .with_state(Arc::new(AppState::bare(panel)));
            let mut req = Request::get("/v1/user/jobs");
            if let Some(token) = bearer {
                req = req.header(header::AUTHORIZATION, token);
            }
            let response = route
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
    }
}
