//! Tenant-owner projection of recorded monitoring facts, not network reachability.
//! Legacy monitoring rows have no attested producer identity; never treat one as a lease.

use std::{collections::BTreeMap, sync::Arc};

use arcum_domain::{Panel, Role};
use arcum_store::{Directory, Record, StoreError, CLASS_MONITOR, CLASS_SERVER};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use serde::{de, Deserialize, Deserializer};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    api::{bad, block, forbidden, load_actor, now, store_status, unauthorized, unavailable, Reply},
    work::{issue_connector, revoke_server, CapabilityBody, IdBody},
    AppState,
};

const INVENTORY: &str = "inventory.read";
const PACKAGES: &str = "packages.manage";
const SERVICES: &str = "services.manage";
const WINDOW_SECONDS: u64 = 15 * 60;
const RECENT_SECONDS: u64 = 120;
const PAGE_SIZE: u8 = 8;
const MAX_PAGES: usize = 4;

pub async fn health(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    no_store(health_inner(state, headers, &id).await)
}

async fn health_inner(state: Arc<AppState>, headers: HeaderMap, id: &str) -> Reply {
    if !has_bearer(&headers) {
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
    let Ok(id) = Uuid::parse_str(id) else {
        return bad("server");
    };
    if id.is_nil() {
        return bad("server");
    }
    block(move || project_health(&store, tenant, id)).await
}

fn project_health(store: &Directory, tenant: Uuid, id: Uuid) -> Result<Value, Reply> {
    let before = require_active_inventory_server(store, tenant, id)?;
    let current = now();
    if current == 0 {
        return Err(unavailable());
    }
    let oldest = current.saturating_sub(WINDOW_SECONDS);
    let minimum = i64::try_from(oldest).map_err(|_| unavailable())?;
    let maximum = i64::try_from(current).map_err(|_| unavailable())?;
    let mut samples = Samples::default();
    let mut after = None;
    for _ in 0..MAX_PAGES {
        let page = store
            .integer_page(
                CLASS_MONITOR,
                "at",
                minimum,
                maximum,
                PAGE_SIZE,
                after,
                Some(Some(tenant)),
            )
            .map_err(store_status)?;
        for row in &page.records {
            samples.observe(row, tenant, id, oldest, current);
        }
        if !page.more {
            let after = require_active_inventory_server(store, tenant, id)?;
            return Ok(samples.render(id, current, before.intersection(after)));
        }
        let Some(next) = page.after else {
            return Err(unavailable());
        };
        if after.is_some_and(|previous| next <= previous) {
            return Err(unavailable());
        }
        after = Some(next);
    }
    // A capped scan may not have reached this server’s latest records.
    Ok(Samples::default().render(id, current, FactAccess::default()))
}

fn require_active_inventory_server(
    store: &Directory,
    tenant: Uuid,
    id: Uuid,
) -> Result<FactAccess, Reply> {
    let server = match store.get(CLASS_SERVER, id, Some(tenant)) {
        Ok(Some(row)) if row.tenant_id == Some(tenant) => row,
        Ok(_) | Err(StoreError::Denied | StoreError::Missing) => {
            return Err(store_status(StoreError::Missing));
        }
        Err(error) => return Err(store_status(error)),
    };
    fact_access(&server).ok_or_else(|| forbidden("server.inventory"))
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct FactAccess {
    packages: bool,
    services: bool,
}

impl FactAccess {
    fn intersection(self, other: Self) -> Self {
        Self {
            packages: self.packages && other.packages,
            services: self.services && other.services,
        }
    }

    fn permits(self, metric: &str) -> bool {
        match metric {
            "packages" => self.packages,
            "services" => self.services,
            "uptime" | "mem_available" => true,
            _ => false,
        }
    }
}

fn fact_access(server: &Record) -> Option<FactAccess> {
    if server.body.get("revoked").and_then(Value::as_bool) != Some(false) {
        return None;
    }
    let caps = server.body.get("capabilities").and_then(Value::as_array)?;
    let includes = |name: &str| caps.iter().any(|cap| cap.as_str() == Some(name));
    if !caps.iter().all(Value::is_string) || !includes(INVENTORY) {
        return None;
    }
    Some(FactAccess {
        packages: includes(PACKAGES),
        services: includes(SERVICES),
    })
}

#[derive(Default)]
struct Samples {
    last_seen: Option<u64>,
    metrics: BTreeMap<&'static str, (u64, i64)>,
}

impl Samples {
    fn observe(&mut self, row: &Record, tenant: Uuid, id: Uuid, oldest: u64, current: u64) {
        if row.class != CLASS_MONITOR || row.tenant_id != Some(tenant) {
            return;
        }
        let body = &row.body;
        if body
            .get("server")
            .and_then(Value::as_str)
            .and_then(|text| Uuid::parse_str(text).ok())
            != Some(id)
        {
            return;
        }
        let Some(at) = body.get("at").and_then(Value::as_u64) else {
            return;
        };
        if at == 0 || at < oldest || at > current {
            return;
        }
        let Some(value) = body.get("value").and_then(Value::as_i64) else {
            return;
        };
        let metric = match body.get("metric").and_then(Value::as_str) {
            Some("heartbeat") if value == 1 => {
                self.last_seen = Some(self.last_seen.map_or(at, |previous| previous.max(at)));
                return;
            }
            Some("uptime") if value >= 0 => "uptime",
            Some("mem_available") if value >= 0 => "mem_available",
            // Integer counts: dpkg packages and installed *.service unit files.
            // Rows lack attested producer identity; these are recorded values.
            Some("packages") if value >= 0 => "packages",
            Some("services") if value >= 0 => "services",
            _ => return,
        };
        let newest = self.metrics.entry(metric).or_insert((at, value));
        if at >= newest.0 {
            *newest = (at, value);
        }
    }

    fn render(self, id: Uuid, current: u64, access: FactAccess) -> Value {
        let status = match self.last_seen {
            Some(at) if current.saturating_sub(at) <= RECENT_SECONDS => "recent",
            Some(_) => "stale",
            None => "unknown",
        };
        let metrics = self
            .metrics
            .into_iter()
            .filter(|(name, _)| access.permits(name))
            .map(|(name, (at, value))| (name.to_string(), json!({"value": value, "at": at})))
            .collect::<serde_json::Map<String, Value>>();
        json!({"id": id, "status": status, "last_seen": self.last_seen, "metrics": metrics})
    }
}

/// Issues a ticket for a NEW connector. It does not attach to an existing server.
/// The router must attach DefaultBodyLimit::max(1024) to this method.
pub async fn enroll(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<Value>, JsonRejection>,
) -> Response {
    if !has_bearer(&headers) {
        return no_store(unauthorized());
    }
    if state.0.panel != Panel::Operations {
        return no_store(forbidden("panel.boundary"));
    }
    match body {
        Ok(Json(body)) if is_empty_body(&body) => {
            let fixed: CapabilityBody =
                serde_json::from_value(json!({"capabilities": [INVENTORY]}))
                    .expect("static inventory capability request");
            // Existing handler checks the real owner's bearer session, scopes the
            // enrollment to that tenant, and persists its issue audit.
            no_store(issue_connector(state, headers, Json(fixed)).await)
        }
        Ok(_) => no_store(bad("enrollment.body")),
        Err(rejection) => no_store(rejection.status()),
    }
}

/// Private candidate for the browser route. Do not register publicly until
/// the conditional server mutation and native isolation suite are verified.
pub async fn revoke(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<RevocationBody>, JsonRejection>,
) -> Response {
    if !has_bearer(&headers) {
        return no_store(unauthorized());
    }
    if state.0.panel != Panel::Operations {
        return no_store(forbidden("panel.boundary"));
    }
    let id = match body {
        Ok(Json(body)) => body.id,
        Err(error) => return no_store(error.status()),
    };
    // Existing policy verifies tenant-owner bearer, resolves id under tenant
    // scope and persists server.revoke audit. Our input adds no extra authority.
    let fixed: IdBody = serde_json::from_value(json!({"id": id})).expect("validated UUID");
    no_store(revoke_server(state, headers, Json(fixed)).await)
}

#[derive(Debug)]
pub struct RevocationBody {
    id: Uuid,
}

impl<'de> Deserialize<'de> for RevocationBody {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            id: Uuid,
        }

        struct ObjectOnly;
        impl<'de> de::Visitor<'de> for ObjectOnly {
            type Value = RevocationBody;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object with exactly one non-nil server UUID field named id")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let fields = Fields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                if fields.id.is_nil() {
                    return Err(de::Error::custom("server id cannot be nil"));
                }
                Ok(RevocationBody { id: fields.id })
            }
        }

        input.deserialize_map(ObjectOnly)
    }
}

fn is_empty_body(body: &Value) -> bool {
    body.as_object().is_some_and(serde_json::Map::is_empty)
}

fn has_bearer(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|value| !value.is_empty())
}

fn no_store(reply: impl IntoResponse) -> Response {
    let mut response = reply.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_never_infers_reachability_and_uses_only_scoped_facts() {
        let tenant = Uuid::new_v4();
        let id = Uuid::new_v4();
        let t = 1_000;
        let mut samples = Samples::default();
        let row = |tenant, server, name, value, at| {
            Record::new(
                CLASS_MONITOR,
                Uuid::new_v4(),
                Some(tenant),
                json!({"server": server, "metric": name, "value": value, "at": at}),
            )
        };
        for item in [
            row(Uuid::new_v4(), id, "heartbeat", 1, t),
            row(tenant, Uuid::new_v4(), "heartbeat", 1, t),
            row(tenant, id, "heartbeat", 1, t + 1),
            row(tenant, id, "heartbeat", 2, t),
            row(tenant, id, "read.private", 12, t),
            row(tenant, id, "uptime", -1, t),
            row(tenant, id, "uptime", 13, t - 1),
            row(tenant, id, "uptime", 99, t - 2),
        ] {
            samples.observe(&item, tenant, id, 100, t);
        }
        assert_eq!(
            samples.render(id, t, FactAccess::default()),
            json!({
                "id": id, "status": "unknown", "last_seen": null, "metrics": {"uptime": {"value": 13, "at": 999}}
            })
        );
        for (at, expected) in [
            (t - RECENT_SECONDS, "recent"),
            (t - RECENT_SECONDS - 1, "stale"),
        ] {
            let mut samples = Samples::default();
            samples.observe(&row(tenant, id, "heartbeat", 1, at), tenant, id, 100, t);
            assert_eq!(
                samples.render(id, t, FactAccess::default())["status"],
                expected
            );
        }
    }

    #[test]
    fn enrollment_body_cannot_assign_privileges_or_attach_an_existing_server() {
        assert!(is_empty_body(&json!({})));
        for body in [
            json!([]),
            json!(null),
            json!({"server_id": Uuid::new_v4()}),
            json!({"capabilities": [INVENTORY]}),
            json!({"tenant_id": Uuid::new_v4()}),
        ] {
            assert!(!is_empty_body(&body));
        }
    }

    #[tokio::test]
    async fn enrollment_router_rejects_anonymous_unknown_and_oversized_bodies() {
        use axum::{
            body::Body,
            extract::DefaultBodyLimit,
            http::{Request, StatusCode},
            routing::post,
            Router,
        };
        use tower::ServiceExt;
        let router = Router::new()
            .route(
                "/v1/user/enrollment",
                post(enroll).layer(DefaultBodyLimit::max(1024)),
            )
            .with_state(Arc::new(AppState::bare(Panel::Operations)));
        let oversized = " ".repeat(1024);
        for (token, body, status) in [
            (None, "{}".to_string(), StatusCode::UNAUTHORIZED),
            (
                Some("Bearer syntactically-present"),
                r#"{"server_id":"no"}"#.to_string(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some("Bearer syntactically-present"),
                format!("{oversized}{{}}"),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let mut request =
                Request::post("/v1/user/enrollment").header("Content-Type", "application/json");
            if let Some(token) = token {
                request = request.header("Authorization", token);
            }
            let reply = router
                .clone()
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        }
    }

    #[test]
    fn counts_require_current_capability_and_are_bounded_and_timestamped() {
        let tenant = Uuid::new_v4();
        let id = Uuid::new_v4();
        let now = 5_000;
        let oldest = now - WINDOW_SECONDS;
        let values = |access| {
            let mut samples = Samples::default();
            for (name, value, at) in [
                ("packages", 11, oldest),
                ("packages", 99, oldest - 1),
                ("packages", -1, now),
                ("packages", 88, now + 1),
                ("services", 5, now - 2),
                ("services", 7, now - 1),
                ("services", 77, now + 1),
            ] {
                let row = Record::new(
                    CLASS_MONITOR,
                    Uuid::new_v4(),
                    Some(tenant),
                    json!({"server":id, "metric": name, "value": value, "at": at}),
                );
                samples.observe(&row, tenant, id, oldest, now);
            }
            samples.render(id, now, access)["metrics"].clone()
        };
        let permitted = |caps| {
            fact_access(&Record::new(
                CLASS_SERVER,
                id,
                Some(tenant),
                json!({"revoked":false, "capabilities":caps}),
            ))
            .unwrap()
        };
        let before = permitted(vec![INVENTORY, PACKAGES, SERVICES]);
        let after = permitted(vec![INVENTORY, SERVICES]);
        assert_eq!(
            values(before),
            json!({
                "packages":{"value":11, "at":4100},
                "services":{"value":7, "at":4999}
            })
        );
        assert_eq!(
            values(before.intersection(after)),
            json!({"services":{"value":7, "at":4999}})
        );
        assert_eq!(values(permitted(vec![INVENTORY])), json!({}));
    }

    #[test]
    fn revocation_body_rejects_extra_duplicate_and_missing_id() {
        let id = Uuid::new_v4();
        let positive = serde_json::from_value::<RevocationBody>(json!({"id":id})).unwrap();
        assert_eq!(positive.id, id);
        for body in [
            json!({}),
            json!([id]),
            json!({"id":Uuid::nil()}),
            json!({"id":id,"tenant_id":Uuid::new_v4()}),
            json!({"id":id,"revoked":true}),
        ] {
            assert!(serde_json::from_value::<RevocationBody>(body).is_err());
        }
        assert!(
            serde_json::from_str::<RevocationBody>(&format!(r#"{{"id":"{id}","id":"{id}"}}"#))
                .is_err()
        );
    }

    #[tokio::test]
    async fn revocation_router_rejects_bad_scope_and_shape_before_store_mutation() {
        use axum::{
            body::Body,
            extract::DefaultBodyLimit,
            http::{Request, StatusCode},
            routing::post,
            Router,
        };
        use tower::ServiceExt;
        let path = "/v1/user/servers/revoke";
        let make = |panel| {
            Router::new()
                .route(path, post(revoke).layer(DefaultBodyLimit::max(1024)))
                .with_state(Arc::new(AppState::bare(panel)))
        };
        let id = Uuid::new_v4();
        let valid = json!({"id":id}).to_string();
        for (panel, has_token, body, code) in [
            (
                Panel::Operations,
                false,
                valid.clone(),
                StatusCode::UNAUTHORIZED,
            ),
            (Panel::Platform, true, valid.clone(), StatusCode::FORBIDDEN),
            (
                Panel::Operations,
                true,
                json!({"id":id,"revoked":false}).to_string(),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                Panel::Operations,
                true,
                format!("{}{valid}", " ".repeat(1024)),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let mut request = Request::post(path).header("Content-Type", "application/json");
            if has_token {
                request = request.header("Authorization", "Bearer present");
            }
            let reply = make(panel)
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(reply.status(), code);
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        }
    }

    #[test]
    fn active_inventory_check_denies_missing_or_revoked_capabilities() {
        let id = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        let server = |body| Record::new(CLASS_SERVER, id, Some(tenant), body);
        assert!(fact_access(&server(
            json!({"revoked":false, "capabilities":[INVENTORY]})
        ))
        .is_some());
        for body in [
            json!({"capabilities":[INVENTORY]}),
            json!({"revoked":true,"capabilities":[INVENTORY]}),
            json!({"revoked":false,"capabilities":["terminal.open"]}),
            json!({"revoked":false,"capabilities":[INVENTORY, null]}),
        ] {
            assert!(fact_access(&server(body)).is_none());
        }
    }
}
