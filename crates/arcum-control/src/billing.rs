//! Read-only tenant invoice projection. Native amount and due have no unit metadata.
use std::sync::Arc;

use arcum_domain::{Panel, Role};
use arcum_store::{Record, CLASS_INVOICE};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{block, forbidden, load_actor, store_status, unauthorized, unavailable, Reply};
use crate::AppState;

const MAX_INVOICES: u16 = 64;

pub(crate) async fn list(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut response = list_inner(state, headers).await.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn list_inner(state: Arc<AppState>, headers: HeaderMap) -> Reply {
    if !headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| !token.is_empty())
    {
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
    let Some(tenant) = actor
        .tenant_id
        .filter(|tenant| !tenant.is_nil() && actor.role == Role::TenantOwner)
    else {
        return forbidden("panel.boundary");
    };
    let store = store.clone();
    block(move || {
        let rows = store
            .list_capped(tenant, CLASS_INVOICE, MAX_INVOICES)
            .map_err(store_status)?;
        let invoices: Vec<Value> = rows
            .iter()
            .map(|row| project_invoice(row, tenant).ok_or_else(unavailable))
            .collect::<Result<_, _>>()?;
        Ok(json!({"invoices": invoices, "truncated": false}))
    })
    .await
}

fn project_invoice(row: &Record, tenant: Uuid) -> Option<Value> {
    if row.tombstone
        || row.class != CLASS_INVOICE
        || tenant.is_nil()
        || row.tenant_id != Some(tenant)
    {
        return None;
    }
    let amount = row.body.get("amount")?.as_i64()?;
    if amount < 1 {
        return None;
    }
    let due = row.body.get("due")?.as_i64()?;
    let status = row.body.get("status")?.as_str()?;
    if !matches!(status, "open" | "void") {
        return None;
    }
    Some(
        json!({"invoice_id": row.id, "amount": amount.to_string(), "due": due.to_string(), "status": status}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn exact_whitelist_rejects_other_tenant_tombstone_and_unsupported_status() {
        let tenant = Uuid::new_v4();
        let id = Uuid::new_v4();
        let mut row = Record::new(
            CLASS_INVOICE,
            id,
            Some(tenant),
            json!({"amount": i64::MAX, "due": i64::MIN, "status": "open", "subscription": "private-reference", "provider": "not-exposed"}),
        );
        assert_eq!(
            project_invoice(&row, tenant),
            Some(
                json!({"invoice_id": id, "amount": i64::MAX.to_string(), "due": i64::MIN.to_string(), "status": "open"})
            )
        );
        assert!(project_invoice(&row, Uuid::new_v4()).is_none());
        assert!(project_invoice(&row, Uuid::nil()).is_none());
        row.tombstone = true;
        assert!(project_invoice(&row, tenant).is_none());
        row.tombstone = false;
        row.body["status"] = json!("void");
        assert!(project_invoice(&row, tenant).is_some());
        row.body["status"] = json!("paid");
        assert!(project_invoice(&row, tenant).is_none());
    }

    #[tokio::test]
    async fn authentication_panel_and_missing_store_denials_are_not_cacheable() {
        for (panel, bearer, expected) in [
            (Panel::Operations, false, StatusCode::UNAUTHORIZED),
            (Panel::Platform, true, StatusCode::FORBIDDEN),
            (Panel::Operations, true, StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let mut headers = HeaderMap::new();
            if bearer {
                headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_static("Bearer non-session"),
                );
            }
            let result = list(State(Arc::new(AppState::bare(panel))), headers).await;
            assert_eq!(result.status(), expected);
            assert_eq!(result.headers()[header::CACHE_CONTROL], "no-store");
        }
    }
}
