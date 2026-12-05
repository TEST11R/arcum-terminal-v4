//! Native Bridge read routes. Deliberately separate from the legacy router:
//! mount only behind qualified account-authentication middleware. Account
//! identity is an in-process extension, never a header or query parameter.
use arcum_domain::{
    common_authority::Issuer,
    inventory::{InventoryResource, RelationRule, ResourceRelation, ResourceType},
    ship::ShipRole,
    typed_read::ReadTool,
};
use arcum_store::{
    ship_authority::runtime_registry::{Catalog, ShipRuntimeRegistry},
    StoreError,
};
use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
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
}
impl VerifiedAccount {
    pub fn from_authenticated_account(user: Uuid, expires: u64) -> Option<Self> {
        if user.is_nil() || expires == 0 {
            None
        } else {
            Some(Self { user, expires })
        }
    }
}
pub struct BridgeCatalog {
    pub types: HashSet<ResourceType>,
    pub relations: HashSet<RelationRule>,
    pub tools: Vec<ReadTool>,
    pub issuers: Vec<Issuer>,
}
pub struct NativeBridge {
    registry: ShipRuntimeRegistry,
    catalog: BridgeCatalog,
}
impl NativeBridge {
    pub fn new(registry: ShipRuntimeRegistry, catalog: BridgeCatalog) -> Self {
        Self { registry, catalog }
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
            .route("/v4/ship", get(ship))
            .route("/v4/ship/inventory", get(inventory))
            .with_state(Arc::new(self))
    }
}
#[derive(Serialize)]
struct ShipView {
    ship: Uuid,
    role: ShipRole,
    membership_revision: u64,
    policy_revision: u64,
}
#[derive(Serialize)]
struct InventoryView {
    ship: Uuid,
    fence: u64,
    resources: Vec<InventoryResource>,
    relations: Vec<ResourceRelation>,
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
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(ShipView {
            ship: ctx.ship_id(),
            role: ctx.role(),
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
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let (resources, relations, fence) = state
            .registry
            .visible_inventory(&ctx, &state.catalog(), q.grant, n)
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(InventoryView {
            ship: ctx.ship_id(),
            fence,
            resources,
            relations,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
