//! Native key-pinned enrollment gateway, separate from browser sessions.
//! Local operator issuance is explicit; no public ticket issuance or replacement.
use crate::native_runtime::{now, read_private};
use arcum_domain::{
    enrollment::{Ceiling, Claim, Ticket, TicketState},
    execution_authority::Capability,
    format_token,
    inventory::{InventoryResource, ResourceType},
    parse_token, random_secret, same_hash,
    ship::ShipRole,
    token_hash,
};
use arcum_store::{
    mapper::{Purpose, RackRoute},
    route_registry::RouteRegistry,
    ship_authority::{
        enrollment::{IssueGrant, IssueRequest, ShipEnrollmentStore},
        runtime_registry::{Catalog, ShipRuntimeRegistry},
    },
    StoreError,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use serde::Deserialize;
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
struct Config {
    bind: SocketAddr,
    route: RackRoute,
    connection: PathBuf,
    master: Uuid,
    types: Vec<ResourceType>,
}
struct Gateway {
    registry: ShipRuntimeRegistry,
    enrollment: ShipEnrollmentStore,
    master: Uuid,
    types: HashSet<ResourceType>,
    slots: Arc<tokio::sync::Semaphore>,
}
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "native enrollment refused or uncertain",
    )
}
fn status(e: StoreError) -> StatusCode {
    match e {
        StoreError::Denied | StoreError::Missing => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
impl Gateway {
    fn open(path: &Path) -> io::Result<(Self, SocketAddr)> {
        let cfg: Config = read_private(path, 16384)?;
        let types: HashSet<_> = cfg.types.iter().cloned().collect();
        if !cfg.bind.ip().is_loopback()
            || cfg.bind.port() == 0
            || cfg.master.is_nil()
            || cfg.route.scope.purpose != Purpose::TenantAuthority
            || types.len() != cfg.types.len()
            || types.is_empty()
            || types.len() > 128
        {
            return Err(bad());
        }
        let routes = RouteRegistry::validate(vec![cfg.route]).map_err(|_| bad())?;
        let registry = ShipRuntimeRegistry::open(&routes, cfg.route.scope, &cfg.connection)
            .map_err(|_| bad())?;
        let enrollment = ShipEnrollmentStore::open(&routes, cfg.route.scope, &cfg.connection)
            .map_err(|_| bad())?;
        Ok((
            Self {
                registry,
                enrollment,
                master: cfg.master,
                types,
                slots: Arc::new(tokio::sync::Semaphore::new(2)),
            },
            cfg.bind,
        ))
    }
    fn resource(
        &self,
        id: Uuid,
    ) -> Result<(arcum_domain::ship::ShipContext, InventoryResource, u64), StoreError> {
        let ctx = self.registry.select_member(self.master)?;
        if ctx.role() != ShipRole::Master {
            return Err(StoreError::Denied);
        }
        let relations = HashSet::new();
        let catalog = Catalog {
            types: &self.types,
            relations: &relations,
            tools: &[],
            issuers: &[],
        };
        let (rows, fence) = self.registry.inventory_snapshot(&ctx, &catalog)?;
        let r = rows
            .into_iter()
            .find(|r| r.active && r.record.id == id && r.record.resource_type.id == "server")
            .ok_or(StoreError::Denied)?;
        Ok((ctx, r.record, fence))
    }
    fn ticket(&self, token: &str, key: [u8; 32]) -> Result<(Ticket, [u8; 32]), StoreError> {
        let (id, secret) = parse_token(token).ok_or(StoreError::Denied)?;
        if id.is_nil() || key == [0; 32] {
            return Err(StoreError::Denied);
        }
        let ctx = self.registry.select_member(self.master)?;
        let t = self
            .enrollment
            .inspect_ticket(&ctx, id)?
            .ok_or(StoreError::Denied)?;
        if !same_hash(&t.token_hash, &token_hash(&secret))
            || t.device_public_key != key
            || t.state == TicketState::Revoked
            || t.policy_revision != ctx.policy_revision()
        {
            return Err(StoreError::Denied);
        }
        let n = now().ok_or(StoreError::Denied)?;
        if n >= t.expires {
            return Err(StoreError::Denied);
        }
        Ok((t, secret))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    token: String,
    public_key: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    token: String,
    public_key: [u8; 32],
    request: Uuid,
    generation_id: Uuid,
    connector: Uuid,
    signature: Vec<u8>,
}
async fn lookup(
    State(s): State<Arc<Gateway>>,
    Json(q): Json<Lookup>,
) -> Result<impl IntoResponse, StatusCode> {
    let slot = s
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let t = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let (t, _) = s.ticket(&q.token, q.public_key)?;
        let (_, r, _) = s.resource(t.resource)?;
        if r.revision != t.resource_revision {
            return Err(StoreError::Denied);
        }
        Ok::<_, StoreError>(t)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(status)?;
    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(t)))
}
async fn claim(
    State(s): State<Arc<Gateway>>,
    Json(q): Json<Proof>,
) -> Result<impl IntoResponse, StatusCode> {
    let slot = s
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let (t, secret) = s.ticket(&q.token, q.public_key)?;
        let (_, resource, fence) = s.resource(t.resource)?;
        let request = Claim {
            request: q.request,
            generation_id: q.generation_id,
            connector: q.connector,
            public_key: q.public_key,
            ceiling: t.ceiling,
        };
        let signature = q
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Denied)?;
        s.enrollment.claim(
            fence,
            &resource,
            true,
            t.id,
            &secret,
            &request,
            &signature,
            now().ok_or(StoreError::Denied)?,
        )
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(status)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(result),
    ))
}
pub async fn serve(path: &Path) -> io::Result<()> {
    let (gateway, bind) = Gateway::open(path)?;
    let app = Router::new()
        .route("/v4/enrollment/ticket", post(lookup))
        .route("/v4/enrollment/claim", post(claim))
        .layer(DefaultBodyLimit::max(8192))
        .with_state(Arc::new(gateway));
    axum::serve(tokio::net::TcpListener::bind(bind).await?, app).await
}
/// Local custody operation. Explicit operator approval of an exact resource
/// and device key; full server ceiling; replacement requires exact active generation.
pub fn issue(path: &Path, id: Uuid, key: [u8; 32], replace: Option<u64>) -> io::Result<String> {
    let (g, _) = Gateway::open(path)?;
    let (ctx, r, fence) = g.resource(id).map_err(|_| bad())?;
    let (current, gf) = g
        .enrollment
        .current_generation(&ctx, id)
        .map_err(|_| bad())?;
    if current.as_ref().map(|g| g.generation) != replace || gf != fence || key == [0; 32] {
        return Err(bad());
    }
    let n = now().ok_or_else(bad)?;
    let secret = random_secret();
    let ticket = Uuid::new_v4();
    let ceiling = Ceiling {
        read_only: false,
        capabilities: vec![
            Capability::InventoryRead,
            Capability::FilesRead,
            Capability::FilesWrite,
            Capability::TerminalOpen,
            Capability::ServicesManage,
            Capability::PackagesManage,
            Capability::ContainersManage,
            Capability::ScriptsRun,
            Capability::DeployRun,
        ],
    };
    let grant = IssueGrant {
        id: Uuid::new_v4(),
        ship: ctx.ship_id(),
        membership: ctx.membership_id(),
        membership_revision: ctx.membership_revision(),
        resource: id,
        resource_revision: r.revision,
        policy_revision: ctx.policy_revision(),
        ceiling: ceiling.clone(),
        expires: n + 600,
        revision: 1,
        active: true,
    };
    let t = g
        .enrollment
        .issue(
            &ctx,
            fence,
            &grant,
            &r,
            true,
            IssueRequest {
                ticket,
                token_hash: token_hash(&secret),
                device_public_key: key,
                expires: n + 600,
                ceiling,
            },
            n,
        )
        .map_err(|_| bad())?;
    if t.expected_generation != replace {
        return Err(bad());
    }
    Ok(format_token(ticket, &secret))
}
/// Local operator inspection/registration, scoped to exact first-party lab host metadata.
pub fn register_server(path: &Path, name: &str) -> Result<Uuid, Box<dyn std::error::Error>> {
    use arcum_store::ship_authority::runtime_registry::{Origin, RegistryGrant, Resource};
    let (g, _) = Gateway::open(path)?;
    let ctx = g
        .registry
        .select_member(g.master)
        .map_err(|e| format!("select Master: {e}"))?;
    if ctx.role() != ShipRole::Master {
        return Err(bad().into());
    }
    let relations = HashSet::new();
    let catalog = Catalog {
        types: &g.types,
        relations: &relations,
        tools: &[],
        issuers: &[],
    };
    let (rows, fence) = g
        .registry
        .inventory_snapshot(&ctx, &catalog)
        .map_err(|e| format!("inventory: {e}"))?;
    let mut matches = rows
        .iter()
        .filter(|r| r.active && r.record.resource_type.id == "server" && r.record.name == name);
    if let Some(r) = matches.next() {
        if matches.next().is_some() {
            return Err(bad().into());
        }
        return Ok(r.record.id);
    }
    let resource = Uuid::new_v4();
    let n = now().ok_or_else(bad)?;
    let grant = RegistryGrant {
        id: Uuid::new_v4(),
        ship: ctx.ship_id(),
        membership: ctx.membership_id(),
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        resource: Some(resource),
        revision: 1,
        expires: n + 60,
        active: true,
    };
    let r = g
        .registry
        .put_resource(
            &ctx,
            fence,
            &grant,
            &catalog,
            Uuid::new_v4(),
            Resource {
                record: InventoryResource {
                    id: resource,
                    ship_id: ctx.ship_id(),
                    resource_type: ResourceType {
                        id: "server".into(),
                        version: 1,
                    },
                    name: name.into(),
                    revision: 1,
                },
                origin: Origin::BroughtIn,
                active: true,
            },
            None,
            n,
        )
        .map_err(|e| format!("register: {e}"))?;
    Ok(r.record.id)
}
