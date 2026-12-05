//! Volatile device-signed observation feed. No command dispatch or privileges.
use crate::native_runtime::now;
use arcum_domain::{
    inventory::{InventoryResource, ResourceType},
    server::Observation,
    ship::ShipRole,
};
use arcum_store::{
    ship_authority::{
        enrollment::ShipEnrollmentStore,
        runtime_registry::{Catalog, ShipRuntimeRegistry},
    },
    StoreError,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
    Json, Router,
};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

#[derive(Clone, Serialize)]
pub struct Sample {
    pub observed_at: u64,
    pub generation: u64,
    pub kernel: String,
    pub architecture: String,
    pub metrics: arcum_domain::server::ServerMetrics,
    pub cpu_percent: Option<f64>,
}
pub struct Hub {
    registry: ShipRuntimeRegistry,
    enrollment: ShipEnrollmentStore,
    master: Uuid,
    types: HashSet<ResourceType>,
    rows: Mutex<HashMap<Uuid, (Observation, Option<f64>)>>,
    slot: Arc<tokio::sync::Semaphore>,
}
impl Hub {
    pub fn new(
        registry: ShipRuntimeRegistry,
        enrollment: ShipEnrollmentStore,
        master: Uuid,
        types: HashSet<ResourceType>,
    ) -> Arc<Self> {
        Arc::new(Self {
            registry,
            enrollment,
            master,
            types,
            rows: Mutex::new(HashMap::new()),
            slot: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    fn accept(&self, o: Observation) -> Result<(), StoreError> {
        let n = now().ok_or(StoreError::Denied)?;
        if o.signing_bytes().is_none()
            || o.observed_at > n.saturating_add(5)
            || n.saturating_sub(o.observed_at) > 120
        {
            return Err(StoreError::Denied);
        }
        // Cheap rejection of repeated samples before touching the native RACK.
        {
            let rows = self.rows.lock().map_err(|_| StoreError::Conflict)?;
            if rows.get(&o.resource).is_some_and(|(old, _)| {
                old.generation == o.generation && o.observed_at <= old.observed_at
            }) {
                return Err(StoreError::Conflict);
            }
        }
        let ctx = self.registry.select_member(self.master)?;
        if ctx.role() != ShipRole::Master || ctx.ship_id() != o.ship {
            return Err(StoreError::Denied);
        }
        let rel = HashSet::new();
        let catalog = Catalog {
            types: &self.types,
            relations: &rel,
            tools: &[],
            issuers: &[],
        };
        let (rs, f) = self.registry.inventory_snapshot(&ctx, &catalog)?;
        if !rs
            .iter()
            .any(|r| r.active && r.record.id == o.resource && r.record.resource_type.id == "server")
        {
            return Err(StoreError::Denied);
        }
        let (g, gf) = self.enrollment.current_generation(&ctx, o.resource)?;
        if gf != f || !g.as_ref().is_some_and(|g| o.verifies(g, n)) {
            return Err(StoreError::Denied);
        }
        let mut rows = self.rows.lock().map_err(|_| StoreError::Conflict)?;
        rows.retain(|_, (v, _)| n.saturating_sub(v.observed_at) <= 120);
        if rows.len() >= 128 && !rows.contains_key(&o.resource) {
            return Err(StoreError::Limit);
        }
        let cpu = rows.get(&o.resource).and_then(|(old, _)| {
            if old.connector != o.connector
                || old.generation != o.generation
                || old.observed_at >= o.observed_at
                || old.metrics.uptime_seconds > o.metrics.uptime_seconds
            {
                return None;
            }
            let dt = o
                .metrics
                .cpu_total_ticks
                .checked_sub(old.metrics.cpu_total_ticks)?;
            let di = o
                .metrics
                .cpu_idle_ticks
                .checked_sub(old.metrics.cpu_idle_ticks)?;
            if dt == 0 || di > dt {
                return None;
            }
            Some(100.0 * (dt - di) as f64 / dt as f64)
        });
        rows.insert(o.resource, (o, cpu));
        Ok(())
    }
    // The caller already validated the member's current visibility and the
    // generation/connector at the same native workspace fence.
    pub fn sample(
        &self,
        r: &InventoryResource,
        connector: Option<Uuid>,
        generation: Option<u64>,
        n: u64,
    ) -> Option<Sample> {
        let rows = self.rows.lock().ok()?;
        let (o, cpu) = rows.get(&r.id)?;
        if r.ship_id != o.ship
            || Some(o.connector) != connector
            || Some(o.generation) != generation
            || n.saturating_sub(o.observed_at) > 120
        {
            return None;
        }
        Some(Sample {
            observed_at: o.observed_at,
            generation: o.generation,
            kernel: o.kernel.clone(),
            architecture: o.architecture.clone(),
            metrics: o.metrics.clone(),
            cpu_percent: *cpu,
        })
    }
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v4/observe", post(ingest))
            .layer(DefaultBodyLimit::max(4096))
            .with_state(self)
    }
}
async fn ingest(
    State(h): State<Arc<Hub>>,
    Json(o): Json<Observation>,
) -> Result<StatusCode, StatusCode> {
    let slot = h
        .slot
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        h.accept(o)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|e| match e {
        StoreError::Denied | StoreError::Missing => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    Ok(StatusCode::NO_CONTENT)
}
