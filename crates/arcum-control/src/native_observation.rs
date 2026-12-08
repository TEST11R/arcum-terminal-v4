//! Volatile device-signed observation feed. No command dispatch or privileges.
use crate::native_runtime::now;
use arcum_domain::{inventory::ResourceType, server::Observation};
use arcum_infra::v1::{DeviceScope, Telemetry};
use arcum_store::{
    ship_authority::runtime_registry::{Catalog, ShipRuntimeRegistry},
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

const MAX_OBSERVATION_AGE: u64 = 120;
const MAX_CLOCK_SKEW: u64 = 5;

fn observation_is_current(observed_at: u64, as_of: u64) -> bool {
    observed_at != 0
        && observed_at <= as_of.saturating_add(MAX_CLOCK_SKEW)
        && as_of.saturating_sub(observed_at) <= MAX_OBSERVATION_AGE
}

fn observation_advances(old: &Observation, next: &Observation) -> bool {
    old.ship == next.ship
        && (next.generation > old.generation
            || (next.generation == old.generation
                && next.connector == old.connector
                && next.observed_at > old.observed_at))
}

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
    master: Uuid,
    types: HashSet<ResourceType>,
    rows: Mutex<HashMap<Uuid, (Observation, Option<f64>)>>,
    slot: Arc<tokio::sync::Semaphore>,
}
impl Hub {
    pub fn new(
        registry: ShipRuntimeRegistry,
        master: Uuid,
        types: HashSet<ResourceType>,
    ) -> Arc<Self> {
        Arc::new(Self {
            registry,
            master,
            types,
            rows: Mutex::new(HashMap::new()),
            slot: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    fn accept(&self, o: Observation) -> Result<(), StoreError> {
        let n = now().ok_or(StoreError::Denied)?;
        if o.signing_bytes().is_none() || !observation_is_current(o.observed_at, n) {
            return Err(StoreError::Denied);
        }
        // Cheap rejection of repeated samples before touching the native RACK.
        {
            let rows = self.rows.lock().map_err(|_| StoreError::Conflict)?;
            if rows
                .get(&o.resource)
                .is_some_and(|(old, _)| !observation_advances(old, &o))
            {
                return Err(StoreError::Conflict);
            }
        }
        let rel = HashSet::new();
        let catalog = Catalog {
            types: &self.types,
            relations: &rel,
            tools: &[],
            issuers: &[],
        };
        self.registry
            .verify_server_observation(self.master, &catalog, &o, n)?;
        // A native authority lookup may take long enough for a previously
        // fresh sample to expire. Re-evaluate under the cache lock at publish.
        let mut rows = self.rows.lock().map_err(|_| StoreError::Conflict)?;
        let completed_at = now().ok_or(StoreError::Denied)?;
        if !observation_is_current(o.observed_at, completed_at) {
            return Err(StoreError::Denied);
        }
        rows.retain(|_, (v, _)| observation_is_current(v.observed_at, completed_at));
        if rows
            .get(&o.resource)
            .is_some_and(|(old, _)| !observation_advances(old, &o))
        {
            return Err(StoreError::Conflict);
        }
        if rows.len() >= 128 && !rows.contains_key(&o.resource) {
            return Err(StoreError::Limit);
        }
        let cpu = rows.get(&o.resource).and_then(|(old, _)| {
            if old.ship != o.ship
                || old.connector != o.connector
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
    pub(crate) fn telemetry_at(&self, as_of: u64) -> TelemetryView<'_> {
        TelemetryView {
            rows: &self.rows,
            as_of,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v4/observe", post(ingest))
            .layer(DefaultBodyLimit::max(4096))
            .with_state(self)
    }
}
/// Reads only evidence already verified by Hub::accept. Bridge must supply
/// the current device binding from the authorized native workspace.
pub(crate) struct TelemetryView<'a> {
    rows: &'a Mutex<HashMap<Uuid, (Observation, Option<f64>)>>,
    as_of: u64,
}

impl Telemetry for TelemetryView<'_> {
    type VerifiedSample = Sample;
    type Error = StoreError;

    fn latest_sample(&self, device: DeviceScope) -> Result<Option<Sample>, StoreError> {
        let rows = self.rows.lock().map_err(|_| StoreError::Conflict)?;
        let Some((observation, cpu_percent)) = rows.get(&Uuid::from_u128(device.resource.get()))
        else {
            return Ok(None);
        };
        if observation.ship.as_u128() != device.ship.get()
            || observation.connector.as_u128() != device.device.get()
            || observation.generation != device.generation.get()
            || !observation_is_current(observation.observed_at, self.as_of)
        {
            return Ok(None);
        }
        Ok(Some(Sample {
            observed_at: observation.observed_at,
            generation: observation.generation,
            kernel: observation.kernel.clone(),
            architecture: observation.architecture.clone(),
            metrics: observation.metrics.clone(),
            cpu_percent: *cpu_percent,
        }))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::{NonZeroU128, NonZeroU64};

    #[test]
    fn compatibility_projection_requires_exact_current_device_scope() {
        let scope = DeviceScope {
            ship: NonZeroU128::new(1).unwrap(),
            resource: NonZeroU128::new(2).unwrap(),
            device: NonZeroU128::new(3).unwrap(),
            generation: NonZeroU64::new(4).unwrap(),
        };
        let observation = Observation {
            ship: Uuid::from_u128(1),
            resource: Uuid::from_u128(2),
            connector: Uuid::from_u128(3),
            generation: 4,
            observed_at: 100,
            kernel: "fixture".into(),
            architecture: "fixture".into(),
            metrics: arcum_domain::server::ServerMetrics {
                uptime_seconds: 20,
                logical_cpu_count: 1,
                memory_total_bytes: 10,
                memory_available_bytes: 5,
                cpu_total_ticks: 100,
                cpu_idle_ticks: 50,
                load_milli: [0; 3],
            },
            signature: Vec::new(),
        };
        // This projection test seeds the verified cache directly. Acceptance
        // of a signed sample itself is still enforced by the native store.
        let mut later = observation.clone();
        later.observed_at += 1;
        assert!(observation_advances(&observation, &later));
        assert!(!observation_advances(&later, &observation));
        assert!(!observation_advances(&later, &later));
        let mut rotated = observation.clone();
        rotated.generation += 1;
        rotated.connector = Uuid::from_u128(5);
        assert!(observation_advances(&later, &rotated));
        assert!(!observation_advances(&rotated, &later));
        let rows = Mutex::new(HashMap::from([(
            observation.resource,
            (observation, Some(50.0)),
        )]));
        let view = TelemetryView {
            rows: &rows,
            as_of: 220,
        };
        assert_eq!(
            view.latest_sample(scope).unwrap().unwrap().cpu_percent,
            Some(50.0)
        );
        for wrong in [
            DeviceScope {
                ship: NonZeroU128::new(5).unwrap(),
                ..scope
            },
            DeviceScope {
                resource: NonZeroU128::new(5).unwrap(),
                ..scope
            },
            DeviceScope {
                device: NonZeroU128::new(5).unwrap(),
                ..scope
            },
            DeviceScope {
                generation: NonZeroU64::new(5).unwrap(),
                ..scope
            },
        ] {
            assert!(view.latest_sample(wrong).unwrap().is_none());
        }
        let stale = TelemetryView {
            rows: &rows,
            as_of: 221,
        };
        assert!(stale.latest_sample(scope).unwrap().is_none());
        let future = TelemetryView {
            rows: &rows,
            as_of: 94,
        };
        assert!(future.latest_sample(scope).unwrap().is_none());
        let skew = TelemetryView {
            rows: &rows,
            as_of: 95,
        };
        assert!(skew.latest_sample(scope).unwrap().is_some());
    }

    #[test]
    fn observation_freshness_is_bounded_at_ingress_and_publication() {
        assert!(!observation_is_current(0, 1));
        assert!(observation_is_current(100, 220));
        assert!(!observation_is_current(100, 221));
        assert!(observation_is_current(105, 100));
        assert!(!observation_is_current(106, 100));
        assert!(observation_is_current(u64::MAX, u64::MAX));
    }
}
