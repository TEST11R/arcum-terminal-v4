//! Single token-only enrollment claim endpoint. The native RACK owns
//! scope, expiry, one-time spend, resource creation and generation rotation.
use crate::native_runtime::now;
use arcum_domain::enrollment::{InstallClaim, InstallReceipt};
use arcum_infra::v1::Enrollment;
use arcum_store::{ship_authority::enrollment::ShipEnrollmentStore, StoreError};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use std::sync::Arc;
struct Gateway {
    store: ShipEnrollmentStore,
    slots: Arc<tokio::sync::Semaphore>,
}
impl Enrollment for Gateway {
    type SignedClaim = InstallClaim;
    type Receipt = InstallReceipt;
    type Error = StoreError;

    fn enroll(&self, claim: &InstallClaim) -> Result<InstallReceipt, StoreError> {
        self.store
            .redeem_install(claim.clone(), now().ok_or(StoreError::Denied)?)
    }
}

pub fn router(store: ShipEnrollmentStore) -> Router {
    Router::new()
        .route("/v4/enrollment/claim", post(claim))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(Arc::new(Gateway {
            store,
            slots: Arc::new(tokio::sync::Semaphore::new(1)),
        }))
}
async fn claim(
    State(s): State<Arc<Gateway>>,
    Json(q): Json<InstallClaim>,
) -> Result<impl IntoResponse, StatusCode> {
    let slot = s
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        s.enroll(&q)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|e| match e {
        StoreError::Denied | StoreError::Missing => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)))
}
