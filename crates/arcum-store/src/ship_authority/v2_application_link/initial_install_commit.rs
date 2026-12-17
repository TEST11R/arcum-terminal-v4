//! One atomic create-only association for the reviewed lab profile.
//! Both input proofs are opaque and independently required.

use super::{
    oauth_proof::{now, VerifiedV2OAuthAssociation},
    V2ApplicationLink, V2ApplicationPin, ACTIVE, KIND,
};
use crate::{
    ship_authority::{access::typed_row, runtime_registry::ShipRuntimeRegistry},
    v2_release_evidence::VerifiedV2Release,
    StoreError,
};
use arcum_domain::ship::ShipContext;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;
use uuid::Uuid;

const INTENT_KIND: &str = "V2_LAB_APP_INSTALL_INTENT_V1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InitialInstallIntent {
    request: Uuid,
    ship: Uuid,
    actor: Uuid,
    application: V2ApplicationPin,
}

fn require_evidence(
    context: &ShipContext,
    approved: &V2ApplicationPin,
    signed: &VerifiedV2Release,
    association: &VerifiedV2OAuthAssociation,
) -> Result<(), StoreError> {
    if signed.application() != approved
        || approved.deployment_revision != NonZeroU64::MIN
        || !association.authorizes(
            context.ship_id(),
            context.user_id(),
            approved,
            now().ok_or(StoreError::Denied)?,
        )
    {
        return Err(StoreError::Denied);
    }
    Ok(())
}

impl ShipRuntimeRegistry {
    /// Protected, opt-in lab installer. Never replaces, reactivates, or
    /// creates resource grants. The trusted embedding configures the
    /// independent release and OAuth policies; neither accepts user JSON
    /// as evidence. No publicly routed frontend invokes this method.
    pub fn install_initial_reviewed_lab_v2_link(
        &self,
        context: &ShipContext,
        expected_fence: NonZeroU64,
        request: Uuid,
        approved: &V2ApplicationPin,
        signed: &VerifiedV2Release,
        association: &VerifiedV2OAuthAssociation,
    ) -> Result<V2ApplicationLink, StoreError> {
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        require_evidence(context, approved, signed, association)?;
        // This same snapshot proves current canonical Master, exact native
        // fence, and absence of any existing link, even a revoked one.
        let snapshot = self.initial_v2_link_snapshot(context, expected_fence, approved)?;
        let ship = context.ship_id();
        let id = format!("@v2-app-install-intent/{request}");
        let owner = format!("@v2-app-install-intent/{ship}");
        if self
            .rows()
            .read::<InitialInstallIntent>(&snapshot, &id, &owner, INTENT_KIND)?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let link = V2ApplicationLink {
            ship,
            row_revision: NonZeroU64::MIN,
            pin: signed.application().clone(),
        };
        let link_record = typed_row(
            format!("@v2-app-link/{}", link.pin.client),
            format!("@v2-app-links/{ship}"),
            KIND,
            ACTIVE,
            1,
            &link,
        )?;
        let intent_record = typed_row(
            id,
            owner,
            INTENT_KIND,
            "COMMITTED",
            1,
            &InitialInstallIntent {
                request,
                ship,
                actor: context.user_id(),
                application: link.pin.clone(),
            },
        )?;
        require_evidence(context, approved, signed, association)?;
        // One native allocator/fence CAS. No updates or caller-chosen row
        // addresses. Unknown commit is surfaced; never automatically replay.
        self.rows()
            .commit(&snapshot, vec![], vec![link_record, intent_record])?;
        Ok(link)
    }
}
