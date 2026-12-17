//! Read-only native prerequisites for a first app-link installation.
//! There is intentionally no raw or proof-free write API.

use super::{valid_pin, Snapshot, V2ApplicationLink, V2ApplicationPin, KIND};
use crate::{ship_authority::runtime_registry::ShipRuntimeRegistry, StoreError};
use arcum_domain::ship::ShipContext;
use std::num::NonZeroU64;

fn first_install_pin(expected: &V2ApplicationPin) -> Result<(), StoreError> {
    if !valid_pin(expected) || expected.deployment_revision != NonZeroU64::MIN {
        return Err(StoreError::Denied);
    }
    Ok(())
}

impl ShipRuntimeRegistry {
    /// Check the current Ship Master, exact authority fence, and an unused
    /// application slot in the same native snapshot. Does not reserve a slot
    /// or produce permission to write. Existing rows, including revoked rows,
    /// are never treated as an empty slot.
    pub fn check_initial_v2_link_slot(
        &self,
        context: &ShipContext,
        expected_fence: NonZeroU64,
        expected: &V2ApplicationPin,
    ) -> Result<(), StoreError> {
        self.initial_v2_link_snapshot(context, expected_fence, expected)
            .map(|_| ())
    }

    pub(super) fn initial_v2_link_snapshot(
        &self,
        context: &ShipContext,
        expected_fence: NonZeroU64,
        expected: &V2ApplicationPin,
    ) -> Result<Snapshot, StoreError> {
        let ship = self.reader().scope.tenant;
        if ship.is_nil() || context.ship_id() != ship {
            return Err(StoreError::Denied);
        }
        first_install_pin(expected)?;
        let snapshot = self.snapshot(expected_fence.get())?;
        snapshot
            .domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let id = format!("@v2-app-link/{}", expected.client);
        let owner = format!("@v2-app-links/{ship}");
        let row = self
            .rows()
            .read::<V2ApplicationLink>(&snapshot, &id, &owner, KIND)?;
        self.rows().recheck(&snapshot)?;
        if row.is_some() {
            return Err(StoreError::Conflict);
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU32;

    #[test]
    fn initial_v2_link_preflight_cannot_prepare_rotation_or_an_unqualified_pin() {
        let mut expected = V2ApplicationPin {
            tenant: "example.tenant".into(),
            client: "example.terminal".into(),
            publisher: "example.publisher".into(),
            oauth_client: "cli_current".into(),
            manifest_version: (NonZeroU32::MIN, 0, 0),
            manifest_fingerprint: [1; 32],
            release_manifest_sha256: [2; 32],
            deployment_revision: NonZeroU64::MIN,
        };
        assert!(first_install_pin(&expected).is_ok());
        expected.deployment_revision = NonZeroU64::new(2).unwrap();
        assert!(matches!(
            first_install_pin(&expected),
            Err(StoreError::Denied)
        ));
        expected.deployment_revision = NonZeroU64::MIN;
        expected.release_manifest_sha256 = [0; 32];
        assert!(matches!(
            first_install_pin(&expected),
            Err(StoreError::Denied)
        ));
    }
}
