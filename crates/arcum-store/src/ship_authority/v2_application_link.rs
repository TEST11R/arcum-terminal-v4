//! An operator-installed linkage in the existing, scoped Ship authority table.
//! Reading this metadata cannot register an app, verify a release signature,
//! grant FileRead, or enable a provider.
use super::runtime_registry::ShipRuntimeRegistry;
use super::*;
#[cfg(feature = "file-driver-enrollment-review")]
pub mod file_read_review;
pub mod initial_install_review;
#[cfg(feature = "v2-app-registration-review")]
mod initial_install_commit;
#[cfg(feature = "v2-app-registration-review")]
pub mod oauth_proof;

use serde::{Deserialize, Serialize};
use std::num::{NonZeroU32, NonZeroU64};

const KIND: &str = "MINI_HORIZON_V2_APP_LINK_V1";
const ACTIVE: &str = "ACTIVE";
const GRANT_KIND: &str = "MINI_HORIZON_V2_RESOURCE_GRANT_V1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V2ApplicationPin {
    pub tenant: String,
    pub client: String,
    pub publisher: String,
    pub oauth_client: String,
    pub manifest_version: (NonZeroU32, u32, u32),
    pub manifest_fingerprint: [u8; 32],
    pub release_manifest_sha256: [u8; 32],
    pub deployment_revision: NonZeroU64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V2ApplicationLink {
    pub ship: Uuid,
    pub row_revision: NonZeroU64,
    pub pin: V2ApplicationPin,
}

/// A separate app-resource policy pin. This does not replace Terminal's
/// operation-specific member, Ship, connector or result-closure checks.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V2ResourceGrantPin {
    pub grant: Uuid,
    pub capability: String,
    pub operation: String,
    pub resource_scope: String,
    pub device: Uuid,
    pub connector: Uuid,
    pub connector_generation: NonZeroU64,
    pub grant_revision: NonZeroU64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V2ResourceGrant {
    pub ship: Uuid,
    pub application: V2ApplicationPin,
    pub resource: V2ResourceGrantPin,
}

fn valid_grant(pin: &V2ResourceGrantPin) -> bool {
    !pin.grant.is_nil()
        && !pin.device.is_nil()
        && !pin.connector.is_nil()
        && logical_id(&pin.capability)
        && logical_id(&pin.operation)
        && logical_id(&pin.resource_scope)
}

#[cfg(any(test, not(feature = "file-driver-enrollment-review")))]
fn admit_grant(
    grant: V2ResourceGrant,
    ship: Uuid,
    revision: u64,
    state: &str,
    app: &V2ApplicationPin,
    expected: &V2ResourceGrantPin,
) -> Result<NonZeroU64, StoreError> {
    if ship.is_nil()
        || grant.ship != ship
        || !valid_pin(app)
        || !valid_grant(expected)
        || grant.resource.grant_revision.get() != revision
        || state != ACTIVE
        || &grant.application != app
        || &grant.resource != expected
    {
        return Err(StoreError::Denied);
    }
    Ok(grant.resource.grant_revision)
}

fn logical_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.split('.').all(|part| {
            part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_pin(pin: &V2ApplicationPin) -> bool {
    [&pin.tenant, &pin.client, &pin.publisher]
        .into_iter()
        .all(|s| logical_id(s))
        && !pin.oauth_client.is_empty()
        && pin.oauth_client.len() <= 128
        && pin.oauth_client.bytes().all(|b| b.is_ascii_graphic())
        && pin.manifest_fingerprint != [0; 32]
        && pin.release_manifest_sha256 != [0; 32]
}

fn admit_link(
    link: V2ApplicationLink,
    ship: Uuid,
    revision: u64,
    state: &str,
    expected: &V2ApplicationPin,
) -> Result<V2ApplicationLink, StoreError> {
    if ship.is_nil()
        || link.ship != ship
        || link.row_revision.get() != revision
        || state != ACTIVE
        || !valid_pin(expected)
        || &link.pin != expected
    {
        return Err(StoreError::Denied);
    }
    Ok(link)
}

impl ShipRuntimeRegistry {
    /// Fetch the exact installed app linkage from this registry's scope.
    /// The expected pin comes from protected deployment configuration.
    /// A fresh authority fence is checked before handing any metadata back.
    pub fn read_v2_application_link(
        &self,
        expected: &V2ApplicationPin,
    ) -> Result<V2ApplicationLink, StoreError> {
        let scope = self.reader().scope;
        if !valid_pin(expected) {
            return Err(StoreError::Denied);
        }
        let snap = self.reader().snapshot(scope)?;
        let link = self.v2_link_at(&snap, expected)?;
        self.rows().recheck(&snap)?;
        Ok(link)
    }

    fn v2_link_at(
        &self,
        snap: &Snapshot,
        expected: &V2ApplicationPin,
    ) -> Result<V2ApplicationLink, StoreError> {
        let ship = self.reader().scope.tenant;
        let id = format!("@v2-app-link/{}", expected.client);
        let owner = format!("@v2-app-links/{ship}");
        let (row, rev, state) = self
            .rows()
            .read::<V2ApplicationLink>(snap, &id, &owner, KIND)?
            .ok_or(StoreError::Denied)?;
        admit_link(row.value, ship, rev, &state, expected)
    }

    /// Confirm the app link and a distinct exact resource decision within the
    /// same current scope. This is a read-only app grant, not a member lease.
    /// The reviewed profile never reads legacy ACTIVE rows. The exact
    /// protected FileRead tool pin is mandatory on that profile's reader.
    #[cfg(feature = "file-driver-enrollment-review")]
    pub fn read_v2_resource_grant(
        &self,
        _app: &V2ApplicationPin,
        _expected: &V2ResourceGrantPin,
    ) -> Result<NonZeroU64, StoreError> {
        Err(StoreError::Denied)
    }

    #[cfg(not(feature = "file-driver-enrollment-review"))]
    pub fn read_v2_resource_grant(
        &self,
        app: &V2ApplicationPin,
        expected: &V2ResourceGrantPin,
    ) -> Result<NonZeroU64, StoreError> {
        if !valid_pin(app) || !valid_grant(expected) {
            return Err(StoreError::Denied);
        }
        let scope = self.reader().scope;
        let snap = self.reader().snapshot(scope)?;
        self.v2_link_at(&snap, app)?;
        let id = format!("@v2-resource-grant/{}", expected.grant);
        let owner = format!("@v2-resource-grants/{}", scope.tenant);
        let row = self
            .rows()
            .read::<V2ResourceGrant>(&snap, &id, &owner, GRANT_KIND)?;
        self.rows().recheck(&snap)?;
        let (row, rev, state) = row.ok_or(StoreError::Denied)?;
        admit_grant(row.value, scope.tenant, rev, &state, app, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin() -> V2ApplicationPin {
        V2ApplicationPin {
            tenant: "lab.tenant".into(),
            client: "lab.terminal".into(),
            publisher: "lab.publisher".into(),
            oauth_client: "registered-oauth-client".into(),
            manifest_version: (NonZeroU32::MIN, 0, 0),
            manifest_fingerprint: [11; 32],
            release_manifest_sha256: [22; 32],
            deployment_revision: NonZeroU64::new(7).unwrap(),
        }
    }

    #[test]
    fn v2_application_link_requires_current_exact_scope_and_metadata() {
        let ship = Uuid::new_v4();
        let pin = pin();
        let exact = V2ApplicationLink {
            ship,
            row_revision: NonZeroU64::new(4).unwrap(),
            pin: pin.clone(),
        };
        assert_eq!(
            admit_link(exact.clone(), ship, 4, ACTIVE, &pin).unwrap(),
            exact
        );
        assert!(admit_link(exact.clone(), Uuid::new_v4(), 4, ACTIVE, &pin).is_err());
        assert!(admit_link(exact.clone(), ship, 5, ACTIVE, &pin).is_err());
        assert!(admit_link(exact.clone(), ship, 4, "RETIRED", &pin).is_err());
        let mut other = pin.clone();
        other.oauth_client = "another-client".into();
        assert!(admit_link(exact.clone(), ship, 4, ACTIVE, &other).is_err());
        other = pin.clone();
        other.release_manifest_sha256 = [44; 32];
        assert!(admit_link(exact.clone(), ship, 4, ACTIVE, &other).is_err());
        other = pin.clone();
        other.deployment_revision = NonZeroU64::new(6).unwrap();
        assert!(admit_link(exact, ship, 4, ACTIVE, &other).is_err());
    }

    #[test]
    fn v2_resource_grant_is_exact_separate_and_bound_to_the_current_app() {
        let ship = Uuid::new_v4();
        let app = pin();
        let resource = V2ResourceGrantPin {
            grant: Uuid::new_v4(),
            capability: "native.snapshot".into(),
            operation: "read".into(),
            resource_scope: "device.scope".into(),
            device: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            connector_generation: NonZeroU64::new(5).unwrap(),
            grant_revision: NonZeroU64::new(8).unwrap(),
        };
        let grant = V2ResourceGrant {
            ship,
            application: app.clone(),
            resource: resource.clone(),
        };
        assert_eq!(
            admit_grant(grant.clone(), ship, 8, ACTIVE, &app, &resource).unwrap(),
            resource.grant_revision
        );
        assert!(admit_grant(grant.clone(), ship, 8, "REVOKED", &app, &resource).is_err());
        let mut changed = app.clone();
        changed.deployment_revision = NonZeroU64::new(9).unwrap();
        assert!(admit_grant(grant.clone(), ship, 8, ACTIVE, &changed, &resource).is_err());
        let mut changed = resource.clone();
        changed.connector_generation = NonZeroU64::MIN;
        assert!(admit_grant(grant.clone(), ship, 8, ACTIVE, &app, &changed).is_err());
        changed = resource.clone();
        changed.device = Uuid::new_v4();
        assert!(admit_grant(grant, ship, 8, ACTIVE, &app, &changed).is_err());
    }

    #[test]
    fn malformed_v2_application_keys_do_not_reach_storage() {
        for bad in ["", ".bad", "bad/other", "BAD", "a.-", "a.", "a-"] {
            let mut input = pin();
            input.client = bad.into();
            assert!(!valid_pin(&input), "{bad}");
        }
        let mut input = pin();
        input.manifest_fingerprint = [0; 32];
        assert!(!valid_pin(&input));
    }
}
