//! Offline trusted descriptor validation. This is not a credential store.
//! Physical RACK aliasing is rejected even when epoch, purpose or principal differ.
use crate::{
    mapper::{Protection, Purpose, RackRoute, ScopeKey, Visibility},
    StoreError,
};

pub struct RouteRegistry {
    routes: Vec<RackRoute>,
}
impl RouteRegistry {
    pub fn validate(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, false, false)
    }
    /// Explicit lab-only commercial routes; the default registry stays gated.
    pub fn validate_commercial_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, true, false)
    }
    /// Explicit protected laboratory profiles for platform authority, evidence,
    /// case and audit RACKs. Default and commercial-only registries stay gated.
    pub fn validate_admin_lab(routes: Vec<RackRoute>) -> Result<Self, StoreError> {
        Self::validate_inner(routes, true, true)
    }
    fn validate_inner(
        routes: Vec<RackRoute>,
        commercial: bool,
        admin: bool,
    ) -> Result<Self, StoreError> {
        if routes.is_empty() {
            return Err(StoreError::Denied);
        }
        for (i, r) in routes.iter().enumerate() {
            // At the pinned engine only the tested registration route is admitted.
            if r.scope.tenant.is_nil()
                || r.scope.policy_revision == 0
                || !(r.scope.purpose == Purpose::TenantAuthority
                    || commercial
                        && matches!(
                            r.scope.purpose,
                            Purpose::ShipCommercial
                                | Purpose::ProviderCapacity
                                | Purpose::PlatformAccounting
                        )
                    || admin
                        && matches!(
                            r.scope.purpose,
                            Purpose::Platform
                                | Purpose::PlatformVerification
                                | Purpose::PlatformCases
                                | Purpose::Audit
                        ))
                || r.visibility != Visibility::Private
                || r.protection != Protection::Protected
                || r.identity.building == [0; 16]
                || r.identity.flat == [0; 16]
                || r.identity.principal == [0; 16]
                || r.identity.epoch == 0
                || r.identity.policy_epoch == 0
            {
                return Err(StoreError::Denied);
            }
            for other in &routes[..i] {
                if r.scope.tenant == other.scope.tenant && r.scope.purpose == other.scope.purpose
                    || (r.identity.building == other.identity.building
                        && r.identity.flat == other.identity.flat)
                    || r.identity.principal == other.identity.principal
                {
                    return Err(StoreError::Conflict);
                }
            }
        }
        Ok(Self { routes })
    }
    pub fn resolve(&self, key: ScopeKey) -> Result<RackRoute, StoreError> {
        self.routes
            .iter()
            .copied()
            .find(|r| r.scope == key)
            .ok_or(StoreError::Denied)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapper::RackIdentity;
    use uuid::Uuid;
    fn route() -> RackRoute {
        RackRoute {
            scope: ScopeKey {
                tenant: Uuid::new_v4(),
                purpose: Purpose::TenantAuthority,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity {
                building: [1; 16],
                flat: *Uuid::new_v4().as_bytes(),
                principal: *Uuid::new_v4().as_bytes(),
                epoch: 1,
                policy_epoch: 1,
            },
        }
    }
    #[test]
    fn distinct_racks_resolve_exact_scope() {
        let a = route();
        let b = route();
        let r = RouteRegistry::validate(vec![a, b]).unwrap();
        assert_eq!(r.resolve(a.scope).unwrap(), a);
        let mut stale = a.scope;
        stale.policy_revision = 2;
        assert!(r.resolve(stale).is_err());
    }
    #[test]
    fn rack_principal_and_logical_aliases_rejected() {
        let a = route();
        let mut b = route();
        b.identity.flat = a.identity.flat;
        b.identity.epoch = 2;
        assert!(matches!(
            RouteRegistry::validate(vec![a, b]),
            Err(StoreError::Conflict)
        ));
        b = route();
        b.identity.principal = a.identity.principal;
        assert!(matches!(
            RouteRegistry::validate(vec![a, b]),
            Err(StoreError::Conflict)
        ));
        b = route();
        b.scope.tenant = a.scope.tenant;
        b.scope.policy_revision = 2;
        assert!(matches!(
            RouteRegistry::validate(vec![a, b]),
            Err(StoreError::Conflict)
        ));
    }
    #[test]
    fn unsupported_route_denied() {
        let a = route();
        for protection in [Protection::Standard, Protection::Critical] {
            assert!(RouteRegistry::validate(vec![RackRoute { protection, ..a }]).is_err());
        }
        assert!(RouteRegistry::validate(vec![RackRoute {
            visibility: Visibility::Shared,
            ..a
        }])
        .is_err());
    }
}
