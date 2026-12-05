//! Target safety policy decisions only. Not authentication, an OS lease or a payment API.
//! Trusted current inputs must come from the authoritative Ship/adapter store.
use crate::{
    inventory::InventoryResource,
    ship::{ShipContext, ShipMemberships},
};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Observe,
    Layout,
    GroupAssignment,
    Manage,
    Spend,
    Renew,
    Release,
    Transfer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantTarget {
    Ship,
    Resource(Uuid),
}
#[derive(Clone, Debug)]
pub struct Grant {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub user_id: Uuid,
    pub target: GrantTarget,
    pub action: Action,
    pub policy_revision: u64,
    pub expires_at: u64,
    pub revoked: bool,
}
#[derive(Clone, Copy, Debug)]
pub struct ResourceState {
    pub active: bool,
    pub enrollment_generation: u64,
    pub allocation_expires_at: Option<u64>,
    pub read_only: bool,
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SafetyError {
    #[error("scope or membership denied")]
    Scope,
    #[error("missing current explicit grant")]
    Grant,
    #[error("resource state or adapter ceiling denied")]
    Ceiling,
    #[error("paid actions and ownership transfer are not qualified")]
    Gated,
}
/// All decision data is supplied by trusted current storage, not request bodies.
/// A success is only a preliminary policy decision. It cannot activate a host,
/// modify a group, or spend money without separate qualified execution logic.
pub fn check_resource_action(
    memberships: &ShipMemberships,
    context: &ShipContext,
    resource: &InventoryResource,
    action: Action,
    grants: &[Grant],
    state: ResourceState,
    now: u64,
) -> Result<(), SafetyError> {
    memberships
        .revalidate(context)
        .map_err(|_| SafetyError::Scope)?;
    if resource.ship_id != context.ship_id() || resource.id.is_nil() || resource.revision == 0 {
        return Err(SafetyError::Scope);
    }
    if matches!(
        action,
        Action::Spend | Action::Renew | Action::Release | Action::Transfer
    ) {
        return Err(SafetyError::Gated);
    }
    if !grants.iter().any(|g| {
        !g.id.is_nil()
            && !g.revoked
            && g.ship_id == context.ship_id()
            && g.user_id == context.user_id()
            && g.policy_revision == context.policy_revision()
            && now < g.expires_at
            && g.action == action
            && (g.target == GrantTarget::Ship || g.target == GrantTarget::Resource(resource.id))
    }) {
        return Err(SafetyError::Grant);
    }
    // Layout and group assignment are metadata decisions, not host operations.
    // The actual assignment mutation must independently check group grants and
    // policy revision fencing; no group membership is granted by this function.
    if matches!(action, Action::Observe | Action::Manage)
        && (!state.active
            || state.enrollment_generation == 0
            || state.allocation_expires_at.is_some_and(|t| now >= t))
    {
        return Err(SafetyError::Ceiling);
    }
    if action == Action::Manage && state.read_only {
        return Err(SafetyError::Ceiling);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        inventory::ResourceType,
        ship::{ShipMembership, ShipRole},
    };
    struct Fixture {
        members: ShipMemberships,
        ctx: ShipContext,
        resource: InventoryResource,
        grant: Grant,
        state: ResourceState,
    }
    fn fixture(role: ShipRole) -> Fixture {
        let s = Uuid::new_v4();
        let u = Uuid::new_v4();
        let m = |user_id, role| ShipMembership {
            id: Uuid::new_v4(),
            user_id,
            ship_id: s,
            role,
            active: true,
            revision: 1,
        };
        let mut members = vec![m(u, role)];
        if role == ShipRole::Pilot {
            members.push(m(Uuid::new_v4(), ShipRole::Master));
        }
        let members = ShipMemberships::validate(s, 1, members).unwrap();
        let ctx = members.select(u).unwrap();
        let resource = InventoryResource {
            id: Uuid::new_v4(),
            ship_id: s,
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
            name: "fixture".into(),
            revision: 1,
        };
        let grant = Grant {
            id: Uuid::new_v4(),
            ship_id: s,
            user_id: u,
            target: GrantTarget::Resource(resource.id),
            action: Action::Observe,
            policy_revision: 1,
            expires_at: 100,
            revoked: false,
        };
        let state = ResourceState {
            active: true,
            enrollment_generation: 1,
            allocation_expires_at: Some(90),
            read_only: true,
        };
        Fixture {
            members,
            ctx,
            resource,
            grant,
            state,
        }
    }
    impl Fixture {
        fn check(&self, a: Action, now: u64) -> Result<(), SafetyError> {
            check_resource_action(
                &self.members,
                &self.ctx,
                &self.resource,
                a,
                std::slice::from_ref(&self.grant),
                self.state,
                now,
            )
        }
    }
    #[test]
    fn master_not_automatic_execution_and_pilot_narrow_grant() {
        for role in [ShipRole::Master, ShipRole::Pilot] {
            let f = fixture(role);
            assert_eq!(f.check(Action::Observe, 10), Ok(()));
            assert_eq!(f.check(Action::Manage, 10), Err(SafetyError::Grant));
            assert_eq!(f.check(Action::Layout, 10), Err(SafetyError::Grant));
        }
    }
    #[test]
    fn stale_expired_revoked_and_foreign_grants_denied() {
        let mut f = fixture(ShipRole::Pilot);
        f.grant.policy_revision = 2;
        assert_eq!(f.check(Action::Observe, 10), Err(SafetyError::Grant));
        f.grant.policy_revision = 1;
        f.grant.revoked = true;
        assert_eq!(f.check(Action::Observe, 10), Err(SafetyError::Grant));
        f.grant.revoked = false;
        assert_eq!(f.check(Action::Observe, 100), Err(SafetyError::Grant));
        f.grant.ship_id = Uuid::new_v4();
        assert_eq!(f.check(Action::Observe, 10), Err(SafetyError::Grant));
        f.resource.ship_id = Uuid::new_v4();
        assert_eq!(f.check(Action::Observe, 10), Err(SafetyError::Scope));
    }
    #[test]
    fn layout_is_not_group_or_host_or_spend_authority() {
        let mut f = fixture(ShipRole::Master);
        f.grant.action = Action::Layout;
        assert_eq!(f.check(Action::Layout, 10), Ok(()));
        assert_eq!(
            f.check(Action::GroupAssignment, 10),
            Err(SafetyError::Grant)
        );
        assert_eq!(f.check(Action::Manage, 10), Err(SafetyError::Grant));
        for a in [
            Action::Spend,
            Action::Renew,
            Action::Release,
            Action::Transfer,
        ] {
            f.grant.action = a;
            assert_eq!(f.check(a, 10), Err(SafetyError::Gated));
        }
    }
    #[test]
    fn read_only_rental_expiry_and_inactive_resource_deny() {
        let mut f = fixture(ShipRole::Pilot);
        f.grant.action = Action::Manage;
        assert_eq!(f.check(Action::Manage, 10), Err(SafetyError::Ceiling));
        f.state.read_only = false;
        assert_eq!(f.check(Action::Manage, 10), Ok(()));
        assert_eq!(f.check(Action::Manage, 90), Err(SafetyError::Ceiling));
        f.state.enrollment_generation = 0;
        assert_eq!(f.check(Action::Manage, 10), Err(SafetyError::Ceiling));
        f.state.enrollment_generation = 1;
        f.state.active = false;
        assert_eq!(f.check(Action::Manage, 10), Err(SafetyError::Ceiling));
    }
}
