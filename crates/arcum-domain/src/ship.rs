//! MAP-006 target domain rules, not authentication or a persistent authority store.
//! Only trusted, complete, current Ship membership snapshots may be supplied.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShipRole {
    Master,
    Pilot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipMembership {
    pub id: Uuid,
    pub user_id: Uuid,
    pub ship_id: Uuid,
    pub role: ShipRole,
    pub active: bool,
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ShipError {
    #[error("invalid or incomplete Ship membership snapshot")]
    Invalid,
    #[error("Ship membership denied")]
    Denied,
    #[error("stale membership or policy revision")]
    Stale,
    #[error("operation is restricted to the primary Master")]
    MasterOnly,
}

/// Validated in-memory view of one Ship. Not a persistence layer.
/// Construct from a complete trusted snapshot, never from a request body.
#[derive(Debug)]
pub struct ShipMemberships {
    ship_id: Uuid,
    policy_revision: u64,
    members: Vec<ShipMembership>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShipContext {
    user_id: Uuid,
    ship_id: Uuid,
    membership_id: Uuid,
    membership_revision: u64,
    policy_revision: u64,
    role: ShipRole,
}
impl ShipContext {
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }
    pub fn membership_id(&self) -> Uuid {
        self.membership_id
    }
    pub fn membership_revision(&self) -> u64 {
        self.membership_revision
    }
    pub fn ship_id(&self) -> Uuid {
        self.ship_id
    }
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }
    pub fn role(&self) -> ShipRole {
        self.role
    }
}
impl ShipMemberships {
    pub fn validate(
        ship_id: Uuid,
        policy_revision: u64,
        members: Vec<ShipMembership>,
    ) -> Result<Self, ShipError> {
        let mut ids = HashSet::new();
        let mut active_users = HashSet::new();
        let mut masters = 0;
        if ship_id.is_nil() || policy_revision == 0 {
            return Err(ShipError::Invalid);
        }
        for m in &members {
            if m.ship_id != ship_id
                || m.id.is_nil()
                || m.user_id.is_nil()
                || m.revision == 0
                || !ids.insert(m.id)
            {
                return Err(ShipError::Invalid);
            }
            if m.active {
                if !active_users.insert(m.user_id) {
                    return Err(ShipError::Invalid);
                }
                if m.role == ShipRole::Master {
                    masters += 1;
                }
            }
        }
        if masters != 1 {
            return Err(ShipError::Invalid);
        }
        Ok(Self {
            ship_id,
            policy_revision,
            members,
        })
    }
    /// Caller authentication is external. Membership does not imply resource grants.
    pub fn select(&self, authenticated_user: Uuid) -> Result<ShipContext, ShipError> {
        let m = self
            .members
            .iter()
            .find(|m| m.active && m.user_id == authenticated_user)
            .ok_or(ShipError::Denied)?;
        Ok(ShipContext {
            user_id: m.user_id,
            ship_id: self.ship_id,
            membership_id: m.id,
            membership_revision: m.revision,
            policy_revision: self.policy_revision,
            role: m.role,
        })
    }
    /// Recheck against the current trusted snapshot, including role and revision.
    pub fn revalidate(&self, context: &ShipContext) -> Result<(), ShipError> {
        if context.ship_id != self.ship_id {
            return Err(ShipError::Denied);
        }
        let current = self.select(context.user_id)?;
        if current != *context {
            return Err(ShipError::Stale);
        }
        Ok(())
    }
    pub fn require_master(&self, context: &ShipContext) -> Result<(), ShipError> {
        self.revalidate(context)?;
        if context.role != ShipRole::Master {
            return Err(ShipError::MasterOnly);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn m(ship: Uuid, user: Uuid, role: ShipRole) -> ShipMembership {
        ShipMembership {
            id: Uuid::new_v4(),
            user_id: user,
            ship_id: ship,
            role,
            active: true,
            revision: 1,
        }
    }
    #[test]
    fn one_user_master_twice_pilot_elsewhere() {
        let u = Uuid::new_v4();
        let other = Uuid::new_v4();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        let sa = ShipMemberships::validate(a, 1, vec![m(a, u, ShipRole::Master)]).unwrap();
        let sb = ShipMemberships::validate(b, 1, vec![m(b, u, ShipRole::Master)]).unwrap();
        let sc = ShipMemberships::validate(
            c,
            1,
            vec![m(c, u, ShipRole::Pilot), m(c, other, ShipRole::Master)],
        )
        .unwrap();
        assert!(sa.require_master(&sa.select(u).unwrap()).is_ok());
        assert!(sb.require_master(&sb.select(u).unwrap()).is_ok());
        assert_eq!(
            sc.require_master(&sc.select(u).unwrap()),
            Err(ShipError::MasterOnly)
        );
        assert_eq!(
            sc.revalidate(&sa.select(u).unwrap()),
            Err(ShipError::Denied)
        );
        assert_eq!(sa.select(other), Err(ShipError::Denied));
    }
    #[test]
    fn duplicate_master_membership_and_foreign_rows_denied() {
        let s = Uuid::new_v4();
        let u = Uuid::new_v4();
        let owner = m(s, u, ShipRole::Master);
        assert!(ShipMemberships::validate(s, 1, vec![]).is_err());
        assert!(ShipMemberships::validate(
            s,
            1,
            vec![owner.clone(), m(s, Uuid::new_v4(), ShipRole::Master)]
        )
        .is_err());
        assert!(
            ShipMemberships::validate(s, 1, vec![owner.clone(), m(s, u, ShipRole::Pilot)]).is_err()
        );
        assert!(ShipMemberships::validate(s, 1, vec![owner.clone(), owner.clone()]).is_err());
        assert!(ShipMemberships::validate(
            s,
            1,
            vec![owner, m(Uuid::new_v4(), Uuid::new_v4(), ShipRole::Pilot)]
        )
        .is_err());
    }
    #[test]
    fn stale_role_policy_revision_and_revocation_denied() {
        let s = Uuid::new_v4();
        let owner = m(s, Uuid::new_v4(), ShipRole::Master);
        let mut pilot = m(s, Uuid::new_v4(), ShipRole::Pilot);
        let old = ShipMemberships::validate(s, 1, vec![owner.clone(), pilot.clone()]).unwrap();
        let ctx = old.select(pilot.user_id).unwrap();
        let newer = ShipMemberships::validate(s, 2, vec![owner.clone(), pilot.clone()]).unwrap();
        assert_eq!(newer.revalidate(&ctx), Err(ShipError::Stale));
        pilot.revision += 1;
        let newer = ShipMemberships::validate(s, 1, vec![owner.clone(), pilot.clone()]).unwrap();
        assert_eq!(newer.revalidate(&ctx), Err(ShipError::Stale));
        pilot.active = false;
        let revoked = ShipMemberships::validate(s, 3, vec![owner, pilot]).unwrap();
        assert_eq!(revoked.revalidate(&ctx), Err(ShipError::Denied));
    }
}
