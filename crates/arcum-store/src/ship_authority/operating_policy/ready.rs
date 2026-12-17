//! Independent signed authorization for the one initial disposable-lab mode
//! transition. No signer, token minting, daemon hook, or generic mode API.
use super::*;
use crate::mapper::{Protection, RackIdentity, RackRoute, Visibility};
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod companion_row_model;

const MAX_APPROVAL_SECONDS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    InitialLockedToReady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    TerminalV2DisposablePilot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub action: Action,
    pub purpose: Reason,
    pub ship: Uuid,
    pub rack: RackIdentity,
    pub original_master: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub expected_fence: u64,
    pub bootstrap_reason: Uuid,
    pub bootstrap_created_at: u64,
    pub request: Uuid,
    pub reason: Uuid,
    pub oauth_client_pin: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedApproval {
    pub approval: Approval,
    pub signature: Vec<u8>,
}

impl Approval {
    /// Domain separated and fixed-width. There is no wildcard action/target.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"arcum-v4/disposable-lab-policy/initial-ready/v1\0".to_vec();
        bytes.push(match self.action {
            Action::InitialLockedToReady => 1,
        });
        bytes.push(match self.purpose {
            Reason::TerminalV2DisposablePilot => 1,
        });
        for id in [
            self.ship,
            self.original_master,
            self.membership,
            self.bootstrap_reason,
            self.request,
            self.reason,
        ] {
            bytes.extend_from_slice(id.as_bytes());
        }
        for value in [self.rack.building, self.rack.flat, self.rack.principal] {
            bytes.extend_from_slice(&value);
        }
        for n in [
            self.rack.epoch,
            self.rack.policy_epoch,
            self.membership_revision,
            self.policy_revision,
            self.expected_fence,
            self.bootstrap_created_at,
            self.issued_at,
            self.expires_at,
        ] {
            bytes.extend_from_slice(&n.to_be_bytes());
        }
        bytes.extend_from_slice(&self.oauth_client_pin);
        bytes
    }

    fn valid_at(&self, checked: u64) -> bool {
        self.policy_revision == 1
            && [
                self.ship,
                self.original_master,
                self.membership,
                self.bootstrap_reason,
                self.request,
                self.reason,
            ]
            .iter()
            .all(|id| !id.is_nil())
            && self.request != self.reason
            && self.reason != self.bootstrap_reason
            && self.request != self.bootstrap_reason
            && [
                self.rack.epoch,
                self.rack.policy_epoch,
                self.membership_revision,
                self.expected_fence,
                self.bootstrap_created_at,
                self.issued_at,
            ]
            .iter()
            .all(|n| *n > 0)
            && [self.rack.building, self.rack.flat, self.rack.principal]
                .iter()
                .all(|value| value != &[0; 16])
            && self.oauth_client_pin != [0; 32]
            && self.bootstrap_created_at <= self.issued_at
            && self.issued_at <= checked
            && checked < self.expires_at
            && self.expires_at - self.issued_at <= MAX_APPROVAL_SECONDS
    }

    fn matches_current(
        &self,
        context: &ShipContext,
        rack: RackIdentity,
        scope: ScopeKey,
        verified_oauth_client_pin: [u8; 32],
        confirmed_request: Uuid,
    ) -> bool {
        self.request == confirmed_request
            && self.ship == scope.tenant
            && self.rack == rack
            && verified_oauth_client_pin == self.oauth_client_pin
            && self.policy_revision == scope.policy_revision
            && context.ship_id() == self.ship
            && context.user_id() == self.original_master
            && context.membership_id() == self.membership
            && context.membership_revision() == self.membership_revision
            && context.policy_revision() == self.policy_revision
    }

    fn matches_seed(
        &self,
        policy: &OperatingPolicy,
        row: u64,
        revision: u64,
        state: &str,
        seed: &super::super::bootstrap::BootstrapIntent,
    ) -> bool {
        policy.mode == Mode::Locked
            && policy.reason == self.bootstrap_reason
            && policy.changed_by == self.original_master
            && policy.changed_at == self.bootstrap_created_at
            && policy.ship == self.ship
            && policy.revision == self.policy_revision
            && state == "COMMITTED"
            && revision == 1
            && row == 5
            && seed.ship == self.ship
            && seed.master == self.original_master
            && seed.membership == self.membership
            && seed.reason == self.bootstrap_reason
            && seed.created_at == self.bootstrap_created_at
            && !seed.visibility_grant.is_nil()
    }
}

impl SignedApproval {
    pub fn authenticate(&self, expected_key: &[u8; 32], checked: u64) -> Result<(), StoreError> {
        if *expected_key == [0; 32] || !self.approval.valid_at(checked) {
            return Err(StoreError::Denied);
        }
        let signature: &[u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Denied)?;
        arcum_domain::verify_execution_outcome(
            expected_key,
            &self.approval.signing_bytes(),
            signature,
        )
        .map_err(|_| StoreError::Denied)
    }
}

fn inside(root: &Path, path: &Path) -> bool {
    path != root && path.starts_with(root) && path.canonicalize().is_ok_and(|p| p == path)
}

fn epoch() -> Result<u64, StoreError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| StoreError::Denied)
}

/// A separately opened private local lab handle, not a general policy route.
pub struct InitialReadyLab(ShipPolicyStore);

impl InitialReadyLab {
    pub fn open(root: &Path, route: RackRoute, connection: &Path) -> Result<Self, StoreError> {
        if !root.is_absolute()
            || !root.is_dir()
            || !root.canonicalize().is_ok_and(|p| p == root)
            || route.scope.purpose != Purpose::TenantAuthority
            || route.scope.policy_revision != 1
            || route.visibility != Visibility::Private
            || route.protection != Protection::Protected
            || !inside(root, connection)
        {
            return Err(StoreError::Denied);
        }
        let endpoint =
            libssdb::client::Endpoint::read(connection).map_err(|_| StoreError::Contract)?;
        if !inside(root, &endpoint.key)
            || !inside(root, &endpoint.socket)
            || RackIdentity::from_endpoint(&endpoint) != route.identity
        {
            return Err(StoreError::Denied);
        }
        let routes = RouteRegistry::validate(vec![route]).map_err(|_| StoreError::Denied)?;
        Ok(Self(ShipPolicyStore::open(
            &routes,
            route.scope,
            connection,
        )?))
    }

    /// One atomic policy/fence and audited mode intent change using an exact
    /// authenticated Master plus independent signed approval. No external
    /// boolean is accepted, and an unknown outcome is never replayed.
    pub fn confirm(
        &self,
        context: &ShipContext,
        signed: &SignedApproval,
        pinned_policy_authority: &[u8; 32],
        verified_oauth_client_pin: [u8; 32],
        account_expires: u64,
        confirmed_request: Uuid,
    ) -> Result<ModeReceipt, StoreError> {
        let store = &self.0;
        let checked = epoch()?;
        signed.authenticate(pinned_policy_authority, checked)?;
        let a = &signed.approval;
        let rack = RackIdentity::from_endpoint(store.0.session.endpoint());
        if checked >= account_expires
            || !a.matches_current(
                context,
                rack,
                store.0.scope,
                verified_oauth_client_pin,
                confirmed_request,
            )
        {
            return Err(StoreError::Denied);
        }
        let (snap, policy) = store.snapshot()?;
        if snap.fence_version != a.expected_fence {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let policy = policy.ok_or(StoreError::Denied)?.policy;
        let rows = super::super::access::NativeRows(store.0.clone());
        let Some((intent, revision, state)) = rows
            .read::<super::super::bootstrap::BootstrapIntent>(
                &snap,
                &format!("@bootstrap/{}", a.bootstrap_reason),
                &format!("@bootstrap/{}", a.ship),
                "BOOTSTRAP_V1",
            )?
        else {
            return Err(StoreError::Denied);
        };
        if !a.matches_seed(&policy, intent.row, revision, &state, &intent.value) {
            return Err(StoreError::Denied);
        }
        rows.recheck(&snap)?;
        let latest = epoch()?;
        let deadline = a.expires_at.min(account_expires);
        if latest < checked || latest >= deadline {
            return Err(StoreError::Denied);
        }
        store.write_mode(
            context,
            a.expected_fence,
            a.request,
            Mode::Ready,
            a.reason,
            true, /* exact independent approval was verified above */
            latest,
            Some(deadline),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::ship::{ShipMembership, ShipMemberships, ShipRole};

    fn sample() -> Approval {
        let id = Uuid::new_v4;
        Approval {
            action: Action::InitialLockedToReady,
            purpose: Reason::TerminalV2DisposablePilot,
            ship: id(),
            rack: RackIdentity {
                building: [1; 16],
                flat: [2; 16],
                principal: [3; 16],
                epoch: 1,
                policy_epoch: 2,
            },
            original_master: id(),
            membership: id(),
            membership_revision: 1,
            policy_revision: 1,
            expected_fence: 7,
            bootstrap_reason: id(),
            bootstrap_created_at: 50,
            request: id(),
            reason: id(),
            oauth_client_pin: [4; 32],
            issued_at: 100,
            expires_at: 200,
        }
    }

    #[test]
    fn exact_signed_request_refuses_wrong_key_clock_mode_fence_and_reason() {
        let key = arcum_domain::generate_connector_key();
        let expected = key.verifying_key().to_bytes();
        let original = sample();
        let signature = arcum_domain::sign_connector(&key, &original.signing_bytes()).to_vec();
        let authorize = |approval| SignedApproval {
            approval,
            signature: signature.clone(),
        };
        assert!(authorize(original.clone())
            .authenticate(&expected, 110)
            .is_ok());
        assert!(authorize(original.clone())
            .authenticate(&expected, 99)
            .is_err());
        assert!(authorize(original.clone())
            .authenticate(&expected, 200)
            .is_err());
        assert!(authorize(original.clone())
            .authenticate(&[0; 32], 110)
            .is_err());
        assert!(authorize(original.clone())
            .authenticate(
                &arcum_domain::generate_connector_key()
                    .verifying_key()
                    .to_bytes(),
                110
            )
            .is_err());
        for changed in [
            Approval {
                expected_fence: original.expected_fence + 1,
                ..original.clone()
            },
            Approval {
                reason: Uuid::new_v4(),
                ..original.clone()
            },
            Approval {
                request: Uuid::new_v4(),
                ..original.clone()
            },
            Approval {
                original_master: Uuid::new_v4(),
                ..original.clone()
            },
            Approval {
                oauth_client_pin: [99; 32],
                ..original.clone()
            },
            Approval {
                policy_revision: 2,
                ..original.clone()
            },
        ] {
            assert!(authorize(changed).authenticate(&expected, 110).is_err());
        }
        let mut input = serde_json::to_value(&original).unwrap();
        input["action"] = "any_mode".into();
        assert!(serde_json::from_value::<Approval>(input).is_err());
        let mut input = serde_json::to_value(&original).unwrap();
        input["explicit_policy_grant"] = true.into();
        assert!(serde_json::from_value::<Approval>(input).is_err());
    }

    #[test]
    fn exact_native_bootstrap_cannot_be_assumed_from_master_and_locked_alone() {
        let a = sample();
        let snapshot = ShipMemberships::validate(
            a.ship,
            1,
            vec![
                ShipMembership {
                    id: a.membership,
                    user_id: a.original_master,
                    ship_id: a.ship,
                    role: ShipRole::Master,
                    active: true,
                    revision: 1,
                },
                ShipMembership {
                    id: Uuid::new_v4(),
                    user_id: Uuid::new_v4(),
                    ship_id: a.ship,
                    role: ShipRole::Pilot,
                    active: true,
                    revision: 1,
                },
            ],
        )
        .unwrap();
        let master = snapshot.select(a.original_master).unwrap();
        let scope = ScopeKey {
            tenant: a.ship,
            purpose: Purpose::TenantAuthority,
            policy_revision: 1,
        };
        assert!(a.matches_current(&master, a.rack, scope, a.oauth_client_pin, a.request));
        assert!(!a.matches_current(&master, a.rack, scope, a.oauth_client_pin, Uuid::new_v4()));
        assert!(!a.matches_current(&master, a.rack, scope, [9; 32], a.request));
        assert!(!a.matches_current(
            &master,
            RackIdentity {
                policy_epoch: 3,
                ..a.rack
            },
            scope,
            a.oauth_client_pin,
            a.request
        ));
        let mut locked = OperatingPolicy {
            ship: a.ship,
            mode: Mode::Locked,
            revision: 1,
            changed_by: a.original_master,
            changed_at: a.bootstrap_created_at,
            reason: a.bootstrap_reason,
        };
        let mut seed = super::super::super::bootstrap::BootstrapIntent {
            ship: a.ship,
            master: a.original_master,
            membership: a.membership,
            visibility_grant: Uuid::new_v4(),
            reason: a.bootstrap_reason,
            created_at: a.bootstrap_created_at,
        };
        assert!(a.matches_seed(&locked, 5, 1, "COMMITTED", &seed));
        assert!(!a.matches_seed(&locked, 6, 1, "COMMITTED", &seed));
        assert!(!a.matches_seed(&locked, 5, 2, "COMMITTED", &seed));
        assert!(!a.matches_seed(&locked, 5, 1, "ACTIVE", &seed));
        locked.mode = Mode::Ready;
        assert!(!a.matches_seed(&locked, 5, 1, "COMMITTED", &seed));
        locked.mode = Mode::Locked;
        seed.membership = Uuid::new_v4();
        assert!(!a.matches_seed(&locked, 5, 1, "COMMITTED", &seed));
    }
}
