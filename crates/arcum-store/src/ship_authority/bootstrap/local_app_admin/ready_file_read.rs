//! Read-only validation of a previously audited READY lab. This does not
//! approve or perform the separate policy transition.
use super::*;
use crate::ship_authority::{
    operating_policy::{ModeReceipt, ShipPolicyStore},
    v2_application_link::{
        file_read_review::{FileReadGrantDraft, ReviewedFileReadGrant, TrustedFileReadContract},
        oauth_proof::VerifiedV2OAuthAssociation,
    },
};
use arcum_domain::common_authority::OperatingPolicy;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Inputs come solely from protected local operator configuration. The Auth
/// account itself is acquired separately, never loaded from this config.
pub struct ReadyLabFileReadScope<'a> {
    pub routes: &'a RouteRegistry,
    pub scope: ScopeKey,
    pub connection: &'a Path,
    pub lab_root: &'a Path,
    pub uid: u32,
    pub bootstrap_reason: Uuid,
    pub ready_request: Uuid,
    pub ready_reason: Uuid,
    pub fence: NonZeroU64,
}

/// Short-lived READY evidence bound to the original private lab registry,
/// verified Master and audited physical fence. Cannot be deserialized.
pub struct VerifiedReadyLabMaster {
    registry: ShipRuntimeRegistry,
    master: ShipContext,
    fence: NonZeroU64,
    checked: Instant,
}

/// The exact reviewed draft and its actual verified READY registry are
/// paired inside the store; an unrelated generic review cannot be supplied.
pub struct ReviewedReadyFileReadGrant {
    ready: VerifiedReadyLabMaster,
    reviewed: ReviewedFileReadGrant,
}

impl VerifiedReadyLabMaster {
    pub fn review_file_read_grant(
        self,
        contract: &TrustedFileReadContract<'_>,
        draft: &FileReadGrantDraft,
    ) -> Result<ReviewedReadyFileReadGrant, StoreError> {
        if self.checked.elapsed() >= Duration::from_secs(10)
            || draft.expected_fence != self.fence.get()
        {
            return Err(StoreError::Denied);
        }
        let reviewed =
            self.registry
                .review_new_v2_file_read_grant(&self.master, contract, draft)?;
        if self.checked.elapsed() >= Duration::from_secs(10) {
            return Err(StoreError::Denied);
        }
        Ok(ReviewedReadyFileReadGrant {
            ready: self,
            reviewed,
        })
    }
}

impl ReviewedReadyFileReadGrant {
    pub fn check_review_age(&self, now: u64) -> Result<(), StoreError> {
        if self.ready.checked.elapsed() >= Duration::from_secs(10)
            || now >= self.reviewed.valid_until()
        {
            return Err(StoreError::Denied);
        }
        Ok(())
    }

    /// Consume the exact combined sealed receipt. This is a grant insert,
    /// never a transition, replacement, or fallback to legacy ACTIVE rows.
    pub fn commit_file_read_grant(
        self,
        auth: &VerifiedV2OAuthAssociation,
    ) -> Result<NonZeroU64, StoreError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StoreError::Denied)?
            .as_secs();
        self.check_review_age(now)?;
        self.ready.registry.commit_local_ready_file_read_grant(
            self.reviewed,
            &self.ready.master,
            self.ready.fence,
            self.ready.checked,
            auth,
        )
    }
}

fn matches_ready(
    current: &OperatingPolicy,
    evidence: &ModeReceipt,
    config: &ReadyLabFileReadScope<'_>,
    actor: Uuid,
    bootstrap_at: u64,
    checked: u64,
) -> bool {
    !actor.is_nil()
        && !config.ready_request.is_nil()
        && !config.ready_reason.is_nil()
        && current.mode == Mode::Ready
        && current.ship == config.scope.tenant
        && current.revision == config.scope.policy_revision
        && evidence.mode == Mode::Ready
        && evidence.scope == config.scope
        && evidence.request == config.ready_request
        && evidence.reason == config.ready_reason
        && current.reason == evidence.reason
        && evidence.actor == actor
        && current.changed_by == actor
        && current.changed_at == evidence.changed_at
        && current.changed_at >= bootstrap_at
        && current.changed_at <= checked
}

impl ShipRuntimeRegistry {
    /// Verify privately enrolled local lab custody, the original immutable
    /// bootstrap and live original Master, plus both the current READY
    /// policy and its already committed audited request. The shared fence
    /// must remain the originally supplied current fence throughout.
    pub fn open_reviewed_ready_lab_for_file_read(
        config: ReadyLabFileReadScope<'_>,
        authenticated_master: Uuid,
    ) -> Result<VerifiedReadyLabMaster, StoreError> {
        if config.ready_request.is_nil()
            || config.ready_reason.is_nil()
            || config.ready_reason == config.bootstrap_reason
        {
            return Err(StoreError::Denied);
        }
        let registry = Self::open_reviewed_local_lab(
            config.routes,
            config.scope,
            config.connection,
            config.lab_root,
            config.uid,
        )?;
        let (master, snapshot, bootstrap_at) = registry.canonical_lab_bootstrap_master_at(
            authenticated_master,
            config.bootstrap_reason,
            config.fence,
        )?;
        let policies = ShipPolicyStore(registry.reader().clone());
        let current = policies.required_policy_at(&snapshot)?;
        if current.mode != Mode::Ready {
            return Err(StoreError::Denied);
        }
        let audited = policies
            .reconcile(&master, config.ready_request)?
            .ok_or(StoreError::Denied)?;
        let checked = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StoreError::Denied)?
            .as_secs();
        if !matches_ready(
            &current,
            &audited,
            &config,
            authenticated_master,
            bootstrap_at,
            checked,
        ) {
            return Err(StoreError::Denied);
        }
        registry.rows().recheck(&snapshot)?;
        Ok(VerifiedReadyLabMaster {
            registry,
            master,
            fence: config.fence,
            checked: Instant::now(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapper::{Protection, Purpose, RackIdentity, RackRoute, Visibility};

    #[test]
    fn only_exact_current_ready_intent_can_validate_the_lab_review() {
        let ship = Uuid::new_v4();
        let master = Uuid::new_v4();
        let ready = Uuid::new_v4();
        let ready_reason = Uuid::new_v4();
        let scope = ScopeKey {
            tenant: ship,
            purpose: Purpose::TenantAuthority,
            policy_revision: 2,
        };
        let routes = RouteRegistry::validate(vec![RackRoute {
            scope,
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity {
                building: [1; 16],
                flat: [2; 16],
                principal: [3; 16],
                epoch: 1,
                policy_epoch: 1,
            },
        }])
        .unwrap();
        let config = ReadyLabFileReadScope {
            routes: &routes,
            scope,
            connection: Path::new("/inert/connection"),
            lab_root: Path::new("/inert"),
            uid: 1000,
            bootstrap_reason: Uuid::new_v4(),
            ready_request: ready,
            ready_reason,
            fence: NonZeroU64::MIN,
        };
        let audited = ModeReceipt {
            request: ready,
            actor: master,
            mode: Mode::Ready,
            reason: ready_reason,
            changed_at: 20,
            scope,
        };
        let policy = OperatingPolicy {
            ship,
            mode: Mode::Ready,
            revision: 2,
            changed_by: master,
            changed_at: 20,
            reason: ready_reason,
        };
        assert!(matches_ready(&policy, &audited, &config, master, 10, 21));
        let mut stale = audited;
        stale.scope.policy_revision = 1;
        assert!(!matches_ready(&policy, &stale, &config, master, 10, 21));
        stale = audited;
        stale.request = Uuid::new_v4();
        assert!(!matches_ready(&policy, &stale, &config, master, 10, 21));
        stale = audited;
        stale.reason = Uuid::new_v4();
        assert!(!matches_ready(&policy, &stale, &config, master, 10, 21));
        assert!(!matches_ready(
            &policy,
            &audited,
            &config,
            Uuid::new_v4(),
            10,
            21
        ));
        assert!(!matches_ready(&policy, &audited, &config, master, 10, 19));
        assert!(!matches_ready(&policy, &audited, &config, master, 21, 22));
        let mut locked = policy;
        locked.mode = Mode::Locked;
        assert!(!matches_ready(&locked, &audited, &config, master, 10, 21));
    }
}
