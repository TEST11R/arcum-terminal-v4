//! Opt-in archive and reader for one exact, expiring V2 FileRead grant.
//! A legacy ACTIVE row is never an alternative to this versioned evidence.
use super::*;
use crate::ship_authority::{access::typed_row, file_driver_enrollment::DriverGrant};

const KIND_V2: &str = "MINI_HORIZON_V2_FILE_READ_GRANT_V2";
const INTENT_KIND_V2: &str = "MINI_HORIZON_V2_FILE_READ_CREATE_INTENT_V2";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct GrantMaster {
    user: Uuid,
    membership: Uuid,
    membership_revision: u64,
    policy_revision: u64,
}
impl GrantMaster {
    fn from_context(ctx: &ShipContext) -> Self {
        Self {
            user: ctx.user_id(),
            membership: ctx.membership_id(),
            membership_revision: ctx.membership_revision(),
            policy_revision: ctx.policy_revision(),
        }
    }

    fn current(&self, snap: &Snapshot) -> Result<(), StoreError> {
        let current = snap
            .domain
            .select(self.user)
            .map_err(|_| StoreError::Denied)?;
        snap.domain
            .require_master(&current)
            .map_err(|_| StoreError::Denied)?;
        if &Self::from_context(&current) != self {
            return Err(StoreError::Denied);
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FileReadGrantV2 {
    ship: Uuid,
    app: V2ApplicationPin,
    link_revision: NonZeroU64,
    resource: V2ResourceGrantPin,
    resource_revision: NonZeroU64,
    generation_id: Uuid,
    generation_revision: NonZeroU64,
    device_key: [u8; 32],
    tool: ReadTool,
    // Exact metadata of the original Master-granted driver intention and
    // spent token; never contains a bearer, private key, or POSIX principal.
    driver: DriverGrant,
    approved_by: GrantMaster,
    issued_at: u64,
    expires_at: u64,
}
impl FileReadGrantV2 {
    fn draft(&self, expected_fence: u64) -> FileReadGrantDraft {
        FileReadGrantDraft {
            expected_fence,
            application: self.app.clone(),
            app_link_revision: self.link_revision,
            resource: self.resource.clone(),
            resource_revision: self.resource_revision,
            generation_id: self.generation_id,
            generation_revision: self.generation_revision,
            device_key: self.device_key,
            expires_at: self.expires_at,
        }
    }

    fn contract(&self) -> TrustedFileReadContract<'_> {
        TrustedFileReadContract {
            capability: &self.resource.capability,
            operation: &self.resource.operation,
            resource_scope: &self.resource.resource_scope,
            tool: &self.tool,
        }
    }

    fn matches(
        &self,
        scope: ScopeKey,
        native_revision: u64,
        state: &str,
        app: &V2ApplicationPin,
        pin: &V2ResourceGrantPin,
        read_tool: (Uuid, NonZeroU64),
        checked: u64,
    ) -> bool {
        !scope.tenant.is_nil()
            && self.ship == scope.tenant
            && self.approved_by.policy_revision == scope.policy_revision
            && state == ACTIVE
            && native_revision == pin.grant_revision.get()
            && &self.app == app
            && &self.resource == pin
            && self.tool.id == read_tool.0
            && self.tool.version == read_tool.1.get()
            && expiry_allowed(
                self.issued_at,
                checked,
                self.expires_at,
                self.driver.expires_at,
                self.driver.expires_at,
            )
            && self.driver.ship == self.ship
            && self.driver.resource == self.resource.device
            && self.driver.connector == self.resource.connector
            && self.driver.resource_revision == self.resource_revision.get()
            && self.driver.generation_id == self.generation_id
            && self.driver.generation == self.resource.connector_generation.get()
            && self.driver.device_public_key == self.device_key
    }
}

#[derive(Serialize)]
struct CreateIntent {
    ship: Uuid,
    master: Uuid,
    membership: Uuid,
    policy_revision: u64,
    grant: Uuid,
    app_link_revision: NonZeroU64,
    resource: Uuid,
    driver_install_token: Uuid,
    observed_fence: u64,
    at: u64,
    expires_at: u64,
}

fn stable_driver(recorded: &DriverGrant, current: &DriverGrant) -> bool {
    recorded == current
}

impl ShipRuntimeRegistry {
    /// Install only on the explicitly reviewed profile, from a single-use
    /// review produced inside this crate. The original fence is the actual
    /// CAS precondition, not a client value. Current facts and review clocks
    /// are checked again before committing both rows. There is no retry.
    pub fn create_reviewed_v2_file_read_grant(
        &self,
        review: ReviewedFileReadGrant,
    ) -> Result<NonZeroU64, StoreError> {
        self.commit_reviewed_file_read_grant(review, |_, _, _| Ok(()))
    }

    /// Bound to the READY receipt's original registry, Master and fence.
    #[cfg(all(target_os = "linux", feature = "v2-app-registration-review"))]
    pub(in crate::ship_authority) fn commit_local_ready_file_read_grant(
        &self,
        review: ReviewedFileReadGrant,
        master: &ShipContext,
        fence: NonZeroU64,
        ready_checked: Instant,
        auth: &super::super::oauth_proof::VerifiedV2OAuthAssociation,
    ) -> Result<NonZeroU64, StoreError> {
        if &review.master != master || review.draft.expected_fence != fence.get() {
            return Err(StoreError::Denied);
        }
        self.commit_reviewed_file_read_grant(review, |snap, reviewed, checked| {
            use crate::ship_authority::operating_policy::ShipPolicyStore;
            use arcum_domain::execution_authority::Mode;
            let ready = ShipPolicyStore(self.reader().clone()).mode_at(snap)? == Some(Mode::Ready);
            let current = clock()?;
            if !ready
                || ready_checked.elapsed() >= Duration::from_secs(MAX_REVIEW_SECONDS)
                || current < checked
                || !auth.authorizes(
                    master.ship_id(),
                    master.user_id(),
                    &reviewed.draft.application,
                    current,
                )
            {
                return Err(StoreError::Denied);
            }
            Ok(())
        })
    }

    fn commit_reviewed_file_read_grant(
        &self,
        review: ReviewedFileReadGrant,
        current_authority: impl Fn(&Snapshot, &ReviewedFileReadGrant, u64) -> Result<(), StoreError>,
    ) -> Result<NonZeroU64, StoreError> {
        let checked = clock()?;
        if !review_window(
            review.started_at,
            review.valid_until,
            checked,
            review.started.elapsed(),
        ) {
            return Err(StoreError::Denied);
        }
        let scope = self.reader().scope;
        let draft = &review.draft;
        let snap = self.snapshot(draft.expected_fence)?;
        current_authority(&snap, &review, checked)?;
        snap.domain
            .require_master(&review.master)
            .map_err(|_| StoreError::Denied)?;
        let facts = self.current_file_read_grant_facts(&snap, draft, &review.tool, checked)?;
        if facts.driver != review.driver {
            return Err(StoreError::Conflict);
        }
        let key = format!("@v2-resource-grant/{}", draft.resource.grant);
        let owner = format!("@v2-resource-grants/{}", scope.tenant);
        // Lookup is by unique id. Any mismatched legacy kind is also a
        // refusal (Decode), not an apparent vacant slot.
        if self
            .rows()
            .read::<FileReadGrantV2>(&snap, &key, &owner, KIND_V2)?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let now = clock()?;
        if now < checked
            || !review_window(
                review.started_at,
                review.valid_until,
                now,
                review.started.elapsed(),
            )
            || !expiry_allowed(
                review.started_at,
                now,
                draft.expires_at,
                facts.device_expiry,
                facts.issuer_expiry,
            )
        {
            return Err(StoreError::Denied);
        }
        let revision = draft.resource.grant_revision;
        let value = FileReadGrantV2 {
            ship: scope.tenant,
            app: draft.application.clone(),
            link_revision: draft.app_link_revision,
            resource: draft.resource.clone(),
            resource_revision: draft.resource_revision,
            generation_id: draft.generation_id,
            generation_revision: draft.generation_revision,
            device_key: draft.device_key,
            tool: review.tool.clone(),
            driver: facts.driver.installed_binding().clone(),
            approved_by: GrantMaster::from_context(&review.master),
            issued_at: now,
            expires_at: draft.expires_at,
        };
        let intent = CreateIntent {
            ship: scope.tenant,
            master: value.approved_by.user,
            membership: value.approved_by.membership,
            policy_revision: value.approved_by.policy_revision,
            grant: value.resource.grant,
            app_link_revision: value.link_revision,
            resource: value.resource.device,
            driver_install_token: value.driver.install_token,
            observed_fence: draft.expected_fence,
            at: now,
            expires_at: value.expires_at,
        };
        let grant_row = typed_row(key, owner, KIND_V2, ACTIVE, revision.get(), &value)?;
        let intent_row = typed_row(
            format!("@v2-file-read-create-intent/{}", intent.grant),
            format!("@v2-file-read-create-intents/{}", intent.ship),
            INTENT_KIND_V2,
            "COMMITTED",
            scope.policy_revision,
            &intent,
        )?;
        let commit_at = clock()?;
        current_authority(&snap, &review, commit_at)?;
        let checked_for_cas = clock()?;
        if commit_at < now
            || checked_for_cas < commit_at
            || !review_window(
                review.started_at,
                review.valid_until,
                checked_for_cas,
                review.started.elapsed(),
            )
            || !expiry_allowed(
                review.started_at,
                checked_for_cas,
                value.expires_at,
                facts.device_expiry,
                facts.issuer_expiry,
            )
        {
            return Err(StoreError::Denied);
        }
        self.rows()
            .commit(&snap, vec![], vec![grant_row, intent_row])?;
        Ok(revision)
    }

    /// Stock V2 resource authority in the opt-in profile. Never use the old
    /// row-kind or trust ACTIVE alone. All checks share the current fence.
    pub fn read_v2_resource_grant_for_file_read(
        &self,
        app: &V2ApplicationPin,
        expected: &V2ResourceGrantPin,
        read_tool: Uuid,
        read_tool_version: NonZeroU64,
    ) -> Result<NonZeroU64, StoreError> {
        if !valid_pin(app) || !valid_grant(expected) || read_tool.is_nil() {
            return Err(StoreError::Denied);
        }
        let checked = clock()?;
        let scope = self.reader().scope;
        let snap = self.reader().snapshot(scope)?;
        let (stored, rev, state) = self
            .rows()
            .read::<FileReadGrantV2>(
                &snap,
                &format!("@v2-resource-grant/{}", expected.grant),
                &format!("@v2-resource-grants/{}", scope.tenant),
                KIND_V2,
            )?
            .ok_or(StoreError::Denied)?;
        let record = stored.value;
        if !record.matches(
            scope,
            rev,
            &state,
            app,
            expected,
            (read_tool, read_tool_version),
            checked,
        ) {
            return Err(StoreError::Denied);
        }
        record.approved_by.current(&snap)?;
        let draft = record.draft(snap.fence_version);
        if !draft_matches_contract(&draft, &record.contract()) {
            return Err(StoreError::Denied);
        }
        let facts = self.current_file_read_grant_facts(&snap, &draft, &record.tool, checked)?;
        if !stable_driver(&record.driver, facts.driver.installed_binding()) {
            // current_file_read_grant_facts already checked live capability,
            // enrollment and the separate spent-token authority record.
            return Err(StoreError::Denied);
        }
        self.rows().recheck(&snap)?;
        let now = clock()?;
        if now < checked
            || !expiry_allowed(
                record.issued_at,
                now,
                record.expires_at,
                facts.device_expiry,
                facts.issuer_expiry,
            )
        {
            return Err(StoreError::Denied);
        }
        Ok(record.resource.grant_revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ship_authority::file_driver_enrollment::FileDriverScope;

    fn fixture() -> (FileReadGrantV2, ScopeKey) {
        let (draft, tool, _, generation, _) = super::super::tests::fixture();
        let issuer = Uuid::new_v4();
        let membership = Uuid::new_v4();
        let driver = DriverGrant::redeemed(
            FileDriverScope::ReadOnly,
            &generation,
            draft.resource_revision.get(),
            issuer,
            membership,
            1,
            2,
            generation.expires_at.unwrap(),
        )
        .unwrap();
        let scope = ScopeKey {
            tenant: generation.ship,
            purpose: Purpose::TenantAuthority,
            policy_revision: 2,
        };
        let record = FileReadGrantV2 {
            ship: generation.ship,
            app: draft.application,
            link_revision: draft.app_link_revision,
            resource: draft.resource,
            resource_revision: draft.resource_revision,
            generation_id: draft.generation_id,
            generation_revision: draft.generation_revision,
            device_key: draft.device_key,
            tool,
            driver,
            approved_by: GrantMaster {
                user: issuer,
                membership,
                membership_revision: 1,
                policy_revision: 2,
            },
            issued_at: 10,
            expires_at: 310,
        };
        (record, scope)
    }
    fn matches(record: &FileReadGrantV2, scope: ScopeKey, state: &str, now: u64) -> bool {
        record.matches(
            scope,
            1,
            state,
            &record.app,
            &record.resource,
            (record.tool.id, NonZeroU64::MIN),
            now,
        )
    }

    #[test]
    fn old_active_row_is_not_the_versioned_record() {
        let (record, scope) = fixture();
        let old = V2ResourceGrant {
            ship: scope.tenant,
            application: record.app,
            resource: record.resource,
        };
        let bytes = serde_json::to_vec(&old).unwrap();
        assert!(serde_json::from_slice::<FileReadGrantV2>(&bytes).is_err());
        assert_ne!(KIND_V2, GRANT_KIND);
    }

    #[test]
    fn refuses_expiry_revocation_other_policy_scope_and_generation() {
        let (record, scope) = fixture();
        assert!(matches(&record, scope, ACTIVE, 100));
        assert!(!matches(&record, scope, ACTIVE, 310));
        assert!(!matches(&record, scope, ACTIVE, 9));
        assert!(!matches(&record, scope, "REVOKED", 100));
        assert!(!matches(
            &record,
            ScopeKey {
                policy_revision: 3,
                ..scope
            },
            ACTIVE,
            100
        ));
        assert!(!matches(
            &record,
            ScopeKey {
                tenant: Uuid::new_v4(),
                ..scope
            },
            ACTIVE,
            100
        ));
        let mut different = record.resource.clone();
        different.connector_generation = NonZeroU64::new(2).unwrap();
        assert!(!record.matches(
            scope,
            1,
            ACTIVE,
            &record.app,
            &different,
            (record.tool.id, NonZeroU64::MIN),
            100
        ));
        assert!(!record.matches(
            scope,
            2,
            ACTIVE,
            &record.app,
            &record.resource,
            (record.tool.id, NonZeroU64::MIN),
            100
        ));
    }

    #[test]
    fn different_token_or_driver_issuer_is_not_the_original_driver_proof() {
        let (record, _) = fixture();
        assert!(stable_driver(&record.driver, &record.driver));
        let mut changed = record.driver.clone();
        changed.install_token = Uuid::new_v4();
        assert!(!stable_driver(&record.driver, &changed));
        changed = record.driver.clone();
        changed.issuer = Uuid::new_v4();
        assert!(!stable_driver(&record.driver, &changed));
        changed = record.driver.clone();
        changed.expires_at -= 1;
        assert!(!stable_driver(&record.driver, &changed));
    }

    #[test]
    fn refuses_wrong_tool_or_app_even_for_the_same_resource() {
        let (mut record, scope) = fixture();
        assert!(!record.matches(
            scope,
            1,
            ACTIVE,
            &record.app,
            &record.resource,
            (Uuid::new_v4(), NonZeroU64::MIN),
            100
        ));
        assert!(!record.matches(
            scope,
            1,
            ACTIVE,
            &record.app,
            &record.resource,
            (record.tool.id, NonZeroU64::new(2).unwrap()),
            100
        ));
        let mut app = record.app.clone();
        app.deployment_revision = NonZeroU64::new(2).unwrap();
        assert!(!record.matches(
            scope,
            1,
            ACTIVE,
            &app,
            &record.resource,
            (record.tool.id, NonZeroU64::MIN),
            100
        ));
        record.generation_id = Uuid::new_v4();
        assert!(!matches(&record, scope, ACTIVE, 100));
    }
}
