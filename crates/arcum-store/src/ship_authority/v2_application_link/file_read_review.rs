//! Read-only, opt-in review of a *new* narrow grant. This sealed review
//! feeds only the separately gated versioned CAS, never the legacy row.
use super::*;
pub(super) mod durable;
use crate::ship_authority::{
    enrollment::ShipEnrollmentStore,
    file_driver_enrollment::FileDriverAuthorization,
    runtime_registry::{Origin, Resource, RuntimeBinding},
};
use arcum_domain::{
    enrollment::Generation,
    execution_authority::Capability,
    typed_read::{OperationKind, ReadTool},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_GRANT_TERM: u64 = 300;
const MAX_REVIEW_SECONDS: u64 = 10;

/// These are pinned from trusted deployment configuration. Neither this
/// module nor an incoming FileRead request chooses its own app operation.
pub struct TrustedFileReadContract<'a> {
    pub capability: &'a str,
    pub operation: &'a str,
    pub resource_scope: &'a str,
    pub tool: &'a ReadTool,
}

/// Review input only, not a row or an externally accepted proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileReadGrantDraft {
    pub expected_fence: u64,
    pub application: V2ApplicationPin,
    pub app_link_revision: NonZeroU64,
    pub resource: V2ResourceGrantPin,
    pub resource_revision: NonZeroU64,
    pub generation_id: Uuid,
    pub generation_revision: NonZeroU64,
    pub device_key: [u8; 32],
    pub expires_at: u64,
}

/// Sealed, non-serializable result of a read-only review. Even a still-current
/// review is not authority, a token, or sufficient to create an active row.
pub struct ReviewedFileReadGrant {
    draft: FileReadGrantDraft,
    master: ShipContext,
    tool: ReadTool,
    driver: FileDriverAuthorization,
    started_at: u64,
    started: Instant,
    valid_until: u64,
}
impl ReviewedFileReadGrant {
    pub fn draft(&self) -> &FileReadGrantDraft {
        &self.draft
    }
    pub fn reviewer(&self) -> Uuid {
        self.master.user_id()
    }
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }
}

fn clock() -> Result<u64, StoreError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::Denied)?
        .as_secs())
}

fn draft_matches_contract(
    draft: &FileReadGrantDraft,
    contract: &TrustedFileReadContract<'_>,
) -> bool {
    let pin = &draft.resource;
    draft.expected_fence != 0
        && valid_pin(&draft.application)
        && valid_grant(pin)
        && pin.grant_revision == NonZeroU64::MIN
        && !draft.generation_id.is_nil()
        && draft.device_key != [0; 32]
        && pin.capability == contract.capability
        && pin.operation == contract.operation
        && pin.resource_scope == contract.resource_scope
        && contract.tool.active
        && contract.tool.kind == OperationKind::FileRead
        && !contract.tool.id.is_nil()
        && !contract.tool.adapter.is_nil()
        && contract.tool.version != 0
        && contract.tool.adapter_version != 0
}

fn target_matches(
    draft: &FileReadGrantDraft,
    tool: &ReadTool,
    ship: Uuid,
    resource: &Resource,
    row_revision: u64,
    row_state: &str,
    generation: &Generation,
) -> bool {
    !ship.is_nil()
        && resource.active
        && resource.origin == Origin::BroughtIn
        && row_state == "ACTIVE"
        && resource.record.ship_id == ship
        && resource.record.id == draft.resource.device
        && resource.record.revision == row_revision
        && row_revision == draft.resource_revision.get()
        && resource.record.resource_type.id == "server"
        && resource.record.resource_type.version != 0
        && resource.record.resource_type == tool.resource_type
        && generation.active
        && generation.ship == ship
        && generation.resource == resource.record.id
        && generation.id == draft.generation_id
        && generation.generation == draft.resource.connector_generation.get()
        && generation.revision == draft.generation_revision.get()
        && generation.connector == draft.resource.connector
        && generation.public_key == draft.device_key
        && generation
            .install_token
            .is_some_and(|token| !token.is_nil())
        && generation.ceiling.valid()
        && generation
            .ceiling
            .capabilities
            .contains(&Capability::FilesRead)
}

fn binding_matches(
    binding: &RuntimeBinding,
    draft: &FileReadGrantDraft,
    ship: Uuid,
    policy_revision: u64,
) -> bool {
    let resource = &draft.resource;
    let mut read_policies = binding
        .policies
        .iter()
        .filter(|p| p.capability == Capability::FilesRead);
    let Some(policy) = read_policies.next() else {
        return false;
    };
    binding.active
        && binding.ship == ship
        && binding.resource == resource.device
        && binding.resource_revision == draft.resource_revision.get()
        && binding.connector == resource.connector
        && binding.generation == resource.connector_generation.get()
        && binding.host_identity != [0; 32]
        && binding.issuer.ship == ship
        && binding.issuer.active
        && !binding.issuer.id.is_nil()
        && binding.issuer.generation != 0
        && binding.issuer.public_key != [0; 32]
        && read_policies.next().is_none()
        && policy.active
        && policy.ship == ship
        && policy.resource == resource.device
        && policy.revision == binding.revision
        && policy.policy_revision == policy_revision
}

fn expiry_allowed(start: u64, checked: u64, requested: u64, device: u64, issuer: u64) -> bool {
    start > 0
        && checked >= start
        && requested > checked
        && requested <= start.saturating_add(MAX_GRANT_TERM)
        && requested <= device
        && requested <= issuer
}

fn review_window(start: u64, valid_until: u64, now: u64, elapsed: Duration) -> bool {
    now >= start && now < valid_until && elapsed < Duration::from_secs(MAX_REVIEW_SECONDS)
}

struct CurrentFileReadFacts {
    driver: FileDriverAuthorization,
    device_expiry: u64,
    issuer_expiry: u64,
}

impl ShipRuntimeRegistry {
    fn current_file_read_grant_facts(
        &self,
        snap: &Snapshot,
        draft: &FileReadGrantDraft,
        tool: &ReadTool,
        checked: u64,
    ) -> Result<CurrentFileReadFacts, StoreError> {
        let scope = self.reader().scope;
        if self.v2_link_at(snap, &draft.application)?.row_revision != draft.app_link_revision {
            return Err(StoreError::Conflict);
        }
        let id = draft.resource.device;
        let (entry, revision, state) = self
            .rows()
            .read::<Resource>(
                snap,
                &format!("@resource/{id}"),
                &format!("@resource/{}", scope.tenant),
                "RESOURCE_V1",
            )?
            .ok_or(StoreError::Denied)?;
        let resource = entry.value;
        let generation = ShipEnrollmentStore(self.reader().clone())
            .active_generation(snap, id)?
            .ok_or(StoreError::Denied)?;
        if !target_matches(
            draft,
            tool,
            scope.tenant,
            &resource,
            revision,
            &state,
            &generation,
        ) {
            return Err(StoreError::Denied);
        }
        let device_expiry = generation.expires_at.ok_or(StoreError::Denied)?;
        let binding = self.binding(snap, id)?.ok_or(StoreError::Denied)?.value;
        if !binding_matches(&binding, draft, scope.tenant, scope.policy_revision) {
            return Err(StoreError::Denied);
        }
        // This read revalidates the exact active generation, admin issuer
        // and spent installation token's explicit driver intention.
        let driver = self
            .file_driver_authorization_at(snap, &resource.record, &generation, checked)?
            .filter(|grant| grant.allows(Capability::FilesRead))
            .ok_or(StoreError::Denied)?;

        Ok(CurrentFileReadFacts {
            driver,
            device_expiry,
            issuer_expiry: binding.issuer.expires,
        })
    }

    pub fn review_new_v2_file_read_grant(
        &self,
        master: &ShipContext,
        contract: &TrustedFileReadContract<'_>,
        draft: &FileReadGrantDraft,
    ) -> Result<ReviewedFileReadGrant, StoreError> {
        if !draft_matches_contract(draft, contract) {
            return Err(StoreError::Denied);
        }
        let started = Instant::now();
        let started_at = clock()?;
        let scope = self.reader().scope;
        let snap = self.snapshot(draft.expected_fence)?;
        snap.domain
            .require_master(master)
            .map_err(|_| StoreError::Denied)?;
        let facts = self.current_file_read_grant_facts(&snap, draft, contract.tool, started_at)?;
        // No ACTIVE or revoked V1 row can replace this review. A grant ID
        // already present in storage is not a new grant draft.
        if self
            .rows()
            .read::<V2ResourceGrant>(
                &snap,
                &format!("@v2-resource-grant/{}", draft.resource.grant),
                &format!("@v2-resource-grants/{}", scope.tenant),
                GRANT_KIND,
            )?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        self.rows().recheck(&snap)?;
        let checked = clock()?;
        let valid_until = started_at
            .saturating_add(MAX_REVIEW_SECONDS)
            .min(draft.expires_at);
        if !review_window(started_at, valid_until, checked, started.elapsed())
            || !expiry_allowed(
                started_at,
                checked,
                draft.expires_at,
                facts.device_expiry,
                facts.issuer_expiry,
            )
        {
            return Err(StoreError::Denied);
        }
        Ok(ReviewedFileReadGrant {
            draft: draft.clone(),
            master: *master,
            tool: contract.tool.clone(),
            driver: facts.driver,
            started_at,
            started,
            valid_until,
        })
    }

    /// Review opt-in only. Re-read the same authority fence rather than
    /// converting the sealed value into a permission or extending its life.
    pub fn recheck_v2_file_read_grant_review(
        &self,
        contract: &TrustedFileReadContract<'_>,
        original: &ReviewedFileReadGrant,
    ) -> Result<(), StoreError> {
        let now = clock()?;
        if !review_window(
            original.started_at,
            original.valid_until,
            now,
            original.started.elapsed(),
        ) || &original.tool != contract.tool
        {
            return Err(StoreError::Denied);
        }
        let current =
            self.review_new_v2_file_read_grant(&original.master, contract, &original.draft)?;
        let ended = clock()?;
        if current.driver != original.driver
            || ended < now
            || !review_window(
                original.started_at,
                original.valid_until,
                ended,
                original.started.elapsed(),
            )
        {
            return Err(StoreError::Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::{
        common_authority::{ExecutionPolicy, Issuer},
        enrollment::Ceiling,
        inventory::{InventoryResource, ResourceType},
    };

    pub(super) fn fixture() -> (
        FileReadGrantDraft,
        ReadTool,
        Resource,
        Generation,
        RuntimeBinding,
    ) {
        let ship = Uuid::new_v4();
        let device = Uuid::new_v4();
        let connector = Uuid::new_v4();
        let generation_id = Uuid::new_v4();
        let kind = ResourceType {
            id: "server".into(),
            version: 1,
        };
        let tool = ReadTool {
            id: Uuid::new_v4(),
            resource_type: kind.clone(),
            version: 1,
            adapter: Uuid::new_v4(),
            adapter_version: 1,
            kind: OperationKind::FileRead,
            active: true,
        };
        let resource = Resource {
            record: InventoryResource {
                id: device,
                ship_id: ship,
                resource_type: kind,
                name: "fixture-only".into(),
                revision: 1,
            },
            origin: Origin::BroughtIn,
            active: true,
        };
        let generation = Generation {
            id: generation_id,
            ship,
            resource: device,
            connector,
            public_key: [7; 32],
            generation: 1,
            revision: 1,
            ceiling: Ceiling::from_permissions(true, false).unwrap(),
            active: true,
            expires_at: Some(330),
            install_token: Some(Uuid::new_v4()),
        };
        let draft = FileReadGrantDraft {
            expected_fence: 3,
            application: V2ApplicationPin {
                tenant: "fixture.tenant".into(),
                client: "fixture.terminal".into(),
                publisher: "fixture.publisher".into(),
                oauth_client: "fixture-oauth".into(),
                manifest_version: (NonZeroU32::MIN, 0, 0),
                manifest_fingerprint: [8; 32],
                release_manifest_sha256: [9; 32],
                deployment_revision: NonZeroU64::MIN,
            },
            app_link_revision: NonZeroU64::MIN,
            resource: V2ResourceGrantPin {
                grant: Uuid::new_v4(),
                capability: "fixture.capture".into(),
                operation: "read".into(),
                resource_scope: "fixture.exact-resource".into(),
                device,
                connector,
                connector_generation: NonZeroU64::MIN,
                grant_revision: NonZeroU64::MIN,
            },
            resource_revision: NonZeroU64::MIN,
            generation_id,
            generation_revision: NonZeroU64::MIN,
            device_key: [7; 32],
            expires_at: 310,
        };
        let binding = RuntimeBinding {
            id: Uuid::new_v4(),
            ship,
            resource: device,
            revision: 1,
            resource_revision: 1,
            connector,
            generation: 1,
            host_identity: [5; 32],
            issuer: Issuer {
                id: Uuid::new_v4(),
                ship,
                generation: 1,
                public_key: [8; 32],
                expires: 340,
                active: true,
            },
            policies: vec![ExecutionPolicy {
                ship,
                resource: device,
                capability: Capability::FilesRead,
                revision: 1,
                policy_revision: 2,
                max_lease_seconds: 30,
                concurrency_limit: 1,
                maintenance_allowed: false,
                active: true,
            }],
            active: true,
        };
        (draft, tool, resource, generation, binding)
    }

    #[test]
    fn exact_read_contract_does_not_grant_legacy_or_other_operation() {
        let (draft, tool, _, _, _) = fixture();
        let contract = |tool| TrustedFileReadContract {
            capability: "fixture.capture",
            operation: "read",
            resource_scope: "fixture.exact-resource",
            tool,
        };
        assert!(draft_matches_contract(&draft, &contract(&tool)));
        let mut altered = draft.clone();
        altered.resource.operation = "write".into();
        assert!(!draft_matches_contract(&altered, &contract(&tool)));
        altered = draft.clone();
        altered.resource.resource_scope = "different.device".into();
        assert!(!draft_matches_contract(&altered, &contract(&tool)));
        altered = draft.clone();
        altered.resource.grant_revision = NonZeroU64::new(2).unwrap();
        assert!(!draft_matches_contract(&altered, &contract(&tool)));
        let mut wrong_tool = tool.clone();
        wrong_tool.kind = OperationKind::FileStat;
        assert!(!draft_matches_contract(&draft, &contract(&wrong_tool)));
        let mut wrong_tool = tool.clone();
        wrong_tool.kind = OperationKind::FileUpload;
        assert!(!draft_matches_contract(&draft, &contract(&wrong_tool)));
    }

    #[test]
    fn original_device_token_generation_and_revision_are_exact() {
        let (draft, tool, resource, generation, _) = fixture();
        let ship = resource.record.ship_id;
        assert!(target_matches(
            &draft,
            &tool,
            ship,
            &resource,
            1,
            "ACTIVE",
            &generation
        ));
        assert!(!target_matches(
            &draft,
            &tool,
            Uuid::new_v4(),
            &resource,
            1,
            "ACTIVE",
            &generation
        ));
        assert!(!target_matches(
            &draft,
            &tool,
            ship,
            &resource,
            2,
            "ACTIVE",
            &generation
        ));
        for change in ["renewed", "key", "retired", "unlinked", "revision"] {
            let mut device = generation.clone();
            match change {
                "renewed" => device.id = Uuid::new_v4(),
                "key" => device.public_key = [57; 32],
                "retired" => device.active = false,
                "unlinked" => device.install_token = None,
                "revision" => device.revision += 1,
                _ => unreachable!(),
            }
            assert!(!target_matches(
                &draft, &tool, ship, &resource, 1, "ACTIVE", &device
            ));
        }
        assert!(!target_matches(
            &draft,
            &tool,
            ship,
            &resource,
            1,
            "REVOKED",
            &generation
        ));
    }

    #[test]
    fn deadline_and_live_read_policy_have_no_fallback() {
        let (draft, _, resource, _, mut binding) = fixture();
        let ship = resource.record.ship_id;
        assert!(binding_matches(&binding, &draft, ship, 2));
        assert!(!binding_matches(&binding, &draft, ship, 3));
        binding.policies[0].active = false;
        assert!(!binding_matches(&binding, &draft, ship, 2));
        assert!(expiry_allowed(10, 11, 310, 330, 340));
        assert!(!expiry_allowed(10, 11, 311, 330, 340));
        assert!(!expiry_allowed(10, 310, 310, 330, 340));
        assert!(!expiry_allowed(10, 9, 310, 330, 340));
        assert!(!expiry_allowed(10, 11, 310, 309, 340));
        assert!(!expiry_allowed(10, 11, 310, 330, 309));
        assert!(review_window(10, 20, 11, Duration::from_secs(1)));
        assert!(!review_window(10, 20, 11, Duration::from_secs(10)));
        assert!(!review_window(10, 20, 20, Duration::from_secs(1)));
    }
}
