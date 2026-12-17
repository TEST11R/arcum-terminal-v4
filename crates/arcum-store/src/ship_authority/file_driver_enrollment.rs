//! Distinct Terminal File Manager enrollment authority. This does not grant
//! POSIX access to any path, widen a device ceiling, or admit an operation.
use super::*;
use arcum_domain::{
    enrollment::{Ceiling, Generation},
    execution_authority::Capability,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileDriverScope {
    ReadOnly,
    ReadWrite,
}

impl FileDriverScope {
    pub(super) fn within(self, ceiling: &Ceiling) -> bool {
        ceiling.valid()
            && ceiling.capabilities.contains(&Capability::FilesRead)
            && (self == Self::ReadOnly
                || (!ceiling.read_only && ceiling.capabilities.contains(&Capability::FilesWrite)))
    }

    #[cfg(feature = "file-driver-enrollment-review")]
    fn allows(self, capability: Capability) -> bool {
        capability == Capability::FilesRead
            || (self == Self::ReadWrite && capability == Capability::FilesWrite)
    }
}

/// Created only from a valid explicit InstallToken scope and the exact
/// claimed device, in the same SSDB fence/commit as enrollment redemption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DriverGrant {
    pub(super) driver: FileDriverScope,
    pub(super) install_token: Uuid,
    pub(super) ship: Uuid,
    pub(super) resource: Uuid,
    pub(super) resource_revision: u64,
    pub(super) connector: Uuid,
    pub(super) device_public_key: [u8; 32],
    pub(super) generation_id: Uuid,
    pub(super) generation: u64,
    generation_revision: u64,
    pub(super) issuer: Uuid,
    pub(super) membership: Uuid,
    pub(super) membership_revision: u64,
    pub(super) policy_revision: u64,
    pub(super) expires_at: u64,
}

impl DriverGrant {
    pub(super) const KIND: &'static str = "TERMINAL_FILE_DRIVER_V1";

    pub(super) fn key(generation: Uuid) -> String {
        format!("@terminal-file-driver/{generation}")
    }

    pub(super) fn owner(ship: Uuid, resource: Uuid) -> String {
        format!("@terminal-file-driver/{ship}/{resource}")
    }

    pub(super) fn redeemed(
        driver: FileDriverScope,
        active: &Generation,
        resource_revision: u64,
        issuer: Uuid,
        membership: Uuid,
        membership_revision: u64,
        policy_revision: u64,
        expires_at: u64,
    ) -> Option<Self> {
        let install_token = active.install_token?;
        if !active.active
            || active.expires_at != Some(expires_at)
            || !driver.within(&active.ceiling)
            || [
                install_token,
                active.ship,
                active.resource,
                active.connector,
                active.id,
                issuer,
                membership,
            ]
            .iter()
            .any(Uuid::is_nil)
            || active.public_key == [0; 32]
            || [
                resource_revision,
                active.generation,
                active.revision,
                policy_revision,
                membership_revision,
                expires_at,
            ]
            .contains(&0)
        {
            return None;
        }
        Some(Self {
            driver,
            install_token,
            ship: active.ship,
            resource: active.resource,
            resource_revision,
            connector: active.connector,
            device_public_key: active.public_key,
            generation_id: active.id,
            generation: active.generation,
            generation_revision: active.revision,
            issuer,
            membership,
            membership_revision,
            policy_revision,
            expires_at,
        })
    }

    #[cfg(feature = "file-driver-enrollment-review")]
    fn matches(
        &self,
        resource: &arcum_domain::inventory::InventoryResource,
        active: &Generation,
        current_policy: u64,
        now: u64,
    ) -> bool {
        now < self.expires_at
            && self.policy_revision == current_policy
            && self.ship == resource.ship_id
            && self.resource == resource.id
            && self.resource_revision == resource.revision
            && Self::redeemed(
                self.driver,
                active,
                resource.revision,
                self.issuer,
                self.membership,
                self.membership_revision,
                current_policy,
                self.expires_at,
            )
            .as_ref()
                == Some(self)
    }
}

/// Opaque result of a fresh exact native read. This is not serialized to the
/// user, an OS privilege, or a credential that a driver can replay.
#[cfg(feature = "file-driver-enrollment-review")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDriverAuthorization(DriverGrant);

#[cfg(feature = "file-driver-enrollment-review")]
impl FileDriverAuthorization {
    pub fn allows(&self, capability: Capability) -> bool {
        self.0.driver.allows(capability)
    }

    pub(super) fn installed_binding(&self) -> &DriverGrant {
        &self.0
    }
}

#[cfg(feature = "file-driver-enrollment-review")]
impl super::runtime_registry::ShipRuntimeRegistry {
    /// Bridge availability checks the same authority fence as the authenticated
    /// workspace. Unset, revoked, mismatched and expired grants are unavailable.
    pub fn workspace_file_driver_authorization(
        &self,
        workspace: &super::workspace::Workspace,
        now: u64,
    ) -> Result<Option<FileDriverAuthorization>, StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        if snap.fence_version != workspace.fence {
            return Err(StoreError::Conflict);
        }
        let enrollment = super::enrollment::ShipEnrollmentStore(self.reader().clone());
        let active = enrollment.active_generation(&snap, workspace.resource.id)?;
        let result = match active {
            Some(g) => self.file_driver_authorization_at(&snap, &workspace.resource, &g, now)?,
            None => None,
        };
        self.rows().recheck(&snap)?;
        let checked = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| StoreError::Denied)?
            .as_secs();
        Ok(result.filter(|permit| checked >= now && checked < permit.0.expires_at))
    }

    pub(super) fn file_driver_authorization_at(
        &self,
        snap: &Snapshot,
        resource: &arcum_domain::inventory::InventoryResource,
        active: &Generation,
        now: u64,
    ) -> Result<Option<FileDriverAuthorization>, StoreError> {
        let scope = self.reader().scope;
        let Some((row, revision, state)) = self.rows().read::<DriverGrant>(
            snap,
            &DriverGrant::key(active.id),
            &DriverGrant::owner(scope.tenant, resource.id),
            DriverGrant::KIND,
        )?
        else {
            return Ok(None);
        };
        let exact = row.value;
        if state != "ACTIVE"
            || revision != 1
            || exact.ship != scope.tenant
            || !exact.matches(resource, active, scope.policy_revision, now)
        {
            return Ok(None);
        }
        let Ok(issuer) = snap.domain.select(exact.issuer) else {
            return Ok(None);
        };
        if snap.domain.require_master(&issuer).is_err()
            || issuer.membership_id() != exact.membership
            || issuer.membership_revision() != exact.membership_revision
            || issuer.policy_revision() != exact.policy_revision
            || !super::enrollment::ShipEnrollmentStore(self.reader().clone())
                .driver_install_intent_current(snap, &exact, now)?
        {
            return Ok(None);
        }
        Ok(Some(FileDriverAuthorization(exact)))
    }
}

#[cfg(all(test, feature = "file-driver-enrollment-review"))]
mod tests {
    use super::*;
    use arcum_domain::inventory::{InventoryResource, ResourceType};

    fn fixture() -> (InventoryResource, Generation, DriverGrant) {
        let ship = Uuid::new_v4();
        let id = Uuid::new_v4();
        let device = Generation {
            id: Uuid::new_v4(),
            ship,
            resource: id,
            connector: Uuid::new_v4(),
            public_key: [7; 32],
            generation: 3,
            revision: 1,
            ceiling: Ceiling::from_permissions(true, true).unwrap(),
            active: true,
            expires_at: Some(200),
            install_token: Some(Uuid::new_v4()),
        };
        let resource = InventoryResource {
            id,
            ship_id: ship,
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
            name: "test resource".into(),
            revision: 4,
        };
        let grant = DriverGrant::redeemed(
            FileDriverScope::ReadOnly,
            &device,
            resource.revision,
            Uuid::new_v4(),
            Uuid::new_v4(),
            2,
            5,
            200,
        )
        .unwrap();
        (resource, device, grant)
    }

    #[test]
    fn denies_retirement_rotation_revision_wrong_device_and_expiry() {
        let (mut resource, device, grant) = fixture();
        assert!(grant.matches(&resource, &device, 5, 100));
        assert!(!grant.matches(&resource, &device, 6, 100));
        assert!(!grant.matches(&resource, &device, 5, 200));
        let mut changed = device.clone();
        changed.active = false;
        assert!(!grant.matches(&resource, &changed, 5, 100));
        let mut changed = device.clone();
        changed.install_token = None;
        assert!(!grant.matches(&resource, &changed, 5, 100));
        let mut changed = device.clone();
        changed.generation += 1;
        assert!(!grant.matches(&resource, &changed, 5, 100));
        let mut changed = device.clone();
        changed.revision += 1;
        assert!(!grant.matches(&resource, &changed, 5, 100));
        let mut changed = device.clone();
        changed.id = Uuid::new_v4();
        assert!(!grant.matches(&resource, &changed, 5, 100));
        let mut changed = device.clone();
        changed.connector = Uuid::new_v4();
        assert!(!grant.matches(&resource, &changed, 5, 100));
        let mut changed = device.clone();
        changed.public_key[0] = 8;
        assert!(!grant.matches(&resource, &changed, 5, 100));
        resource.revision += 1;
        assert!(!grant.matches(&resource, &device, 5, 100));
        resource.revision -= 1;
        resource.ship_id = Uuid::new_v4();
        assert!(!grant.matches(&resource, &device, 5, 100));
    }

    #[test]
    fn scope_only_narrows_file_driver_and_never_supplies_os_permission() {
        let (_, mut device, grant) = fixture();
        let driver = FileDriverAuthorization(grant.clone());
        assert!(driver.allows(Capability::FilesRead));
        assert!(!driver.allows(Capability::FilesWrite));
        assert!(!driver.allows(Capability::TerminalOpen));
        assert!(!driver.allows(Capability::ScriptsRun));
        let mut write = grant.clone();
        write.driver = FileDriverScope::ReadWrite;
        assert!(FileDriverAuthorization(write).allows(Capability::FilesWrite));
        device.ceiling = Ceiling::from_permissions(true, false).unwrap();
        assert!(FileDriverScope::ReadOnly.within(&device.ceiling));
        assert!(!FileDriverScope::ReadWrite.within(&device.ceiling));
        assert!(DriverGrant::redeemed(
            FileDriverScope::ReadWrite,
            &device,
            grant.resource_revision,
            grant.issuer,
            grant.membership,
            grant.membership_revision,
            grant.policy_revision,
            grant.expires_at,
        )
        .is_none());
    }

    #[test]
    fn explicit_scope_declines_booleans_and_unknown_privilege_fields() {
        assert_eq!(
            serde_json::from_str::<FileDriverScope>(r#""read_only""#).unwrap(),
            FileDriverScope::ReadOnly
        );
        assert!(serde_json::from_str::<FileDriverScope>("true").is_err());
        assert!(serde_json::from_str::<FileDriverScope>(r#""root""#).is_err());
        assert!(serde_json::from_str::<FileDriverScope>(r#"{"sudo":true}"#).is_err());
    }
}
