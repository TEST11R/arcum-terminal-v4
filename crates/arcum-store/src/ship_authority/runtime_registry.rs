//! Internal native runtime registry for brought-in resources and connector
//! read bindings. All writes are same-table CAS against Ship authority.
//! The platform qualification catalog remains independently trusted; no
//! customer-selected issuer or tool can extend its ceiling.
use super::access::{typed_row, NativeRows, Row, ShipAccessStore, Stored};
use super::leases::{ExecutionInput, Job, McpCall, ShipLeaseStore};
use super::*;
use arcum_domain::{
    common_authority::{
        AllocationPin, Connection, Connector, ExecutionPolicy, Issuer, Subject, Target, Tool,
    },
    enrollment::Generation,
    execution_authority::{Capability, CurrentAuthority, Lease, MAX_LEASE_SECONDS},
    inventory::{
        validate_inventory, InventoryResource, RelationRule, ResourceRelation, ResourceType,
    },
    organization::{CollectionKind, Organization},
    typed_read::{ReadDispatch, ReadRequest, ReadTool},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Origin {
    BroughtIn,
    Rental { allocation: Uuid },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub record: InventoryResource,
    pub origin: Origin,
    pub active: bool,
}
impl Resource {
    fn row(&self) -> Result<Row, StoreError> {
        typed_row(
            format!("@resource/{}", self.record.id),
            format!("@resource/{}", self.record.ship_id),
            "RESOURCE_V1",
            if self.active { "ACTIVE" } else { "INACTIVE" },
            self.record.revision,
            self,
        )
    }
}
#[derive(Serialize)]
pub struct InventoryProjection {
    pub ship: Uuid,
    pub fence: u64,
    pub resources: Vec<InventoryResource>,
    pub relations: Vec<ResourceRelation>,
    pub collections: Vec<InventoryCollection>,
}

#[derive(Serialize)]
pub struct InventoryCollection {
    id: Uuid,
    name: String,
    kind: CollectionKind,
    resources: Vec<Uuid>,
}

fn visible_collections(
    org: &Organization,
    visible: &HashSet<Uuid>,
    target: Target,
) -> Vec<InventoryCollection> {
    org.collections()
        .iter()
        .filter_map(|collection| {
            if collection.kind == CollectionKind::Group
                && !matches!(target, Target::Ship)
                && !matches!(target, Target::Group { id, .. } if id == collection.id)
            {
                return None;
            }
            let resources: Vec<_> = org
                .assignments()
                .iter()
                .filter(|a| {
                    a.collection_id == collection.id
                        && a.kind == collection.kind
                        && visible.contains(&a.resource_id)
                })
                .map(|a| a.resource_id)
                .collect();
            if resources.is_empty() {
                return None;
            }
            Some(InventoryCollection {
                id: collection.id,
                name: collection.name.clone(),
                kind: collection.kind,
                resources,
            })
        })
        .collect()
}

/// Host evidence is a short-lived signed statement from the enrolled device.
/// An independent trusted observer must additionally match the pinned host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostObservation {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub observed_at: u64,
    pub expires: u64,
}
pub fn observation_bytes(o: &HostObservation) -> Vec<u8> {
    let mut b = b"arcum-v4/host-observation/v1\0".to_vec();
    for id in [o.id, o.ship, o.resource, o.connector] {
        b.extend_from_slice(id.as_bytes());
    }
    for n in [o.generation, o.observed_at, o.expires] {
        b.extend_from_slice(&n.to_be_bytes());
    }
    b.extend_from_slice(&o.host_identity);
    b
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeBinding {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub revision: u64,
    pub resource_revision: u64,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub issuer: Issuer,
    pub policies: Vec<ExecutionPolicy>,
    pub active: bool,
}
impl RuntimeBinding {
    fn row(&self) -> Result<Row, StoreError> {
        typed_row(
            format!("@runtime-binding/{}", self.resource),
            format!("@runtime-binding/{}", self.ship),
            "RUNTIME_BINDING_V1",
            if self.active { "ACTIVE" } else { "INACTIVE" },
            self.revision,
            self,
        )
    }
}
/// An independently provisioned startup pin, not an execution permit.
pub struct StartupDevicePin<'a> {
    pub resource: &'a InventoryResource,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub device_key: [u8; 32],
    pub issuer_key: [u8; 32],
}

fn startup_device_pin_matches(
    ship: Uuid,
    pin: &StartupDevicePin<'_>,
    resource: &Resource,
    binding: &RuntimeBinding,
    enrolled: &Generation,
    now: u64,
) -> bool {
    !pin.resource.id.is_nil()
        && pin.resource.ship_id == ship
        && pin.resource.revision != 0
        && pin.resource.resource_type.id == "server"
        && pin.resource.resource_type.version != 0
        && resource.active
        && resource.origin == Origin::BroughtIn
        && &resource.record == pin.resource
        && binding.active
        && binding.ship == ship
        && binding.resource == pin.resource.id
        && binding.resource_revision == pin.resource.revision
        && !pin.connector.is_nil()
        && binding.connector == pin.connector
        && pin.generation != 0
        && binding.generation == pin.generation
        && pin.host_identity != [0; 32]
        && binding.host_identity == pin.host_identity
        && binding.issuer.ship == ship
        && !binding.issuer.id.is_nil()
        && binding.issuer.generation != 0
        && binding.issuer.active
        && now < binding.issuer.expires
        && pin.issuer_key != [0; 32]
        && binding.issuer.public_key == pin.issuer_key
        && enrolled.active
        && enrolled.ship == ship
        && enrolled.resource == pin.resource.id
        && enrolled.connector == pin.connector
        && enrolled.generation == pin.generation
        && pin.device_key != [0; 32]
        && enrolled.public_key == pin.device_key
        && enrolled.expires_at.is_none_or(|end| now < end)
}

/// Catalog inputs must be obtained through independently qualified platform
/// custody; this lab adapter does not expose catalog publication to Ships.
pub struct Catalog<'a> {
    pub types: &'a HashSet<ResourceType>,
    pub relations: &'a HashSet<RelationRule>,
    pub tools: &'a [ReadTool],
    pub issuers: &'a [Issuer],
}
#[derive(Clone, Debug)]
pub struct RegistryGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub resource: Option<Uuid>,
    pub revision: u64,
    pub expires: u64,
    pub active: bool,
}
pub(super) fn allowed(g: &RegistryGrant, ctx: &ShipContext, id: Uuid, now: u64) -> bool {
    !g.id.is_nil()
        && g.active
        && g.revision != 0
        && g.ship == ctx.ship_id()
        && g.membership == ctx.membership_id()
        && g.membership_revision == ctx.membership_revision()
        && g.policy_revision == ctx.policy_revision()
        && g.resource.is_none_or(|r| r == id)
        && now < g.expires
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    request: Uuid,
    actor: Uuid,
    resource: Uuid,
    action: String,
    revision: u64,
}
fn intent(
    scope: ScopeKey,
    request: Uuid,
    actor: Uuid,
    resource: Uuid,
    action: &str,
    revision: u64,
) -> Result<Row, StoreError> {
    if request.is_nil() {
        return Err(StoreError::Denied);
    }
    typed_row(
        format!("@registry-intent/{request}"),
        format!("@registry-intent/{}", scope.tenant),
        "REGISTRY_INTENT_V1",
        "COMMITTED",
        revision,
        &Intent {
            request,
            actor,
            resource,
            action: action.into(),
            revision,
        },
    )
}
#[derive(Clone)]
pub struct ShipRuntimeRegistry(ShipAccessStore);
impl ShipRuntimeRegistry {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAccessStore::open(registry, scope, connection)?))
    }
    pub(super) fn rows(&self) -> &NativeRows {
        &self.0 .0
    }
    pub(super) fn reader(&self) -> &ShipAuthorityReader {
        &self.rows().0
    }
    pub(super) fn snapshot(&self, expected: u64) -> Result<Snapshot, StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        if snap.fence_version != expected {
            return Err(StoreError::Conflict);
        }
        Ok(snap)
    }
    pub(super) fn resources(
        &self,
        snap: &Snapshot,
        catalog: &Catalog<'_>,
    ) -> Result<Vec<Stored<Resource>>, StoreError> {
        let ship = self.reader().scope.tenant;
        let rows =
            self.rows()
                .list::<Resource>(snap, &format!("@resource/{ship}"), "RESOURCE_V1")?;
        let mut stored = Vec::new();
        for (id, r, rev, state) in rows {
            let v = &r.value;
            if id != format!("@resource/{}", v.record.id)
                || v.record.ship_id != ship
                || v.record.revision != rev
                || state != if v.active { "ACTIVE" } else { "INACTIVE" }
                || matches!(v.origin,Origin::Rental{allocation} if allocation.is_nil())
            {
                return Err(StoreError::Decode);
            }
            stored.push(r);
        }
        let records: Vec<_> = stored.iter().map(|r| r.value.record.clone()).collect();
        validate_inventory(ship, catalog.types, &HashSet::new(), &records, &[])
            .map_err(|_| StoreError::Decode)?;
        Ok(stored)
    }
    pub(super) fn binding(
        &self,
        snap: &Snapshot,
        resource: Uuid,
    ) -> Result<Option<Stored<RuntimeBinding>>, StoreError> {
        let ship = self.reader().scope.tenant;
        let result = self.rows().read::<RuntimeBinding>(
            snap,
            &format!("@runtime-binding/{resource}"),
            &format!("@runtime-binding/{ship}"),
            "RUNTIME_BINDING_V1",
        )?;
        let Some((r, rev, state)) = result else {
            return Ok(None);
        };
        let b = &r.value;
        if b.ship != ship
            || b.resource != resource
            || b.id.is_nil()
            || b.revision != rev
            || state != if b.active { "ACTIVE" } else { "INACTIVE" }
        {
            return Err(StoreError::Decode);
        }
        Ok(Some(r))
    }
    /// Check a trusted deployment pin against one Ship authority snapshot.
    /// Returns neither a grant nor signing material. A later dispatch must
    /// still perform fresh membership, observation and operation checks.
    pub fn verify_startup_device_pin(&self, pin: &StartupDevicePin<'_>) -> Result<(), StoreError> {
        let reader = self.reader();
        let ship = reader.scope.tenant;
        if pin.resource.ship_id != ship || pin.resource.id.is_nil() {
            return Err(StoreError::Denied);
        }
        let snap = reader.snapshot(reader.scope)?;
        let id = pin.resource.id;
        let (resource, revision, state) = self
            .rows()
            .read::<Resource>(
                &snap,
                &format!("@resource/{id}"),
                &format!("@resource/{ship}"),
                "RESOURCE_V1",
            )?
            .ok_or(StoreError::Denied)?;
        if revision != resource.value.record.revision || state != "ACTIVE" {
            return Err(StoreError::Denied);
        }
        let binding = self.binding(&snap, id)?.ok_or(StoreError::Denied)?;
        let enrolled = super::enrollment::ShipEnrollmentStore(reader.clone())
            .active_generation(&snap, id)?
            .ok_or(StoreError::Denied)?;
        if !startup_device_pin_matches(
            ship,
            pin,
            &resource.value,
            &binding.value,
            &enrolled,
            resolution_time()?,
        ) {
            return Err(StoreError::Denied);
        }
        self.rows().recheck(&snap)
    }

    /// Add/rename/disable an existing brought-in identity. No host deletion,
    /// no ownership transfer, no unverified rental creation. Resource type is
    /// immutable in this adapter. New revisions fence old leases.
    pub fn put_resource(
        &self,
        ctx: &ShipContext,
        expected_fence: u64,
        grant: &RegistryGrant,
        catalog: &Catalog<'_>,
        request: Uuid,
        resource: Resource,
        expected_revision: Option<u64>,
        now: u64,
    ) -> Result<Resource, StoreError> {
        let snap = self.snapshot(expected_fence)?;
        let scope = self.reader().scope;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        let id = resource.record.id;
        if resource.record.ship_id != scope.tenant
            || !allowed(grant, ctx, id, now)
            || resource.origin != Origin::BroughtIn
        {
            return Err(StoreError::Denied);
        }
        let stored = self.resources(&snap, catalog)?;
        let old = stored.iter().find(|r| r.value.record.id == id);
        match (old, expected_revision) {
            (None, None) if resource.record.revision == 1 && resource.active => (),
            (Some(r), Some(rev))
                if r.value.record.revision == rev
                    && r.value.origin == resource.origin
                    && r.value.record.resource_type == resource.record.resource_type
                    && rev.checked_add(1) == Some(resource.record.revision) =>
            {
                ()
            }
            _ => return Err(StoreError::Conflict),
        }
        let mut candidate: Vec<_> = stored
            .iter()
            .filter(|r| r.value.record.id != id)
            .map(|r| r.value.record.clone())
            .collect();
        candidate.push(resource.record.clone());
        if candidate.len() >= usize::from(LIST_LIMIT) {
            return Err(StoreError::Limit);
        }
        validate_inventory(
            scope.tenant,
            catalog.types,
            &HashSet::new(),
            &candidate,
            &[],
        )
        .map_err(|_| StoreError::Denied)?;
        let event = intent(
            scope,
            request,
            ctx.user_id(),
            id,
            "PUT_RESOURCE",
            resource.record.revision,
        )?;
        match old {
            Some(r) => self.rows().commit(
                &snap,
                vec![(r.row, r.version, resource.row()?)],
                vec![event],
            )?,
            None => self
                .rows()
                .commit(&snap, vec![], vec![resource.row()?, event])?,
        }
        Ok(resource)
    }
    /// Trusted qualified connector binding. All execution policies must be
    /// declared by the exact type and adapter, and refer to this current resource.
    pub fn put_binding(
        &self,
        ctx: &ShipContext,
        expected_fence: u64,
        grant: &RegistryGrant,
        catalog: &Catalog<'_>,
        request: Uuid,
        binding: RuntimeBinding,
        expected_revision: Option<u64>,
        now: u64,
    ) -> Result<(), StoreError> {
        let snap = self.snapshot(expected_fence)?;
        let scope = self.reader().scope;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        let resources = self.resources(&snap, catalog)?;
        let r = resources
            .iter()
            .find(|r| r.value.record.id == binding.resource)
            .ok_or(StoreError::Missing)?;
        if !allowed(grant, ctx, binding.resource, now)
            || !r.value.active
            || binding.ship != scope.tenant
            || binding.resource_revision != r.value.record.revision
            || binding.id.is_nil()
            || binding.connector.is_nil()
            || binding.generation == 0
            || binding.host_identity == [0; 32]
            || binding.issuer.ship != scope.tenant
            || !binding.issuer.active
            || binding.issuer.expires <= now
            || binding.issuer.id.is_nil()
            || binding.issuer.generation == 0
            || binding.issuer.public_key == [0; 32]
            || catalog
                .issuers
                .iter()
                .filter(|i| i.id == binding.issuer.id)
                .count()
                != 1
            || !catalog.issuers.contains(&binding.issuer)
            || binding.policies.is_empty()
            || binding.policies.len() > 3
        {
            return Err(StoreError::Denied);
        }
        for (idx, p) in binding.policies.iter().enumerate() {
            if p.ship != scope.tenant
                || p.resource != binding.resource
                || p.policy_revision != scope.policy_revision
                || p.revision != binding.revision
                || !catalog.tools.iter().any(|t| {
                    t.supports(&r.value.record.resource_type, p.capability)
                        && catalog.tools.iter().filter(|x| x.id == t.id).count() == 1
                })
                || p.max_lease_seconds == 0
                || p.max_lease_seconds > MAX_LEASE_SECONDS
                || p.concurrency_limit == 0
                || p.concurrency_limit > 32
                || binding.policies[..idx]
                    .iter()
                    .any(|x| x.capability == p.capability)
            {
                return Err(StoreError::Denied);
            }
        }
        let (generation, fence) = super::enrollment::ShipEnrollmentStore(self.reader().clone())
            .current_generation(ctx, binding.resource)?;
        let g = generation.ok_or(StoreError::Denied)?;
        if fence != snap.fence_version
            || g.connector != binding.connector
            || g.generation != binding.generation
            || (g.ceiling.read_only && binding.policies.iter().any(|p| !p.capability.read_only()))
            || binding
                .policies
                .iter()
                .any(|p| !g.ceiling.capabilities.contains(&p.capability))
        {
            return Err(StoreError::Denied);
        }
        let old = self.binding(&snap, binding.resource)?;
        match (&old, expected_revision) {
            (None, None) if binding.revision == 1 => (),
            (Some(r), Some(rev))
                if r.value.revision == rev
                    && r.value.id == binding.id
                    && rev.checked_add(1) == Some(binding.revision) =>
            {
                ()
            }
            _ => return Err(StoreError::Conflict),
        }
        let event = intent(
            scope,
            request,
            ctx.user_id(),
            binding.resource,
            "PUT_BINDING",
            binding.revision,
        )?;
        match old {
            Some(r) => {
                self.rows()
                    .commit(&snap, vec![(r.row, r.version, binding.row()?)], vec![event])
            }
            None => self
                .rows()
                .commit(&snap, vec![], vec![binding.row()?, event]),
        }
    }
    /// Internal trusted resource view; never use as a public listing without
    /// applying per-resource visibility and grants. It includes inactive IDs.
    /// Authenticated Ship mode projection. Missing policy does not mean READY.
    pub fn operating_mode(&self, ctx: &ShipContext) -> Result<&'static str, StoreError> {
        use arcum_domain::execution_authority::Mode;
        let (p, _) = super::operating_policy::ShipPolicyStore(self.reader().clone()).load(ctx)?;
        Ok(match p.mode {
            Mode::Ready => "READY",
            Mode::Locked => "LOCKED",
            Mode::Maintenance => "MAINTENANCE",
        })
    }
    /// Load the verified account's Ship and mode under one current fence.
    /// As with operating_mode, an uninitialized policy is not a valid view.
    pub fn member_operating_mode(
        &self,
        authenticated_user: Uuid,
    ) -> Result<(ShipContext, &'static str), StoreError> {
        use arcum_domain::execution_authority::Mode;
        let snap = self.reader().snapshot(self.reader().scope)?;
        let ctx = snap
            .domain
            .select(authenticated_user)
            .map_err(|_| StoreError::Denied)?;
        let mode = super::operating_policy::ShipPolicyStore(self.reader().clone())
            .mode_at(&snap)?
            .ok_or(StoreError::Denied)?;
        self.rows().recheck(&snap)?;
        let label = match mode {
            Mode::Ready => "READY",
            Mode::Locked => "LOCKED",
            Mode::Maintenance => "MAINTENANCE",
        };
        Ok((ctx, label))
    }

    /// Dashboard startup reads the mode and own grants under one membership
    /// snapshot and one final native fence, without persisting or caching authority.
    pub fn member_bootstrap(
        &self,
        user: Uuid,
        now: u64,
    ) -> Result<
        (
            ShipContext,
            &'static str,
            Vec<arcum_domain::common_authority::Grant>,
            u64,
        ),
        StoreError,
    > {
        use arcum_domain::execution_authority::Mode;
        let snap = self.reader().snapshot(self.reader().scope)?;
        let ctx = snap.domain.select(user).map_err(|_| StoreError::Denied)?;
        let mode = super::operating_policy::ShipPolicyStore(self.reader().clone())
            .mode_at(&snap)?
            .ok_or(StoreError::Denied)?;
        let grants = self.access_store().own_grants_at(&snap, &ctx, now)?;
        self.rows().recheck(&snap)?;
        let label = match mode {
            Mode::Ready => "READY",
            Mode::Locked => "LOCKED",
            Mode::Maintenance => "MAINTENANCE",
        };
        Ok((ctx, label, grants, snap.fence_version))
    }

    pub fn select_member(&self, authenticated_user: Uuid) -> Result<ShipContext, StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        let ctx = snap
            .domain
            .select(authenticated_user)
            .map_err(|_| StoreError::Denied)?;
        self.rows().recheck(&snap)?;
        Ok(ctx)
    }
    /// A member's grant-filtered Inventory projection, not a complete RACK dump.
    pub fn visible_inventory(
        &self,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        grant_id: Uuid,
        now: u64,
    ) -> Result<(Vec<InventoryResource>, Vec<ResourceRelation>, u64), StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        let view = self.visible_inventory_at(&snap, ctx, catalog, grant_id, now)?;
        Ok((view.resources, view.relations, view.fence))
    }

    pub fn visible_inventory_for_member(
        &self,
        user: Uuid,
        catalog: &Catalog<'_>,
        grant_id: Uuid,
        now: u64,
    ) -> Result<(Vec<InventoryResource>, Vec<ResourceRelation>, u64, Uuid), StoreError> {
        let view = self.inventory_projection_for_member(user, catalog, grant_id, now)?;
        Ok((view.resources, view.relations, view.fence, view.ship))
    }

    pub fn inventory_projection_for_member(
        &self,
        user: Uuid,
        catalog: &Catalog<'_>,
        grant_id: Uuid,
        now: u64,
    ) -> Result<InventoryProjection, StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        let ctx = snap.domain.select(user).map_err(|_| StoreError::Denied)?;
        self.visible_inventory_at(&snap, &ctx, catalog, grant_id, now)
    }

    fn visible_inventory_at(
        &self,
        snap: &Snapshot,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        grant_id: Uuid,
        now: u64,
    ) -> Result<InventoryProjection, StoreError> {
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let g = self.0.grant(snap, grant_id)?.value;
        let grant = g.grant;
        if g.source.is_some()
            || !grant.active
            || grant.ship != ctx.ship_id()
            || grant.subject != Subject::Member(ctx.membership_id())
            || grant.subject_revision != ctx.membership_revision()
            || grant.policy_revision != ctx.policy_revision()
            || grant.capability != Capability::InventoryRead
            || now >= grant.expires
        {
            return Err(StoreError::Denied);
        }
        let resources = self.resources(snap, catalog)?;
        let relations = self.relations(snap, catalog, &resources)?;
        let all: Vec<_> = resources.iter().map(|r| r.value.record.clone()).collect();
        let org = self.0.organization(snap, ctx, &all)?;
        if let Target::Group { id, revision } = grant.target {
            if !org
                .collections()
                .iter()
                .any(|g| g.id == id && g.kind == CollectionKind::Group && g.revision == revision)
            {
                return Err(StoreError::Denied);
            }
        }
        let mut visible: Vec<_> = resources
            .into_iter()
            .filter(|r| r.value.active)
            .map(|r| r.value.record)
            .filter(|r| match grant.target {
                Target::Ship => true,
                Target::Resource(id) => r.id == id,
                Target::Group { id, .. } => org.assignments().iter().any(|a| {
                    a.kind == CollectionKind::Group
                        && a.collection_id == id
                        && a.resource_id == r.id
                }),
            })
            .collect();
        visible.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        self.rows().recheck(snap)?;
        let ids: HashSet<_> = visible.iter().map(|r| r.id).collect();
        let mut edges: Vec<_> = relations
            .into_iter()
            .filter(|r| {
                r.value.active
                    && ids.contains(&r.value.record.source)
                    && ids.contains(&r.value.record.target)
            })
            .map(|r| r.value.record)
            .collect();
        edges.sort_by_key(|e| e.id);
        let collections = visible_collections(&org, &ids, grant.target);
        Ok(InventoryProjection {
            ship: ctx.ship_id(),
            fence: snap.fence_version,
            resources: visible,
            relations: edges,
            collections,
        })
    }
    /// Verify a passive sample on one native snapshot. This never grants
    /// execution, even to an enrolled device in a READY Ship.
    pub fn verify_server_observation(
        &self,
        master: Uuid,
        catalog: &Catalog<'_>,
        observation: &arcum_domain::server::Observation,
        now: u64,
    ) -> Result<(), StoreError> {
        let reader = self.reader();
        if observation.ship != reader.scope.tenant
            || observation.signing_bytes().is_none()
            || observation.observed_at > now.saturating_add(5)
            || now.saturating_sub(observation.observed_at) > 120
        {
            return Err(StoreError::Denied);
        }
        let snap = reader.snapshot(reader.scope)?;
        let ctx = snap.domain.select(master).map_err(|_| StoreError::Denied)?;
        snap.domain
            .require_master(&ctx)
            .map_err(|_| StoreError::Denied)?;
        if ctx.ship_id() != observation.ship
            || !self.resources(&snap, catalog)?.iter().any(|r| {
                r.value.active
                    && r.value.record.id == observation.resource
                    && r.value.record.resource_type.id == "server"
            })
        {
            return Err(StoreError::Denied);
        }
        let generation = super::enrollment::ShipEnrollmentStore(reader.clone())
            .active_generation(&snap, observation.resource)?;
        if !generation
            .as_ref()
            .is_some_and(|g| observation.verifies(g, now))
        {
            return Err(StoreError::Denied);
        }
        self.rows().recheck(&snap)
    }
    pub fn inventory_snapshot(
        &self,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
    ) -> Result<(Vec<Resource>, u64), StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let resources = self
            .resources(&snap, catalog)?
            .into_iter()
            .map(|r| r.value)
            .collect();
        self.rows().recheck(&snap)?;
        Ok((resources, snap.fence_version))
    }
    /// Resolve the current native registry. The observer is independent of the
    /// caller; neither a client-provided identity nor a self-report suffices.
    pub fn resolve_read(
        &self,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        query: &ReadQuery<'_>,
    ) -> Result<ResolvedRead, StoreError> {
        if !query.operation.capability().read_only() {
            return Err(StoreError::Denied);
        }
        self.resolve_operation(ctx, catalog, query)
    }
    /// Current typed operation registry, including explicit filesystem create.
    /// The original read entry point remains strictly read-only.
    pub fn resolve_operation(
        &self,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        query: &ReadQuery<'_>,
    ) -> Result<ResolvedRead, StoreError> {
        let started_at = resolution_started(query)?;
        let snap = self.reader().snapshot(self.reader().scope)?;
        self.resolve_operation_at(&snap, ctx, catalog, query, started_at, None)
    }

    /// Check member visibility and resolve the current terminal operation
    /// against the same native snapshot. Claim checks remain separate.
    pub fn resolve_visible_terminal(
        &self,
        user: Uuid,
        catalog: &Catalog<'_>,
        visibility: Uuid,
        query: &ReadQuery<'_>,
    ) -> Result<(ShipContext, super::workspace::Workspace, ResolvedRead), StoreError> {
        if query.operation.kind() != arcum_domain::typed_read::OperationKind::TerminalOpen {
            return Err(StoreError::Denied);
        }
        let started_at = resolution_started(query)?;
        let snap = self.reader().snapshot(self.reader().scope)?;
        let context = snap.domain.select(user).map_err(|_| StoreError::Denied)?;
        let (workspace, rows) = self.workspace_rows(
            &snap,
            &context,
            catalog,
            visibility,
            query.resource,
            query.now,
        )?;
        let resolved =
            self.resolve_operation_at(&snap, &context, catalog, query, started_at, Some(rows))?;
        Ok((context, workspace, resolved))
    }

    fn resolve_operation_at(
        &self,
        snap: &Snapshot,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        query: &ReadQuery<'_>,
        started_at: u64,
        rows: Option<super::workspace::OperationRows>,
    ) -> Result<ResolvedRead, StoreError> {
        let scope = self.reader().scope;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let (resources, checked) = match rows {
            Some(rows) => (rows.resources, Some((rows.binding, rows.generation))),
            None => (self.resources(snap, catalog)?, None),
        };
        let r = resources
            .iter()
            .find(|r| r.value.record.id == query.resource)
            .ok_or(StoreError::Missing)?
            .value
            .clone();
        let b = match &checked {
            Some((binding, _)) => binding.clone(),
            None => self.binding(snap, query.resource)?.map(|row| row.value),
        }
        .ok_or(StoreError::Denied)?;
        if !r.active
            || !b.active
            || b.resource_revision != r.record.revision
            || !catalog.issuers.contains(&b.issuer)
            || !b.issuer.active
            || query.now >= b.issuer.expires
            || catalog
                .issuers
                .iter()
                .filter(|i| i.id == b.issuer.id)
                .count()
                != 1
        {
            return Err(StoreError::Denied);
        }
        let mut tools = catalog.tools.iter().filter(|t| t.id == query.tool);
        let tool = tools.next().ok_or(StoreError::Denied)?;
        if tools.next().is_some() || !tool.matches(&r.record.resource_type, query.operation) {
            return Err(StoreError::Denied);
        }
        let cap = query.operation.capability();
        let mut policies = b.policies.iter().filter(|p| p.capability == cap);
        let p = policies.next().ok_or(StoreError::Denied)?.clone();
        if policies.next().is_some()
            || !p.active
            || p.revision != b.revision
            || p.policy_revision != scope.policy_revision
        {
            return Err(StoreError::Denied);
        }
        let g = match checked {
            Some((_, generation)) => generation,
            None => super::enrollment::ShipEnrollmentStore(self.reader().clone())
                .active_generation(snap, query.resource)?,
        }
        .ok_or(StoreError::Denied)?;
        let o = query.observation;
        if g.connector != b.connector
            || g.generation != b.generation
            || !g.ceiling.capabilities.contains(&cap)
            || (g.ceiling.read_only && !cap.read_only())
            || o.id.is_nil()
            || o.ship != scope.tenant
            || o.resource != query.resource
            || o.connector != g.connector
            || o.generation != g.generation
            || o.host_identity != b.host_identity
            || query.independent_host_identity != b.host_identity
            || o.observed_at > query.now
            || query.now >= o.expires
            || o.expires
                .checked_sub(o.observed_at)
                .is_none_or(|ttl| ttl > 120)
        {
            return Err(StoreError::Denied);
        }
        arcum_domain::verify_execution_outcome(
            &g.public_key,
            &observation_bytes(o),
            query.observation_signature,
        )
        .map_err(|_| StoreError::Denied)?;
        // Rental creation is not exposed. Only a qualified entitlement loader
        // can supply an active allocation matching an existing rental record.
        let allocation = match (&r.origin, query.allocation) {
            (Origin::BroughtIn, None) => None,
            (Origin::Rental { allocation }, Some(a))
                if *allocation == a.id
                    && a.ship == scope.tenant
                    && a.resource == query.resource
                    && a.active
                    && a.verified
                    && a.starts <= query.now
                    && query.now < a.expires =>
            {
                Some(a.clone())
            }
            _ => return Err(StoreError::Denied),
        };
        let parameters = query
            .operation
            .canonical_bytes()
            .map_err(|_| StoreError::Denied)?;
        let connector = Connector {
            id: g.connector,
            ship: scope.tenant,
            resource: query.resource,
            generation: g.generation,
            read_only: cap.read_only(),
            capabilities: vec![cap],
            active: true,
            valid_until: o.expires.min(g.expires_at.unwrap_or(u64::MAX)),
        };
        let connection = Connection {
            id: b.id,
            ship: scope.tenant,
            resource: query.resource,
            connector: g.connector,
            generation: g.generation,
            host_identity: b.host_identity,
            observed_host_identity: o.host_identity,
            allocation,
            revision: b.revision,
            active: true,
        };
        self.rows().recheck(snap)?;
        // The cache age starts when the checked snapshot is ready for use.
        // Keep the signed observation, issuer and allocation deadlines intact.
        let resolved_at = resolution_time()?;
        if resolved_at < started_at
            || resolved_at >= connector.valid_until
            || resolved_at >= b.issuer.expires
            || connection
                .allocation
                .as_ref()
                .is_some_and(|a| resolved_at >= a.expires)
        {
            return Err(StoreError::Denied);
        }
        Ok(ResolvedRead {
            store: self.lease_store(),
            fence: snap.fence_version,
            resources: resources.into_iter().map(|x| x.value.record).collect(),
            resource: r.record,
            execution: p,
            tool: Tool {
                id: tool.id,
                resource_type: tool.resource_type.clone(),
                version: tool.version,
                adapter: tool.adapter,
                adapter_version: tool.adapter_version,
                capability: cap,
                active: true,
            },
            connector,
            connection,
            issuer: b.issuer,
            parameters,
            qualified_tool: tool.clone(),
            operation: query.operation.clone(),
            grant: query.grant,
            job: query.job,
            resolved_at,
        })
    }
    pub fn access_store(&self) -> ShipAccessStore {
        self.0.clone()
    }
    pub fn lease_store(&self) -> ShipLeaseStore {
        ShipLeaseStore(self.0.clone())
    }
}
pub struct ReadQuery<'a> {
    pub resource: Uuid,
    pub tool: Uuid,
    pub grant: Uuid,
    pub job: Uuid,
    pub operation: &'a ReadRequest,
    pub observation: &'a HostObservation,
    pub observation_signature: &'a [u8; 64],
    pub independent_host_identity: [u8; 32],
    pub allocation: Option<&'a AllocationPin>,
    pub now: u64,
}
const RESOLUTION_FRESH_SECONDS: u64 = 5;

fn resolution_started(query: &ReadQuery<'_>) -> Result<u64, StoreError> {
    let started_at = resolution_time()?;
    if started_at < query.now || started_at - query.now > RESOLUTION_FRESH_SECONDS {
        return Err(StoreError::Denied);
    }
    Ok(started_at)
}

fn resolution_time() -> Result<u64, StoreError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| StoreError::Denied)
}

/// Non-public fields prevent construction from arbitrary request JSON.
/// Must be freshly resolved for each prepare/admit/dispatch call.
pub struct ResolvedRead {
    store: ShipLeaseStore,
    fence: u64,
    resources: Vec<InventoryResource>,
    resource: InventoryResource,
    execution: ExecutionPolicy,
    tool: Tool,
    connector: Connector,
    connection: Connection,
    issuer: Issuer,
    parameters: Vec<u8>,
    qualified_tool: ReadTool,
    operation: ReadRequest,
    grant: Uuid,
    job: Uuid,
    resolved_at: u64,
}
/// Inputs produced only by the native, already-claimed file read check.
/// Keeping the field constructor private prevents browser or wire JSON from
/// being deserialized as independent authority. Never serialize to Bridge.
pub struct ClaimedFileSnapshot {
    current: CurrentAuthority,
    resource: InventoryResource,
    qualified_tool: ReadTool,
    tool: Tool,
    connection: Connection,
    policy: ExecutionPolicy,
    checked_at: u64,
}

impl ClaimedFileSnapshot {
    /// Consume verified material inside a provisioned attestor. The attestor
    /// separately supplies the pinned dispatcher key and signed proof lifetime.
    pub fn into_parts(
        self,
    ) -> (
        CurrentAuthority,
        InventoryResource,
        ReadTool,
        Tool,
        Connection,
        ExecutionPolicy,
        u64,
    ) {
        (
            self.current,
            self.resource,
            self.qualified_tool,
            self.tool,
            self.connection,
            self.policy,
            self.checked_at,
        )
    }
}

impl ResolvedRead {
    pub fn operation(&self) -> &ReadRequest {
        &self.operation
    }
    fn dispatch(&self, job: Job, request: Uuid) -> Result<ReadDispatch, StoreError> {
        let envelope = ReadDispatch {
            lease: job.lease,
            operation: self.operation.clone(),
            request,
            job_revision: job.revision,
            claimed_at: job.dispatched_at.ok_or(StoreError::Decode)?,
        };
        envelope.signing_bytes().map_err(|_| StoreError::Decode)?;
        Ok(envelope)
    }
    fn input(&self) -> Result<ExecutionInput<'_>, StoreError> {
        let now = resolution_time()?;
        if now < self.resolved_at || now - self.resolved_at > RESOLUTION_FRESH_SECONDS {
            return Err(StoreError::Denied);
        }
        Ok(ExecutionInput {
            expected_fence: self.fence,
            resources: &self.resources,
            resource: &self.resource,
            resource_active: true,
            rented: self.connection.allocation.is_some(),
            execution: &self.execution,
            tool: &self.tool,
            connector: &self.connector,
            connection: &self.connection,
            issuer: &self.issuer,
            canonical_parameters: &self.parameters,
            grant: self.grant,
            job: self.job,
            now,
        })
    }
    pub fn lease_issuer_key(&self) -> [u8; 32] {
        self.issuer.public_key
    }
    pub fn verify_reply(
        &self,
        reply: &arcum_domain::read_wire::SignedReply,
        now: u64,
    ) -> Result<(), StoreError> {
        if reply.receipt.job != self.job || reply.receipt.ship != self.resource.ship_id {
            return Err(StoreError::Denied);
        }
        self.store.verify_read_reply(reply, now)
    }
    /// Completion is scoped to the exact job resolved by this registry.
    /// Call only after independently verifying terminal closure.
    pub fn confirm_reply(
        &self,
        request: Uuid,
        reply: &arcum_domain::read_wire::SignedReply,
        independently_closed: bool,
        now: u64,
    ) -> Result<Job, StoreError> {
        if reply.receipt.job != self.job || reply.receipt.ship != self.resource.ship_id {
            return Err(StoreError::Denied);
        }
        self.store
            .confirm_read_reply(request, reply, independently_closed, now)
    }
    /// Exact, still-active read claim for a provisioned attestation provider.
    /// Requires the authenticated actor and a fresh native registry resolution.
    /// Never use it to replay a stored dispatch or expose raw authority to UI.
    pub fn authorize_claimed_member_read(
        &self,
        ctx: &ShipContext,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
    ) -> Result<CurrentAuthority, StoreError> {
        if self.operation != dispatch.operation || !self.operation.capability().read_only() {
            return Err(StoreError::Denied);
        }
        self.store
            .claimed_read_member_authority(ctx, &self.input()?, dispatch, lease_signature, None)
    }

    /// Revalidate an exact already-claimed terminal operation, including its
    /// current device key. This is not a second dispatch or a lease renewal.
    pub fn authorize_claimed_member_terminal(
        &self,
        ctx: &ShipContext,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        worker_key: &[u8; 32],
    ) -> Result<CurrentAuthority, StoreError> {
        Ok(self
            .claimed_terminal_snapshot(ctx, dispatch, lease_signature, worker_key)?
            .current)
    }

    /// Terminal-specific native snapshot. The returned material is the same
    /// exact resource/tool/host policy shape as other attestation snapshots.
    /// No file scope, new claim or renewal is authorized here.
    pub fn claimed_terminal_snapshot(
        &self,
        ctx: &ShipContext,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        worker_key: &[u8; 32],
    ) -> Result<ClaimedFileSnapshot, StoreError> {
        if self.connection.allocation.is_some()
            || self.resource.resource_type.id != "server"
            || self.operation != dispatch.operation
            || self.operation.capability() != Capability::TerminalOpen
        {
            return Err(StoreError::Denied);
        }
        let input = self.input()?;
        let current = self.store.claimed_terminal_member_authority(
            ctx,
            &input,
            dispatch,
            lease_signature,
            worker_key,
        )?;
        let now = resolution_time()?;
        if now < input.now || now >= current.valid_until || now >= dispatch.lease.expires_at {
            return Err(StoreError::Denied);
        }
        Ok(ClaimedFileSnapshot {
            current,
            resource: self.resource.clone(),
            qualified_tool: self.qualified_tool.clone(),
            tool: self.tool.clone(),
            connection: self.connection.clone(),
            policy: self.execution.clone(),
            checked_at: now,
        })
    }

    /// Exact native snapshot for a provisioned file attestation service.
    /// Never authorize a stored dispatch to run again. Limited to member file
    /// reads; no writes, terminal, service mutation, MCP or rental operations.
    pub fn claimed_file_snapshot(
        &self,
        ctx: &ShipContext,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
    ) -> Result<ClaimedFileSnapshot, StoreError> {
        self.claimed_file_snapshot_for(ctx, dispatch, lease_signature, false, None)
    }

    /// Read attestation bound to the exact enrolled worker key on the claimed job.
    /// The key is supplied by trusted deployment custody, never by the request.
    pub fn claimed_file_read_snapshot_for_worker(
        &self,
        ctx: &ShipContext,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        worker_key: &[u8; 32],
    ) -> Result<ClaimedFileSnapshot, StoreError> {
        self.claimed_file_snapshot_for(ctx, dispatch, lease_signature, false, Some(worker_key))
    }

    /// Separate opt-in write attestation. Only bounded member filesystem
    /// operations on a brought-in Server, with the exact enrolled worker key.
    /// Does not claim or replay a job, and never grants shell/service access.
    pub fn claimed_file_write_snapshot(
        &self,
        ctx: &ShipContext,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        worker_key: &[u8; 32],
    ) -> Result<ClaimedFileSnapshot, StoreError> {
        self.claimed_file_snapshot_for(ctx, dispatch, lease_signature, true, Some(worker_key))
    }

    fn claimed_file_snapshot_for(
        &self,
        ctx: &ShipContext,
        dispatch: &ReadDispatch,
        lease_signature: &[u8; 64],
        write: bool,
        worker_key: Option<&[u8; 32]>,
    ) -> Result<ClaimedFileSnapshot, StoreError> {
        use arcum_domain::typed_read::OperationKind;
        let allowed = match write {
            false => matches!(
                self.operation.kind(),
                OperationKind::DirectoryList | OperationKind::FileRead | OperationKind::FileStat
            ),
            true => matches!(
                self.operation.kind(),
                OperationKind::FileUpload
                    | OperationKind::FileCreate
                    | OperationKind::DirectoryCreate
                    | OperationKind::DirectoryRemove
                    | OperationKind::FileMove
                    | OperationKind::FileReplace
                    | OperationKind::FileSetMode
                    | OperationKind::FileRemove
            ),
        };
        if self.connection.allocation.is_some()
            || self.resource.resource_type.id != "server"
            || self.operation != dispatch.operation
            || !allowed
        {
            return Err(StoreError::Denied);
        }
        let input = self.input()?;
        let current = if write {
            self.store.claimed_file_write_member_authority(
                ctx, &input, dispatch, lease_signature, worker_key.ok_or(StoreError::Denied)?,
            )?
        } else {
            self.store.claimed_read_member_authority(
                ctx, &input, dispatch, lease_signature, worker_key,
            )?
        };
        let checked_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| StoreError::Denied)?
            .as_secs();
        if checked_at < input.now
            || checked_at >= current.valid_until
            || checked_at >= dispatch.lease.expires_at
        {
            return Err(StoreError::Denied);
        }
        Ok(ClaimedFileSnapshot {
            current,
            resource: self.resource.clone(),
            qualified_tool: self.qualified_tool.clone(),
            tool: self.tool.clone(),
            connection: self.connection.clone(),
            policy: self.execution.clone(),
            checked_at,
        })
    }

    pub fn prepare_member(&self, ctx: &ShipContext) -> Result<CurrentAuthority, StoreError> {
        self.store.prepare_member(ctx, &self.input()?)
    }
    pub fn admit_member(
        &self,
        ctx: &ShipContext,
        lease: &Lease,
        sig: &[u8; 64],
    ) -> Result<Job, StoreError> {
        self.store.admit_member(ctx, &self.input()?, lease, sig)
    }
    /// Internal trusted member admission path; the signer receives only the
    /// exact fresh binding. A stale native fence cannot commit.
    pub fn admit_member_signed<E: From<StoreError>>(
        &self,
        ctx: &ShipContext,
        sign: impl FnOnce(&CurrentAuthority, u64) -> Result<(Lease, [u8; 64]), E>,
    ) -> Result<(Job, [u8; 64]), E> {
        self.store.admit_member_signed(ctx, self.input()?, sign)
    }
    pub fn claim_member(
        &self,
        ctx: &ShipContext,
        request: Uuid,
        sig: &[u8; 64],
    ) -> Result<ReadDispatch, StoreError> {
        let job =
            self.store
                .claim_read_member(ctx, &self.input()?, request, sig, &self.operation)?;
        self.dispatch(job, request)
    }
    pub fn prepare_mcp(&self, call: McpCall<'_>) -> Result<CurrentAuthority, StoreError> {
        self.store.prepare_mcp(&self.input()?, call)
    }
    pub fn admit_mcp(
        &self,
        call: McpCall<'_>,
        lease: &Lease,
        sig: &[u8; 64],
    ) -> Result<Job, StoreError> {
        self.store.admit_mcp(&self.input()?, call, lease, sig)
    }
    pub fn claim_mcp(
        &self,
        call: McpCall<'_>,
        request: Uuid,
        sig: &[u8; 64],
    ) -> Result<ReadDispatch, StoreError> {
        let job = self
            .store
            .claim_read_mcp(&self.input()?, call, request, sig, &self.operation)?;
        self.dispatch(job, request)
    }
}

pub type OperationQuery<'a> = ReadQuery<'a>;
pub type ResolvedOperation = ResolvedRead;

#[cfg(test)]
#[test]
fn startup_device_pin_rejects_stale_or_foreign_authority() {
    let ship = Uuid::new_v4();
    let server = Uuid::new_v4();
    let connector = Uuid::new_v4();
    let resource = Resource {
        active: true,
        origin: Origin::BroughtIn,
        record: InventoryResource {
            id: server,
            ship_id: ship,
            name: "lab".into(),
            revision: 3,
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
        },
    };
    let binding = RuntimeBinding {
        id: Uuid::new_v4(),
        ship,
        resource: server,
        revision: 1,
        resource_revision: 3,
        connector,
        generation: 4,
        host_identity: [1; 32],
        issuer: Issuer {
            id: Uuid::new_v4(),
            ship,
            generation: 1,
            public_key: [2; 32],
            active: true,
            expires: 20,
        },
        policies: vec![],
        active: true,
    };
    let enrolled = Generation {
        id: Uuid::new_v4(),
        ship,
        resource: server,
        connector,
        public_key: [3; 32],
        generation: 4,
        revision: 1,
        ceiling: arcum_domain::enrollment::Ceiling {
            read_only: true,
            capabilities: vec![Capability::FilesRead],
        },
        active: true,
        expires_at: Some(15),
        install_token: None,
    };
    let pin = StartupDevicePin {
        resource: &resource.record,
        connector,
        generation: 4,
        host_identity: [1; 32],
        device_key: [3; 32],
        issuer_key: [2; 32],
    };
    assert!(startup_device_pin_matches(ship, &pin, &resource, &binding, &enrolled, 14));
    assert!(!startup_device_pin_matches(ship, &pin, &resource, &binding, &enrolled, 15));
    assert!(!startup_device_pin_matches(Uuid::new_v4(), &pin, &resource, &binding, &enrolled, 14));
    let mut stale = binding.clone();
    stale.resource_revision = 2;
    assert!(!startup_device_pin_matches(ship, &pin, &resource, &stale, &enrolled, 14));
    let mut rotated = enrolled.clone();
    rotated.generation += 1;
    assert!(!startup_device_pin_matches(ship, &pin, &resource, &binding, &rotated, 14));
    rotated = enrolled.clone();
    rotated.public_key = [4; 32];
    assert!(!startup_device_pin_matches(ship, &pin, &resource, &binding, &rotated, 14));
    rotated = enrolled;
    rotated.active = false;
    assert!(!startup_device_pin_matches(ship, &pin, &resource, &binding, &rotated, 14));
}

#[cfg(test)]
#[test]
fn inventory_collections_project_only_authorized_membership_edges() {
    use arcum_domain::organization::{Assignment, Collection};

    let ship = Uuid::new_v4();
    let resource = |name: &str| InventoryResource {
        id: Uuid::new_v4(),
        ship_id: ship,
        name: name.into(),
        resource_type: ResourceType {
            id: "server".into(),
            version: 1,
        },
        revision: 1,
    };
    let visible = resource("visible");
    let hidden = resource("hidden");
    let collection = |name: &str, kind| Collection {
        id: Uuid::new_v4(),
        ship_id: ship,
        kind,
        name: name.into(),
        revision: 1,
    };
    let group = collection("visible-group", CollectionKind::Group);
    let other = collection("other-group", CollectionKind::Group);
    let label = collection("visible-label", CollectionKind::Label);
    let hidden_label = collection("hidden-label", CollectionKind::Label);
    let assignment = |resource: &InventoryResource, collection: &Collection| Assignment {
        id: Uuid::new_v4(),
        ship_id: ship,
        resource_id: resource.id,
        collection_id: collection.id,
        kind: collection.kind,
        revision: 1,
    };
    let org = Organization::from_snapshot(
        ship,
        1,
        1,
        &[visible.clone(), hidden.clone()],
        vec![
            group.clone(),
            other.clone(),
            label.clone(),
            hidden_label.clone(),
        ],
        vec![
            assignment(&visible, &group),
            assignment(&visible, &other),
            assignment(&hidden, &group),
            assignment(&visible, &label),
            assignment(&hidden, &hidden_label),
        ],
        vec![],
    )
    .unwrap();
    let view = visible_collections(
        &org,
        &HashSet::from([visible.id]),
        Target::Group {
            id: group.id,
            revision: 1,
        },
    );
    assert_eq!(
        view.iter().map(|c| c.id).collect::<HashSet<_>>(),
        HashSet::from([group.id, label.id])
    );
    assert!(view.iter().all(|c| c.resources == [visible.id]));
    let view = visible_collections(
        &org,
        &HashSet::from([visible.id]),
        Target::Resource(visible.id),
    );
    assert_eq!(view.len(), 1);
    assert_eq!(view[0].id, label.id);
}
