//! Resource-specific workspace projection. Never grants execution; current
//! host observation, allocation, concurrency, lease and dispatch checks remain
//! required on every invocation. No unrelated resource metadata is returned.
use super::runtime_registry::{Catalog, Origin, ShipRuntimeRegistry};
use super::*;
use arcum_domain::{
    common_authority::Target,
    execution_authority::{Capability, Mode, MAX_LEASE_SECONDS},
    inventory::InventoryResource,
    organization::CollectionKind,
    typed_read::{ReadKind, ReadTool},
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Candidate,
    NoGrant,
    NoBinding,
    StaleBinding,
    NoEnrollment,
    PolicyBlocked,
    ModeBlocked,
    IssuerUnavailable,
    AllocationUnqualified,
    // Applied by the serving Bridge, not by the authority projection.
    ProviderUnavailable,
}
#[derive(Clone, Debug, Serialize)]
pub struct ToolView {
    pub id: Uuid,
    pub version: u64,
    pub operation: ReadKind,
    pub capability: Capability,
    pub grants: Vec<Uuid>,
    pub availability: Availability,
    pub valid_until: Option<u64>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Workspace {
    pub resource: InventoryResource,
    pub fence: u64,
    pub origin: &'static str,
    pub mode: &'static str,
    pub tools: Vec<ToolView>,
    pub visibility_expires: u64,
    pub server: Option<super::server::ServerView>,
}
fn cap(t: &ReadTool) -> Capability {
    match t.kind {
        ReadKind::TerminalOpen => Capability::TerminalOpen,
        ReadKind::HostFacts
        | ReadKind::ServerMetrics
        | ReadKind::ServerDescribe
        | ReadKind::ServiceStatus => Capability::InventoryRead,
        ReadKind::FileUpload
        | ReadKind::FileCreate
        | ReadKind::DirectoryCreate
        | ReadKind::DirectoryRemove
        | ReadKind::FileMove
        | ReadKind::FileReplace
        | ReadKind::FileSetMode
        | ReadKind::FileRemove => Capability::FilesWrite,
        ReadKind::FileRead | ReadKind::FileStat | ReadKind::DirectoryList => Capability::FilesRead,
    }
}
/// Consumed within one resolution only. Never reused across snapshots.
pub(super) struct OperationRows {
    pub resources: Vec<super::access::Stored<super::runtime_registry::Resource>>,
    pub binding: Option<super::runtime_registry::RuntimeBinding>,
    pub generation: Option<arcum_domain::enrollment::Generation>,
}

impl ShipRuntimeRegistry {
    /// One selected resource only; visibility requires an exact current
    /// InventoryRead grant. Discovery uses the same native fence as the
    /// binding, generation, policy and member-grant snapshots.
    pub fn workspace(
        &self,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        visibility: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<Workspace, StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        self.workspace_at(&snap, ctx, catalog, visibility, id, now)
    }

    /// Select the verified browser account from the same current snapshot as
    /// its resource view. The response still requires a final fence read.
    pub fn workspace_for_member(
        &self,
        user: Uuid,
        catalog: &Catalog<'_>,
        visibility: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<Workspace, StoreError> {
        self.workspace_with_member(user, catalog, visibility, id, now)
            .map(|(_, workspace)| workspace)
    }

    /// Use the same rechecked native fence for the actor and the workspace.
    pub fn workspace_with_member(
        &self,
        user: Uuid,
        catalog: &Catalog<'_>,
        visibility: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<(ShipContext, Workspace), StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        let ctx = snap.domain.select(user).map_err(|_| StoreError::Denied)?;
        let workspace = self.workspace_at(&snap, &ctx, catalog, visibility, id, now)?;
        Ok((ctx, workspace))
    }

    pub(super) fn workspace_at(
        &self,
        snap: &super::Snapshot,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        visibility: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<Workspace, StoreError> {
        self.workspace_rows(snap, ctx, catalog, visibility, id, now)
            .map(|(w, _)| w)
    }

    pub(super) fn workspace_rows(
        &self,
        snap: &super::Snapshot,
        ctx: &ShipContext,
        catalog: &Catalog<'_>,
        visibility: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<(Workspace, OperationRows), StoreError> {
        // The inspector does not publish relationships. Reuse one resource and
        // organization snapshot instead of expanding the whole Inventory graph
        // and then reading the same protected records again.
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let fence = snap.fence_version;
        let access = self.access_store();
        let grants = access.own_grants_at(snap, ctx, now)?;
        let visibility_grant = grants
            .iter()
            .find(|g| g.id == visibility && g.capability == Capability::InventoryRead)
            .ok_or(StoreError::Denied)?;
        let visibility_expires = visibility_grant.expires;
        let resources = self.resources(snap, catalog)?;
        let current = resources
            .iter()
            .find(|r| r.value.record.id == id && r.value.active)
            .ok_or(StoreError::Denied)?;
        let resource = current.value.record.clone();
        // Group membership is relevant only to group-targeted authority.
        // Ship/resource grants are exact independently of organizational labels.
        // Preserve the full organization validation whenever an eligible tool
        // or the visibility grant depends on a group.
        let needs_org = matches!(visibility_grant.target, Target::Group { .. })
            || grants.iter().any(|g| {
                matches!(g.target, Target::Group { .. })
                    && catalog.tools.iter().any(|t| {
                        cap(t) == g.capability && t.supports(&resource.resource_type, cap(t))
                    })
            });
        let org = if needs_org {
            let all: Vec<_> = resources.iter().map(|r| r.value.record.clone()).collect();
            Some(access.organization(snap, ctx, &all)?)
        } else {
            None
        };
        let matches = |target: Target| match target {
            Target::Ship => true,
            Target::Resource(r) => r == id,
            Target::Group {
                id: group,
                revision,
            } => org.as_ref().is_some_and(|org| {
                org.collections().iter().any(|c| {
                    c.id == group && c.kind == CollectionKind::Group && c.revision == revision
                }) && org.assignments().iter().any(|a| {
                    a.collection_id == group
                        && a.kind == CollectionKind::Group
                        && a.resource_id == id
                })
            }),
        };
        if !matches(visibility_grant.target) {
            return Err(StoreError::Denied);
        }
        let binding = self.binding(snap, id)?.map(|r| r.value);
        let mode = super::operating_policy::ShipPolicyStore(self.reader().clone()).mode_at(snap)?;
        let generation = super::enrollment::ShipEnrollmentStore(self.reader().clone())
            .active_generation(snap, id)?;
        let rental = matches!(current.value.origin, Origin::Rental { .. });
        let mut tools = Vec::new();
        for t in catalog
            .tools
            .iter()
            .filter(|t| t.supports(&resource.resource_type, cap(t)))
        {
            if catalog.tools.iter().filter(|x| x.id == t.id).count() != 1 {
                return Err(StoreError::Decode);
            }
            if tools.len() >= 64 {
                return Err(StoreError::Limit);
            }
            let capability = cap(t);
            let eligible: Vec<_> = grants
                .iter()
                .filter(|g| g.capability == capability && matches(g.target))
                .collect();
            let grant_expiry = eligible.iter().map(|g| g.expires).max();
            let policy = binding.as_ref().and_then(|b| {
                let mut p = b.policies.iter().filter(|p| p.capability == capability);
                let first = p.next()?;
                if p.next().is_some() {
                    None
                } else {
                    Some(first)
                }
            });
            let availability = if eligible.is_empty() {
                Availability::NoGrant
            } else if rental {
                Availability::AllocationUnqualified
            } else if binding.is_none() {
                Availability::NoBinding
            } else {
                let b = binding.as_ref().ok_or(StoreError::Decode)?;
                if !b.active
                    || b.resource_revision != resource.revision
                    || b.host_identity == [0; 32]
                {
                    Availability::StaleBinding
                } else if !generation.as_ref().is_some_and(|g| {
                    g.connector == b.connector
                        && g.generation == b.generation
                        && g.ceiling.capabilities.contains(&capability)
                        && (!g.ceiling.read_only || capability.read_only())
                }) {
                    Availability::NoEnrollment
                } else if !b.issuer.active
                    || b.issuer.ship != resource.ship_id
                    || now >= b.issuer.expires
                    || !catalog.issuers.contains(&b.issuer)
                    || catalog
                        .issuers
                        .iter()
                        .filter(|x| x.id == b.issuer.id)
                        .count()
                        != 1
                {
                    Availability::IssuerUnavailable
                } else if !policy.is_some_and(|p| {
                    p.active
                        && p.ship == resource.ship_id
                        && p.resource == id
                        && p.revision == b.revision
                        && p.policy_revision == ctx.policy_revision()
                        && p.max_lease_seconds > 0
                        && p.max_lease_seconds <= MAX_LEASE_SECONDS
                        && p.concurrency_limit > 0
                }) {
                    Availability::PolicyBlocked
                } else if mode.is_none()
                    || mode == Some(Mode::Locked)
                    || (mode == Some(Mode::Maintenance)
                        && !policy.is_some_and(|p| p.maintenance_allowed))
                {
                    Availability::ModeBlocked
                } else {
                    Availability::Candidate
                }
            };
            let valid_until = if matches!(availability, Availability::Candidate) {
                Some(
                    grant_expiry
                        .ok_or(StoreError::Decode)?
                        .min(visibility_expires)
                        .min(binding.as_ref().ok_or(StoreError::Decode)?.issuer.expires),
                )
            } else {
                None
            };
            tools.push(ToolView {
                id: t.id,
                version: t.version,
                operation: t.kind,
                capability,
                grants: eligible.iter().map(|g| g.id).collect(),
                availability,
                valid_until,
            });
        }
        tools.sort_by_key(|t| t.id);
        let server = self.server_view(snap, &resource, binding.as_ref(), generation.as_ref())?;
        self.rows().recheck(snap)?;
        Ok((
            Workspace {
                resource,
                fence,
                origin: if rental { "rental" } else { "brought_in" },
                mode: match mode {
                    Some(Mode::Ready) => "ready",
                    Some(Mode::Locked) => "locked",
                    Some(Mode::Maintenance) => "maintenance",
                    None => "uninitialized",
                },
                tools,
                visibility_expires,
                server,
            },
            OperationRows {
                resources,
                binding,
                generation,
            },
        ))
    }
}
