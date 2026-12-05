//! Native nested Inventory relationship adapter. The authoritative resource
//! identities are never deleted by relation changes. Both endpoints require
//! explicit current authorization, and containment graphs are validated before
//! CAS against the shared authority fence.
use super::access::{typed_row, Row, Stored};
use super::runtime_registry::{Catalog, Resource, ShipRuntimeRegistry};
use super::*;
use arcum_domain::inventory::{validate_inventory, RelationKind, ResourceRelation};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relation {
    pub record: ResourceRelation,
    pub active: bool,
}
impl Relation {
    fn row(&self) -> Result<Row, StoreError> {
        typed_row(
            format!("@relation/{}", self.record.id),
            format!("@relation/{}", self.record.ship_id),
            "RELATION_V1",
            if self.active { "ACTIVE" } else { "RETIRED" },
            self.record.revision,
            self,
        )
    }
}
#[derive(Clone, Debug)]
pub struct RelationGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub resource: Uuid,
    pub kind: RelationKind,
    pub add: bool,
    pub remove: bool,
    pub revision: u64,
    pub expires: u64,
    pub active: bool,
}
fn allows(
    g: &RelationGrant,
    ctx: &ShipContext,
    resource: Uuid,
    kind: RelationKind,
    add: bool,
    now: u64,
) -> bool {
    !g.id.is_nil()
        && g.active
        && g.revision != 0
        && g.ship == ctx.ship_id()
        && g.membership == ctx.membership_id()
        && g.membership_revision == ctx.membership_revision()
        && g.policy_revision == ctx.policy_revision()
        && g.resource == resource
        && g.kind == kind
        && now < g.expires
        && if add { g.add } else { g.remove }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationIntent {
    request: Uuid,
    actor: Uuid,
    relation: Uuid,
    revision: u64,
    active: bool,
}
impl ShipRuntimeRegistry {
    pub(super) fn relations(
        &self,
        snap: &Snapshot,
        catalog: &Catalog<'_>,
        resources: &[Stored<Resource>],
    ) -> Result<Vec<Stored<Relation>>, StoreError> {
        let ship = self.reader().scope.tenant;
        let rows =
            self.rows()
                .list::<Relation>(snap, &format!("@relation/{ship}"), "RELATION_V1")?;
        let mut stored = Vec::new();
        let mut ids = std::collections::HashSet::new();
        for (key, r, rev, state) in rows {
            let v = &r.value;
            let e = &v.record;
            if key != format!("@relation/{}", e.id)
                || e.ship_id != ship
                || e.id.is_nil()
                || e.revision != rev
                || e.source == e.target
                || !ids.insert(e.id)
                || state != if v.active { "ACTIVE" } else { "RETIRED" }
            {
                return Err(StoreError::Decode);
            }
            stored.push(r);
        }
        let vertices: Vec<_> = resources.iter().map(|r| r.value.record.clone()).collect();
        let edges: Vec<_> = stored
            .iter()
            .filter(|r| r.value.active)
            .map(|r| r.value.record.clone())
            .collect();
        validate_inventory(ship, catalog.types, catalog.relations, &vertices, &edges)
            .map_err(|_| StoreError::Decode)?;
        Ok(stored)
    }
    /// A new relation requires both endpoint grants. Retiring a relation never
    /// changes a host, enrollment, resource identity, ownership or billing.
    pub fn put_relation(
        &self,
        ctx: &ShipContext,
        expected_fence: u64,
        catalog: &Catalog<'_>,
        source_grant: &RelationGrant,
        target_grant: &RelationGrant,
        request: Uuid,
        relation: Relation,
        expected_revision: Option<u64>,
        source_revision: u64,
        target_revision: u64,
        now: u64,
    ) -> Result<Relation, StoreError> {
        let snap = self.snapshot(expected_fence)?;
        let scope = self.reader().scope;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        let e = &relation.record;
        if request.is_nil()
            || e.ship_id != scope.tenant
            || e.id.is_nil()
            || e.source == e.target
            || !allows(source_grant, ctx, e.source, e.kind, relation.active, now)
            || !allows(target_grant, ctx, e.target, e.kind, relation.active, now)
        {
            return Err(StoreError::Denied);
        }
        let resources = self.resources(&snap, catalog)?;
        let source = resources
            .iter()
            .find(|r| r.value.record.id == e.source)
            .ok_or(StoreError::Missing)?;
        let target = resources
            .iter()
            .find(|r| r.value.record.id == e.target)
            .ok_or(StoreError::Missing)?;
        if source.value.record.revision != source_revision
            || target.value.record.revision != target_revision
            || (relation.active && (!source.value.active || !target.value.active))
        {
            return Err(StoreError::Conflict);
        }
        let relations = self.relations(&snap, catalog, &resources)?;
        let old = relations.iter().find(|r| r.value.record.id == e.id);
        match (old, expected_revision) {
            (None, None) if relation.active && e.revision == 1 => (),
            (Some(old), Some(rev))
                if old.value.active
                    && !relation.active
                    && old.value.record.revision == rev
                    && rev.checked_add(1) == Some(e.revision)
                    && old.value.record.source == e.source
                    && old.value.record.target == e.target
                    && old.value.record.kind == e.kind =>
            {
                ()
            }
            _ => return Err(StoreError::Conflict),
        }
        if old.is_none() && relations.len() + 1 >= usize::from(LIST_LIMIT) {
            return Err(StoreError::Limit);
        }
        let vertices: Vec<_> = resources.iter().map(|r| r.value.record.clone()).collect();
        let mut edges: Vec<_> = relations
            .iter()
            .filter(|r| r.value.active && r.value.record.id != e.id)
            .map(|r| r.value.record.clone())
            .collect();
        if relation.active {
            edges.push(e.clone());
        }
        validate_inventory(
            scope.tenant,
            catalog.types,
            catalog.relations,
            &vertices,
            &edges,
        )
        .map_err(|_| StoreError::Denied)?;
        let event = typed_row(
            format!("@relation-intent/{request}"),
            format!("@relation-intent/{}", scope.tenant),
            "RELATION_INTENT_V1",
            "COMMITTED",
            e.revision,
            &RelationIntent {
                request,
                actor: ctx.user_id(),
                relation: e.id,
                revision: e.revision,
                active: relation.active,
            },
        )?;
        match old {
            Some(old) => self.rows().commit(
                &snap,
                vec![(old.row, old.version, relation.row()?)],
                vec![event],
            )?,
            None => self
                .rows()
                .commit(&snap, vec![], vec![relation.row()?, event])?,
        }
        Ok(relation)
    }
}
