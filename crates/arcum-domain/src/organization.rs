//! INV-03 / MAPT-016..020: Ship-owned organization mutation engine.
//! Operates on a trusted snapshot and returns a complete replacement candidate.
//! A native writer must CAS the snapshot and policy fence before publication.
//! No host, resource identity, billing, enrollment or execution state is changed.
use crate::{
    inventory::InventoryResource,
    ship::{ShipContext, ShipMemberships},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CollectionKind {
    Group,
    Label,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Collection {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub kind: CollectionKind,
    pub name: String,
    pub revision: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub resource_id: Uuid,
    pub collection_id: Uuid,
    pub kind: CollectionKind,
    pub revision: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LayoutOwner {
    Personal(Uuid),
    Shared,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LayoutItem {
    Resource(Uuid),
    Group(Uuid),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutEntry {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub owner: LayoutOwner,
    pub item: LayoutItem,
    pub position: u32,
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Ship,
    Resource(Uuid),
    Collection(CollectionKind, Uuid),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    CreateCollection(CollectionKind),
    RenameCollection,
    DeleteCollection,
    AddResource(CollectionKind),
    RemoveResource(CollectionKind),
    AddToCollection,
    RemoveFromCollection,
    Layout,
    SharedLayout,
}
/// Trusted grants, never deserialized from a request. A Ship-wide grant is
/// not silently substituted for a resource or collection-specific grant.
#[derive(Clone, Debug)]
pub struct OrganizationGrant {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub user_id: Uuid,
    pub membership_id: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub revision: u64,
    pub expires_at: u64,
    pub revoked: bool,
    pub action: Action,
    pub target: Target,
}

#[derive(Clone, Debug, Serialize)]
pub enum Change {
    Create {
        id: Uuid,
        kind: CollectionKind,
        name: String,
    },
    Rename {
        id: Uuid,
        kind: CollectionKind,
        revision: u64,
        name: String,
    },
    Delete {
        id: Uuid,
        kind: CollectionKind,
        revision: u64,
    },
    Assign {
        id: Uuid,
        kind: CollectionKind,
        resource: Uuid,
        resource_revision: u64,
        collection: Uuid,
        collection_revision: u64,
    },
    Unassign {
        id: Uuid,
        revision: u64,
        kind: CollectionKind,
        resource: Uuid,
        resource_revision: u64,
        collection: Uuid,
        collection_revision: u64,
    },
    Move {
        id: Uuid,
        owner: LayoutOwner,
        item: LayoutItem,
        item_revision: u64,
        entry_revision: Option<u64>,
        position: u32,
    },
    RemoveLayout {
        id: Uuid,
        owner: LayoutOwner,
        item: LayoutItem,
        item_revision: u64,
        entry_revision: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum OrganizationError {
    #[error("invalid organization record")]
    Invalid,
    #[error("resource, collection or membership outside current Ship")]
    Scope,
    #[error("stale revision")]
    Stale,
    #[error("explicit organization grant required")]
    Denied,
    #[error("duplicate organization identity or assignment")]
    Duplicate,
    #[error("collection is still referenced")]
    InUse,
    #[error("revision or capacity limit")]
    Limit,
}

#[derive(Clone, Debug)]
pub struct Organization {
    ship: Uuid,
    revision: u64,
    policy_revision: u64,
    collections: Vec<Collection>,
    assignments: Vec<Assignment>,
    layouts: Vec<LayoutEntry>,
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.trim() == name
        && name.len() <= 256
        && !name.chars().any(char::is_control)
}
fn bump(revision: u64) -> Result<u64, OrganizationError> {
    revision.checked_add(1).ok_or(OrganizationError::Limit)
}
fn expect_revision(actual: u64, expected: u64) -> Result<(), OrganizationError> {
    if actual == expected && expected != 0 {
        Ok(())
    } else {
        Err(OrganizationError::Stale)
    }
}
fn resource<'a>(
    ship: Uuid,
    resources: &'a [InventoryResource],
    id: Uuid,
) -> Result<&'a InventoryResource, OrganizationError> {
    resources
        .iter()
        .find(|r| r.id == id && r.ship_id == ship)
        .ok_or(OrganizationError::Scope)
}

impl Organization {
    pub fn from_snapshot(
        ship: Uuid,
        revision: u64,
        policy_revision: u64,
        resources: &[InventoryResource],
        collections: Vec<Collection>,
        assignments: Vec<Assignment>,
        layouts: Vec<LayoutEntry>,
    ) -> Result<Self, OrganizationError> {
        if ship.is_nil() || revision == 0 || policy_revision == 0 {
            return Err(OrganizationError::Invalid);
        }
        let mut resource_ids = HashSet::new();
        for r in resources {
            if r.ship_id != ship {
                return Err(OrganizationError::Scope);
            }
            if r.id.is_nil() || r.revision == 0 || !resource_ids.insert(r.id) {
                return Err(OrganizationError::Invalid);
            }
        }
        let mut ids = HashSet::new();
        let mut collections_by_kind = HashSet::new();
        for c in &collections {
            if c.ship_id != ship {
                return Err(OrganizationError::Scope);
            }
            if c.id.is_nil() || c.revision == 0 || !valid_name(&c.name) {
                return Err(OrganizationError::Invalid);
            }
            if !ids.insert(c.id) {
                return Err(OrganizationError::Duplicate);
            }
            collections_by_kind.insert((c.kind, c.id));
        }
        let mut pairs = HashSet::new();
        for a in &assignments {
            if a.ship_id != ship
                || !resource_ids.contains(&a.resource_id)
                || !collections_by_kind.contains(&(a.kind, a.collection_id))
            {
                return Err(OrganizationError::Scope);
            }
            if a.id.is_nil() || a.revision == 0 {
                return Err(OrganizationError::Invalid);
            }
            if !ids.insert(a.id) || !pairs.insert((a.kind, a.resource_id, a.collection_id)) {
                return Err(OrganizationError::Duplicate);
            }
        }
        let mut items = HashSet::new();
        for l in &layouts {
            if l.ship_id != ship {
                return Err(OrganizationError::Scope);
            }
            if l.id.is_nil()
                || l.revision == 0
                || matches!(l.owner, LayoutOwner::Personal(u) if u.is_nil())
            {
                return Err(OrganizationError::Invalid);
            }
            let exists = match l.item {
                LayoutItem::Resource(id) => resource_ids.contains(&id),
                LayoutItem::Group(id) => collections_by_kind.contains(&(CollectionKind::Group, id)),
            };
            if !exists {
                return Err(OrganizationError::Scope);
            }
            if !ids.insert(l.id) || !items.insert((l.owner, l.item)) {
                return Err(OrganizationError::Duplicate);
            }
        }
        Ok(Self {
            ship,
            revision,
            policy_revision,
            collections,
            assignments,
            layouts,
        })
    }

    pub fn ship_id(&self) -> Uuid {
        self.ship
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }
    pub fn collections(&self) -> &[Collection] {
        &self.collections
    }
    pub fn assignments(&self) -> &[Assignment] {
        &self.assignments
    }
    pub fn layouts(&self) -> &[LayoutEntry] {
        &self.layouts
    }

    /// A trusted snapshot can produce an ordered view for one user or shared
    /// scope. This method does not authorize reading other users' layouts.
    pub fn ordered_layout(&self, owner: LayoutOwner) -> Vec<&LayoutEntry> {
        let mut rows: Vec<_> = self.layouts.iter().filter(|l| l.owner == owner).collect();
        rows.sort_by_key(|l| (l.position, l.id));
        rows
    }
    fn collection(&self, kind: CollectionKind, id: Uuid) -> Result<&Collection, OrganizationError> {
        self.collections
            .iter()
            .find(|c| c.kind == kind && c.id == id)
            .ok_or(OrganizationError::Scope)
    }
    fn require(
        context: &ShipContext,
        grants: &[OrganizationGrant],
        action: Action,
        target: Target,
        now: u64,
    ) -> Result<(), OrganizationError> {
        if grants.iter().any(|g| {
            !g.id.is_nil()
                && !g.revoked
                && g.revision != 0
                && g.ship_id == context.ship_id()
                && g.user_id == context.user_id()
                && g.membership_id == context.membership_id()
                && g.membership_revision == context.membership_revision()
                && g.policy_revision == context.policy_revision()
                && now < g.expires_at
                && g.action == action
                && g.target == target
        }) {
            Ok(())
        } else {
            Err(OrganizationError::Denied)
        }
    }
    fn layout_target(
        &self,
        resources: &[InventoryResource],
        item: LayoutItem,
        revision: u64,
    ) -> Result<Target, OrganizationError> {
        match item {
            LayoutItem::Resource(id) => {
                expect_revision(resource(self.ship, resources, id)?.revision, revision)?;
                Ok(Target::Resource(id))
            }
            LayoutItem::Group(id) => {
                expect_revision(
                    self.collection(CollectionKind::Group, id)?.revision,
                    revision,
                )?;
                Ok(Target::Collection(CollectionKind::Group, id))
            }
        }
    }
    fn authorize_layout(
        &self,
        resources: &[InventoryResource],
        context: &ShipContext,
        grants: &[OrganizationGrant],
        owner: LayoutOwner,
        item: LayoutItem,
        item_revision: u64,
        now: u64,
    ) -> Result<(), OrganizationError> {
        match owner {
            LayoutOwner::Personal(user) if user == context.user_id() => (),
            LayoutOwner::Personal(_) => return Err(OrganizationError::Denied),
            LayoutOwner::Shared => {
                Self::require(context, grants, Action::SharedLayout, Target::Ship, now)?
            }
        }
        Self::require(
            context,
            grants,
            Action::Layout,
            self.layout_target(resources, item, item_revision)?,
            now,
        )
    }

    /// Apply a metadata change to a replacement candidate. Callers must commit
    /// against the expected native snapshot revision, resource/collection
    /// revisions, and grant/policy fence. Group assignment changes advance the
    /// policy revision, so subsequent old contexts cannot authorize changes.
    pub fn apply(
        &self,
        expected_revision: u64,
        memberships: &ShipMemberships,
        context: &ShipContext,
        resources: &[InventoryResource],
        grants: &[OrganizationGrant],
        change: Change,
        now: u64,
    ) -> Result<Self, OrganizationError> {
        memberships
            .revalidate(context)
            .map_err(|_| OrganizationError::Denied)?;
        if context.ship_id() != self.ship {
            return Err(OrganizationError::Scope);
        }
        expect_revision(self.revision, expected_revision)?;
        expect_revision(self.policy_revision, context.policy_revision())?;
        // Validate the whole authoritative resource view, including orphan checks.
        Self::from_snapshot(
            self.ship,
            self.revision,
            self.policy_revision,
            resources,
            self.collections.clone(),
            self.assignments.clone(),
            self.layouts.clone(),
        )?;
        let mut next = self.clone();
        let mut fence = false;
        match change {
            Change::Create { id, kind, name } => {
                Self::require(
                    context,
                    grants,
                    Action::CreateCollection(kind),
                    Target::Ship,
                    now,
                )?;
                next.collections.push(Collection {
                    id,
                    ship_id: self.ship,
                    kind,
                    name,
                    revision: 1,
                });
            }
            Change::Rename {
                id,
                kind,
                revision,
                name,
            } => {
                let current = self.collection(kind, id)?;
                expect_revision(current.revision, revision)?;
                Self::require(
                    context,
                    grants,
                    Action::RenameCollection,
                    Target::Collection(kind, id),
                    now,
                )?;
                let c = next
                    .collections
                    .iter_mut()
                    .find(|c| c.id == id)
                    .ok_or(OrganizationError::Scope)?;
                c.name = name;
                c.revision = bump(c.revision)?;
            }
            Change::Delete { id, kind, revision } => {
                expect_revision(self.collection(kind, id)?.revision, revision)?;
                Self::require(
                    context,
                    grants,
                    Action::DeleteCollection,
                    Target::Collection(kind, id),
                    now,
                )?;
                if self.assignments.iter().any(|a| a.collection_id == id)
                    || self.layouts.iter().any(|l| l.item == LayoutItem::Group(id))
                {
                    return Err(OrganizationError::InUse);
                }
                next.collections.retain(|c| c.id != id);
                fence = kind == CollectionKind::Group;
            }
            Change::Assign {
                id,
                kind,
                resource: r,
                resource_revision,
                collection,
                collection_revision,
            } => {
                expect_revision(
                    resource(self.ship, resources, r)?.revision,
                    resource_revision,
                )?;
                expect_revision(
                    self.collection(kind, collection)?.revision,
                    collection_revision,
                )?;
                Self::require(
                    context,
                    grants,
                    Action::AddResource(kind),
                    Target::Resource(r),
                    now,
                )?;
                Self::require(
                    context,
                    grants,
                    Action::AddToCollection,
                    Target::Collection(kind, collection),
                    now,
                )?;
                next.assignments.push(Assignment {
                    id,
                    ship_id: self.ship,
                    resource_id: r,
                    collection_id: collection,
                    kind,
                    revision: 1,
                });
                let c = next
                    .collections
                    .iter_mut()
                    .find(|c| c.id == collection)
                    .ok_or(OrganizationError::Scope)?;
                c.revision = bump(c.revision)?;
                fence = kind == CollectionKind::Group;
            }
            Change::Unassign {
                id,
                revision,
                kind,
                resource: r,
                resource_revision,
                collection,
                collection_revision,
            } => {
                expect_revision(
                    resource(self.ship, resources, r)?.revision,
                    resource_revision,
                )?;
                expect_revision(
                    self.collection(kind, collection)?.revision,
                    collection_revision,
                )?;
                let a = self
                    .assignments
                    .iter()
                    .find(|a| {
                        a.id == id
                            && a.kind == kind
                            && a.resource_id == r
                            && a.collection_id == collection
                    })
                    .ok_or(OrganizationError::Scope)?;
                expect_revision(a.revision, revision)?;
                Self::require(
                    context,
                    grants,
                    Action::RemoveResource(kind),
                    Target::Resource(r),
                    now,
                )?;
                Self::require(
                    context,
                    grants,
                    Action::RemoveFromCollection,
                    Target::Collection(kind, collection),
                    now,
                )?;
                next.assignments.retain(|a| a.id != id);
                let c = next
                    .collections
                    .iter_mut()
                    .find(|c| c.id == collection)
                    .ok_or(OrganizationError::Scope)?;
                c.revision = bump(c.revision)?;
                fence = kind == CollectionKind::Group;
            }
            Change::Move {
                id,
                owner,
                item,
                item_revision,
                entry_revision,
                position,
            } => {
                self.authorize_layout(resources, context, grants, owner, item, item_revision, now)?;
                match next
                    .layouts
                    .iter_mut()
                    .find(|l| l.owner == owner && l.item == item)
                {
                    Some(l) => {
                        if l.id != id {
                            return Err(OrganizationError::Scope);
                        }
                        expect_revision(
                            l.revision,
                            entry_revision.ok_or(OrganizationError::Stale)?,
                        )?;
                        l.position = position;
                        l.revision = bump(l.revision)?;
                    }
                    None => {
                        if entry_revision.is_some() {
                            return Err(OrganizationError::Stale);
                        }
                        next.layouts.push(LayoutEntry {
                            id,
                            ship_id: self.ship,
                            owner,
                            item,
                            position,
                            revision: 1,
                        });
                    }
                }
            }
            Change::RemoveLayout {
                id,
                owner,
                item,
                item_revision,
                entry_revision,
            } => {
                self.authorize_layout(resources, context, grants, owner, item, item_revision, now)?;
                let l = self
                    .layouts
                    .iter()
                    .find(|l| l.id == id && l.owner == owner && l.item == item)
                    .ok_or(OrganizationError::Scope)?;
                expect_revision(l.revision, entry_revision)?;
                next.layouts.retain(|l| l.id != id);
            }
        }
        next.revision = bump(self.revision)?;
        if fence {
            next.policy_revision = bump(self.policy_revision)?;
        }
        Self::from_snapshot(
            next.ship,
            next.revision,
            next.policy_revision,
            resources,
            next.collections,
            next.assignments,
            next.layouts,
        )
    }
}
