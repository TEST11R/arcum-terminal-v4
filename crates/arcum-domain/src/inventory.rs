//! MAP-006 typed Inventory validation. No execution, authority or persistence.
//! Only trusted scoped records may be passed to the validator.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceType {
    pub id: String,
    pub version: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryResource {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub resource_type: ResourceType,
    pub name: String,
    pub revision: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelationKind {
    Hosts,
    Runs,
    AttachedTo,
    DependsOn,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRelation {
    pub id: Uuid,
    pub ship_id: Uuid,
    pub source: Uuid,
    pub target: Uuid,
    pub kind: RelationKind,
    pub revision: u64,
}
/// Adapter registry policy: allowed source/target type and relation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelationRule {
    pub source: ResourceType,
    pub target: ResourceType,
    pub kind: RelationKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum InventoryError {
    #[error("invalid Inventory identity or relation")]
    Invalid,
    #[error("resource is outside the Ship or missing")]
    Scope,
    #[error("unknown resource type or unqualified relation")]
    Unsupported,
    #[error("duplicate resource or relation")]
    Duplicate,
    #[error("containment cycle")]
    Cycle,
}
fn valid_type(t: &ResourceType) -> bool {
    t.version > 0
        && !t.id.is_empty()
        && t.id.len() <= 64
        && t.id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}
/// Full trusted per-Ship snapshot validation. Containment edges Hosts/Runs
/// are directed parent->child. AttachedTo/DependsOn are not containment.
pub fn validate_inventory(
    ship: Uuid,
    registered: &HashSet<ResourceType>,
    rules: &HashSet<RelationRule>,
    resources: &[InventoryResource],
    relations: &[ResourceRelation],
) -> Result<(), InventoryError> {
    if ship.is_nil() {
        return Err(InventoryError::Invalid);
    }
    let mut by_id = HashMap::new();
    for r in resources {
        if r.ship_id != ship {
            return Err(InventoryError::Scope);
        }
        if r.id.is_nil()
            || r.revision == 0
            || r.name.trim().is_empty()
            || r.name.len() > 256
            || r.name.chars().any(char::is_control)
        {
            return Err(InventoryError::Invalid);
        }
        if !valid_type(&r.resource_type) || !registered.contains(&r.resource_type) {
            return Err(InventoryError::Unsupported);
        }
        if by_id.insert(r.id, &r.resource_type).is_some() {
            return Err(InventoryError::Duplicate);
        }
    }
    let mut ids = HashSet::new();
    let mut edges = HashSet::new();
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut incoming: HashMap<Uuid, usize> = by_id.keys().map(|id| (*id, 0)).collect();
    for e in relations {
        if e.ship_id != ship {
            return Err(InventoryError::Scope);
        }
        if e.id.is_nil() || e.revision == 0 || e.source == e.target {
            return Err(InventoryError::Invalid);
        }
        let source = by_id.get(&e.source).ok_or(InventoryError::Scope)?;
        let target = by_id.get(&e.target).ok_or(InventoryError::Scope)?;
        if !rules.contains(&RelationRule {
            source: (**source).clone(),
            target: (**target).clone(),
            kind: e.kind,
        }) {
            return Err(InventoryError::Unsupported);
        }
        if !ids.insert(e.id) || !edges.insert((e.source, e.target, e.kind)) {
            return Err(InventoryError::Duplicate);
        }
        if matches!(e.kind, RelationKind::Hosts | RelationKind::Runs) {
            children.entry(e.source).or_default().push(e.target);
            *incoming.get_mut(&e.target).ok_or(InventoryError::Scope)? += 1;
        }
    }
    // Iterative topological walk, no recursion on a user-controlled graph.
    let mut ready: Vec<Uuid> = incoming
        .iter()
        .filter_map(|(id, n)| (*n == 0).then_some(*id))
        .collect();
    let mut seen = 0;
    while let Some(id) = ready.pop() {
        seen += 1;
        if let Some(list) = children.get(&id) {
            for child in list {
                let n = incoming.get_mut(child).ok_or(InventoryError::Scope)?;
                *n -= 1;
                if *n == 0 {
                    ready.push(*child);
                }
            }
        }
    }
    if seen != resources.len() {
        return Err(InventoryError::Cycle);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ty(id: &str) -> ResourceType {
        ResourceType {
            id: id.into(),
            version: 1,
        }
    }
    fn r(s: Uuid, t: ResourceType) -> InventoryResource {
        InventoryResource {
            id: Uuid::new_v4(),
            ship_id: s,
            resource_type: t,
            name: "lab".into(),
            revision: 1,
        }
    }
    fn e(s: Uuid, a: Uuid, b: Uuid, k: RelationKind) -> ResourceRelation {
        ResourceRelation {
            id: Uuid::new_v4(),
            ship_id: s,
            source: a,
            target: b,
            kind: k,
            revision: 1,
        }
    }
    #[test]
    fn extensible_types_and_nested_resources() {
        let s = Uuid::new_v4();
        let a = r(s, ty("server"));
        let b = r(s, ty("database"));
        let c = r(s, ty("new-adapter"));
        let reg = HashSet::from([
            a.resource_type.clone(),
            b.resource_type.clone(),
            c.resource_type.clone(),
        ]);
        let rules = HashSet::from([RelationRule {
            source: a.resource_type.clone(),
            target: b.resource_type.clone(),
            kind: RelationKind::Hosts,
        }]);
        let edge = e(s, a.id, b.id, RelationKind::Hosts);
        assert!(validate_inventory(s, &reg, &rules, &[a, b, c], &[edge]).is_ok());
    }
    #[test]
    fn unknown_type_wrong_scope_and_unqualified_relation_denied() {
        let s = Uuid::new_v4();
        let a = r(s, ty("server"));
        let b = r(s, ty("database"));
        let reg = HashSet::from([a.resource_type.clone()]);
        assert_eq!(
            validate_inventory(s, &reg, &HashSet::new(), &[b.clone()], &[]),
            Err(InventoryError::Unsupported)
        );
        let reg = HashSet::from([a.resource_type.clone(), b.resource_type.clone()]);
        assert_eq!(
            validate_inventory(
                s,
                &reg,
                &HashSet::new(),
                &[a.clone(), b.clone()],
                &[e(s, a.id, b.id, RelationKind::Hosts)]
            ),
            Err(InventoryError::Unsupported)
        );
        let mut foreign = b.clone();
        foreign.ship_id = Uuid::new_v4();
        assert_eq!(
            validate_inventory(s, &reg, &HashSet::new(), &[a.clone(), foreign], &[]),
            Err(InventoryError::Scope)
        );
        assert_eq!(
            validate_inventory(
                s,
                &reg,
                &HashSet::new(),
                &[a.clone()],
                &[e(s, a.id, b.id, RelationKind::Hosts)]
            ),
            Err(InventoryError::Scope)
        );
    }
    #[test]
    fn cycles_and_duplicate_edges_denied() {
        let s = Uuid::new_v4();
        let a = r(s, ty("server"));
        let b = r(s, ty("server"));
        let reg = HashSet::from([a.resource_type.clone()]);
        let rules = HashSet::from([RelationRule {
            source: a.resource_type.clone(),
            target: b.resource_type.clone(),
            kind: RelationKind::Hosts,
        }]);
        let ab = e(s, a.id, b.id, RelationKind::Hosts);
        let ba = e(s, b.id, a.id, RelationKind::Hosts);
        assert_eq!(
            validate_inventory(s, &reg, &rules, &[a.clone(), b.clone()], &[ab.clone(), ba]),
            Err(InventoryError::Cycle)
        );
        assert_eq!(
            validate_inventory(
                s,
                &reg,
                &rules,
                &[a.clone(), b.clone()],
                &[ab.clone(), e(s, a.id, b.id, RelationKind::Hosts)]
            ),
            Err(InventoryError::Duplicate)
        );
        assert_eq!(
            validate_inventory(s, &reg, &rules, &[a.clone(), a], &[]),
            Err(InventoryError::Duplicate)
        );
    }
}
