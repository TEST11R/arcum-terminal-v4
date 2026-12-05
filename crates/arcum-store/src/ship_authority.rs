//! MAPT-003 native Ship membership snapshot reader. No writes or runtime admission.
//! The registry and connection location must come from trusted provisioning.
//! The pin does not expose column types in the endpoint; qualified provisioning
//! must create the exact table below. Policy revisions still require durable
//! authority fencing before a snapshot may authorize execution.
use crate::{
    mapper::{Protection, Purpose, RackIdentity, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    StoreError, LIST_LIMIT,
};
use arcum_domain::ship::{ShipMembership, ShipMemberships, ShipRole};
use libssdb::client::{
    decode_matches, Compare, Endpoint, Filter, Operation, Outcome, Profile, Scalar, ScalarRef,
    Session,
};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const MEMBERSHIP_TABLE: &str = "ship-memberships";
pub const MEMBERSHIP_COLUMNS: &[&str] = &["!text", "text", "text", "text", "text", "integer"];

/// Deliberately narrow reader for the target MAPT-003 provisioning fixture.
/// No mixed legacy catalog, unscoped access, session or mutation API.
#[derive(Clone)]
pub struct ShipAuthorityReader {
    scope: ScopeKey,
    session: Arc<Session>,
    wake: Arc<Mutex<Vec<Instant>>>,
}
impl ShipAuthorityReader {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        let route = registry.resolve(scope)?;
        crate::terminal_contract()?;
        let endpoint = Endpoint::read(connection).map_err(|_| StoreError::Contract)?;
        if route.protection == Protection::Critical || endpoint.profile == Profile::Vault {
            return Err(StoreError::Vault);
        }
        if scope.tenant.is_nil()
            || scope.policy_revision == 0
            || scope.purpose != Purpose::TenantAuthority
            || route.visibility != Visibility::Private
            || route.protection != Protection::Protected
            || endpoint.profile != Profile::Private
            || route.identity != RackIdentity::from_endpoint(&endpoint)
        {
            return Err(StoreError::Denied);
        }
        if endpoint.tables.len() != 2
            || !endpoint
                .tables
                .iter()
                .any(|t| t.name == "records" && t.columns == 2 && t.revision > 0)
            || !endpoint.tables.iter().any(|t| {
                t.name == MEMBERSHIP_TABLE
                    && usize::from(t.columns) == MEMBERSHIP_COLUMNS.len()
                    && t.revision > 0
            })
            || endpoint.request_bytes != crate::schema::REQUEST_BYTES
            || endpoint.output_bytes != crate::schema::OUTPUT_BYTES
            || endpoint.records != crate::schema::RECORD_BUDGET
        {
            return Err(StoreError::Contract);
        }
        let session = Session::open(connection).map_err(|_| StoreError::Contract)?;
        if session.endpoint() != &endpoint {
            return Err(StoreError::Denied);
        }
        Ok(Self {
            scope,
            session: Arc::new(session),
            wake: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// One native bounded match, not a paginated or partial authority snapshot.
    /// At the bound fail closed even if the result happens to be complete.
    pub fn memberships(&self, scope: ScopeKey) -> Result<ShipMemberships, StoreError> {
        if scope != self.scope {
            return Err(StoreError::Denied);
        }
        let table = self
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        {
            let mut calls = self.wake.lock().map_err(|_| StoreError::Denied)?;
            let now = Instant::now();
            calls.retain(|at| {
                now.duration_since(*at)
                    < Duration::from_millis(u64::from(crate::schema::WAKE_WINDOW_MS))
            });
            if calls.len() >= crate::schema::WAKE_MAXIMUM as usize {
                return Err(StoreError::Limit);
            }
            calls.push(now);
        }
        let ship = scope.tenant.to_string();
        let rows = match table
            .submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(&ship),
                    },
                    limit: LIST_LIMIT,
                },
            )
            .map_err(|_| StoreError::Denied)?
        {
            Outcome::Data { bytes, .. } => {
                decode_matches(&bytes).map_err(|_| StoreError::Decode)?
            }
            Outcome::Missing => return Err(StoreError::Denied),
            _ => return Err(StoreError::Decode),
        };
        if rows.len() >= usize::from(LIST_LIMIT) {
            return Err(StoreError::Limit);
        }
        let members = rows
            .iter()
            .map(|r| decode_membership(&r.values, scope.tenant))
            .collect::<Result<Vec<_>, _>>()?;
        ShipMemberships::validate(scope.tenant, scope.policy_revision, members)
            .map_err(|_| StoreError::Denied)
    }
}

fn decode_membership(values: &[Scalar], ship: Uuid) -> Result<ShipMembership, StoreError> {
    let [Scalar::Text(id), Scalar::Text(owner), Scalar::Text(user), Scalar::Text(role), Scalar::Text(state), Scalar::Integer(revision)] =
        values
    else {
        return Err(StoreError::Decode);
    };
    if owner != &ship.to_string() {
        return Err(StoreError::Denied);
    }
    let id = Uuid::parse_str(id).map_err(|_| StoreError::Decode)?;
    let user_id = Uuid::parse_str(user).map_err(|_| StoreError::Decode)?;
    let revision = u64::try_from(*revision).map_err(|_| StoreError::Decode)?;
    if id.is_nil() || user_id.is_nil() || revision == 0 {
        return Err(StoreError::Decode);
    }
    let role = match role.as_str() {
        "MASTER" => ShipRole::Master,
        "PILOT" => ShipRole::Pilot,
        _ => return Err(StoreError::Decode),
    };
    let active = match state.as_str() {
        "ACTIVE" => true,
        "REVOKED" => false,
        _ => return Err(StoreError::Decode),
    };
    Ok(ShipMembership {
        id,
        user_id,
        ship_id: ship,
        role,
        active,
        revision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decoder_rejects_wrong_scope_role_state_revision_and_nil() {
        let ship = Uuid::new_v4();
        let values = vec![
            Scalar::Text(Uuid::new_v4().to_string()),
            Scalar::Text(ship.to_string()),
            Scalar::Text(Uuid::new_v4().to_string()),
            Scalar::Text("MASTER".into()),
            Scalar::Text("ACTIVE".into()),
            Scalar::Integer(1),
        ];
        assert_eq!(
            decode_membership(&values, ship).unwrap().role,
            ShipRole::Master
        );
        assert!(decode_membership(&values, Uuid::new_v4()).is_err());
        for (i, v) in [
            (0, Scalar::Text(Uuid::nil().to_string())),
            (3, Scalar::Text("ADMIN".into())),
            (4, Scalar::Text("UNKNOWN".into())),
            (5, Scalar::Integer(0)),
            (5, Scalar::Integer(-1)),
        ] {
            let mut bad = values.clone();
            bad[i] = v;
            assert!(decode_membership(&bad, ship).is_err());
        }
    }
}
