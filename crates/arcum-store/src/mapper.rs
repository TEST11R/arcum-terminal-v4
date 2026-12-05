//! MAP-002: narrow, physically scoped registration reader.
//! This is not an authentication service, a migration adapter, or an OS permit.
//! A trusted control-plane caller must authenticate the principal before routing.
//! Only the PRIVATE tenant authority registration projection is enabled here.
use crate::{StoreError, LIST_LIMIT, TABLES};
use libssdb::client::{
    decode_matches, decode_scalars, Compare, Endpoint, Filter, Operation, Outcome, Profile, Scalar,
    ScalarRef, Session,
};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Visibility {
    Public,
    Shared,
    Private,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Protection {
    Standard,
    Protected,
    Critical,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Purpose {
    PublicCatalog,
    Platform,
    TenantObservation,
    TenantAuthority,
    TenantWork,
    SharedResource,
    Audit,
    TenantCritical,
    ShipCommercial,
    ProviderCapacity,
    PlatformAccounting,
    PlatformVerification,
    PlatformCases,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScopeKey {
    pub tenant: Uuid,
    pub purpose: Purpose,
    pub policy_revision: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecordRef {
    pub scope: ScopeKey,
    pub id: Uuid,
}

// Non-secret identity pins from trusted offline provisioning. No client-supplied
// paths or identifiers may construct a live route. Changing the engine policy
// or enrollment invalidates this descriptor until explicitly reprovisioned.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RackIdentity {
    pub building: [u8; 16],
    pub flat: [u8; 16],
    pub principal: [u8; 16],
    pub epoch: u64,
    pub policy_epoch: u64,
}
impl RackIdentity {
    pub fn from_endpoint(e: &Endpoint) -> Self {
        Self {
            building: e.building,
            flat: e.flat,
            principal: e.principal,
            epoch: e.epoch,
            policy_epoch: e.policy_epoch,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RackRoute {
    pub scope: ScopeKey,
    pub visibility: Visibility,
    pub protection: Protection,
    pub identity: RackIdentity,
}
impl RackRoute {
    fn check(self, e: &Endpoint) -> Result<(), StoreError> {
        if self.protection == Protection::Critical || e.profile == Profile::Vault {
            return Err(StoreError::Vault);
        }
        if self.scope.tenant.is_nil()
            || self.scope.policy_revision == 0
            || self.scope.purpose != Purpose::TenantAuthority
            || self.visibility != Visibility::Private
            || self.protection != Protection::Protected
            || e.profile != Profile::Private
            || self.identity != RackIdentity::from_endpoint(e)
        {
            return Err(StoreError::Denied);
        }
        // This phase provisions one narrowly catalogued registration RACK per
        // tenant, not an enrollment per request. The engine default records
        // table is unavoidable at this pin; it is never accessed by the mapper.
        if e.tables.len() != 2
            || !e
                .tables
                .iter()
                .any(|t| t.name == "records" && t.columns == 2 && t.revision > 0)
            || !e.tables.iter().any(|t| {
                t.name == "servers"
                    && t.columns as usize
                        == TABLES
                            .iter()
                            .find(|t| t.name == "servers")
                            .unwrap()
                            .columns
                            .len()
                    && t.revision > 0
            })
            || e.request_bytes != crate::schema::REQUEST_BYTES
            || e.output_bytes != crate::schema::OUTPUT_BYTES
            || e.records != crate::schema::RECORD_BUDGET
        {
            return Err(StoreError::Contract);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Registration {
    pub id: Uuid,
    pub name: String,
    pub revoked: bool,
}

/// Single-tenant process handle. No public API exposes Session, connection path,
/// unscoped rows, raw columns, credentials, or a write/activation method.
/// Clone shares the original immutable session and its single pacing budget.
#[derive(Clone)]
pub struct TenantMapper {
    route: RackRoute,
    session: Arc<Session>,
    wake: Arc<Mutex<Vec<Instant>>>,
}
impl TenantMapper {
    pub fn open(route: RackRoute, trusted_connection: &Path) -> Result<Self, StoreError> {
        crate::terminal_contract()?;
        let endpoint = Endpoint::read(trusted_connection).map_err(|_| StoreError::Contract)?;
        route.check(&endpoint)?;
        let session = Session::open(trusted_connection).map_err(|_| StoreError::Contract)?;
        if session.endpoint() != &endpoint {
            return Err(StoreError::Denied);
        }
        Ok(Self {
            route,
            session: Arc::new(session),
            wake: Arc::new(Mutex::new(Vec::new())),
        })
    }
    pub fn scope(&self) -> ScopeKey {
        self.route.scope
    }
    fn admit(&self) -> Result<(), StoreError> {
        let mut calls = self.wake.lock().map_err(|_| StoreError::Denied)?;
        let now = Instant::now();
        calls.retain(|at| {
            now.duration_since(*at) < Duration::from_millis(crate::schema::WAKE_WINDOW_MS as u64)
        });
        if calls.len() >= crate::schema::WAKE_MAXIMUM as usize {
            return Err(StoreError::Limit);
        }
        calls.push(now);
        Ok(())
    }
    fn scope_check(&self, caller: ScopeKey) -> Result<(), StoreError> {
        if caller != self.route.scope {
            return Err(StoreError::Denied);
        }
        Ok(())
    }
    pub fn list_registrations(
        &self,
        caller: ScopeKey,
        limit: u16,
    ) -> Result<Vec<Registration>, StoreError> {
        self.scope_check(caller)?;
        if limit == 0 || limit > LIST_LIMIT {
            return Err(StoreError::Limit);
        }
        let s = self
            .session
            .bind("servers")
            .map_err(|_| StoreError::Contract)?;
        let tenant = caller.tenant.to_string();
        self.admit()?;
        let result = s
            .submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(&tenant),
                    },
                    limit,
                },
            )
            .map_err(|_| StoreError::Denied)?;
        let rows = match result {
            Outcome::Missing => return Ok(Vec::new()),
            Outcome::Data { bytes, .. } => {
                decode_matches(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        rows.into_iter()
            .map(|row| decode_registration(&row.values, caller.tenant))
            .collect()
    }
    pub fn registration(
        &self,
        caller: ScopeKey,
        reference: RecordRef,
    ) -> Result<Option<Registration>, StoreError> {
        self.scope_check(caller)?;
        if reference.scope != caller || reference.id.is_nil() {
            return Err(StoreError::Denied);
        }
        let s = self
            .session
            .bind("servers")
            .map_err(|_| StoreError::Contract)?;
        self.admit()?;
        let Some(row) = s
            .locate(
                *Uuid::new_v4().as_bytes(),
                0,
                ScalarRef::Text(&reference.id.to_string()),
            )
            .map_err(|_| StoreError::Denied)?
        else {
            return Ok(None);
        };
        self.admit()?;
        match s
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3])
            .map_err(|_| StoreError::Denied)?
        {
            Outcome::Missing => Ok(None),
            Outcome::Data { bytes, .. } => {
                let record = decode_registration(
                    &decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
                    caller.tenant,
                )?;
                if record.id != reference.id {
                    return Err(StoreError::Denied);
                }
                Ok(Some(record))
            }
            _ => Err(StoreError::Decode),
        }
    }
}
fn decode_registration(values: &[Scalar], tenant: Uuid) -> Result<Registration, StoreError> {
    let [Scalar::Text(id), Scalar::Text(owner), Scalar::Text(name), Scalar::Integer(revoked)] =
        values
    else {
        return Err(StoreError::Decode);
    };
    if owner != &tenant.to_string() {
        return Err(StoreError::Denied);
    }
    let id = Uuid::parse_str(id).map_err(|_| StoreError::Decode)?;
    if id.is_nil() || !matches!(*revoked, 0 | 1) {
        return Err(StoreError::Decode);
    }
    Ok(Registration {
        id,
        name: name.clone(),
        revoked: *revoked == 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registration_projection_rejects_foreign_and_malformed_records() {
        let tenant = Uuid::new_v4();
        let id = Uuid::new_v4();
        let mut v = vec![
            Scalar::Text(id.to_string()),
            Scalar::Text(tenant.to_string()),
            Scalar::Text("host".into()),
            Scalar::Integer(0),
        ];
        assert_eq!(decode_registration(&v, tenant).unwrap().id, id);
        assert!(matches!(
            decode_registration(&v, Uuid::new_v4()),
            Err(StoreError::Denied)
        ));
        v[3] = Scalar::Integer(2);
        assert!(matches!(
            decode_registration(&v, tenant),
            Err(StoreError::Decode)
        ));
    }
}
