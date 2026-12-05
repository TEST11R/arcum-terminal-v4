//! Explicit, isolated PRIVATE/PROTECTED commercial lab RACK. The existing
//! Ship authority reader cannot open these routes. No cross-RACK transaction
//! is represented here. Provision table and fence offline; never auto-DDL.
use crate::{
    mapper::{Protection, Purpose, RackIdentity, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    StoreError, LIST_LIMIT,
};
use libssdb::client::{
    decode_matches, decode_scalars, Change, Compare, Endpoint, Filter, Operation, Outcome, Profile,
    Scalar, ScalarRef, Session,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;
pub const TABLE: &str = "commercial-v1";
pub const COLUMNS: &[&str] = &["!text", "text", "text", "text", "text", "integer"];
pub const FENCE: &str = "@commercial-fence-v1";
const FENCE_ROW: u64 = 1;
#[derive(Clone)]
pub(super) struct Rack {
    pub scope: ScopeKey,
    session: Arc<Session>,
    wake: Arc<Mutex<Vec<Instant>>>,
}
pub(super) struct Fence {
    pub version: u64,
    pub next: u64,
}
pub(super) struct Record<T> {
    pub row: u64,
    pub version: u64,
    pub key: String,
    pub rev: u64,
    pub value: T,
}
pub(super) struct Row {
    key: String,
    owner: String,
    kind: String,
    body: String,
    revision: i64,
}
impl Row {
    pub fn new<T: Serialize>(
        scope: ScopeKey,
        key: String,
        kind: &str,
        value: &T,
        rev: u64,
    ) -> Result<Self, StoreError> {
        let body = serde_json::to_string(value).map_err(|_| StoreError::Decode)?;
        if key.is_empty() || key == FENCE || kind.is_empty() || rev == 0 || body.len() > 4000 {
            return Err(StoreError::Limit);
        }
        Ok(Self {
            key,
            owner: scope.tenant.to_string(),
            kind: kind.into(),
            body,
            revision: i64::try_from(rev).map_err(|_| StoreError::Limit)?,
        })
    }
    fn refs(&self) -> [ScalarRef<'_>; 6] {
        [
            ScalarRef::Text(&self.key),
            ScalarRef::Text(&self.owner),
            ScalarRef::Text(&self.kind),
            ScalarRef::Text(&self.body),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(self.revision),
        ]
    }
}
/// Open a freshly provisioned dedicated lab RACK and insert its first fence.
/// The caller must hold exclusive provisioning custody and independently
/// verify the table is empty. Never call during normal startup or recovery.
/// A failed/unknown insert requires inspection, not retry or reset.
pub fn initialize_empty_lab_rack(
    registry: &RouteRegistry,
    scope: ScopeKey,
    connection: &Path,
    exclusive_empty_verified: bool,
) -> Result<(), StoreError> {
    if !exclusive_empty_verified {
        return Err(StoreError::Denied);
    }
    let rack = Rack::open(registry, scope, connection, scope.purpose)?;
    let table = rack.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
    rack.admit()?;
    if table
        .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(FENCE))
        .map_err(engine)?
        .is_some()
    {
        return Err(StoreError::Conflict);
    }
    let owner = scope.tenant.to_string();
    let rev = i64::try_from(scope.policy_revision).map_err(|_| StoreError::Limit)?;
    let values = [
        ScalarRef::Text(FENCE),
        ScalarRef::Text(&owner),
        ScalarRef::Text("FENCE"),
        ScalarRef::Text("2"),
        ScalarRef::Text("V1"),
        ScalarRef::Integer(rev),
    ];
    rack.admit()?;
    match table.submit(
        *Uuid::new_v4().as_bytes(),
        &Operation::Commit {
            changes: &[Change::Insert {
                row: FENCE_ROW,
                values: &values,
            }],
        },
    ) {
        Ok(Outcome::Committed(_)) => {
            rack.fence()?;
            Ok(())
        }
        Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
        _ => Err(StoreError::Engine(
            "commercial bootstrap outcome unknown; inspect before retry".into(),
        )),
    }
}
impl Rack {
    pub fn open_initialized(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        purpose: Purpose,
    ) -> Result<Self, StoreError> {
        let rack = Self::open(registry, scope, connection, purpose)?;
        rack.fence()?;
        Ok(rack)
    }

    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        purpose: Purpose,
    ) -> Result<Self, StoreError> {
        if scope.purpose != purpose
            || !matches!(
                purpose,
                Purpose::ShipCommercial | Purpose::ProviderCapacity | Purpose::PlatformAccounting | Purpose::Platform | Purpose::PlatformVerification | Purpose::PlatformCases | Purpose::Audit
            )
        {
            return Err(StoreError::Denied);
        }
        let route = registry.resolve(scope)?;
        crate::terminal_contract()?;
        let endpoint = Endpoint::read(connection).map_err(|_| StoreError::Contract)?;
        if route.protection == Protection::Critical || endpoint.profile == Profile::Vault {
            return Err(StoreError::Vault);
        }
        if scope.tenant.is_nil()
            || scope.policy_revision == 0
            || route.visibility != Visibility::Private
            || route.protection != Protection::Protected
            || endpoint.profile != Profile::Private
            || RackIdentity::from_endpoint(&endpoint) != route.identity
        {
            return Err(StoreError::Denied);
        }
        if endpoint.tables.len() != 2
            || !endpoint
                .tables
                .iter()
                .any(|t| t.name == "records" && t.columns == 2 && t.revision > 0)
            || !endpoint.tables.iter().any(|t| {
                t.name == TABLE && usize::from(t.columns) == COLUMNS.len() && t.revision > 0
            })
            || endpoint.records != crate::schema::RECORD_BUDGET
            || endpoint.request_bytes != crate::schema::REQUEST_BYTES
            || endpoint.output_bytes != crate::schema::OUTPUT_BYTES
        {
            return Err(StoreError::Contract);
        }
        let session = Session::open(connection).map_err(|_| StoreError::Contract)?;
        if session.endpoint() != &endpoint {
            return Err(StoreError::Denied);
        }
        let rack = Self {
            scope,
            session: Arc::new(session),
            wake: Arc::new(Mutex::new(Vec::new())),
        };
        Ok(rack)
    }
    fn admit(&self) -> Result<(), StoreError> {
        let mut calls = self.wake.lock().map_err(|_| StoreError::Denied)?;
        let now = Instant::now();
        calls.retain(|t| {
            now.duration_since(*t) < Duration::from_millis(crate::schema::WAKE_WINDOW_MS.into())
        });
        if calls.len() >= crate::schema::WAKE_MAXIMUM as usize {
            return Err(StoreError::Limit);
        }
        calls.push(now);
        Ok(())
    }
    pub fn fence(&self) -> Result<Fence, StoreError> {
        self.admit()?;
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        let (version, values) = match table
            .read(*Uuid::new_v4().as_bytes(), FENCE_ROW, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => (
                version,
                decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
            ),
            _ => return Err(StoreError::Denied),
        };
        let [Scalar::Text(key), Scalar::Text(owner), Scalar::Text(kind), Scalar::Text(next), Scalar::Text(schema), Scalar::Integer(rev)] =
            values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        let n = next.parse::<u64>().map_err(|_| StoreError::Decode)?;
        if key != FENCE
            || owner != &self.scope.tenant.to_string()
            || kind != "FENCE"
            || schema != "V1"
            || *rev != i64::try_from(self.scope.policy_revision).map_err(|_| StoreError::Limit)?
            || n < 2
            || n > u64::from(crate::schema::RECORD_BUDGET) + 1
            || n.to_string() != *next
        {
            return Err(StoreError::Denied);
        }
        Ok(Fence { version, next: n })
    }
    pub fn check(&self, f: &Fence) -> Result<(), StoreError> {
        let current = self.fence()?;
        if current.version != f.version || current.next != f.next {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
    fn decode<T: DeserializeOwned>(
        &self,
        f: &Fence,
        row: u64,
        version: u64,
        values: &[Scalar],
        kind: &str,
    ) -> Result<Record<T>, StoreError> {
        let [Scalar::Text(key), Scalar::Text(owner), Scalar::Text(k), Scalar::Text(body), Scalar::Text(schema), Scalar::Integer(rev)] =
            values
        else {
            return Err(StoreError::Decode);
        };
        if row < 2
            || row >= f.next
            || version == 0
            || key == FENCE
            || owner != &self.scope.tenant.to_string()
            || k != kind
            || schema != "V1"
            || *rev <= 0
            || body.len() > 4000
        {
            return Err(StoreError::Denied);
        }
        Ok(Record {
            row,
            version,
            key: key.clone(),
            rev: *rev as u64,
            value: serde_json::from_str(body).map_err(|_| StoreError::Decode)?,
        })
    }
    pub fn get<T: DeserializeOwned>(
        &self,
        f: &Fence,
        key: &str,
        kind: &str,
    ) -> Result<Option<Record<T>>, StoreError> {
        self.admit()?;
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        self.admit()?;
        let record = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } => self.decode(
                f,
                row,
                version,
                &decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
                kind,
            )?,
            _ => return Err(StoreError::Decode),
        };
        let record: Record<T> = record;
        if record.key != key {
            return Err(StoreError::Decode);
        }
        Ok(Some(record))
    }
    pub fn list<T: DeserializeOwned>(
        &self,
        f: &Fence,
        kind: &str,
    ) -> Result<Vec<Record<T>>, StoreError> {
        self.admit()?;
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        let rows = match table
            .submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 2,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(kind),
                    },
                    limit: LIST_LIMIT,
                },
            )
            .map_err(engine)?
        {
            Outcome::Missing => Vec::new(),
            Outcome::Data { bytes, .. } => {
                decode_matches(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        if rows.len() >= usize::from(LIST_LIMIT) {
            return Err(StoreError::Limit);
        }
        rows.into_iter()
            .map(|r| self.decode(f, r.row, r.version, &r.values, kind))
            .collect()
    }
    pub fn commit(
        &self,
        f: &Fence,
        updates: Vec<(u64, u64, Row)>,
        inserts: Vec<Row>,
    ) -> Result<(), StoreError> {
        if updates.len() + inserts.len() > 15 || updates.is_empty() && inserts.is_empty() {
            return Err(StoreError::Limit);
        }
        let mut rows = Vec::new();
        let mut next = f.next;
        for (row, version, value) in updates {
            if row < 2 || row >= f.next || version == 0 {
                return Err(StoreError::Conflict);
            }
            rows.push((row, Some(version), value));
        }
        for r in inserts {
            rows.push((next, None, r));
            next = next.checked_add(1).ok_or(StoreError::Limit)?;
        }
        if next > u64::from(crate::schema::RECORD_BUDGET) + 1 {
            return Err(StoreError::Limit);
        }
        rows.push((
            FENCE_ROW,
            Some(f.version),
            Row {
                key: FENCE.into(),
                owner: self.scope.tenant.to_string(),
                kind: "FENCE".into(),
                body: next.to_string(),
                revision: i64::try_from(self.scope.policy_revision)
                    .map_err(|_| StoreError::Limit)?,
            },
        ));
        rows.sort_by_key(|r| r.0);
        if rows.windows(2).any(|r| r[0].0 == r[1].0) {
            return Err(StoreError::Conflict);
        }
        let refs: Vec<_> = rows.iter().map(|r| r.2.refs()).collect();
        let changes: Vec<_> = rows
            .iter()
            .zip(&refs)
            .map(|((row, version, _), values)| match version {
                Some(version) => Change::Update {
                    row: *row,
                    version: *version,
                    values,
                },
                None => Change::Insert { row: *row, values },
            })
            .collect();
        self.admit()?;
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit { changes: &changes },
        ) {
            Ok(Outcome::Committed(_)) => Ok(()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine(
                "commercial commit outcome unknown; reconcile exact key".into(),
            )),
        }
    }
}
fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}
pub mod accounting;
pub mod capacity;
pub mod ship;

pub mod administration;
