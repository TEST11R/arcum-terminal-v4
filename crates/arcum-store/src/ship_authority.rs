//! MAPT-003 native Ship membership authority candidate.
//! A single native table contains the members, a reserved revision/allocator
//! row and immutable local mutation intents. Intent projection to the canonical
//! audit scope, custody qualification and runtime integration remain gated.
use crate::{
    mapper::{Protection, Purpose, RackIdentity, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    StoreError, LIST_LIMIT,
};
use arcum_domain::ship::{ShipContext, ShipMembership, ShipMemberships, ShipRole};
use libssdb::client::{
    decode_matches, decode_scalars, Change, Compare, Endpoint, Filter, Operation, Outcome, Profile,
    Scalar, ScalarRef, Session,
};
use std::{
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const MEMBERSHIP_TABLE: &str = "ship-memberships";
pub const MEMBERSHIP_COLUMNS: &[&str] = &["!text", "text", "text", "text", "text", "integer"];
pub const FENCE_ID: &str = "@authority-fence-v1";
const FENCE_ROW: u64 = 1;

// The pinned SSDB Authority independently caps caller proofs at 32/second
// and 64 live nonces, with a five-second libssdb proof lifetime. Leave margin
// for direct engine requests, scheduler delay and the runtime's other readers.
// This is client-side backpressure only; SSDB remains the authority.
const PROOF_BURST: usize = 24;
const PROOF_LIVE: usize = 48;
const PROOF_BURST_WINDOW: Duration = Duration::from_millis(1_100);
const PROOF_LIVE_WINDOW: Duration = Duration::from_millis(5_200);
const PROOF_WAIT: Duration = Duration::from_secs(6);

#[cfg(target_os = "linux")]
mod shared_pacing;

type Wake = Mutex<Vec<Instant>>;
type Caller = ([u8; 16], [u8; 16]);
type WakeRegistry = std::collections::HashMap<Caller, Arc<Wake>>;
const MAX_PACED_CALLERS: usize = 1024;

fn wake_for(
    registry: &mut WakeRegistry,
    caller: Caller,
    now: Instant,
) -> Result<Arc<Wake>, StoreError> {
    if let Some(wake) = registry.get(&caller) {
        return Ok(Arc::clone(wake));
    }

    // A caller's native nonces survive the last reader being dropped.
    // Keep the full wake-window history until it ages out; recreating a
    // reader must not create a fresh proof budget. Reclaim only inactive
    // callers, never an in-use budget. Fail closed at bounded capacity.
    let window = Duration::from_millis(u64::from(crate::schema::WAKE_WINDOW_MS));
    registry.retain(|_, wake| {
        Arc::strong_count(wake) > 1
            || wake.lock().map_or(true, |calls| {
                calls
                    .iter()
                    .any(|at| now.saturating_duration_since(*at) < window)
            })
    });
    if registry.len() >= MAX_PACED_CALLERS {
        return Err(StoreError::Limit);
    }
    let wake = Arc::new(Mutex::new(Vec::new()));
    registry.insert(caller, Arc::clone(&wake));
    Ok(wake)
}

fn shared_wake(endpoint: &Endpoint) -> Result<Arc<Wake>, StoreError> {
    static REGISTRY: OnceLock<Mutex<WakeRegistry>> = OnceLock::new();
    let mut registry = REGISTRY
        .get_or_init(|| Mutex::new(WakeRegistry::new()))
        .lock()
        .map_err(|_| StoreError::Contract)?;
    wake_for(
        &mut registry,
        (endpoint.reception, endpoint.principal),
        Instant::now(),
    )
}

#[cfg(test)]
#[test]
fn proof_budget_survives_reader_drop_and_expires_only_after_window() {
    let mut registry = WakeRegistry::new();
    let caller = ([1; 16], [2; 16]);
    let other = ([1; 16], [3; 16]);
    let now = Instant::now();
    let first = wake_for(&mut registry, caller, now).unwrap();
    first.lock().unwrap().extend([now; PROOF_LIVE]);
    drop(first);

    let _other = wake_for(&mut registry, other, now).unwrap();
    let reopened = wake_for(&mut registry, caller, now).unwrap();
    assert_eq!(reopened.lock().unwrap().len(), PROOF_LIVE);
    assert_eq!(
        proof_delay(&reopened.lock().unwrap(), now),
        PROOF_LIVE_WINDOW
    );
    drop(reopened);

    let later = now + Duration::from_millis(u64::from(crate::schema::WAKE_WINDOW_MS));
    let _third = wake_for(&mut registry, ([1; 16], [4; 16]), later).unwrap();
    assert!(!registry.contains_key(&caller));
    assert!(registry.contains_key(&other));
    assert!(wake_for(&mut registry, caller, later)
        .unwrap()
        .lock()
        .unwrap()
        .is_empty());
}

#[cfg(test)]
#[test]
fn proof_budget_registry_capacity_does_not_evict_active_callers() {
    let mut registry = WakeRegistry::new();
    let now = Instant::now();
    let mut readers = Vec::new();
    for i in 0..MAX_PACED_CALLERS {
        readers.push(wake_for(&mut registry, ([9; 16], (i as u128).to_be_bytes()), now).unwrap());
    }
    assert!(matches!(
        wake_for(&mut registry, ([8; 16], [7; 16]), now),
        Err(StoreError::Limit)
    ));
    assert_eq!(registry.len(), MAX_PACED_CALLERS);
    drop(readers.pop());
    assert!(wake_for(&mut registry, ([8; 16], [7; 16]), now).is_ok());
}

fn proof_delay(calls: &[Instant], now: Instant) -> Duration {
    let delay = |window: Duration, cap: usize| {
        calls
            .iter()
            .rev()
            .filter_map(|at| window.checked_sub(now.duration_since(*at)))
            .filter(|remaining| !remaining.is_zero())
            .nth(cap - 1)
            .unwrap_or_default()
    };
    delay(PROOF_BURST_WINDOW, PROOF_BURST).max(delay(PROOF_LIVE_WINDOW, PROOF_LIVE))
}

#[cfg(test)]
#[test]
fn proof_delay_honors_burst_and_live_windows() {
    let now = Instant::now();
    assert!(proof_delay(&[now; PROOF_BURST - 1], now).is_zero());
    assert_eq!(proof_delay(&[now; PROOF_BURST], now), PROOF_BURST_WINDOW);
    let earlier = now - Duration::from_secs(2);
    assert_eq!(
        proof_delay(&[earlier; PROOF_LIVE], now),
        PROOF_LIVE_WINDOW - Duration::from_secs(2)
    );
}

#[derive(Clone)]
pub struct ShipAuthorityReader {
    scope: ScopeKey,
    session: Arc<Session>,
    pacing: CallerPacing,
}

/// Shared backpressure for native and compatibility handles. A reopened
/// connection must not spend the previous caller's reservations.
#[derive(Clone, Debug)]
pub(crate) struct CallerPacing {
    caller: Caller,
    wake: Arc<Wake>,
    #[cfg(target_os = "linux")]
    shared_pacing: Option<std::path::PathBuf>,
}
impl CallerPacing {
    pub(crate) fn new(endpoint: &Endpoint) -> Result<Self, StoreError> {
        let caller = (endpoint.reception, endpoint.principal);
        Ok(Self {
            caller,
            wake: shared_wake(endpoint)?,
            #[cfg(target_os = "linux")]
            shared_pacing: shared_pacing::configured(caller)?,
        })
    }

    pub(crate) fn check_endpoint(&self, endpoint: &Endpoint) -> Result<(), StoreError> {
        if self.caller != (endpoint.reception, endpoint.principal) {
            return Err(StoreError::Denied);
        }
        Ok(())
    }

    pub(crate) fn admit(&self) -> Result<(), StoreError> {
        #[cfg(target_os = "linux")]
        if let Some(path) = &self.shared_pacing {
            return shared_pacing::admit(path);
        }
        let deadline = Instant::now() + PROOF_WAIT;
        let wake_window = Duration::from_millis(u64::from(crate::schema::WAKE_WINDOW_MS));
        loop {
            let mut calls = self.wake.lock().map_err(|_| StoreError::Contract)?;
            let now = Instant::now();
            calls.retain(|at| now.duration_since(*at) < wake_window);
            if calls.len() >= crate::schema::WAKE_MAXIMUM as usize {
                return Err(StoreError::Limit);
            }
            let wait = proof_delay(&calls, now);
            if wait.is_zero() {
                calls.push(now);
                return Ok(());
            }
            if now + wait > deadline {
                return Err(StoreError::Limit);
            }
            drop(calls);
            std::thread::sleep(wait);
        }
    }
}
struct MemberRow {
    row: u64,
    native_version: u64,
    member: ShipMembership,
}
struct Snapshot {
    fence_version: u64,
    next_row: u64,
    members: Vec<MemberRow>,
    domain: ShipMemberships,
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
            pacing: CallerPacing::new(&endpoint)?,
        })
    }
    fn admit(&self) -> Result<(), StoreError> {
        self.pacing.admit()
    }
    fn snapshot(&self, scope: ScopeKey) -> Result<Snapshot, StoreError> {
        if scope != self.scope {
            return Err(StoreError::Denied);
        }
        let table = self
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let ship = scope.tenant.to_string();
        self.admit()?;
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
            .map_err(membership_read_error)?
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
        let mut fence = None;
        let mut members = Vec::new();
        for row in rows {
            if row.version == 0 {
                return Err(StoreError::Decode);
            }
            if row.row == FENCE_ROW {
                if fence.is_some() {
                    return Err(StoreError::Decode);
                }
                fence = Some((row.version, decode_fence(&row.values, scope)?));
            } else {
                if row.row < 2 {
                    return Err(StoreError::Decode);
                }
                members.push(MemberRow {
                    row: row.row,
                    native_version: row.version,
                    member: decode_membership(&row.values, scope.tenant)?,
                });
            }
        }
        let (fence_version, next_row) = fence.ok_or(StoreError::Denied)?;
        if members.iter().any(|r| r.row >= next_row) {
            return Err(StoreError::Decode);
        }
        let domain = ShipMemberships::validate(
            scope.tenant,
            scope.policy_revision,
            members.iter().map(|r| r.member.clone()).collect(),
        )
        .map_err(|_| StoreError::Denied)?;
        Ok(Snapshot {
            fence_version,
            next_row,
            members,
            domain,
        })
    }
    /// One native bounded Match, including the durable fence.
    pub fn memberships(&self, scope: ScopeKey) -> Result<ShipMemberships, StoreError> {
        Ok(self.snapshot(scope)?.domain)
    }
}
fn membership_read_error(error: libssdb::client::Error) -> StoreError {
    // An opaque native rejection is not proof that the account is outside
    // the Ship. Native proof, capacity and availability failures are not
    // differentiated by the pinned client. Continue to fail closed; only a
    // positively decoded membership/fence can authorize an account.
    StoreError::Engine(error.to_string())
}

#[cfg(test)]
#[test]
fn membership_transport_error_is_not_a_tenant_denial() {
    use libssdb::client::Error;
    assert!(matches!(
        membership_read_error(Error::Rejected),
        StoreError::Engine(_)
    ));
    assert!(matches!(
        membership_read_error(Error::Busy),
        StoreError::Engine(_)
    ));
    assert!(matches!(
        membership_read_error(Error::Exchange(std::io::ErrorKind::TimedOut.into())),
        StoreError::Engine(_)
    ));
}

fn decode_fence(values: &[Scalar], scope: ScopeKey) -> Result<u64, StoreError> {
    let [Scalar::Text(id), Scalar::Text(owner), Scalar::Text(next), Scalar::Text(role), Scalar::Text(state), Scalar::Integer(rev)] =
        values
    else {
        return Err(StoreError::Decode);
    };
    if id != FENCE_ID || owner != &scope.tenant.to_string() || role != "FENCE" || state != "ACTIVE"
    {
        return Err(StoreError::Decode);
    }
    if u64::try_from(*rev).ok() != Some(scope.policy_revision) {
        return Err(StoreError::Denied);
    }
    let n = next.parse::<u64>().map_err(|_| StoreError::Decode)?;
    if n.to_string() != *next || n < 2 || n > u64::from(crate::schema::RECORD_BUDGET) + 1 {
        return Err(StoreError::Decode);
    }
    Ok(n)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PilotMutation {
    Add { membership: Uuid, user: Uuid },
    Revoke { membership: Uuid },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityIntent {
    pub request: Uuid,
    pub actor: Uuid,
    pub membership: Uuid,
    pub user: Uuid,
    pub added: bool,
    pub policy_revision: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembershipReceipt {
    pub new_scope: ScopeKey,
    pub intent: AuthorityIntent,
}
/// Scoped lab writer. Caller authentication and native credential custody are
/// external. The writer cannot transfer or revoke the Master. A committed
/// mutation fences the old scope and context. Never retry unknown commits
/// automatically; read the immutable intent under current authorized scope.
#[derive(Clone)]
pub struct ShipAuthorityWriter(ShipAuthorityReader);
impl ShipAuthorityWriter {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAuthorityReader::open(
            registry, scope, connection,
        )?))
    }
    pub fn mutate(
        &self,
        context: &ShipContext,
        request: Uuid,
        op: PilotMutation,
    ) -> Result<MembershipReceipt, StoreError> {
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let revision = scope
            .policy_revision
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let revision_i = i64::try_from(revision).map_err(|_| StoreError::Limit)?;
        let (member, old, added) = match op {
            PilotMutation::Add { membership, user } => {
                if membership.is_nil() || user.is_nil() {
                    return Err(StoreError::Denied);
                }
                (
                    ShipMembership {
                        id: membership,
                        user_id: user,
                        ship_id: scope.tenant,
                        role: ShipRole::Pilot,
                        active: true,
                        revision: 1,
                    },
                    None,
                    true,
                )
            }
            PilotMutation::Revoke { membership } => {
                let old = snap
                    .members
                    .iter()
                    .find(|r| {
                        r.member.id == membership
                            && r.member.role == ShipRole::Pilot
                            && r.member.active
                    })
                    .ok_or(StoreError::Denied)?;
                let mut member = old.member.clone();
                member.active = false;
                member.revision = member.revision.checked_add(1).ok_or(StoreError::Limit)?;
                (member, Some(old), false)
            }
        };
        let mut proposed: Vec<_> = snap
            .members
            .iter()
            .filter(|r| old.is_none_or(|o| o.row != r.row))
            .map(|r| r.member.clone())
            .collect();
        proposed.push(member.clone());
        if proposed.len() + 1 >= usize::from(LIST_LIMIT) {
            return Err(StoreError::Limit);
        }
        ShipMemberships::validate(scope.tenant, revision, proposed)
            .map_err(|_| StoreError::Denied)?;
        let intent_row = snap
            .next_row
            .checked_add(if added { 1 } else { 0 })
            .ok_or(StoreError::Limit)?;
        let next = intent_row.checked_add(1).ok_or(StoreError::Limit)?;
        if intent_row > u64::from(crate::schema::RECORD_BUDGET) {
            return Err(StoreError::Limit);
        }
        let ship = scope.tenant.to_string();
        let next_text = next.to_string();
        let id = member.id.to_string();
        let user = member.user_id.to_string();
        let actor = context.user_id().to_string();
        let request_text = format!("@intent/{request}");
        let intent_scope = format!("@intent/{}", scope.tenant);
        let target = format!("{id}:{user}");
        let fence = [
            ScalarRef::Text(FENCE_ID),
            ScalarRef::Text(&ship),
            ScalarRef::Text(&next_text),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(revision_i),
        ];
        let values = [
            ScalarRef::Text(&id),
            ScalarRef::Text(&ship),
            ScalarRef::Text(&user),
            ScalarRef::Text("PILOT"),
            ScalarRef::Text(if member.active { "ACTIVE" } else { "REVOKED" }),
            ScalarRef::Integer(i64::try_from(member.revision).map_err(|_| StoreError::Limit)?),
        ];
        let intent = [
            ScalarRef::Text(&request_text),
            ScalarRef::Text(&intent_scope),
            ScalarRef::Text(&actor),
            ScalarRef::Text(if added { "ADD_PILOT" } else { "REVOKE_PILOT" }),
            ScalarRef::Text(&target),
            ScalarRef::Integer(revision_i),
        ];
        let change = match old {
            Some(r) => Change::Update {
                row: r.row,
                version: r.native_version,
                values: &values,
            },
            None => Change::Insert {
                row: snap.next_row,
                values: &values,
            },
        };
        let changes = [
            Change::Update {
                row: FENCE_ROW,
                version: snap.fence_version,
                values: &fence,
            },
            change,
            Change::Insert {
                row: intent_row,
                values: &intent,
            },
        ];
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit { changes: &changes },
        ) {
            Ok(Outcome::Committed(_)) => Ok(MembershipReceipt {
                new_scope: ScopeKey {
                    policy_revision: revision,
                    ..scope
                },
                intent: AuthorityIntent {
                    request,
                    actor: context.user_id(),
                    membership: member.id,
                    user: member.user_id,
                    added,
                    policy_revision: revision,
                },
            }),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            Err(error) => Err(StoreError::Engine(format!(
                "authority commit not confirmed; reconcile intent before retry: {error}"
            ))),
            _ => Err(StoreError::Engine(
                "authority commit not confirmed; reconcile intent before retry".into(),
            )),
        }
    }
    pub fn reconcile(
        &self,
        context: &ShipContext,
        request: Uuid,
    ) -> Result<Option<AuthorityIntent>, StoreError> {
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let snapshot = self.0.snapshot(scope)?;
        snapshot
            .domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let id = format!("@intent/{request}");
        self.0.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&id))
            .map_err(|_| StoreError::Denied)?
        else {
            return Ok(None);
        };
        // A concurrent writer may have appended an intent after this snapshot.
        // Never confirm an intent outside the authorized allocator fence.
        validate_intent_row(row, snapshot.next_row)?;
        self.0.admit()?;
        let values = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(|_| StoreError::Denied)?
        {
            Outcome::Data { version, bytes } if version != 0 => {
                decode_scalars(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        let [Scalar::Text(found), Scalar::Text(owner), Scalar::Text(actor), Scalar::Text(action), Scalar::Text(target), Scalar::Integer(rev)] =
            values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        if found != &id || owner != &format!("@intent/{}", scope.tenant) {
            return Err(StoreError::Denied);
        }
        let added = match action.as_str() {
            "ADD_PILOT" => true,
            "REVOKE_PILOT" => false,
            _ => return Err(StoreError::Decode),
        };
        let (membership, user) = target.split_once(':').ok_or(StoreError::Decode)?;
        let uuid = |s: &str| {
            Uuid::parse_str(s)
                .ok()
                .filter(|x| !x.is_nil())
                .ok_or(StoreError::Decode)
        };
        let policy_revision = u64::try_from(*rev).map_err(|_| StoreError::Decode)?;
        if policy_revision == 0 || policy_revision > scope.policy_revision {
            return Err(StoreError::Decode);
        }
        Ok(Some(AuthorityIntent {
            request,
            actor: uuid(actor)?,
            membership: uuid(membership)?,
            user: uuid(user)?,
            added,
            policy_revision,
        }))
    }
}

fn validate_intent_row(row: u64, next_row: u64) -> Result<(), StoreError> {
    if row <= FENCE_ROW || row >= next_row {
        return Err(StoreError::Denied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn intent_reconciliation_is_bounded_by_authorized_snapshot() {
        for invalid in [0, FENCE_ROW, 5, 6, u64::MAX] {
            assert!(matches!(
                validate_intent_row(invalid, 5),
                Err(StoreError::Denied)
            ));
        }
        assert!(validate_intent_row(2, 5).is_ok());
        assert!(validate_intent_row(4, 5).is_ok());
    }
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
    #[test]
    fn fence_requires_exact_revision_and_bounded_allocator() {
        let scope = ScopeKey {
            tenant: Uuid::new_v4(),
            purpose: Purpose::TenantAuthority,
            policy_revision: 3,
        };
        let mut v = vec![
            Scalar::Text(FENCE_ID.into()),
            Scalar::Text(scope.tenant.to_string()),
            Scalar::Text("5".into()),
            Scalar::Text("FENCE".into()),
            Scalar::Text("ACTIVE".into()),
            Scalar::Integer(3),
        ];
        assert_eq!(decode_fence(&v, scope).unwrap(), 5);
        assert!(decode_fence(
            &v,
            ScopeKey {
                policy_revision: 2,
                ..scope
            }
        )
        .is_err());
        v[2] = Scalar::Text("0005".into());
        assert!(decode_fence(&v, scope).is_err());
    }
}

pub mod organization;

pub mod operating_policy;

pub mod enrollment;

pub mod access;

pub mod leases;

pub mod runtime_registry;

pub mod relations;

pub mod workspace;

pub mod bootstrap;

pub mod server;
