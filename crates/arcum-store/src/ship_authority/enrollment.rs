//! MAPT-022/023 native enrollment support rows in the lab authority table.
//! Ticket spend, old generation retirement, new generation, shared fence and
//! request intent are one atomic native Commit. Never persist raw bearer bytes.
//! This internal adapter does not expose a network enrollment endpoint.
use super::*;
use arcum_domain::{
    enrollment::{
        self, Ceiling, Claim, ClaimOutcome, ClaimReceipt, Generation, Ticket, TicketState,
    },
    inventory::InventoryResource,
};
use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct IssueGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub resource: Uuid,
    pub resource_revision: u64,
    pub policy_revision: u64,
    pub ceiling: Ceiling,
    pub expires: u64,
    pub revision: u64,
    pub active: bool,
}
pub struct IssueRequest {
    pub ticket: Uuid,
    pub token_hash: [u8; 32],
    pub device_public_key: [u8; 32],
    pub expires: u64,
    pub ceiling: Ceiling,
}
struct Stored<T> {
    row: u64,
    version: u64,
    value: T,
}
struct Row {
    id: String,
    owner: String,
    body: String,
    kind: &'static str,
    state: &'static str,
    revision: i64,
}
impl Row {
    fn refs(&self) -> [ScalarRef<'_>; 6] {
        [
            ScalarRef::Text(&self.id),
            ScalarRef::Text(&self.owner),
            ScalarRef::Text(&self.body),
            ScalarRef::Text(self.kind),
            ScalarRef::Text(self.state),
            ScalarRef::Integer(self.revision),
        ]
    }
}
fn rev(n: u64) -> Result<i64, StoreError> {
    if n == 0 {
        return Err(StoreError::Decode);
    }
    i64::try_from(n).map_err(|_| StoreError::Limit)
}
fn encode<T: Serialize>(v: &T) -> Result<String, StoreError> {
    let s = serde_json::to_string(v).map_err(|_| StoreError::Decode)?;
    if s.len() > 4000 {
        return Err(StoreError::Limit);
    }
    Ok(s)
}
fn decode<T: DeserializeOwned>(
    values: &[Scalar],
    owner: &str,
    kind: &str,
) -> Result<(String, T, i64, String), StoreError> {
    let [Scalar::Text(id), Scalar::Text(own), Scalar::Text(body), Scalar::Text(k), Scalar::Text(state), Scalar::Integer(revision)] =
        values
    else {
        return Err(StoreError::Decode);
    };
    if own != owner || k != kind || *revision <= 0 || body.len() > 4000 {
        return Err(StoreError::Denied);
    }
    let value = serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
    Ok((id.clone(), value, *revision, state.clone()))
}
fn ticket_state(t: &Ticket) -> &'static str {
    match t.state {
        TicketState::Open => "OPEN",
        TicketState::Revoked => "REVOKED",
        TicketState::Spent(_) => "SPENT",
    }
}
fn ticket_row(t: &Ticket) -> Result<Row, StoreError> {
    Ok(Row {
        id: format!("@ticket/{}", t.id),
        owner: format!("@ticket/{}", t.ship),
        body: encode(t)?,
        kind: "TICKET_V1",
        state: ticket_state(t),
        revision: rev(t.revision)?,
    })
}
fn generation_owner(ship: Uuid, resource: Uuid) -> String {
    format!("@generation/{ship}/{resource}")
}
fn generation_row(g: &Generation) -> Result<Row, StoreError> {
    Ok(Row {
        id: format!("@generation/{}", g.id),
        owner: generation_owner(g.ship, g.resource),
        body: encode(g)?,
        kind: "GENERATION_V1",
        state: if g.active { "ACTIVE" } else { "RETIRED" },
        revision: rev(g.revision)?,
    })
}
fn fence_row(scope: ScopeKey, next: u64) -> Result<Row, StoreError> {
    Ok(Row {
        id: FENCE_ID.into(),
        owner: scope.tenant.to_string(),
        body: next.to_string(),
        kind: "FENCE",
        state: "ACTIVE",
        revision: rev(scope.policy_revision)?,
    })
}
fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}
fn domain_error(e: enrollment::Error) -> StoreError {
    match e {
        enrollment::Error::Stale | enrollment::Error::Conflict => StoreError::Conflict,
        enrollment::Error::Overflow => StoreError::Limit,
        enrollment::Error::Invalid => StoreError::Decode,
        _ => StoreError::Denied,
    }
}
#[derive(Clone)]
pub struct ShipEnrollmentStore(pub(super) ShipAuthorityReader);
impl ShipEnrollmentStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAuthorityReader::open(
            registry, scope, connection,
        )?))
    }
    fn ticket(&self, snap: &Snapshot, id: Uuid) -> Result<Option<Stored<Ticket>>, StoreError> {
        if id.is_nil() {
            return Err(StoreError::Denied);
        }
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let key = format!("@ticket/{id}");
        self.0.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        validate_intent_row(row, snap.next_row)?;
        self.0.admit()?;
        let (version, values) = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version != 0 => (
                version,
                decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
            ),
            _ => return Err(StoreError::Decode),
        };
        let ship = self.0.scope.tenant;
        let (stored, t, revision, state) =
            decode::<Ticket>(&values, &format!("@ticket/{ship}"), "TICKET_V1")?;
        if stored != key
            || t.id != id
            || t.ship != ship
            || t.resource.is_nil()
            || t.resource_revision == 0
            || t.device_public_key == [0; 32]
            || t.token_hash == [0; 32]
            || t.policy_revision == 0
            || t.expected_generation == Some(0)
            || !t.ceiling.valid()
            || rev(t.revision)? != revision
            || state != ticket_state(&t)
        {
            return Err(StoreError::Denied);
        }
        Ok(Some(Stored {
            row,
            version,
            value: t,
        }))
    }
    fn latest(
        &self,
        snap: &Snapshot,
        resource: Uuid,
    ) -> Result<Option<Stored<Generation>>, StoreError> {
        if resource.is_nil() {
            return Err(StoreError::Denied);
        }
        let ship = self.0.scope.tenant;
        let owner = generation_owner(ship, resource);
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        let rows = match table
            .submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(&owner),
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
        let mut ids = HashSet::new();
        let mut generations = Vec::new();
        for row in rows {
            validate_intent_row(row.row, snap.next_row)?;
            if row.version == 0 {
                return Err(StoreError::Decode);
            }
            let (id, g, revision, state) =
                decode::<Generation>(&row.values, &owner, "GENERATION_V1")?;
            if g.id.is_nil()
                || g.connector.is_nil()
                || g.ship != ship
                || g.resource != resource
                || id != format!("@generation/{}", g.id)
                || g.public_key == [0; 32]
                || !g.ceiling.valid()
                || rev(g.revision)? != revision
                || state != if g.active { "ACTIVE" } else { "RETIRED" }
                || !ids.insert(g.id)
            {
                return Err(StoreError::Denied);
            }
            generations.push(Stored {
                row: row.row,
                version: row.version,
                value: g,
            });
        }
        generations.sort_by_key(|g| g.value.generation);
        for (i, g) in generations.iter().enumerate() {
            if g.value.generation != i as u64 + 1 || (g.value.active && i + 1 != generations.len())
            {
                return Err(StoreError::Conflict);
            }
        }
        Ok(generations.pop())
    }
    fn recheck(&self, snap: &Snapshot) -> Result<(), StoreError> {
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        match table
            .read(*Uuid::new_v4().as_bytes(), FENCE_ROW, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version == snap.fence_version => {
                if decode_fence(
                    &decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
                    self.0.scope,
                )? != snap.next_row
                {
                    return Err(StoreError::Conflict);
                }
                Ok(())
            }
            _ => Err(StoreError::Conflict),
        }
    }
    fn commit(
        &self,
        snap: &Snapshot,
        next: u64,
        mut rows: Vec<(u64, Option<u64>, Row)>,
    ) -> Result<(), StoreError> {
        if next > u64::from(crate::schema::RECORD_BUDGET) + 1 {
            return Err(StoreError::Limit);
        }
        rows.push((
            FENCE_ROW,
            Some(snap.fence_version),
            fence_row(self.0.scope, next)?,
        ));
        rows.sort_by_key(|r| r.0);
        if rows.len() > 16 || rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(StoreError::Conflict);
        }
        let values: Vec<_> = rows.iter().map(|r| r.2.refs()).collect();
        let changes: Vec<_> = rows
            .iter()
            .zip(&values)
            .map(|((row, version, _), values)| match version {
                Some(version) => Change::Update {
                    row: *row,
                    version: *version,
                    values,
                },
                None => Change::Insert { row: *row, values },
            })
            .collect();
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
            Ok(Outcome::Committed(_)) => Ok(()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            Err(e) => Err(StoreError::Engine(format!(
                "enrollment commit unknown; reconcile before retry: {e}"
            ))),
            _ => Err(StoreError::Engine(
                "enrollment commit unknown; reconcile before retry".into(),
            )),
        }
    }
    /// Issue with a preauthorized device key. A trusted caller generates the
    /// random bearer and retains it privately until the ticket write confirms.
    /// Exact grant and resource records must be loaded against the same fence.
    pub fn issue(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        grant: &IssueGrant,
        resource: &InventoryResource,
        resource_active: bool,
        request: IssueRequest,
        now: u64,
    ) -> Result<Ticket, StoreError> {
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        if context.ship_id() != scope.tenant
            || resource.ship_id != scope.tenant
            || !resource_active
            || resource.id.is_nil()
            || resource.revision == 0
            || !grant.active
            || grant.id.is_nil()
            || grant.revision == 0
            || grant.ship != scope.tenant
            || grant.membership != context.membership_id()
            || grant.membership_revision != context.membership_revision()
            || grant.resource != resource.id
            || grant.resource_revision != resource.revision
            || grant.policy_revision != scope.policy_revision
            || request.ticket.is_nil()
            || request.token_hash == [0; 32]
            || request.device_public_key == [0; 32]
            || !grant.ceiling.contains(&request.ceiling)
            || request.expires <= now
            || request.expires > grant.expires
            || request.expires - now > arcum_domain::ENROLLMENT_TTL_SECS
        {
            return Err(StoreError::Denied);
        }
        let latest = self.latest(&snap, resource.id)?;
        let ticket = Ticket {
            id: request.ticket,
            ship: scope.tenant,
            resource: resource.id,
            token_hash: request.token_hash,
            device_public_key: request.device_public_key,
            resource_revision: resource.revision,
            expires: request.expires,
            policy_revision: scope.policy_revision,
            revision: 1,
            expected_generation: latest.as_ref().map(|g| g.value.generation),
            ceiling: request.ceiling,
            state: TicketState::Open,
        };
        let row = snap.next_row;
        let next = row.checked_add(1).ok_or(StoreError::Limit)?;
        self.commit(&snap, next, vec![(row, None, ticket_row(&ticket)?)])?;
        Ok(ticket)
    }
    /// Reopen an issuance after a lost response, under the current Master.
    /// The token verifier is not a bearer and must never be returned to browsers.
    pub fn inspect_ticket(
        &self,
        context: &ShipContext,
        id: Uuid,
    ) -> Result<Option<Ticket>, StoreError> {
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let result = self.ticket(&snap, id)?.map(|t| t.value);
        self.recheck(&snap)?;
        Ok(result)
    }
    /// Claim or reconcile the same signed request. Native uniqueness, ticket
    /// row version and the shared allocator fence reject concurrent claims.
    pub fn claim(
        &self,
        expected_fence: u64,
        resource: &InventoryResource,
        resource_active: bool,
        ticket_id: Uuid,
        secret: &[u8],
        request: &Claim,
        signature: &[u8; 64],
        now: u64,
    ) -> Result<ClaimReceipt, StoreError> {
        let scope = self.0.scope;
        if resource.ship_id != scope.tenant || !resource_active {
            return Err(StoreError::Denied);
        }
        let snap = self.0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        let ticket = self.ticket(&snap, ticket_id)?.ok_or(StoreError::Denied)?;
        if ticket.value.resource != resource.id
            || ticket.value.resource_revision != resource.revision
        {
            return Err(StoreError::Denied);
        }
        let latest = self.latest(&snap, resource.id)?;
        match enrollment::claim(
            &ticket.value,
            latest.as_ref().map(|g| &g.value),
            scope.policy_revision,
            secret,
            request,
            signature,
            now,
        )
        .map_err(domain_error)?
        {
            ClaimOutcome::AlreadyCommitted(receipt) => {
                self.recheck(&snap)?;
                Ok(receipt)
            }
            ClaimOutcome::Commit {
                spent_ticket,
                retired,
                active,
                receipt,
                ..
            } => {
                let row = snap.next_row;
                let intent_row = row.checked_add(1).ok_or(StoreError::Limit)?;
                let next = intent_row.checked_add(1).ok_or(StoreError::Limit)?;
                let mut changes = vec![
                    (ticket.row, Some(ticket.version), ticket_row(&spent_ticket)?),
                    (row, None, generation_row(&active)?),
                    (
                        intent_row,
                        None,
                        Row {
                            id: format!("@enroll-intent/{}", request.request),
                            owner: format!("@enroll-intent/{}", scope.tenant),
                            body: format!("{}:{}:{}", ticket_id, active.id, resource.id),
                            kind: "CLAIM_V1",
                            state: "COMMITTED",
                            revision: rev(active.generation)?,
                        },
                    ),
                ];
                match (latest, retired) {
                    (Some(old), Some(retired)) => {
                        changes.push((old.row, Some(old.version), generation_row(&retired)?))
                    }
                    (None, None) => (),
                    _ => return Err(StoreError::Conflict),
                }
                self.commit(&snap, next, changes)?;
                Ok(receipt)
            }
        }
    }
    /// Current generation is internal authority, not a client-provided claim.
    pub fn current_generation(
        &self,
        context: &ShipContext,
        resource: Uuid,
    ) -> Result<(Option<Generation>, u64), StoreError> {
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let result = self
            .latest(&snap, resource)?
            .map(|g| g.value)
            .filter(|g| g.active);
        self.recheck(&snap)?;
        Ok((result, snap.fence_version))
    }
}

/// Revocation is separately granted and names the precise ticket or generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeTarget {
    Ticket(Uuid),
    Generation(Uuid),
}
#[derive(Clone, Debug)]
pub struct RevokeGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub resource: Uuid,
    pub target: RevokeTarget,
    pub policy_revision: u64,
    pub expires: u64,
    pub revision: u64,
    pub active: bool,
}
impl ShipEnrollmentStore {
    /// Retire only the explicitly named generation or unspent ticket. Old
    /// generation numbers are never reused. A lost response requires lookup,
    /// not a new revocation request. Canonical audit projection is separate.
    pub fn revoke(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        request: Uuid,
        grant: &RevokeGrant,
        now: u64,
    ) -> Result<(), StoreError> {
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        if expected_fence != snap.fence_version {
            return Err(StoreError::Conflict);
        }
        if request.is_nil()
            || !grant.active
            || grant.id.is_nil()
            || grant.resource.is_nil()
            || grant.revision == 0
            || grant.ship != scope.tenant
            || grant.membership != context.membership_id()
            || grant.membership_revision != context.membership_revision()
            || grant.policy_revision != scope.policy_revision
            || now >= grant.expires
        {
            return Err(StoreError::Denied);
        }
        let (row, version, value, target, kind) = match grant.target {
            RevokeTarget::Ticket(id) => {
                let stored = self.ticket(&snap, id)?.ok_or(StoreError::Denied)?;
                let mut t = stored.value;
                if t.resource != grant.resource || t.state != TicketState::Open {
                    return Err(StoreError::Denied);
                }
                t.state = TicketState::Revoked;
                t.revision = t.revision.checked_add(1).ok_or(StoreError::Limit)?;
                (
                    stored.row,
                    stored.version,
                    ticket_row(&t)?,
                    id,
                    "REVOKE_TICKET_V1",
                )
            }
            RevokeTarget::Generation(id) => {
                let stored = self
                    .latest(&snap, grant.resource)?
                    .ok_or(StoreError::Denied)?;
                let mut g = stored.value;
                if g.id != id || !g.active {
                    return Err(StoreError::Denied);
                }
                g.active = false;
                g.revision = g.revision.checked_add(1).ok_or(StoreError::Limit)?;
                (
                    stored.row,
                    stored.version,
                    generation_row(&g)?,
                    id,
                    "REVOKE_GENERATION_V1",
                )
            }
        };
        let intent = snap.next_row;
        let next = intent.checked_add(1).ok_or(StoreError::Limit)?;
        self.commit(
            &snap,
            next,
            vec![
                (row, Some(version), value),
                (
                    intent,
                    None,
                    Row {
                        id: format!("@enroll-intent/{request}"),
                        owner: format!("@enroll-intent/{}", scope.tenant),
                        body: format!("{}:{}:{}", context.user_id(), grant.resource, target),
                        kind,
                        state: "COMMITTED",
                        revision: rev(scope.policy_revision)?,
                    },
                ),
            ],
        )
    }
}
