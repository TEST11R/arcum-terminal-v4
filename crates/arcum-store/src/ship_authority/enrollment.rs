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
    pub(super) fn active_generation(
        &self,
        snap: &Snapshot,
        resource: Uuid,
    ) -> Result<Option<Generation>, StoreError> {
        Ok(self.latest(snap, resource)?.map(|g| g.value).filter(|g| {
            g.active
                && g.expires_at.is_none_or(|e| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .is_ok_and(|n| n.as_secs() < e)
                })
        }))
    }
    pub fn current_generation(
        &self,
        context: &ShipContext,
        resource: Uuid,
    ) -> Result<(Option<Generation>, u64), StoreError> {
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let result = self.active_generation(&snap, resource)?;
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

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallToken {
    id: Uuid,
    ship: Uuid,
    resource: Uuid,
    hash: [u8; 32],
    issuer: Uuid,
    membership: Uuid,
    membership_revision: u64,
    policy_revision: u64,
    expires_at: u64,
    ceiling: Ceiling,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_driver: Option<super::file_driver_enrollment::FileDriverScope>,
    expected_generation: Option<u64>,
    resource_revision: u64,
    spent: Option<arcum_domain::enrollment::InstallReceipt>,
    claim_digest: Option<[u8; 32]>,
}
impl ShipEnrollmentStore {
    /// An authenticated Master creates authority, not an Inventory record.
    /// Only a successfully redeemed installer token creates a new resource.
    pub fn issue_install(
        &self,
        ctx: &ShipContext,
        target: Option<Uuid>,
        read: bool,
        write: bool,
        expires_at: u64,
        now: u64,
    ) -> Result<String, StoreError> {
        self.issue_install_scoped(ctx, target, read, write, None, expires_at, now)
    }

    /// Explicit opt-in on the administrator's enrollment intent. The
    /// existing installer claim has no input that can add driver scope.
    #[cfg(feature = "file-driver-enrollment-review")]
    pub fn issue_install_with_file_driver(
        &self,
        ctx: &ShipContext,
        target: Option<Uuid>,
        read: bool,
        write: bool,
        file_driver: super::file_driver_enrollment::FileDriverScope,
        expires_at: u64,
        now: u64,
    ) -> Result<String, StoreError> {
        self.issue_install_scoped(ctx, target, read, write, Some(file_driver), expires_at, now)
    }

    fn issue_install_scoped(
        &self,
        ctx: &ShipContext,
        target: Option<Uuid>,
        read: bool,
        write: bool,
        file_driver: Option<super::file_driver_enrollment::FileDriverScope>,
        expires_at: u64,
        now: u64,
    ) -> Result<String, StoreError> {
        use super::{
            access::{typed_row, NativeRows},
            runtime_registry::Resource,
        };
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        if expires_at <= now || expires_at > i64::MAX as u64 {
            return Err(StoreError::Denied);
        }
        let ceiling = Ceiling::from_permissions(read, write).ok_or(StoreError::Denied)?;
        if file_driver.is_some_and(|driver| !driver.within(&ceiling)) {
            return Err(StoreError::Denied);
        }
        let rows = NativeRows(self.0.clone());
        let resource = target.unwrap_or_else(Uuid::new_v4);
        let (expected_generation, resource_revision) = if target.is_some() {
            let (r, rev, state) = rows
                .read::<Resource>(
                    &snap,
                    &format!("@resource/{resource}"),
                    &format!("@resource/{}", scope.tenant),
                    "RESOURCE_V1",
                )?
                .ok_or(StoreError::Missing)?;
            if state != "ACTIVE"
                || !r.value.active
                || r.value.record.id != resource
                || r.value.record.ship_id != scope.tenant
                || r.value.record.resource_type.id != "server"
                || r.value.record.revision != rev
                || r.value.origin != super::runtime_registry::Origin::BroughtIn
            {
                return Err(StoreError::Denied);
            }
            (
                self.latest(&snap, resource)?.map(|g| g.value.generation),
                rev,
            )
        } else {
            (None, 1)
        };
        let id = Uuid::new_v4();
        let secret = arcum_domain::random_secret();
        let token = InstallToken {
            id,
            ship: scope.tenant,
            resource,
            hash: arcum_domain::token_hash(&secret),
            issuer: ctx.user_id(),
            membership: ctx.membership_id(),
            membership_revision: ctx.membership_revision(),
            policy_revision: ctx.policy_revision(),
            expires_at,
            ceiling,
            file_driver,
            expected_generation,
            resource_revision,
            spent: None,
            claim_digest: None,
        };
        rows.commit(
            &snap,
            vec![],
            vec![typed_row(
                format!("@install-token/{id}"),
                format!("@install-token/{}", scope.tenant),
                "INSTALL_TOKEN_V1",
                "OPEN",
                1,
                &token,
            )?],
        )?;
        Ok(arcum_domain::format_token(id, &secret))
    }
    /// Revoke an installer token and retire its exact active generation, if redeemed.
    /// A grant row alone does not substitute for the original, actually
    /// spent, positively scoped administrator intent.
    #[cfg(feature = "file-driver-enrollment-review")]
    pub(super) fn driver_install_intent_current(
        &self,
        snap: &Snapshot,
        grant: &super::file_driver_enrollment::DriverGrant,
        now: u64,
    ) -> Result<bool, StoreError> {
        let rows = super::access::NativeRows(self.0.clone());
        let Some((stored, revision, state)) = rows.read::<InstallToken>(
            snap,
            &format!("@install-token/{}", grant.install_token),
            &format!("@install-token/{}", grant.ship),
            "INSTALL_TOKEN_V1",
        )? else {
            return Ok(false);
        };
        let t = stored.value;
        Ok(state == "SPENT" && revision == 2
            && t.id == grant.install_token && t.ship == grant.ship
            && t.resource == grant.resource && t.resource_revision == grant.resource_revision
            && t.issuer == grant.issuer && t.membership == grant.membership
            && t.membership_revision == grant.membership_revision
            && t.policy_revision == grant.policy_revision && t.expires_at == grant.expires_at
            && now < t.expires_at && t.claim_digest.is_some()
            && t.file_driver == Some(grant.driver) && grant.driver.within(&t.ceiling)
            && t.spent.as_ref().is_some_and(|r| {
                r.ship == grant.ship && r.resource == grant.resource && r.expires_at == grant.expires_at
                    && r.receipt.generation_id == grant.generation_id
                    && r.receipt.generation == grant.generation
                    && r.receipt.connector == grant.connector
                    && r.receipt.public_key == grant.device_public_key
                    && r.receipt.ceiling == t.ceiling
            }))
    }

    pub fn revoke_install(&self, ctx: &ShipContext, id: Uuid) -> Result<(), StoreError> {
        use super::access::{typed_row, NativeRows};
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        if id.is_nil() {
            return Err(StoreError::Denied);
        }
        let rows = NativeRows(self.0.clone());
        let key = format!("@install-token/{id}");
        let owner = format!("@install-token/{}", scope.tenant);
        let (stored, revision, state) = rows
            .read::<InstallToken>(&snap, &key, &owner, "INSTALL_TOKEN_V1")?
            .ok_or(StoreError::Denied)?;
        let token = stored.value;
        if token.id != id || token.ship != scope.tenant || token.resource.is_nil() {
            return Err(StoreError::Denied);
        }
        let mut updates = Vec::new();
        match (state.as_str(), revision, &token.spent, token.claim_digest) {
            ("REVOKED", 2, None, None) | ("REVOKED", 3, Some(_), Some(_)) => {
                return rows.recheck(&snap);
            }
            ("OPEN", 1, None, None) => {}
            ("SPENT", 2, Some(receipt), Some(_)) => {
                let current = self
                    .latest(&snap, token.resource)?
                    .ok_or(StoreError::Conflict)?;
                let mut generation = current.value;
                if receipt.ship != scope.tenant
                    || receipt.resource != token.resource
                    || generation.install_token != Some(id)
                    || generation.id != receipt.receipt.generation_id
                    || generation.generation != receipt.receipt.generation
                {
                    return Err(StoreError::Conflict);
                }
                if generation.active {
                    generation.active = false;
                    generation.revision = generation
                        .revision
                        .checked_add(1)
                        .ok_or(StoreError::Limit)?;
                    updates.push((
                        current.row,
                        current.version,
                        typed_row(
                            format!("@generation/{}", generation.id),
                            generation_owner(scope.tenant, token.resource),
                            "GENERATION_V1",
                            "RETIRED",
                            generation.revision,
                            &generation,
                        )?,
                    ));
                }
            }
            _ => return Err(StoreError::Conflict),
        }
        updates.push((
            stored.row,
            stored.version,
            typed_row(
                key,
                owner,
                "INSTALL_TOKEN_V1",
                "REVOKED",
                revision + 1,
                &token,
            )?,
        ));
        rows.commit(&snap, updates, vec![])?;
        Ok(())
    }

    pub fn redeem_install(
        &self,
        q: arcum_domain::enrollment::InstallClaim,
        now: u64,
    ) -> Result<arcum_domain::enrollment::InstallReceipt, StoreError> {
        use super::{
            access::{typed_row, NativeRows},
            runtime_registry::{Origin, Resource},
        };
        use arcum_domain::{
            enrollment::InstallReceipt,
            execution_authority::operation_digest,
            inventory::{InventoryResource, ResourceType},
        };
        let (id, secret) = arcum_domain::parse_token(&q.token).ok_or(StoreError::Denied)?;
        let bytes = q.signing_bytes().ok_or(StoreError::Denied)?;
        let sig: [u8; 64] = q
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Denied)?;
        arcum_domain::verify_execution_outcome(&q.public_key, &bytes, &sig)
            .map_err(|_| StoreError::Denied)?;
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        let rows = NativeRows(self.0.clone());
        let (stored, rev, state) = rows
            .read::<InstallToken>(
                &snap,
                &format!("@install-token/{id}"),
                &format!("@install-token/{}", scope.tenant),
                "INSTALL_TOKEN_V1",
            )?
            .ok_or(StoreError::Denied)?;
        let mut t = stored.value;
        if q.existing_resource.is_some_and(|r| r != t.resource)
            || t.id != id
            || t.ship != scope.tenant
            || t.resource.is_nil()
            || t.expires_at <= now
            || t.policy_revision != scope.policy_revision
            || !t.ceiling.valid()
            || t.file_driver.is_some_and(|driver| !driver.within(&t.ceiling))
            || !arcum_domain::same_hash(&t.hash, &arcum_domain::token_hash(&secret))
        {
            return Err(StoreError::Denied);
        }
        let ctx = snap
            .domain
            .select(t.issuer)
            .map_err(|_| StoreError::Denied)?;
        snap.domain
            .require_master(&ctx)
            .map_err(|_| StoreError::Denied)?;
        if ctx.membership_id() != t.membership
            || ctx.membership_revision() != t.membership_revision
            || ctx.policy_revision() != t.policy_revision
        {
            return Err(StoreError::Denied);
        }
        let latest = self.latest(&snap, t.resource)?;
        let digest = operation_digest(&bytes);
        if state == "REVOKED" {
            return Err(StoreError::Denied);
        }
        if let Some(receipt) = t.spent {
            if state != "SPENT"
                || rev != 2
                || t.claim_digest != Some(digest)
                || !latest.as_ref().is_some_and(|g| {
                    g.value.active
                        && g.value.id == receipt.receipt.generation_id
                        && g.value.generation == receipt.receipt.generation
                        && g.value.public_key == q.public_key
                        && g.value.expires_at == Some(t.expires_at)
                })
            {
                return Err(StoreError::Conflict);
            }
            rows.recheck(&snap)?;
            return Ok(receipt);
        }
        if state != "OPEN"
            || rev != 1
            || t.claim_digest.is_some()
            || latest.as_ref().map(|g| g.value.generation) != t.expected_generation
        {
            return Err(StoreError::Conflict);
        }
        let resource = t.resource;
        let existing = rows.read::<Resource>(
            &snap,
            &format!("@resource/{resource}"),
            &format!("@resource/{}", scope.tenant),
            "RESOURCE_V1",
        )?;
        let mut inserts = Vec::new();
        if let Some((r, rr, state)) = existing {
            if !r.value.active
                || state != "ACTIVE"
                || r.value.record.ship_id != scope.tenant
                || r.value.record.id != resource
                || r.value.record.resource_type.id != "server"
                || r.value.origin != Origin::BroughtIn
                || rr != t.resource_revision
            {
                return Err(StoreError::Denied);
            }
        } else {
            if t.expected_generation.is_some() || t.resource_revision != 1 {
                return Err(StoreError::Conflict);
            }
            let record = InventoryResource {
                id: resource,
                ship_id: scope.tenant,
                resource_type: ResourceType {
                    id: "server".into(),
                    version: 1,
                },
                name: q.name.clone(),
                revision: 1,
            };
            inserts.push(typed_row(
                format!("@resource/{resource}"),
                format!("@resource/{}", scope.tenant),
                "RESOURCE_V1",
                "ACTIVE",
                1,
                &Resource {
                    record,
                    origin: Origin::BroughtIn,
                    active: true,
                },
            )?);
        }
        let generation = t
            .expected_generation
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let active = Generation {
            id: q.generation_id,
            ship: scope.tenant,
            resource,
            connector: q.connector,
            public_key: q.public_key,
            generation,
            revision: 1,
            ceiling: t.ceiling.clone(),
            active: true,
            expires_at: Some(t.expires_at),
            install_token: Some(id),
        };
        let receipt = InstallReceipt {
            ship: scope.tenant,
            resource,
            expires_at: t.expires_at,
            receipt: ClaimReceipt {
                request: q.request,
                generation_id: q.generation_id,
                generation,
                connector: q.connector,
                public_key: q.public_key,
                ceiling: t.ceiling.clone(),
            },
        };
        let mut updates = Vec::new();
        if let Some(old) = latest {
            if old.value.id == active.id {
                return Err(StoreError::Conflict);
            }
            if old.value.active {
                // Retire authority and its issuing token in the same commit.
                // Older generations without a token link are invalidated by
                // retirement and cannot reconcile against the new generation.
                if let Some(prior_id) = old.value.install_token {
                    if prior_id == id {
                        return Err(StoreError::Conflict);
                    }
                    let (prior, prior_rev, prior_state) = rows
                        .read::<InstallToken>(
                            &snap,
                            &format!("@install-token/{prior_id}"),
                            &format!("@install-token/{}", scope.tenant),
                            "INSTALL_TOKEN_V1",
                        )?
                        .ok_or(StoreError::Conflict)?;
                    if prior_state != "SPENT"
                        || prior_rev != 2
                        || prior.value.id != prior_id
                        || prior.value.ship != scope.tenant
                        || prior.value.resource != resource
                        || !prior
                            .value
                            .spent
                            .as_ref()
                            .is_some_and(|r| r.receipt.generation_id == old.value.id)
                    {
                        return Err(StoreError::Conflict);
                    }
                    updates.push((
                        prior.row,
                        prior.version,
                        typed_row(
                            format!("@install-token/{prior_id}"),
                            format!("@install-token/{}", scope.tenant),
                            "INSTALL_TOKEN_V1",
                            "REVOKED",
                            3,
                            &prior.value,
                        )?,
                    ));
                }
                let mut retired = old.value;
                retired.active = false;
                retired.revision = retired.revision.checked_add(1).ok_or(StoreError::Limit)?;
                updates.push((
                    old.row,
                    old.version,
                    typed_row(
                        format!("@generation/{}", retired.id),
                        generation_owner(scope.tenant, resource),
                        "GENERATION_V1",
                        "RETIRED",
                        retired.revision,
                        &retired,
                    )?,
                ));
            }
        }
        t.spent = Some(receipt.clone());
        t.claim_digest = Some(digest);
        updates.push((
            stored.row,
            stored.version,
            typed_row(
                format!("@install-token/{id}"),
                format!("@install-token/{}", scope.tenant),
                "INSTALL_TOKEN_V1",
                "SPENT",
                2,
                &t,
            )?,
        ));
        inserts.push(typed_row(
            format!("@generation/{}", active.id),
            generation_owner(scope.tenant, resource),
            "GENERATION_V1",
            "ACTIVE",
            1,
            &active,
        )?);
        if let Some(driver) = t.file_driver {
            use super::file_driver_enrollment::DriverGrant;
            let grant = DriverGrant::redeemed(
                driver, &active, t.resource_revision, t.issuer, t.membership,
                t.membership_revision, t.policy_revision, t.expires_at,
            ).ok_or(StoreError::Denied)?;
            inserts.push(typed_row(
                DriverGrant::key(active.id),
                DriverGrant::owner(scope.tenant, resource),
                DriverGrant::KIND,
                "ACTIVE",
                1,
                &grant,
            )?);
        }
        inserts.push(typed_row(
            format!("@enroll-intent/{}", q.request),
            format!("@enroll-intent/{}", scope.tenant),
            "INSTALL_CLAIM_V1",
            "COMMITTED",
            generation,
            &(id, resource, active.id),
        )?);
        rows.commit(&snap, updates, inserts)?;
        Ok(receipt)
    }
}
