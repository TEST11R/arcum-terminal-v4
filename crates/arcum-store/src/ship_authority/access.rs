//! Native lab grant, delegation and session authority (MAPT-021/048/049).
//! Records are typed and bounded; one native Commit binds every mutation to
//! the shared authority fence. Gateway identity, resource registry and account
//! client records must be obtained by trusted same-fence callers. No HTTP route.
use super::*;
use arcum_domain::{
    common_authority::{
        self as ca, Client, DelegatedGrant, Delegation, Grant, McpProof, McpSession, Subject,
        Target,
    },
    execution_authority::{operation_digest, Capability},
    inventory::InventoryResource,
    organization::{CollectionKind, Organization},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

const MAX_BODY: usize = 4096;
pub(super) struct Stored<T> {
    pub row: u64,
    pub version: u64,
    pub value: T,
}
pub(super) struct Row {
    id: String,
    owner: String,
    body: String,
    kind: &'static str,
    state: &'static str,
    revision: i64,
}
fn revision(n: u64) -> Result<i64, StoreError> {
    if n == 0 {
        return Err(StoreError::Decode);
    }
    i64::try_from(n).map_err(|_| StoreError::Limit)
}
pub(super) fn typed_row<T: Serialize>(
    id: String,
    owner: String,
    kind: &'static str,
    state: &'static str,
    rev: u64,
    value: &T,
) -> Result<Row, StoreError> {
    let body = serde_json::to_string(value).map_err(|_| StoreError::Decode)?;
    if body.len() > MAX_BODY {
        return Err(StoreError::Limit);
    }
    Ok(Row {
        id,
        owner,
        body,
        kind,
        state,
        revision: revision(rev)?,
    })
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
fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}
pub(super) fn active_text(active: bool) -> &'static str {
    if active {
        "ACTIVE"
    } else {
        "REVOKED"
    }
}
pub(super) fn decode<T: DeserializeOwned>(
    values: &[Scalar],
    id: Option<&str>,
    owner: &str,
    kind: &str,
) -> Result<(String, T, u64, String), StoreError> {
    let [Scalar::Text(key), Scalar::Text(own), Scalar::Text(body), Scalar::Text(k), Scalar::Text(state), Scalar::Integer(rev)] =
        values
    else {
        return Err(StoreError::Decode);
    };
    if id.is_some_and(|id| id != key)
        || own != owner
        || k != kind
        || *rev <= 0
        || body.len() > MAX_BODY
    {
        return Err(StoreError::Denied);
    }
    Ok((
        key.clone(),
        serde_json::from_str(body).map_err(|_| StoreError::Decode)?,
        *rev as u64,
        state.clone(),
    ))
}
fn exact_row<T: DeserializeOwned>(
    mut matches: Vec<libssdb::client::MatchRow>,
    next_row: u64,
    id: &str,
    owner: &str,
    kind: &str,
) -> Result<Option<(Stored<T>, u64, String)>, StoreError> {
    if matches.len() > 1 {
        return Err(StoreError::Decode);
    }
    let Some(m) = matches.pop() else {
        return Ok(None);
    };
    validate_intent_row(m.row, next_row)?;
    if m.version == 0 {
        return Err(StoreError::Decode);
    }
    let (_, value, revision, state) = decode(&m.values, Some(id), owner, kind)?;
    Ok(Some((
        Stored {
            row: m.row,
            version: m.version,
            value,
        },
        revision,
        state,
    )))
}

#[cfg(test)]
mod exact_read_tests {
    use super::*;
    use libssdb::client::MatchRow;
    fn row() -> MatchRow {
        MatchRow {
            row: 3,
            version: 7,
            values: vec![
                Scalar::Text("key".into()),
                Scalar::Text("ship".into()),
                Scalar::Text("42".into()),
                Scalar::Text("TEST".into()),
                Scalar::Text("ACTIVE".into()),
                Scalar::Integer(2),
            ],
        }
    }
    fn read(rows: Vec<MatchRow>) -> Result<Option<(Stored<u64>, u64, String)>, StoreError> {
        exact_row(rows, 5, "key", "ship", "TEST")
    }
    #[test]
    fn exact_match_preserves_native_and_typed_versions() {
        let (r, rev, state) = read(vec![row()]).unwrap().unwrap();
        assert_eq!((r.row, r.version, r.value, rev), (3, 7, 42, 2));
        assert_eq!(state, "ACTIVE");
        assert!(read(vec![]).unwrap().is_none());
    }
    #[test]
    fn exact_match_refuses_duplicates_stale_addresses_and_mismatched_metadata() {
        assert!(read(vec![row(), row()]).is_err());
        for address in [0, 1, 5, 6] {
            let mut r = row();
            r.row = address;
            assert!(read(vec![r]).is_err());
        }
        let mut r = row();
        r.version = 0;
        assert!(read(vec![r]).is_err());
        for field in [0, 1, 3] {
            let mut r = row();
            r.values[field] = Scalar::Text("other".into());
            assert!(read(vec![r]).is_err());
        }
        let mut r = row();
        r.values[5] = Scalar::Integer(0);
        assert!(read(vec![r]).is_err());
    }
}

#[derive(Clone)]
pub(super) struct NativeRows(pub ShipAuthorityReader);
impl NativeRows {
    pub fn read<T: DeserializeOwned>(
        &self,
        snap: &Snapshot,
        id: &str,
        owner: &str,
        kind: &str,
    ) -> Result<Option<(Stored<T>, u64, String)>, StoreError> {
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        // The unique key and projected values are obtained in one native
        // Match, reducing proof and audit pressure and eliminating a
        // Locate/Read race. The caller still must recheck its native fence.
        let matches = match table
            .submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 0,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(id),
                    },
                    limit: 2,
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
        exact_row(matches, snap.next_row, id, owner, kind)
    }
    pub fn list<T: DeserializeOwned>(
        &self,
        snap: &Snapshot,
        owner: &str,
        kind: &str,
    ) -> Result<Vec<(String, Stored<T>, u64, String)>, StoreError> {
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
                        value: ScalarRef::Text(owner),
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
            .map(|r| {
                validate_intent_row(r.row, snap.next_row)?;
                if r.version == 0 {
                    return Err(StoreError::Decode);
                }
                let (key, value, rev, state) = decode(&r.values, None, owner, kind)?;
                Ok((
                    key,
                    Stored {
                        row: r.row,
                        version: r.version,
                        value,
                    },
                    rev,
                    state,
                ))
            })
            .collect()
    }
    pub fn recheck(&self, snap: &Snapshot) -> Result<(), StoreError> {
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
    /// Native uniqueness plus allocator CAS. Insert addresses are assigned here,
    /// never taken from external requests. Unknown outcome is not retried.
    pub fn commit(
        &self,
        snap: &Snapshot,
        updates: Vec<(u64, u64, Row)>,
        inserts: Vec<Row>,
    ) -> Result<(), StoreError> {
        if updates.len() + inserts.len() > 15 || updates.is_empty() && inserts.is_empty() {
            return Err(StoreError::Limit);
        }
        let mut rows = Vec::new();
        for (row, version, value) in updates {
            validate_intent_row(row, snap.next_row)?;
            if version == 0 {
                return Err(StoreError::Conflict);
            }
            rows.push((row, Some(version), value));
        }
        let mut next = snap.next_row;
        for value in inserts {
            rows.push((next, None, value));
            next = next.checked_add(1).ok_or(StoreError::Limit)?;
        }
        if next > u64::from(crate::schema::RECORD_BUDGET) + 1 {
            return Err(StoreError::Limit);
        }
        let scope = self.0.scope;
        rows.push((
            FENCE_ROW,
            Some(snap.fence_version),
            Row {
                id: FENCE_ID.into(),
                owner: scope.tenant.to_string(),
                body: next.to_string(),
                kind: "FENCE",
                state: "ACTIVE",
                revision: revision(scope.policy_revision)?,
            },
        ));
        rows.sort_by_key(|r| r.0);
        if rows.windows(2).any(|w| w[0].0 == w[1].0) {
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
                "authority commit unknown; reconcile original request: {e}"
            ))),
            _ => Err(StoreError::Engine(
                "authority commit unknown; reconcile original request".into(),
            )),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantRecord {
    pub grant: Grant,
    pub source: Option<Uuid>,
}
impl GrantRecord {
    fn row(&self) -> Result<Row, StoreError> {
        let g = &self.grant;
        typed_row(
            format!("@grant/{}", g.id),
            format!("@grant/{}", g.ship),
            "GRANT_V1",
            active_text(g.active),
            g.revision,
            self,
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DelegationRecord {
    pub id: Uuid,
    pub ship: Uuid,
    pub client: Uuid,
    pub client_revision: u64,
    pub delegator_user: Uuid,
    pub delegator_membership: Uuid,
    pub delegator_revision: u64,
    pub revision: u64,
    pub policy_revision: u64,
    pub expires: u64,
    pub active: bool,
}
impl DelegationRecord {
    fn from_domain(d: &Delegation) -> Self {
        Self {
            id: d.id,
            ship: d.ship,
            client: d.client,
            client_revision: d.client_revision,
            delegator_user: d.delegator.user_id(),
            delegator_membership: d.delegator.membership_id(),
            delegator_revision: d.delegator.membership_revision(),
            revision: d.revision,
            policy_revision: d.policy_revision,
            expires: d.expires,
            active: d.active,
        }
    }
    pub fn current(
        &self,
        snap: &Snapshot,
        scope: ScopeKey,
        now: u64,
    ) -> Result<Delegation, StoreError> {
        let ctx = snap
            .domain
            .select(self.delegator_user)
            .map_err(|_| StoreError::Denied)?;
        if !self.active
            || self.ship != scope.tenant
            || self.policy_revision != scope.policy_revision
            || ctx.membership_id() != self.delegator_membership
            || ctx.membership_revision() != self.delegator_revision
            || now >= self.expires
        {
            return Err(StoreError::Denied);
        }
        Ok(Delegation {
            id: self.id,
            ship: self.ship,
            client: self.client,
            client_revision: self.client_revision,
            delegator: ctx,
            revision: self.revision,
            policy_revision: self.policy_revision,
            expires: self.expires,
            active: true,
        })
    }
    fn row(&self) -> Result<Row, StoreError> {
        typed_row(
            format!("@delegation/{}", self.id),
            format!("@delegation/{}", self.ship),
            "DELEGATION_V1",
            active_text(self.active),
            self.revision,
            self,
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    request: Uuid,
    actor: Uuid,
    target: Uuid,
    action: String,
    revision: u64,
}
fn intent(
    scope: ScopeKey,
    request: Uuid,
    actor: Uuid,
    target: Uuid,
    action: &str,
    rev: u64,
) -> Result<Row, StoreError> {
    if [request, actor, target].iter().any(|id| id.is_nil()) {
        return Err(StoreError::Denied);
    }
    typed_row(
        format!("@access-intent/{request}"),
        format!("@access-intent/{}", scope.tenant),
        "ACCESS_INTENT_V1",
        "COMMITTED",
        rev,
        &Intent {
            request,
            actor,
            target,
            action: action.into(),
            revision: rev,
        },
    )
}
pub(super) fn challenge_row(
    scope: ScopeKey,
    challenge: [u8; 32],
    session: Uuid,
) -> Result<Row, StoreError> {
    if challenge == [0; 32] || session.is_nil() {
        return Err(StoreError::Denied);
    }
    let key = challenge
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    typed_row(
        format!("@mcp-challenge/{key}"),
        format!("@mcp-challenge/{}", scope.tenant),
        "MCP_CHALLENGE_V1",
        "CONSUMED",
        1,
        &session,
    )
}
/// Internal explicit management grant, loaded from trusted authority at the
/// same native fence. Master membership alone does not supply this grant.
#[derive(Clone, Debug)]
pub struct GrantManager {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub revision: u64,
    pub target: Target,
    pub capabilities: Vec<Capability>,
    pub expires: u64,
    pub active: bool,
}
#[derive(Clone, Debug)]
pub struct GrantRequest {
    pub id: Uuid,
    pub user: Uuid,
    pub target: Target,
    pub capability: Capability,
    pub expires: u64,
}
fn target_exists(
    target: Target,
    ship: Uuid,
    org: &Organization,
    resources: &[InventoryResource],
) -> bool {
    match target {
        Target::Ship => true,
        Target::Resource(id) => {
            !id.is_nil()
                && resources
                    .iter()
                    .any(|r| r.id == id && r.ship_id == ship && r.revision != 0)
        }
        Target::Group { id, revision } => org.collections().iter().any(|g| {
            g.id == id
                && g.ship_id == ship
                && g.kind == CollectionKind::Group
                && g.revision == revision
        }),
    }
}
fn narrows(parent: Target, target: Target, org: &Organization) -> bool {
    match (parent, target) {
        (Target::Ship, _) => true,
        (a, b) if a == b => true,
        (Target::Group { id, revision }, Target::Resource(resource)) => {
            org.collections()
                .iter()
                .any(|g| g.id == id && g.kind == CollectionKind::Group && g.revision == revision)
                && org.assignments().iter().any(|a| {
                    a.collection_id == id
                        && a.resource_id == resource
                        && a.kind == CollectionKind::Group
                })
        }
        _ => false,
    }
}
fn manager_allows(
    m: &GrantManager,
    ctx: &ShipContext,
    org: &Organization,
    target: Target,
    cap: Capability,
    expires: u64,
    now: u64,
) -> bool {
    !m.id.is_nil()
        && m.active
        && m.revision != 0
        && m.ship == ctx.ship_id()
        && m.membership == ctx.membership_id()
        && m.membership_revision == ctx.membership_revision()
        && m.policy_revision == ctx.policy_revision()
        && now < m.expires
        && expires <= m.expires
        && m.capabilities.contains(&cap)
        && narrows(m.target, target, org)
}
#[derive(Clone)]
pub struct ShipAccessStore(pub(super) NativeRows);
impl ShipAccessStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(NativeRows(ShipAuthorityReader::open(
            registry, scope, connection,
        )?)))
    }
    /// Current native allocator fence for the trusted scoped registry loader.
    pub fn authority_fence(&self, context: &ShipContext) -> Result<u64, StoreError> {
        let snap = self.0 .0.snapshot(self.0 .0.scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        self.0.recheck(&snap)?;
        Ok(snap.fence_version)
    }
    /// Return only the named grant to its current member/delegator or to a
    /// current Master with separately checked grant-read authority.
    pub fn inspect_grant(
        &self,
        context: &ShipContext,
        id: Uuid,
        may_inspect_others: bool,
    ) -> Result<(Grant, u64), StoreError> {
        let snap = self.0 .0.snapshot(self.0 .0.scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let record = self.grant(&snap, id)?.value;
        let owned = match record.grant.subject {
            Subject::Member(m) => m == context.membership_id(),
            Subject::Delegation(d) => {
                self.delegation(&snap, d)?.value.delegator_membership == context.membership_id()
            }
        };
        if !owned {
            if !may_inspect_others {
                return Err(StoreError::Denied);
            }
            snap.domain
                .require_master(context)
                .map_err(|_| StoreError::Denied)?;
        }
        self.0.recheck(&snap)?;
        Ok((record.grant, snap.fence_version))
    }
    /// Current member grants only. Scope and policy are checked again at use.
    pub fn own_grants(&self, ctx: &ShipContext, now: u64) -> Result<(Vec<Grant>, u64), StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let grants = self.own_grants_at(&snap, ctx, now)?;
        self.0.recheck(&snap)?;
        Ok((grants, snap.fence_version))
    }

    /// Resolve the verified account and list its current member grants under one fence.
    pub fn own_grants_for_member(
        &self,
        user: Uuid,
        now: u64,
    ) -> Result<(Vec<Grant>, u64, Uuid), StoreError> {
        let snap = self.0 .0.snapshot(self.0 .0.scope)?;
        let ctx = snap.domain.select(user).map_err(|_| StoreError::Denied)?;
        let grants = self.own_grants_at(&snap, &ctx, now)?;
        self.0.recheck(&snap)?;
        Ok((grants, snap.fence_version, ctx.ship_id()))
    }

    /// Read grants against the caller's already revalidated authority snapshot.
    /// The caller must recheck that snapshot before releasing its response.
    pub(super) fn own_grants_at(
        &self,
        snap: &Snapshot,
        ctx: &ShipContext,
        now: u64,
    ) -> Result<Vec<Grant>, StoreError> {
        let scope = self.0 .0.scope;
        let rows =
            self.0
                .list::<GrantRecord>(snap, &format!("@grant/{}", scope.tenant), "GRANT_V1")?;
        let mut grants = Vec::new();
        let mut ids = std::collections::HashSet::new();
        for (key, row, rev, state) in rows {
            let rec = row.value;
            let g = rec.grant;
            if g.id.is_nil()
                || key != format!("@grant/{}", g.id)
                || g.ship != scope.tenant
                || g.revision != rev
                || state != active_text(g.active)
                || g.policy_revision == 0
                || g.subject_revision == 0
                || g.expires == 0
                || !ids.insert(g.id)
                || match g.subject {
                    Subject::Member(m) => m.is_nil() || rec.source.is_some(),
                    Subject::Delegation(d) => {
                        d.is_nil() || rec.source.is_none_or(|id| id.is_nil() || id == g.id)
                    }
                }
            {
                return Err(StoreError::Decode);
            }
            if g.active
                && g.subject == Subject::Member(ctx.membership_id())
                && g.subject_revision == ctx.membership_revision()
                && g.policy_revision == ctx.policy_revision()
                && now < g.expires
            {
                grants.push(g);
            }
        }
        grants.sort_by_key(|g| g.id);
        Ok(grants)
    }
    pub(super) fn grant(
        &self,
        snap: &Snapshot,
        id: Uuid,
    ) -> Result<Stored<GrantRecord>, StoreError> {
        if id.is_nil() {
            return Err(StoreError::Denied);
        }
        let ship = self.0 .0.scope.tenant;
        let (r, rev, state) = self
            .0
            .read::<GrantRecord>(
                snap,
                &format!("@grant/{id}"),
                &format!("@grant/{ship}"),
                "GRANT_V1",
            )?
            .ok_or(StoreError::Missing)?;
        let g = &r.value.grant;
        if g.id != id
            || g.ship != ship
            || g.revision != rev
            || state != active_text(g.active)
            || g.policy_revision == 0
            || g.subject_revision == 0
            || g.expires == 0
            || match g.subject {
                Subject::Member(m) => m.is_nil() || r.value.source.is_some(),
                Subject::Delegation(d) => {
                    d.is_nil() || r.value.source.is_none_or(|s| s.is_nil() || s == id)
                }
            }
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    pub(super) fn delegation(
        &self,
        snap: &Snapshot,
        id: Uuid,
    ) -> Result<Stored<DelegationRecord>, StoreError> {
        if id.is_nil() {
            return Err(StoreError::Denied);
        }
        let ship = self.0 .0.scope.tenant;
        let (r, rev, state) = self
            .0
            .read::<DelegationRecord>(
                snap,
                &format!("@delegation/{id}"),
                &format!("@delegation/{ship}"),
                "DELEGATION_V1",
            )?
            .ok_or(StoreError::Missing)?;
        let d = &r.value;
        if d.id != id
            || d.ship != ship
            || d.revision != rev
            || state != active_text(d.active)
            || [d.client, d.delegator_user, d.delegator_membership]
                .iter()
                .any(|id| id.is_nil())
            || d.client_revision == 0
            || d.delegator_revision == 0
            || d.policy_revision == 0
            || d.expires == 0
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    pub(super) fn session(
        &self,
        snap: &Snapshot,
        id: Uuid,
    ) -> Result<Stored<McpSession>, StoreError> {
        if id.is_nil() {
            return Err(StoreError::Denied);
        }
        let ship = self.0 .0.scope.tenant;
        let (r, rev, state) = self
            .0
            .read::<McpSession>(
                snap,
                &format!("@mcp-session/{id}"),
                &format!("@mcp-session/{ship}"),
                "MCP_SESSION_V1",
            )?
            .ok_or(StoreError::Missing)?;
        let s = &r.value;
        if s.id != id
            || s.ship != ship
            || s.revision != rev
            || state != active_text(s.active)
            || [s.client, s.delegation, s.issuer, s.audience]
                .iter()
                .any(|id| id.is_nil())
            || s.client_revision == 0
            || s.delegation_revision == 0
            || s.token_hash == [0; 32]
            || s.expires == 0
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    pub(super) fn organization(
        &self,
        snap: &Snapshot,
        ctx: &ShipContext,
        resources: &[InventoryResource],
    ) -> Result<Organization, StoreError> {
        super::organization::ShipOrganizationStore(self.0 .0.clone()).load_at(snap, ctx, resources)
    }
    pub fn issue_member_grant(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        manager: &GrantManager,
        resources: &[InventoryResource],
        request_id: Uuid,
        request: GrantRequest,
        now: u64,
    ) -> Result<Grant, StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let recipient = snap
            .domain
            .select(request.user)
            .map_err(|_| StoreError::Denied)?;
        let org = self.organization(&snap, context, resources)?;
        if request.id.is_nil()
            || now >= request.expires
            || !target_exists(request.target, scope.tenant, &org, resources)
            || !manager_allows(
                manager,
                context,
                &org,
                request.target,
                request.capability,
                request.expires,
                now,
            )
        {
            return Err(StoreError::Denied);
        }
        let grant = Grant {
            id: request.id,
            ship: scope.tenant,
            subject: Subject::Member(recipient.membership_id()),
            subject_revision: recipient.membership_revision(),
            target: request.target,
            capability: request.capability,
            revision: 1,
            policy_revision: scope.policy_revision,
            expires: request.expires,
            active: true,
        };
        self.0.commit(
            &snap,
            Vec::new(),
            vec![
                GrantRecord {
                    grant: grant.clone(),
                    source: None,
                }
                .row()?,
                intent(
                    scope,
                    request_id,
                    context.user_id(),
                    grant.id,
                    "ISSUE_GRANT",
                    1,
                )?,
            ],
        )?;
        Ok(grant)
    }
    pub fn revoke_grant(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        manager: &GrantManager,
        resources: &[InventoryResource],
        request: Uuid,
        grant_id: Uuid,
        expected_revision: u64,
        now: u64,
    ) -> Result<(), StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let org = self.organization(&snap, context, resources)?;
        let mut r = self.grant(&snap, grant_id)?;
        let g = &mut r.value.grant;
        if !g.active
            || g.revision != expected_revision
            || !manager_allows(manager, context, &org, g.target, g.capability, now, now)
        {
            return Err(StoreError::Denied);
        }
        g.active = false;
        g.revision = g.revision.checked_add(1).ok_or(StoreError::Limit)?;
        let rev = g.revision;
        self.0.commit(
            &snap,
            vec![(r.row, r.version, r.value.row()?)],
            vec![intent(
                scope,
                request,
                context.user_id(),
                grant_id,
                "REVOKE_GRANT",
                rev,
            )?],
        )
    }
    /// All source grants come from native storage. At most 13 child grants
    /// fit alongside the delegation, intent and shared fence.
    pub fn create_delegation(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        resources: &[InventoryResource],
        client: &Client,
        consenting_user: Uuid,
        delegation_id: Uuid,
        request_id: Uuid,
        expires: u64,
        requested: &[DelegatedGrant],
        may_delegate: bool,
        now: u64,
    ) -> Result<(Delegation, Vec<Grant>), StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        if requested.is_empty() || requested.len() > 13 {
            return Err(StoreError::Limit);
        }
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let org = self.organization(&snap, context, resources)?;
        let mut source = Vec::new();
        for req in requested {
            if !target_exists(req.target, scope.tenant, &org, resources) {
                return Err(StoreError::Denied);
            }
            if !source.iter().any(|g: &Grant| g.id == req.source_grant) {
                let g = self.grant(&snap, req.source_grant)?;
                if g.value.source.is_some() {
                    return Err(StoreError::Denied);
                }
                source.push(g.value.grant);
            }
        }
        let (d, grants) = ca::delegate(
            &snap.domain,
            &org,
            context,
            client,
            consenting_user,
            delegation_id,
            expires,
            &source,
            requested,
            &[],
            may_delegate,
            now,
        )
        .map_err(|_| StoreError::Denied)?;
        let mut rows = vec![
            DelegationRecord::from_domain(&d).row()?,
            intent(
                scope,
                request_id,
                context.user_id(),
                d.id,
                "CREATE_DELEGATION",
                1,
            )?,
        ];
        for g in &grants {
            let req = requested
                .iter()
                .find(|r| r.id == g.id)
                .ok_or(StoreError::Decode)?;
            rows.push(
                GrantRecord {
                    grant: g.clone(),
                    source: Some(req.source_grant),
                }
                .row()?,
            );
        }
        self.0.commit(&snap, Vec::new(), rows)?;
        Ok((d, grants))
    }
    /// Delegator may revoke their own delegation. A current Master may revoke
    /// another with separate trusted management authorization.
    pub fn revoke_delegation(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        id: Uuid,
        request: Uuid,
        expected_revision: u64,
        may_manage_others: bool,
    ) -> Result<(), StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let mut d = self.delegation(&snap, id)?;
        if d.value.delegator_membership != context.membership_id() {
            if !may_manage_others {
                return Err(StoreError::Denied);
            }
            snap.domain
                .require_master(context)
                .map_err(|_| StoreError::Denied)?;
        }
        if !d.value.active || d.value.revision != expected_revision {
            return Err(StoreError::Conflict);
        }
        d.value.active = false;
        d.value.revision = d.value.revision.checked_add(1).ok_or(StoreError::Limit)?;
        self.0.commit(
            &snap,
            vec![(d.row, d.version, d.value.row()?)],
            vec![intent(
                scope,
                request,
                context.user_id(),
                id,
                "REVOKE_DELEGATION",
                d.value.revision,
            )?],
        )
    }
    /// Gateway creates a session with a random bearer, stores only its hash,
    /// verifies the device signature and consumes the gateway challenge.
    /// The account client pin and gateway issuer/audience are trusted inputs.
    pub fn register_session(
        &self,
        expected_fence: u64,
        client: &Client,
        session: McpSession,
        issuer: Uuid,
        audience: Uuid,
        expected_challenge: [u8; 32],
        proof: McpProof<'_>,
        now: u64,
    ) -> Result<(), StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        if session.revision != 1
            || !session.active
            || proof.challenge != expected_challenge
            || proof.request_digest != session_registration_digest(&session)
        {
            return Err(StoreError::Denied);
        }
        let d = self
            .delegation(&snap, session.delegation)?
            .value
            .current(&snap, scope, now)?;
        let challenge = proof.challenge;
        ca::authenticate_mcp(
            &snap.domain,
            client,
            &d,
            &session,
            audience,
            issuer,
            proof,
            now,
        )
        .map_err(|_| StoreError::Denied)?;
        self.0.commit(
            &snap,
            Vec::new(),
            vec![
                typed_row(
                    format!("@mcp-session/{}", session.id),
                    format!("@mcp-session/{}", scope.tenant),
                    "MCP_SESSION_V1",
                    "ACTIVE",
                    1,
                    &session,
                )?,
                challenge_row(scope, challenge, session.id)?,
            ],
        )
    }
    pub fn revoke_session(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        session_id: Uuid,
        request: Uuid,
        may_manage_others: bool,
    ) -> Result<(), StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let mut s = self.session(&snap, session_id)?;
        let d = self.delegation(&snap, s.value.delegation)?;
        if d.value.delegator_membership != context.membership_id() {
            if !may_manage_others {
                return Err(StoreError::Denied);
            }
            snap.domain
                .require_master(context)
                .map_err(|_| StoreError::Denied)?;
        }
        if !s.value.active {
            return Err(StoreError::Conflict);
        }
        s.value.active = false;
        s.value.revision = s.value.revision.checked_add(1).ok_or(StoreError::Limit)?;
        let row = typed_row(
            format!("@mcp-session/{session_id}"),
            format!("@mcp-session/{}", scope.tenant),
            "MCP_SESSION_V1",
            "REVOKED",
            s.value.revision,
            &s.value,
        )?;
        self.0.commit(
            &snap,
            vec![(s.row, s.version, row)],
            vec![intent(
                scope,
                request,
                context.user_id(),
                session_id,
                "REVOKE_SESSION",
                s.value.revision,
            )?],
        )
    }
    /// Trusted operator reconciliation. A successful receipt is not authority.
    pub fn reconcile(
        &self,
        context: &ShipContext,
        request: Uuid,
    ) -> Result<Option<(Uuid, String, u64)>, StoreError> {
        let scope = self.0 .0.scope;
        let snap = self.0 .0.snapshot(scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let result = self.0.read::<Intent>(
            &snap,
            &format!("@access-intent/{request}"),
            &format!("@access-intent/{}", scope.tenant),
            "ACCESS_INTENT_V1",
        )?;
        let receipt = if let Some((r, rev, state)) = result {
            let i = r.value;
            if i.request != request
                || i.actor != context.user_id()
                || i.target.is_nil()
                || rev != i.revision
                || state != "COMMITTED"
            {
                return Err(StoreError::Denied);
            }
            Some((i.target, i.action, i.revision))
        } else {
            None
        };
        self.0.recheck(&snap)?;
        Ok(receipt)
    }
}
pub fn session_registration_digest(s: &McpSession) -> [u8; 32] {
    let mut b = b"arcum-v4/mcp-session-registration/v1\0".to_vec();
    b.extend_from_slice(s.id.as_bytes());
    b.extend_from_slice(&s.token_hash);
    operation_digest(&b)
}
