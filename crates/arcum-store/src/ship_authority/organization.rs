//! Native lab persistence for MAPT-016..019. Typed support rows share the
//! existing authority table's allocator and revision fence so changes to
//! group membership and the authority policy commit in a single native batch.
//! Layout (MAPT-020) belongs to Ship work and is deliberately not stored here.
//! This is an internal adapter; trusted resource/grant loading and credential
//! custody must be integrated before a public route can use it.
use super::*;
use arcum_domain::{
    inventory::InventoryResource,
    organization::{
        Assignment, Change as OrgChange, Collection, CollectionKind, Organization,
        OrganizationError, OrganizationGrant,
    },
};

#[derive(Clone, Debug, PartialEq, Eq)]
enum OrgRecord {
    Collection(Collection),
    Assignment(Assignment),
}
impl OrgRecord {
    fn id(&self) -> Uuid {
        match self {
            Self::Collection(c) => c.id,
            Self::Assignment(a) => a.id,
        }
    }
    fn encode(&self, ship: Uuid) -> Result<NativeValues, StoreError> {
        let (kind, a, b, revision) = match self {
            Self::Collection(c) => (
                match c.kind {
                    CollectionKind::Group => "GROUP",
                    CollectionKind::Label => "LABEL",
                },
                c.name.clone(),
                String::new(),
                c.revision,
            ),
            Self::Assignment(r) => (
                match r.kind {
                    CollectionKind::Group => "GROUP_ASSIGNMENT",
                    CollectionKind::Label => "LABEL_ASSIGNMENT",
                },
                r.resource_id.to_string(),
                r.collection_id.to_string(),
                r.revision,
            ),
        };
        Ok(NativeValues {
            id: format!("@org/{}", self.id()),
            owner: format!("@org/{ship}"),
            a,
            kind: kind.into(),
            b,
            revision: int_revision(revision)?,
        })
    }
}
struct NativeValues {
    id: String,
    owner: String,
    a: String,
    kind: String,
    b: String,
    revision: i64,
}
impl NativeValues {
    fn refs(&self) -> [ScalarRef<'_>; 6] {
        [
            ScalarRef::Text(&self.id),
            ScalarRef::Text(&self.owner),
            ScalarRef::Text(&self.a),
            ScalarRef::Text(&self.kind),
            ScalarRef::Text(&self.b),
            ScalarRef::Integer(self.revision),
        ]
    }
}
struct Stored {
    row: u64,
    native_version: u64,
    record: OrgRecord,
}
struct OrgSnapshot {
    authority: Snapshot,
    state: Organization,
    rows: Vec<Stored>,
}
fn int_revision(n: u64) -> Result<i64, StoreError> {
    if n == 0 {
        return Err(StoreError::Decode);
    }
    i64::try_from(n).map_err(|_| StoreError::Limit)
}
fn uuid(s: &str) -> Result<Uuid, StoreError> {
    let id = Uuid::parse_str(s).map_err(|_| StoreError::Decode)?;
    if id.is_nil() || id.to_string() != s {
        return Err(StoreError::Decode);
    }
    Ok(id)
}
fn decode_org(values: &[Scalar], ship: Uuid) -> Result<OrgRecord, StoreError> {
    let [Scalar::Text(id), Scalar::Text(owner), Scalar::Text(a), Scalar::Text(kind), Scalar::Text(b), Scalar::Integer(rev)] =
        values
    else {
        return Err(StoreError::Decode);
    };
    if owner != &format!("@org/{ship}") {
        return Err(StoreError::Denied);
    }
    let id = uuid(id.strip_prefix("@org/").ok_or(StoreError::Decode)?)?;
    let revision = u64::try_from(*rev).map_err(|_| StoreError::Decode)?;
    if revision == 0 {
        return Err(StoreError::Decode);
    }
    match kind.as_str() {
        "GROUP" | "LABEL" if b.is_empty() => Ok(OrgRecord::Collection(Collection {
            id,
            ship_id: ship,
            kind: if kind == "GROUP" {
                CollectionKind::Group
            } else {
                CollectionKind::Label
            },
            name: a.clone(),
            revision,
        })),
        "GROUP_ASSIGNMENT" | "LABEL_ASSIGNMENT" => Ok(OrgRecord::Assignment(Assignment {
            id,
            ship_id: ship,
            kind: if kind == "GROUP_ASSIGNMENT" {
                CollectionKind::Group
            } else {
                CollectionKind::Label
            },
            resource_id: uuid(a)?,
            collection_id: uuid(b)?,
            revision,
        })),
        _ => Err(StoreError::Decode),
    }
}
fn domain_error(e: OrganizationError) -> StoreError {
    match e {
        OrganizationError::Scope | OrganizationError::Denied => StoreError::Denied,
        OrganizationError::Stale | OrganizationError::Duplicate | OrganizationError::InUse => {
            StoreError::Conflict
        }
        OrganizationError::Limit => StoreError::Limit,
        OrganizationError::Invalid => StoreError::Decode,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrganizationReceipt {
    pub request: Uuid,
    pub actor: Uuid,
    pub target: Uuid,
    pub operation_digest: [u8; 32],
    pub scope: ScopeKey,
}
/// Open only from a trusted provisioned descriptor. Never expose this handle or
/// its raw snapshot through HTTP. Resource and grant inputs must be loaded by
/// trusted code and bound to the returned native fence version.
#[derive(Clone)]
pub struct ShipOrganizationStore(pub(super) ShipAuthorityReader);

impl ShipOrganizationStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAuthorityReader::open(
            registry, scope, connection,
        )?))
    }

    fn snapshot(&self, resources: &[InventoryResource]) -> Result<OrgSnapshot, StoreError> {
        let authority = self.0.snapshot(self.0.scope)?;
        let (state, rows) = self.organization_at(&authority, resources)?;
        Ok(OrgSnapshot {
            authority,
            state,
            rows,
        })
    }

    fn organization_at(
        &self,
        authority: &Snapshot,
        resources: &[InventoryResource],
    ) -> Result<(Organization, Vec<Stored>), StoreError> {
        let scope = self.0.scope;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let discriminator = format!("@org/{}", scope.tenant);
        self.0.admit()?;
        let rows = match table
            .submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(&discriminator),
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
        let mut stored = Vec::new();
        let mut collections = Vec::new();
        let mut assignments = Vec::new();
        for r in rows {
            if r.row <= FENCE_ROW || r.row >= authority.next_row || r.version == 0 {
                return Err(StoreError::Denied);
            }
            let record = decode_org(&r.values, scope.tenant)?;
            match &record {
                OrgRecord::Collection(c) => collections.push(c.clone()),
                OrgRecord::Assignment(a) => assignments.push(a.clone()),
            }
            stored.push(Stored {
                row: r.row,
                native_version: r.version,
                record,
            });
        }
        // Match reads are separate native calls; accept only if the shared
        // allocator version remained identical across both reads.
        self.0.admit()?;
        match table
            .read(*Uuid::new_v4().as_bytes(), FENCE_ROW, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version == authority.fence_version => {
                let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
                if decode_fence(&values, scope)? != authority.next_row {
                    return Err(StoreError::Conflict);
                }
            }
            _ => return Err(StoreError::Conflict),
        }
        let state = Organization::from_snapshot(
            scope.tenant,
            authority.fence_version,
            scope.policy_revision,
            resources,
            collections,
            assignments,
            Vec::new(),
        )
        .map_err(domain_error)?;
        Ok((state, stored))
    }

    /// Use the caller's exact authority snapshot and recheck its native fence.
    pub(super) fn load_at(
        &self,
        authority: &Snapshot,
        context: &ShipContext,
        resources: &[InventoryResource],
    ) -> Result<Organization, StoreError> {
        authority
            .domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let (state, _) = self.organization_at(authority, resources)?;
        Ok(state)
    }

    /// Internal complete snapshot, not a user-facing projection. Its revision
    /// is the actual native fence version, not a guessed increment.
    pub fn load(
        &self,
        context: &ShipContext,
        resources: &[InventoryResource],
    ) -> Result<Organization, StoreError> {
        let snap = self.snapshot(resources)?;
        snap.authority
            .domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        Ok(snap.state)
    }

    /// Mutate collections and assignments. A group cannot be deleted here
    /// until the separate layout-scope reference check is qualified.
    /// Unknown commit outcomes are not retried; reconcile the request instead.
    pub fn mutate(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        request: Uuid,
        resources: &[InventoryResource],
        grants: &[OrganizationGrant],
        op: OrgChange,
        now: u64,
    ) -> Result<OrganizationReceipt, StoreError> {
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let target = match &op {
            OrgChange::Create { id, .. }
            | OrgChange::Rename { id, .. }
            | OrgChange::Assign { id, .. }
            | OrgChange::Unassign { id, .. } => *id,
            OrgChange::Delete {
                id,
                kind: CollectionKind::Label,
                ..
            } => *id,
            _ => return Err(StoreError::Denied),
        };
        let operation_digest = mutation_digest(&op)?;
        let scope = self.0.scope;
        let snap = self.snapshot(resources)?;
        if expected_fence != snap.authority.fence_version {
            return Err(StoreError::Conflict);
        }
        let next = snap
            .state
            .apply(
                expected_fence,
                &snap.authority.domain,
                context,
                resources,
                grants,
                op,
                now,
            )
            .map_err(domain_error)?;
        let proposed: Vec<OrgRecord> = next
            .collections()
            .iter()
            .cloned()
            .map(OrgRecord::Collection)
            .chain(
                next.assignments()
                    .iter()
                    .cloned()
                    .map(OrgRecord::Assignment),
            )
            .collect();
        if proposed.len() >= usize::from(LIST_LIMIT) {
            return Err(StoreError::Limit);
        }
        let mut allocator = snap.authority.next_row;
        let mut updates: Vec<(u64, Option<u64>, NativeValues)> = Vec::new();
        for old in &snap.rows {
            match proposed.iter().find(|r| r.id() == old.record.id()) {
                Some(new) if new != &old.record => {
                    updates.push((old.row, Some(old.native_version), new.encode(scope.tenant)?));
                }
                Some(_) => (),
                None => {
                    // Retire the unique ID permanently instead of allowing
                    // identity reuse or a stale assignment to refer to new data.
                    let mut retired = old.record.encode(scope.tenant)?;
                    retired.owner = format!("@org-retired/{}", scope.tenant);
                    retired.kind = "RETIRED".into();
                    retired.a.clear();
                    retired.b.clear();
                    updates.push((old.row, Some(old.native_version), retired));
                }
            }
        }
        for new in &proposed {
            if !snap.rows.iter().any(|old| old.record.id() == new.id()) {
                updates.push((allocator, None, new.encode(scope.tenant)?));
                allocator = allocator.checked_add(1).ok_or(StoreError::Limit)?;
            }
        }
        if updates.is_empty() || updates.len() > 2 {
            return Err(StoreError::Conflict);
        }
        let policy_revision = next.policy_revision();
        let new_scope = ScopeKey {
            policy_revision,
            ..scope
        };
        if allocator > u64::from(crate::schema::RECORD_BUDGET) {
            return Err(StoreError::Limit);
        }
        let intent_row = allocator;
        allocator = allocator.checked_add(1).ok_or(StoreError::Limit)?;
        updates.push((
            FENCE_ROW,
            Some(snap.authority.fence_version),
            NativeValues {
                id: FENCE_ID.into(),
                owner: scope.tenant.to_string(),
                a: allocator.to_string(),
                kind: "FENCE".into(),
                b: "ACTIVE".into(),
                revision: int_revision(policy_revision)?,
            },
        ));
        updates.push((
            intent_row,
            None,
            NativeValues {
                id: format!("@org-intent/{request}"),
                owner: format!("@org-intent/{}", scope.tenant),
                a: context.user_id().to_string(),
                kind: "ORG_MUTATION_V1".into(),
                b: format!("{}:{}", target, digest_text(operation_digest)),
                revision: int_revision(policy_revision)?,
            },
        ));
        updates.sort_by_key(|r| r.0);
        let refs: Vec<_> = updates.iter().map(|r| r.2.refs()).collect();
        let changes: Vec<_> = updates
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
            Ok(Outcome::Committed(_)) => Ok(OrganizationReceipt {
                request,
                actor: context.user_id(),
                target,
                operation_digest,
                scope: new_scope,
            }),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            Err(e) => Err(StoreError::Engine(format!(
                "organization commit unknown; reconcile before retry: {e}"
            ))),
            _ => Err(StoreError::Engine(
                "organization commit unknown; reconcile before retry".into(),
            )),
        }
    }

    /// Positive evidence of one committed request. Absence is not a license
    /// to retry an operation whose previous transport outcome was unknown.
    pub fn reconcile(
        &self,
        context: &ShipContext,
        request: Uuid,
        expected_digest: [u8; 32],
    ) -> Result<Option<OrganizationReceipt>, StoreError> {
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let id = format!("@org-intent/{request}");
        self.0.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&id))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        validate_intent_row(row, snap.next_row)?;
        self.0.admit()?;
        let values = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version != 0 => {
                decode_scalars(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        let [Scalar::Text(found), Scalar::Text(owner), Scalar::Text(actor), Scalar::Text(kind), Scalar::Text(target), Scalar::Integer(revision)] =
            values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        if found != &id
            || owner != &format!("@org-intent/{}", scope.tenant)
            || kind != "ORG_MUTATION_V1"
            || uuid(actor)? != context.user_id()
        {
            return Err(StoreError::Denied);
        }
        let policy_revision = u64::try_from(*revision).map_err(|_| StoreError::Decode)?;
        if policy_revision == 0 || policy_revision > scope.policy_revision {
            return Err(StoreError::Decode);
        }
        let (target, digest) = target.split_once(':').ok_or(StoreError::Decode)?;
        let operation_digest = parse_digest(digest)?;
        if operation_digest != expected_digest {
            return Err(StoreError::Conflict);
        }
        Ok(Some(OrganizationReceipt {
            request,
            actor: context.user_id(),
            target: uuid(target)?,
            operation_digest,
            scope: ScopeKey {
                policy_revision,
                ..scope
            },
        }))
    }
}
/// Versioned deterministic JSON encoding of the typed change. No maps or
/// arbitrary caller-supplied digest are used. Preserve v1 encoding on upgrade.
pub fn mutation_digest(op: &OrgChange) -> Result<[u8; 32], StoreError> {
    let mut bytes = b"arcum-v4/organization-mutation/v1\0".to_vec();
    bytes.extend(serde_json::to_vec(op).map_err(|_| StoreError::Decode)?);
    Ok(arcum_domain::execution_authority::operation_digest(&bytes))
}
fn digest_text(digest: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}
fn parse_digest(s: &str) -> Result<[u8; 32], StoreError> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StoreError::Decode);
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| StoreError::Decode)?;
    }
    Ok(digest)
}
fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}
