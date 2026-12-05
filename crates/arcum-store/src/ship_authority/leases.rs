//! MAPT-024/026 native admission lab candidate. Member and MCP calls use
//! current native membership, grants, groups, mode and enrollment generation.
//! A signed lease, nonce, job and concurrency slot are atomically recorded.
//! Dispatch is claimed once; a lost response never authorizes a second send.
//! This module does not start a process or establish remote execution custody.
use super::access::{challenge_row, typed_row, NativeRows, Row, ShipAccessStore, Stored};
use super::*;
use arcum_domain::{
    common_authority::{
        self as ca, AuthorityInput, Caller, Client, Connection, Connector, ExecutionPolicy, Grant,
        Issuer, McpProof, Subject, Tool,
    },
    enrollment::Generation,
    execution_authority::{self as ea, Actor, Capability, CurrentAuthority, Lease},
    inventory::InventoryResource,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Admitted,
    DispatchClaimed,
    CancelRequested,
    Succeeded,
    Failed,
    Cancelled,
}
impl Phase {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
    fn text(self) -> &'static str {
        match self {
            Self::Admitted => "ADMITTED",
            Self::DispatchClaimed => "DISPATCH_CLAIMED",
            Self::CancelRequested => "CANCEL_REQUESTED",
            Self::Succeeded => "SUCCEEDED",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub lease: Lease,
    pub phase: Phase,
    pub revision: u64,
    pub connector_key: [u8; 32],
    pub admitted_at: u64,
    pub dispatched_at: Option<u64>,
    pub ended_at: Option<u64>,
    pub outcome_digest: Option<[u8; 32]>,
}
impl Job {
    fn valid(&self, ship: Uuid, id: Uuid) -> bool {
        let b = &self.lease.binding;
        if b.ship != ship
            || b.job != id
            || id.is_nil()
            || self.lease.nonce.is_nil()
            || b.resource.is_nil()
            || b.connector.is_nil()
            || b.connector_generation == 0
            || self.revision == 0
            || self.connector_key == [0; 32]
            || self.admitted_at < self.lease.issued_at
            || self.admitted_at >= self.lease.expires_at
            || self
                .dispatched_at
                .is_some_and(|t| t < self.admitted_at || t >= self.lease.expires_at)
        {
            return false;
        }
        match self.phase {
            Phase::Admitted => {
                self.dispatched_at.is_none()
                    && self.ended_at.is_none()
                    && self.outcome_digest.is_none()
            }
            Phase::DispatchClaimed | Phase::CancelRequested => {
                self.dispatched_at.is_some()
                    && self.ended_at.is_none()
                    && self.outcome_digest.is_none()
            }
            Phase::Succeeded | Phase::Failed => {
                self.dispatched_at.is_some()
                    && self
                        .ended_at
                        .is_some_and(|t| t >= self.dispatched_at.unwrap_or(u64::MAX))
                    && self.outcome_digest.is_some_and(|d| d != [0; 32])
            }
            Phase::Cancelled => {
                self.ended_at
                    .is_some_and(|t| t >= self.dispatched_at.unwrap_or(self.admitted_at))
                    && self.outcome_digest.is_some_and(|d| d != [0; 32])
            }
        }
    }
    fn row(&self) -> Result<Row, StoreError> {
        let b = &self.lease.binding;
        typed_row(
            format!("@job/{}", b.job),
            format!("@job/{}", b.ship),
            "LEASE_JOB_V1",
            self.phase.text(),
            self.revision,
            self,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    job: Uuid,
    nonce: Uuid,
    ship: Uuid,
    resource: Uuid,
    capability: Capability,
    active: bool,
}
fn active_owner(ship: Uuid, resource: Uuid, cap: Capability) -> String {
    format!("@slot/{ship}/{resource}/{}", cap as u8)
}
impl Slot {
    fn for_lease(l: &Lease) -> Self {
        let b = &l.binding;
        Self {
            job: b.job,
            nonce: l.nonce,
            ship: b.ship,
            resource: b.resource,
            capability: b.capability,
            active: true,
        }
    }
    fn row(&self) -> Result<Row, StoreError> {
        let owner = if self.active {
            active_owner(self.ship, self.resource, self.capability)
        } else {
            format!("@slot-closed/{}", self.ship)
        };
        typed_row(
            format!("@slot/{}", self.job),
            owner,
            "LEASE_SLOT_V1",
            if self.active { "ACTIVE" } else { "RELEASED" },
            if self.active { 1 } else { 2 },
            self,
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    request: Uuid,
    job: Uuid,
    actor: Uuid,
    phase: Phase,
    at: u64,
    revision: u64,
}
fn event(
    scope: ScopeKey,
    request: Uuid,
    job: &Job,
    actor: Uuid,
    at: u64,
) -> Result<Row, StoreError> {
    if request.is_nil() || actor.is_nil() {
        return Err(StoreError::Denied);
    }
    let id = job.lease.binding.job;
    typed_row(
        format!("@job-event/{request}"),
        format!("@job-event/{}", scope.tenant),
        "JOB_EVENT_V1",
        job.phase.text(),
        job.revision,
        &Event {
            request,
            job: id,
            actor,
            phase: job.phase,
            at,
            revision: job.revision,
        },
    )
}
/// These non-native inputs are supplied by the trusted adapter/registry
/// loader against expected_fence, not deserialized from a network request.
/// The native membership, group, grant, generation and mode records are
/// independently loaded by this store.
pub struct ExecutionInput<'a> {
    pub expected_fence: u64,
    pub resources: &'a [InventoryResource],
    pub resource: &'a InventoryResource,
    pub resource_active: bool,
    pub rented: bool,
    pub execution: &'a ExecutionPolicy,
    pub tool: &'a Tool,
    pub connector: &'a Connector,
    pub connection: &'a Connection,
    pub issuer: &'a Issuer,
    pub canonical_parameters: &'a [u8],
    pub grant: Uuid,
    pub job: Uuid,
    pub now: u64,
}
pub struct McpCall<'a> {
    pub client: &'a Client,
    pub issuer: Uuid,
    pub audience: Uuid,
    pub expected_challenge: [u8; 32],
    pub proof: McpProof<'a>,
}
struct Resolved {
    current: CurrentAuthority,
    generation: Generation,
    challenge: Option<([u8; 32], Uuid)>,
}
#[derive(Clone)]
pub struct ShipLeaseStore(pub(super) ShipAccessStore);
impl ShipLeaseStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAccessStore::open(registry, scope, connection)?))
    }
    fn rows(&self) -> &NativeRows {
        &self.0 .0
    }
    fn reader(&self) -> &ShipAuthorityReader {
        &self.rows().0
    }
    fn snap(&self, expected: u64) -> Result<Snapshot, StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        if expected == 0 || snap.fence_version != expected {
            return Err(StoreError::Conflict);
        }
        Ok(snap)
    }
    fn job(&self, snap: &Snapshot, id: Uuid) -> Result<Stored<Job>, StoreError> {
        let ship = self.reader().scope.tenant;
        let (r, rev, state) = self
            .rows()
            .read::<Job>(
                snap,
                &format!("@job/{id}"),
                &format!("@job/{ship}"),
                "LEASE_JOB_V1",
            )?
            .ok_or(StoreError::Missing)?;
        if !r.value.valid(ship, id) || r.value.revision != rev || state != r.value.phase.text() {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    fn slot(&self, snap: &Snapshot, l: &Lease) -> Result<Stored<Slot>, StoreError> {
        let expected = Slot::for_lease(l);
        let (r, rev, state) = self
            .rows()
            .read::<Slot>(
                snap,
                &format!("@slot/{}", expected.job),
                &active_owner(expected.ship, expected.resource, expected.capability),
                "LEASE_SLOT_V1",
            )?
            .ok_or(StoreError::Missing)?;
        if r.value != expected || rev != 1 || state != "ACTIVE" {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    fn count(
        &self,
        snap: &Snapshot,
        input: &ExecutionInput<'_>,
        exclude: Option<Uuid>,
    ) -> Result<u32, StoreError> {
        let ship = self.reader().scope.tenant;
        let resource = input.resource.id;
        let cap = input.tool.capability;
        let slots =
            self.rows()
                .list::<Slot>(snap, &active_owner(ship, resource, cap), "LEASE_SLOT_V1")?;
        let mut seen = std::collections::HashSet::new();
        let mut count = 0u32;
        for (key, r, rev, state) in slots {
            let s = r.value;
            if key != format!("@slot/{}", s.job)
                || s.job.is_nil()
                || s.nonce.is_nil()
                || s.ship != ship
                || s.resource != resource
                || s.capability != cap
                || !s.active
                || rev != 1
                || state != "ACTIVE"
                || !seen.insert(s.job)
            {
                return Err(StoreError::Decode);
            }
            if Some(s.job) != exclude {
                count = count.checked_add(1).ok_or(StoreError::Limit)?;
            }
        }
        if exclude.is_some_and(|id| !seen.contains(&id)) {
            return Err(StoreError::Conflict);
        }
        Ok(count)
    }
    fn resolve(
        &self,
        snap: &Snapshot,
        input: &ExecutionInput<'_>,
        ctx: &ShipContext,
        caller: Caller<'_>,
        grants: &[Grant],
        exclude: Option<Uuid>,
        challenge: Option<([u8; 32], Uuid)>,
    ) -> Result<Resolved, StoreError> {
        let scope = self.reader().scope;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        // The resource must appear exactly once in the trusted complete view.
        let mut matches = input.resources.iter().filter(|r| r.id == input.resource.id);
        if matches.next() != Some(input.resource)
            || matches.next().is_some()
            || input.resource.ship_id != scope.tenant
        {
            return Err(StoreError::Denied);
        }
        let org = self.0.organization(snap, ctx, input.resources)?;
        let (policy, policy_fence) =
            super::operating_policy::ShipPolicyStore(self.reader().clone()).load(ctx)?;
        let (generation, generation_fence) =
            super::enrollment::ShipEnrollmentStore(self.reader().clone())
                .current_generation(ctx, input.resource.id)?;
        if policy_fence != snap.fence_version || generation_fence != snap.fence_version {
            return Err(StoreError::Conflict);
        }
        let generation = generation.ok_or(StoreError::Denied)?;
        let c = input.connector;
        if generation.connector != c.id
            || generation.generation != c.generation
            || generation.ship != scope.tenant
            || generation.resource != input.resource.id
            || (generation.ceiling.read_only && !c.read_only)
            || c.capabilities
                .iter()
                .any(|cap| !generation.ceiling.capabilities.contains(cap))
        {
            return Err(StoreError::Denied);
        }
        let active_jobs = self.count(snap, input, exclude)?;
        let current = ca::prepare_authority(AuthorityInput {
            members: &snap.domain,
            org: &org,
            caller,
            resource: input.resource,
            rented: input.rented,
            resource_active: input.resource_active,
            grants,
            grant_id: input.grant,
            operating: &policy,
            execution: input.execution,
            tool: input.tool,
            connector: c,
            connection: input.connection,
            issuer: input.issuer,
            canonical_parameters: input.canonical_parameters,
            job: input.job,
            now: input.now,
            active_jobs,
        })
        .map_err(|_| StoreError::Denied)?;
        Ok(Resolved {
            current,
            generation,
            challenge,
        })
    }
    fn resolve_member(
        &self,
        snap: &Snapshot,
        ctx: &ShipContext,
        input: &ExecutionInput<'_>,
        exclude: Option<Uuid>,
    ) -> Result<Resolved, StoreError> {
        let grant = self.0.grant(snap, input.grant)?;
        if grant.value.source.is_some() {
            return Err(StoreError::Denied);
        }
        self.resolve(
            snap,
            input,
            ctx,
            Caller::Member(ctx),
            &[grant.value.grant],
            exclude,
            None,
        )
    }
    fn resolve_mcp(
        &self,
        snap: &Snapshot,
        input: &ExecutionInput<'_>,
        call: McpCall<'_>,
        exclude: Option<Uuid>,
    ) -> Result<Resolved, StoreError> {
        if call.expected_challenge != call.proof.challenge {
            return Err(StoreError::Denied);
        }
        let challenge = call.proof.challenge;
        let session = self.0.session(snap, call.proof.session)?.value;
        let delegation = self.0.delegation(snap, session.delegation)?.value.current(
            snap,
            self.reader().scope,
            input.now,
        )?;
        let grant = self.0.grant(snap, input.grant)?.value;
        if grant.grant.subject != Subject::Delegation(delegation.id) {
            return Err(StoreError::Denied);
        }
        let parent = self
            .0
            .grant(snap, grant.source.ok_or(StoreError::Denied)?)?
            .value;
        if parent.source.is_some() {
            return Err(StoreError::Denied);
        }
        let auth = ca::authenticate_mcp(
            &snap.domain,
            call.client,
            &delegation,
            &session,
            call.audience,
            call.issuer,
            call.proof,
            input.now,
        )
        .map_err(|_| StoreError::Denied)?;
        self.resolve(
            snap,
            input,
            &delegation.delegator,
            Caller::Mcp(&auth),
            &[grant.grant, parent.grant],
            exclude,
            Some((challenge, session.id)),
        )
    }
    /// Prepare an exact binding for the independently scoped issuer to sign.
    /// This does not reserve a slot, consume a nonce or authorize dispatch.
    pub fn prepare_member(
        &self,
        ctx: &ShipContext,
        input: &ExecutionInput<'_>,
    ) -> Result<CurrentAuthority, StoreError> {
        let snap = self.snap(input.expected_fence)?;
        let resolved = self.resolve_member(&snap, ctx, input, None)?;
        self.rows().recheck(&snap)?;
        Ok(resolved.current)
    }
    pub fn prepare_mcp(
        &self,
        input: &ExecutionInput<'_>,
        call: McpCall<'_>,
    ) -> Result<CurrentAuthority, StoreError> {
        let snap = self.snap(input.expected_fence)?;
        let resolved = self.resolve_mcp(&snap, input, call, None)?;
        self.rows().recheck(&snap)?;
        Ok(resolved.current)
    }
    fn admit(
        &self,
        snap: &Snapshot,
        input: &ExecutionInput<'_>,
        resolved: Resolved,
        lease: &Lease,
        signature: &[u8; 64],
    ) -> Result<Job, StoreError> {
        ea::verify_exact_lease(lease, signature, &resolved.current, input.now)
            .map_err(|_| StoreError::Denied)?;
        let b = &lease.binding;
        let job = Job {
            lease: lease.clone(),
            phase: Phase::Admitted,
            revision: 1,
            connector_key: resolved.generation.public_key,
            admitted_at: input.now,
            dispatched_at: None,
            ended_at: None,
            outcome_digest: None,
        };
        let mut rows = vec![
            job.row()?,
            Slot::for_lease(lease).row()?,
            typed_row(
                format!("@lease-nonce/{}", lease.nonce),
                format!("@lease-nonce/{}", b.ship),
                "LEASE_NONCE_V1",
                "CONSUMED",
                1,
                &b.job,
            )?,
        ];
        if let Some((challenge, session)) = resolved.challenge {
            rows.push(challenge_row(self.reader().scope, challenge, session)?);
        }
        self.rows().commit(snap, Vec::new(), rows)?;
        Ok(job)
    }
    pub fn admit_member(
        &self,
        ctx: &ShipContext,
        input: &ExecutionInput<'_>,
        lease: &Lease,
        signature: &[u8; 64],
    ) -> Result<Job, StoreError> {
        let snap = self.snap(input.expected_fence)?;
        let resolved = self.resolve_member(&snap, ctx, input, None)?;
        self.admit(&snap, input, resolved, lease, signature)
    }
    pub fn admit_mcp(
        &self,
        input: &ExecutionInput<'_>,
        call: McpCall<'_>,
        lease: &Lease,
        signature: &[u8; 64],
    ) -> Result<Job, StoreError> {
        let snap = self.snap(input.expected_fence)?;
        let resolved = self.resolve_mcp(&snap, input, call, None)?;
        self.admit(&snap, input, resolved, lease, signature)
    }
    fn dispatch(
        &self,
        snap: &Snapshot,
        input: &ExecutionInput<'_>,
        resolved: Resolved,
        request: Uuid,
        old: Stored<Job>,
        signature: &[u8; 64],
    ) -> Result<Job, StoreError> {
        let mut job = old.value;
        if job.phase != Phase::Admitted
            || job.lease.binding.job != input.job
            || job.connector_key != resolved.generation.public_key
        {
            return Err(StoreError::Denied);
        }
        ea::verify_exact_lease(&job.lease, signature, &resolved.current, input.now)
            .map_err(|_| StoreError::Denied)?;
        self.slot(snap, &job.lease)?;
        job.phase = Phase::DispatchClaimed;
        job.revision = job.revision.checked_add(1).ok_or(StoreError::Limit)?;
        job.dispatched_at = Some(input.now);
        let mut rows = vec![event(
            self.reader().scope,
            request,
            &job,
            job.lease.binding.actor,
            input.now,
        )?];
        if let Some((challenge, session)) = resolved.challenge {
            rows.push(challenge_row(self.reader().scope, challenge, session)?);
        }
        self.rows()
            .commit(snap, vec![(old.row, old.version, job.row()?)], rows)?;
        // Only this positive commit permits one downstream delivery attempt.
        // Unknown dispatch outcomes must be reconciled, never re-dispatched.
        Ok(job)
    }
    pub fn claim_dispatch_member(
        &self,
        ctx: &ShipContext,
        input: &ExecutionInput<'_>,
        request: Uuid,
        signature: &[u8; 64],
    ) -> Result<Job, StoreError> {
        let snap = self.snap(input.expected_fence)?;
        let job = self.job(&snap, input.job)?;
        let resolved = self.resolve_member(&snap, ctx, input, Some(input.job))?;
        self.dispatch(&snap, input, resolved, request, job, signature)
    }
    /// MCP dispatch rechecks identity/delegation and consumes a NEW signed
    /// challenge; the admission challenge cannot be reused for delivery.
    pub fn claim_dispatch_mcp(
        &self,
        input: &ExecutionInput<'_>,
        call: McpCall<'_>,
        request: Uuid,
        signature: &[u8; 64],
    ) -> Result<Job, StoreError> {
        let snap = self.snap(input.expected_fence)?;
        let job = self.job(&snap, input.job)?;
        let resolved = self.resolve_mcp(&snap, input, call, Some(input.job))?;
        self.dispatch(&snap, input, resolved, request, job, signature)
    }
    pub fn inspect(
        &self,
        ctx: &ShipContext,
        id: Uuid,
        may_inspect_others: bool,
    ) -> Result<(Job, u64), StoreError> {
        let snap = self.reader().snapshot(self.reader().scope)?;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let job = self.job(&snap, id)?.value;
        let b = &job.lease.binding;
        if b.actor_kind != Actor::Member
            || b.actor != ctx.user_id()
            || b.membership_or_delegation != ctx.membership_id()
        {
            if !may_inspect_others {
                return Err(StoreError::Denied);
            }
            snap.domain
                .require_master(ctx)
                .map_err(|_| StoreError::Denied)?;
        }
        self.rows().recheck(&snap)?;
        Ok((job, snap.fence_version))
    }
    /// A never-dispatched job can be cancelled locally. A claimed dispatch
    /// retains its slot until confirmed terminal evidence, even after expiry,
    /// policy LOCKED, connector replacement or an ambiguous remote response.
    pub fn request_cancel(
        &self,
        ctx: &ShipContext,
        expected_fence: u64,
        request: Uuid,
        grant: &CancelGrant,
        expected_job_revision: u64,
        now: u64,
    ) -> Result<Job, StoreError> {
        let snap = self.snap(expected_fence)?;
        let scope = self.reader().scope;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        if !grant.active
            || grant.id.is_nil()
            || grant.revision == 0
            || grant.ship != scope.tenant
            || grant.membership != ctx.membership_id()
            || grant.membership_revision != ctx.membership_revision()
            || grant.policy_revision != scope.policy_revision
            || now >= grant.expires
        {
            return Err(StoreError::Denied);
        }
        let old = self.job(&snap, grant.job)?;
        let mut job = old.value;
        if job.revision != expected_job_revision
            || now < job.admitted_at
            || job.dispatched_at.is_some_and(|t| now < t)
        {
            return Err(StoreError::Conflict);
        }
        let mut updates = Vec::new();
        match job.phase {
            Phase::Admitted => {
                let slot = self.slot(&snap, &job.lease)?;
                let mut released = slot.value;
                released.active = false;
                updates.push((slot.row, slot.version, released.row()?));
                job.phase = Phase::Cancelled;
                job.ended_at = Some(now);
                let mut bytes = b"arcum-v4/local-cancel/v1\0".to_vec();
                bytes.extend_from_slice(request.as_bytes());
                bytes.extend_from_slice(job.lease.nonce.as_bytes());
                job.outcome_digest = Some(ea::operation_digest(&bytes));
            }
            Phase::DispatchClaimed => job.phase = Phase::CancelRequested,
            _ => return Err(StoreError::Conflict),
        }
        job.revision = job.revision.checked_add(1).ok_or(StoreError::Limit)?;
        updates.push((old.row, old.version, job.row()?));
        self.rows().commit(
            &snap,
            updates,
            vec![event(scope, request, &job, ctx.user_id(), now)?],
        )?;
        Ok(job)
    }
    /// A retired device key can report an old job's outcome, but cannot
    /// admit or dispatch new work. The independent runtime observer must
    /// confirm terminal closure; signed self-report alone releases no slot.
    pub fn confirm_outcome(
        &self,
        expected_fence: u64,
        request: Uuid,
        evidence: &OutcomeEvidence,
        signature: &[u8; 64],
        terminal_independently_confirmed: bool,
        now: u64,
    ) -> Result<Job, StoreError> {
        if !terminal_independently_confirmed
            || evidence.digest == [0; 32]
            || !evidence.phase.terminal()
            || evidence.observed_at > now
        {
            return Err(StoreError::Denied);
        }
        let snap = self.snap(expected_fence)?;
        let old = self.job(&snap, evidence.job)?;
        let mut job = old.value;
        let b = &job.lease.binding;
        if !matches!(job.phase, Phase::DispatchClaimed | Phase::CancelRequested)
            || evidence.ship != b.ship
            || evidence.nonce != job.lease.nonce
            || evidence.connector != b.connector
            || evidence.generation != b.connector_generation
            || evidence.operation_digest != b.operation_digest
            || evidence.job_revision != job.revision
            || job.dispatched_at.is_none_or(|t| evidence.observed_at < t)
        {
            return Err(StoreError::Denied);
        }
        arcum_domain::verify_execution_outcome(
            &job.connector_key,
            &outcome_signing_bytes(evidence),
            signature,
        )
        .map_err(|_| StoreError::Denied)?;
        let slot = self.slot(&snap, &job.lease)?;
        let mut released = slot.value;
        released.active = false;
        job.phase = evidence.phase;
        job.ended_at = Some(evidence.observed_at);
        job.outcome_digest = Some(evidence.digest);
        job.revision = job.revision.checked_add(1).ok_or(StoreError::Limit)?;
        self.rows().commit(
            &snap,
            vec![
                (old.row, old.version, job.row()?),
                (slot.row, slot.version, released.row()?),
            ],
            vec![event(
                self.reader().scope,
                request,
                &job,
                evidence.connector,
                now,
            )?],
        )?;
        Ok(job)
    }
}
#[derive(Clone, Debug)]
pub struct CancelGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub job: Uuid,
    pub revision: u64,
    pub expires: u64,
    pub active: bool,
}
#[derive(Clone, Debug)]
pub struct OutcomeEvidence {
    pub ship: Uuid,
    pub job: Uuid,
    pub nonce: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub job_revision: u64,
    pub operation_digest: [u8; 32],
    pub phase: Phase,
    pub observed_at: u64,
    pub digest: [u8; 32],
}
pub fn outcome_signing_bytes(e: &OutcomeEvidence) -> Vec<u8> {
    let mut bytes = b"arcum-v4/job-outcome/v1\0".to_vec();
    for id in [e.ship, e.job, e.nonce, e.connector] {
        bytes.extend_from_slice(id.as_bytes());
    }
    for n in [e.generation, e.job_revision, e.observed_at] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    bytes.extend_from_slice(e.phase.text().as_bytes());
    bytes.extend_from_slice(&e.operation_digest);
    bytes.extend_from_slice(&e.digest);
    bytes
}
