//! MAPT-021/047..055: common member/MCP authority and lease preparation.
//! Trusted current records only. Neither a prepared binding nor an authenticated
//! MCP identity is a permit. Durable nonce/audit admission and native fencing
//! are still required before issuing or executing a lease.
use crate::{
    execution_authority::{
        operation_digest, Actor, Binding, Capability, CurrentAuthority, Mode, MAX_LEASE_SECONDS,
    },
    inventory::{InventoryResource, ResourceType},
    organization::{CollectionKind, Organization},
    ship::{ShipContext, ShipMemberships},
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Subject {
    Member(Uuid),
    Delegation(Uuid),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    Ship,
    Resource(Uuid),
    Group { id: Uuid, revision: u64 },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: Uuid,
    pub ship: Uuid,
    pub subject: Subject,
    pub subject_revision: u64,
    pub target: Target,
    pub capability: Capability,
    pub revision: u64,
    pub policy_revision: u64,
    pub expires: u64,
    pub active: bool,
}
#[derive(Clone, Debug)]
pub struct Client {
    pub id: Uuid,
    pub owner: Uuid,
    pub issuer: Uuid,
    pub public_key: [u8; 32],
    pub revision: u64,
    pub active: bool,
}
#[derive(Clone, Debug)]
pub struct Delegation {
    pub id: Uuid,
    pub ship: Uuid,
    pub client: Uuid,
    pub client_revision: u64,
    pub delegator: ShipContext,
    pub revision: u64,
    pub policy_revision: u64,
    pub expires: u64,
    pub active: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSession {
    pub id: Uuid,
    pub ship: Uuid,
    pub client: Uuid,
    pub delegation: Uuid,
    pub delegation_revision: u64,
    pub client_revision: u64,
    pub issuer: Uuid,
    pub audience: Uuid,
    pub token_hash: [u8; 32],
    pub expires: u64,
    pub revision: u64,
    pub active: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Scope,
    Stale,
    Denied,
    Expired,
    Ceiling,
    Mode,
    Proof,
    Unsupported,
}
fn ids_ok(ids: &[Uuid]) -> bool {
    ids.iter().all(|id| !id.is_nil())
}

/// Proof is over an exact gateway-generated challenge and request digest.
/// Challenge freshness and one-time consumption belong to the gateway.
pub struct McpProof<'a> {
    pub session: Uuid,
    pub challenge: [u8; 32],
    pub request_digest: [u8; 32],
    pub token: &'a [u8],
    pub signature: &'a [u8; 64],
}
pub fn mcp_signing_bytes(session: &McpSession, challenge: [u8; 32], digest: [u8; 32]) -> Vec<u8> {
    let mut b = b"arcum-v4/mcp-request/v1\0".to_vec();
    for id in [
        session.id,
        session.ship,
        session.client,
        session.delegation,
        session.issuer,
        session.audience,
    ] {
        b.extend_from_slice(id.as_bytes());
    }
    for n in [
        session.revision,
        session.delegation_revision,
        session.client_revision,
        session.expires,
    ] {
        b.extend_from_slice(&n.to_be_bytes());
    }
    b.extend_from_slice(&challenge);
    b.extend_from_slice(&digest);
    b
}
/// Authenticated for this exact request, never a persistent global role.
pub struct AuthenticatedMcp<'a> {
    client: &'a Client,
    delegation: &'a Delegation,
    session: &'a McpSession,
    request_digest: [u8; 32],
}
pub fn authenticate_mcp<'a>(
    members: &ShipMemberships,
    client: &'a Client,
    delegation: &'a Delegation,
    session: &'a McpSession,
    audience: Uuid,
    issuer: Uuid,
    proof: McpProof<'_>,
    now: u64,
) -> Result<AuthenticatedMcp<'a>, Error> {
    if !ids_ok(&[
        client.id,
        client.owner,
        client.issuer,
        delegation.id,
        delegation.ship,
        session.id,
        audience,
        issuer,
    ]) || client.revision == 0
        || delegation.revision == 0
        || session.revision == 0
        || proof.challenge == [0; 32]
        || proof.request_digest == [0; 32]
        || proof.token.len() != 32
        || session.token_hash == [0; 32]
    {
        return Err(Error::Invalid);
    }
    if !client.active || !delegation.active || !session.active {
        return Err(Error::Denied);
    }
    members
        .revalidate(&delegation.delegator)
        .map_err(|_| Error::Stale)?;
    if delegation.delegator.ship_id() != delegation.ship
        || delegation.delegator.policy_revision() != delegation.policy_revision
        || delegation.client != client.id
        || delegation.client_revision != client.revision
        || session.ship != delegation.ship
        || session.client != client.id
        || session.delegation != delegation.id
        || session.delegation_revision != delegation.revision
        || session.client_revision != client.revision
        || session.issuer != issuer
        || client.issuer != issuer
        || session.audience != audience
        || proof.session != session.id
    {
        return Err(Error::Scope);
    }
    if now >= session.expires || now >= delegation.expires || session.expires > delegation.expires {
        return Err(Error::Expired);
    }
    if !crate::same_hash(&crate::token_hash(proof.token), &session.token_hash) {
        return Err(Error::Proof);
    }
    let key = VerifyingKey::from_bytes(&client.public_key).map_err(|_| Error::Proof)?;
    key.verify_strict(
        &mcp_signing_bytes(session, proof.challenge, proof.request_digest),
        &Signature::from_bytes(proof.signature),
    )
    .map_err(|_| Error::Proof)?;
    Ok(AuthenticatedMcp {
        client,
        delegation,
        session,
        request_digest: proof.request_digest,
    })
}

#[derive(Clone, Debug)]
pub struct OperatingPolicy {
    pub ship: Uuid,
    pub mode: Mode,
    pub revision: u64,
    pub changed_by: Uuid,
    pub changed_at: u64,
    pub reason: Uuid,
}
/// Only the current Master plus separately authenticated policy-management
/// authorization may change mode. A native writer must CAS the shared fence.
pub fn change_mode(
    current: &OperatingPolicy,
    members: &ShipMemberships,
    context: &ShipContext,
    expected: u64,
    mode: Mode,
    explicit_policy_grant: bool,
    reason: Uuid,
    now: u64,
) -> Result<OperatingPolicy, Error> {
    members.require_master(context).map_err(|_| Error::Denied)?;
    if !explicit_policy_grant || reason.is_nil() || current.ship != context.ship_id() {
        return Err(Error::Denied);
    }
    if expected == 0
        || expected != current.revision
        || expected != context.policy_revision()
        || now < current.changed_at
    {
        return Err(Error::Stale);
    }
    if current.mode == mode {
        return Err(Error::Invalid);
    }
    Ok(OperatingPolicy {
        ship: current.ship,
        mode,
        revision: expected.checked_add(1).ok_or(Error::Invalid)?,
        changed_by: context.user_id(),
        changed_at: now,
        reason,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub id: Uuid,
    pub resource_type: ResourceType,
    pub version: u64,
    pub adapter: Uuid,
    pub adapter_version: u64,
    pub capability: Capability,
    pub active: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPolicy {
    pub ship: Uuid,
    pub resource: Uuid,
    pub capability: Capability,
    pub revision: u64,
    pub policy_revision: u64,
    pub max_lease_seconds: u64,
    pub concurrency_limit: u32,
    pub maintenance_allowed: bool,
    pub active: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connector {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub generation: u64,
    pub read_only: bool,
    pub capabilities: Vec<Capability>,
    pub active: bool,
    pub valid_until: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub id: Uuid,
    pub ship: Uuid,
    pub generation: u64,
    pub public_key: [u8; 32],
    pub expires: u64,
    pub active: bool,
}
/// Connector-first; alternate credentials are never materialized here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub observed_host_identity: [u8; 32],
    pub allocation: Option<AllocationPin>,
    pub revision: u64,
    pub active: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllocationPin {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub provider_ship: Uuid,
    pub starts: u64,
    pub expires: u64,
    pub revision: u64,
    pub verified: bool,
    pub active: bool,
}
pub enum Caller<'a> {
    Member(&'a ShipContext),
    Mcp(&'a AuthenticatedMcp<'a>),
}

fn target_matches(target: Target, resource: &InventoryResource, org: &Organization) -> bool {
    match target {
        Target::Ship => true,
        Target::Resource(id) => id == resource.id,
        Target::Group { id, revision } => {
            org.collections().iter().any(|g| {
                g.ship_id == resource.ship_id
                    && g.id == id
                    && g.kind == CollectionKind::Group
                    && g.revision == revision
            }) && org.assignments().iter().any(|a| {
                a.ship_id == resource.ship_id
                    && a.resource_id == resource.id
                    && a.collection_id == id
                    && a.kind == CollectionKind::Group
            })
        }
    }
}
fn grant_matches(
    g: &Grant,
    subject: Subject,
    revision: u64,
    policy: u64,
    resource: &InventoryResource,
    org: &Organization,
    cap: Capability,
    now: u64,
) -> bool {
    !g.id.is_nil()
        && g.active
        && g.revision != 0
        && g.ship == resource.ship_id
        && g.subject == subject
        && g.subject_revision == revision
        && g.policy_revision == policy
        && g.capability == cap
        && now < g.expires
        && target_matches(g.target, resource, org)
}

pub struct AuthorityInput<'a> {
    pub members: &'a ShipMemberships,
    pub org: &'a Organization,
    pub caller: Caller<'a>,
    pub resource: &'a InventoryResource,
    pub rented: bool,
    pub resource_active: bool,
    pub grants: &'a [Grant],
    pub grant_id: Uuid,
    pub operating: &'a OperatingPolicy,
    pub execution: &'a ExecutionPolicy,
    pub tool: &'a Tool,
    pub connector: &'a Connector,
    pub connection: &'a Connection,
    pub issuer: &'a Issuer,
    /// From typed server-side validation, never a browser-supplied digest.
    pub canonical_parameters: &'a [u8],
    pub job: Uuid,
    pub now: u64,
    /// Trusted observed count; durable admission must reserve a slot atomically.
    pub active_jobs: u32,
}
/// Bind a typed request to its exact tool, target, connection, policy and job.
/// The same digest is signed by MCP clients and embedded in operation leases.
pub fn request_digest(
    resource: &InventoryResource,
    tool: &Tool,
    connection: &Connection,
    policy: &ExecutionPolicy,
    grant: Uuid,
    job: Uuid,
    parameters: &[u8],
) -> [u8; 32] {
    let mut bytes = b"arcum-v4/typed-request/v2\0".to_vec();
    for id in [
        resource.ship_id,
        resource.id,
        tool.id,
        tool.adapter,
        connection.id,
        connection.connector,
        grant,
        job,
    ] {
        bytes.extend_from_slice(id.as_bytes());
    }
    for rev in [
        resource.revision,
        tool.version,
        tool.adapter_version,
        connection.revision,
        connection.generation,
        policy.revision,
        policy.policy_revision,
    ] {
        bytes.extend_from_slice(&rev.to_be_bytes());
    }
    // The exact versioned type is a part of the execution contract.
    bytes.extend_from_slice(&(resource.resource_type.id.len() as u64).to_be_bytes());
    bytes.extend_from_slice(resource.resource_type.id.as_bytes());
    bytes.extend_from_slice(&resource.resource_type.version.to_be_bytes());
    bytes.extend_from_slice(&(tool.resource_type.id.len() as u64).to_be_bytes());
    bytes.extend_from_slice(tool.resource_type.id.as_bytes());
    bytes.extend_from_slice(&tool.resource_type.version.to_be_bytes());
    bytes.push(tool.capability as u8);
    bytes.extend_from_slice(&connection.host_identity);
    if let Some(a) = &connection.allocation {
        bytes.push(1);
        bytes.extend_from_slice(a.id.as_bytes());
        bytes.extend_from_slice(a.provider_ship.as_bytes());
        for n in [a.revision, a.starts, a.expires] {
            bytes.extend_from_slice(&n.to_be_bytes());
        }
    } else {
        bytes.push(0);
    }
    bytes.extend_from_slice(parameters);
    operation_digest(&bytes)
}

/// Resolve a common exact lease binding from current authority. Does not sign,
/// consume a nonce, start a process or accept customer credential references.
pub fn prepare_authority(i: AuthorityInput<'_>) -> Result<CurrentAuthority, Error> {
    let (r, p, x, t, c, k, u, now) = (
        i.resource,
        i.operating,
        i.execution,
        i.tool,
        i.connector,
        i.connection,
        i.issuer,
        i.now,
    );
    if !ids_ok(&[
        r.id, r.ship_id, t.id, t.adapter, c.id, k.id, u.id, i.job, i.grant_id,
    ]) || [
        r.revision,
        p.revision,
        x.revision,
        t.version,
        t.adapter_version,
        c.generation,
        k.revision,
        u.generation,
    ]
    .contains(&0)
        || t.resource_type != r.resource_type
        || i.canonical_parameters.is_empty()
        || i.canonical_parameters.len() > 16_384
        || k.host_identity == [0; 32]
        || u.public_key == [0; 32]
    {
        return Err(Error::Invalid);
    }
    if [p.ship, x.ship, c.ship, k.ship, u.ship]
        .iter()
        .any(|s| *s != r.ship_id)
        || x.resource != r.id
        || c.resource != r.id
        || k.resource != r.id
        || k.connector != c.id
        || k.generation != c.generation
        || k.host_identity != k.observed_host_identity
        || x.policy_revision != p.revision
        || i.org.ship_id() != r.ship_id
        || i.org.policy_revision() != p.revision
        || i.rented != k.allocation.is_some()
    {
        return Err(Error::Scope);
    }
    if !i.resource_active || !x.active || !t.active || !c.active || !k.active || !u.active {
        return Err(Error::Denied);
    }
    if p.mode == Mode::Locked || (p.mode == Mode::Maintenance && !x.maintenance_allowed) {
        return Err(Error::Mode);
    }
    if x.capability != t.capability
        || !c.capabilities.contains(&t.capability)
        || (c.read_only && !t.capability.read_only())
        || x.max_lease_seconds == 0
        || x.concurrency_limit == 0
        || i.active_jobs >= x.concurrency_limit
    {
        return Err(Error::Ceiling);
    }
    let mut expiry = c.valid_until.min(u.expires);
    if let Some(a) = &k.allocation {
        if !ids_ok(&[a.id, a.provider_ship])
            || a.ship != r.ship_id
            || a.resource != r.id
            || a.provider_ship == a.ship
            || a.revision == 0
            || !a.verified
            || !a.active
            || now < a.starts
            || now >= a.expires
        {
            return Err(Error::Denied);
        }
        expiry = expiry.min(a.expires);
    }
    let digest = request_digest(r, t, k, x, i.grant_id, i.job, i.canonical_parameters);
    let (kind, actor, subject, subject_rev) = match i.caller {
        Caller::Member(ctx) => {
            i.members.revalidate(ctx).map_err(|_| Error::Stale)?;
            if ctx.ship_id() != r.ship_id || ctx.policy_revision() != p.revision {
                return Err(Error::Scope);
            }
            (
                Actor::Member,
                ctx.user_id(),
                Subject::Member(ctx.membership_id()),
                ctx.membership_revision(),
            )
        }
        Caller::Mcp(auth) => {
            let d = auth.delegation;
            let s = auth.session;
            i.members
                .revalidate(&d.delegator)
                .map_err(|_| Error::Stale)?;
            if d.ship != r.ship_id
                || d.policy_revision != p.revision
                || auth.request_digest != digest
            {
                return Err(Error::Scope);
            }
            // Delegated capability must still be held by the actual delegator,
            // regardless of role. A Master is not an automatic grant.
            let ceiling = i
                .grants
                .iter()
                .filter(|g| {
                    grant_matches(
                        g,
                        Subject::Member(d.delegator.membership_id()),
                        d.delegator.membership_revision(),
                        p.revision,
                        r,
                        i.org,
                        t.capability,
                        now,
                    )
                })
                .map(|g| g.expires)
                .max()
                .ok_or(Error::Denied)?;
            expiry = expiry.min(d.expires).min(s.expires).min(ceiling);
            (
                Actor::McpClient,
                auth.client.id,
                Subject::Delegation(d.id),
                d.revision,
            )
        }
    };
    let mut candidates = i.grants.iter().filter(|g| g.id == i.grant_id);
    let g = candidates.next().ok_or(Error::Denied)?;
    if candidates.next().is_some()
        || !grant_matches(
            g,
            subject,
            subject_rev,
            p.revision,
            r,
            i.org,
            t.capability,
            now,
        )
    {
        return Err(Error::Denied);
    }
    expiry = expiry.min(g.expires);
    if now >= expiry {
        return Err(Error::Expired);
    }
    let membership_or_delegation = match subject {
        Subject::Member(id) | Subject::Delegation(id) => id,
    };
    let binding = Binding {
        ship: r.ship_id,
        actor_kind: kind,
        actor,
        membership_or_delegation,
        authority_revision: subject_rev,
        grant: g.id,
        grant_revision: g.revision,
        policy_revision: p.revision,
        resource: r.id,
        resource_revision: r.revision,
        connector: c.id,
        connector_generation: c.generation,
        issuer: u.id,
        issuer_generation: u.generation,
        tool: t.id,
        tool_version: t.version,
        adapter: t.adapter,
        adapter_version: t.adapter_version,
        capability: t.capability,
        operation_digest: digest,
        job: i.job,
    };
    Ok(CurrentAuthority {
        binding,
        issuer_public_key: u.public_key,
        active: true,
        mode: p.mode,
        read_only: c.read_only,
        maintenance_allowed: x.maintenance_allowed,
        valid_until: expiry,
        max_lease_seconds: x.max_lease_seconds.min(MAX_LEASE_SECONDS),
    })
}

/// An explicit delegation request narrows one existing member grant at a time.
/// Group grants cannot become Ship-wide or transfer to a different group.
#[derive(Clone, Copy, Debug)]
pub struct DelegatedGrant {
    pub id: Uuid,
    pub source_grant: Uuid,
    pub target: Target,
    pub capability: Capability,
    pub expires: u64,
}
fn target_narrows(parent: Target, child: Target, org: &Organization) -> bool {
    match (parent, child) {
        (Target::Ship, _) => true,
        (Target::Resource(a), Target::Resource(b)) => a == b,
        (
            Target::Group {
                id: a,
                revision: ar,
            },
            Target::Group {
                id: b,
                revision: br,
            },
        ) => a == b && ar == br,
        (Target::Group { id, revision }, Target::Resource(resource)) => {
            org.collections()
                .iter()
                .any(|g| g.kind == CollectionKind::Group && g.id == id && g.revision == revision)
                && org.assignments().iter().any(|a| {
                    a.kind == CollectionKind::Group
                        && a.collection_id == id
                        && a.resource_id == resource
                })
        }
        _ => false,
    }
}
/// Candidate for one client in one Ship; consent and delegation management
/// authorization must be authenticated independently by the calling service.
/// Store delegation+grants atomically; never accept this from the MCP client.
pub fn delegate(
    members: &ShipMemberships,
    org: &Organization,
    context: &ShipContext,
    client: &Client,
    consenting_user: Uuid,
    delegation_id: Uuid,
    expires: u64,
    source_grants: &[Grant],
    requested: &[DelegatedGrant],
    existing_ids: &[Uuid],
    may_delegate: bool,
    now: u64,
) -> Result<(Delegation, Vec<Grant>), Error> {
    members.revalidate(context).map_err(|_| Error::Stale)?;
    if !may_delegate
        || !client.active
        || client.owner != consenting_user
        || client.revision == 0
        || !ids_ok(&[client.id, client.owner, client.issuer, delegation_id])
        || client.public_key == [0; 32]
        || org.ship_id() != context.ship_id()
        || org.policy_revision() != context.policy_revision()
        || now >= expires
        || requested.is_empty()
        || requested.len() > 64
        || existing_ids.contains(&delegation_id)
    {
        return Err(Error::Denied);
    }
    let mut grants = Vec::<Grant>::new();
    for request in requested {
        if request.id.is_nil()
            || request.id == delegation_id
            || existing_ids.contains(&request.id)
            || grants.iter().any(|g| g.id == request.id)
            || now >= request.expires
            || request.expires > expires
        {
            return Err(Error::Invalid);
        }
        let mut candidates = source_grants
            .iter()
            .filter(|g| g.id == request.source_grant);
        let parent = candidates.next().ok_or(Error::Denied)?;
        if candidates.next().is_some()
            || !parent.active
            || parent.revision == 0
            || parent.subject != Subject::Member(context.membership_id())
            || parent.subject_revision != context.membership_revision()
            || parent.ship != context.ship_id()
            || parent.policy_revision != context.policy_revision()
            || parent.capability != request.capability
            || request.expires > parent.expires
            || !target_narrows(parent.target, request.target, org)
        {
            return Err(Error::Denied);
        }
        match request.target {
            Target::Resource(id) if id.is_nil() => return Err(Error::Invalid),
            Target::Group { id, revision }
                if !org.collections().iter().any(|g| {
                    g.id == id && g.revision == revision && g.kind == CollectionKind::Group
                }) =>
            {
                return Err(Error::Stale)
            }
            _ => (),
        }
        grants.push(Grant {
            id: request.id,
            ship: context.ship_id(),
            subject: Subject::Delegation(delegation_id),
            subject_revision: 1,
            target: request.target,
            capability: request.capability,
            revision: 1,
            policy_revision: context.policy_revision(),
            expires: request.expires,
            active: true,
        });
    }
    Ok((
        Delegation {
            id: delegation_id,
            ship: context.ship_id(),
            client: client.id,
            client_revision: client.revision,
            delegator: *context,
            revision: 1,
            policy_revision: context.policy_revision(),
            expires,
            active: true,
        },
        grants,
    ))
}
