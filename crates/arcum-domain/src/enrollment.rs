//! MAPT-022/023: one-time enrollment and generation replacement candidates.
//! The caller loads trusted records and commits ticket spending, generation
//! replacement and audit intent together. No raw bearer is persisted.
use crate::{execution_authority::Capability, same_hash, token_hash};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ceiling {
    pub read_only: bool,
    pub capabilities: Vec<Capability>,
}
impl Ceiling {
    pub fn valid(&self) -> bool {
        !self.capabilities.is_empty()
            && self.capabilities.len() <= 9
            && self.capabilities.iter().enumerate().all(|(i, c)| {
                !self.capabilities[..i].contains(c) && (!self.read_only || c.read_only())
            })
    }
    pub fn contains(&self, other: &Self) -> bool {
        self.valid()
            && other.valid()
            && (!self.read_only || other.read_only)
            && other
                .capabilities
                .iter()
                .all(|c| self.capabilities.contains(c))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub public_key: [u8; 32],
    pub generation: u64,
    pub revision: u64,
    pub ceiling: Ceiling,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_token: Option<Uuid>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub id: Uuid,
    pub ship: Uuid,
    pub resource: Uuid,
    pub token_hash: [u8; 32],
    pub device_public_key: [u8; 32],
    pub resource_revision: u64,
    pub expires: u64,
    pub policy_revision: u64,
    pub revision: u64,
    pub expected_generation: Option<u64>,
    pub ceiling: Ceiling,
    pub state: TicketState,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TicketState {
    Open,
    Revoked,
    Spent(ClaimReceipt),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimReceipt {
    pub request: Uuid,
    pub generation_id: Uuid,
    pub generation: u64,
    pub connector: Uuid,
    pub public_key: [u8; 32],
    pub ceiling: Ceiling,
}
#[derive(Clone, Debug)]
pub struct Claim {
    pub request: Uuid,
    pub generation_id: Uuid,
    pub connector: Uuid,
    pub public_key: [u8; 32],
    pub ceiling: Ceiling,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Expired,
    Stale,
    Proof,
    Conflict,
    Overflow,
}
pub fn signing_bytes(ticket: &Ticket, claim: &Claim) -> Vec<u8> {
    let mut b = b"arcum-v4/enrollment-proof/v1\0".to_vec();
    for id in [
        ticket.id,
        ticket.ship,
        ticket.resource,
        claim.request,
        claim.generation_id,
        claim.connector,
    ] {
        b.extend_from_slice(id.as_bytes());
    }
    b.extend_from_slice(&ticket.policy_revision.to_be_bytes());
    b.extend_from_slice(&ticket.resource_revision.to_be_bytes());
    b.extend_from_slice(&ticket.device_public_key);
    b.extend_from_slice(&ticket.expected_generation.unwrap_or(0).to_be_bytes());
    b.extend_from_slice(&ticket.expires.to_be_bytes());
    b.extend_from_slice(&ticket.token_hash);
    b.extend_from_slice(&claim.public_key);
    b.push(u8::from(claim.ceiling.read_only));
    let mut caps: Vec<u8> = claim
        .ceiling
        .capabilities
        .iter()
        .map(|c| *c as u8)
        .collect();
    caps.sort_unstable();
    b.push(caps.len() as u8);
    b.extend(caps);
    b
}
#[derive(Clone, Debug)]
pub enum ClaimOutcome {
    AlreadyCommitted(ClaimReceipt),
    Commit {
        expected_ticket_revision: u64,
        expected_generation_revision: Option<u64>,
        spent_ticket: Ticket,
        retired: Option<Generation>,
        active: Generation,
        receipt: ClaimReceipt,
    },
}
/// Validate the entire replacement before retiring any previous generation.
/// Same ticket+same signed request may be reconciled while its generation
/// remains current. Different ticket requires explicit current replacement
/// authorization at issuance and matching expected generation on claim.
pub fn claim(
    ticket: &Ticket,
    current: Option<&Generation>,
    current_policy: u64,
    secret: &[u8],
    request: &Claim,
    signature: &[u8; 64],
    now: u64,
) -> Result<ClaimOutcome, Error> {
    if [
        ticket.id,
        ticket.ship,
        ticket.resource,
        request.request,
        request.generation_id,
        request.connector,
    ]
    .iter()
    .any(|id| id.is_nil())
        || ticket.revision == 0
        || current_policy == 0
        || ticket.token_hash == [0; 32]
        || ticket.resource_revision == 0
        || ticket.device_public_key != request.public_key
        || secret.len() != 32
        || request.public_key == [0; 32]
        || !ticket.ceiling.contains(&request.ceiling)
        || ticket.expected_generation == Some(0)
    {
        return Err(Error::Invalid);
    }
    if !same_hash(&ticket.token_hash, &token_hash(secret)) {
        return Err(Error::Proof);
    }
    let key = VerifyingKey::from_bytes(&request.public_key).map_err(|_| Error::Proof)?;
    key.verify_strict(
        &signing_bytes(ticket, request),
        &Signature::from_bytes(signature),
    )
    .map_err(|_| Error::Proof)?;
    if ticket.policy_revision != current_policy {
        return Err(Error::Stale);
    }
    if let Some(g) = current {
        if g.ship != ticket.ship
            || g.resource != ticket.resource
            || g.generation == 0
            || g.revision == 0
            || g.id.is_nil()
            || g.connector.is_nil()
            || !g.ceiling.valid()
        {
            return Err(Error::Stale);
        }
    }
    if let TicketState::Spent(receipt) = &ticket.state {
        let current = current.ok_or(Error::Stale)?;
        if !current.active
            || receipt.request != request.request
            || receipt.generation_id != request.generation_id
            || receipt.connector != request.connector
            || receipt.public_key != request.public_key
            || receipt.ceiling != request.ceiling
            || current.id != receipt.generation_id
            || current.generation != receipt.generation
            || current.connector != receipt.connector
            || current.public_key != receipt.public_key
            || current.ceiling != receipt.ceiling
        {
            return Err(Error::Conflict);
        }
        return Ok(ClaimOutcome::AlreadyCommitted(receipt.clone()));
    }
    if ticket.state != TicketState::Open {
        return Err(Error::Denied);
    }
    if now >= ticket.expires {
        return Err(Error::Expired);
    }
    if current.map(|g| g.generation) != ticket.expected_generation {
        return Err(Error::Stale);
    }
    if current.is_some_and(|g| g.id == request.generation_id) {
        return Err(Error::Conflict);
    }
    let generation = current
        .map_or(0, |g| g.generation)
        .checked_add(1)
        .ok_or(Error::Overflow)?;
    let retired = current
        .map(|g| {
            let mut old = g.clone();
            old.active = false;
            old.revision = old.revision.checked_add(1).ok_or(Error::Overflow)?;
            Ok::<Generation, Error>(old)
        })
        .transpose()?;
    let receipt = ClaimReceipt {
        request: request.request,
        generation_id: request.generation_id,
        generation,
        connector: request.connector,
        public_key: request.public_key,
        ceiling: request.ceiling.clone(),
    };
    let active = Generation {
        id: receipt.generation_id,
        ship: ticket.ship,
        resource: ticket.resource,
        connector: receipt.connector,
        public_key: receipt.public_key,
        generation,
        revision: 1,
        ceiling: receipt.ceiling.clone(),
        active: true,
        expires_at: None,
        install_token: None,
    };
    let mut spent_ticket = ticket.clone();
    spent_ticket.revision = ticket.revision.checked_add(1).ok_or(Error::Overflow)?;
    spent_ticket.state = TicketState::Spent(receipt.clone());
    Ok(ClaimOutcome::Commit {
        expected_ticket_revision: ticket.revision,
        expected_generation_revision: current.map(|g| g.revision),
        spent_ticket,
        retired,
        active,
        receipt,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallReceipt {
    pub ship: Uuid,
    pub resource: Uuid,
    pub expires_at: u64,
    pub receipt: ClaimReceipt,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallClaim {
    pub token: String,
    pub name: String,
    pub existing_resource: Option<Uuid>,
    pub request: Uuid,
    pub generation_id: Uuid,
    pub connector: Uuid,
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}
impl InstallClaim {
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        let (id, secret) = crate::parse_token(&self.token)?;
        if [id, self.request, self.generation_id, self.connector]
            .iter()
            .any(Uuid::is_nil)
            || self.public_key == [0; 32]
            || self.name.trim().is_empty()
            || self.name.len() > 256
            || self.name.chars().any(char::is_control)
        {
            return None;
        }
        let mut b = b"arcum-v4/install-claim/v1\0".to_vec();
        for id in [id, self.request, self.generation_id, self.connector] {
            b.extend_from_slice(id.as_bytes());
        }
        b.extend_from_slice(self.existing_resource.unwrap_or(Uuid::nil()).as_bytes());
        b.extend_from_slice(&crate::token_hash(&secret));
        b.extend_from_slice(&self.public_key);
        b.extend_from_slice(&(self.name.len() as u32).to_be_bytes());
        b.extend_from_slice(self.name.as_bytes());
        Some(b)
    }
}
impl Ceiling {
    pub fn from_permissions(read: bool, write: bool) -> Option<Self> {
        use Capability::*;
        let mut capabilities = Vec::new();
        if read {
            capabilities.extend([InventoryRead, FilesRead]);
        }
        if write {
            capabilities.extend([
                FilesWrite,
                TerminalOpen,
                ServicesManage,
                PackagesManage,
                ContainersManage,
                ScriptsRun,
                DeployRun,
            ]);
        }
        let result = Self {
            read_only: !write,
            capabilities,
        };
        result.valid().then_some(result)
    }
}
