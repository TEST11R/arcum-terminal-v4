//! V4 exact operation lease candidate (MAP-07, MCP-01/02/03/04).
//! No runtime wiring. Trusted current snapshots and durable atomic replay/audit
//! admission are mandatory outside this verifier. Success is not execution authority.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const DOMAIN: &[u8] = b"arcum-v4/exact-lease/v1\0";
pub const MAX_LEASE_SECONDS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Actor { Member, McpClient }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode { Ready, Locked, Maintenance }
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum Capability {
    InventoryRead = 1, FilesRead = 2, FilesWrite = 3, TerminalOpen = 4,
    ServicesManage = 5, PackagesManage = 6, ContainersManage = 7,
    ScriptsRun = 8, DeployRun = 9,
}
impl Capability {
    pub fn read_only(self) -> bool { matches!(self, Self::InventoryRead | Self::FilesRead) }
}

/// Produced from authenticated, complete, current authority and tool/adapter snapshots.
/// The caller must revalidate membership/delegation, grant, issuer and allocation;
/// do not deserialize this as authority from a browser, MCP client or connector.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub ship: Uuid,
    pub actor_kind: Actor,
    pub actor: Uuid,
    pub membership_or_delegation: Uuid,
    pub authority_revision: u64,
    pub grant: Uuid,
    pub grant_revision: u64,
    pub policy_revision: u64,
    pub resource: Uuid,
    pub resource_revision: u64,
    pub connector: Uuid,
    pub connector_generation: u64,
    pub issuer: Uuid,
    pub issuer_generation: u64,
    pub tool: Uuid,
    pub tool_version: u64,
    pub adapter: Uuid,
    pub adapter_version: u64,
    pub capability: Capability,
    pub operation_digest: [u8; 32],
    pub job: Uuid,
}
impl Binding {
    fn valid(&self) -> bool {
        [self.ship, self.actor, self.membership_or_delegation, self.grant,
            self.resource, self.connector, self.issuer, self.tool, self.adapter, self.job]
            .iter().all(|id| !id.is_nil())
            && [self.authority_revision, self.grant_revision, self.policy_revision,
                self.resource_revision, self.connector_generation, self.issuer_generation,
                self.tool_version, self.adapter_version].iter().all(|v| *v != 0)
            && self.operation_digest != [0; 32]
    }
}

/// Canonical bytes must be produced from the validated typed tool request, not
/// a client-supplied digest or an ambiguous string concatenation.
pub fn operation_digest(canonical_parameters: &[u8]) -> [u8; 32] {
    let mut h = operation_hasher();
    h.update(canonical_parameters);
    h.finalize().into()
}

/// Start a streaming digest with the same domain separator as `operation_digest`.
pub fn operation_hasher() -> Sha256 {
    let mut h = Sha256::new();
    h.update(b"arcum-v4/operation/v1\0");
    h
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub binding: Binding,
    pub nonce: Uuid,
    pub issued_at: u64,
    pub expires_at: u64,
}
impl Lease {
    /// Fixed-width canonical encoding. No JSON ordering or delimiter ambiguity.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let b = &self.binding;
        let mut bytes = DOMAIN.to_vec();
        bytes.push(match b.actor_kind { Actor::Member => 1, Actor::McpClient => 2 });
        for id in [b.ship, b.actor, b.membership_or_delegation, b.grant, b.resource,
            b.connector, b.issuer, b.tool, b.adapter, b.job, self.nonce] {
            bytes.extend_from_slice(id.as_bytes());
        }
        for n in [b.authority_revision, b.grant_revision, b.policy_revision, b.resource_revision,
            b.connector_generation, b.issuer_generation, b.tool_version, b.adapter_version,
            self.issued_at, self.expires_at] {
            bytes.extend_from_slice(&n.to_be_bytes());
        }
        bytes.push(b.capability as u8);
        bytes.extend_from_slice(&b.operation_digest);
        bytes
    }
}

#[derive(Clone, Debug)]
pub struct CurrentAuthority {
    pub binding: Binding,
    pub issuer_public_key: [u8; 32],
    pub active: bool,
    pub mode: Mode,
    pub read_only: bool,
    pub maintenance_allowed: bool,
    /// Minimum of current grant, delegation, issuer and allocation expiries.
    pub valid_until: u64,
    pub max_lease_seconds: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied { Invalid, Stale, Inactive, Mode, Ceiling, Time, Signature }

/// Checks the exact lease against a freshly loaded trusted snapshot. It does
/// not reserve the nonce or fence a remote worker. The execution adapter must
/// atomically consume the nonce with current revision checks and audit intent
/// in qualified durable storage, and enforce cancellation/expiry afterward.
pub fn verify_exact_lease_scope(lease: &Lease, current: &CurrentAuthority,
    now: u64) -> Result<(), Denied> {
    if !lease.binding.valid() || !current.binding.valid() || lease.nonce.is_nil() {
        return Err(Denied::Invalid);
    }
    if lease.binding != current.binding { return Err(Denied::Stale); }
    if !current.active { return Err(Denied::Inactive); }
    if current.mode == Mode::Locked || (current.mode == Mode::Maintenance && !current.maintenance_allowed) {
        return Err(Denied::Mode);
    }
    if current.read_only && !lease.binding.capability.read_only() { return Err(Denied::Ceiling); }
    let ttl = lease.expires_at.checked_sub(lease.issued_at).ok_or(Denied::Time)?;
    if ttl == 0 || ttl > MAX_LEASE_SECONDS || ttl > current.max_lease_seconds ||
        now < lease.issued_at || now >= lease.expires_at || lease.expires_at > current.valid_until {
        return Err(Denied::Time);
    }
    Ok(())
}

/// Verify both the exact current scope and the independent issuer signature.
/// The unsigned scope check is only a precondition for a trusted issuer; it
/// does not admit a job, authorize execution or replace signature verification.
pub fn verify_exact_lease(lease: &Lease, signature: &[u8; 64], current: &CurrentAuthority,
    now: u64) -> Result<(), Denied> {
    verify_exact_lease_scope(lease, current, now)?;
    let key = VerifyingKey::from_bytes(&current.issuer_public_key).map_err(|_| Denied::Signature)?;
    key.verify_strict(&lease.signing_bytes(), &Signature::from_bytes(signature))
        .map_err(|_| Denied::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn fixture() -> (Lease, CurrentAuthority, SigningKey) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let id = Uuid::new_v4;
        let binding = Binding { ship: id(), actor_kind: Actor::McpClient, actor: id(),
            membership_or_delegation: id(), authority_revision: 2, grant: id(), grant_revision: 3,
            policy_revision: 4, resource: id(), resource_revision: 5, connector: id(),
            connector_generation: 6, issuer: id(), issuer_generation: 7, tool: id(), tool_version: 8,
            adapter: id(), adapter_version: 9, capability: Capability::FilesRead,
            operation_digest: operation_digest(b"typed fixture"), job: id() };
        let lease = Lease { binding: binding.clone(), nonce: id(), issued_at: 100, expires_at: 130 };
        let current = CurrentAuthority { binding, issuer_public_key: key.verifying_key().to_bytes(),
            active: true, mode: Mode::Ready, read_only: true, maintenance_allowed: false,
            valid_until: 140, max_lease_seconds: 30 };
        (lease, current, key)
    }
    fn sign(l: &Lease, k: &SigningKey) -> [u8; 64] { k.sign(&l.signing_bytes()).to_bytes() }
    #[test]
    fn exact_current_read_is_valid() {
        let (l, c, k) = fixture();
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 100), Ok(()));
    }
    #[test]
    fn stale_ship_generation_policy_parameters_or_delegation_are_denied() {
        let (l, c, k) = fixture();
        let sig = sign(&l, &k);
        let mut variants = vec![c.clone(); 6];
        variants[0].binding.ship = Uuid::new_v4();
        variants[1].binding.connector_generation += 1;
        variants[2].binding.policy_revision += 1;
        variants[3].binding.operation_digest = operation_digest(b"changed");
        variants[4].binding.authority_revision += 1;
        variants[5].binding.grant_revision += 1;
        for v in variants { assert_eq!(verify_exact_lease(&l, &sig, &v, 101), Err(Denied::Stale)); }
    }
    #[test]
    fn mode_revocation_and_readonly_are_enforced() {
        let (mut l, mut c, k) = fixture();
        c.mode = Mode::Locked;
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Err(Denied::Mode));
        c.mode = Mode::Maintenance;
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Err(Denied::Mode));
        c.maintenance_allowed = true;
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Ok(()));
        c.active = false;
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Err(Denied::Inactive));
        c.active = true;
        l.binding.capability = Capability::TerminalOpen;
        c.binding.capability = Capability::TerminalOpen;
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Err(Denied::Ceiling));
    }
    #[test]
    fn expiry_future_and_authority_cutoff_denied() {
        let (mut l, mut c, k) = fixture();
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 99), Err(Denied::Time));
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 130), Err(Denied::Time));
        c.valid_until = 120;
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Err(Denied::Time));
        c.valid_until = 1000; c.max_lease_seconds = 1000; l.expires_at = 401;
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Err(Denied::Time));
    }
    #[test]
    fn modified_nonce_and_wrong_issuer_key_rejected() {
        let (mut l, mut c, k) = fixture();
        let sig = sign(&l, &k);
        l.nonce = Uuid::new_v4();
        assert_eq!(verify_exact_lease(&l, &sig, &c, 101), Err(Denied::Signature));
        c.issuer_public_key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert_eq!(verify_exact_lease(&l, &sign(&l, &k), &c, 101), Err(Denied::Signature));
    }
}
