//! File owner receiver for the existing private supervisor protocol.
//! This local composition neither exports the destination grant socket nor
//! creates approvals. A cross-host carrier and a real independent closure
//! observer must be provisioned by the embedding.
use super::*;
use super::{destination::DestinationGrantRoute, owner_claim::OwnerClaim};
mod configured;
pub mod remote;
pub mod closure;
pub use configured::serve;

pub struct FreshFileObservation {
    pub worker_pid: NonZeroU32,
    pub observation: HostObservation,
    pub signature: [u8;64],
}

/// Required independent deployment custody. An observer must independently
/// check the actual operation scope has stopped, not just trust the worker
/// receipt, process existence, or successful transport. No default exists.
pub trait FileOwnerEvidence {
    fn fresh(&mut self, resource: &InventoryResource) -> Result<FreshFileObservation, DeliveryError>;
    /// Establish independent custody of the exact signed claim before
    /// destination scheduling. No default or receipt-only implementation.
    fn bind_claim(&mut self, claim: &OwnerClaim) -> bool;
    fn independently_closed(&mut self, dispatch: &ReadDispatch, reply: &SignedReply) -> bool;
}

pub struct FileOwner<'a, D = &'a DestinationGrantRoute> {
    pub pin: &'a RoutePin,
    pub registry: &'a ShipRuntimeRegistry,
    pub catalog: &'a Catalog<'a>,
    pub approvals: &'a ArcumAuthMemberApproval,
    pub destination: D,
    pub closure_mode: ClosureMode,
    pub supervisor_uid: u32,
    pub supervisor_pid: NonZeroU32,
}

fn observation_valid(pin: &RoutePin, fresh: &FreshFileObservation, checked: u64) -> bool {
    let o = &fresh.observation;
    !o.id.is_nil() && o.ship == pin.resource.ship_id && o.resource == pin.resource.id
        && o.connector == pin.connector && o.generation == pin.generation
        && o.host_identity == pin.independent_host && o.observed_at <= checked
        && checked - o.observed_at <= 5 && checked < o.expires
        && arcum_domain::verify_execution_outcome(&pin.observation_key,
            &observation_bytes(o), &fresh.signature).is_ok()
}

/// A supervisor re-reads the exact approval before and after introspection,
/// at both lease and claim. Refuse a changed operation or an extra request.
#[derive(Default)]
struct ApprovalSequence {
    exact: Option<(Lease, ReadRequest)>,
    reads: u8,
}
impl ApprovalSequence {
    fn accept(&mut self, lease: &Lease, operation: &ReadRequest) -> bool {
        if self.reads == 4 || self.exact.as_ref().is_some_and(|(l, o)| l != lease || o != operation) {
            return false;
        }
        self.exact.get_or_insert_with(|| (lease.clone(), operation.clone()));
        self.reads += 1;
        true
    }
    fn matches_claim(&self, claim: &OwnerClaim) -> bool {
        self.reads == 4 && self.exact.as_ref().is_some_and(|(l, o)|
            l == &claim.dispatch.lease && o == &claim.dispatch.operation)
    }
}

impl FileOwner<'_> {
    /// Serve one independently pinned, non-root supervisor session. Do not
    /// accept a browser or enrolled worker as an owner client. The caller
    /// owns the protected listener and actual observation/closure provider.
    pub fn serve_peer(&self, stream: UnixStream, evidence: &mut dyn FileOwnerEvidence)
        -> Result<(), DeliveryError> {
        self.serve_checked(stream,evidence,self.destination.worker_pid(),Some(self.destination))
    }
}

impl FileOwner<'_,Option<&DestinationGrantRoute>> {
    fn serve_remote(&self, stream: UnixStream, client: &mut remote::Client<'_>) -> Result<(), DeliveryError> {
        if self.destination.is_some() || self.closure_mode != ClosureMode::Signed {
            return Err(DeliveryError::Signer);
        }
        let worker = client.worker_pid;
        self.serve_checked(stream,client,worker,None)
    }
}

impl<D> FileOwner<'_,D> {

    fn check_supervisor(&self,stream:&UnixStream)->Result<(),DeliveryError>{
        let peer = rustix::net::sockopt::socket_peercred(stream)
            .map_err(|_| DeliveryError::Transport)?;
        if !independent_peer(uid(), self.supervisor_uid)
            || self.supervisor_pid.get() == std::process::id()
            || peer.uid.as_raw() != self.supervisor_uid
            || u32::try_from(peer.pid.as_raw_pid()).ok() != Some(self.supervisor_pid.get())
        { return Err(DeliveryError::Transport); }
        Ok(())
    }

    fn serve_checked(&self, stream: UnixStream, evidence:&mut dyn FileOwnerEvidence, worker:NonZeroU32, local:Option<&DestinationGrantRoute>)
        -> Result<(), DeliveryError> {
        self.check_supervisor(&stream)?;
        let mut wire = Wire::new(stream);
        let result = self.session(&mut wire, evidence, worker, local);
        if result.is_err() {
            // A refusal never replays a queued grant or asserts closure.
            let _ = wire.send(&OwnerReply::Refused);
        }
        result
    }

    fn session(&self, wire: &mut Wire, evidence: &mut dyn FileOwnerEvidence, worker:NonZeroU32, local:Option<&DestinationGrantRoute>)
        -> Result<(), DeliveryError> {
        let OwnerRequest::Fresh { resource, kind, closure_mode } = wire.receive()? else {
            return Err(DeliveryError::Signer);
        };
        if resource != self.pin.resource || kind != AuthorityKind::Files
            || closure_mode != self.closure_mode
        {
            return Err(DeliveryError::Signer);
        }
        self.pin.verify_registry(self.registry, &[Capability::FilesRead, Capability::FilesWrite])?;
        let fresh = evidence.fresh(&resource)?;
        if fresh.worker_pid != worker
            || !observation_valid(self.pin, &fresh, now()?) {
            return Err(DeliveryError::Signer);
        }
        wire.send(&OwnerReply::Fresh { worker_pid: fresh.worker_pid,
            observation: fresh.observation.clone(), signature: fresh.signature.to_vec() })?;
        let mut sequence = ApprovalSequence::default();
        let claim = loop {
            match wire.receive::<OwnerRequest>()? {
                OwnerRequest::Approve { lease, operation } => {
                    let b = &lease.binding;
                    let checked = now()?;
                    if !sequence.accept(&lease, &operation)
                        || !operation_shape_valid(&lease, &operation)
                        || b.actor_kind != Actor::Member || !kind.permits(b.capability)
                        || b.ship != resource.ship_id || b.resource != resource.id
                        || b.resource_revision != resource.revision
                        || b.connector != self.pin.connector || b.connector_generation != self.pin.generation
                        || lease.nonce.is_nil() || lease.issued_at > checked || checked >= lease.expires_at
                        || lease.expires_at > fresh.observation.expires
                    { return Err(DeliveryError::Signer); }
                    // Re-read the configured independent authority. A nonce
                    // identifies the lease; it cannot supply the credential.
                    let approval = self.approvals.approval(&lease, &operation)?;
                    if !approval.matches(&lease, &operation, now()?) {
                        return Err(DeliveryError::Signer);
                    }
                    wire.send(&OwnerReply::Approval {
                        lease: approval.lease, operation: approval.operation,
                        expires_at: approval.expires_at, access_token: approval.access_token,
                    })?;
                }
                OwnerRequest::Bind(claim) if sequence.matches_claim(&claim) => break claim,
                _ => return Err(DeliveryError::Signer),
            }
        };
        let policy = NativeMemberPolicy {
            registry: self.registry,
            catalog: Catalog { types: self.catalog.types, relations: self.catalog.relations,
                tools: self.catalog.tools, issuers: self.catalog.issuers },
            pin: self.pin,
            authenticate: |lease: &Lease, operation: &ReadRequest|
                self.approvals.authenticate(self.registry, lease, operation),
        };
        // This independently re-introspects the exact credential and resolves
        // the still-current committed claim from native SSDB before queuing.
        claim.authorize(self.pin, kind, &policy, &fresh.observation, &fresh.signature)?;
        if !evidence.bind_claim(&claim) || now()? >= claim.dispatch.lease.expires_at {
            return Err(DeliveryError::Unconfirmed);
        }
        // Remote Bind already waited for exact RunConfirmed queue acceptance.
        // Only the concrete pinned client can enter the remote branch.
        let pending = local.map(|route|route.begin(&claim.dispatch)).transpose()?;
        if now()? >= claim.dispatch.lease.expires_at { return Err(DeliveryError::Clock); }
        wire.send(&OwnerReply::Accepted)?;
        let OwnerRequest::Closed { dispatch, reply } = wire.receive()? else {
            return Err(DeliveryError::Unconfirmed);
        };
        if dispatch != claim.dispatch { return Err(DeliveryError::Unconfirmed); }
        if let Some(pending) = pending { pending.device_receipt(&reply, &self.pin.observation_key)?; }
        // A signed and correlated device receipt still cannot establish
        // independent closure or authorize the native slot to be released.
        if !evidence.independently_closed(&dispatch, &reply) {
            return Err(DeliveryError::Unconfirmed);
        }
        wire.send(&OwnerReply::Accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_rejects_same_uid_and_unsigned_bind_wire() {
        assert!(!independent_peer(1001, 1001));
        assert!(!independent_peer(0, 1001));
        assert!(serde_json::from_str::<OwnerRequest>(r#"{"Bind":{}}"#).is_err());
        assert!(!ApprovalSequence::default().matches_claim(&invalid_fixture()));
    }
    fn invalid_fixture() -> OwnerClaim {
        // The default sequence test does not need a signed dispatch. Build
        // a structurally valid but deliberately unapproved exact envelope.
        let id = uuid::Uuid::new_v4;
        OwnerClaim {
            dispatch: ReadDispatch {
                lease: Lease {
                    binding: arcum_domain::execution_authority::Binding {
                        ship:id(),actor_kind:Actor::Member,actor:id(),membership_or_delegation:id(),
                        authority_revision:1,grant:id(),grant_revision:1,policy_revision:1,
                        resource:id(),resource_revision:1,connector:id(),connector_generation:1,
                        issuer:id(),issuer_generation:1,tool:id(),tool_version:1,
                        adapter:id(),adapter_version:1,capability:Capability::FilesRead,
                        operation_digest:[7;32],job:id(),
                    }, nonce:id(),issued_at:100,expires_at:130,
                },
                operation:ReadRequest::DirectoryList{path:None,max_entries:1},
                request:id(),job_revision:2,claimed_at:101,
            },
            lease_signature: vec![], dispatch_signature: vec![],
        }
    }
    #[test]
    fn owner_approval_sequence_requires_exact_four_reads() {
        let claim = invalid_fixture();
        let d = &claim.dispatch;
        let mut seq = ApprovalSequence::default();
        assert!(!seq.matches_claim(&claim));
        assert!(seq.accept(&d.lease,&d.operation));
        let different = ReadRequest::DirectoryList { path: None, max_entries: 2 };
        assert!(!seq.accept(&d.lease,&different));
        for _ in 0..3 { assert!(seq.accept(&d.lease,&d.operation)); }
        assert!(seq.matches_claim(&claim));
        assert!(!seq.accept(&d.lease,&d.operation));
    }
}
