//! Controller-side delivery coordinator. This adapter claims exactly once,
//! signs only the newly committed dispatch, exchanges one framed request, and
//! records independently verified terminal results. Transport, signing custody
//! and the independent observer are injected by trusted deployment code.
use arcum_domain::{
    execution_authority::Lease,
    read_wire::{self, SignedDispatch, SignedReply},
    ship::ShipContext,
    typed_read::ReadDispatch,
};
use arcum_store::{
    ship_authority::{
        leases::{Job, McpCall},
        runtime_registry::ResolvedRead,
    },
    StoreError,
};
use std::{
    io::{Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub trait DispatchSigner {
    fn public_key(&self) -> [u8; 32];
    fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], DeliveryError>;

    /// Typed signing allows independent authority services to validate the
    /// exact lease or claimed operation, rather than expose a byte signer.
    fn sign_lease(&mut self, lease: &Lease) -> Result<[u8; 64], DeliveryError> {
        self.sign(&lease.signing_bytes())
    }
    fn sign_lease_for(&mut self, lease: &Lease, operation: &arcum_domain::typed_read::ReadRequest) -> Result<[u8; 64], DeliveryError> {
        // A lease binds common_authority::request_digest (resource, tool,
        // connection, policy, grant, job and parameters), not the hash of
        // parameters alone. The trusted caller must resolve and verify the
        // exact native CurrentAuthority before requesting this signature.
        if !valid_lease_operation_shape(lease, operation) {
            return Err(DeliveryError::Signer);
        }
        self.sign_lease(lease)
    }
    fn sign_dispatch(&mut self, dispatch: &ReadDispatch) -> Result<[u8; 64], DeliveryError> {
        self.sign(&dispatch.signing_bytes().map_err(|_| DeliveryError::Signer)?)
    }
}
/// Structural precheck only. This cannot establish exact authorization:
/// the complete digest must be reconstructed from native registry state.
pub(crate) fn valid_lease_operation_shape(
    lease: &Lease,
    operation: &arcum_domain::typed_read::ReadRequest,
) -> bool {
    lease.binding.capability == operation.capability()
        && lease.binding.operation_digest != [0; 32]
        && operation.canonical_bytes().is_ok()
}

pub trait TerminalObserver {
    /// A trusted supervisor can bind its exact process handle to the signed,
    /// committed dispatch before the first transport write. Failure leaves
    /// the claim unresolved; no bytes are sent or lease retried.
    fn bind_dispatch(&mut self, _dispatch: &ReadDispatch) -> bool {
        true
    }

    /// The independent supervisor has both signatures after the exact
    /// native claim check. An owner that schedules a destination can
    /// require this authenticated envelope, not an unsigned dispatch.
    fn bind_authenticated_dispatch(
        &mut self,
        dispatch: &ReadDispatch,
        _lease_signature: &[u8; 64],
        _dispatch_signature: &[u8; 64],
    ) -> bool {
        self.bind_dispatch(dispatch)
    }

    /// Independent evidence, not simply verification of the device signature.
    /// Return false if closure is uncertain. No slot may be released then.
    fn independently_closed(&mut self, dispatch: &ReadDispatch, reply: &SignedReply) -> bool;
}
#[derive(Debug)]
pub enum DeliveryError {
    Claim(StoreError),
    Clock,
    Signer,
    Transport,
    Receipt,
    Unconfirmed,
    Commit(StoreError),
}
impl From<StoreError> for DeliveryError {
    fn from(error: StoreError) -> Self {
        Self::Claim(error)
    }
}
pub struct DeliveredRead {
    pub job: Job,
    /// Ephemeral bytes: caller must enforce output visibility before delivery.
    pub reply: SignedReply,
}
fn now() -> Result<u64, DeliveryError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| DeliveryError::Clock)
}
fn deliver(
    resolved: &ResolvedRead,
    dispatch: ReadDispatch,
    lease_signature: &[u8; 64],
    signer: &mut impl DispatchSigner,
    observer: &mut impl TerminalObserver,
    stream: &mut (impl Read + Write),
    payload: &[u8],
) -> Result<DeliveredRead, DeliveryError> {
    if now()? >= dispatch.lease.expires_at {
        return Err(DeliveryError::Clock);
    }
    let bytes = dispatch
        .signing_bytes()
        .map_err(|_| DeliveryError::Signer)?;
    let signature = signer.sign_dispatch(&dispatch)?;
    let key = signer.public_key();
    arcum_domain::verify_execution_outcome(&key, &bytes, &signature)
        .map_err(|_| DeliveryError::Signer)?;
    let request = SignedDispatch {
        dispatch: dispatch.clone(),
        lease_signature: lease_signature.to_vec(),
        dispatch_signature: signature.to_vec(),
        payload: payload.to_vec(),
    };
    if !observer.bind_dispatch(&dispatch) {
        return Err(DeliveryError::Unconfirmed);
    }
    // Signing and independent binding can consume the remaining lease time.
    // Never send an already-expired dispatch, even if the worker would deny it.
    if now()? >= dispatch.lease.expires_at {
        return Err(DeliveryError::Clock);
    }
    // Exactly one send attempt. Any I/O error leaves the native job claimed.
    read_wire::send_dispatch(stream, &request).map_err(|_| DeliveryError::Transport)?;
    let reply = read_wire::receive_reply(stream).map_err(|_| DeliveryError::Transport)?;
    reply
        .receipt
        .matches(&dispatch, &reply.output, now()?)
        .map_err(|_| DeliveryError::Receipt)?;
    // Validate the original enrolled device signature before asking the
    // independent observer to consider the result.
    resolved
        .verify_reply(&reply, now()?)
        .map_err(DeliveryError::Commit)?;
    if !observer.independently_closed(&dispatch, &reply) {
        return Err(DeliveryError::Unconfirmed);
    }
    let job = resolved
        .confirm_reply(Uuid::new_v4(), &reply, true, now()?)
        .map_err(DeliveryError::Commit)?;
    Ok(DeliveredRead { job, reply })
}
/// The caller provides an already authenticated confidential channel with
/// configured I/O deadlines. Never call this with a browser-provided stream.
pub fn deliver_operation_member(
    resolved: &ResolvedRead,
    ctx: &ShipContext,
    request: Uuid,
    lease_signature: &[u8; 64],
    signer: &mut impl DispatchSigner,
    observer: &mut impl TerminalObserver,
    stream: &mut (impl Read + Write),
    payload: &[u8],
) -> Result<DeliveredRead, DeliveryError> {
    if resolved.operation().kind() == arcum_domain::typed_read::OperationKind::TerminalOpen {
        return Err(DeliveryError::Receipt);
    }
    resolved
        .operation()
        .validate_payload(payload)
        .map_err(|_| DeliveryError::Receipt)?;
    if signer.public_key() == [0; 32] || signer.public_key() == resolved.lease_issuer_key() {
        return Err(DeliveryError::Signer);
    }
    let d = resolved
        .claim_member(ctx, request, lease_signature)
        .map_err(DeliveryError::Claim)?;
    deliver(
        resolved,
        d,
        lease_signature,
        signer,
        observer,
        stream,
        payload,
    )
}
/// Claim exactly once and send the signed streaming open frame to a trusted
/// authenticated carrier. The independent supervisor must bind its expected
/// worker to this dispatch before any bytes leave the Bridge. A successful
/// send is not proof that a PTY opened or that its job completed.
pub fn send_terminal_open_member(
    resolved: &ResolvedRead,
    ctx: &ShipContext,
    request: Uuid,
    lease_signature: &[u8; 64],
    signer: &mut impl DispatchSigner,
    bind_worker: impl FnOnce(&ReadDispatch) -> bool,
    stream: &mut impl Write,
) -> Result<arcum_domain::terminal_wire::SignedOpen, DeliveryError> {
    if resolved.operation().kind() != arcum_domain::typed_read::OperationKind::TerminalOpen {
        return Err(DeliveryError::Receipt);
    }
    let key = signer.public_key();
    if key == [0; 32] || key == resolved.lease_issuer_key() {
        return Err(DeliveryError::Signer);
    }
    let dispatch = resolved
        .claim_member(ctx, request, lease_signature)
        .map_err(DeliveryError::Claim)?;
    if now()? >= dispatch.lease.expires_at {
        return Err(DeliveryError::Clock);
    }
    let bytes = dispatch
        .signing_bytes()
        .map_err(|_| DeliveryError::Signer)?;
    let signature = signer.sign_dispatch(&dispatch)?;
    arcum_domain::verify_execution_outcome(&key, &bytes, &signature)
        .map_err(|_| DeliveryError::Signer)?;
    if !bind_worker(&dispatch) {
        return Err(DeliveryError::Unconfirmed);
    }
    let open = arcum_domain::terminal_wire::SignedOpen {
        dispatch,
        lease_signature: lease_signature.to_vec(),
        dispatch_signature: signature.to_vec(),
    };
    if now()? >= open.dispatch.lease.expires_at {
        return Err(DeliveryError::Clock);
    }
    arcum_domain::terminal_wire::send_open(stream, &open).map_err(|_| DeliveryError::Transport)?;
    Ok(open)
}

pub fn deliver_operation_mcp(
    resolved: &ResolvedRead,
    call: McpCall<'_>,
    request: Uuid,
    lease_signature: &[u8; 64],
    signer: &mut impl DispatchSigner,
    observer: &mut impl TerminalObserver,
    stream: &mut (impl Read + Write),
    payload: &[u8],
) -> Result<DeliveredRead, DeliveryError> {
    if resolved.operation().kind() == arcum_domain::typed_read::OperationKind::TerminalOpen {
        return Err(DeliveryError::Receipt);
    }
    resolved
        .operation()
        .validate_payload(payload)
        .map_err(|_| DeliveryError::Receipt)?;
    if signer.public_key() == [0; 32] || signer.public_key() == resolved.lease_issuer_key() {
        return Err(DeliveryError::Signer);
    }
    let d = resolved
        .claim_mcp(call, request, lease_signature)
        .map_err(DeliveryError::Claim)?;
    deliver(
        resolved,
        d,
        lease_signature,
        signer,
        observer,
        stream,
        payload,
    )
}

pub fn deliver_member(
    resolved: &ResolvedRead,
    ctx: &ShipContext,
    request: Uuid,
    lease_signature: &[u8; 64],
    signer: &mut impl DispatchSigner,
    observer: &mut impl TerminalObserver,
    stream: &mut (impl Read + Write),
) -> Result<DeliveredRead, DeliveryError> {
    if !resolved.operation().capability().read_only() {
        return Err(DeliveryError::Receipt);
    }
    deliver_operation_member(
        resolved,
        ctx,
        request,
        lease_signature,
        signer,
        observer,
        stream,
        &[],
    )
}
pub fn deliver_mcp(
    resolved: &ResolvedRead,
    call: McpCall<'_>,
    request: Uuid,
    lease_signature: &[u8; 64],
    signer: &mut impl DispatchSigner,
    observer: &mut impl TerminalObserver,
    stream: &mut (impl Read + Write),
) -> Result<DeliveredRead, DeliveryError> {
    if !resolved.operation().capability().read_only() {
        return Err(DeliveryError::Receipt);
    }
    deliver_operation_mcp(
        resolved,
        call,
        request,
        lease_signature,
        signer,
        observer,
        stream,
        &[],
    )
}

/// Local lab observer for a dedicated, already spawned one-shot worker owned
/// by a trusted supervisor. Never accept a browser-provided PID or a shared
/// daemon handle. The supervisor must bind this exact child to the one
/// authenticated dispatch; this type does not launch a command or create a
/// new operation permit.
#[cfg(unix)]
pub struct LocalWorkerClosure {
    child: std::process::Child,
    dispatch_digest: [u8; 32],
    wait: std::time::Duration,
    observed: bool,
}

#[cfg(unix)]
impl LocalWorkerClosure {
    pub fn new(
        child: std::process::Child,
        dispatch: &ReadDispatch,
        wait: std::time::Duration,
    ) -> Result<Self, (DeliveryError, std::process::Child)> {
        let Ok(frame) = dispatch.signing_bytes() else {
            return Err((DeliveryError::Unconfirmed, child));
        };
        if wait.is_zero() || wait > std::time::Duration::from_secs(5) {
            return Err((DeliveryError::Unconfirmed, child));
        }
        Ok(Self {
            child,
            dispatch_digest: arcum_domain::execution_authority::operation_digest(&frame),
            wait,
            observed: false,
        })
    }

    /// A supervisor can retain/reap a child after an uncertain verdict.
    /// No timeout here is treated as completion, and no process is killed.
    pub fn into_child(self) -> std::process::Child {
        self.child
    }
}

#[cfg(unix)]
impl TerminalObserver for LocalWorkerClosure {
    fn independently_closed(&mut self, d: &ReadDispatch, reply: &SignedReply) -> bool {
        let (Ok(frame), Ok(time)) = (d.signing_bytes(), now()) else {
            return false;
        };
        if self.observed
            || self.dispatch_digest != arcum_domain::execution_authority::operation_digest(&frame)
            || reply.receipt.matches(d, &reply.output, time).is_err()
        {
            return false;
        }
        self.observed = true;
        let deadline = std::time::Instant::now() + self.wait;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Ok(None) | Err(_) => return false,
            }
        }
    }
}

#[cfg(all(unix, test))]
mod closure_tests {
    use super::*;
    use arcum_domain::{
        execution_authority::{Actor, Binding, Capability, Lease},
        read_wire::{Receipt, ResultState},
        typed_read::ReadRequest,
    };
    use std::{process::Command, time::Duration};

    fn fixture() -> (ReadDispatch, SignedReply) {
        let id = Uuid::new_v4;
        let time = now().unwrap();
        let lease = Lease {
            binding: Binding {
                ship: id(),
                actor_kind: Actor::Member,
                actor: id(),
                membership_or_delegation: id(),
                authority_revision: 1,
                grant: id(),
                grant_revision: 1,
                policy_revision: 1,
                resource: id(),
                resource_revision: 1,
                connector: id(),
                connector_generation: 1,
                issuer: id(),
                issuer_generation: 1,
                tool: id(),
                tool_version: 1,
                adapter: id(),
                adapter_version: 1,
                capability: Capability::FilesRead,
                operation_digest: [20; 32],
                job: id(),
            },
            nonce: id(),
            issued_at: time,
            expires_at: time + 15,
        };
        let d = ReadDispatch {
            lease,
            operation: ReadRequest::DirectoryList {
                path: None,
                max_entries: 1,
            },
            request: id(),
            job_revision: 2,
            claimed_at: time,
        };
        let output = b"{}".to_vec();
        let receipt = Receipt::new(&d, ResultState::Succeeded, &output, time).unwrap();
        // Only the worker-exit observer is under test. Production delivery
        // validates both real connector signatures before calling it.
        let reply = SignedReply {
            receipt,
            output,
            receipt_signature: vec![],
            outcome_signature: vec![],
        };
        (d, reply)
    }

    #[test]
    fn typed_signer_accepts_context_bound_digest_but_not_invalid_shape() {
        struct TestSigner(ed25519_dalek::SigningKey);
        impl DispatchSigner for TestSigner {
            fn public_key(&self) -> [u8; 32] {
                self.0.verifying_key().to_bytes()
            }
            fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], DeliveryError> {
                Ok(arcum_domain::sign_connector(&self.0, bytes))
            }
        }
        let (d, _) = fixture();
        let mut signer = TestSigner(ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
        assert_ne!(d.lease.binding.operation_digest,
            arcum_domain::execution_authority::operation_digest(&d.operation.canonical_bytes().unwrap()));
        let sig = signer.sign_lease_for(&d.lease, &d.operation).unwrap();
        let current = arcum_domain::execution_authority::CurrentAuthority {
            binding: d.lease.binding.clone(),
            issuer_public_key: signer.public_key(),
            active: true,
            mode: arcum_domain::execution_authority::Mode::Ready,
            read_only: true,
            maintenance_allowed: false,
            valid_until: d.lease.expires_at,
            max_lease_seconds: 15,
        };
        assert!(arcum_domain::execution_authority::verify_exact_lease(
            &d.lease, &sig, &current, d.lease.issued_at).is_ok());
        let mut changed = current;
        changed.binding.operation_digest = [21; 32];
        assert!(arcum_domain::execution_authority::verify_exact_lease(
            &d.lease, &sig, &changed, d.lease.issued_at).is_err());
        assert!(signer.sign_lease_for(&d.lease, &ReadRequest::TerminalOpen { cols: 80, rows: 24 }).is_err());
        assert!(signer.sign_lease_for(&d.lease, &ReadRequest::DirectoryList {
            path: Some("../outside".into()), max_entries: 1 }).is_err());
    }

    #[test]
    fn worker_closure_requires_exact_dispatch_and_clean_child_exit() {
        let (d, r) = fixture();
        let child = Command::new("/bin/true").spawn().unwrap();
        let mut check = LocalWorkerClosure::new(child, &d, Duration::from_secs(1)).unwrap();
        let mut mismatched = d.clone();
        mismatched.request = Uuid::new_v4();
        assert!(!check.independently_closed(&mismatched, &r));
        assert!(check.independently_closed(&d, &r));
        assert!(!check.independently_closed(&d, &r));
        let child = Command::new("/bin/false").spawn().unwrap();
        let mut check = LocalWorkerClosure::new(child, &d, Duration::from_secs(1)).unwrap();
        assert!(!check.independently_closed(&d, &r));
    }

    #[test]
    fn running_child_is_not_a_verified_closure() {
        let (d, r) = fixture();
        let child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let mut check = LocalWorkerClosure::new(child, &d, Duration::from_millis(10)).unwrap();
        assert!(!check.independently_closed(&d, &r));
        let mut child = check.into_child();
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
