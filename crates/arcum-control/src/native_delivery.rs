//! Controller-side delivery coordinator. This adapter claims exactly once,
//! signs only the newly committed dispatch, exchanges one framed request, and
//! records independently verified terminal results. Transport, signing custody
//! and the independent observer are injected by trusted deployment code.
use arcum_domain::{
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
}
pub trait TerminalObserver {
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
    let signature = signer.sign(&bytes)?;
    let key = signer.public_key();
    arcum_domain::verify_execution_outcome(&key, &bytes, &signature)
        .map_err(|_| DeliveryError::Signer)?;
    let request = SignedDispatch {
        dispatch: dispatch.clone(),
        lease_signature: lease_signature.to_vec(),
        dispatch_signature: signature.to_vec(),
        payload: payload.to_vec(),
    };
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
