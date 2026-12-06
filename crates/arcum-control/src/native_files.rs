//! Browser file operations through the native exact-lease delivery path.
//! A qualified transport supplies independent host/closure evidence and distinct
//! signing custody. No fallback to the control plane filesystem.
use crate::native_delivery::{self, DeliveryError, DispatchSigner, TerminalObserver};
use arcum_domain::{
    common_authority::AllocationPin,
    execution_authority::{verify_exact_lease, Lease},
    inventory::InventoryResource,
    read_wire::ResultState,
    ship::ShipContext,
    typed_read::{OperationKind, ReadRequest},
};
use arcum_store::ship_authority::{
    leases::Phase,
    runtime_registry::{Catalog, HostObservation, ReadQuery, ShipRuntimeRegistry},
};
use std::{
    io::{Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub trait FileStream: Read + Write + Send {}
impl<T: Read + Write + Send> FileStream for T {}
pub struct Channel {
    pub observation: HostObservation,
    pub signature: [u8; 64],
    pub independent_host: [u8; 32],
    pub allocation: Option<AllocationPin>,
    pub issuer: Box<dyn DispatchSigner + Send>,
    pub dispatch: Box<dyn DispatchSigner + Send>,
    pub observer: Box<dyn TerminalObserver + Send>,
    pub stream: Box<dyn FileStream>,
}
pub trait FileRuntime: Send + Sync {
    /// Readiness is a deployment signal, not authorization.
    fn available(&self, resource: &InventoryResource) -> bool;
    /// Opens a confidential, bounded channel pinned to the registered device.
    /// No caller-supplied network destination, keys or file root.
    fn open(&self, resource: &InventoryResource) -> Result<Channel, DeliveryError>;
}
struct Signer<'a>(&'a mut (dyn DispatchSigner + Send));
impl DispatchSigner for Signer<'_> {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }
    fn sign(&mut self, b: &[u8]) -> Result<[u8; 64], DeliveryError> {
        self.0.sign(b)
    }
}
struct Observer<'a>(&'a mut (dyn TerminalObserver + Send));
impl TerminalObserver for Observer<'_> {
    fn independently_closed(
        &mut self,
        d: &arcum_domain::typed_read::ReadDispatch,
        r: &arcum_domain::read_wire::SignedReply,
    ) -> bool {
        self.0.independently_closed(d, r)
    }
}
fn now() -> Result<u64, DeliveryError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|x| x.as_secs())
        .map_err(|_| DeliveryError::Clock)
}
pub fn is_file_operation(k: OperationKind) -> bool {
    matches!(
        k,
        OperationKind::DirectoryList
            | OperationKind::FileStat
            | OperationKind::FileRead
            | OperationKind::FileCreate
            | OperationKind::DirectoryCreate
            | OperationKind::FileMove
    )
}
pub struct Request<'a> {
    pub resource: &'a InventoryResource,
    pub tool: Uuid,
    pub grant: Uuid,
    pub operation: &'a ReadRequest,
    pub payload: &'a [u8],
    pub account_expires: u64,
    pub visibility_expires: u64,
}
pub fn execute(
    runtime: &dyn FileRuntime,
    registry: &ShipRuntimeRegistry,
    catalog: &Catalog<'_>,
    ctx: &ShipContext,
    r: Request<'_>,
) -> Result<Vec<u8>, DeliveryError> {
    if r.resource.resource_type.id != "server"
        || !is_file_operation(r.operation.kind())
        || !runtime.available(r.resource)
    {
        return Err(DeliveryError::Transport);
    }
    r.operation
        .validate_payload(r.payload)
        .map_err(|_| DeliveryError::Receipt)?;
    let mut c = runtime.open(r.resource)?;
    let job = Uuid::new_v4();
    let n = now()?;
    let query = ReadQuery {
        resource: r.resource.id,
        tool: r.tool,
        grant: r.grant,
        job,
        operation: r.operation,
        observation: &c.observation,
        observation_signature: &c.signature,
        independent_host_identity: c.independent_host,
        allocation: c.allocation.as_ref(),
        now: n,
    };
    let resolved = registry
        .resolve_operation(ctx, catalog, &query)
        .map_err(DeliveryError::Claim)?;
    let current = resolved.prepare_member(ctx).map_err(DeliveryError::Claim)?;
    if current.issuer_public_key != c.issuer.public_key()
        || current.issuer_public_key == c.dispatch.public_key()
    {
        return Err(DeliveryError::Signer);
    }
    let expires = current
        .valid_until
        .min(n.saturating_add(current.max_lease_seconds.min(30)))
        .min(r.account_expires)
        .min(r.visibility_expires);
    let lease = Lease {
        binding: current.binding.clone(),
        nonce: Uuid::new_v4(),
        issued_at: n,
        expires_at: expires,
    };
    let sig = c.issuer.sign(&lease.signing_bytes())?;
    verify_exact_lease(&lease, &sig, &current, now()?).map_err(|_| DeliveryError::Signer)?;
    resolved
        .admit_member(ctx, &lease, &sig)
        .map_err(DeliveryError::Claim)?;
    // Admission changes the native fence. Re-resolve rather than reuse the
    // snapshot; failed/uncertain dispatch remains a native job, never retried.
    let fresh = registry
        .resolve_operation(
            ctx,
            catalog,
            &ReadQuery {
                now: now()?,
                ..query
            },
        )
        .map_err(DeliveryError::Claim)?;
    let result = native_delivery::deliver_operation_member(
        &fresh,
        ctx,
        Uuid::new_v4(),
        &sig,
        &mut Signer(c.dispatch.as_mut()),
        &mut Observer(c.observer.as_mut()),
        &mut c.stream,
        r.payload,
    )?;
    if result.job.phase != Phase::Succeeded || result.reply.receipt.state != ResultState::Succeeded
    {
        return Err(DeliveryError::Receipt);
    }
    if now()? >= r.account_expires.min(r.visibility_expires) {
        return Err(DeliveryError::Clock);
    }
    Ok(result.reply.output)
}
