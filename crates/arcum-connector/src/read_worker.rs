//! One-shot connector worker on an already authenticated confidential stream.
//! The current authority loader and the device signing key remain in trusted
//! local custody. The wire can never install new authority or choose roots.
use crate::typed_read::{self, ReadError, ReadPin};
use arcum_domain::{
    common_authority::{Connection, ExecutionPolicy, Tool},
    execution_authority::CurrentAuthority,
    inventory::InventoryResource,
    read_wire::{self, Receipt, ResultState, SignedReply},
    typed_read::{ReadDispatch, ReadTool},
};
use std::{
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub struct LocalAuthority {
    pub authority: CurrentAuthority,
    pub resource: InventoryResource,
    pub tool: Tool,
    pub qualified_tool: ReadTool,
    pub connection: Connection,
    pub policy: ExecutionPolicy,
    pub dispatch_public_key: [u8; 32],
    pub dispatch_key_expires: u64,
    pub checked_at: u64,
}
/// Fixed independently provisioned device pin. Never select from wire input.
pub struct Device<'a> {
    pub ship: Uuid,
    pub resource: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub public_key: [u8; 32],
    pub journal: &'a Path,
    pub file_root: Option<&'a Path>,
    pub write_root: Option<&'a Path>,
}
pub trait AuthorityLoader {
    /// Return fresh scoped authority for this exact dispatch; fail closed if
    /// the control authority cannot be reached or a grant has changed.
    fn load(&mut self, dispatch: &ReadDispatch) -> Result<LocalAuthority, WorkerError>;
}
pub trait DeviceSigner {
    fn sign(&mut self, message: &[u8]) -> Result<[u8; 64], WorkerError>;
}
#[derive(Debug)]
pub enum WorkerError {
    Wire,
    Authority,
    Operation(ReadError),
    Signature,
    Clock,
}
fn now() -> Result<u64, WorkerError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| WorkerError::Clock)
}
/// One request per stream; callers configure transport deadlines. An error
/// after dispatch does not send a fabricated terminal receipt. A lost reply
/// must be treated as an uncertain result, never automatic re-execution.
pub fn serve_one(
    stream: &mut (impl Read + Write),
    device: &Device<'_>,
    loader: &mut impl AuthorityLoader,
    signer: &mut impl DeviceSigner,
) -> Result<Receipt, WorkerError> {
    let request = read_wire::receive_dispatch(stream).map_err(|_| WorkerError::Wire)?;
    let (lease_sig, dispatch_sig) = request.signatures().map_err(|_| WorkerError::Wire)?;
    let d = &request.dispatch;
    let b = &d.lease.binding;
    if b.ship != device.ship
        || b.resource != device.resource
        || b.connector != device.connector
        || b.connector_generation != device.generation
        || device.public_key == [0; 32]
    {
        return Err(WorkerError::Authority);
    }
    let local = loader.load(d)?;
    let pin = ReadPin {
        authority: &local.authority,
        resource: &local.resource,
        tool: &local.tool,
        qualified_tool: &local.qualified_tool,
        connection: &local.connection,
        policy: &local.policy,
        dispatch_public_key: local.dispatch_public_key,
        dispatch_key_expires: local.dispatch_key_expires,
        checked_at: local.checked_at,
        local_ship: device.ship,
        local_resource: device.resource,
        local_connector: device.connector,
        local_generation: device.generation,
        local_host_identity: device.host_identity,
    };
    let mut result = typed_read::execute_operation(
        d,
        &lease_sig,
        &dispatch_sig,
        &pin,
        device.journal,
        device.file_root,
        device.write_root,
        &request.payload,
    )
    .map_err(WorkerError::Operation)?;
    if matches!(
        d.operation,
        arcum_domain::typed_read::ReadRequest::ServerDescribe { .. }
    ) {
        let details: arcum_domain::server::ServerDetails = serde_json::from_slice(&result.bytes)
            .map_err(|_| WorkerError::Operation(ReadError::Io))?;
        let sig = signer.sign(&details.signing_bytes().ok_or(WorkerError::Authority)?)?;
        let evidence = arcum_domain::server::SignedServerDetails {
            details,
            signature: sig.to_vec(),
        };
        if !evidence.verify(&device.public_key) {
            return Err(WorkerError::Signature);
        }
        result.bytes = serde_json::to_vec(&evidence).map_err(|_| WorkerError::Wire)?;
        result.digest = arcum_domain::execution_authority::operation_digest(&result.bytes);
    }
    let receipt = Receipt::new(d, ResultState::Succeeded, &result.bytes, now()?)
        .map_err(|_| WorkerError::Clock)?;
    if receipt.job != result.job
        || receipt.nonce != result.nonce
        || receipt.output_digest != result.digest
    {
        return Err(WorkerError::Operation(ReadError::Denied));
    }
    let receipt_sig = signer.sign(&receipt.signing_bytes())?;
    let outcome_sig = signer.sign(&receipt.outcome_signing_bytes())?;
    let reply = SignedReply {
        receipt: receipt.clone(),
        output: result.bytes,
        receipt_signature: receipt_sig.to_vec(),
        outcome_signature: outcome_sig.to_vec(),
    };
    reply
        .verify(d, &device.public_key, now()?)
        .map_err(|_| WorkerError::Signature)?;
    read_wire::send_reply(stream, &reply).map_err(|_| WorkerError::Wire)?;
    Ok(receipt)
}
/// Separate local processes can use a protected Unix socket. Its peer UID
/// must match provisioned custody, and the listener's parent directory must
/// already be protected by the installer. This is not an Internet listener.
pub fn serve_unix(
    stream: &mut std::os::unix::net::UnixStream,
    expected_uid: u32,
    device: &Device<'_>,
    loader: &mut impl AuthorityLoader,
    signer: &mut impl DeviceSigner,
) -> Result<Receipt, WorkerError> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() || cred.uid != expected_uid {
        return Err(WorkerError::Authority);
    }
    let timeout = Some(std::time::Duration::from_secs(10));
    stream
        .set_read_timeout(timeout)
        .map_err(|_| WorkerError::Wire)?;
    stream
        .set_write_timeout(timeout)
        .map_err(|_| WorkerError::Wire)?;
    serve_one(stream, device, loader, signer)
}
