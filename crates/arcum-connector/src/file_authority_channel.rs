//! One-shot, bounded private channel for a separately provisioned file attestor.
//! The caller supplies a confidential, already peer-verified stream and
//! deadlines. A successful decode is never authority: the deployment service
//! still checks the exact native claim, and the connector verifies the proof.
use crate::read_worker::{
    AttestedLocalAuthority, AuthorityProofSource, LocalAuthority, WorkerError,
};
use arcum_domain::{
    common_authority::{Connection, ExecutionPolicy, Tool},
    execution_authority::{Binding, Capability, CurrentAuthority, Mode},
    inventory::InventoryResource,
    typed_read::{OperationKind, ReadDispatch, ReadTool},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{Read, Write};

const MAGIC: &[u8; 4] = b"AFP1";
const MAX_QUERY: usize = 16_384;
const MAX_PROOF: usize = 16_384;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    dispatch: ReadDispatch,
    lease_signature: Vec<u8>,
    dispatch_signature: Vec<u8>,
}
impl Query {
    fn pins(&self) -> Result<([u8; 64], [u8; 64]), WorkerError> {
        let d = &self.dispatch;
        if d.lease.binding.capability != Capability::FilesRead
            || !matches!(
                d.operation.kind(),
                OperationKind::DirectoryList | OperationKind::FileRead | OperationKind::FileStat
            )
        {
            return Err(WorkerError::Authority);
        }
        d.signing_bytes().map_err(|_| WorkerError::Authority)?;
        let l = self
            .lease_signature
            .as_slice()
            .try_into()
            .map_err(|_| WorkerError::Wire)?;
        let s = self
            .dispatch_signature
            .as_slice()
            .try_into()
            .map_err(|_| WorkerError::Wire)?;
        Ok((l, s))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    binding: Binding,
    issuer_public_key: [u8; 32],
    active: bool,
    mode: u8,
    read_only: bool,
    maintenance_allowed: bool,
    valid_until: u64,
    max_lease_seconds: u64,
    resource: InventoryResource,
    tool: Tool,
    qualified_tool: ReadTool,
    connection: Connection,
    policy: ExecutionPolicy,
    dispatch_public_key: [u8; 32],
    dispatch_key_expires: u64,
    checked_at: u64,
    expires_at: u64,
    signature: Vec<u8>,
}
impl From<AttestedLocalAuthority> for Proof {
    fn from(p: AttestedLocalAuthority) -> Self {
        let a = p.material;
        let mode = match a.authority.mode {
            Mode::Ready => 1,
            Mode::Locked => 2,
            Mode::Maintenance => 3,
        };
        Self {
            binding: a.authority.binding,
            issuer_public_key: a.authority.issuer_public_key,
            active: a.authority.active,
            mode,
            read_only: a.authority.read_only,
            maintenance_allowed: a.authority.maintenance_allowed,
            valid_until: a.authority.valid_until,
            max_lease_seconds: a.authority.max_lease_seconds,
            resource: a.resource,
            tool: a.tool,
            qualified_tool: a.qualified_tool,
            connection: a.connection,
            policy: a.policy,
            dispatch_public_key: a.dispatch_public_key,
            dispatch_key_expires: a.dispatch_key_expires,
            checked_at: a.checked_at,
            expires_at: p.expires_at,
            signature: p.signature.to_vec(),
        }
    }
}
impl TryFrom<Proof> for AttestedLocalAuthority {
    type Error = WorkerError;
    fn try_from(p: Proof) -> Result<Self, Self::Error> {
        let mode = match p.mode {
            1 => Mode::Ready,
            2 => Mode::Locked,
            3 => Mode::Maintenance,
            _ => return Err(WorkerError::Wire),
        };
        Ok(Self {
            material: LocalAuthority {
                authority: CurrentAuthority {
                    binding: p.binding,
                    issuer_public_key: p.issuer_public_key,
                    active: p.active,
                    mode,
                    read_only: p.read_only,
                    maintenance_allowed: p.maintenance_allowed,
                    valid_until: p.valid_until,
                    max_lease_seconds: p.max_lease_seconds,
                },
                resource: p.resource,
                tool: p.tool,
                qualified_tool: p.qualified_tool,
                connection: p.connection,
                policy: p.policy,
                dispatch_public_key: p.dispatch_public_key,
                dispatch_key_expires: p.dispatch_key_expires,
                checked_at: p.checked_at,
            },
            expires_at: p.expires_at,
            signature: p
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| WorkerError::Wire)?,
        })
    }
}

fn send<T: Serialize>(
    stream: &mut impl Write,
    kind: u8,
    value: &T,
    max: usize,
) -> Result<(), WorkerError> {
    let frame = serde_json::to_vec(value).map_err(|_| WorkerError::Wire)?;
    if frame.is_empty() || frame.len() > max {
        return Err(WorkerError::Wire);
    }
    let size = u32::try_from(frame.len()).map_err(|_| WorkerError::Wire)?;
    stream
        .write_all(MAGIC)
        .and_then(|_| stream.write_all(&[kind]))
        .and_then(|_| stream.write_all(&size.to_be_bytes()))
        .and_then(|_| stream.write_all(&frame))
        .and_then(|_| stream.flush())
        .map_err(|_| WorkerError::Wire)
}
fn recv<T: DeserializeOwned>(
    stream: &mut impl Read,
    kind: u8,
    max: usize,
) -> Result<T, WorkerError> {
    let mut head = [0u8; 9];
    stream
        .read_exact(&mut head)
        .map_err(|_| WorkerError::Wire)?;
    if &head[..4] != MAGIC || head[4] != kind {
        return Err(WorkerError::Wire);
    }
    let size = u32::from_be_bytes(head[5..].try_into().map_err(|_| WorkerError::Wire)?) as usize;
    if size == 0 || size > max {
        return Err(WorkerError::Wire);
    }
    let mut frame = vec![0u8; size];
    stream
        .read_exact(&mut frame)
        .map_err(|_| WorkerError::Wire)?;
    serde_json::from_slice(&frame).map_err(|_| WorkerError::Wire)
}

/// Owns the stream and consumes it on the first request; no retry or alternate
/// source after a refusal, malformed response or incomplete exchange.
pub struct OneShotProofChannel<S>(Option<S>);
impl<S: Read + Write> OneShotProofChannel<S> {
    pub fn from_verified_stream(stream: S) -> Self {
        Self(Some(stream))
    }
}
impl<S: Read + Write> AuthorityProofSource for OneShotProofChannel<S> {
    fn fetch_proof(
        &mut self,
        d: &ReadDispatch,
        l: &[u8; 64],
        s: &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError> {
        let mut stream = self.0.take().ok_or(WorkerError::Authority)?;
        let q = Query {
            dispatch: d.clone(),
            lease_signature: l.to_vec(),
            dispatch_signature: s.to_vec(),
        };
        q.pins()?;
        send(&mut stream, 1, &q, MAX_QUERY)?;
        let wire: Proof = recv(&mut stream, 2, MAX_PROOF)?;
        let proof = AttestedLocalAuthority::try_from(wire)?;
        proof.signing_bytes(d)?;
        Ok(proof)
    }
}

/// Serve one read-only claim request from a previously authenticated listener.
/// The issue callback must recheck current native authority and hold only the
/// attestor key; the request carries no data, root choice or signer material.
pub fn serve_read_only_one(
    stream: &mut (impl Read + Write),
    issue: impl FnOnce(
        &ReadDispatch,
        &[u8; 64],
        &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError>,
) -> Result<(), WorkerError> {
    let q: Query = recv(stream, 1, MAX_QUERY)?;
    let (l, s) = q.pins()?;
    let proof = issue(&q.dispatch, &l, &s)?;
    proof.signing_bytes(&q.dispatch)?;
    send(stream, 2, &Proof::from(proof), MAX_PROOF)
}

/// Kernel identity expected on the private local attestor socket. Both
/// identifiers are supplied by a trusted supervisor, never by request bytes.
#[cfg(target_os = "linux")]
pub struct FileAttestorPeer {
    uid: std::num::NonZeroU32,
    pid: std::num::NonZeroU32,
}

#[cfg(target_os = "linux")]
impl FileAttestorPeer {
    pub fn new(uid: u32, pid: u32) -> Result<Self, WorkerError> {
        let uid = std::num::NonZeroU32::new(uid)
            .filter(|u| u.get() != u32::MAX)
            .ok_or(WorkerError::Authority)?;
        let pid = std::num::NonZeroU32::new(pid)
            .filter(|p| i32::try_from(p.get()).is_ok())
            .ok_or(WorkerError::Authority)?;
        Ok(Self { uid, pid })
    }

    fn matches(&self, stream: &std::os::unix::net::UnixStream) -> bool {
        use std::os::fd::AsRawFd;
        let mut peer = libc::ucred {
            pid: -1,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut size,
            )
        };
        rc == 0
            && size as usize == std::mem::size_of::<libc::ucred>()
            && peer.uid == self.uid.get()
            && u32::try_from(peer.pid).ok() == Some(self.pid.get())
    }
}

/// A Linux attestor endpoint accepts one request only after matching the
/// kernel-reported UID and exact supervised PID. It sets bounded I/O before
/// reading any of the caller's bytes. It never creates the listener or grants.
#[cfg(target_os = "linux")]
pub fn serve_read_only_unix(
    stream: &mut std::os::unix::net::UnixStream,
    expected: &FileAttestorPeer,
    issue: impl FnOnce(
        &ReadDispatch,
        &[u8; 64],
        &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError>,
) -> Result<(), WorkerError> {
    if !expected.matches(stream) {
        return Err(WorkerError::Authority);
    }
    let deadline = Some(std::time::Duration::from_secs(10));
    stream
        .set_read_timeout(deadline)
        .map_err(|_| WorkerError::Wire)?;
    stream
        .set_write_timeout(deadline)
        .map_err(|_| WorkerError::Wire)?;
    serve_read_only_one(stream, issue)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn mismatched_process_cannot_reach_the_signer() {
        let (_sender, mut stream) = std::os::unix::net::UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        let uid = if uid == 0 { 65534 } else { uid };
        let wrong = FileAttestorPeer::new(uid, std::process::id().checked_add(1).unwrap()).unwrap();
        assert!(matches!(
            serve_read_only_unix(&mut stream, &wrong, |_, _, _| panic!(
                "wrong peer reached signer"
            )),
            Err(WorkerError::Authority)
        ));
    }

    #[test]
    fn oversized_request_does_not_read_payload_or_invoke_attestor() {
        let mut header = b"AFP1\x01".to_vec();
        header.extend_from_slice(&(MAX_QUERY as u32 + 1).to_be_bytes());
        let mut wire = std::io::Cursor::new(header);
        assert!(matches!(
            serve_read_only_one(&mut wire, |_, _, _| panic!(
                "invalid request reached signer"
            )),
            Err(WorkerError::Wire)
        ));
        assert_eq!(wire.position(), 9);
    }
    #[test]
    fn truncated_or_wrong_kind_input_cannot_invoke_attestor() {
        for raw in [
            b"AFP1\x01\0\0\0\x03{}".as_slice(),
            b"AFP1\x02\0\0\0\x02{}".as_slice(),
        ] {
            let mut wire = std::io::Cursor::new(raw.to_vec());
            assert!(matches!(
                serve_read_only_one(&mut wire, |_, _, _| panic!(
                    "invalid request reached signer"
                )),
                Err(WorkerError::Wire)
            ));
        }
    }
}
