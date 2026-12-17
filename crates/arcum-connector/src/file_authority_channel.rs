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
#[derive(Clone, Copy)]
enum ProofScope {
    Read,
    Write,
    Terminal,
}
impl ProofScope {
    fn request_kind(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::Write => 3,
            Self::Terminal => 5,
        }
    }
    fn response_kind(self) -> u8 {
        match self {
            Self::Read => 2,
            Self::Write => 4,
            Self::Terminal => 6,
        }
    }
    fn permits(self, d: &ReadDispatch) -> bool {
        match self {
            Self::Read => {
                d.lease.binding.capability == Capability::FilesRead
                    && matches!(
                        d.operation.kind(),
                        OperationKind::DirectoryList
                            | OperationKind::FileRead
                            | OperationKind::FileStat
                    )
            }
            Self::Terminal => {
                d.lease.binding.capability == Capability::TerminalOpen
                    && d.operation.kind() == OperationKind::TerminalOpen
            }
            Self::Write => {
                d.lease.binding.capability == Capability::FilesWrite
                    && matches!(
                        d.operation.kind(),
                        OperationKind::FileUpload
                            | OperationKind::FileCreate
                            | OperationKind::DirectoryCreate
                            | OperationKind::DirectoryRemove
                            | OperationKind::FileMove
                            | OperationKind::FileReplace
                            | OperationKind::FileSetMode
                            | OperationKind::FileRemove
                    )
            }
        }
    }
}
impl Query {
    fn pins(&self, scope: ProofScope) -> Result<([u8; 64], [u8; 64]), WorkerError> {
        let d = &self.dispatch;
        if !scope.permits(d) {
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
        fetch_scoped(&mut self.0, ProofScope::Read, d, l, s)
    }
}

/// Separate, explicitly provisioned mutation channel. It cannot send a read
/// query and uses different frame kinds; older/read-only endpoints refuse it.
pub struct OneShotWriteProofChannel<S>(Option<S>);
impl<S: Read + Write> OneShotWriteProofChannel<S> {
    pub fn from_verified_stream(stream: S) -> Self {
        Self(Some(stream))
    }
}
impl<S: Read + Write> AuthorityProofSource for OneShotWriteProofChannel<S> {
    fn fetch_proof(
        &mut self,
        d: &ReadDispatch,
        l: &[u8; 64],
        s: &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError> {
        fetch_scoped(&mut self.0, ProofScope::Write, d, l, s)
    }
}
/// One exchange exclusively for a terminal claim. Revalidation requires a
/// new authenticated channel and never repeats an uncertain exchange.
pub struct OneShotTerminalProofChannel<S>(Option<S>);
impl<S: Read + Write> OneShotTerminalProofChannel<S> {
    pub fn from_verified_stream(stream: S) -> Self {
        Self(Some(stream))
    }
}
impl<S: Read + Write> AuthorityProofSource for OneShotTerminalProofChannel<S> {
    fn fetch_proof(
        &mut self,
        d: &ReadDispatch,
        l: &[u8; 64],
        s: &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError> {
        fetch_scoped(&mut self.0, ProofScope::Terminal, d, l, s)
    }
}
fn fetch_scoped<S: Read + Write>(
    slot: &mut Option<S>,
    scope: ProofScope,
    d: &ReadDispatch,
    l: &[u8; 64],
    s: &[u8; 64],
) -> Result<AttestedLocalAuthority, WorkerError> {
    let mut stream = slot.take().ok_or(WorkerError::Authority)?;
    let q = Query {
        dispatch: d.clone(),
        lease_signature: l.to_vec(),
        dispatch_signature: s.to_vec(),
    };
    q.pins(scope)?;
    send(&mut stream, scope.request_kind(), &q, MAX_QUERY)?;
    let wire: Proof = recv(&mut stream, scope.response_kind(), MAX_PROOF)?;
    let proof = AttestedLocalAuthority::try_from(wire)?;
    proof.signing_bytes(d)?;
    Ok(proof)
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
    serve_scoped_one(stream, ProofScope::Read, issue)
}

/// Mutation attestation must be mounted separately with its own trusted
/// write-scoped signer callback. Neither payload bytes nor root paths travel
/// in this channel; the exact lease and operation digest bind those inputs.
pub fn serve_write_only_one(
    stream: &mut (impl Read + Write),
    issue: impl FnOnce(
        &ReadDispatch,
        &[u8; 64],
        &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError>,
) -> Result<(), WorkerError> {
    serve_scoped_one(stream, ProofScope::Write, issue)
}
/// Separate terminal-only signer endpoint. Read and write proof frames
/// cannot reach this callback and terminal frames cannot reach theirs.
pub fn serve_terminal_only_one(
    stream: &mut (impl Read + Write),
    issue: impl FnOnce(
        &ReadDispatch,
        &[u8; 64],
        &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError>,
) -> Result<(), WorkerError> {
    serve_scoped_one(stream, ProofScope::Terminal, issue)
}
fn serve_scoped_one(
    stream: &mut (impl Read + Write),
    scope: ProofScope,
    issue: impl FnOnce(
        &ReadDispatch,
        &[u8; 64],
        &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError>,
) -> Result<(), WorkerError> {
    let q: Query = recv(stream, scope.request_kind(), MAX_QUERY)?;
    let (l, s) = q.pins(scope)?;
    let proof = issue(&q.dispatch, &l, &s)?;
    proof.signing_bytes(&q.dispatch)?;
    send(
        stream,
        scope.response_kind(),
        &Proof::from(proof),
        MAX_PROOF,
    )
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
    let mut channel = DeadlineUnixStream::new(
        stream.try_clone().map_err(|_| WorkerError::Wire)?,
        std::time::Duration::from_secs(10),
    )?;
    serve_read_only_one(&mut channel, issue)
}

/// The write service uses the same exact independently supervised Unix
/// peer identity and monotonic exchange bound as the read-only service.
#[cfg(target_os = "linux")]
pub fn serve_write_only_unix(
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
    let mut channel = DeadlineUnixStream::new(
        stream.try_clone().map_err(|_| WorkerError::Wire)?,
        std::time::Duration::from_secs(10),
    )?;
    serve_write_only_one(&mut channel, issue)
}

#[cfg(target_os = "linux")]
pub fn serve_terminal_only_unix(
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
    let mut channel = DeadlineUnixStream::new(
        stream.try_clone().map_err(|_| WorkerError::Wire)?,
        std::time::Duration::from_secs(10),
    )?;
    serve_terminal_only_one(&mut channel, issue)
}

/// One exchange, one monotonic deadline, no socket reuse after failure.
/// Unlike independent per-read timeouts, progress by small fragments cannot
/// keep an authority request alive indefinitely.
#[cfg(target_os = "linux")]
pub struct DeadlineUnixStream {
    stream: std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
    closed: bool,
}
#[cfg(target_os = "linux")]
impl DeadlineUnixStream {
    fn new(
        stream: std::os::unix::net::UnixStream,
        timeout: std::time::Duration,
    ) -> Result<Self, WorkerError> {
        if timeout.is_zero() || timeout > std::time::Duration::from_secs(10) {
            return Err(WorkerError::Wire);
        }
        stream
            .set_nonblocking(false)
            .map_err(|_| WorkerError::Wire)?;
        Ok(Self {
            stream,
            deadline: std::time::Instant::now() + timeout,
            closed: false,
        })
    }
    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
    }
    fn io<T>(
        &mut self,
        f: impl FnOnce(&mut std::os::unix::net::UnixStream) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        use std::io::ErrorKind;
        if self.closed {
            return Err(ErrorKind::NotConnected.into());
        }
        let result = (|| {
            let remaining = self
                .deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(ErrorKind::TimedOut)?;
            self.stream.set_read_timeout(Some(remaining))?;
            self.stream.set_write_timeout(Some(remaining))?;
            let value = f(&mut self.stream)?;
            if std::time::Instant::now() >= self.deadline {
                return Err(ErrorKind::TimedOut.into());
            }
            Ok(value)
        })();
        if result
            .as_ref()
            .is_err_and(|e: &std::io::Error| e.kind() != ErrorKind::Interrupted)
        {
            self.close();
        }
        result
    }
}
#[cfg(target_os = "linux")]
impl Read for DeadlineUnixStream {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.io(|s| s.read(bytes))
    }
}
#[cfg(target_os = "linux")]
impl Write for DeadlineUnixStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.io(|s| s.write(bytes))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.io(|s| s.flush())
    }
}
#[cfg(target_os = "linux")]
impl Drop for DeadlineUnixStream {
    fn drop(&mut self) {
        self.close();
    }
}
#[cfg(target_os = "linux")]
impl OneShotProofChannel<DeadlineUnixStream> {
    /// The client authenticates the independently supervised attestor as
    /// well as the server authenticating its worker. No caller-selected peer.
    pub fn from_unix_peer(
        stream: std::os::unix::net::UnixStream,
        expected: &FileAttestorPeer,
        timeout: std::time::Duration,
    ) -> Result<Self, WorkerError> {
        if !expected.matches(&stream) {
            return Err(WorkerError::Authority);
        }
        Ok(Self::from_verified_stream(DeadlineUnixStream::new(
            stream, timeout,
        )?))
    }
}

#[cfg(target_os = "linux")]
impl OneShotWriteProofChannel<DeadlineUnixStream> {
    pub fn from_unix_peer(
        stream: std::os::unix::net::UnixStream,
        expected: &FileAttestorPeer,
        timeout: std::time::Duration,
    ) -> Result<Self, WorkerError> {
        if !expected.matches(&stream) {
            return Err(WorkerError::Authority);
        }
        Ok(Self::from_verified_stream(DeadlineUnixStream::new(
            stream, timeout,
        )?))
    }
}

#[cfg(target_os = "linux")]
impl OneShotTerminalProofChannel<DeadlineUnixStream> {
    pub fn from_unix_peer(
        stream: std::os::unix::net::UnixStream,
        expected: &FileAttestorPeer,
        timeout: std::time::Duration,
    ) -> Result<Self, WorkerError> {
        if !expected.matches(&stream) {
            return Err(WorkerError::Authority);
        }
        Ok(Self::from_verified_stream(DeadlineUnixStream::new(
            stream, timeout,
        )?))
    }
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

    #[cfg(target_os = "linux")]
    #[test]
    fn fragment_progress_does_not_extend_the_deadline() {
        use std::{
            os::unix::net::UnixStream,
            time::{Duration, Instant},
        };
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            for b in b"AFP1\x01\0\0\0\x02{}" {
                if sender.write_all(&[*b]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let mut stream = DeadlineUnixStream::new(receiver, Duration::from_millis(90)).unwrap();
        let started = Instant::now();
        assert!(matches!(
            serve_read_only_one(&mut stream, |_, _, _| panic!(
                "expired request reached signer"
            )),
            Err(WorkerError::Wire)
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::NotConnected
        );
        writer.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn client_rejects_wrong_attestor_process() {
        let (stream, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        let wrong = FileAttestorPeer::new(
            if uid == 0 { 65534 } else { uid },
            std::process::id().checked_add(1).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            OneShotProofChannel::from_unix_peer(stream, &wrong, std::time::Duration::from_secs(1)),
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

    #[test]
    fn terminal_proof_scope_is_separate() {
        use crate::file_attestor::proof_test_dispatch;
        use arcum_domain::typed_read::ReadRequest;
        let terminal = proof_test_dispatch(ReadRequest::TerminalOpen { cols: 80, rows: 24 });
        let read = proof_test_dispatch(ReadRequest::DirectoryList {
            path: None,
            max_entries: 4,
        });
        let query = |d: &ReadDispatch| Query {
            dispatch: d.clone(),
            lease_signature: vec![1; 64],
            dispatch_signature: vec![2; 64],
        };
        let wire = |d: &ReadDispatch, kind| {
            let mut c = std::io::Cursor::new(Vec::new());
            send(&mut c, kind, &query(d), MAX_QUERY).unwrap();
            c.set_position(0);
            c
        };
        assert!(query(&terminal).pins(ProofScope::Terminal).is_ok());
        assert!(query(&terminal).pins(ProofScope::Read).is_err());
        assert!(query(&terminal).pins(ProofScope::Write).is_err());
        assert!(query(&read).pins(ProofScope::Terminal).is_err());
        assert!(
            serve_read_only_one(&mut wire(&terminal, 5), |_, _, _| panic!(
                "terminal reached read signer"
            ))
            .is_err()
        );
        assert!(
            serve_write_only_one(&mut wire(&terminal, 3), |_, _, _| panic!(
                "terminal reached write signer"
            ))
            .is_err()
        );
        assert!(
            serve_terminal_only_one(&mut wire(&read, 5), |_, _, _| panic!(
                "read reached terminal signer"
            ))
            .is_err()
        );
        let mut reached = false;
        assert!(matches!(
            serve_terminal_only_one(&mut wire(&terminal, 5), |d, l, s| {
                assert_eq!(d, &terminal);
                assert_eq!(l, &[1; 64]);
                assert_eq!(s, &[2; 64]);
                reached = true;
                Err(WorkerError::Authority)
            }),
            Err(WorkerError::Authority)
        ));
        assert!(reached);
        let mut channel =
            OneShotTerminalProofChannel::from_verified_stream(std::io::Cursor::new(Vec::new()));
        assert!(channel.fetch_proof(&read, &[1; 64], &[2; 64]).is_err());
        assert!(matches!(
            channel.fetch_proof(&terminal, &[1; 64], &[2; 64]),
            Err(WorkerError::Authority)
        ));
    }

    #[test]
    fn read_and_write_proof_frames_are_separate_and_one_shot() {
        use crate::file_attestor::proof_test_dispatch;
        use arcum_domain::typed_read::ReadRequest;
        let read = proof_test_dispatch(ReadRequest::DirectoryList {
            path: None,
            max_entries: 4,
        });
        let write = proof_test_dispatch(ReadRequest::FileCreate {
            path: "fixture".into(),
            length: 0,
            content_digest: arcum_domain::execution_authority::operation_digest(&[]),
        });
        let unsupported = proof_test_dispatch(ReadRequest::HostFacts);
        let query = |d: &ReadDispatch| Query {
            dispatch: d.clone(),
            lease_signature: vec![1; 64],
            dispatch_signature: vec![2; 64],
        };
        assert!(query(&read).pins(ProofScope::Read).is_ok());
        assert!(query(&write).pins(ProofScope::Write).is_ok());
        assert!(query(&write).pins(ProofScope::Read).is_err());
        assert!(query(&read).pins(ProofScope::Write).is_err());
        assert!(query(&unsupported).pins(ProofScope::Read).is_err());
        assert!(query(&unsupported).pins(ProofScope::Write).is_err());

        let wire = |d: &ReadDispatch, kind| {
            let mut c = std::io::Cursor::new(Vec::new());
            send(&mut c, kind, &query(d), MAX_QUERY).unwrap();
            c.set_position(0);
            c
        };
        assert!(matches!(
            serve_read_only_one(&mut wire(&write, 3), |_, _, _| panic!(
                "write reached read attestor"
            )),
            Err(WorkerError::Wire)
        ));
        assert!(matches!(
            serve_write_only_one(&mut wire(&read, 1), |_, _, _| panic!(
                "read reached write attestor"
            )),
            Err(WorkerError::Wire)
        ));
        assert!(matches!(
            serve_write_only_one(&mut wire(&read, 3), |_, _, _| panic!(
                "disguised read reached write attestor"
            )),
            Err(WorkerError::Authority)
        ));
        let mut called = false;
        assert!(matches!(
            serve_write_only_one(&mut wire(&write, 3), |d, l, s| {
                called = true;
                assert_eq!(d, &write);
                assert_eq!(*l, [1; 64]);
                assert_eq!(*s, [2; 64]);
                Err(WorkerError::Authority)
            }),
            Err(WorkerError::Authority)
        ));
        assert!(called);
        let mut client =
            OneShotWriteProofChannel::from_verified_stream(std::io::Cursor::new(Vec::new()));
        assert!(matches!(
            client.fetch_proof(&read, &[1; 64], &[2; 64]),
            Err(WorkerError::Authority)
        ));
        assert!(matches!(
            client.fetch_proof(&write, &[1; 64], &[2; 64]),
            Err(WorkerError::Authority)
        ));
    }
}

#[cfg(test)]
mod pilot_attestor_inert_review {
    use super::*;
    use crate::file_attestor::proof_test_dispatch;
    use arcum_domain::typed_read::ReadRequest;

    #[test]
    fn pilot_attestor_inert_refuses_mismatched_inputs_before_callback() {
        let base = proof_test_dispatch(ReadRequest::FileStat {
            path: "fixture.bin".into(),
        });
        let mut wrong_kind = base.clone();
        wrong_kind.lease.binding.capability = Capability::TerminalOpen;
        let mut missing_request = base.clone();
        missing_request.request = uuid::Uuid::nil();
        let mut stale_claim = base.clone();
        stale_claim.job_revision = 1;
        let mut expired_claim = base.clone();
        expired_claim.claimed_at = expired_claim.lease.expires_at;
        let mut write = base.clone();
        write.operation = ReadRequest::FileCreate {
            path: "fixture.bin".into(),
            length: 0,
            content_digest: [1; 32],
        };
        write.lease.binding.capability = Capability::FilesWrite;
        for (dispatch, authority_error) in [
            (base, false), // signature fields absent, not a valid proof
            (wrong_kind, true),
            (missing_request, true),
            (stale_claim, true),
            (expired_claim, true),
            (write, true),
        ] {
            let query = Query {
                dispatch,
                lease_signature: Vec::new(),
                dispatch_signature: Vec::new(),
            };
            let mut wire = std::io::Cursor::new(Vec::new());
            send(&mut wire, 1, &query, MAX_QUERY).unwrap();
            let length = wire.get_ref().len();
            wire.set_position(0);
            let result = serve_read_only_one(&mut wire, |_, _, _| {
                panic!("malformed input reached independent issuer")
            });
            if authority_error {
                assert!(matches!(result, Err(WorkerError::Authority)));
            } else {
                assert!(matches!(result, Err(WorkerError::Wire)));
            }
            assert_eq!(wire.get_ref().len(), length);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pilot_attestor_inert_refuses_invalid_uid_or_pid_pins_without_a_socket() {
        for (uid, pid) in [(0, 123), (u32::MAX, 123), (65534, 0), (65534, u32::MAX)] {
            assert!(matches!(
                FileAttestorPeer::new(uid, pid),
                Err(WorkerError::Authority)
            ));
        }
    }
}
