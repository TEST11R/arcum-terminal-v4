//! Nonblocking, bounded local Unix stream driver for an already admitted PTY.
//! The caller owns admission, independent closure proof and fresh authority.
//! A trusted local peer UID is mandatory; no TCP endpoint or browser input
//! selects the peer. No execution admission or automatic retry is provided.
use crate::terminal_session::TerminalSession;
use arcum_domain::{
    execution_authority::CurrentAuthority,
    terminal_wire::{HEADER, MAX_INPUT},
};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};

const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "terminal stream refused")
}
fn retryable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn verify_peer(
    stream: &UnixStream,
    expected_uid: u32,
    expected_pid: std::num::NonZeroU32,
) -> io::Result<()> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if expected_uid == 0
        || unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut size,
            )
        } != 0
        || size as usize != std::mem::size_of::<libc::ucred>()
        || cred.uid != expected_uid
        || u32::try_from(cred.pid).ok() != Some(expected_pid.get())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "terminal peer refused",
        ));
    }
    Ok(())
}

pub struct TerminalStream {
    session: TerminalSession,
    stream: Option<UnixStream>,
    input: Vec<u8>,
    output: Vec<u8>,
    written: usize,
    reading_since: Option<Instant>,
    writing_since: Option<Instant>,
    closing: bool,
    closed: bool,
}
impl TerminalStream {
    pub(crate) fn new(
        session: TerminalSession,
        stream: UnixStream,
        expected_uid: u32,
        expected_pid: std::num::NonZeroU32,
    ) -> io::Result<Self> {
        verify_peer(&stream, expected_uid, expected_pid)?;
        stream.set_nonblocking(true)?;
        Ok(Self {
            session,
            stream: Some(stream),
            input: Vec::with_capacity(HEADER + MAX_INPUT),
            output: Vec::new(),
            written: 0,
            reading_since: None,
            writing_since: None,
            closing: false,
            closed: false,
        })
    }

    /// Open a locally provisioned non-root PTY for an independently verified
    /// native claim. The program, peer pin and journal come from trusted
    /// deployment code. The frame can choose only its signed dimensions.
    /// A durable nonce claim precedes every spawn, and uncertainty never retries.
    pub(crate) fn open_claimed(
        open: &arcum_domain::terminal_wire::SignedOpen,
        pin: &crate::typed_read::ReadPin<'_>,
        journal: &std::path::Path,
        program: std::process::Command,
        stream: UnixStream,
        expected_uid: u32,
        expected_pid: std::num::NonZeroU32,
    ) -> io::Result<Self> {
        use crate::typed_read::{claim_nonce, root_dir, unix_now, verify_dispatch_pin};
        verify_peer(&stream, expected_uid, expected_pid)?;
        let (cols, rows) = open.dimensions()?;
        if pin.connection.allocation.is_some()
            || pin.authority.read_only
            || unsafe { libc::geteuid() } == 0
        {
            return Err(invalid());
        }
        let now = unix_now().map_err(|_| invalid())?;
        let lease = open.verify(pin.authority, &pin.dispatch_public_key, now)?;
        let signature: [u8; 64] = open
            .dispatch_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        verify_dispatch_pin(&open.dispatch, &lease, &signature, pin, &[]).map_err(|_| invalid())?;
        let directory = root_dir(journal, true).map_err(|_| invalid())?;
        claim_nonce(&directory, &open.dispatch).map_err(|_| invalid())?;
        let now = unix_now().map_err(|_| invalid())?;
        if now < pin.checked_at || now - pin.checked_at > 5 || now >= pin.dispatch_key_expires {
            return Err(invalid());
        }
        let pty = crate::native_pty::Pty::open(
            program,
            open.dispatch.lease.clone(),
            lease,
            pin.authority,
            now,
            cols,
            rows,
        )?;
        Self::new(
            TerminalSession::new(pty)?,
            stream,
            expected_uid,
            expected_pid,
        )
    }

    /// Nonblocking single step. The caller must supply freshly loaded trusted
    /// current authority on every step, including idle and blocked writes.
    /// false means local closure, never a signed completion or slot release.
    pub fn step(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        let r = self.step_inner(current, now);
        if r.is_err() || matches!(r, Ok(false)) {
            self.close();
        }
        r
    }

    /// Supervise one scheduled step using a trusted authority/clock loader.
    /// A failed lookup (including timeout or unavailable native store) closes
    /// the PTY and socket rather than retaining the previous authority.
    /// The loader must itself be bounded; lease expiry has its own watchdog.
    /// No automatic retry, admission or job completion is performed here.
    pub fn step_with_authority(
        &mut self,
        load: impl FnOnce() -> io::Result<(CurrentAuthority, u64)>,
    ) -> io::Result<bool> {
        if self.closed {
            return Ok(false);
        }
        match load() {
            Ok((current, now)) => self.step(&current, now),
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }

    fn step_inner(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<bool> {
        if [self.reading_since, self.writing_since]
            .into_iter()
            .flatten()
            .any(|at| at.elapsed() >= FRAME_TIMEOUT)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "terminal frame timeout",
            ));
        }
        if !self.closing {
            self.session.revalidate(current, now)?;
        }
        // At most one output frame buffered. Never send retained output after
        // authority loss; even backpressure must revalidate each call.
        if self.written < self.output.len() {
            match self
                .stream
                .as_mut()
                .ok_or_else(invalid)?
                .write(&self.output[self.written..])
            {
                Ok(0) => return Err(invalid()),
                Ok(n) => self.written += n,
                Err(e) if retryable(&e) => return Ok(true),
                Err(e) => return Err(e),
            }
            if self.written < self.output.len() {
                return Ok(true);
            }
            self.output.clear();
            self.written = 0;
            self.writing_since = None;
        }
        if self.closing {
            return Ok(false);
        }

        // Read only the current header or its bounded payload, so adjacent
        // frames are not accidentally merged. Codec performs exact nonce,
        // sequence and direction checks before any PTY action.
        // Drain one complete, already available frame under this fresh proof.
        // Do not force a second SSDB round trip just to read its payload.
        // A partial frame still retains its original timeout and is checked
        // again under fresh authority on the next scheduled step.
        loop {
            let wanted = if self.input.len() < HEADER {
                HEADER
            } else {
                let len = u32::from_be_bytes(self.input[29..33].try_into().unwrap()) as usize;
                if &self.input[..4] != b"ATV4" || len > MAX_INPUT {
                    return Err(invalid());
                }
                HEADER + len
            };
            if self.input.len() >= wanted {
                break;
            }
            let mut buf = [0u8; 8192];
            let take = (wanted - self.input.len()).min(buf.len());
            match self
                .stream
                .as_mut()
                .ok_or_else(invalid)?
                .read(&mut buf[..take])
            {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    if self.input.is_empty() {
                        self.reading_since = Some(Instant::now());
                    }
                    self.input.extend_from_slice(&buf[..n]);
                }
                Err(e) if retryable(&e) => break,
                Err(e) => return Err(e),
            }
            if self
                .reading_since
                .is_some_and(|at| at.elapsed() >= FRAME_TIMEOUT)
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "terminal frame timeout",
                ));
            }
        }
        if self.input.len() >= HEADER {
            let len = u32::from_be_bytes(self.input[29..33].try_into().unwrap()) as usize;
            if &self.input[..4] != b"ATV4" || len > MAX_INPUT {
                return Err(invalid());
            }
            if self.input.len() == HEADER + len {
                self.session.receive_packet(&self.input, current, now)?;
                self.input.clear();
                self.reading_since = None;
            }
        }
        if let Some(packet) = self.session.poll_packet(current, now)? {
            self.closing = packet.get(28) == Some(&5);
            self.output = packet;
            self.writing_since = Some(Instant::now());
            // Send immediately while the current proof is valid. If the
            // socket is backpressured, retain only this bounded frame and
            // revalidate before sending its remainder on another step.
            match self
                .stream
                .as_mut()
                .ok_or_else(invalid)?
                .write(&self.output)
            {
                Ok(0) => return Err(invalid()),
                Ok(n) => self.written = n,
                Err(e) if retryable(&e) => (),
                Err(e) => return Err(e),
            }
            if self.written == self.output.len() {
                self.output.clear();
                self.written = 0;
                self.writing_since = None;
                if self.closing {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.input.clear();
        self.output.clear();
        self.session.close();
        self.written = 0;
        self.reading_since = None;
        self.writing_since = None;
        if let Some(stream) = self.stream.take() {
            let _ = stream.shutdown(Shutdown::Both);
            // Drop the descriptor now, not when a retained driver is dropped.
        }
    }
}
impl Drop for TerminalStream {
    fn drop(&mut self) {
        self.close();
    }
}

/// Worker-side composition for a single terminal. Every step obtains
/// independently signed current authority from the provisioned proof source;
/// no browser input chooses the executable, device, journal or attestor.
/// The proof source must establish a fresh bounded channel for each fetch.
pub struct AttestedTerminal<'a, S> {
    driver: TerminalStream,
    open: arcum_domain::terminal_wire::SignedOpen,
    device: &'a crate::read_worker::Device<'a>,
    loader: crate::read_worker::AttestedAuthorityLoader<S>,
}
impl<'a, S: crate::read_worker::AuthorityProofSource> AttestedTerminal<'a, S> {
    pub fn accept(
        mut stream: UnixStream,
        device: &'a crate::read_worker::Device<'a>,
        mut loader: crate::read_worker::AttestedAuthorityLoader<S>,
        program: std::process::Command,
        expected_uid: u32,
        expected_pid: std::num::NonZeroU32,
    ) -> io::Result<Self> {
        verify_peer(&stream, expected_uid, expected_pid)?;
        stream.set_nonblocking(false)?;
        // A partial open cannot extend the deadline through byte trickling.
        struct Initial<'a> {
            stream: &'a mut UnixStream,
            deadline: Instant,
        }
        impl Read for Initial<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let remaining = self
                    .deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or(io::ErrorKind::TimedOut)?;
                self.stream.set_read_timeout(Some(remaining))?;
                let n = self.stream.read(buf)?;
                if Instant::now() >= self.deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Ok(n)
            }
        }
        let open = arcum_domain::terminal_wire::receive_open(&mut Initial {
            stream: &mut stream,
            deadline: Instant::now() + FRAME_TIMEOUT,
        })?;
        let local = Self::load(&open, device, &mut loader)?;
        let pin = Self::pin(device, &local);
        let driver = TerminalStream::open_claimed(
            &open,
            &pin,
            device.journal,
            program,
            stream,
            expected_uid,
            expected_pid,
        )?;
        Ok(Self {
            driver,
            open,
            device,
            loader,
        })
    }

    fn pin<'b>(
        device: &crate::read_worker::Device<'_>,
        local: &'b crate::read_worker::LocalAuthority,
    ) -> crate::typed_read::ReadPin<'b> {
        crate::typed_read::ReadPin {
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
        }
    }
    fn load(
        open: &arcum_domain::terminal_wire::SignedOpen,
        device: &crate::read_worker::Device<'_>,
        loader: &mut crate::read_worker::AttestedAuthorityLoader<S>,
    ) -> io::Result<crate::read_worker::LocalAuthority> {
        use crate::read_worker::AuthorityLoader;
        let b = &open.dispatch.lease.binding;
        if device.public_key != loader.device_key()
            || device.public_key == [0; 32]
            || b.ship != device.ship
            || b.resource != device.resource
            || b.connector != device.connector
            || b.connector_generation != device.generation
        {
            return Err(invalid());
        }
        let lease: [u8; 64] = open
            .lease_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        let signature: [u8; 64] = open
            .dispatch_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        let local = loader
            .load(&open.dispatch, &lease, &signature)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "terminal authority proof rejected",
                )
            })?;
        crate::typed_read::verify_dispatch_pin(
            &open.dispatch,
            &lease,
            &signature,
            &Self::pin(device, &local),
            &[],
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "terminal dispatch binding rejected",
            )
        })?;
        if local.connection.allocation.is_some() || local.authority.read_only {
            return Err(invalid());
        }
        Ok(local)
    }
    /// One bounded step. Failure closes the local PTY and channel; no
    /// authority cache, automatic retry or independently confirmed outcome.
    pub fn step(&mut self) -> io::Result<bool> {
        let open = &self.open;
        let device = self.device;
        let loader = &mut self.loader;
        self.driver.step_with_authority(|| {
            let local = Self::load(open, device, loader)?;
            Ok((
                local.authority,
                crate::typed_read::unix_now().map_err(|_| invalid())?,
            ))
        })
    }
    pub fn close(&mut self) {
        self.driver.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::{
        common_authority::{request_digest, Connection, ExecutionPolicy, Tool},
        execution_authority::{Actor, Binding, Capability, CurrentAuthority, Lease, Mode},
        inventory::{InventoryResource, ResourceType},
        read_wire::{self, SignedDispatch},
        terminal_wire::{self, Codec, Direction, Frame, SignedOpen},
        typed_read::{OperationKind, ReadDispatch, ReadRequest, ReadTool},
    };
    use ed25519_dalek::Signer;
    use std::{fs, num::NonZeroU32, os::unix::fs::DirBuilderExt, process::Command};
    use uuid::Uuid;

    #[test]
    #[ignore = "requires a non-root Linux PTY and disposable private journal"]
    fn claimed_terminal_open_runs_real_pty_once_and_refuses_wrong_peer() {
        let uid = unsafe { libc::geteuid() };
        assert_ne!(uid, 0);
        let pid = NonZeroU32::new(std::process::id()).unwrap();
        let wrong_pid = NonZeroU32::new(pid.get() + 1).unwrap();
        let journal = std::env::temp_dir().join(format!("arcum-terminal-open-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&journal).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(journal.clone());
        let id = Uuid::new_v4;
        let ship = id();
        let resource = InventoryResource {
            id: id(),
            ship_id: ship,
            revision: 1,
            name: "terminal lab".into(),
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
        };
        let tool = Tool {
            id: id(),
            resource_type: resource.resource_type.clone(),
            version: 1,
            adapter: id(),
            adapter_version: 1,
            capability: Capability::TerminalOpen,
            active: true,
        };
        let qualified = ReadTool {
            id: tool.id,
            resource_type: tool.resource_type.clone(),
            version: 1,
            adapter: tool.adapter,
            adapter_version: 1,
            kind: OperationKind::TerminalOpen,
            active: true,
        };
        let connection = Connection {
            id: id(),
            ship,
            resource: resource.id,
            connector: id(),
            generation: 1,
            host_identity: [3; 32],
            observed_host_identity: [3; 32],
            allocation: None,
            revision: 1,
            active: true,
        };
        let policy = ExecutionPolicy {
            ship,
            resource: resource.id,
            capability: Capability::TerminalOpen,
            revision: 1,
            policy_revision: 1,
            max_lease_seconds: 30,
            concurrency_limit: 1,
            maintenance_allowed: false,
            active: true,
        };
        let issuer = arcum_domain::generate_connector_key();
        let dispatcher = arcum_domain::generate_connector_key();
        let now = crate::typed_read::unix_now().unwrap();
        let grant = id();
        let job = id();
        let operation = ReadRequest::TerminalOpen { cols: 80, rows: 24 };
        let binding = Binding {
            ship,
            actor_kind: Actor::Member,
            actor: id(),
            membership_or_delegation: id(),
            authority_revision: 1,
            grant,
            grant_revision: 1,
            policy_revision: 1,
            resource: resource.id,
            resource_revision: 1,
            connector: connection.connector,
            connector_generation: 1,
            issuer: id(),
            issuer_generation: 1,
            tool: tool.id,
            tool_version: 1,
            adapter: tool.adapter,
            adapter_version: 1,
            capability: Capability::TerminalOpen,
            job,
            operation_digest: request_digest(
                &resource,
                &tool,
                &connection,
                &policy,
                grant,
                job,
                &operation.canonical_bytes().unwrap(),
            ),
        };
        let current = CurrentAuthority {
            binding: binding.clone(),
            issuer_public_key: issuer.verifying_key().to_bytes(),
            active: true,
            mode: Mode::Ready,
            read_only: false,
            maintenance_allowed: false,
            valid_until: now + 30,
            max_lease_seconds: 30,
        };
        let dispatch = ReadDispatch {
            lease: Lease {
                binding,
                nonce: id(),
                issued_at: now,
                expires_at: now + 25,
            },
            operation,
            request: id(),
            job_revision: 2,
            claimed_at: now,
        };
        let open = SignedOpen {
            lease_signature: issuer
                .sign(&dispatch.lease.signing_bytes())
                .to_bytes()
                .to_vec(),
            dispatch_signature: dispatcher
                .sign(&dispatch.signing_bytes().unwrap())
                .to_bytes()
                .to_vec(),
            dispatch,
        };
        let pin = crate::typed_read::ReadPin {
            authority: &current,
            resource: &resource,
            tool: &tool,
            qualified_tool: &qualified,
            connection: &connection,
            policy: &policy,
            dispatch_public_key: dispatcher.verifying_key().to_bytes(),
            dispatch_key_expires: now + 30,
            checked_at: now,
            local_ship: ship,
            local_resource: resource.id,
            local_connector: connection.connector,
            local_generation: 1,
            local_host_identity: connection.host_identity,
        };
        let mut wire = Vec::new();
        terminal_wire::send_open(&mut wire, &open).unwrap();
        assert_eq!(
            terminal_wire::receive_open(&mut wire.as_slice()).unwrap(),
            open
        );
        assert!(read_wire::send_dispatch(
            &mut Vec::new(),
            &SignedDispatch {
                dispatch: open.dispatch.clone(),
                lease_signature: open.lease_signature.clone(),
                dispatch_signature: open.dispatch_signature.clone(),
                payload: Vec::new(),
            }
        )
        .is_err());
        assert!(read_wire::Receipt::new(
            &open.dispatch,
            read_wire::ResultState::Succeeded,
            &[],
            now
        )
        .is_err());
        let mut altered = open.clone();
        altered.dispatch.operation = ReadRequest::TerminalOpen { cols: 81, rows: 24 };
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(TerminalStream::open_claimed(
            &altered,
            &pin,
            &journal,
            Command::new("/bin/cat"),
            a,
            uid,
            pid
        )
        .is_err());
        // Even a valid dispatcher signature cannot change the native digest.
        altered.dispatch_signature = dispatcher
            .sign(&altered.dispatch.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(TerminalStream::open_claimed(
            &altered,
            &pin,
            &journal,
            Command::new("/bin/cat"),
            a,
            uid,
            pid
        )
        .is_err());
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(TerminalStream::open_claimed(
            &open,
            &pin,
            &journal,
            Command::new("/bin/cat"),
            a,
            uid,
            wrong_pid
        )
        .is_err());
        assert_eq!(fs::read_dir(&journal).unwrap().count(), 0);

        // A separate signed proof source, with fresh proof on every step,
        // exercises the public worker composition and closes on authority outage.
        use crate::read_worker::{
            AttestedAuthorityLoader, AttestedLocalAuthority, AuthorityProofSource, Device,
            LocalAuthority, WorkerError,
        };
        struct Source<F>(F);
        impl<F: FnMut(&ReadDispatch) -> Result<AttestedLocalAuthority, WorkerError>>
            AuthorityProofSource for Source<F>
        {
            fn fetch_proof(
                &mut self,
                d: &ReadDispatch,
                _: &[u8; 64],
                _: &[u8; 64],
            ) -> Result<AttestedLocalAuthority, WorkerError> {
                (self.0)(d)
            }
        }
        let attestor = arcum_domain::generate_connector_key();
        let device_key = arcum_domain::generate_connector_key()
            .verifying_key()
            .to_bytes();
        let journal2 = journal.join("attested");
        fs::DirBuilder::new().mode(0o700).create(&journal2).unwrap();
        let device = Device {
            ship,
            resource: resource.id,
            connector: connection.connector,
            generation: 1,
            host_identity: connection.host_identity,
            public_key: device_key,
            journal: &journal2,
            file_root: None,
            write_root: None,
        };
        let available = std::cell::Cell::new(true);
        let calls = std::cell::Cell::new(0);
        let source = Source(|d: &ReadDispatch| {
            if !available.get() {
                return Err(WorkerError::Authority);
            }
            calls.set(calls.get() + 1);
            let checked_at = crate::typed_read::unix_now().unwrap();
            let mut proof = AttestedLocalAuthority {
                material: LocalAuthority {
                    authority: current.clone(),
                    resource: resource.clone(),
                    tool: tool.clone(),
                    qualified_tool: qualified.clone(),
                    connection: connection.clone(),
                    policy: policy.clone(),
                    dispatch_public_key: dispatcher.verifying_key().to_bytes(),
                    dispatch_key_expires: now + 30,
                    checked_at,
                },
                expires_at: (checked_at + 4).min(d.lease.expires_at),
                signature: [0; 64],
            };
            proof.signature = attestor.sign(&proof.signing_bytes(d)?).to_bytes();
            Ok(proof)
        });
        let loader =
            AttestedAuthorityLoader::new(source, attestor.verifying_key().to_bytes(), device_key)
                .unwrap();
        let (worker, mut peer) = UnixStream::pair().unwrap();
        terminal_wire::send_open(&mut peer, &open).unwrap();
        let mut attached =
            AttestedTerminal::accept(worker, &device, loader, Command::new("/bin/cat"), uid, pid)
                .unwrap();
        assert_eq!(calls.get(), 1);
        assert!(attached.step().unwrap());
        assert_eq!(calls.get(), 2);
        available.set(false);
        assert!(attached.step().is_err());
        assert!(!attached.step().unwrap());
        assert_eq!(fs::read_dir(&journal2).unwrap().count(), 1);
        fs::remove_dir_all(&journal2).unwrap();

        let (a, mut b) = UnixStream::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        let mut driver = TerminalStream::open_claimed(
            &open,
            &pin,
            &journal,
            Command::new("/bin/cat"),
            a,
            uid,
            pid,
        )
        .unwrap();
        assert_eq!(fs::read_dir(&journal).unwrap().count(), 1);
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(TerminalStream::open_claimed(
            &open,
            &pin,
            &journal,
            Command::new("/bin/cat"),
            a,
            uid,
            pid
        )
        .is_err());
        let mut tx = Codec::new(
            Direction::ToConnector,
            *open.dispatch.lease.nonce.as_bytes(),
        )
        .unwrap();
        tx.write(&mut b, &Frame::Input(b"claimed-terminal-lab\n".to_vec()))
            .unwrap();
        let start = Instant::now();
        let mut output = Vec::new();
        while !output.windows(20).any(|w| w == b"claimed-terminal-lab") {
            assert!(start.elapsed() < Duration::from_secs(3));
            assert!(driver
                .step_with_authority(|| Ok((
                    current.clone(),
                    crate::typed_read::unix_now().unwrap()
                )))
                .unwrap());
            let mut buf = [0; 4096];
            match b.read(&mut buf) {
                Ok(n) => output.extend_from_slice(&buf[..n]),
                Err(e) if retryable(&e) => (),
                Err(e) => panic!("{e}"),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut locked = current.clone();
        locked.mode = Mode::Locked;
        assert!(driver
            .step(&locked, crate::typed_read::unix_now().unwrap())
            .is_err());
        assert!(!driver.step(&current, now).unwrap());
        // Durable claim remains after revocation and local closure.
        assert_eq!(fs::read_dir(&journal).unwrap().count(), 1);
        println!("PASS signed terminal open, exact operation pin, peer PID, durable replay refusal, PTY and lock revocation");
    }
}
