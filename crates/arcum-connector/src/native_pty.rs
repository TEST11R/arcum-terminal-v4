//! Linux PTY primitive for a future qualified TerminalOpen adapter.
//! Not a network service. A caller must supply current authority on every I/O;
//! no browser-selected executable, arguments, environment, or OS identity.
use arcum_domain::execution_authority::{verify_exact_lease, Capability, CurrentAuthority, Lease};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "terminal authority invalid",
    )
}
fn check(lease: &Lease, sig: &[u8; 64], current: &CurrentAuthority, now: u64) -> io::Result<()> {
    if lease.binding.capability != Capability::TerminalOpen || current.read_only {
        return Err(denied());
    }
    verify_exact_lease(lease, sig, current, now).map_err(|_| denied())
}
pub struct Pty {
    master: Arc<Mutex<Option<File>>>,
    stop: Option<mpsc::Sender<()>>,
    watchdog: Option<JoinHandle<()>>,
    lease: Lease,
    signature: [u8; 64],
    deadline: Instant,
    closed: bool,
}
impl Pty {
    /// Only the qualified connector runtime may construct a trusted program.
    /// Admission and durable nonce claim must already have committed.
    pub(crate) fn open(
        mut program: Command,
        lease: Lease,
        signature: [u8; 64],
        current: &CurrentAuthority,
        now: u64,
        cols: u16,
        rows: u16,
    ) -> io::Result<Self> {
        check(&lease, &signature, current, now)?;
        if cols == 0 || rows == 0 || cols > 500 || rows > 200 || unsafe { libc::geteuid() } == 0 {
            return Err(denied());
        }
        let ttl = lease.expires_at.checked_sub(now).ok_or_else(denied)?;
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(ttl))
            .ok_or_else(denied)?;
        let mut master = -1;
        let mut slave = -1;
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                < 0
        {
            return Err(io::Error::last_os_error());
        }
        program
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // Start a new session and acquire its controlling terminal.
        unsafe {
            program.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // Start the watchdog before spawning a program; inability to
        // allocate the watchdog must not leave an unmonitored child.
        let master = Arc::new(Mutex::new(Some(master)));
        let worker_master = Arc::clone(&master);
        let (child_tx, child_rx) = mpsc::sync_channel::<Child>(0);
        let (stop, cancel) = mpsc::channel();
        let watchdog = std::thread::Builder::new()
            .name("arcum-pty-lease".into())
            .spawn(move || {
                if let Ok(mut child) = child_rx.recv() {
                    let _ = cancel.recv_timeout(deadline.saturating_duration_since(Instant::now()));
                    // Release the master even if the owner retains an idle Pty.
                    release_master(&worker_master);
                    terminate(&mut child);
                }
            })?;
        let child = match program.spawn() {
            Ok(child) => child,
            Err(e) => {
                drop(child_tx);
                let _ = watchdog.join();
                return Err(e);
            }
        };
        if let Err(mut e) = child_tx.send(child) {
            terminate(&mut e.0);
            let _ = watchdog.join();
            return Err(denied());
        }
        if Instant::now() >= deadline {
            let _ = stop.send(());
            let _ = watchdog.join();
            return Err(denied());
        }
        Ok(Self {
            master,
            stop: Some(stop),
            watchdog: Some(watchdog),
            lease,
            signature,
            deadline,
            closed: false,
        })
    }
    pub(crate) fn lease_nonce(&self) -> [u8; 16] {
        *self.lease.nonce.as_bytes()
    }
    fn authorize(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<()> {
        if self.closed
            || self
                .watchdog
                .as_ref()
                .is_none_or(|worker| worker.is_finished())
            || Instant::now() >= self.deadline
            || check(&self.lease, &self.signature, current, now).is_err()
        {
            self.close();
            return Err(denied());
        }
        Ok(())
    }
    /// A trusted adapter can check freshly loaded authority during idle polls.
    /// This never refreshes, extends or replaces the original lease.
    pub fn revalidate(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<()> {
        self.authorize(current, now)
    }
    fn with_master<T>(&self, f: impl FnOnce(&mut File) -> io::Result<T>) -> io::Result<T> {
        let mut guard = self.master.lock().map_err(|_| denied())?;
        if Instant::now() >= self.deadline {
            return Err(denied());
        }
        f(guard.as_mut().ok_or_else(denied)?)
    }
    fn finish_io<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if let Err(ref e) = result {
            if !matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                self.close();
            }
        }
        result
    }
    pub fn read(
        &mut self,
        current: &CurrentAuthority,
        now: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        self.authorize(current, now)?;
        if buffer.is_empty() || buffer.len() > 32768 {
            return Err(denied());
        }
        match self.with_master(|master| master.read(buffer)) {
            Ok(0) => {
                self.close();
                Ok(0)
            }
            Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                self.close();
                Ok(0)
            }
            other => self.finish_io(other),
        }
    }
    pub fn write(
        &mut self,
        current: &CurrentAuthority,
        now: u64,
        bytes: &[u8],
    ) -> io::Result<usize> {
        self.authorize(current, now)?;
        if bytes.is_empty() || bytes.len() > 8192 {
            return Err(denied());
        }
        let result = self.with_master(|master| master.write(bytes));
        self.finish_io(result)
    }
    pub fn resize(
        &mut self,
        current: &CurrentAuthority,
        now: u64,
        cols: u16,
        rows: u16,
    ) -> io::Result<()> {
        self.authorize(current, now)?;
        if cols == 0 || rows == 0 || cols > 500 || rows > 200 {
            return Err(denied());
        }
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let result = self.with_master(|master| {
            if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
        self.finish_io(result)
    }
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        // Release the master immediately, even if the session object is retained.
        release_master(&self.master);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(watchdog) = self.watchdog.take() {
            let _ = watchdog.join();
        }
    }
}
fn release_master(master: &Mutex<Option<File>>) {
    // Poisoning must not retain an open descriptor.
    let mut guard = master
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    drop(guard.take());
}
// Do not reap the leader before signalling its group: the unreaped PID
// prevents reuse. This is not proof of closure for escaped process groups.
fn terminate(child: &mut Child) {
    let pid = child.id() as i32;
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}
impl Drop for Pty {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::execution_authority::{Actor, Binding, Mode};
    use ed25519_dalek::{Signer, SigningKey};
    use uuid::Uuid;
    #[test]
    #[ignore = "requires a non-root Linux PTY environment"]
    fn actual_pty_io_resize_and_revocation() {
        // The test runs under the unprivileged connector account, not root.
        assert_ne!(
            unsafe { libc::geteuid() },
            0,
            "run test as unprivileged user"
        );
        let k = SigningKey::from_bytes(&[9; 32]);
        let id = Uuid::new_v4;
        let b = Binding {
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
            capability: Capability::TerminalOpen,
            operation_digest: [3; 32],
            job: id(),
        };
        let n = 100;
        let l = Lease {
            binding: b.clone(),
            nonce: id(),
            issued_at: n,
            expires_at: n + 10,
        };
        let mut c = CurrentAuthority {
            binding: b,
            issuer_public_key: k.verifying_key().to_bytes(),
            active: true,
            mode: Mode::Ready,
            read_only: false,
            maintenance_allowed: false,
            valid_until: n + 10,
            max_lease_seconds: 10,
        };
        let sig = k.sign(&l.signing_bytes()).to_bytes();
        let mut p = Pty::open(Command::new("/bin/cat"), l, sig, &c, n, 80, 24).unwrap();
        p.resize(&c, n, 123, 45).unwrap();
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe {
                libc::ioctl(
                    p.master.lock().unwrap().as_ref().unwrap().as_raw_fd(),
                    libc::TIOCGWINSZ,
                    &mut size,
                )
            },
            0
        );
        assert_eq!((size.ws_col, size.ws_row), (123, 45));
        p.write(&c, n, b"arcum-pty-fixture\n").unwrap();
        let start = Instant::now();
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        while !bytes.windows(17).any(|w| w == b"arcum-pty-fixture") {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "PTY output timeout"
            );
            match p.read(&c, n, &mut buf) {
                Ok(k) => bytes.extend_from_slice(&buf[..k]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("{e}"),
            }
        }
        c.active = false;
        assert!(p.revalidate(&c, n).is_err());
        assert!(p.write(&c, n, b"blocked").is_err());
        assert!(p.closed);
        assert!(p.watchdog.is_none());
        assert!(p.master.lock().unwrap().is_none());
        p.close();
        assert!(p.read(&c, n, &mut buf).is_err());

        // Connector adapter: ordered frames, actual non-root PTY output,
        // bounded resize and current-authority rejection on idle poll.
        use crate::terminal_session::TerminalSession;
        use arcum_domain::terminal_wire::{Codec, Direction, Frame};
        c.active = true;
        let session_lease = Lease {
            binding: c.binding.clone(),
            nonce: id(),
            issued_at: n,
            expires_at: n + 10,
        };
        let nonce = *session_lease.nonce.as_bytes();
        let signature = k.sign(&session_lease.signing_bytes()).to_bytes();
        let mut session = TerminalSession::new(
            Pty::open(
                Command::new("/bin/cat"),
                session_lease,
                signature,
                &c,
                n,
                80,
                24,
            )
            .unwrap(),
        )
        .unwrap();
        let mut tx = Codec::new(Direction::ToConnector, nonce).unwrap();
        let mut rx = Codec::new(Direction::ToBridge, nonce).unwrap();
        let mut packet = Vec::new();
        tx.write(
            &mut packet,
            &Frame::Resize {
                cols: 100,
                rows: 30,
            },
        )
        .unwrap();
        session.receive_packet(&packet, &c, n).unwrap();
        packet.clear();
        tx.write(&mut packet, &Frame::Input(b"framed-fixture\n".to_vec()))
            .unwrap();
        session.receive_packet(&packet, &c, n).unwrap();
        let started = Instant::now();
        let mut output = Vec::new();
        while !output.windows(14).any(|w| w == b"framed-fixture") {
            assert!(started.elapsed() < Duration::from_secs(3));
            if let Some(bytes) = session.poll_packet(&c, n).unwrap() {
                if let Frame::Output(chunk) = rx.read(&mut bytes.as_slice()).unwrap() {
                    output.extend(chunk);
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        c.active = false;
        assert!(session.poll_packet(&c, n).is_err());
        assert!(session.receive_packet(&packet, &c, n).is_err());
        c.active = true;
        // An explicit close discards pending work, terminates the PTY and
        // emits exactly one local close notice (not independent job evidence).
        let close_lease = Lease {
            binding: c.binding.clone(),
            nonce: id(),
            issued_at: n,
            expires_at: n + 10,
        };
        let nonce = *close_lease.nonce.as_bytes();
        let sig = k.sign(&close_lease.signing_bytes()).to_bytes();
        let mut closing = TerminalSession::new(
            Pty::open(Command::new("/bin/cat"), close_lease, sig, &c, n, 80, 24).unwrap(),
        )
        .unwrap();
        let mut tx = Codec::new(Direction::ToConnector, nonce).unwrap();
        let mut rx = Codec::new(Direction::ToBridge, nonce).unwrap();
        let mut packet = Vec::new();
        tx.write(&mut packet, &Frame::Close).unwrap();
        closing.receive_packet(&packet, &c, n).unwrap();
        let notice = closing.poll_packet(&c, n).unwrap().unwrap();
        assert_eq!(rx.read(&mut notice.as_slice()).unwrap(), Frame::Closed);
        assert!(closing.poll_packet(&c, n).is_err());
        assert!(closing.receive_packet(&packet, &c, n).is_err());

        // A new PTY must close on the first duplicated packet, not execute it.
        let replay_lease = Lease {
            binding: c.binding.clone(),
            nonce: id(),
            issued_at: n,
            expires_at: n + 10,
        };
        let nonce = *replay_lease.nonce.as_bytes();
        let sig = k.sign(&replay_lease.signing_bytes()).to_bytes();
        let mut replay = TerminalSession::new(
            Pty::open(Command::new("/bin/cat"), replay_lease, sig, &c, n, 80, 24).unwrap(),
        )
        .unwrap();
        let mut tx = Codec::new(Direction::ToConnector, nonce).unwrap();
        let mut packet = Vec::new();
        tx.write(&mut packet, &Frame::Input(b"once\n".to_vec()))
            .unwrap();
        replay.receive_packet(&packet, &c, n).unwrap();
        assert!(replay.receive_packet(&packet, &c, n).is_err());
        assert!(replay.poll_packet(&c, n).is_err());

        // Nonblocking Unix stream: fragmented ATV4 header and payload,
        // actual PTY bytes, peer Close, and loss of authority on idle step.
        use crate::terminal_stream::TerminalStream;
        use std::os::unix::net::UnixStream;
        let lease = Lease {
            binding: c.binding.clone(),
            nonce: id(),
            issued_at: n,
            expires_at: n + 10,
        };
        let nonce = *lease.nonce.as_bytes();
        let sig = k.sign(&lease.signing_bytes()).to_bytes();
        let local = TerminalSession::new(
            Pty::open(Command::new("/bin/cat"), lease, sig, &c, n, 80, 24).unwrap(),
        )
        .unwrap();
        let (a, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut driver = TerminalStream::new(
            local,
            a,
            unsafe { libc::geteuid() },
            std::num::NonZeroU32::new(std::process::id()).unwrap(),
        )
        .unwrap();
        let mut tx = Codec::new(Direction::ToConnector, nonce).unwrap();
        let mut packet = Vec::new();
        tx.write(&mut packet, &Frame::Input(b"stream-fixture\n".to_vec()))
            .unwrap();
        peer.write_all(&packet[..7]).unwrap();
        assert!(driver.step(&c, n).unwrap());
        peer.write_all(&packet[7..]).unwrap();
        let started = Instant::now();
        let mut out = Vec::new();
        let mut tmp = [0; 4096];
        while !out.windows(14).any(|w| w == b"stream-fixture") {
            assert!(started.elapsed() < Duration::from_secs(3));
            assert!(driver.step(&c, n).unwrap());
            match peer.read(&mut tmp) {
                Ok(i) => out.extend_from_slice(&tmp[..i]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => panic!("{e}"),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        c.active = false;
        assert!(driver.step(&c, n).is_err());
        assert!(!driver.step(&c, n).unwrap());
        c.active = true;

        // A failed fresh authority lookup must close the real channel; it
        // must never fall back to a previous successful authority snapshot.
        let lease = Lease {
            binding: c.binding.clone(),
            nonce: id(),
            issued_at: n,
            expires_at: n + 10,
        };
        let sig = k.sign(&lease.signing_bytes()).to_bytes();
        let local = TerminalSession::new(
            Pty::open(Command::new("/bin/cat"), lease, sig, &c, n, 80, 24).unwrap(),
        )
        .unwrap();
        let (a, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut supervised = TerminalStream::new(
            local,
            a,
            unsafe { libc::geteuid() },
            std::num::NonZeroU32::new(std::process::id()).unwrap(),
        )
        .unwrap();
        assert!(supervised
            .step_with_authority(|| Ok((c.clone(), n)))
            .unwrap());
        let err = supervised
            .step_with_authority(|| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fixture authority unavailable",
                ))
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(peer.read(&mut tmp).unwrap(), 0);
        assert!(!supervised
            .step_with_authority(|| panic!("closed session queried authority"))
            .unwrap());
        supervised.close();

        // Idle expiry must kill a real child without an I/O or close call.
        c.active = true;
        c.valid_until = n + 1;
        let idle = Lease {
            binding: c.binding.clone(),
            nonce: id(),
            issued_at: n,
            expires_at: n + 1,
        };
        let sig = k.sign(&idle.signing_bytes()).to_bytes();
        let mut idle = Pty::open(Command::new("/bin/cat"), idle, sig, &c, n, 80, 24).unwrap();
        let start = Instant::now();
        while !idle.watchdog.as_ref().unwrap().is_finished() {
            assert!(
                start.elapsed() < Duration::from_secs(4),
                "idle child not reaped"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // No browser I/O or explicit close was required to drop the descriptor.
        assert!(idle.master.lock().unwrap().is_none());
        assert!(idle.write(&c, n, b"expired").is_err());
        assert!(idle.closed);
        assert!(idle.master.lock().unwrap().is_none());
    }
}
