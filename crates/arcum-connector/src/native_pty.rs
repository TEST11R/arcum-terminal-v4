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
    master: File,
    child: Child,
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
        let child = program.spawn()?;
        Ok(Self {
            master,
            child,
            lease,
            signature,
            deadline: Instant::now() + Duration::from_secs(ttl),
            closed: false,
        })
    }
    fn authorize(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<()> {
        if self.closed
            || Instant::now() >= self.deadline
            || check(&self.lease, &self.signature, current, now).is_err()
        {
            self.close();
            return Err(denied());
        }
        Ok(())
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
        match self.master.read(buffer) {
            Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                self.close();
                Ok(0)
            }
            other => other,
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
        self.master.write(bytes)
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
        if unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        // Terminate the process group, then reap the direct child. Qualified
        // production adapters also need independent containment/closure proof.
        let pid = self.child.id() as i32;
        if self.child.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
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
            unsafe { libc::ioctl(p.master.as_raw_fd(), libc::TIOCGWINSZ, &mut size) },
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
        assert!(p.write(&c, n, b"blocked").is_err());
        assert!(p.closed);
        assert!(p.child.try_wait().unwrap().is_some());
    }
}
