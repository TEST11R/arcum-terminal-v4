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
    ) -> io::Result<Self> {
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
            || cred.pid <= 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "terminal peer refused",
            ));
        }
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
        let wanted = if self.input.len() < HEADER {
            HEADER
        } else {
            let len = u32::from_be_bytes(self.input[29..33].try_into().unwrap()) as usize;
            if &self.input[..4] != b"ATV4" || len > MAX_INPUT {
                return Err(invalid());
            }
            HEADER + len
        };
        if self.input.len() < wanted {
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
                Err(e) if retryable(&e) => (),
                Err(e) => return Err(e),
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
