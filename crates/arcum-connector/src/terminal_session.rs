//! Connector-side session adapter for an already admitted, exact-lease PTY.
//! The owner must supply fresh trusted authority at every receive/poll and a
//! qualified, bounded confidential transport. No executable selection here.
use crate::native_pty::Pty;
use arcum_domain::{
    execution_authority::CurrentAuthority,
    terminal_wire::{Codec, Direction, Frame, HEADER, MAX_INPUT, MAX_OUTPUT},
};
use std::{collections::VecDeque, io};

const MAX_PENDING: usize = 65536;
const MAX_EVENTS: usize = 128;
fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "terminal session refused")
}
fn temporary(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

pub struct TerminalSession {
    pty: Pty,
    rx: Codec,
    tx: Codec,
    events: VecDeque<Frame>,
    pending: usize,
    closed: bool,
    close_notice: bool,
}
impl TerminalSession {
    pub(crate) fn new(pty: Pty) -> io::Result<Self> {
        let nonce = pty.lease_nonce();
        Ok(Self {
            pty,
            rx: Codec::new(Direction::ToConnector, nonce)?,
            tx: Codec::new(Direction::ToBridge, nonce)?,
            events: VecDeque::new(),
            pending: 0,
            closed: false,
            close_notice: false,
        })
    }

    /// Exactly one complete wire frame from an authenticated transport.
    /// The caller supplies freshly loaded trusted authority after reception.
    pub fn receive_packet(
        &mut self,
        packet: &[u8],
        current: &CurrentAuthority,
        now: u64,
    ) -> io::Result<()> {
        if self.closed {
            return Err(refused());
        }
        let result = (|| {
            if packet.len() > HEADER + MAX_INPUT {
                return Err(refused());
            }
            let mut source = packet;
            let frame = self.rx.read(&mut source)?;
            if !source.is_empty() {
                return Err(refused());
            }
            self.accept(frame, current, now)
        })();
        if result.is_err() {
            self.close();
        }
        result
    }

    /// Encode at most one bounded output frame; no local EOF is proof of
    /// independent job closure. Transport failure must drop this session.
    pub fn poll_packet(
        &mut self,
        current: &CurrentAuthority,
        now: u64,
    ) -> io::Result<Option<Vec<u8>>> {
        let result = (|| {
            // A valid explicit peer close may produce one local notice only.
            // This is not signed closure evidence and cannot release a job.
            let frame = if std::mem::take(&mut self.close_notice) {
                Some(Frame::Closed)
            } else {
                self.poll(current, now)?
            };
            let Some(frame) = frame else {
                return Ok(None);
            };
            let mut packet = Vec::new();
            self.tx.write(&mut packet, &frame)?;
            Ok(Some(packet))
        })();
        if result.is_err() {
            self.close();
        }
        result
    }
    /// Check freshly loaded authority even when a transport is backpressured.
    pub(crate) fn revalidate(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<()> {
        if self.closed {
            return Err(refused());
        }
        let result = self.pty.revalidate(current, now);
        if result.is_err() {
            self.close();
        }
        result
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.close_notice = false;
        self.events.clear();
        self.pending = 0;
        self.pty.close();
    }
    /// Accept a single validated in-order client frame. Close discards all
    /// pending work; an invalid frame or queue overflow closes the session.
    fn accept(&mut self, frame: Frame, current: &CurrentAuthority, now: u64) -> io::Result<()> {
        if self.closed {
            return Err(refused());
        }
        if matches!(frame, Frame::Close) {
            self.close();
            self.close_notice = true;
            return Ok(());
        }
        let result = self.enqueue(frame, current, now);
        if result.is_err() {
            self.close();
        }
        result
    }
    fn enqueue(&mut self, frame: Frame, current: &CurrentAuthority, now: u64) -> io::Result<()> {
        self.pty.revalidate(current, now)?;
        frame.validate(Direction::ToConnector)?;
        let bytes = match &frame {
            Frame::Input(v) => v.len(),
            _ => 0,
        };
        if self.events.len() >= MAX_EVENTS || self.pending + bytes > MAX_PENDING {
            return Err(refused());
        }
        self.pending += bytes;
        self.events.push_back(frame);
        self.drain(current, now)
    }
    fn drain(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<()> {
        // Bound work per poll; preserve resize order across short writes.
        for _ in 0..MAX_EVENTS {
            let Some(event) = self.events.front_mut() else {
                break;
            };
            match event {
                Frame::Input(bytes) => match self.pty.write(current, now, bytes) {
                    Ok(0) => return Err(refused()),
                    Ok(n) => {
                        self.pending -= n;
                        if n == bytes.len() {
                            self.events.pop_front();
                        } else {
                            bytes.drain(..n);
                        }
                    }
                    Err(e) if temporary(&e) => break,
                    Err(e) => return Err(e),
                },
                Frame::Resize { cols, rows } => match self.pty.resize(current, now, *cols, *rows) {
                    Ok(()) => {
                        self.events.pop_front();
                    }
                    Err(e) if temporary(&e) => break,
                    Err(e) => return Err(e),
                },
                _ => return Err(refused()),
            }
        }
        Ok(())
    }
    /// Return at most one output frame. A transport must not accumulate
    /// unbounded output or keep polling a closed session.
    fn poll(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<Option<Frame>> {
        if self.closed {
            return Err(refused());
        }
        let result = self.poll_inner(current, now);
        if result.is_err() {
            self.close();
        }
        result
    }
    fn poll_inner(&mut self, current: &CurrentAuthority, now: u64) -> io::Result<Option<Frame>> {
        self.pty.revalidate(current, now)?;
        self.drain(current, now)?;
        let mut bytes = vec![0; MAX_OUTPUT];
        match self.pty.read(current, now, &mut bytes) {
            Ok(0) => {
                self.close();
                Ok(Some(Frame::Closed))
            }
            Ok(n) => {
                bytes.truncate(n);
                Ok(Some(Frame::Output(bytes)))
            }
            Err(e) if temporary(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
impl Drop for TerminalSession {
    fn drop(&mut self) {
        self.close();
    }
}
