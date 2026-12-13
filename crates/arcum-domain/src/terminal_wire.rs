//! Bounded, ordered terminal frames for an already authenticated lease channel.
//! A nonce identifies the admitted session; it is not a credential. This codec
//! neither authenticates a peer nor admits a lease. Discard a poisoned channel.
use std::io::{self, Read, Write};

pub const MAX_INPUT: usize = 8192;
pub const MAX_OUTPUT: usize = 32768;
const MAGIC: &[u8; 4] = b"ATV4";
pub const HEADER: usize = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ToConnector,
    ToBridge,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Input(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
    Output(Vec<u8>),
    Closed,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid terminal frame")
}
fn valid_shape(direction: Direction, kind: u8, len: usize) -> bool {
    match (direction, kind) {
        (Direction::ToConnector, 1) => (1..=MAX_INPUT).contains(&len),
        (Direction::ToConnector, 2) => len == 4,
        (Direction::ToConnector, 3) => len == 0,
        (Direction::ToBridge, 4) => (1..=MAX_OUTPUT).contains(&len),
        (Direction::ToBridge, 5) => len == 0,
        _ => false,
    }
}
impl Frame {
    pub fn validate(&self, direction: Direction) -> io::Result<()> {
        let (kind, len) = match self {
            Self::Input(v) => (1, v.len()),
            Self::Resize { cols, rows } => {
                if !(1..=500).contains(cols) || !(1..=200).contains(rows) {
                    return Err(invalid());
                }
                (2, 4)
            }
            Self::Close => (3, 0),
            Self::Output(v) => (4, v.len()),
            Self::Closed => (5, 0),
        };
        if valid_shape(direction, kind, len) {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

/// One ordered direction, one use (reader OR writer). Any malformed frame,
/// partial write or EOF permanently poisons it; never replay after uncertainty.
/// The caller supplies a bounded confidential stream and its I/O deadlines.
pub struct Codec {
    direction: Direction,
    nonce: [u8; 16],
    next: u64,
    ended: bool,
    writing: Option<bool>,
}
impl Codec {
    pub fn new(direction: Direction, nonce: [u8; 16]) -> io::Result<Self> {
        if nonce == [0; 16] {
            return Err(invalid());
        }
        Ok(Self {
            direction,
            nonce,
            next: 0,
            ended: false,
            writing: None,
        })
    }
    fn begin(&mut self, writing: bool) -> io::Result<u64> {
        if self.ended || self.writing.is_some_and(|v| v != writing) {
            self.ended = true;
            return Err(invalid());
        }
        self.writing = Some(writing);
        self.ended = true; // Fail closed even if a stream panics mid-frame.
        let seq = self.next;
        self.next = self.next.checked_add(1).ok_or_else(invalid)?;
        Ok(seq)
    }
    pub fn ended(&self) -> bool {
        self.ended
    }
    pub fn write(&mut self, stream: &mut impl Write, frame: &Frame) -> io::Result<()> {
        let seq = self.begin(true)?;
        frame.validate(self.direction)?;
        let dimensions;
        let (kind, bytes): (u8, &[u8]) = match frame {
            Frame::Input(v) => (1, v),
            Frame::Resize { cols, rows } => {
                dimensions = [cols.to_be_bytes(), rows.to_be_bytes()].concat();
                (2, &dimensions)
            }
            Frame::Close => (3, &[]),
            Frame::Output(v) => (4, v),
            Frame::Closed => (5, &[]),
        };
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(MAGIC);
        header[4..20].copy_from_slice(&self.nonce);
        header[20..28].copy_from_slice(&seq.to_be_bytes());
        header[28] = kind;
        header[29..].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        stream.write_all(&header)?;
        stream.write_all(bytes)?;
        stream.flush()?;
        self.ended = matches!(frame, Frame::Close | Frame::Closed);
        Ok(())
    }
    /// Read a single bounded response from a non-consuming snapshot of
    /// additional bytes. Only whole output frames may join the response.
    /// The real stream remains authoritative for nonce, sequence and payload.
    pub fn append_ready_output(
        &mut self,
        stream: &mut impl Read,
        mut snapshot: &[u8],
        output: &mut Vec<u8>,
    ) -> io::Result<()> {
        if self.direction != Direction::ToBridge
            || self.writing != Some(false)
            || self.ended
            || output.is_empty()
            || output.len() > MAX_OUTPUT
        {
            return Err(invalid());
        }
        for _ in 1..16 {
            if snapshot.len() < HEADER || snapshot[28] != 4 {
                break;
            }
            let len = u32::from_be_bytes(snapshot[29..HEADER].try_into().unwrap()) as usize;
            if len == 0 || len > MAX_OUTPUT - output.len() || snapshot.len() < HEADER + len {
                break;
            }
            match self.read(stream)? {
                Frame::Output(bytes) if bytes.len() == len => output.extend_from_slice(&bytes),
                _ => {
                    self.ended = true;
                    return Err(invalid());
                }
            }
            snapshot = &snapshot[HEADER + len..];
        }
        Ok(())
    }

    pub fn read(&mut self, stream: &mut impl Read) -> io::Result<Frame> {
        let seq = self.begin(false)?;
        let mut h = [0; HEADER];
        stream.read_exact(&mut h)?;
        let kind = h[28];
        let len = u32::from_be_bytes(h[29..].try_into().unwrap()) as usize;
        if &h[..4] != MAGIC
            || h[4..20] != self.nonce
            || h[20..28] != seq.to_be_bytes()
            || !valid_shape(self.direction, kind, len)
        {
            return Err(invalid());
        }
        // Validate lengths before allocating or reading payload.
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes)?;
        let frame = match kind {
            1 => Frame::Input(bytes),
            2 => Frame::Resize {
                cols: u16::from_be_bytes([bytes[0], bytes[1]]),
                rows: u16::from_be_bytes([bytes[2], bytes[3]]),
            },
            3 => Frame::Close,
            4 => Frame::Output(bytes),
            5 => Frame::Closed,
            _ => return Err(invalid()),
        };
        frame.validate(self.direction)?;
        self.ended = matches!(frame, Frame::Close | Frame::Closed);
        Ok(frame)
    }
}

/// Dedicated initial frame for a claimed TerminalOpen operation. It is not a
/// one-shot ARV4 request or receipt. The authenticated carrier must bound I/O;
/// any malformed or uncertain open permanently closes that carrier.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOpen {
    pub dispatch: crate::typed_read::ReadDispatch,
    pub lease_signature: Vec<u8>,
    pub dispatch_signature: Vec<u8>,
}
const OPEN_MAGIC: &[u8; 4] = b"ATO4";
const MAX_OPEN: usize = 16_384;

impl SignedOpen {
    pub fn dimensions(&self) -> io::Result<(u16, u16)> {
        let crate::typed_read::ReadRequest::TerminalOpen { cols, rows } = self.dispatch.operation
        else {
            return Err(invalid());
        };
        self.dispatch.signing_bytes().map_err(|_| invalid())?;
        if self.lease_signature.len() != 64 || self.dispatch_signature.len() != 64 {
            return Err(invalid());
        }
        Ok((cols, rows))
    }
    /// The current authority MUST come from the independently checked native
    /// claim for this exact dispatch, not from this frame or its sender.
    pub fn verify(
        &self,
        current: &crate::execution_authority::CurrentAuthority,
        dispatcher: &[u8; 32],
        now: u64,
    ) -> io::Result<[u8; 64]> {
        self.dimensions()?;
        if current.read_only
            || self.dispatch.claimed_at > now
            || dispatcher == &[0; 32]
            || dispatcher == &current.issuer_public_key
        {
            return Err(invalid());
        }
        let lease: [u8; 64] = self
            .lease_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        let signature: [u8; 64] = self
            .dispatch_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        crate::execution_authority::verify_exact_lease(&self.dispatch.lease, &lease, current, now)
            .map_err(|_| invalid())?;
        crate::verify_execution_outcome(
            dispatcher,
            &self.dispatch.signing_bytes().map_err(|_| invalid())?,
            &signature,
        )
        .map_err(|_| invalid())?;
        Ok(lease)
    }
}
pub fn send_open(stream: &mut impl Write, open: &SignedOpen) -> io::Result<()> {
    open.dimensions()?;
    let bytes = serde_json::to_vec(open).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > MAX_OPEN {
        return Err(invalid());
    }
    stream.write_all(OPEN_MAGIC)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}
pub fn receive_open(stream: &mut impl Read) -> io::Result<SignedOpen> {
    let mut header = [0; 8];
    stream.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header[4..].try_into().map_err(|_| invalid())?) as usize;
    if &header[..4] != OPEN_MAGIC || size == 0 || size > MAX_OPEN {
        return Err(invalid());
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    let open: SignedOpen = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    open.dimensions()?;
    Ok(open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    const NONCE: [u8; 16] = [7; 16];

    #[test]
    fn ready_output_keeps_partial_close_and_oversized_frames_queued() {
        let codec = || Codec::new(Direction::ToBridge, [1; 16]).unwrap();
        let mut tx = codec();
        let mut wire = Vec::new();
        for bytes in [vec![1], vec![2], vec![3], vec![4; MAX_OUTPUT]] {
            tx.write(&mut wire, &Frame::Output(bytes)).unwrap();
        }
        tx.write(&mut wire, &Frame::Closed).unwrap();
        let mut rx = codec();
        let mut stream = wire.as_slice();
        let Frame::Output(mut bytes) = rx.read(&mut stream).unwrap() else {
            panic!()
        };
        let snapshot = &stream[..2 * HEADER + 1];
        rx.append_ready_output(&mut stream, snapshot, &mut bytes)
            .unwrap();
        assert_eq!(bytes, [1, 2]);
        let snapshot = stream;
        rx.append_ready_output(&mut stream, snapshot, &mut bytes)
            .unwrap();
        assert_eq!(bytes, [1, 2, 3]);
        assert_eq!(
            rx.read(&mut stream).unwrap(),
            Frame::Output(vec![4; MAX_OUTPUT])
        );
        let snapshot = stream;
        rx.append_ready_output(&mut stream, snapshot, &mut bytes)
            .unwrap();
        assert_eq!(rx.read(&mut stream).unwrap(), Frame::Closed);

        let mut rx = codec();
        let mut replay = wire.as_slice();
        rx.read(&mut replay).unwrap();
        assert!(rx
            .append_ready_output(&mut wire.as_slice(), &wire, &mut bytes)
            .is_err());
        assert!(rx.ended());
    }

    #[test]
    fn browser_golden_frame() {
        let mut bytes = Vec::new();
        Codec::new(Direction::ToConnector, NONCE)
            .unwrap()
            .write(&mut bytes, &Frame::Input(vec![0, 255, 10]))
            .unwrap();
        let mut expected = b"ATV4".to_vec();
        expected.extend_from_slice(&[7; 16]);
        expected.extend_from_slice(&[0; 8]);
        expected.extend_from_slice(&[1, 0, 0, 0, 3, 0, 255, 10]);
        assert_eq!(bytes, expected);
    }

    #[test]
    fn round_trip_and_terminal_close() {
        for (d, frames) in [
            (
                Direction::ToConnector,
                vec![
                    Frame::Input(vec![0, 255, 10]),
                    Frame::Resize {
                        cols: 500,
                        rows: 200,
                    },
                    Frame::Close,
                ],
            ),
            (
                Direction::ToBridge,
                vec![Frame::Output(vec![255; MAX_OUTPUT]), Frame::Closed],
            ),
        ] {
            let mut tx = Codec::new(d, NONCE).unwrap();
            let mut buf = Vec::new();
            for f in &frames {
                tx.write(&mut buf, f).unwrap();
            }
            assert!(tx.ended());
            assert!(tx.write(&mut buf, &frames[0]).is_err());
            let mut rx = Codec::new(d, NONCE).unwrap();
            let mut input = Cursor::new(buf);
            for f in frames {
                assert_eq!(rx.read(&mut input).unwrap(), f);
            }
            assert!(rx.ended());
        }
    }
    #[test]
    fn rejects_cross_session_replay_direction_and_length_before_payload() {
        let d = Direction::ToConnector;
        let mut buf = Vec::new();
        Codec::new(d, NONCE)
            .unwrap()
            .write(&mut buf, &Frame::Input(vec![1]))
            .unwrap();
        for (dir, nonce, wire) in [
            (d, [8; 16], buf.clone()),
            (Direction::ToBridge, NONCE, buf.clone()),
            (d, NONCE, {
                let mut b = buf.clone();
                b[27] = 1;
                b
            }),
            (d, NONCE, {
                let mut b = buf.clone();
                b[29..33].copy_from_slice(&u32::MAX.to_be_bytes());
                b
            }),
        ] {
            let mut rx = Codec::new(dir, nonce).unwrap();
            let mut source = Cursor::new(wire);
            assert!(rx.read(&mut source).is_err());
            assert_eq!(source.position(), HEADER as u64);
            assert!(rx.ended());
            assert!(rx.read(&mut Cursor::new(&buf)).is_err());
        }
        let mut rx = Codec::new(d, NONCE).unwrap();
        rx.read(&mut Cursor::new(&buf)).unwrap();
        assert!(rx.read(&mut Cursor::new(&buf)).is_err());
    }
    #[test]
    fn malformed_resize_truncation_and_partial_write_poison_channel() {
        let d = Direction::ToConnector;
        let mut buf = Vec::new();
        Codec::new(d, NONCE)
            .unwrap()
            .write(&mut buf, &Frame::Resize { cols: 80, rows: 24 })
            .unwrap();
        for bad in [buf[..10].to_vec(), buf[..HEADER + 1].to_vec(), {
            let mut b = buf.clone();
            b[HEADER..HEADER + 2].fill(0);
            b
        }] {
            let mut rx = Codec::new(d, NONCE).unwrap();
            assert!(rx.read(&mut Cursor::new(bad)).is_err());
            assert!(rx.ended());
        }
        let mut tx = Codec::new(d, NONCE).unwrap();
        let mut short = [0; 8];
        assert!(tx
            .write(&mut &mut short[..], &Frame::Input(vec![1]))
            .is_err());
        assert!(tx.ended());
        let mut tx = Codec::new(d, NONCE).unwrap();
        assert!(tx
            .write(&mut Vec::new(), &Frame::Input(vec![0; MAX_INPUT + 1]))
            .is_err());
        assert!(tx.ended());
    }
}
