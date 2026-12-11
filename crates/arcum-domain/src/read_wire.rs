//! Bounded one-request/one-reply transport for a pre-authenticated confidential
//! connector channel. This codec does not establish TLS or authenticate a peer.
//! A lost/malformed reply is UNKNOWN, never permission to resend a dispatch.
use crate::{
    execution_authority::operation_digest,
    typed_read::{
        ReadDispatch, ReadRequest, UploadStep, MAX_FILE_CREATE, MAX_FILE_READ, MAX_UPLOAD_CHUNK,
    },
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};
use uuid::Uuid;

const MAGIC: &[u8; 4] = b"ARV4";
pub const MAX_REQUEST: usize = 16_384;
pub const MAX_REPLY: usize = 196_608;
const DISPATCH: u8 = 1;
const REPLY: u8 = 2;
const UPLOAD_DISPATCH: u8 = 3;
// Each byte can take three decimal digits and a comma in the JSON array.
const MAX_UPLOAD_REQUEST: usize = 4 * MAX_UPLOAD_CHUNK as usize + MAX_REQUEST;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDispatch {
    pub dispatch: ReadDispatch,
    pub lease_signature: Vec<u8>,
    pub dispatch_signature: Vec<u8>,
    #[serde(default)]
    pub payload: Vec<u8>,
}
impl SignedDispatch {
    pub fn signatures(&self) -> io::Result<([u8; 64], [u8; 64])> {
        let a = self
            .lease_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        let b = self
            .dispatch_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        if matches!(self.dispatch.operation, ReadRequest::TerminalOpen { .. }) {
            return Err(invalid());
        }
        self.dispatch.signing_bytes().map_err(|_| invalid())?;
        self.dispatch
            .operation
            .validate_payload(&self.payload)
            .map_err(|_| invalid())?;
        Ok((a, b))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResultState {
    Succeeded,
    Failed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub ship: Uuid,
    pub job: Uuid,
    pub nonce: Uuid,
    pub connector: Uuid,
    pub generation: u64,
    pub request: Uuid,
    pub job_revision: u64,
    pub operation_digest: [u8; 32],
    pub dispatch_digest: [u8; 32],
    pub observed_at: u64,
    pub state: ResultState,
    pub output_digest: [u8; 32],
    pub output_len: u32,
}
impl Receipt {
    pub fn outcome_signing_bytes(&self) -> Vec<u8> {
        let mut b = b"arcum-v4/job-outcome/v1\0".to_vec();
        for id in [self.ship, self.job, self.nonce, self.connector] {
            b.extend_from_slice(id.as_bytes());
        }
        for n in [self.generation, self.job_revision, self.observed_at] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(match self.state {
            ResultState::Succeeded => b"SUCCEEDED",
            ResultState::Failed => b"FAILED",
        });
        b.extend_from_slice(&self.operation_digest);
        b.extend_from_slice(&self.output_digest);
        b
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = b"arcum-v4/read-receipt/v1\0".to_vec();
        b.extend_from_slice(&self.outcome_signing_bytes());
        b.extend_from_slice(self.request.as_bytes());
        b.extend_from_slice(&self.dispatch_digest);
        b.extend_from_slice(&self.output_len.to_be_bytes());
        b
    }
    pub fn new(
        d: &ReadDispatch,
        state: ResultState,
        output: &[u8],
        observed_at: u64,
    ) -> io::Result<Self> {
        let b = &d.lease.binding;
        let r = Self {
            ship: b.ship,
            job: b.job,
            nonce: d.lease.nonce,
            connector: b.connector,
            generation: b.connector_generation,
            request: d.request,
            job_revision: d.job_revision,
            operation_digest: b.operation_digest,
            dispatch_digest: operation_digest(&d.signing_bytes().map_err(|_| invalid())?),
            observed_at,
            state,
            output_digest: operation_digest(output),
            output_len: u32::try_from(output.len()).map_err(|_| invalid())?,
        };
        r.matches(d, output, observed_at)?;
        Ok(r)
    }
    pub fn matches(&self, d: &ReadDispatch, output: &[u8], now: u64) -> io::Result<()> {
        let b = &d.lease.binding;
        let limit = match &d.operation {
            ReadRequest::TerminalOpen { .. } => return Err(invalid()),
            ReadRequest::ServerDescribe { .. } => 2048,
            ReadRequest::HostFacts
            | ReadRequest::ServerMetrics
            | ReadRequest::ServiceStatus { .. }
            | ReadRequest::FileStat { .. }
            | ReadRequest::FileUpload { .. }
            | ReadRequest::FileCreate { .. }
            | ReadRequest::DirectoryCreate { .. }
            | ReadRequest::DirectoryRemove { .. }
            | ReadRequest::FileMove { .. }
            | ReadRequest::FileReplace { .. }
            | ReadRequest::FileSetMode { .. }
            | ReadRequest::FileRemove { .. }
            | ReadRequest::FileRemovePinned { .. } => 1024,
            ReadRequest::DirectoryList { .. } | ReadRequest::DirectoryPage { .. } => {
                MAX_FILE_READ as usize
            }
            ReadRequest::FileRead { length, .. } => *length as usize,
        };
        let pinned_read = matches!(
            d.operation,
            ReadRequest::FileRead {
                expected_identity: Some(_),
                ..
            }
        );
        if self.ship != b.ship
            || self.job != b.job
            || self.nonce != d.lease.nonce
            || self.connector != b.connector
            || self.generation != b.connector_generation
            || self.request != d.request
            || self.job_revision != d.job_revision
            || self.operation_digest != b.operation_digest
            || self.dispatch_digest != operation_digest(&d.signing_bytes().map_err(|_| invalid())?)
            || self.observed_at < d.claimed_at
            || self.observed_at > now
            || self.output_len as usize != output.len()
            || self.output_digest != operation_digest(output)
            || (pinned_read && self.state == ResultState::Succeeded && output.len() != limit)
            || output.len() > limit
            || output.len() > MAX_FILE_READ as usize
            || (self.state == ResultState::Succeeded && self.observed_at >= d.lease.expires_at)
            || (self.state == ResultState::Failed && !output.is_empty())
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReply {
    pub receipt: Receipt,
    pub output: Vec<u8>,
    pub receipt_signature: Vec<u8>,
    pub outcome_signature: Vec<u8>,
}
impl SignedReply {
    pub fn verify(
        &self,
        dispatch: &ReadDispatch,
        key: &[u8; 32],
        now: u64,
    ) -> io::Result<[u8; 64]> {
        self.receipt.matches(dispatch, &self.output, now)?;
        let r = self
            .receipt_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        let o = self
            .outcome_signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        crate::verify_execution_outcome(key, &self.receipt.signing_bytes(), &r)
            .map_err(|_| invalid())?;
        crate::verify_execution_outcome(key, &self.receipt.outcome_signing_bytes(), &o)
            .map_err(|_| invalid())?;
        Ok(o)
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid connector frame")
}
fn write_frame<T: Serialize>(
    stream: &mut impl Write,
    kind: u8,
    value: &T,
    max: usize,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(invalid());
    }
    stream.write_all(MAGIC)?;
    stream.write_all(&[kind])?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}
fn read_frame<T: DeserializeOwned>(
    stream: &mut impl Read,
    limits: &[(u8, usize)],
) -> io::Result<(u8, T)> {
    let mut header = [0u8; 9];
    stream.read_exact(&mut header)?;
    if &header[..4] != MAGIC {
        return Err(invalid());
    }
    let kind = header[4];
    let (_, max) = limits
        .iter()
        .find(|(allowed, _)| *allowed == kind)
        .ok_or_else(invalid)?;
    let n = u32::from_be_bytes(header[5..9].try_into().map_err(|_| invalid())?) as usize;
    if n == 0 || n > *max {
        return Err(invalid());
    }
    let mut bytes = vec![0; n];
    stream.read_exact(&mut bytes)?;
    let value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    Ok((kind, value))
}
fn dispatch_kind(d: &SignedDispatch) -> (u8, usize) {
    match &d.dispatch.operation {
        ReadRequest::FileUpload {
            action: UploadStep::Append { length, .. },
            ..
        } if *length > MAX_FILE_CREATE => (UPLOAD_DISPATCH, MAX_UPLOAD_REQUEST),
        _ => (DISPATCH, MAX_REQUEST),
    }
}
pub fn send_dispatch(stream: &mut impl Write, d: &SignedDispatch) -> io::Result<()> {
    d.signatures()?;
    let (kind, max) = dispatch_kind(d);
    write_frame(stream, kind, d, max)
}
pub fn receive_dispatch(stream: &mut impl Read) -> io::Result<SignedDispatch> {
    let (kind, d): (_, SignedDispatch) = read_frame(
        stream,
        &[
            (DISPATCH, MAX_REQUEST),
            (UPLOAD_DISPATCH, MAX_UPLOAD_REQUEST),
        ],
    )?;
    d.signatures()?;
    if kind != dispatch_kind(&d).0 {
        return Err(invalid());
    }
    Ok(d)
}
pub fn send_reply(stream: &mut impl Write, r: &SignedReply) -> io::Result<()> {
    if r.output.len() > MAX_FILE_READ as usize
        || r.receipt_signature.len() != 64
        || r.outcome_signature.len() != 64
    {
        return Err(invalid());
    }
    write_frame(stream, REPLY, r, MAX_REPLY)
}
pub fn receive_reply(stream: &mut impl Read) -> io::Result<SignedReply> {
    let (_, r): (_, SignedReply) = read_frame(stream, &[(REPLY, MAX_REPLY)])?;
    if r.output.len() > MAX_FILE_READ as usize
        || r.receipt_signature.len() != 64
        || r.outcome_signature.len() != 64
    {
        return Err(invalid());
    }
    Ok(r)
}
