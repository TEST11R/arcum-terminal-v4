//! Local destination-owner client for the private grant socket.
//! Cross-host coordination must be separately authenticated; never expose
//! this socket to the browser or forward it to an untrusted process.
use super::*;
use arcum_domain::destination_grant::{GrantBinding, GrantReply, GrantRequest, MAX_CONTROL};
use arcum_domain::read_wire::Receipt;

pub struct DestinationGrantRoute {
    route: UnixPeerRoute,
    worker_pid: NonZeroU32,
}
/// One queued dispatch. Consuming it never issues another grant.
pub struct PendingDestinationGrant {
    stream: UnixStream,
    dispatch: ReadDispatch,
    deadline: Instant,
}
fn write_request(io: &mut impl Write, request: &GrantRequest) -> Result<(), DeliveryError> {
    let body = serde_json::to_vec(request).map_err(|_| DeliveryError::Transport)?;
    if body.is_empty() || body.len() > MAX_CONTROL { return Err(DeliveryError::Transport); }
    io.write_all(&(body.len() as u32).to_be_bytes()).map_err(|_| DeliveryError::Transport)?;
    io.write_all(&body).map_err(|_| DeliveryError::Transport)?;
    io.flush().map_err(|_| DeliveryError::Transport)
}
fn read_reply(io: &mut impl Read) -> Result<GrantReply, DeliveryError> {
    let mut size = [0; 4];
    io.read_exact(&mut size).map_err(|_| DeliveryError::Transport)?;
    let n = u32::from_be_bytes(size) as usize;
    if n == 0 || n > MAX_CONTROL { return Err(DeliveryError::Transport); }
    let mut body = vec![0; n];
    io.read_exact(&mut body).map_err(|_| DeliveryError::Transport)?;
    serde_json::from_slice(&body).map_err(|_| DeliveryError::Transport)
}

impl DestinationGrantRoute {
    pub fn new(route: UnixPeerRoute, worker_pid: NonZeroU32) -> Self {
        Self { route, worker_pid }
    }
    pub fn worker_pid(&self) -> NonZeroU32 { self.worker_pid }
    /// Independent local owner must first verify the exact native claim.
    /// No caller-selected endpoint, automatic permission or retry.
    pub fn begin(&self, dispatch: &ReadDispatch) -> Result<PendingDestinationGrant, DeliveryError> {
        let binding = GrantBinding::from_dispatch(dispatch).ok_or(DeliveryError::Signer)?;
        let checked = now()?;
        if !binding.valid_at(checked) || checked < dispatch.claimed_at {
            return Err(DeliveryError::Clock);
        }
        let deadline = Instant::now() + Duration::from_secs(binding.expires - checked);
        let mut stream = self.route.open_pinned(Some(self.worker_pid))?;
        let mut frame = FrameIo { stream: &mut stream, end: deadline.min(Instant::now() + MAX_IO) };
        write_request(&mut frame, &GrantRequest::RunConfirmed(binding.clone()))?;
        match read_reply(&mut frame)? {
            GrantReply::Queued(accepted) if accepted == binding && now()? < binding.expires => {
                Ok(PendingDestinationGrant { stream, dispatch: dispatch.clone(), deadline })
            }
            _ => Err(DeliveryError::Unconfirmed),
        }
    }
}
impl PendingDestinationGrant {
    /// Correlate the result with the independently pinned device signature.
    /// This does NOT establish independent closure or release any native slot.
    pub fn device_receipt(mut self, reply: &SignedReply, device_key: &[u8; 32])
        -> Result<Receipt, DeliveryError> {
        let checked = now()?;
        reply.verify(&self.dispatch, device_key, checked).map_err(|_| DeliveryError::Receipt)?;
        let mut frame = FrameIo { stream: &mut self.stream, end: self.deadline };
        match read_reply(&mut frame)? {
            GrantReply::Completed(receipt) if receipt == reply.receipt => {
                if now()? >= self.dispatch.lease.expires_at { return Err(DeliveryError::Clock); }
                Ok(receipt)
            }
            _ => Err(DeliveryError::Unconfirmed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destination_control_rejects_oversized_and_unknown_replies() {
        let oversized = ((MAX_CONTROL as u32) + 1).to_be_bytes();
        assert!(read_reply(&mut oversized.as_slice()).is_err());
        let invalid = b"\x00\x00\x00\x05false";
        assert!(read_reply(&mut invalid.as_slice()).is_err());
    }
}
