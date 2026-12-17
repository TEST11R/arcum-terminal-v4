//! One operation on an existing private owner connection. The independent
//! launcher owns the dedicated execution gate and the delegated parent.
//! No listener, provisioning, or receipt-only fallback is provided here.
use super::*;
use arcum_domain::read_wire::{self, SignedDispatch};
use scope::OwnedReadScope;

fn pinned(stream: &UnixStream, expected_uid: u32, expected_pid: u32) -> Result<(), DeliveryError> {
    let peer =
        rustix::net::sockopt::socket_peercred(stream).map_err(|_| DeliveryError::Transport)?;
    if peer.uid.as_raw() != expected_uid
        || u32::try_from(peer.pid.as_raw_pid()).ok() != Some(expected_pid)
    {
        return Err(DeliveryError::Transport);
    }
    Ok(())
}

fn exact_request(request: &SignedDispatch, claim: &OwnerClaim) -> bool {
    request.payload.is_empty()
        && request.dispatch == claim.dispatch
        && request.lease_signature == claim.lease_signature
        && request.dispatch_signature == claim.dispatch_signature
}

/// Both channels are supplied by the isolated deployment. The persistent
/// carrier sends the original read_wire request only after its exact grant.
/// The dedicated child serves one read_worker::serve_unix exchange.
struct ReadChannels {
    pub carrier: UnixStream,
    pub executor: UnixStream,
}

impl ReadChannels {
    fn relay(mut self, claim: &OwnerClaim, key: &[u8; 32]) -> Result<SignedReply, DeliveryError> {
        let dispatch = &claim.dispatch;
        let remaining = dispatch
            .lease
            .expires_at
            .checked_sub(now()?)
            .ok_or(DeliveryError::Clock)?;
        let end = Instant::now() + MAX_IO.min(Duration::from_secs(remaining));
        let mut carrier = FrameIo {
            stream: &mut self.carrier,
            end,
        };
        let mut executor = FrameIo {
            stream: &mut self.executor,
            end,
        };
        let request =
            read_wire::receive_dispatch(&mut carrier).map_err(|_| DeliveryError::Transport)?;
        if !exact_request(&request, claim) || now()? >= dispatch.lease.expires_at {
            return Err(DeliveryError::Signer);
        }
        read_wire::send_dispatch(&mut executor, &request).map_err(|_| DeliveryError::Transport)?;
        let reply =
            read_wire::receive_reply(&mut executor).map_err(|_| DeliveryError::Unconfirmed)?;
        let checked = now()?;
        if checked >= dispatch.lease.expires_at || reply.verify(dispatch, key, checked).is_err() {
            return Err(DeliveryError::Receipt);
        }
        read_wire::send_reply(&mut carrier, &reply).map_err(|_| DeliveryError::Unconfirmed)?;
        Ok(reply)
    }
}

use scope::Child;
use std::os::fd::OwnedFd;

pub struct ScopedObserver<'a> {
    pub carrier_uid: u32,
    pub executor_uid: u32,
    pub owner_uid: u32,
    pub owner_pid: NonZeroU32,
    pub pin: &'a RoutePin,
    pub signer: &'a ed25519_dalek::SigningKey,
}

/// On any failure after acquiring a child the launcher must reconcile it.
/// A disconnect must never cause a retry or be counted as retirement.
#[must_use]
pub struct ObservationFailure {
    pub error: DeliveryError,
    pub child: Option<Child>,
}
impl From<DeliveryError> for ObservationFailure {
    fn from(error: DeliveryError) -> Self {
        Self { error, child: None }
    }
}

pub(super) fn signed_request(request: OwnerRequest, expected: &InventoryResource) -> bool {
    matches!(request, OwnerRequest::Fresh {
        resource, kind: AuthorityKind::Files, closure_mode: ClosureMode::Signed
    } if resource == *expected)
}

impl ScopedObserver<'_> {
    /// The trusted launcher must supply the actual gated executor for the
    /// signed claim. It must not release work before the destination grant,
    /// or delegate the work to the long-lived connector. It retains custody
    /// on a launcher error. The parent must be exclusively controlled.
    pub fn serve_peer(
        self,
        stream: UnixStream,
        fresh: FreshFileObservation,
        parent: OwnedFd,
        acquire: impl FnOnce(&OwnerClaim) -> Result<(Child, UnixStream), DeliveryError>,
        // Accept exactly one connection on the existing protected listener
        // within the supplied deadline, after destination scheduling.
        accept_carrier: impl FnOnce(Instant) -> Result<UnixStream, DeliveryError>,
    ) -> Result<(), ObservationFailure> {
        let peer =
            rustix::net::sockopt::socket_peercred(&stream).map_err(|_| DeliveryError::Transport)?;
        let key = self.signer.verifying_key().to_bytes();
        let pin = self.pin;
        let identities = [uid(), self.owner_uid, self.carrier_uid, self.executor_uid];
        if identities.iter().any(|v| *v == 0 || *v == u32::MAX)
            || identities
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != identities.len()
            || peer.uid.as_raw() != self.owner_uid
            || u32::try_from(peer.pid.as_raw_pid()).ok() != Some(self.owner_pid.get())
            || self.owner_pid.get() == std::process::id()
            || fresh.worker_pid == self.owner_pid
            || fresh.worker_pid.get() == std::process::id()
            || !valid_key(
                &key,
                &[pin.observation_key, pin.issuer_key, pin.dispatch_key],
            )
        {
            return Err(DeliveryError::Signer.into());
        }
        let mut wire = Wire::new(stream);
        if !signed_request(wire.receive()?, &pin.resource)
            || !observation_valid(pin, &fresh, now()?)
        {
            return Err(DeliveryError::Signer.into());
        }
        wire.send(&OwnerReply::Fresh {
            worker_pid: fresh.worker_pid,
            observation: fresh.observation.clone(),
            signature: fresh.signature.to_vec(),
        })?;
        let OwnerRequest::Bind(claim) = wire.receive()? else {
            return Err(DeliveryError::Signer.into());
        };
        let checked = now()?;
        let dispatch = &claim.dispatch;
        if !scope::identified_read(dispatch)
            || checked < dispatch.claimed_at
            || checked >= dispatch.lease.expires_at
            || !observation_valid(pin, &fresh, checked)
        {
            return Err(DeliveryError::Signer.into());
        }
        claim.verify(pin, AuthorityKind::Files, checked)?;
        let (child, executor) = acquire(&claim)?;
        if child.id() == fresh.worker_pid.get()
            || pinned(&executor, self.executor_uid, child.id()).is_err()
        {
            return Err(ObservationFailure {
                error: DeliveryError::Signer,
                child: Some(child),
            });
        }
        let mut held =
            OwnedReadScope::bind_child(parent, child, &claim, pin).map_err(|(error, child)| {
                ObservationFailure {
                    error,
                    child: Some(child),
                }
            })?;
        let finish = || -> Result<(), DeliveryError> {
            let checked = now()?;
            if checked >= dispatch.lease.expires_at || !observation_valid(pin, &fresh, checked) {
                return Err(DeliveryError::Signer);
            }
            wire.send(&OwnerReply::Accepted)?;
            let deadline = Instant::now()
                + MAX_IO.min(Duration::from_secs(dispatch.lease.expires_at - checked));
            let carrier = accept_carrier(deadline)?;
            if Instant::now() >= deadline {
                return Err(DeliveryError::Clock);
            }
            pinned(&carrier, self.carrier_uid, fresh.worker_pid.get())?;
            let channels = ReadChannels { carrier, executor };
            let observed = channels.relay(&claim, &pin.observation_key)?;
            let OwnerRequest::Closed {
                dispatch: returned,
                reply,
            } = wire.receive()?
            else {
                return Err(DeliveryError::Unconfirmed);
            };
            if returned != *dispatch || reply != observed {
                return Err(DeliveryError::Unconfirmed);
            }
            let proof =
                ClosureEvidence::observe_retired_scope(&mut held, self.signer, dispatch, &reply)?;
            wire.send(&OwnerReply::Closure(proof))
        };
        finish().map_err(|error| ObservationFailure {
            error,
            child: Some(held.into_child()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_binds_both_signatures_operation_and_empty_payload() {
        let (dispatch, _, _, _) = super::super::tests::fixture();
        let claim = OwnerClaim {
            dispatch: dispatch.clone(),
            lease_signature: vec![1; 64],
            dispatch_signature: vec![2; 64],
        };
        let mut request = SignedDispatch {
            dispatch,
            lease_signature: claim.lease_signature.clone(),
            dispatch_signature: claim.dispatch_signature.clone(),
            payload: vec![],
        };
        assert!(exact_request(&request, &claim));
        request.payload.push(1);
        assert!(!exact_request(&request, &claim));
        request.payload.clear();
        request.lease_signature[0] ^= 1;
        assert!(!exact_request(&request, &claim));
        request.lease_signature = claim.lease_signature.clone();
        request.dispatch_signature[0] ^= 1;
        assert!(!exact_request(&request, &claim));
        request.dispatch_signature = claim.dispatch_signature.clone();
        request.dispatch.job_revision += 1;
        assert!(!exact_request(&request, &claim));
    }

    #[test]
    fn relay_forwards_exact_device_reply_and_blocks_modified_bytes() {
        for corrupt in [false, true] {
            let (dispatch, mut reply, worker, _) = super::super::tests::fixture();
            let claim = OwnerClaim {
                dispatch: dispatch.clone(),
                lease_signature: vec![1; 64],
                dispatch_signature: vec![2; 64],
            };
            let request = SignedDispatch {
                dispatch,
                lease_signature: claim.lease_signature.clone(),
                dispatch_signature: claim.dispatch_signature.clone(),
                payload: vec![],
            };
            let (carrier, mut caller) = UnixStream::pair().unwrap();
            let (executor, mut child) = UnixStream::pair().unwrap();
            read_wire::send_dispatch(&mut caller, &request).unwrap();
            if corrupt {
                reply.output[0] ^= 1;
            }
            read_wire::send_reply(&mut child, &reply).unwrap();
            let result = ReadChannels { carrier, executor }
                .relay(&claim, &worker.verifying_key().to_bytes());
            assert_eq!(read_wire::receive_dispatch(&mut child).unwrap(), request);
            if corrupt {
                assert!(matches!(result, Err(DeliveryError::Receipt)));
                assert!(read_wire::receive_reply(&mut caller).is_err());
            } else {
                assert_eq!(result.unwrap(), reply);
                assert_eq!(read_wire::receive_reply(&mut caller).unwrap(), reply);
            }
        }
    }
}
