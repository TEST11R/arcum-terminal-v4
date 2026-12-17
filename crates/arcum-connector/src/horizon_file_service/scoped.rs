//! Explicit read-only carrier. The persistent process has no signing key in
//! this mode. The independently supervised read_worker rechecks authority and
//! executes on the actual destination. No alternate route on transport loss.
use super::*;
use arcum_domain::{read_wire, typed_read::ReadRequest};
use horizon_file::HorizonFileError::{self, Denied, Transport};
use mh_sdk::worker::workflow::application::MAX_APPLICATION_BYTES;

pub(super) fn validate(peer: &Peer, config: &Config, owner: &Peer) -> io::Result<()> {
    peer.valid()?;
    if config.write_root.is_some()
        || config.file_root.is_none()
        || [uid(), owner.uid, config.attestor.uid].contains(&peer.uid)
        || [std::process::id(), owner.pid, config.attestor.pid].contains(&peer.pid)
        || peer.socket == owner.socket
        || peer.socket == config.attestor.socket
        || overlaps(
            config.file_root.as_ref().ok_or_else(refused)?,
            peer.socket.parent().ok_or_else(refused)?,
        )
    {
        return Err(refused());
    }
    verify_path(peer)
}

pub(super) fn verify_path(peer: &Peer) -> io::Result<()> {
    canonical_directory(
        peer.socket.parent().ok_or_else(refused)?,
        &[0, uid(), peer.uid],
    )?;
    let meta = fs::symlink_metadata(&peer.socket)?;
    if !meta.file_type().is_socket() || meta.uid() != peer.uid || meta.mode() & 0o007 != 0 {
        return Err(refused());
    }
    Ok(())
}

pub(super) fn eligible(d: &ReadDispatch, binding: &GrantBinding, checked: u64) -> bool {
    binding.capability == Capability::FilesRead
        && binding.matches(d)
        && binding.valid_at(checked)
        && d.claimed_at <= checked
        && match &d.operation {
            ReadRequest::FileStat { .. } => true,
            ReadRequest::FileRead {
                expected_identity: Some(id),
                ..
            } => *id != [0; 32],
            _ => false,
        }
}

pub(super) fn execute(
    device: FileDevice,
    request: Vec<u8>,
    mut loader: Loader,
    executor: Executor,
) -> Result<(Receipt, Vec<u8>), HorizonFileError> {
    let peer = match executor {
        Executor::Local(key) => return horizon_file::local(device, request, loader, Key(key)),
        Executor::Scoped(peer) => peer,
    };
    let mut input = request.as_slice();
    let signed = read_wire::receive_dispatch(&mut input).map_err(|_| Denied)?;
    let d = &signed.dispatch;
    let b = &d.lease.binding;
    let grant = loader.exact.clone().ok_or(Denied)?;
    if !input.is_empty()
        || !signed.payload.is_empty()
        || !eligible(d, &grant, now().map_err(|_| Denied)?)
        || b.ship != device.ship
        || b.resource != device.resource
        || b.connector != device.connector
        || b.connector_generation != device.generation
        || device.write_root.is_some()
        || device.public_key != loader.enrolled.receipt.public_key
    {
        return Err(Denied);
    }
    let (lease, dispatch) = signed.signatures().map_err(|_| Denied)?;
    // Preserve the carrier's existing enrollment and exact attestor checks.
    // The executor must separately authorize via its own read_worker loader.
    loader
        .load(d, &lease, &dispatch)
        .map_err(HorizonFileError::Worker)?;
    verify_path(&peer).map_err(|_| Denied)?;
    let remaining = grant
        .expires
        .checked_sub(now().map_err(|_| Denied)?)
        .ok_or(Denied)?;
    let bytes = loader.handle.block_on(async {
        tokio::time::timeout(CONTROL_IO.min(Duration::from_secs(remaining)), async {
            let mut stream = UnixStream::connect(&peer.socket)
                .await
                .map_err(|_| Transport)?;
            if !peer.matches(&stream) || !eligible(d, &grant, now().map_err(|_| Denied)?) {
                return Err(Denied);
            }
            stream.write_all(&request).await.map_err(|_| Transport)?;
            stream.shutdown().await.map_err(|_| Transport)?;
            let mut response = Vec::new();
            stream
                .take((MAX_APPLICATION_BYTES + 1) as u64)
                .read_to_end(&mut response)
                .await
                .map_err(|_| Transport)?;
            Ok(response)
        })
        .await
        .map_err(|_| Transport)?
    })?;
    let mut frame = bytes.as_slice();
    let reply = read_wire::receive_reply(&mut frame).map_err(|_| Denied)?;
    let checked = now().map_err(|_| Denied)?;
    if bytes.len() > MAX_APPLICATION_BYTES
        || !frame.is_empty()
        || !eligible(d, &grant, checked)
        || reply.verify(d, &device.public_key, checked).is_err()
        || enrollment(&loader.dir).map_err(|_| Denied)? != loader.enrolled
    {
        return Err(Denied);
    }
    Ok((reply.receipt, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bound_stat_and_identified_reads_reach_observer() {
        let bytes = horizon_file::tests::request(Uuid::new_v4(), 30);
        let mut d = read_wire::receive_dispatch(&mut bytes.as_slice())
            .unwrap()
            .dispatch;
        let bound = |d: &ReadDispatch| GrantBinding::from_dispatch(d).unwrap();
        assert!(!eligible(&d, &bound(&d), 12));
        d.operation = ReadRequest::FileStat {
            path: "sample".into(),
        };
        let stat = bound(&d);
        assert!(eligible(&d, &stat, 12));
        assert!(!eligible(&d, &stat, 9));
        assert!(!eligible(&d, &stat, 30));
        for id in [None, Some([0; 32]), Some([3; 32])] {
            d.operation = ReadRequest::FileRead {
                path: "sample".into(),
                offset: 0,
                length: 1,
                expected_identity: id,
            };
            assert!(!eligible(&d, &stat, 12));
            if id == Some([0; 32]) {
                assert!(GrantBinding::from_dispatch(&d).is_none());
                continue;
            }
            assert_eq!(eligible(&d, &bound(&d), 12), id == Some([3; 32]));
        }
    }
}
