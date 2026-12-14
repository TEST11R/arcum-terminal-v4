//! Explicit lab transport for a single pinned Bridge resource.
//! V4 still owns admission, dispatch signatures, independent closure and receipts.
use super::*;
use mh_sdk::worker::workflow::application::{
    exchange_validated, ApplicationClientSession, ApplicationError, OpenRoute,
    MAX_APPLICATION_BYTES,
};
use std::{
    io::{self, Cursor},
    sync::{Arc, Mutex},
    time::Duration,
};

pub struct LaboratoryFiles {
    pub(crate) evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    session: Arc<Mutex<Option<ApplicationClientSession>>>,
    handle: tokio::runtime::Handle,
}
impl LaboratoryFiles {
    /// The embedding supplies the authenticated, operator-pinned ANP session.
    /// Never select a peer from a browser request.
    pub fn new(
        evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
        resource: InventoryResource,
        connector: Uuid,
        generation: u64,
        session: ApplicationClientSession,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, DeliveryError> {
        if !evidence.available(&resource)
            || connector.is_nil()
            || generation == 0
            || handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread
        {
            return Err(DeliveryError::Transport);
        }
        Ok(Self {
            evidence,
            resource,
            connector,
            generation,
            session: Arc::new(Mutex::new(Some(session))),
            handle,
        })
    }
}
impl FileRuntime for LaboratoryFiles {
    fn available(&self, r: &InventoryResource) -> bool {
        *r == self.resource && self.session.try_lock().is_ok_and(|s| s.is_some())
    }
    fn open(&self, r: &InventoryResource) -> Result<Channel, DeliveryError> {
        if !self.available(r) {
            return Err(DeliveryError::Transport);
        }
        // The existing authority provider verifies the fresh, signed observation.
        // Its deferred Unix channel is never opened, even on an ANP failure.
        let mut c = self.evidence.open(r)?;
        if c.observation.connector != self.connector || c.observation.generation != self.generation
        {
            return Err(DeliveryError::Signer);
        }
        c.stream = Box::new(Exchange {
            resource: r.clone(),
            connector: self.connector,
            generation: self.generation,
            expires: c.observation.expires,
            handle: self.handle.clone(),
            session: self.session.clone(),
            outbound: Some(Vec::new()),
            inbound: None,
        });
        Ok(c)
    }
}
struct Exchange {
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    expires: u64,
    session: Arc<Mutex<Option<ApplicationClientSession>>>,
    handle: tokio::runtime::Handle,
    outbound: Option<Vec<u8>>,
    inbound: Option<Cursor<Vec<u8>>>,
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
impl Write for Exchange {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let bytes = self.outbound.as_mut().ok_or_else(denied)?;
        if b.len() > MAX_APPLICATION_BYTES.saturating_sub(bytes.len()) {
            self.outbound = None;
            return Err(denied());
        }
        bytes.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        let bytes = self.outbound.take().ok_or_else(denied)?;
        let mut source = bytes.as_slice();
        let signed = arcum_domain::read_wire::receive_dispatch(&mut source)?;
        let d = &signed.dispatch;
        let binding = &d.lease.binding;
        if !source.is_empty()
            || binding.ship != self.resource.ship_id
            || binding.resource != self.resource.id
            || binding.resource_revision != self.resource.revision
            || binding.connector != self.connector
            || binding.connector_generation != self.generation
            || !is_file_operation(d.operation.kind())
        {
            return Err(denied());
        }
        let expires = self.expires.min(d.lease.expires_at);
        let remaining = expires
            .checked_sub(now().map_err(|_| denied())?)
            .filter(|v| *v > 0)
            .ok_or_else(denied)?;
        let dest = self.connector.simple().to_string();
        let open = OpenRoute {
            service: "terminal",
            operation: "file",
            destination: &dest,
            capability: d.lease.nonce.as_bytes(),
        }
        .frame(1)
        .map_err(|_| denied())?;
        let mut slot = self.session.try_lock().map_err(|_| denied())?;
        let mut session = slot.take().ok_or_else(denied)?;
        // Bridge runs synchronous delivery on a blocking worker. A lost reply
        // retires the session and leaves the original native job unconfirmed.
        let response = self
            .handle
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(remaining),
                    exchange_validated(&mut session, &open, &bytes, |response| {
                        let mut raw = response;
                        let reply = arcum_domain::read_wire::receive_reply(&mut raw)
                            .map_err(|_| ApplicationError::Denied)?;
                        let checked = now().map_err(|_| ApplicationError::Denied)?;
                        if !raw.is_empty() || checked >= expires {
                            return Err(ApplicationError::Denied);
                        }
                        reply
                            .receipt
                            .matches(d, &reply.output, checked)
                            .map_err(|_| ApplicationError::Denied)
                    }),
                )
                .await
            })
            .map_err(|_| denied())?
            .map_err(|_| denied())?;
        let mut raw = response.as_slice();
        let reply = arcum_domain::read_wire::receive_reply(&mut raw)?;
        let checked = now().map_err(|_| denied())?;
        if !raw.is_empty() || checked >= expires {
            return Err(denied());
        }
        reply.receipt.matches(d, &reply.output, checked)?;
        *slot = Some(session);
        self.inbound = Some(Cursor::new(response));
        Ok(())
    }
}
impl Read for Exchange {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.inbound.as_mut().ok_or_else(denied)?.read(b)
    }
}
