//! Explicit lab transport for a single pinned Bridge resource.
//! V4 still owns admission, dispatch signatures, independent closure and receipts.
use super::*;
use mh_sdk::worker::workflow::application::{
    exchange_validated, ApplicationClient, ApplicationClientSession, ApplicationError, KeyProvider,
    OpenRoute, MAX_APPLICATION_BYTES,
};
use std::{
    future::Future,
    io::{self, Cursor},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ApplicationClientSession, ApplicationError>> + Send + 'a>>;
trait PinnedReconnect: Send + Sync {
    fn connect(&self) -> ConnectFuture<'_>;
}
impl<P: KeyProvider + Send + Sync + 'static> PinnedReconnect for ApplicationClient<P> {
    fn connect(&self) -> ConnectFuture<'_> {
        Box::pin(async move {
            ApplicationClient::connect(self)
                .await
                .map_err(|_| ApplicationError::Transport)
        })
    }
}
struct SessionSlot {
    session: Option<ApplicationClientSession>,
    opened: Instant,
    completed: u32,
}

pub struct LaboratoryFiles {
    pub(crate) evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    device_key: [u8; 32],
    session: Arc<Mutex<SessionSlot>>,
    reconnect: Option<Arc<dyn PinnedReconnect>>,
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
        device_key: [u8; 32],
        session: ApplicationClientSession,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, DeliveryError> {
        if !evidence.available(&resource)
            || connector.is_nil()
            || generation == 0
            || device_key == [0; 32]
            || handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread
        {
            return Err(DeliveryError::Transport);
        }
        Ok(Self {
            evidence,
            resource,
            connector,
            generation,
            device_key,
            session: Arc::new(Mutex::new(SessionSlot {
                session: Some(session),
                opened: Instant::now(),
                completed: 0,
            })),
            reconnect: None,
            handle,
        })
    }

    /// Configure one operator-pinned client. The first dial happens during
    /// dispatch, so a destination outage cannot block Bridge construction.
    pub async fn from_pinned_client<P: KeyProvider + Send + Sync + 'static>(
        evidence: Arc<super::unix_runtime::ScopedUnixFileRuntime>,
        resource: InventoryResource,
        connector: Uuid,
        generation: u64,
        device_key: [u8; 32],
        client: Arc<ApplicationClient<P>>,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, DeliveryError> {
        if !evidence.available(&resource)
            || connector.is_nil()
            || generation == 0
            || device_key == [0; 32]
            || handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread
        {
            return Err(DeliveryError::Transport);
        }
        Ok(Self {
            evidence,
            resource,
            connector,
            generation,
            device_key,
            session: Arc::new(Mutex::new(SessionSlot {
                session: None,
                opened: Instant::now(),
                completed: 0,
            })),
            reconnect: Some(client),
            handle,
        })
    }
}
impl FileRuntime for LaboratoryFiles {
    fn available(&self, r: &InventoryResource) -> bool {
        *r == self.resource
            && self
                .session
                .try_lock()
                .is_ok_and(|s| s.session.is_some() || self.reconnect.is_some())
    }
    fn open(&self, r: &InventoryResource) -> Result<Channel, DeliveryError> {
        if !self.available(r) {
            return Err(DeliveryError::Transport);
        }
        // Reuse the existing exact-resource and signature checks without
        // constructing a local Unix channel for an ANP-only exchange.
        let (pin, authority) = self.evidence.verified_material(r)?;
        if authority.observation.connector != self.connector
            || authority.observation.generation != self.generation
        {
            return Err(DeliveryError::Signer);
        }
        let stream = Box::new(Exchange {
            resource: r.clone(),
            connector: self.connector,
            generation: self.generation,
            device_key: self.device_key,
            expires: authority.observation.expires,
            handle: self.handle.clone(),
            session: self.session.clone(),
            reconnect: self.reconnect.clone(),
            outbound: Some(Vec::new()),
            inbound: None,
        });
        Ok(Channel {
            observation: authority.observation,
            signature: authority.signature,
            independent_host: pin.independent_host,
            allocation: None,
            issuer: authority.issuer,
            dispatch: authority.dispatch,
            observer: authority.observer,
            stream,
        })
    }
}
struct Exchange {
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    device_key: [u8; 32],
    expires: u64,
    session: Arc<Mutex<SessionSlot>>,
    reconnect: Option<Arc<dyn PinnedReconnect>>,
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
        // Rotate before the ANP five-minute / 128-exchange limits. The caller
        // supplied session-only constructor keeps its original fail-closed behavior.
        if self.reconnect.is_some()
            && (slot.opened.elapsed() >= Duration::from_secs(240) || slot.completed >= 120)
        {
            slot.session.take();
        }
        let previous = slot.session.take();
        let previous_was_empty = previous.is_none();
        // A new session is established only before a new dispatch. An uncertain
        // exchange is never replayed, and a failed session stays retired.
        let (session, response) = self
            .handle
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(remaining), async {
                    let mut session = match previous {
                        Some(session) => session,
                        None => tokio::time::timeout(
                            Duration::from_secs(10),
                            self.reconnect
                                .as_ref()
                                .ok_or(ApplicationError::Transport)?
                                .connect(),
                        )
                        .await
                        .map_err(|_| ApplicationError::Transport)??,
                    };
                    if now().map_err(|_| ApplicationError::Denied)? >= expires {
                        return Err(ApplicationError::Denied);
                    }
                    let response = exchange_validated(&mut session, &open, &bytes, |response| {
                        let mut raw = response;
                        let reply = arcum_domain::read_wire::receive_reply(&mut raw)
                            .map_err(|_| ApplicationError::Denied)?;
                        let checked = now().map_err(|_| ApplicationError::Denied)?;
                        if !raw.is_empty() || checked >= expires {
                            return Err(ApplicationError::Denied);
                        }
                        reply
                            .verify(d, &self.device_key, checked)
                            .map(|_| ())
                            .map_err(|_| ApplicationError::Denied)
                    })
                    .await?;
                    Ok::<_, ApplicationError>((session, response))
                })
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
        if previous_was_empty {
            slot.opened = Instant::now();
            slot.completed = 0;
        }
        slot.completed = slot.completed.saturating_add(1);
        slot.session = Some(session);
        self.inbound = Some(Cursor::new(response));
        Ok(())
    }
}
impl Read for Exchange {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.inbound.as_mut().ok_or_else(denied)?.read(b)
    }
}

#[cfg(test)]
mod tests;
