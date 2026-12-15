//! Kernel-pinned terminal transport, distinct from one-shot file exchanges.
//! Only the deployment supervisor selects the socket and exact worker PID.
use crate::{
    native_delivery::DeliveryError,
    native_files::unix_runtime::{AuthorityMaterial, RoutePin},
    native_peer_channel::UnixPeerRoute,
    native_terminal::{TerminalChannel, TerminalRuntime, TerminalTransport},
};
use arcum_domain::inventory::InventoryResource;
use arcum_store::ship_authority::runtime_registry::{observation_bytes, ShipRuntimeRegistry};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    num::NonZeroU32,
    os::unix::net::UnixStream,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// The independent supervisor provisions a terminal worker, not a file worker.
/// Signing material must remain with its independently scoped providers.
pub trait TerminalAuthorityProvider: Send + Sync {
    fn fresh_terminal(
        &self,
        resource: &InventoryResource,
    ) -> Result<AuthorityMaterial, DeliveryError>;
}
pub struct TerminalRoute {
    pub pin: RoutePin,
    pub worker_key: [u8; 32],
}
pub struct ScopedUnixTerminalRuntime {
    routes: HashMap<Uuid, TerminalRoute>,
    provider: Arc<dyn TerminalAuthorityProvider>,
    registry: Option<ShipRuntimeRegistry>,
}
impl ScopedUnixTerminalRuntime {
    pub fn new(
        routes: impl IntoIterator<Item = TerminalRoute>,
        provider: Arc<dyn TerminalAuthorityProvider>,
    ) -> Result<Self, DeliveryError> {
        let mut map = HashMap::new();
        for r in routes {
            let p = &r.pin;
            let keys = [
                p.observation_key,
                p.issuer_key,
                p.dispatch_key,
                r.worker_key,
            ];
            if p.resource.id.is_nil()
                || p.resource.ship_id.is_nil()
                || p.resource.resource_type.id != "server"
                || p.resource.resource_type.version == 0
                || p.resource.revision == 0
                || p.connector.is_nil()
                || p.generation == 0
                || p.independent_host == [0; 32]
                || keys.contains(&[0; 32])
                || p.observation_key == p.issuer_key
                || p.observation_key == p.dispatch_key
                || p.issuer_key == p.dispatch_key
                || r.worker_key == p.issuer_key
                || r.worker_key == p.dispatch_key
                || map.len() >= crate::native_peer_channel::MAX_PINNED_ROUTES
                || map.insert(p.resource.id, r).is_some()
            {
                return Err(DeliveryError::Transport);
            }
        }
        if map.is_empty() {
            return Err(DeliveryError::Transport);
        }
        Ok(Self {
            routes: map,
            provider,
            registry: None,
        })
    }
    /// Trusted startup for the existing Console carrier. The enrolled
    /// observation and terminal worker keys must be the same device key.
    /// A files-only enrollment cannot mount a terminal route.
    pub fn new_with_registry(
        registry: &ShipRuntimeRegistry,
        routes: impl IntoIterator<Item = TerminalRoute>,
        provider: Arc<dyn TerminalAuthorityProvider>,
    ) -> Result<Self, DeliveryError> {
        use arcum_domain::execution_authority::Capability;
        let mut runtime = Self::new(routes, provider)?;
        for route in runtime.routes.values() {
            if route.worker_key != route.pin.observation_key {
                return Err(DeliveryError::Transport);
            }
            route.pin.verify_registry(registry, &[Capability::TerminalOpen])?;
        }
        runtime.registry = Some(registry.clone());
        Ok(runtime)
    }

    fn pin(&self, r: &InventoryResource) -> Option<&TerminalRoute> {
        self.routes.get(&r.id).filter(|p| p.pin.resource == *r)
    }
}
impl TerminalRuntime for ScopedUnixTerminalRuntime {
    fn available(&self, r: &InventoryResource) -> bool {
        self.pin(r).is_some()
    }
    fn open(&self, r: &InventoryResource) -> Result<TerminalChannel, DeliveryError> {
        let route = self.pin(r).ok_or(DeliveryError::Transport)?;
        let p = &route.pin;
        // Enrollment is mutable after startup. A route that was valid when
        // mounted must not authorize a new PTY after connector revocation.
        if let Some(registry) = &self.registry {
            use arcum_domain::execution_authority::Capability;
            p.verify_registry(registry, &[Capability::TerminalOpen])?;
        }
        let a = self.provider.fresh_terminal(r)?;
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DeliveryError::Clock)?
            .as_secs();
        let o = &a.observation;
        if o.id.is_nil()
            || o.ship != r.ship_id
            || o.resource != r.id
            || o.connector != p.connector
            || o.generation != p.generation
            || o.host_identity != p.independent_host
            || o.observed_at > n
            || n - o.observed_at > 5
            || n >= o.expires
            || a.issuer.public_key() != p.issuer_key
            || a.dispatch.public_key() != p.dispatch_key
        {
            return Err(DeliveryError::Signer);
        }
        arcum_domain::verify_execution_outcome(
            &p.observation_key,
            &observation_bytes(o),
            &a.signature,
        )
        .map_err(|_| DeliveryError::Signer)?;
        Ok(TerminalChannel {
            observation: a.observation,
            signature: a.signature,
            independent_host: p.independent_host,
            issuer: a.issuer,
            dispatch: a.dispatch,
            observer: a.observer,
            worker_key: route.worker_key,
            stream: Box::new(DeferredTerminal {
                route: Some(p.channel.clone()),
                pid: a.worker_pid,
                connected: None,
                deadline: None,
                io_deadline: None,
            }),
        })
    }
}
struct DeferredTerminal {
    route: Option<UnixPeerRoute>,
    pid: NonZeroU32,
    connected: Option<UnixStream>,
    deadline: Option<Instant>,
    io_deadline: Option<Instant>,
}
impl DeferredTerminal {
    fn io<T>(&mut self, op: impl FnOnce(&mut UnixStream) -> io::Result<T>) -> io::Result<T> {
        let result: io::Result<T> = (|| {
            let end = self.deadline.ok_or(io::ErrorKind::NotConnected)?;
            let frame = self.io_deadline.ok_or(io::ErrorKind::NotConnected)?;
            let end = end.min(frame);
            let left = end
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(io::ErrorKind::TimedOut)?;
            let s = self.connected.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            s.set_read_timeout(Some(left))?;
            s.set_write_timeout(Some(left))?;
            let x = op(s)?;
            if Instant::now() >= end {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(x)
        })();
        if result
            .as_ref()
            .is_err_and(|e| e.kind() != io::ErrorKind::Interrupted)
        {
            self.connected.take();
            self.route.take();
        }
        result
    }
}
impl TerminalTransport for DeferredTerminal {
    fn begin_frame(&mut self) -> io::Result<()> {
        // Native claim/signing can take time before the first socket write.
        // Start the transport deadline only after the pinned peer is connected.
        if self.connected.is_none() && self.route.is_some() {
            return Ok(());
        }
        let n = Instant::now();
        let end = *self.deadline.get_or_insert(n + Duration::from_secs(120));
        if n >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.io_deadline = Some((n + Duration::from_secs(5)).min(end));
        Ok(())
    }
    fn peek_output(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let socket = self.connected.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        match rustix::net::recv(
            socket,
            buffer,
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
        ) {
            Ok((bytes, _)) => Ok(bytes),
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(0),
            Err(e) => Err(e.into()),
        }
    }
    fn output_ready(&mut self) -> io::Result<bool> {
        if self.deadline.is_none_or(|d| Instant::now() >= d) {
            self.connected.take();
            return Err(io::ErrorKind::TimedOut.into());
        }
        let s = self.connected.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let mut byte = [0u8; 1];
        match rustix::net::recv(
            s,
            &mut byte[..],
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
        ) {
            Ok((_, 0)) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::AGAIN) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}
impl Read for DeferredTerminal {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.io(|s| s.read(b))
    }
}
impl Write for DeferredTerminal {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        if self.connected.is_none() {
            let p = self.route.take().ok_or(io::ErrorKind::NotConnected)?;
            self.connected = Some(
                p.open_pinned(Some(self.pid))
                    .map_err(|_| io::ErrorKind::PermissionDenied)?,
            );
        }
        if self.deadline.is_none() {
            self.begin_frame()?;
        }
        self.io(|s| s.write(b))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.io(|s| s.flush())
    }
}
