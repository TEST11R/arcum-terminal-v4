//! Native controller-side terminal stream. This module never creates a shell
//! locally, selects an untrusted destination or promotes a closure to success.
use crate::{
    native_delivery::TerminalObserver,
    native_delivery::{self, DeliveryError, DispatchSigner},
};
use arcum_domain::{
    execution_authority::{verify_exact_lease, Lease},
    inventory::InventoryResource,
    ship::ShipContext,
    terminal_wire::{Codec, Direction, Frame, SignedOpen},
    typed_read::ReadRequest,
};
use arcum_store::ship_authority::{
    runtime_registry::{Catalog, HostObservation, ReadQuery, ShipRuntimeRegistry},
    workspace::Availability,
};
use std::{
    io::{self, Read, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Separate deployment-supplied terminal carrier: a file worker is never
/// assumed to implement streaming PTY operations.
pub trait TerminalRuntime: Send + Sync {
    fn available(&self, resource: &InventoryResource) -> bool;
    fn open(&self, resource: &InventoryResource) -> Result<TerminalChannel, DeliveryError>;
}

pub trait TerminalTransport: Read + Write + Send {
    fn begin_frame(&mut self) -> io::Result<()>;
    fn output_ready(&mut self) -> io::Result<bool>;
    /// Optional nonblocking peek, never consume or wait for more output.
    fn peek_output(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}
pub struct TerminalChannel {
    pub observation: HostObservation,
    pub signature: [u8; 64],
    pub independent_host: [u8; 32],
    pub issuer: Box<dyn DispatchSigner + Send>,
    pub dispatch: Box<dyn DispatchSigner + Send>,
    pub observer: Box<dyn TerminalObserver + Send>,
    pub worker_key: [u8; 32],
    pub stream: Box<dyn TerminalTransport>,
}

pub struct OpenRequest {
    pub user: Uuid,
    pub account_expires: u64,
    pub resource: Uuid,
    pub visibility: Uuid,
    pub tool: Uuid,
    pub grant: Uuid,
    pub cols: u16,
    pub rows: u16,
}

struct Signer<'a>(&'a mut (dyn DispatchSigner + Send));
impl DispatchSigner for Signer<'_> {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }
    fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], DeliveryError> {
        self.0.sign(bytes)
    }
    fn sign_lease(&mut self, lease: &Lease) -> Result<[u8; 64], DeliveryError> {
        self.0.sign_lease(lease)
    }
    fn sign_lease_for(&mut self, lease: &Lease, operation: &ReadRequest) -> Result<[u8; 64], DeliveryError> {
        self.0.sign_lease_for(lease, operation)
    }
    fn sign_dispatch(&mut self, dispatch: &arcum_domain::typed_read::ReadDispatch) -> Result<[u8; 64], DeliveryError> {
        self.0.sign_dispatch(dispatch)
    }
}
fn now() -> Result<u64, DeliveryError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| DeliveryError::Clock)
}

pub struct Session {
    request: OpenRequest,
    context: ShipContext,
    resource: InventoryResource,
    open: SignedOpen,
    channel: Option<TerminalChannel>,
    tx: Codec,
    rx: Codec,
    expires: u64,
    cancelled: Arc<AtomicBool>,
}

fn workspace(
    registry: &ShipRuntimeRegistry,
    catalog: &Catalog<'_>,
    r: &OpenRequest,
    account_expires: u64,
) -> Result<(ShipContext, InventoryResource, u64), DeliveryError> {
    let n = now()?;
    if n >= account_expires.min(r.account_expires) {
        return Err(DeliveryError::Clock);
    }
    let (ctx, w) = registry.workspace_with_member(r.user, catalog, r.visibility, r.resource, n)?;
    let expires = workspace_expiry(&w, r, account_expires)?;
    Ok((ctx, w.resource, expires))
}

fn workspace_expiry(
    w: &arcum_store::ship_authority::workspace::Workspace,
    r: &OpenRequest,
    account_expires: u64,
) -> Result<u64, DeliveryError> {
    let checked = now()?;
    if w.resource.resource_type.id != "server"
        || checked
            >= account_expires
                .min(r.account_expires)
                .min(w.visibility_expires)
    {
        return Err(DeliveryError::Transport);
    }
    let limit = w
        .tools
        .iter()
        .find_map(|t| {
            (t.id == r.tool
                && t.operation == arcum_domain::typed_read::OperationKind::TerminalOpen
                && t.grants.contains(&r.grant)
                && matches!(t.availability, Availability::Candidate))
            .then_some(t.valid_until)
            .flatten()
        })
        .ok_or(DeliveryError::Transport)?;
    let expires = account_expires
        .min(r.account_expires)
        .min(w.visibility_expires)
        .min(limit)
        .min(
            w.server
                .as_ref()
                .and_then(|s| s.expires_at)
                .unwrap_or(u64::MAX),
        );
    if checked >= expires {
        return Err(DeliveryError::Clock);
    }
    Ok(expires)
}

impl Session {
    /// Admission and claim use native SSDB, never a cached workspace view.
    /// Returning from open only means the signed open was sent. The caller
    /// must wait for worker output before presenting a connected terminal.
    pub fn open(
        runtime: &dyn TerminalRuntime,
        registry: &ShipRuntimeRegistry,
        catalog: &Catalog<'_>,
        request: OpenRequest,
    ) -> Result<Self, DeliveryError> {
        let operation = ReadRequest::TerminalOpen {
            cols: request.cols,
            rows: request.rows,
        };
        operation
            .validate_payload(&[])
            .map_err(|_| DeliveryError::Receipt)?;
        let (context, resource, access_expires) =
            workspace(registry, catalog, &request, request.account_expires)?;
        if !runtime.available(&resource) {
            return Err(DeliveryError::Transport);
        }
        let mut channel = runtime.open(&resource)?;
        if channel.worker_key == [0; 32] || now()? >= access_expires {
            return Err(DeliveryError::Transport);
        }
        let c = &mut channel;
        let job = Uuid::new_v4();
        let query = ReadQuery {
            resource: resource.id,
            tool: request.tool,
            grant: request.grant,
            job,
            operation: &operation,
            observation: &c.observation,
            observation_signature: &c.signature,
            independent_host_identity: c.independent_host,
            allocation: None,
            now: now()?,
        };
        let resolved = registry.resolve_operation(&context, catalog, &query)?;
        let (_, sig) = resolved.admit_member_signed(&context, |current, issued_at| {
            if current.read_only
                || current.issuer_public_key != c.issuer.public_key()
                || current.issuer_public_key == c.dispatch.public_key()
            {
                return Err(DeliveryError::Signer);
            }
            let expires_at = current
                .valid_until
                .min(issued_at.saturating_add(current.max_lease_seconds.min(120)))
                .min(access_expires)
                .min(c.observation.expires)
                .min(c.observation.observed_at.saturating_add(120));
            if now()? >= expires_at || issued_at >= expires_at {
                return Err(DeliveryError::Clock);
            }
            let lease = Lease {
                binding: current.binding.clone(),
                nonce: Uuid::new_v4(),
                issued_at,
                expires_at,
            };
            arcum_domain::execution_authority::verify_exact_lease_scope(&lease, current, now()?)
                .map_err(|_| DeliveryError::Signer)?;
            let sig = c.issuer.sign_lease_for(&lease, &operation)?;
            verify_exact_lease(&lease, &sig, current, now()?).map_err(|_| DeliveryError::Signer)?;
            Ok((lease, sig))
        })?;
        let fresh = registry.resolve_operation(
            &context,
            catalog,
            &ReadQuery {
                now: now()?,
                ..query
            },
        )?;
        c.stream
            .begin_frame()
            .map_err(|_| DeliveryError::Transport)?;
        let open = native_delivery::send_terminal_open_member(
            &fresh,
            &context,
            Uuid::new_v4(),
            &sig,
            &mut Signer(c.dispatch.as_mut()),
            |d| c.observer.bind_dispatch(d),
            &mut c.stream,
        )?;
        let nonce = *open.dispatch.lease.nonce.as_bytes();
        let expires = open
            .dispatch
            .lease
            .expires_at
            .min(access_expires)
            .min(channel.observation.expires)
            .min(channel.observation.observed_at.saturating_add(120));
        Ok(Self {
            request,
            context,
            resource,
            open,
            channel: Some(channel),
            tx: Codec::new(Direction::ToConnector, nonce).map_err(|_| DeliveryError::Transport)?,
            rx: Codec::new(Direction::ToBridge, nonce).map_err(|_| DeliveryError::Transport)?,
            expires,
            cancelled: Arc::new(AtomicBool::new(false)),
        })
    }

    pub(crate) fn cancel_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    pub fn exchange(
        &mut self,
        registry: &ShipRuntimeRegistry,
        catalog: &Catalog<'_>,
        user: Uuid,
        account_expires: u64,
        input: Option<&Frame>,
    ) -> Result<Option<Frame>, DeliveryError> {
        let result = (|| {
            self.current(registry, catalog, user, account_expires)
                .inspect_err(|_| eprintln!("native console exchange preflight refused"))?;
            let c = self.channel.as_mut().ok_or(DeliveryError::Transport)?;
            if let Some(frame) = input {
                c.stream
                    .begin_frame()
                    .map_err(|_| DeliveryError::Transport)?;
                self.tx
                    .write(&mut c.stream, frame)
                    .map_err(|_| DeliveryError::Transport)?;
                if matches!(frame, Frame::Close) {
                    return Ok(Some(Frame::Closed));
                }
            }
            if !c
                .stream
                .output_ready()
                .map_err(|_| DeliveryError::Transport)?
            {
                return Ok(None);
            }
            c.stream
                .begin_frame()
                .map_err(|_| DeliveryError::Transport)?;
            let mut frame = self
                .rx
                .read(&mut c.stream)
                .map_err(|_| DeliveryError::Transport)?;
            if let Frame::Output(bytes) = &mut frame {
                use arcum_domain::terminal_wire::{HEADER, MAX_OUTPUT};
                let left = MAX_OUTPUT - bytes.len();
                if left != 0 && !self.cancelled.load(Ordering::Acquire) {
                    let mut buffer = [0u8; MAX_OUTPUT + HEADER];
                    let count = c
                        .stream
                        .peek_output(&mut buffer[..left + HEADER])
                        .map_err(|_| DeliveryError::Transport)?;
                    let ready = buffer.get(..count).ok_or(DeliveryError::Transport)?;
                    self.rx
                        .append_ready_output(&mut c.stream, ready, bytes)
                        .map_err(|_| DeliveryError::Transport)?;
                }
            }
            self.current(registry, catalog, user, account_expires)
                .inspect_err(|_| {
                    eprintln!("native console exchange output authorization refused")
                })?;
            Ok(Some(frame))
        })();
        if result.is_err() || matches!(&result, Ok(Some(Frame::Closed))) {
            self.close();
        }
        result
    }

    pub fn job(&self) -> Uuid {
        self.open.dispatch.lease.binding.job
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }

    fn current(
        &self,
        registry: &ShipRuntimeRegistry,
        catalog: &Catalog<'_>,
        user: Uuid,
        account_expires: u64,
    ) -> Result<(), DeliveryError> {
        if self.cancelled.load(Ordering::Acquire)
            || user != self.request.user
            || account_expires != self.request.account_expires
            || now()? >= self.expires.min(account_expires)
        {
            return Err(DeliveryError::Clock);
        }
        let channel = self.channel.as_ref().ok_or(DeliveryError::Transport)?;
        let (ctx, workspace, resolved) = registry.resolve_visible_terminal(
            user,
            catalog,
            self.request.visibility,
            &ReadQuery {
                resource: self.resource.id,
                tool: self.request.tool,
                grant: self.request.grant,
                job: self.job(),
                operation: &self.open.dispatch.operation,
                observation: &channel.observation,
                observation_signature: &channel.signature,
                independent_host_identity: channel.independent_host,
                allocation: None,
                now: now()?,
            },
        )?;
        workspace_expiry(&workspace, &self.request, account_expires)?;
        if ctx != self.context || workspace.resource != self.resource {
            return Err(DeliveryError::Transport);
        }
        let sig: [u8; 64] = self
            .open
            .lease_signature
            .as_slice()
            .try_into()
            .map_err(|_| DeliveryError::Signer)?;
        resolved.authorize_claimed_member_terminal(
            &ctx,
            &self.open.dispatch,
            &sig,
            &channel.worker_key,
        )?;
        if self.cancelled.load(Ordering::Acquire) || now()? >= self.expires.min(account_expires) {
            return Err(DeliveryError::Clock);
        }
        Ok(())
    }

    /// Each input/resize is fenced again. EOF, denied authority or an
    /// uncertain transport write destroys the stream; no replay or reconnect.
    pub fn send(
        &mut self,
        registry: &ShipRuntimeRegistry,
        catalog: &Catalog<'_>,
        user: Uuid,
        account_expires: u64,
        frame: &Frame,
    ) -> Result<(), DeliveryError> {
        let result = (|| {
            self.current(registry, catalog, user, account_expires)?;
            let c = self.channel.as_mut().ok_or(DeliveryError::Transport)?;
            c.stream
                .begin_frame()
                .map_err(|_| DeliveryError::Transport)?;
            self.tx
                .write(&mut c.stream, frame)
                .map_err(|_| DeliveryError::Transport)
        })();
        if result.is_err() || matches!(frame, Frame::Close) {
            self.close();
        }
        result
    }

    /// The provider supplies bounded reads. Recheck authority after I/O as
    /// well, so expired or revoked accounts never receive buffered output.
    pub fn receive(
        &mut self,
        registry: &ShipRuntimeRegistry,
        catalog: &Catalog<'_>,
        user: Uuid,
        account_expires: u64,
    ) -> Result<Frame, DeliveryError> {
        let result = (|| {
            self.current(registry, catalog, user, account_expires)?;
            let c = self.channel.as_mut().ok_or(DeliveryError::Transport)?;
            c.stream
                .begin_frame()
                .map_err(|_| DeliveryError::Transport)?;
            let frame = self
                .rx
                .read(&mut c.stream)
                .map_err(|_| DeliveryError::Transport)?;
            self.current(registry, catalog, user, account_expires)?;
            Ok(frame)
        })();
        if result.is_err() || matches!(&result, Ok(Frame::Closed)) {
            self.close();
        }
        result
    }

    /// Local disconnection is not an independently confirmed worker exit.
    /// Preserve the native job for reconciliation; never release its slot.
    pub fn close(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.channel.take();
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}
