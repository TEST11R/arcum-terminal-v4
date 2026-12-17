//! Separate, pinned ANP application channel. Only file control crosses it.
//! Neither Arcum Auth approvals nor caller-selected routing are serializable.
use super::*;
use crate::native_runtime::{open_private, read_private};
use arcum_domain::{destination_grant::GrantBinding, read_wire::Receipt};
use mh_sdk::worker::workflow::application::{
    configured_application_client, configured_application_server, ApplicationClientSession,
    ApplicationRoute, ApplicationServerSession, ApplicationStreamGrant, MAX_APPLICATION_BYTES,
    MAX_APPLICATION_CHUNK,
};
use std::net::SocketAddr;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    local: SocketAddr,
    peer: SocketAddr,
    local_pin_hex: String,
    peer_pin_hex: String,
    // Protected installed data-plane pins. Neither may sign control traffic.
    data_local_pin_hex: String,
    data_peer_pin_hex: String,
    identity_directory: PathBuf,
    passphrase_file: PathBuf,
    // Three distinct pre-issued route IDs per operation, in execution order.
    routes: [[Uuid; 3]; 2],
}

fn private_pair(a: SocketAddr, b: SocketAddr) -> bool {
    matches!((a,b),(SocketAddr::V4(x),SocketAddr::V4(y))
        if x.ip().is_private() && y.ip().is_private() && x.ip()!=y.ip()
        && x.port()!=0 && y.port()!=0)
}

impl Link {
    fn pins(&self) -> io::Result<([u8; 48], [u8; 48])> {
        let decode = |s: &str| -> io::Result<[u8; 48]> {
            if s.len() != 96 {
                return Err(refused());
            }
            hex::decode(s)
                .map_err(|_| refused())?
                .try_into()
                .map_err(|_| refused())
        };
        let a = decode(&self.local_pin_hex)?;
        let b = decode(&self.peer_pin_hex)?;
        let identity_pins = [
            a,
            b,
            decode(&self.data_local_pin_hex)?,
            decode(&self.data_peer_pin_hex)?,
        ];
        let ids = self.routes.iter().flatten().collect::<HashSet<_>>();
        if !private_pair(self.local, self.peer)
            || identity_pins.contains(&[0; 48])
            || identity_pins.into_iter().collect::<HashSet<_>>().len() != 4
            || ids.len() != 6
            || ids.iter().any(|id| id.is_nil())
            || !self.identity_directory.is_absolute()
            || self.identity_directory.canonicalize()? != self.identity_directory
        {
            return Err(refused());
        }
        Ok((a, b))
    }
}

// A separate wire type deliberately excludes Approve, raw tokens, generic
// Run, stop requests, and unsigned or worker-only completion responses.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Observe {
        resource: InventoryResource,
    },
    Bind {
        observation: Uuid,
        claim: OwnerClaim,
    },
    Close {
        binding: GrantBinding,
        reply: SignedReply,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Response {
    Fresh {
        worker_pid: NonZeroU32,
        observation: HostObservation,
        signature: Vec<u8>,
    },
    Queued(GrantBinding),
    Retired {
        receipt: Receipt,
        proof: closure::ClosureEvidence,
    },
}

fn transport<E>(_: E) -> DeliveryError {
    DeliveryError::Transport
}

fn route(connector: Uuid, step: usize, id: Uuid) -> Result<ApplicationRoute, DeliveryError> {
    let op = ["observe", "bind", "close"]
        .get(step)
        .ok_or(DeliveryError::Signer)?;
    ApplicationRoute::new(
        "terminal".into(),
        format!("file-{op}"),
        connector.simple().to_string(),
        *id.as_bytes(),
    )
    .map_err(transport)
}

fn checked_claim(
    pin: &RoutePin,
    claim: &OwnerClaim,
    index: usize,
    ts: u64,
) -> Result<GrantBinding, DeliveryError> {
    let d = &claim.dispatch;
    if !matches!(
        (index, &d.operation),
        (0, ReadRequest::FileStat { .. })
            | (
                1,
                ReadRequest::FileRead {
                    expected_identity: Some(_),
                    ..
                }
            )
    ) || !closure::scope::identified_read(d)
    {
        return Err(DeliveryError::Signer);
    }
    claim.verify(pin, AuthorityKind::Files, ts)?;
    let grant = GrantBinding::from_dispatch(d).ok_or(DeliveryError::Signer)?;
    if !grant.valid_at(ts) {
        return Err(DeliveryError::Clock);
    }
    Ok(grant)
}

async fn exchange(
    session: &mut ApplicationClientSession,
    r: ApplicationRoute,
    req: Request,
) -> Result<Response, DeliveryError> {
    let body = serde_json::to_vec(&req).map_err(transport)?;
    if body.len() > MAX_APPLICATION_BYTES {
        return Err(DeliveryError::Transport);
    }
    let mut stream = session
        .open_stream(&r, body.len(), MAX_APPLICATION_BYTES)
        .await
        .map_err(transport)?;
    let (tx, rx) = stream.split();
    for chunk in body.chunks(MAX_APPLICATION_CHUNK) {
        tx.write(chunk).await.map_err(transport)?;
    }
    tx.finish().map_err(transport)?;
    let mut bytes = Vec::new();
    let mut chunk = [0; MAX_APPLICATION_CHUNK];
    while let Some(n) = rx.read(&mut chunk).await.map_err(transport)? {
        bytes.extend_from_slice(&chunk[..n]);
    }
    let response = serde_json::from_slice(&bytes).map_err(transport)?;
    stream.complete().await.map_err(transport)?;
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Outbound {
    link: Link,
    server_name: String,
    worker_pid: NonZeroU32,
}

pub(super) struct Client<'a> {
    runtime: &'a tokio::runtime::Runtime,
    session: ApplicationClientSession,
    ids: [[Uuid; 3]; 2],
    pin: &'a RoutePin,
    key: [u8; 32],
    pub(super) worker_pid: NonZeroU32,
    index: usize,
    step: usize,
    fresh: Option<Uuid>,
    bound: Option<GrantBinding>,
}

impl<'a> Client<'a> {
    pub(super) fn connect(
        cfg: &Outbound,
        runtime: &'a tokio::runtime::Runtime,
        pin: &'a RoutePin,
        key: [u8; 32],
    ) -> io::Result<Self> {
        let link = &cfg.link;
        let (local, peer) = link.pins()?;
        let session = runtime.block_on(async {
            let c = configured_application_client(
                link.local,
                link.peer,
                cfg.server_name.clone(),
                &link.identity_directory,
                open_private(&link.passphrase_file, 4096)?,
                local,
                peer,
            )
            .map_err(|_| refused())?;
            tokio::time::timeout(MAX_IO, c.connect())
                .await
                .map_err(|_| refused())?
                .map_err(|_| refused())
        })?;
        Ok(Self {
            runtime,
            session,
            ids: link.routes,
            pin,
            key,
            worker_pid: cfg.worker_pid,
            index: 0,
            step: 0,
            fresh: None,
            bound: None,
        })
    }
    fn rpc(&mut self, step: usize, req: Request) -> Result<Response, DeliveryError> {
        if self.index >= 2 || step != self.step {
            return Err(DeliveryError::Signer);
        }
        let r = route(self.pin.connector, step, self.ids[self.index][step])?;
        self.step += 1;
        self.runtime.block_on(async {
            tokio::time::timeout(MAX_IO, exchange(&mut self.session, r, req))
                .await
                .map_err(transport)?
        })
    }
}

impl FileOwnerEvidence for Client<'_> {
    fn fresh(
        &mut self,
        resource: &InventoryResource,
    ) -> Result<FreshFileObservation, DeliveryError> {
        let Response::Fresh {
            worker_pid,
            observation,
            signature,
        } = self.rpc(
            0,
            Request::Observe {
                resource: resource.clone(),
            },
        )?
        else {
            return Err(DeliveryError::Signer);
        };
        if worker_pid != self.worker_pid || self.fresh == Some(observation.id) {
            return Err(DeliveryError::Signer);
        }
        self.fresh = Some(observation.id);
        Ok(FreshFileObservation {
            worker_pid,
            observation,
            signature: signature.try_into().map_err(transport)?,
        })
    }
    fn bind_claim(&mut self, claim: &OwnerClaim) -> bool {
        let Some(observation) = self.fresh else {
            return false;
        };
        let Ok(grant) = now().and_then(|ts| checked_claim(self.pin, claim, self.index, ts)) else {
            return false;
        };
        if !matches!(self.rpc(1,Request::Bind{observation,claim:claim.clone()}),Ok(Response::Queued(g)) if g==grant)
        {
            return false;
        }
        self.bound = Some(grant);
        true
    }
    fn independently_closed(&mut self, d: &ReadDispatch, reply: &SignedReply) -> bool {
        let Some(binding) = self.bound.take() else {
            return false;
        };
        if !binding.matches(d)
            || !now().is_ok_and(|ts| {
                binding.valid_at(ts) && reply.verify(d, &self.pin.observation_key, ts).is_ok()
            })
        {
            return false;
        }
        let Ok(Response::Retired { receipt, proof }) = self.rpc(
            2,
            Request::Close {
                binding,
                reply: reply.clone(),
            },
        ) else {
            return false;
        };
        if receipt != reply.receipt
            || !now().is_ok_and(|ts| {
                proof.verifies_persistent(&self.key, &self.pin.observation_key, d, reply, ts)
            })
        {
            return false;
        }
        self.index += 1;
        self.step = 0;
        true
    }
}

async fn receive(
    session: &mut ApplicationServerSession,
    r: ApplicationRoute,
    handle: impl FnOnce(Request) -> Result<Response, DeliveryError>,
) -> Result<(), DeliveryError> {
    let grant =
        ApplicationStreamGrant::new(r, MAX_APPLICATION_BYTES, MAX_APPLICATION_BYTES, MAX_IO)
            .map_err(transport)?;
    let mut stream = session.accept_stream(grant).await.map_err(transport)?;
    let (tx, rx) = stream.split();
    let mut bytes = Vec::new();
    let mut buf = [0; MAX_APPLICATION_CHUNK];
    while let Some(n) = rx.read(&mut buf).await.map_err(transport)? {
        bytes.extend_from_slice(&buf[..n]);
    }
    let request = serde_json::from_slice(&bytes).map_err(transport)?;
    let body = serde_json::to_vec(&handle(request)?).map_err(transport)?;
    if body.len() > MAX_APPLICATION_BYTES {
        return Err(DeliveryError::Transport);
    }
    for chunk in body.chunks(MAX_APPLICATION_CHUNK) {
        tx.write(chunk).await.map_err(transport)?;
    }
    tx.finish().map_err(transport)?;
    stream.complete().await.map_err(transport)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inbound {
    link: Link,
    ship: Uuid,
    pin: Pin,
    worker: Owner,
    evidence: Owner,
    closure_key: [u8; 32],
}

async fn pair(
    session: &mut ApplicationServerSession,
    cfg: &Link,
    pin: &RoutePin,
    worker: &DestinationGrantRoute,
    evidence: &Owner,
    key: [u8; 32],
) -> Result<(), DeliveryError> {
    let mut previous = None;
    for (index, ids) in cfg.routes.iter().enumerate() {
        let mut observer =
            configured::PinnedEvidence::new(evidence, Some(key), pin.observation_key)?;
        let mut fresh = None;
        receive(session, route(pin.connector, 0, ids[0])?, |request| {
            let Request::Observe { resource } = request else {
                return Err(DeliveryError::Signer);
            };
            if resource != pin.resource {
                return Err(DeliveryError::Signer);
            }
            let f = observer.fresh(&resource)?;
            if f.worker_pid != worker.worker_pid()
                || previous == Some(f.observation.id)
                || !observation_valid(pin, &f, now()?)
            {
                return Err(DeliveryError::Signer);
            }
            previous = Some(f.observation.id);
            let response = Response::Fresh {
                worker_pid: f.worker_pid,
                observation: f.observation.clone(),
                signature: f.signature.to_vec(),
            };
            fresh = Some(f);
            Ok(response)
        })
        .await?;
        let mut held = None;
        receive(session, route(pin.connector, 1, ids[1])?, |request| {
            let Request::Bind { observation, claim } = request else {
                return Err(DeliveryError::Signer);
            };
            let f = fresh.take().ok_or(DeliveryError::Signer)?;
            let ts = now()?;
            let g = checked_claim(pin, &claim, index, ts)?;
            if f.observation.id != observation
                || !observation_valid(pin, &f, ts)
                || !observer.bind_claim(&claim)
                || !observation_valid(pin, &f, now()?)
            {
                return Err(DeliveryError::Unconfirmed);
            }
            // A signed dispatch alone cannot queue a read. Local independent
            // custody must bind first. The worker revalidates current authority.
            let pending = worker.begin(&claim.dispatch)?;
            held = Some((pending, claim.dispatch, g.clone()));
            Ok(Response::Queued(g))
        })
        .await?;
        receive(session, route(pin.connector, 2, ids[2])?, |request| {
            let Request::Close { binding, reply } = request else {
                return Err(DeliveryError::Signer);
            };
            let (pending, d, expected) = held.take().ok_or(DeliveryError::Unconfirmed)?;
            if binding != expected || !binding.valid_at(now()?) {
                return Err(DeliveryError::Unconfirmed);
            }
            let receipt = pending.device_receipt(&reply, &pin.observation_key)?;
            let OwnerReply::Closure(proof) = observer.finish(&d, &reply)? else {
                return Err(DeliveryError::Unconfirmed);
            };
            if !proof.verifies_persistent(&key, &pin.observation_key, &d, &reply, now()?) {
                return Err(DeliveryError::Unconfirmed);
            }
            Ok(Response::Retired { receipt, proof })
        })
        .await?;
    }
    Ok(())
}

/// Serve one pre-authorized pair over an operator-configured private ANP
/// route. Any interruption retires the session without reconnect or replay.
pub fn serve(path: &Path) -> io::Result<()> {
    let cfg: Inbound = read_private(path, 65536)?;
    let pin = cfg.pin.route(cfg.ship)?;
    if !configured::distinct_identities(
        &[uid(), cfg.worker.uid, cfg.evidence.uid],
        &[cfg.worker.pid, cfg.evidence.pid],
        std::process::id(),
    ) || cfg.worker.socket == cfg.evidence.socket
        || pin.connector.is_nil()
        || !closure::valid_key(
            &cfg.closure_key,
            &[pin.observation_key, pin.issuer_key, pin.dispatch_key],
        )
    {
        return Err(refused());
    }
    let worker = DestinationGrantRoute::new(
        UnixPeerRoute::new(cfg.worker.socket, cfg.worker.uid, MAX_IO).map_err(|_| refused())?,
        cfg.worker.pid,
    );
    let link = &cfg.link;
    let (local, peer) = link.pins()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let server = configured_application_server(
            link.local,
            link.peer,
            &link.identity_directory,
            open_private(&link.passphrase_file, 4096)?,
            local,
            peer,
        )
        .map_err(|_| refused())?;
        let mut session = tokio::time::timeout(Duration::from_secs(90), server.accept())
            .await
            .map_err(|_| refused())?
            .map_err(|_| refused())?;
        let result = pair(
            &mut session,
            link,
            &pin,
            &worker,
            &cfg.evidence,
            cfg.closure_key,
        )
        .await;
        if result.is_ok() {
            let _ = session.wait_for_peer_close().await;
        }
        session.close();
        result.map_err(|_| refused())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn control_requires_two_distinct_private_hosts() {
        let a = "10.1.2.3:24001".parse().unwrap();
        assert!(private_pair(a, "172.20.1.2:24001".parse().unwrap()));
        for addr in [
            "0.0.0.0:80",
            "127.0.0.1:443",
            "10.1.2.3:42",
            "192.168.1.1:0",
            "203.0.113.1:443",
            "[::]:443",
        ] {
            assert!(!private_pair(a, addr.parse().unwrap()));
        }
    }
    #[test]
    fn separate_pins_and_six_one_use_routes_are_mandatory() {
        let mut link = Link {
            local: "10.1.2.3:24001".parse().unwrap(),
            peer: "10.1.2.4:24002".parse().unwrap(),
            local_pin_hex: "01".repeat(48),
            peer_pin_hex: "02".repeat(48),
            data_local_pin_hex: "03".repeat(48),
            data_peer_pin_hex: "04".repeat(48),
            identity_directory: std::env::current_dir().unwrap(),
            passphrase_file: PathBuf::new(),
            routes: std::array::from_fn(|_| std::array::from_fn(|_| Uuid::new_v4())),
        };
        assert!(link.pins().is_ok());
        link.data_peer_pin_hex = link.local_pin_hex.clone();
        assert!(link.pins().is_err());
        link.data_peer_pin_hex = "04".repeat(48);
        link.routes[1][2] = link.routes[0][0];
        assert!(link.pins().is_err());
    }

    #[test]
    fn control_wire_has_no_login_approval_or_legacy_grant() {
        for input in [
            r#"{"Approve":{}}"#,
            r#"{"Run":{}}"#,
            r#""Stop""#,
            r#"{"Bind":{}}"#,
        ] {
            assert!(serde_json::from_str::<Request>(input).is_err());
        }
        for input in [
            r#""Accepted""#,
            r#"{"Approval":{}}"#,
            r#"{"Retired":{"receipt":{}}}"#,
        ] {
            assert!(serde_json::from_str::<Response>(input).is_err());
        }
        let connector = Uuid::new_v4();
        for step in 0..3 {
            assert!(route(connector, step, Uuid::new_v4()).is_ok());
            assert!(route(connector, step, Uuid::nil()).is_err());
        }
        assert!(route(connector, 3, Uuid::new_v4()).is_err());
    }
}
