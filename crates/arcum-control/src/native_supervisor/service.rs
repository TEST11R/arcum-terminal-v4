//! Configured native supervisor. The independently pinned deployment owner
//! supplies live evidence and exact approvals; this process owns only native
//! policy verification and typed signing. No browser or worker is the owner.
use super::*;
pub mod destination;
pub mod owner_claim;
pub mod operation_approval;
pub mod owner;
use crate::native_provision::Pin;
use arcum_domain::{common_authority::Issuer, inventory::{RelationKind, RelationRule, ResourceType}, typed_read::ReadTool};
use arcum_store::{mapper::{Purpose, RackRoute}, route_registry::RouteRegistry};
use ed25519_dalek::SigningKey;
use std::{collections::HashSet, fs, os::unix::{fs::{FileTypeExt, MetadataExt, PermissionsExt}, net::UnixListener}, path::{Path, PathBuf}};

/// Private UID/PID-authenticated owner protocol, using the existing bounded
/// four-byte big-endian JSON framing. An Accepted reply is the trusted owner's
/// independent observation, never inferred from a worker's signed receipt.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OwnerRequest {
    Fresh {
        resource: InventoryResource,
        kind: AuthorityKind,
        #[serde(default, skip_serializing_if = "ClosureMode::is_legacy")]
        closure_mode: ClosureMode,
    },
    Approve { lease: Lease, operation: ReadRequest },
    Bind(owner_claim::OwnerClaim),
    Closed { dispatch: ReadDispatch, reply: SignedReply },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OwnerReply {
    Fresh { worker_pid: NonZeroU32, observation: HostObservation, signature: Vec<u8> },
    Approval { lease: Lease, operation: ReadRequest, expires_at: u64, access_token: String },
    Accepted,
    Closure(owner::closure::ClosureEvidence),
    Refused,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner { socket: PathBuf, uid: u32, pid: NonZeroU32 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule { source: ResourceType, target: ResourceType, kind: RelationKind }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile { seed: [u8; 32] }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket: PathBuf, bridge_uid: u32, bridge_pid: NonZeroU32,
    owner: Owner, kind: AuthorityKind, pin: Pin,
    #[serde(default)]
    closure_mode: ClosureMode,
    route: RackRoute, connection: PathBuf,
    types: Vec<ResourceType>, relations: Vec<Rule>, tools: Vec<ReadTool>, issuers: Vec<Issuer>,
    auth_config: PathBuf, issuer_key_file: PathBuf, dispatcher_key_file: PathBuf,
}
fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "independent supervisor configuration refused")
}
fn uid() -> u32 { rustix::process::geteuid().as_raw() }
fn distinct(a: u32, b: u32, c: u32) -> bool {
    independent_peer(a,b) && independent_peer(a,c) && independent_peer(b,c)
        && ![a,b,c].contains(&u32::MAX)
}
fn checked_key(path: &Path, expected: &[u8;32]) -> io::Result<Arc<SigningKey>> {
    let mut material: KeyFile = crate::native_runtime::read_private(path, 4096)?;
    let key = SigningKey::from_bytes(&material.seed);
    material.seed.fill(0);
    if &key.verifying_key().to_bytes() != expected || *expected == [0;32] { return Err(refused()); }
    Ok(Arc::new(key))
}
struct Signer(Arc<SigningKey>);
impl DispatchSigner for Signer {
    fn public_key(&self) -> [u8;32] { self.0.verifying_key().to_bytes() }
    fn sign(&mut self, _: &[u8]) -> Result<[u8;64], DeliveryError> { Err(DeliveryError::Signer) }
    fn sign_lease_for(&mut self, lease: &Lease, operation: &ReadRequest) -> Result<[u8;64], DeliveryError> {
        if !operation_shape_valid(lease, operation) { return Err(DeliveryError::Signer); }
        Ok(arcum_domain::sign_connector(&self.0, &lease.signing_bytes()))
    }
    fn sign_dispatch(&mut self, dispatch: &ReadDispatch) -> Result<[u8;64], DeliveryError> {
        let bytes = dispatch.signing_bytes().map_err(|_| DeliveryError::Signer)?;
        Ok(arcum_domain::sign_connector(&self.0, &bytes))
    }
}
type OwnerSession = Arc<Mutex<Option<Wire>>>;
fn owner_exchange(session: &OwnerSession, request: &OwnerRequest) -> Result<OwnerReply, DeliveryError> {
    let mut lock = session.lock().map_err(|_| DeliveryError::Transport)?;
    let result = (|| {
        let wire = lock.as_mut().ok_or(DeliveryError::Transport)?;
        wire.send(request)?;
        wire.receive()
    })();
    if result.is_err() { lock.take(); }
    result
}
fn owner_approval(session: &OwnerSession, lease: &Lease, operation: &ReadRequest) -> Result<ApprovedMemberOperation, DeliveryError> {
    let OwnerReply::Approval { lease, operation, expires_at, access_token } =
        owner_exchange(session, &OwnerRequest::Approve { lease: lease.clone(), operation: operation.clone() })?
    else { return Err(DeliveryError::Signer); };
    Ok(ApprovedMemberOperation { lease, operation, expires_at, access_token })
}
struct Observer(OwnerSession);
impl TerminalObserver for Observer {
    fn bind_dispatch(&mut self, _: &ReadDispatch) -> bool {
        // No legacy unsigned request for the deployment owner.
        false
    }
    fn bind_authenticated_dispatch(&mut self, dispatch: &ReadDispatch,
        lease_signature: &[u8;64], dispatch_signature: &[u8;64]) -> bool {
        let claim = owner_claim::OwnerClaim {
            dispatch: dispatch.clone(),
            lease_signature: lease_signature.to_vec(),
            dispatch_signature: dispatch_signature.to_vec(),
        };
        matches!(owner_exchange(&self.0, &OwnerRequest::Bind(claim)), Ok(OwnerReply::Accepted))
    }
    fn independently_closed(&mut self, dispatch: &ReadDispatch, reply: &SignedReply) -> bool {
        matches!(owner_exchange(&self.0, &OwnerRequest::Closed { dispatch: dispatch.clone(), reply: reply.clone() }), Ok(OwnerReply::Accepted))
    }
}
struct SocketGuard { path: PathBuf, dev: u64, ino: u64 }
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket() && m.dev()==self.dev && m.ino()==self.ino) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn bind(path: &Path) -> io::Result<(UnixListener, SocketGuard)> {
    let parent = path.parent().ok_or_else(refused)?;
    if !path.is_absolute() || parent.canonicalize()? != parent || path.symlink_metadata().is_ok() { return Err(refused()); }
    for dir in parent.ancestors() {
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.mode() & 0o022 != 0 || (m.uid()!=0 && m.uid()!=uid()) { return Err(refused()); }
    }
    let info = fs::metadata(parent)?;
    if info.uid()!=uid() || info.mode() & 0o007 != 0 { return Err(refused()); }
    let listener = UnixListener::bind(path)?;
    let m = fs::symlink_metadata(path)?;
    let guard = SocketGuard { path: path.into(), dev: m.dev(), ino: m.ino() };
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok((listener,guard))
}
/// Blocking normal executable entrypoint; owns a separate Auth runtime.
pub fn serve(path: &Path) -> io::Result<()> {
    let cfg: Config = crate::native_runtime::read_private(path, 262144)?;
    if !distinct(uid(), cfg.bridge_uid, cfg.owner.uid)
        || cfg.bridge_pid == cfg.owner.pid || cfg.bridge_pid.get()==std::process::id() || cfg.owner.pid.get()==std::process::id()
        || !cfg.closure_mode.permits(cfg.kind)
        || cfg.socket==cfg.owner.socket || cfg.issuer_key_file==cfg.dispatcher_key_file
        || cfg.route.scope.purpose != Purpose::TenantAuthority
        || cfg.types.is_empty() || cfg.types.len()>128 || cfg.relations.len()>256 || cfg.tools.len()>256 || cfg.issuers.len()>32
    { return Err(refused()); }
    let scope = cfg.route.scope;
    let pin = cfg.pin.route(scope.tenant)?;
    let keys = [pin.observation_key,pin.issuer_key,pin.dispatch_key];
    if keys.contains(&[0;32]) || keys[0]==keys[1] || keys[0]==keys[2] || keys[1]==keys[2] { return Err(refused()); }
    let types: HashSet<_> = cfg.types.into_iter().collect();
    let relations: HashSet<_> = cfg.relations.into_iter().map(|r| RelationRule { source:r.source,target:r.target,kind:r.kind }).collect();
    if !types.contains(&pin.resource.resource_type)
        || relations.iter().any(|r| !types.contains(&r.source) || !types.contains(&r.target))
        || cfg.tools.iter().any(|t| !types.contains(&t.resource_type))
        || cfg.issuers.iter().any(|i| i.ship!=scope.tenant)
    { return Err(refused()); }
    let routes = RouteRegistry::validate(vec![cfg.route]).map_err(|_| refused())?;
    let _ = crate::native_runtime::open_private(&cfg.connection, 262144)?;
    let registry = ShipRuntimeRegistry::open(&routes,scope,&cfg.connection).map_err(|_| refused())?;
    let capabilities = match cfg.kind {
        AuthorityKind::Files => &[Capability::FilesRead,Capability::FilesWrite][..],
        AuthorityKind::Console => &[Capability::TerminalOpen][..],
    };
    pin.verify_registry(&registry,capabilities).map_err(|_| refused())?;
    let issuer = checked_key(&cfg.issuer_key_file,&pin.issuer_key)?;
    let dispatcher = checked_key(&cfg.dispatcher_key_file,&pin.dispatch_key)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(1).build()?;
    let auth_cfg = crate::native_runtime::read_private(&cfg.auth_config,65536)?;
    let auth = ArcumAuthMemberApproval {
        auth: crate::arcum_auth_identity::ArcumAuth::configured(auth_cfg,scope.tenant,String::new())?,
        approvals: ApprovalSource::Delegated, ship:scope.tenant, runtime:rt.handle().clone(),
    };
    let owner_route = UnixPeerRoute::new(cfg.owner.socket,cfg.owner.uid,MAX_IO).map_err(|_| refused())?;
    let (listener,_guard) = bind(&cfg.socket)?;
    for stream in listener.incoming() {
        let stream=stream?;
        let session: OwnerSession=Arc::new(Mutex::new(None));
        let policy=NativeMemberPolicy {
            registry:&registry, catalog:Catalog {types:&types,relations:&relations,tools:&cfg.tools,issuers:&cfg.issuers},
            pin:&pin, authenticate:|lease:&Lease,op:&ReadRequest| auth.authenticate_using(&registry,lease,op,||owner_approval(&session,lease,op)),
        };
        let result=serve_peer(stream,cfg.bridge_uid,cfg.bridge_pid,&pin,cfg.kind,cfg.closure_mode,&policy,|resource| {
            let wire=Wire::new(owner_route.open_pinned(Some(cfg.owner.pid))?);
            *session.lock().map_err(|_| DeliveryError::Transport)?=Some(wire);
            let OwnerReply::Fresh {worker_pid,observation,signature} =
                owner_exchange(&session,&OwnerRequest::Fresh {
                    resource:resource.clone(),kind:cfg.kind,closure_mode:cfg.closure_mode,
                })?
            else { return Err(DeliveryError::Signer); };
            Ok(AuthorityMaterial { worker_pid,observation,
                signature:signature.try_into().map_err(|_|DeliveryError::Signer)?,
                issuer:Box::new(Signer(issuer.clone())),dispatch:Box::new(Signer(dispatcher.clone())),
                observer:Box::new(Observer(session.clone())),
            })
        });
        if result.is_err() { eprintln!("independent supervisor session refused or uncertain"); }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_fresh_wire_is_unchanged_and_signed_mode_is_explicit() {
        let resource = InventoryResource {
            id: uuid::Uuid::new_v4(), ship_id: uuid::Uuid::new_v4(),
            resource_type: ResourceType { id: "server".into(), version: 1 },
            name: "fixture".into(), revision: 1,
        };
        let expected = serde_json::json!({"Fresh": {"resource": &resource, "kind": "Files"}});
        let legacy = OwnerRequest::Fresh {
            resource: resource.clone(), kind: AuthorityKind::Files, closure_mode: ClosureMode::Legacy,
        };
        assert_eq!(serde_json::to_value(legacy).unwrap(), expected);
        assert!(matches!(serde_json::from_value::<OwnerRequest>(expected.clone()).unwrap(),
            OwnerRequest::Fresh { closure_mode: ClosureMode::Legacy, .. }));
        let signed = OwnerRequest::Fresh {
            resource, kind: AuthorityKind::Files, closure_mode: ClosureMode::Signed,
        };
        let signed = serde_json::to_value(signed).unwrap();
        assert_ne!(signed, expected);
        assert_eq!(signed["Fresh"]["closure_mode"], "signed");
        assert!(matches!(serde_json::from_value::<Request>(signed).unwrap(),
            Request::Fresh { closure_mode: ClosureMode::Signed, .. }));
    }

    #[test]
    fn independent_owner_and_typed_protocol() {
        assert!(distinct(1001,1002,1003));
        assert!(!distinct(1001,1002,1002));
        assert!(!distinct(1001,1002,1001));
        assert!(!distinct(1001,1002,0));
        assert!(serde_json::from_str::<OwnerRequest>(r#"{"Sign":{"bytes":[1]}}"#).is_err());
        assert!(serde_json::from_str::<OwnerReply>(r#""Accepted""#).is_ok());
    }
}
