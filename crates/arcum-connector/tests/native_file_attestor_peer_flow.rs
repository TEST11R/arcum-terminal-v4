#![cfg(all(feature = "live", target_os = "linux"))]
use arcum_connector::{
    file_attestor::{issue_claimed_file_authority, FileAttestorPins, FileAttestorSigner},
    read_worker::{
        serve_unix, AttestedAuthorityLoader, AttestedLocalAuthority, AuthorityProofSource, Device,
        DeviceSigner, WorkerError,
    },
};
use arcum_control::{
    native_delivery::{DeliveryError, DispatchSigner, TerminalObserver},
    native_files::{Channel, FileRuntime},
};
use arcum_domain::{
    common_authority::Issuer,
    inventory::{InventoryResource, ResourceType},
    typed_read::{ReadRequest, ReadTool},
};
use arcum_domain::{read_wire, typed_read::ReadDispatch};
use arcum_store::ship_authority::runtime_registry::{
    observation_bytes, Catalog, HostObservation, ShipRuntimeRegistry,
};
use arcum_store::{mapper::*, StoreError, ENROLL_POLICY};
use ed25519_dalek::{Signer, SigningKey};
use libssdb::client::{Endpoint, ScalarRef, Session};
use std::collections::HashSet;
use std::{
    fs,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

struct SignerKey(SigningKey);
impl FileAttestorSigner for SignerKey {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign_authority(&mut self, bytes: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(self.0.sign(bytes).to_bytes())
    }
}
struct WorkerKey(SigningKey);
impl DeviceSigner for WorkerKey {
    fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(self.0.sign(bytes).to_bytes())
    }
}
struct NativeProof<F>(F);
impl<F> AuthorityProofSource for NativeProof<F>
where
    F: FnMut(&ReadDispatch, &[u8; 64], &[u8; 64]) -> Result<AttestedLocalAuthority, WorkerError>,
{
    fn fetch_proof(
        &mut self,
        d: &ReadDispatch,
        lease: &[u8; 64],
        dispatch: &[u8; 64],
    ) -> Result<AttestedLocalAuthority, WorkerError> {
        self.0(d, lease, dispatch)
    }
}

fn run(bin: &Path, args: &[&str]) {
    let out = Command::new(bin).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} failed: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
}
struct Engine {
    bin: PathBuf,
    db: PathBuf,
    process: Option<Child>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(mut child) = self.process.take() {
            let _ = Command::new(&self.bin)
                .args(["stop", self.db.to_str().unwrap()])
                .output();
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if child.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
fn route(tenant: Uuid, e: &Endpoint) -> RackRoute {
    RackRoute {
        scope: ScopeKey {
            tenant,
            purpose: Purpose::TenantAuthority,
            policy_revision: 1,
        },
        visibility: Visibility::Private,
        protection: Protection::Protected,
        identity: RackIdentity::from_endpoint(e),
    }
}

#[test]
fn native_disposable_file_flow() {
    use arcum_domain::{
        common_authority::Target, enrollment::InstallClaim, execution_authority::Capability,
    };
    use arcum_store::{
        route_registry::RouteRegistry,
        ship_authority::{
            access::{GrantManager, GrantRequest, ShipAccessStore},
            enrollment::ShipEnrollmentStore,
            runtime_registry::{Catalog, ShipRuntimeRegistry},
            ShipAuthorityReader, FENCE_ID, MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE,
        },
    };
    use std::collections::HashSet;
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("ARCUM_SSDB_BIN"));
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").unwrap()).join(format!(
        "claim-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    let mut args = vec![
        "enroll".to_string(),
        dbs.into(),
        "ship".into(),
        "private".into(),
    ];
    args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
    run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
    let mut table = vec!["table", dbs, "ship", "create", MEMBERSHIP_TABLE];
    table.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &table);
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(parent.join("engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        ),
    };
    let connection = db.join("apps/ship/connection");
    let ep = Endpoint::read(&connection).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ep.socket.exists() {
        assert!(engine
            .process
            .as_mut()
            .unwrap()
            .try_wait()
            .unwrap()
            .is_none());
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(50));
    }
    let ship = Uuid::new_v4();
    let user = Uuid::new_v4();
    let mid = Uuid::new_v4();
    let r = route(ship, &ep);
    let s = Session::open(&connection).unwrap();
    let t = s.bind(MEMBERSHIP_TABLE).unwrap();
    let ship_text = ship.to_string();
    let mid_text = mid.to_string();
    let user_text = user.to_string();
    t.insert(
        *Uuid::new_v4().as_bytes(),
        2,
        &[
            ScalarRef::Text(&mid_text),
            ScalarRef::Text(&ship_text),
            ScalarRef::Text(&user_text),
            ScalarRef::Text("MASTER"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
    )
    .unwrap();
    t.insert(
        *Uuid::new_v4().as_bytes(),
        1,
        &[
            ScalarRef::Text(FENCE_ID),
            ScalarRef::Text(&ship_text),
            ScalarRef::Text("3"),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
    )
    .unwrap();

    use arcum_domain::{
        common_authority::{ExecutionPolicy, Issuer},
        execution_authority::{Lease, Mode},
        inventory::ResourceType,
        typed_read::{OperationKind, ReadRequest, ReadTool},
    };
    use arcum_store::ship_authority::{
        leases::{CancelGrant, Phase},
        operating_policy::ShipPolicyStore,
        runtime_registry::{
            observation_bytes, HostObservation, ReadQuery, RegistryGrant, RuntimeBinding,
        },
    };
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let uid = Uuid::new_v4;
    // This mode transition occurs only on the disposable RACK, using normal
    // policy APIs and the resulting exact scope/revision.
    let go_mode = |mut route: RackRoute, mode, init| {
        let routes = RouteRegistry::validate(vec![route]).unwrap();
        let ctx = ShipAuthorityReader::open(&routes, route.scope, &connection)
            .unwrap()
            .memberships(route.scope)
            .unwrap()
            .select(user)
            .unwrap();
        let p = ShipPolicyStore::open(&routes, route.scope, &connection).unwrap();
        let fence = if init {
            p.initialization_fence(&ctx).unwrap()
        } else {
            p.load(&ctx).unwrap().1
        };
        route.scope = p
            .set_mode(&ctx, fence, uid(), mode, uid(), true, now())
            .unwrap()
            .scope;
        route
    };
    let r = go_mode(go_mode(r, Mode::Locked, true), Mode::Ready, false);
    let routes = RouteRegistry::validate(vec![r]).unwrap();
    let ctx = ShipAuthorityReader::open(&routes, r.scope, &connection)
        .unwrap()
        .memberships(r.scope)
        .unwrap()
        .select(user)
        .unwrap();
    let access = ShipAccessStore::open(&routes, r.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&routes, r.scope, &connection).unwrap();
    let enrollment = ShipEnrollmentStore::open(&routes, r.scope, &connection).unwrap();
    let device = arcum_domain::generate_connector_key();
    let issuer_key = arcum_domain::generate_connector_key();
    let issued = now();
    let token = enrollment
        .issue_install(&ctx, None, true, false, issued + 600, issued)
        .unwrap();
    let mut c = InstallClaim {
        token,
        name: "disposable-authority-fixture".into(),
        existing_resource: None,
        request: uid(),
        generation_id: uid(),
        connector: uid(),
        public_key: device.verifying_key().to_bytes(),
        signature: Vec::new(),
    };
    c.signature = arcum_domain::sign_connector(&device, &c.signing_bytes().unwrap()).to_vec();
    let registered = enrollment.redeem_install(c, now()).unwrap();
    let rid = registered.resource;
    let connector = registered.receipt.connector;
    let generation = registered.receipt.generation;
    let resource_type = ResourceType {
        id: "server".into(),
        version: 1,
    };
    let types = HashSet::from([resource_type.clone()]);
    let relations = HashSet::new();
    let tools = [
        OperationKind::DirectoryList,
        OperationKind::FileStat,
        OperationKind::FileRead,
    ]
    .map(|kind| ReadTool {
        id: uid(),
        resource_type: resource_type.clone(),
        version: 1,
        adapter: uid(),
        adapter_version: 1,
        kind,
        active: true,
    });
    let issuers = [Issuer {
        id: uid(),
        ship,
        generation: 1,
        public_key: issuer_key.verifying_key().to_bytes(),
        expires: now() + 600,
        active: true,
    }];
    let cat = Catalog {
        types: &types,
        relations: &relations,
        tools: &tools,
        issuers: &issuers,
    };
    let (inventory, fence) = runtime.inventory_snapshot(&ctx, &cat).unwrap();
    let resource = inventory
        .into_iter()
        .find(|r| r.record.id == rid)
        .unwrap()
        .record;
    let host_identity = [35; 32];
    let g = RegistryGrant {
        id: uid(),
        ship,
        membership: mid,
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        resource: Some(rid),
        revision: 1,
        expires: now() + 600,
        active: true,
    };
    runtime
        .put_binding(
            &ctx,
            fence,
            &g,
            &cat,
            uid(),
            RuntimeBinding {
                id: uid(),
                ship,
                resource: rid,
                revision: 1,
                resource_revision: resource.revision,
                connector,
                generation,
                host_identity,
                issuer: issuers[0].clone(),
                active: true,
                policies: vec![ExecutionPolicy {
                    ship,
                    resource: rid,
                    capability: Capability::FilesRead,
                    revision: 1,
                    policy_revision: ctx.policy_revision(),
                    max_lease_seconds: 120,
                    concurrency_limit: 1,
                    maintenance_allowed: false,
                    active: true,
                }],
            },
            None,
            now(),
        )
        .unwrap();
    let manager = GrantManager {
        id: uid(),
        ship,
        membership: mid,
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        revision: 1,
        target: Target::Ship,
        capabilities: vec![Capability::FilesRead, Capability::InventoryRead],
        expires: now() + 600,
        active: true,
    };
    let grant = access
        .issue_member_grant(
            &ctx,
            access.authority_fence(&ctx).unwrap(),
            &manager,
            &[resource.clone()],
            uid(),
            GrantRequest {
                id: uid(),
                user,
                target: Target::Resource(rid),
                capability: Capability::FilesRead,
                expires: now() + 480,
            },
            now(),
        )
        .unwrap();

    if let Some(config_dir) = std::env::var_os("ARCUM_FILE_HTTP_CONFIG") {
        let visibility_grant = access
            .issue_member_grant(
                &ctx,
                access.authority_fence(&ctx).unwrap(),
                &manager,
                &[resource.clone()],
                uid(),
                GrantRequest {
                    id: uid(),
                    user,
                    target: Target::Resource(rid),
                    capability: Capability::InventoryRead,
                    expires: now() + 480,
                },
                now(),
            )
            .unwrap();
        use std::os::unix::fs::DirBuilderExt;
        let file_root = parent.join("http-private-files");
        let journal = parent.join("http-worker-journal");
        for p in [&file_root, &journal] {
            fs::DirBuilder::new().mode(0o700).create(p).unwrap();
        }
        fs::write(
            file_root.join("owner-fixture.txt"),
            b"private native HTTP fixture",
        )
        .unwrap();
        exercise_http(
            Path::new(&config_dir),
            r,
            &connection,
            HttpFixture {
                resource,
                route: r,
                connection: connection.clone(),
                user,
                types,
                tools: tools.to_vec(),
                issuers: issuers.to_vec(),
                connector,
                generation,
                host: host_identity,
                device,
                issuer: issuer_key,
                dispatcher: arcum_domain::generate_connector_key(),
                attestor: arcum_domain::generate_connector_key(),
                file_root,
                journal,
            },
            visibility_grant.id,
            grant.id,
        );
        return;
    }

    let op = ReadRequest::DirectoryList {
        path: None,
        max_entries: 8,
    };
    let job = uid();
    let resolve = || {
        let t = now();
        let host = HostObservation {
            id: uid(),
            ship,
            resource: rid,
            connector,
            generation,
            host_identity,
            observed_at: t,
            expires: t + 120,
        };
        let sig = arcum_domain::sign_connector(&device, &observation_bytes(&host));
        runtime
            .resolve_read(
                &ctx,
                &cat,
                &ReadQuery {
                    resource: rid,
                    tool: tools[0].id,
                    grant: grant.id,
                    job,
                    operation: &op,
                    observation: &host,
                    observation_signature: &sig,
                    independent_host_identity: host_identity,
                    allocation: None,
                    now: t,
                },
            )
            .unwrap()
    };
    let resolved = resolve();
    let current = resolved.prepare_member(&ctx).unwrap();
    let t = now();
    let lease = Lease {
        binding: current.binding,
        nonce: uid(),
        issued_at: t,
        expires_at: current.valid_until.min(t + 90),
    };
    let sig = arcum_domain::sign_connector(&issuer_key, &lease.signing_bytes());
    resolved.admit_member(&ctx, &lease, &sig).unwrap();
    let dispatch = resolve().claim_member(&ctx, uid(), &sig).unwrap();
    let checked = resolve()
        .authorize_claimed_member_read(&ctx, &dispatch, &sig)
        .unwrap();
    assert_eq!(checked.binding, lease.binding);
    let (snap, record, pin, tool, bound, policy, checked_at) = resolve()
        .claimed_file_snapshot(&ctx, &dispatch, &sig)
        .unwrap()
        .into_parts();
    assert_eq!(snap.binding, lease.binding);
    assert_eq!(record.id, rid);
    assert_eq!(pin, tools[0]);
    assert_eq!(tool.id, tools[0].id);
    assert_eq!(bound.connector, connector);
    assert_eq!(bound.generation, generation);
    assert_eq!(policy.capability, Capability::FilesRead);
    assert!(checked_at >= dispatch.claimed_at && checked_at < lease.expires_at);

    let dispatcher = arcum_domain::generate_connector_key();
    let mut attestor = SignerKey(arcum_domain::generate_connector_key());
    let attestor_public = attestor.0.verifying_key().to_bytes();
    let pins = FileAttestorPins {
        dispatcher_key: dispatcher.verifying_key().to_bytes(),
        dispatcher_expires_at: now() + 60,
        worker_key: device.verifying_key().to_bytes(),
    };
    let dispatch_signature =
        arcum_domain::sign_connector(&dispatcher, &dispatch.signing_bytes().unwrap());
    let mut wrong = dispatch_signature;
    wrong[0] ^= 1;
    assert!(matches!(
        issue_claimed_file_authority(
            &resolve(),
            &ctx,
            &dispatch,
            &sig,
            &wrong,
            &pins,
            &mut attestor
        ),
        Err(WorkerError::Signature)
    ));
    let (mut control, mut connector_stream) = UnixStream::pair().unwrap();
    let envelope = read_wire::SignedDispatch {
        dispatch: dispatch.clone(),
        lease_signature: sig.to_vec(),
        dispatch_signature: dispatch_signature.to_vec(),
        payload: Vec::new(),
    };
    use std::os::unix::fs::DirBuilderExt;
    let data = parent.join("private-files");
    let journal = parent.join("connector-journal");
    for p in [&data, &journal] {
        fs::DirBuilder::new().mode(0o700).create(p).unwrap();
    }
    fs::write(data.join("owner-fixture.txt"), b"private native fixture").unwrap();
    let descriptor = Device {
        ship,
        resource: rid,
        connector,
        generation,
        host_identity,
        public_key: pins.worker_key,
        journal: &journal,
        file_root: Some(&data),
        write_root: None,
    };
    let worker_uid = unsafe { libc::geteuid() };
    assert_ne!(worker_uid, 0);
    control
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let mut attestations = 0;
    let proof_source = NativeProof(
        |received: &ReadDispatch, received_lease: &[u8; 64], received_dispatch: &[u8; 64]| {
            attestations += 1;
            issue_claimed_file_authority(
                &resolve(),
                &ctx,
                received,
                received_lease,
                received_dispatch,
                &pins,
                &mut attestor,
            )
        },
    );
    let mut loader =
        AttestedAuthorityLoader::new(proof_source, attestor_public, pins.worker_key).unwrap();
    let mut signer = WorkerKey(device.clone());
    read_wire::send_dispatch(&mut control, &envelope).unwrap();
    serve_unix(
        &mut connector_stream,
        worker_uid,
        &descriptor,
        &mut loader,
        &mut signer,
    )
    .unwrap();
    drop(loader);
    assert_eq!(attestations, 1);
    let reply = read_wire::receive_reply(&mut control).unwrap();
    resolve().verify_reply(&reply, now()).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&reply.output).unwrap();
    assert_eq!(
        json["entries"],
        serde_json::json!([{"name":"owner-fixture.txt","kind":"file"}])
    );
    let lease_store = runtime.lease_store();
    let (before_cancel, fence) = lease_store.inspect(&ctx, job, false).unwrap();
    let cancel = lease_store
        .request_cancel(
            &ctx,
            fence,
            uid(),
            &CancelGrant {
                id: uid(),
                ship,
                membership: mid,
                membership_revision: ctx.membership_revision(),
                policy_revision: ctx.policy_revision(),
                job,
                revision: 1,
                expires: now() + 60,
                active: true,
            },
            before_cancel.revision,
            now(),
        )
        .unwrap();
    assert_eq!(cancel.phase, Phase::CancelRequested);
    assert!(matches!(
        resolve().authorize_claimed_member_read(&ctx, &dispatch, &sig),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        resolve().claimed_file_snapshot(&ctx, &dispatch, &sig),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        issue_claimed_file_authority(
            &resolve(),
            &ctx,
            &dispatch,
            &sig,
            &dispatch_signature,
            &pins,
            &mut attestor,
        ),
        Err(WorkerError::Authority)
    ));
    println!("PASS received signatures drove native SSDB attestation; non-root signed directory listing, verified reply and cancel denial");
}

const ORIGIN: &str = "https://bridge-fixture.invalid";

fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct HttpSigningKey(SigningKey);
impl DispatchSigner for HttpSigningKey {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], DeliveryError> {
        Ok(self.0.sign(bytes).to_bytes())
    }
}

// This owner retains the exact disposable Child before and after dispatch.
// The trusted delivery hook pins it before the socket is connected.
struct FixtureWorker {
    child: Option<Child>,
    attestor: Option<Child>,
    bound: Option<arcum_control::native_delivery::LocalWorkerClosure>,
    path: PathBuf,
}
impl Drop for FixtureWorker {
    fn drop(&mut self) {
        if let Some(mut child) = self
            .child
            .take()
            .or_else(|| self.bound.take().map(|b| b.into_child()))
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut child) = self.attestor.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}
impl TerminalObserver for FixtureWorker {
    fn bind_dispatch(&mut self, d: &ReadDispatch) -> bool {
        if self.bound.is_some() {
            return false;
        }
        let Some(child) = self.child.take() else {
            return false;
        };
        match arcum_control::native_delivery::LocalWorkerClosure::new(
            child,
            d,
            Duration::from_secs(3),
        ) {
            Ok(bound) => {
                self.bound = Some(bound);
                true
            }
            Err((_, child)) => {
                self.child = Some(child);
                false
            }
        }
    }
    fn independently_closed(&mut self, d: &ReadDispatch, reply: &read_wire::SignedReply) -> bool {
        if !self
            .bound
            .as_mut()
            .is_some_and(|bound| bound.independently_closed(d, reply))
        {
            return false;
        }
        let Some(attestor) = self.attestor.as_mut() else {
            return false;
        };
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            match attestor.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
                _ => return false,
            }
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestorFixture {
    resource: InventoryResource,
    route: RackRoute,
    connection: PathBuf,
    user: Uuid,
    types: HashSet<ResourceType>,
    tools: Vec<ReadTool>,
    issuers: Vec<Issuer>,
    observation: HostObservation,
    observation_signature: Vec<u8>,
    dispatcher_public: [u8; 32],
    worker_public: [u8; 32],
    attestor_seed: [u8; 32],
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildFixture {
    resource: InventoryResource,
    connector: Uuid,
    generation: u64,
    host_identity: [u8; 32],
    device_seed: [u8; 32],
    attestor_public: [u8; 32],
    attestor_pid: std::num::NonZeroU32,
    bridge_pid: std::num::NonZeroU32,
    file_root: PathBuf,
    journal: PathBuf,
}

fn fixture_listener(path: &Path, kind: &str) -> UnixStream {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let sock = path.with_file_name(format!("{kind}.sock"));
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(path.with_file_name(format!("{kind}.ready")), b"ready").unwrap();
    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
}

fn peer_is(stream: &UnixStream, uid: u32, pid: std::num::NonZeroU32) -> bool {
    use std::os::fd::AsRawFd;
    let mut info = libc::ucred {
        pid: -1,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ok = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut info as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    ok == 0
        && size as usize == std::mem::size_of::<libc::ucred>()
        && info.uid == uid
        && u32::try_from(info.pid).ok() == Some(pid.get())
}

fn read_fixture<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    let bytes = fs::read(path).unwrap();
    fs::remove_file(path).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
#[ignore = "entry point for isolated attestor fixture"]
fn native_http_attestor_child() {
    use arcum_connector::file_authority_channel::{serve_read_only_unix, FileAttestorPeer};
    use arcum_store::{route_registry::RouteRegistry, ship_authority::runtime_registry::ReadQuery};
    let Some(config) = std::env::var_os("ARCUM_NATIVE_FILE_ATTESTOR_FIXTURE") else {
        return;
    };
    let config = PathBuf::from(config);
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let cfg: AttestorFixture = read_fixture(&config);
    let mut stream = fixture_listener(&config, "attestor");
    let pid = fs::read_to_string(config.with_file_name("worker.pid"))
        .unwrap()
        .parse::<std::num::NonZeroU32>()
        .unwrap();
    let expected_worker = FileAttestorPeer::new(uid, pid.get()).unwrap();
    let route = RouteRegistry::validate(vec![cfg.route]).unwrap();
    let registry = ShipRuntimeRegistry::open(&route, cfg.route.scope, &cfg.connection).unwrap();
    let pins = FileAttestorPins {
        dispatcher_key: cfg.dispatcher_public,
        dispatcher_expires_at: cfg.observation.expires,
        worker_key: cfg.worker_public,
    };
    let observation_signature: [u8; 64] = cfg.observation_signature.try_into().unwrap();
    let mut attestor = SignerKey(SigningKey::from_bytes(&cfg.attestor_seed));
    serve_read_only_unix(&mut stream, &expected_worker, |d, lease, signature| {
        let relations = HashSet::new();
        let cat = Catalog {
            types: &cfg.types,
            relations: &relations,
            tools: &cfg.tools,
            issuers: &cfg.issuers,
        };
        let ctx = registry
            .select_member(cfg.user)
            .map_err(|_| WorkerError::Authority)?;
        let resolved = registry
            .resolve_read(
                &ctx,
                &cat,
                &ReadQuery {
                    resource: cfg.resource.id,
                    tool: d.lease.binding.tool,
                    grant: d.lease.binding.grant,
                    job: d.lease.binding.job,
                    operation: &d.operation,
                    observation: &cfg.observation,
                    observation_signature: &observation_signature,
                    independent_host_identity: cfg.observation.host_identity,
                    allocation: None,
                    now: epoch(),
                },
            )
            .map_err(|_| WorkerError::Authority)?;
        issue_claimed_file_authority(&resolved, &ctx, d, lease, signature, &pins, &mut attestor)
    })
    .unwrap();
    println!("PASS dedicated attestor issued an exact current proof to the pinned file worker");
}

#[test]
#[ignore = "entry point for isolated worker fixture"]
fn native_http_worker_child() {
    use arcum_connector::file_authority_channel::OneShotProofChannel;
    use arcum_control::native_peer_channel::UnixPeerRoute;
    let Some(config) = std::env::var_os("ARCUM_NATIVE_FILE_CHILD_FIXTURE") else {
        return;
    };
    let config = PathBuf::from(config);
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    // Strict worker config cannot receive the attestor signing seed or a RACK
    // credential. It sees only the proof service's public key and process pin.
    let cfg: ChildFixture = read_fixture(&config);
    let mut worker = fixture_listener(&config, "worker");
    assert!(
        peer_is(&worker, uid, cfg.bridge_pid),
        "worker accepted unexpected fixture peer"
    );
    let device = SigningKey::from_bytes(&cfg.device_seed);
    let descriptor = Device {
        ship: cfg.resource.ship_id,
        resource: cfg.resource.id,
        connector: cfg.connector,
        generation: cfg.generation,
        host_identity: cfg.host_identity,
        public_key: device.verifying_key().to_bytes(),
        journal: &cfg.journal,
        file_root: Some(&cfg.file_root),
        write_root: None,
    };
    let channel = UnixPeerRoute::new(
        config.with_file_name("attestor.sock"),
        uid,
        Duration::from_secs(10),
    )
    .unwrap()
    .deferred(Some(cfg.attestor_pid));
    let proof = OneShotProofChannel::from_verified_stream(channel);
    let mut loader =
        AttestedAuthorityLoader::new(proof, cfg.attestor_public, descriptor.public_key).unwrap();
    let mut signer = WorkerKey(device);
    serve_unix(&mut worker, uid, &descriptor, &mut loader, &mut signer).unwrap();
}

struct HttpFixture {
    resource: InventoryResource,
    route: RackRoute,
    connection: PathBuf,
    user: Uuid,
    types: HashSet<ResourceType>,
    tools: Vec<ReadTool>,
    issuers: Vec<Issuer>,
    connector: Uuid,
    generation: u64,
    host: [u8; 32],
    device: SigningKey,
    issuer: SigningKey,
    dispatcher: SigningKey,
    attestor: SigningKey,
    file_root: PathBuf,
    journal: PathBuf,
}
impl FileRuntime for HttpFixture {
    fn available(&self, r: &InventoryResource) -> bool {
        *r == self.resource
    }

    fn open(&self, r: &InventoryResource) -> Result<Channel, DeliveryError> {
        use arcum_control::native_peer_channel::UnixPeerRoute;
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        };
        if !self.available(r) {
            return Err(DeliveryError::Transport);
        }
        let worker_uid = unsafe { libc::geteuid() };
        if worker_uid == 0 {
            return Err(DeliveryError::Transport);
        }
        let n = epoch();
        let observed = HostObservation {
            id: Uuid::new_v4(),
            ship: r.ship_id,
            resource: r.id,
            connector: self.connector,
            generation: self.generation,
            host_identity: self.host,
            observed_at: n,
            expires: n + 60,
        };
        let signature = self.device.sign(&observation_bytes(&observed)).to_bytes();
        let path = self
            .journal
            .join(format!("w-{}", &Uuid::new_v4().simple().to_string()[..8]));
        let mut supervised = FixtureWorker {
            child: None,
            attestor: None,
            bound: None,
            path,
        };
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&supervised.path)
            .map_err(|_| DeliveryError::Transport)?;
        fn config<T: serde::Serialize>(file: &Path, value: &T) -> Result<(), DeliveryError> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(file)
                .map_err(|_| DeliveryError::Transport)?;
            serde_json::to_writer(&mut f, value).map_err(|_| DeliveryError::Transport)?;
            f.flush().map_err(|_| DeliveryError::Transport)
        }
        fn wait_ready(child: &mut Child, p: &Path) -> Result<(), DeliveryError> {
            let until = Instant::now() + Duration::from_secs(4);
            while !p.is_file() {
                if Instant::now() >= until
                    || child
                        .try_wait()
                        .map_err(|_| DeliveryError::Transport)?
                        .is_some()
                {
                    return Err(DeliveryError::Transport);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        }
        let proof_file = supervised.path.join("attestor.json");
        config(
            &proof_file,
            &AttestorFixture {
                resource: self.resource.clone(),
                route: self.route,
                connection: self.connection.clone(),
                user: self.user,
                types: self.types.clone(),
                tools: self.tools.clone(),
                issuers: self.issuers.clone(),
                observation: observed.clone(),
                observation_signature: signature.to_vec(),
                dispatcher_public: self.dispatcher.verifying_key().to_bytes(),
                worker_public: self.device.verifying_key().to_bytes(),
                attestor_seed: self.attestor.to_bytes(),
            },
        )?;
        let exe = std::env::current_exe().map_err(|_| DeliveryError::Transport)?;
        supervised.attestor = Some(
            Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "native_http_attestor_child",
                    "--nocapture",
                ])
                .env("ARCUM_NATIVE_FILE_ATTESTOR_FIXTURE", &proof_file)
                .stdin(Stdio::null())
                .spawn()
                .map_err(|_| DeliveryError::Transport)?,
        );
        let attestor = supervised
            .attestor
            .as_mut()
            .ok_or(DeliveryError::Transport)?;
        wait_ready(attestor, &supervised.path.join("attestor.ready"))?;
        let attestor_pid =
            std::num::NonZeroU32::new(attestor.id()).ok_or(DeliveryError::Transport)?;
        let file = supervised.path.join("worker.json");
        config(
            &file,
            &ChildFixture {
                resource: self.resource.clone(),
                connector: self.connector,
                generation: self.generation,
                host_identity: self.host,
                device_seed: self.device.to_bytes(),
                attestor_public: self.attestor.verifying_key().to_bytes(),
                attestor_pid,
                bridge_pid: std::num::NonZeroU32::new(std::process::id())
                    .ok_or(DeliveryError::Transport)?,
                file_root: self.file_root.clone(),
                journal: self.journal.clone(),
            },
        )?;
        supervised.child = Some(
            Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "native_http_worker_child",
                    "--nocapture",
                ])
                .env("ARCUM_NATIVE_FILE_CHILD_FIXTURE", &file)
                .stdin(Stdio::null())
                .spawn()
                .map_err(|_| DeliveryError::Transport)?,
        );
        let child = supervised.child.as_mut().ok_or(DeliveryError::Transport)?;
        let pid = std::num::NonZeroU32::new(child.id()).ok_or(DeliveryError::Transport)?;
        let mut expected = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(supervised.path.join("worker.pid"))
            .map_err(|_| DeliveryError::Transport)?;
        write!(expected, "{pid}").map_err(|_| DeliveryError::Transport)?;
        expected.flush().map_err(|_| DeliveryError::Transport)?;
        drop(expected);
        wait_ready(child, &supervised.path.join("worker.ready"))?;
        let channel = UnixPeerRoute::new(
            supervised.path.join("worker.sock"),
            worker_uid,
            Duration::from_secs(10),
        )?
        .deferred(Some(pid));
        Ok(Channel {
            observation: observed,
            signature,
            independent_host: self.host,
            allocation: None,
            issuer: Box::new(HttpSigningKey(self.issuer.clone())),
            dispatch: Box::new(HttpSigningKey(self.dispatcher.clone())),
            observer: Box::new(supervised),
            stream: Box::new(channel),
        })
    }
}

fn post(
    addr: std::net::SocketAddr,
    route: &str,
    content_type: &str,
    headers: &str,
    bytes: &str,
) -> String {
    use std::io::{Read, Write};
    let mut sock = std::net::TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(110)))
        .unwrap();
    write!(sock, "POST {route} HTTP/1.1\r\nHost: bridge-fixture.invalid\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{headers}\r\n{bytes}", bytes.len()).unwrap();
    let mut response = String::new();
    sock.read_to_string(&mut response).unwrap();
    response
}

fn exercise_http(
    path: &Path,
    route: RackRoute,
    endpoint: &Path,
    fixture: HttpFixture,
    visibility: Uuid,
    grant: Uuid,
) {
    use arcum_control::native_runtime::serve_native_with_file_runtime;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let raw = arcum_domain::generate_connector_key().to_bytes();
    let token = hex::encode(raw);
    let session = path.join("sessions.json");
    let config = path.join("bridge.json");
    let protected = |p: &Path, value: serde_json::Value| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p)
            .unwrap();
        writeln!(f, "{value}").unwrap();
    };
    let slot = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = slot.local_addr().unwrap();
    let runner = std::env::var_os("ARCUM_FILE_BROWSER_RUNNER");
    let https = runner
        .as_ref()
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let origin = https
        .as_ref()
        .map(|v| format!("https://{}", v.local_addr().unwrap()))
        .unwrap_or_else(|| ORIGIN.to_owned());
    protected(
        &session,
        serde_json::json!({"sessions":[{
            "user":fixture.user, "ship":fixture.resource.ship_id,
            "hash":arcum_domain::token_hash(&raw), "expires":epoch()+480, "active":true
        }]}),
    );
    protected(
        &config,
        serde_json::json!({"bind":addr, "https_origin":origin,
            "route":route, "connection":endpoint, "sessions":session, "types":fixture.types,
            "relations":[], "tools":fixture.tools, "issuers":fixture.issuers
        }),
    );
    let req = serde_json::json!({"resource":fixture.resource.id, "visibility":visibility, "tool":fixture.tools[0].id,
        "grant":grant, "operation":ReadRequest::DirectoryList {path:None,max_entries:8}}).to_string();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    drop(slot);
    let server = rt.spawn(async move {
        serve_native_with_file_runtime(&config, std::sync::Arc::new(fixture)).await
    });
    let until = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(addr).is_err() {
        assert!(
            !server.is_finished(),
            "native fixture listener failed to start"
        );
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(https);

    if let Some(script) = runner {
        let mut browser = Command::new(std::env::var_os("ARCUM_FILE_BROWSER_NODE").unwrap())
            .arg(script)
            .arg(addr.to_string())
            .arg(&origin)
            .arg(path)
            .arg(std::env::var_os("ARCUM_FILE_BROWSER_PACKAGES").unwrap())
            .arg(std::env::var_os("ARCUM_FILE_BROWSER_CHROMIUM").unwrap())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        browser
            .stdin
            .take()
            .unwrap()
            .write_all(token.as_bytes())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(270);
        let result = loop {
            if let Some(status) = browser.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = browser.kill();
                let _ = browser.wait();
                panic!("native browser fixture timed out");
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        server.abort();
        assert!(result.success(), "native browser fixture exited {result}");
        return;
    }

    let headers = format!("Origin: {ORIGIN}\r\n");
    let login = post(
        addr,
        "/v4/session",
        "application/x-www-form-urlencoded",
        &headers,
        &format!("token={token}"),
    );
    assert!(
        login.starts_with("HTTP/1.1 303 "),
        "native session login did not redirect"
    );
    let cookie = login
        .lines()
        .find_map(|s| s.strip_prefix("set-cookie: "))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert!(cookie.starts_with("__Host-arcum-v4="));
    let file_route = "/v4/ship/files";
    let missing = post(addr, file_route, "application/json", &headers, &req);
    assert!(missing.starts_with("HTTP/1.1 401 "));
    let wrong = post(
        addr,
        file_route,
        "application/json",
        &format!("Cookie: {cookie}\r\nOrigin: https://other.invalid\r\n"),
        &req,
    );
    assert!(wrong.starts_with("HTTP/1.1 403 "));
    let valid = post(
        addr,
        file_route,
        "application/json",
        &format!("Cookie: {cookie}\r\n{headers}"),
        &req,
    );
    assert!(
        valid.starts_with("HTTP/1.1 200 "),
        "authenticated typed file request returned {}",
        valid.lines().next().unwrap_or("empty HTTP response")
    );
    assert!(valid
        .lines()
        .any(|row| row == "cache-control: private, no-store"));
    let payload: serde_json::Value =
        serde_json::from_str(valid.split_once("\r\n\r\n").unwrap().1).unwrap();
    let bytes: Vec<u8> = serde_json::from_value(payload["bytes"].clone()).unwrap();
    let listing: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        listing["entries"],
        serde_json::json!([{"name":"owner-fixture.txt","kind":"file"}])
    );
    server.abort();
    println!("PASS native login, TLS-proxy origin contract, anonymous/wrong-origin denial, and signed typed directory listing over loopback HTTP to a separate kernel-verified worker process");
}
