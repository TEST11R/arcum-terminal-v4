#![cfg(all(feature = "live", target_os = "linux"))]
use arcum_connector::{
    file_attestor::{issue_claimed_file_authority, FileAttestorPins, FileAttestorSigner},
    read_worker::{
        serve_unix, AttestedAuthorityLoader, AttestedLocalAuthority, AuthorityProofSource, Device,
        DeviceSigner, WorkerError,
    },
};
use arcum_domain::{read_wire, typed_read::ReadDispatch};
use arcum_store::{mapper::*, StoreError, ENROLL_POLICY};
use ed25519_dalek::{Signer, SigningKey};
use libssdb::client::{Endpoint, ScalarRef, Session};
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
    let tools = [ReadTool {
        id: uid(),
        resource_type,
        version: 1,
        adapter: uid(),
        adapter_version: 1,
        kind: OperationKind::DirectoryList,
        active: true,
    }];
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
        capabilities: vec![Capability::FilesRead],
        expires: now() + 600,
        active: true,
    };
    let grant = access
        .issue_member_grant(
            &ctx,
            access.authority_fence(&ctx).unwrap(),
            &manager,
            &[resource],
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
