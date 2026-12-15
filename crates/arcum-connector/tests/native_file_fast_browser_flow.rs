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
    observation_bytes, Catalog, HostObservation, ReadQuery, ShipRuntimeRegistry,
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
    disposable_file_flow(false, false, false);
}

#[test]
fn native_disposable_file_write_http_flow() {
    disposable_file_flow(true, false, false);
}

#[test]
fn native_terminal_claim_to_attested_pty() {
    disposable_file_flow(true, true, false);
}

#[test]
fn native_terminal_http_flow() {
    disposable_file_flow(true, true, true);
}

#[test]
fn native_disposable_chunked_upload_http_flow() {
    use arcum_domain::typed_read::OperationKind;
    disposable_file_flow_with_tool(true, false, false, OperationKind::FileUpload);
}

fn disposable_file_flow(write: bool, terminal: bool, http_terminal: bool) {
    use arcum_domain::typed_read::OperationKind;
    disposable_file_flow_with_tool(write, terminal, http_terminal, OperationKind::FileCreate);
}

fn disposable_file_flow_with_tool(
    write: bool,
    terminal: bool,
    http_terminal: bool,
    file_write_tool: arcum_domain::typed_read::OperationKind,
) {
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
            RuntimeRoutePin,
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
    let capability = if terminal {
        Capability::TerminalOpen
    } else if write {
        Capability::FilesWrite
    } else {
        Capability::FilesRead
    };
    let token = enrollment
        .issue_install(&ctx, None, true, write, issued + 600, issued)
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
        if terminal {
            OperationKind::TerminalOpen
        } else if write {
            file_write_tool
        } else {
            OperationKind::DirectoryList
        },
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
                    capability,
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
    let pin = RuntimeRoutePin {
        resource: &resource,
        connector,
        generation,
        host_identity,
        enrolled_key: device.verifying_key().to_bytes(),
        issuer_key: issuer_key.verifying_key().to_bytes(),
        capabilities: &[capability],
    };
    runtime.verify_brought_in_runtime_route(&pin).unwrap();
    assert!(runtime.verify_brought_in_runtime_route(&RuntimeRoutePin {
        generation: generation + 1, ..pin
    }).is_err());
    assert!(runtime.verify_brought_in_runtime_route(&RuntimeRoutePin {
        enrolled_key: [77; 32], ..pin
    }).is_err());
    assert!(runtime.verify_brought_in_runtime_route(&RuntimeRoutePin {
        host_identity: [78; 32], ..pin
    }).is_err());
    let manager = GrantManager {
        id: uid(),
        ship,
        membership: mid,
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        revision: 1,
        target: Target::Ship,
        capabilities: vec![capability, Capability::InventoryRead],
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
                capability,
                expires: now() + 480,
            },
            now(),
        )
        .unwrap();

    let config_dir = if http_terminal {
        Some(std::env::var_os("ARCUM_TERMINAL_HTTP_CONFIG").expect("ARCUM_TERMINAL_HTTP_CONFIG"))
    } else if terminal {
        None
    } else if write {
        Some(
            std::env::var_os("ARCUM_FILE_HTTP_WRITE_CONFIG").expect("ARCUM_FILE_HTTP_WRITE_CONFIG"),
        )
    } else {
        std::env::var_os("ARCUM_FILE_HTTP_CONFIG")
    };
    if let Some(config_dir) = config_dir {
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
        if !write && std::env::var_os("ARCUM_FILE_BROWSER_RUNNER").is_some() {
            for index in 0..35 {
                fs::write(file_root.join(format!("z-page-{index:02}")), []).unwrap();
            }
        }
        let fixture = HttpFixture {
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
            write_grant: write.then_some(grant.id),
        };
        if http_terminal {
            exercise_terminal_http(
                Path::new(&config_dir),
                fixture,
                visibility_grant.id,
                grant.id,
            );
        } else {
            exercise_http(
                Path::new(&config_dir),
                r,
                &connection,
                fixture,
                visibility_grant.id,
                grant.id,
            );
        }
        return;
    }

    let op = if terminal {
        ReadRequest::TerminalOpen { cols: 80, rows: 24 }
    } else {
        ReadRequest::DirectoryList {
            path: None,
            max_entries: 8,
        }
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
            .resolve_operation(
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
    let (admitted, sig) = resolved
        .admit_member_signed(&ctx, |current, issued_at| {
            let lease = Lease {
                binding: current.binding.clone(),
                nonce: uid(),
                issued_at,
                expires_at: current.valid_until.min(issued_at + 90),
            };
            let signature = arcum_domain::sign_connector(&issuer_key, &lease.signing_bytes());
            Ok::<_, StoreError>((lease, signature))
        })
        .unwrap();
    let lease = admitted.lease;
    if terminal {
        use arcum_connector::{
            file_attestor::{issue_claimed_terminal_authority, TerminalAttestorPins},
            terminal_stream::AttestedTerminal,
        };
        use arcum_domain::terminal_wire::{Codec, Direction, Frame, HEADER};
        use std::{cell::Cell, io::Read, num::NonZeroU32, os::unix::fs::DirBuilderExt};
        let dispatcher = arcum_domain::generate_connector_key();
        let mut attestor = SignerKey(arcum_domain::generate_connector_key());
        let attestor_public = attestor.0.verifying_key().to_bytes();
        let pins = TerminalAttestorPins {
            authority: FileAttestorPins {
                dispatcher_key: dispatcher.verifying_key().to_bytes(),
                dispatcher_expires_at: now() + 100,
                worker_key: device.verifying_key().to_bytes(),
            },
            ship,
            resource: rid,
            connector,
            generation,
            grant: grant.id,
            tool: tools[0].id,
        };
        let journal = parent.join("terminal-journal");
        fs::DirBuilder::new().mode(0o700).create(&journal).unwrap();
        let descriptor = Device {
            ship,
            resource: rid,
            connector,
            generation,
            host_identity,
            public_key: pins.authority.worker_key,
            journal: &journal,
            file_root: None,
            write_root: None,
        };
        let uid = unsafe { libc::geteuid() };
        assert_ne!(uid, 0);
        let pid = NonZeroU32::new(std::process::id()).unwrap();
        let (mut control, worker) = UnixStream::pair().unwrap();
        control
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let open = arcum_control::native_delivery::send_terminal_open_member(
            &resolve(),
            &ctx,
            Uuid::new_v4(),
            &sig,
            &mut HttpSigningKey(dispatcher),
            |d| d.lease.binding.connector == connector && d.lease.binding.job == job,
            &mut control,
        )
        .unwrap();
        let calls = Cell::new(0);
        let proof_source = NativeProof(|d: &ReadDispatch, l: &[u8; 64], s: &[u8; 64]| {
            calls.set(calls.get() + 1);
            issue_claimed_terminal_authority(&resolve(), &ctx, d, l, s, &pins, &mut attestor)
        });
        let loader =
            AttestedAuthorityLoader::new(proof_source, attestor_public, pins.authority.worker_key)
                .unwrap();
        let mut session = AttestedTerminal::accept(
            worker,
            &descriptor,
            loader,
            Command::new("/bin/cat"),
            uid,
            pid,
        )
        .unwrap();
        let mut tx = Codec::new(
            Direction::ToConnector,
            *open.dispatch.lease.nonce.as_bytes(),
        )
        .unwrap();
        let mut rx =
            Codec::new(Direction::ToBridge, *open.dispatch.lease.nonce.as_bytes()).unwrap();
        tx.write(
            &mut control,
            &Frame::Input(b"native-terminal-e2e\n".to_vec()),
        )
        .unwrap();
        control.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(35);
        let mut received = Vec::new();
        let mut output = Vec::new();
        while !output
            .windows(b"native-terminal-e2e".len())
            .any(|w| w == b"native-terminal-e2e")
        {
            assert!(Instant::now() < deadline);
            assert!(session.step().unwrap());
            let mut buf = [0u8; 32768];
            match control.read(&mut buf) {
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(e) => panic!("{e}"),
            }
            while received.len() >= HEADER {
                let len = u32::from_be_bytes(received[29..33].try_into().unwrap()) as usize;
                if received.len() < HEADER + len {
                    break;
                }
                let frame: Vec<_> = received.drain(..HEADER + len).collect();
                match rx.read(&mut frame.as_slice()).unwrap() {
                    Frame::Output(bytes) => output.extend(bytes),
                    other => panic!("unexpected terminal frame {other:?}"),
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(calls.get() >= 2);
        let store = runtime.lease_store();
        let (before, fence) = store.inspect(&ctx, job, false).unwrap();
        let cancel = store
            .request_cancel(
                &ctx,
                fence,
                Uuid::new_v4(),
                &CancelGrant {
                    id: Uuid::new_v4(),
                    ship,
                    membership: mid,
                    membership_revision: ctx.membership_revision(),
                    policy_revision: ctx.policy_revision(),
                    job,
                    revision: 1,
                    expires: now() + 60,
                    active: true,
                },
                before.revision,
                now(),
            )
            .unwrap();
        assert_eq!(cancel.phase, Phase::CancelRequested);
        assert!(session.step().is_err());
        assert!(!session.step().unwrap());
        assert_eq!(fs::read_dir(&journal).unwrap().count(), 1);
        assert_eq!(
            store.inspect(&ctx, job, false).unwrap().0.phase,
            Phase::CancelRequested
        );
        println!("PASS real SSDB admission -> signed ATO4 -> fresh native attestation -> non-root PTY -> native cancel; no fabricated job closure");
        return;
    }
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
    let wrong_worker = FileAttestorPins {
        dispatcher_key: pins.dispatcher_key,
        dispatcher_expires_at: pins.dispatcher_expires_at,
        worker_key: arcum_domain::generate_connector_key().verifying_key().to_bytes(),
    };
    assert!(matches!(
        issue_claimed_file_authority(
            &resolve(), &ctx, &dispatch, &sig, &dispatch_signature, &wrong_worker, &mut attestor
        ),
        Err(WorkerError::Authority)
    ));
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
        let Some(child) = self.attestor.as_mut() else {
            return true;
        };
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
                _ => return false,
            }
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildFixture {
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
    device_seed: [u8; 32],
    attestor_seed: [u8; 32],
    file_root: PathBuf,
    journal: PathBuf,
}

#[test]
#[ignore = "entry point for the isolated supervisor fixture"]
fn native_http_worker_child() {
    use arcum_store::{route_registry::RouteRegistry, ship_authority::runtime_registry::ReadQuery};
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let Some(config) = std::env::var_os("ARCUM_NATIVE_FILE_CHILD_FIXTURE") else {
        return;
    };
    let config = PathBuf::from(config);
    let worker_uid = unsafe { libc::geteuid() };
    assert_ne!(worker_uid, 0);
    let cfg: ChildFixture = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    fs::remove_file(&config).unwrap();
    let sock = config.with_file_name("worker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    let marker = config.with_file_name("ready");
    fs::write(marker, b"ready").unwrap();
    let (mut worker, _) = listener.accept().unwrap();
    worker
        .set_read_timeout(Some(Duration::from_secs(27)))
        .unwrap();
    worker
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let route = RouteRegistry::validate(vec![cfg.route]).unwrap();
    let registry = ShipRuntimeRegistry::open(&route, cfg.route.scope, &cfg.connection).unwrap();
    let device = SigningKey::from_bytes(&cfg.device_seed);
    let descriptor = Device {
        ship: cfg.resource.ship_id,
        resource: cfg.resource.id,
        connector: cfg.observation.connector,
        generation: cfg.observation.generation,
        host_identity: cfg.observation.host_identity,
        public_key: device.verifying_key().to_bytes(),
        journal: &cfg.journal,
        file_root: Some(&cfg.file_root),
        write_root: None,
    };
    let pins = FileAttestorPins {
        dispatcher_key: cfg.dispatcher_public,
        dispatcher_expires_at: cfg.observation.expires,
        worker_key: descriptor.public_key,
    };
    let observation_signature: [u8; 64] = cfg.observation_signature.try_into().unwrap();
    let mut attestor = SignerKey(SigningKey::from_bytes(&cfg.attestor_seed));
    let key = attestor.0.verifying_key().to_bytes();
    let proof = NativeProof(|d: &ReadDispatch, lease: &[u8; 64], dispatch: &[u8; 64]| {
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
        issue_claimed_file_authority(&resolved, &ctx, d, lease, dispatch, &pins, &mut attestor)
    });
    let mut loader = AttestedAuthorityLoader::new(proof, key, pins.worker_key).unwrap();
    let mut signer = WorkerKey(device);
    serve_unix(
        &mut worker,
        worker_uid,
        &descriptor,
        &mut loader,
        &mut signer,
    )
    .unwrap();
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
    write_grant: Option<Uuid>,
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
        if let Some(grant) = self.write_grant {
            self.start_write_children(&mut supervised, &observed, signature, grant)?;
        } else {
            let file = supervised.path.join("worker.json");
            let f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file)
                .map_err(|_| DeliveryError::Transport)?;
            serde_json::to_writer(
                &f,
                &ChildFixture {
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
                    device_seed: self.device.to_bytes(),
                    attestor_seed: self.attestor.to_bytes(),
                    file_root: self.file_root.clone(),
                    journal: self.journal.clone(),
                },
            )
            .map_err(|_| DeliveryError::Transport)?;
            (&f).flush().map_err(|_| DeliveryError::Transport)?;
            drop(f);
            let exe = std::env::current_exe().map_err(|_| DeliveryError::Transport)?;
            supervised.child = Some(
                Command::new(exe)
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
            let until = Instant::now() + Duration::from_secs(4);
            while !supervised.path.join("ready").is_file() {
                if Instant::now() >= until
                    || supervised
                        .child
                        .as_mut()
                        .ok_or(DeliveryError::Transport)?
                        .try_wait()
                        .map_err(|_| DeliveryError::Transport)?
                        .is_some()
                {
                    return Err(DeliveryError::Transport);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let pid = supervised
            .child
            .as_ref()
            .and_then(|child| std::num::NonZeroU32::new(child.id()))
            .ok_or(DeliveryError::Transport)?;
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
    let write = fixture.write_grant.is_some();
    let root = fixture.file_root.clone();
    let runner = if write {
        None
    } else {
        std::env::var_os("ARCUM_FILE_BROWSER_RUNNER")
    };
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
    use arcum_domain::{
        execution_authority::operation_digest,
        typed_read::{OperationKind, UploadStep},
    };
    let chunked = fixture.tools[0].kind == OperationKind::FileUpload;
    let upload = Uuid::new_v4();
    let first_chunk = vec![0xa5; 2048];
    let second_chunk = b"native tail";
    let upload_operation = |action| ReadRequest::FileUpload {
        path: "uploaded.bin".into(),
        upload,
        action,
    };
    let payload = if chunked {
        first_chunk.clone()
    } else if write {
        b"native separate write fixture".to_vec()
    } else {
        Vec::new()
    };
    let operation = if chunked {
        upload_operation(UploadStep::Append {
            offset: 0,
            length: first_chunk.len() as u32,
            content_digest: operation_digest(&first_chunk),
        })
    } else if write {
        ReadRequest::FileCreate {
            path: "created.txt".into(),
            length: payload.len() as u32,
            content_digest: arcum_domain::execution_authority::operation_digest(&payload),
        }
    } else {
        ReadRequest::DirectoryList {
            path: None,
            max_entries: 8,
        }
    };
    let resource = fixture.resource.id;
    let tool = fixture.tools[0].id;
    let request_body = |operation: ReadRequest, payload: &[u8]| {
        serde_json::json!({"resource":resource,"visibility":visibility,"tool":tool,
            "grant":grant,"operation":operation,"payload":payload})
        .to_string()
    };
    let req = request_body(operation, &payload);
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
    if chunked {
        assert_eq!(listing["received"], first_chunk.len());
        assert!(!root.join("uploaded.bin").exists());
        let request_step = |action, bytes: &[u8]| {
            let response = post(
                addr,
                file_route,
                "application/json",
                &format!("Cookie: {cookie}\r\n{headers}"),
                &request_body(upload_operation(action), bytes),
            );
            assert!(
                response.starts_with("HTTP/1.1 200 "),
                "{}",
                response.lines().next().unwrap_or("")
            );
            let payload: serde_json::Value =
                serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
            let bytes: Vec<u8> = serde_json::from_value(payload["bytes"].clone()).unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        };
        assert_eq!(
            request_step(UploadStep::Status, &[])["received"],
            first_chunk.len()
        );
        let mut expected = first_chunk;
        let offset = expected.len() as u64;
        expected.extend_from_slice(second_chunk);
        assert_eq!(
            request_step(
                UploadStep::Append {
                    offset,
                    length: second_chunk.len() as u32,
                    content_digest: operation_digest(second_chunk),
                },
                second_chunk
            )["received"],
            expected.len()
        );
        assert_eq!(
            request_step(
                UploadStep::Publish {
                    size: expected.len() as u64,
                    content_digest: operation_digest(&expected),
                },
                &[]
            )["published"],
            true
        );
        assert_eq!(fs::read(root.join("uploaded.bin")).unwrap(), expected);
        println!(
            "PASS authenticated chunked upload through independent worker and attestor children"
        );
    } else if write {
        assert_eq!(listing["created"], true);
        assert_eq!(
            fs::read(root.join("created.txt")).unwrap(),
            b"native separate write fixture"
        );
        println!("PASS native HTTP write via independent worker and attestor children");
    } else {
        assert_eq!(
            listing["entries"],
            serde_json::json!([{"name":"owner-fixture.txt","kind":"file"}])
        );
    }
    server.abort();
    println!("PASS native login, TLS-proxy origin contract, anonymous/wrong-origin denial, and signed typed directory listing over loopback HTTP to a separate kernel-verified worker process");
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteWorkerFixture {
    observation: HostObservation,
    device_seed: [u8; 32],
    attestor_key: [u8; 32],
    file_root: PathBuf,
    journal: PathBuf,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteAttestorFixture {
    route: RackRoute,
    connection: PathBuf,
    user: Uuid,
    types: HashSet<ResourceType>,
    tools: Vec<ReadTool>,
    issuers: Vec<Issuer>,
    observation: HostObservation,
    signature: Vec<u8>,
    dispatcher_key: [u8; 32],
    worker_key: [u8; 32],
    attestor_seed: [u8; 32],
    worker_pid: u32,
    grant: Uuid,
    tool: Uuid,
}

fn protected_config<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), DeliveryError> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| DeliveryError::Transport)?;
    serde_json::to_writer(file, value).map_err(|_| DeliveryError::Transport)
}
fn start_fixture_child(test: &str, env: &str, config: &Path) -> Result<Child, DeliveryError> {
    Command::new(std::env::current_exe().map_err(|_| DeliveryError::Transport)?)
        .args(["--ignored", "--exact", test, "--nocapture"])
        .env(env, config)
        .stdin(Stdio::null())
        .spawn()
        .map_err(|_| DeliveryError::Transport)
}
fn wait_fixture_ready(child: &mut Child, marker: &Path) -> Result<(), DeliveryError> {
    let until = Instant::now() + Duration::from_secs(4);
    while !marker.is_file() {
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
impl HttpFixture {
    fn start_write_children(
        &self,
        supervisor: &mut FixtureWorker,
        observation: &HostObservation,
        signature: [u8; 64],
        grant: Uuid,
    ) -> Result<(), DeliveryError> {
        let worker = supervisor.path.join("write-worker.json");
        protected_config(
            &worker,
            &WriteWorkerFixture {
                observation: observation.clone(),
                device_seed: self.device.to_bytes(),
                attestor_key: self.attestor.verifying_key().to_bytes(),
                file_root: self.file_root.clone(),
                journal: self.journal.clone(),
            },
        )?;
        supervisor.child = Some(start_fixture_child(
            "native_http_write_worker_child",
            "ARCUM_NATIVE_WRITE_WORKER",
            &worker,
        )?);
        let child = supervisor.child.as_mut().ok_or(DeliveryError::Transport)?;
        wait_fixture_ready(child, &supervisor.path.join("ready"))?;
        let worker_pid = child.id();
        let attestor = supervisor.path.join("write-attestor.json");
        protected_config(
            &attestor,
            &WriteAttestorFixture {
                route: self.route,
                connection: self.connection.clone(),
                user: self.user,
                types: self.types.clone(),
                tools: self.tools.clone(),
                issuers: self.issuers.clone(),
                observation: observation.clone(),
                signature: signature.to_vec(),
                dispatcher_key: self.dispatcher.verifying_key().to_bytes(),
                worker_key: self.device.verifying_key().to_bytes(),
                attestor_seed: self.attestor.to_bytes(),
                worker_pid,
                grant,
                tool: self.tools[0].id,
            },
        )?;
        supervisor.attestor = Some(start_fixture_child(
            "native_http_write_attestor_child",
            "ARCUM_NATIVE_WRITE_ATTESTOR",
            &attestor,
        )?);
        let child = supervisor
            .attestor
            .as_mut()
            .ok_or(DeliveryError::Transport)?;
        wait_fixture_ready(child, &supervisor.path.join("attestor.ready"))?;
        protected_config(&supervisor.path.join("attestor.pid"), &child.id())?;
        Ok(())
    }
}

#[test]
#[ignore = "isolated supervisor child"]
fn native_http_write_worker_child() {
    use arcum_connector::file_authority_channel::{FileAttestorPeer, OneShotWriteProofChannel};
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let config =
        PathBuf::from(std::env::var_os("ARCUM_NATIVE_WRITE_WORKER").expect("supervisor config"));
    let cfg: WriteWorkerFixture = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    fs::remove_file(&config).unwrap();
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let sock = config.with_file_name("worker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(config.with_file_name("ready"), b"ready").unwrap();
    let (mut worker, _) = listener.accept().unwrap();
    worker
        .set_read_timeout(Some(Duration::from_secs(27)))
        .unwrap();
    worker
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let pid: u32 =
        serde_json::from_slice(&fs::read(config.with_file_name("attestor.pid")).unwrap()).unwrap();
    let peer = FileAttestorPeer::new(uid, pid).unwrap();
    let channel = OneShotWriteProofChannel::from_unix_peer(
        UnixStream::connect(config.with_file_name("attestor.sock")).unwrap(),
        &peer,
        Duration::from_secs(10),
    )
    .unwrap();
    let device = SigningKey::from_bytes(&cfg.device_seed);
    let public_key = device.verifying_key().to_bytes();
    let descriptor = Device {
        ship: cfg.observation.ship,
        resource: cfg.observation.resource,
        connector: cfg.observation.connector,
        generation: cfg.observation.generation,
        host_identity: cfg.observation.host_identity,
        public_key,
        journal: &cfg.journal,
        file_root: None,
        write_root: Some(&cfg.file_root),
    };
    let mut loader = AttestedAuthorityLoader::new(channel, cfg.attestor_key, public_key).unwrap();
    serve_unix(
        &mut worker,
        uid,
        &descriptor,
        &mut loader,
        &mut WorkerKey(device),
    )
    .unwrap();
}

#[test]
#[ignore = "isolated supervisor child"]
fn native_http_write_attestor_child() {
    use arcum_connector::{
        file_attestor::{issue_claimed_file_write_authority, FileWriteAttestorPins},
        file_authority_channel::{serve_write_only_unix, FileAttestorPeer},
    };
    use arcum_store::{route_registry::RouteRegistry, ship_authority::runtime_registry::ReadQuery};
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let config =
        PathBuf::from(std::env::var_os("ARCUM_NATIVE_WRITE_ATTESTOR").expect("supervisor config"));
    let cfg: WriteAttestorFixture = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    fs::remove_file(&config).unwrap();
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let peer = FileAttestorPeer::new(uid, cfg.worker_pid).unwrap();
    let sock = config.with_file_name("attestor.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(config.with_file_name("attestor.ready"), b"ready").unwrap();
    let (mut worker, _) = listener.accept().unwrap();
    let route = RouteRegistry::validate(vec![cfg.route]).unwrap();
    let registry = ShipRuntimeRegistry::open(&route, cfg.route.scope, &cfg.connection).unwrap();
    let relations = HashSet::new();
    let cat = Catalog {
        types: &cfg.types,
        relations: &relations,
        tools: &cfg.tools,
        issuers: &cfg.issuers,
    };
    let signature: [u8; 64] = cfg.signature.try_into().unwrap();
    let pins = FileWriteAttestorPins {
        authority: FileAttestorPins {
            dispatcher_key: cfg.dispatcher_key,
            dispatcher_expires_at: cfg.observation.expires,
            worker_key: cfg.worker_key,
        },
        ship: cfg.observation.ship,
        resource: cfg.observation.resource,
        connector: cfg.observation.connector,
        generation: cfg.observation.generation,
        grant: cfg.grant,
        tool: cfg.tool,
        operation: cfg
            .tools
            .iter()
            .find(|tool| tool.id == cfg.tool)
            .unwrap()
            .kind,
    };
    let mut signer = SignerKey(SigningKey::from_bytes(&cfg.attestor_seed));
    serve_write_only_unix(&mut worker, &peer, |d, lease, dispatch| {
        let ctx = registry
            .select_member(cfg.user)
            .map_err(|_| WorkerError::Authority)?;
        let resolved = registry
            .resolve_operation(
                &ctx,
                &cat,
                &ReadQuery {
                    resource: pins.resource,
                    tool: pins.tool,
                    grant: pins.grant,
                    job: d.lease.binding.job,
                    operation: &d.operation,
                    observation: &cfg.observation,
                    observation_signature: &signature,
                    independent_host_identity: cfg.observation.host_identity,
                    allocation: None,
                    now: epoch(),
                },
            )
            .map_err(|_| WorkerError::Authority)?;
        issue_claimed_file_write_authority(&resolved, &ctx, d, lease, dispatch, &pins, &mut signer)
    })
    .unwrap();
}

struct NoFileFixture;
impl FileRuntime for NoFileFixture {
    fn available(&self, _: &InventoryResource) -> bool {
        false
    }
    fn open(&self, _: &InventoryResource) -> Result<Channel, DeliveryError> {
        Err(DeliveryError::Transport)
    }
}

struct TerminalFixtureObserver {
    resource: Uuid,
    connector: Uuid,
    generation: u64,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl TerminalObserver for TerminalFixtureObserver {
    fn bind_dispatch(&mut self, d: &ReadDispatch) -> bool {
        let b = &d.lease.binding;
        b.resource == self.resource
            && b.connector == self.connector
            && b.connector_generation == self.generation
    }
    fn independently_closed(&mut self, _: &ReadDispatch, _: &read_wire::SignedReply) -> bool {
        false
    }
}
impl Drop for TerminalFixtureObserver {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
    }
}
struct TerminalHttpProvider {
    fixture: std::sync::Arc<HttpFixture>,
    grant: Uuid,
    listener: std::sync::Mutex<Option<std::os::unix::net::UnixListener>>,
    finished: std::sync::Mutex<Option<std::sync::mpsc::Sender<bool>>>,
}
impl arcum_control::native_terminal_unix::TerminalAuthorityProvider for TerminalHttpProvider {
    fn fresh_terminal(
        &self,
        resource: &InventoryResource,
    ) -> Result<arcum_control::native_files::unix_runtime::AuthorityMaterial, DeliveryError> {
        use arcum_connector::{
            file_attestor::{issue_claimed_terminal_authority, TerminalAttestorPins},
            terminal_stream::AttestedTerminal,
        };
        use arcum_control::native_files::unix_runtime::AuthorityMaterial;
        use std::num::NonZeroU32;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let f = self.fixture.clone();
        if *resource != f.resource {
            return Err(DeliveryError::Transport);
        }
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return Err(DeliveryError::Transport);
        }
        let pid = NonZeroU32::new(std::process::id()).ok_or(DeliveryError::Transport)?;
        let listener = self
            .listener
            .lock()
            .map_err(|_| DeliveryError::Transport)?
            .take()
            .ok_or(DeliveryError::Transport)?;
        let finished = self
            .finished
            .lock()
            .map_err(|_| DeliveryError::Transport)?
            .take()
            .ok_or(DeliveryError::Transport)?;
        let n = epoch();
        let observation = HostObservation {
            id: Uuid::new_v4(),
            ship: resource.ship_id,
            resource: resource.id,
            connector: f.connector,
            generation: f.generation,
            host_identity: f.host,
            observed_at: n,
            expires: n + 120,
        };
        let signature = f.device.sign(&observation_bytes(&observation)).to_bytes();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let obs = observation.clone();
        let worker = f.clone();
        let grant = self.grant;
        std::thread::spawn(move || {
            let result = (|| -> Result<(), WorkerError> {
                let deadline = Instant::now() + Duration::from_secs(90);
                let stream = loop {
                    if worker_stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                        return Err(WorkerError::Authority);
                    }
                    match listener.accept() {
                        Ok((s, _)) => break s,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10))
                        }
                        Err(_) => return Err(WorkerError::Wire),
                    }
                };
                let routes =
                    arcum_store::route_registry::RouteRegistry::validate(vec![worker.route])
                        .map_err(|_| WorkerError::Authority)?;
                let registry =
                    ShipRuntimeRegistry::open(&routes, worker.route.scope, &worker.connection)
                        .map_err(|_| WorkerError::Authority)?;
                let ctx = registry
                    .select_member(worker.user)
                    .map_err(|_| WorkerError::Authority)?;
                let relations = HashSet::new();
                let cat = Catalog {
                    types: &worker.types,
                    relations: &relations,
                    tools: &worker.tools,
                    issuers: &worker.issuers,
                };
                let pins = TerminalAttestorPins {
                    authority: FileAttestorPins {
                        dispatcher_key: worker.dispatcher.verifying_key().to_bytes(),
                        dispatcher_expires_at: obs.expires,
                        worker_key: worker.device.verifying_key().to_bytes(),
                    },
                    ship: obs.ship,
                    resource: obs.resource,
                    connector: obs.connector,
                    generation: obs.generation,
                    grant,
                    tool: worker.tools[0].id,
                };
                let mut signer = SignerKey(worker.attestor.clone());
                let attestor_public = signer.0.verifying_key().to_bytes();
                let device = Device {
                    ship: obs.ship,
                    resource: obs.resource,
                    connector: obs.connector,
                    generation: obs.generation,
                    host_identity: obs.host_identity,
                    public_key: pins.authority.worker_key,
                    journal: &worker.journal,
                    file_root: None,
                    write_root: None,
                };
                let proof = NativeProof(|d: &ReadDispatch, l: &[u8; 64], s: &[u8; 64]| {
                    let resolved = registry
                        .resolve_operation(
                            &ctx,
                            &cat,
                            &ReadQuery {
                                resource: obs.resource,
                                tool: worker.tools[0].id,
                                grant,
                                job: d.lease.binding.job,
                                operation: &d.operation,
                                observation: &obs,
                                observation_signature: &signature,
                                independent_host_identity: obs.host_identity,
                                allocation: None,
                                now: epoch(),
                            },
                        )
                        .map_err(|_| WorkerError::Authority)?;
                    issue_claimed_terminal_authority(&resolved, &ctx, d, l, s, &pins, &mut signer)
                });
                let loader = AttestedAuthorityLoader::new(
                    proof,
                    attestor_public,
                    pins.authority.worker_key,
                )?;
                let mut session = AttestedTerminal::accept(
                    stream,
                    &device,
                    loader,
                    Command::new("/bin/cat"),
                    uid,
                    pid,
                )
                .map_err(|error| {
                    eprintln!("Console fixture worker open failed: {error}");
                    WorkerError::Authority
                })?;
                while !worker_stop.load(Ordering::Acquire) && Instant::now() < deadline {
                    match session.step() {
                        Ok(true) => std::thread::sleep(Duration::from_millis(50)),
                        Ok(false) => break,
                        Err(_) if worker_stop.load(Ordering::Acquire) => break,
                        Err(error) => {
                            eprintln!("Console fixture worker exchange failed: {error}");
                            return Err(WorkerError::Authority);
                        }
                    }
                }
                session.close();
                Ok(())
            })();
            let _ = finished.send(result.is_ok());
        });
        Ok(AuthorityMaterial {
            worker_pid: pid,
            observation,
            signature,
            issuer: Box::new(HttpSigningKey(f.issuer.clone())),
            dispatch: Box::new(HttpSigningKey(f.dispatcher.clone())),
            observer: Box::new(TerminalFixtureObserver {
                resource: f.resource.id,
                connector: f.connector,
                generation: f.generation,
                stop,
            }),
        })
    }
}

// Pause a single exchange after it is admitted and forwards its input.
type ExchangePause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

struct PausedTerminalRuntime {
    runtime: arcum_control::native_terminal_unix::ScopedUnixTerminalRuntime,
    pause: std::sync::Mutex<Option<ExchangePause>>,
}

impl arcum_control::native_terminal::TerminalRuntime for PausedTerminalRuntime {
    fn available(&self, resource: &InventoryResource) -> bool {
        self.runtime.available(resource)
    }

    fn open(
        &self,
        resource: &InventoryResource,
    ) -> Result<arcum_control::native_terminal::TerminalChannel, DeliveryError> {
        let mut channel = self.runtime.open(resource)?;
        channel.stream = Box::new(PausedTerminalTransport {
            stream: channel.stream,
            pause: self.pause.lock().unwrap().take(),
        });
        Ok(channel)
    }
}

struct PausedTerminalTransport {
    stream: Box<dyn arcum_control::native_terminal::TerminalTransport>,
    pause: Option<ExchangePause>,
}

impl std::io::Read for PausedTerminalTransport {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(buf)
    }
}

impl std::io::Write for PausedTerminalTransport {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl arcum_control::native_terminal::TerminalTransport for PausedTerminalTransport {
    fn begin_frame(&mut self) -> std::io::Result<()> {
        self.stream.begin_frame()
    }

    fn output_ready(&mut self) -> std::io::Result<bool> {
        if let Some((entered, resume)) = self.pause.take() {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        self.stream.output_ready()
    }
}

fn exercise_terminal_http(path: &Path, fixture: HttpFixture, visibility: Uuid, grant: Uuid) {
    use arcum_control::{
        native_files::unix_runtime::RoutePin,
        native_peer_channel::UnixPeerRoute,
        native_runtime::serve_native_with_runtimes,
        native_terminal_unix::{ScopedUnixTerminalRuntime, TerminalRoute},
    };
    use std::{
        io::Write,
        os::unix::{
            fs::{OpenOptionsExt, PermissionsExt},
            net::UnixListener,
        },
        sync::{mpsc, Arc, Mutex},
    };
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let socket = fixture.journal.join("terminal.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let pin = RoutePin {
        resource: fixture.resource.clone(),
        connector: fixture.connector,
        generation: fixture.generation,
        independent_host: fixture.host,
        observation_key: fixture.device.verifying_key().to_bytes(),
        issuer_key: fixture.issuer.verifying_key().to_bytes(),
        dispatch_key: fixture.dispatcher.verifying_key().to_bytes(),
        channel: UnixPeerRoute::new(socket, uid, Duration::from_secs(10)).unwrap(),
    };
    let worker_key = fixture.device.verifying_key().to_bytes();
    let fixture = Arc::new(fixture);
    let (finished, done) = mpsc::channel();
    let provider = Arc::new(TerminalHttpProvider {
        fixture: fixture.clone(),
        grant,
        listener: Mutex::new(Some(listener)),
        finished: Mutex::new(Some(finished)),
    });
    let (entered, exchange_entered) = mpsc::channel();
    let (resume_exchange, resume) = mpsc::channel();
    let registry = arcum_store::route_registry::RouteRegistry::validate(vec![fixture.route.clone()]).unwrap();
    let native_registry = ShipRuntimeRegistry::open(
        &registry, fixture.route.scope, &fixture.connection,
    ).unwrap();
    // The exact enrolled device and its current terminal capability must match
    // before the supervisor-backed carrier is mounted.
    let terminal = Arc::new(PausedTerminalRuntime {
        runtime: ScopedUnixTerminalRuntime::new_with_registry(
            &native_registry, [TerminalRoute { pin, worker_key }], provider,
        ).unwrap(),
        pause: Mutex::new(Some((entered, resume))),
    });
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
    let raw = arcum_domain::generate_connector_key().to_bytes();
    let alternate = arcum_domain::generate_connector_key().to_bytes();
    let token = hex::encode(raw);
    let second = hex::encode(alternate);
    let expires = epoch() + 480;
    protected(
        &session,
        serde_json::json!({"sessions":[
            {"user":fixture.user,"ship":fixture.resource.ship_id,"hash":arcum_domain::token_hash(&raw),"expires":expires,"active":true},
            {"user":fixture.user,"ship":fixture.resource.ship_id,"hash":arcum_domain::token_hash(&alternate),"expires":expires,"active":true}
        ]}),
    );
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    protected(
        &config,
        serde_json::json!({"bind":addr,"https_origin":ORIGIN,"route":fixture.route,"connection":fixture.connection,
        "sessions":session,"types":fixture.types,"relations":[],"tools":fixture.tools,"issuers":fixture.issuers,
        "terminal_limits":{"total":1,"per_user":1,"per_resource":1}}),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    drop(sock);
    let server = rt.spawn(async move {
        serve_native_with_runtimes(&config, Arc::new(NoFileFixture), terminal).await
    });
    let until = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(addr).is_err() {
        assert!(!server.is_finished() && Instant::now() < until);
        std::thread::sleep(Duration::from_millis(25));
    }
    let headers = format!("Cookie: __Host-arcum-v4={token}\r\nOrigin: {ORIGIN}\r\n");
    let other = format!("Cookie: __Host-arcum-v4={second}\r\nOrigin: {ORIGIN}\r\n");
    let open=serde_json::json!({"resource":fixture.resource.id,"visibility":visibility,"tool":fixture.tools[0].id,"grant":grant,"cols":80,"rows":24}).to_string();
    let root = "/v4/ship/console/";
    let send = |route: &str, h: &str, body: &str| {
        post(addr, &format!("{root}{route}"), "application/json", h, body)
    };
    assert!(send("open", &format!("Origin: {ORIGIN}\r\n"), &open).starts_with("HTTP/1.1 401 "));
    assert!(send(
        "open",
        &format!("Cookie: __Host-arcum-v4={token}\r\nOrigin: https://wrong.invalid\r\n"),
        &open
    )
    .starts_with("HTTP/1.1 403 "));
    let response = send("open", &headers, &open);
    assert!(
        response.starts_with("HTTP/1.1 200 "),
        "open: {}",
        response.lines().next().unwrap_or("")
    );
    let opened: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let id = opened["session"].as_str().unwrap();
    let saturated = send("open", &headers, &open);
    assert!(
        saturated.starts_with("HTTP/1.1 503 "),
        "concurrent open with one configured slot: {}",
        saturated.lines().next().unwrap_or("")
    );
    let poll = serde_json::json!({"session":id,"input":null}).to_string();
    assert!(send("exchange", &other, &poll).starts_with("HTTP/1.1 403 "));
    let input=serde_json::json!({"session":id,"input":{"type":"input","bytes":b"native-http-console-fixture\n"}}).to_string();
    let mut response = std::thread::scope(|scope| {
        let admitted = scope.spawn(|| send("exchange", &headers, &input));
        if let Err(error) = exchange_entered.recv_timeout(Duration::from_secs(100)) {
            drop(resume_exchange);
            let response = admitted.join().unwrap();
            panic!(
                "admitted exchange did not reach the transport ({error}): {}",
                response.lines().next().unwrap_or("")
            );
        }
        let competing = send("exchange", &headers, &poll);
        let invalid =
            serde_json::json!({"session":id,"input":{"type":"resize","cols":0,"rows":30}})
                .to_string();
        let competing_invalid = send("exchange", &headers, &invalid);
        resume_exchange.send(()).unwrap();
        assert!(competing.starts_with("HTTP/1.1 409 "));
        assert!(competing_invalid.starts_with("HTTP/1.1 409 "));
        admitted.join().unwrap()
    });
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut output = Vec::new();
    loop {
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "exchange: {}",
            response.lines().next().unwrap_or("")
        );
        let row: serde_json::Value =
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(row["closed"], false);
        output.extend(serde_json::from_value::<Vec<u8>>(row["bytes"].clone()).unwrap());
        if output
            .windows(b"native-http-console-fixture".len())
            .any(|b| b == b"native-http-console-fixture")
        {
            break;
        }
        assert!(Instant::now() < deadline, "PTY output timeout");
        response = send("exchange", &headers, &poll);
    }
    let resize = serde_json::json!({"session":id,"input":{"type":"resize","cols":100,"rows":30}})
        .to_string();
    assert!(send("exchange", &headers, &resize).starts_with("HTTP/1.1 200 "));
    let close = serde_json::json!({"session":id}).to_string();
    assert!(send("close", &headers, &close).starts_with("HTTP/1.1 200 "));
    assert!(send("exchange", &headers, &poll).starts_with("HTTP/1.1 409 "));
    assert!(done.recv_timeout(Duration::from_secs(20)).unwrap());
    server.abort();
    println!("PASS native authenticated Console HTTP open/input/output/resize/close, configured quota rejection and exact credential isolation; same-host non-root PTY, no closure claim");
}

#[test]
fn native_enrollment_observation_http_flow() {
    enrollment_observation_http_flow(false, None);
}

#[test]
fn native_enrolled_ship_recovery() {
    enrollment_observation_http_flow(true, None);
}

#[test]
#[ignore = "requires a disposable real Arcum Auth authority and fixture credentials"]
fn native_external_auth_http_flow() {
    let path = PathBuf::from(std::env::var_os("ARCUM_AUTH_HTTP_FIXTURE").expect("auth fixture"));
    let fixture: ExternalAuthFixture = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    enrollment_observation_http_flow(false, Some(fixture));
}

#[derive(serde::Deserialize)]
struct ExternalAuthFixture {
    config: serde_json::Value,
    access: String,
    wrong_audience: String,
    revoked: String,
}

fn enrollment_observation_http_flow(recover: bool, external: Option<ExternalAuthFixture>) {
    use arcum_domain::{
        enrollment::{InstallClaim, InstallReceipt},
        server::{Observation, ServerMetrics},
    };
    use arcum_store::{
        route_registry::RouteRegistry,
        ship_authority::{
            bootstrap::{initialize_empty_ship_lab, Bootstrap},
            enrollment::ShipEnrollmentStore,
            MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE,
        },
    };
    use std::io::{Read, Write};
    use std::os::unix::fs::DirBuilderExt;
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("ARCUM_SSDB_BIN"));
    let root = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("ARCUM_MAP_LAB")).join(
        format!("observe-{}", &Uuid::new_v4().simple().to_string()[..10]),
    );
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let db = root.join("db");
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
    let mut args = vec!["table", dbs, "ship", "create", MEMBERSHIP_TABLE];
    args.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &args);
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(root.join("engine.log")).unwrap(),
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
    let master = Uuid::new_v4();
    let visibility = Uuid::new_v4();
    let r = route(ship, &ep);
    let routes = RouteRegistry::validate(vec![r]).unwrap();
    initialize_empty_ship_lab(
        &routes,
        r.scope,
        &connection,
        Bootstrap {
            master,
            membership: Uuid::new_v4(),
            visibility_grant: visibility,
            reason: Uuid::new_v4(),
            now: epoch(),
            visibility_expires: epoch() + 600,
        },
        true,
    )
    .unwrap();
    let registry = ShipRuntimeRegistry::open(&routes, r.scope, &connection).unwrap();
    let enrollment = ShipEnrollmentStore::open(&routes, r.scope, &connection).unwrap();
    let ctx = registry.select_member(master).unwrap();
    let sessions = root.join("sessions.json");
    let config = root.join("bridge.json");
    let raw = arcum_domain::generate_connector_key().to_bytes();
    let account_token = hex::encode(raw);
    protected_config(&sessions,&serde_json::json!({"sessions":[
        {"user":master,"ship":ship,"hash":arcum_domain::token_hash(&raw),"expires":epoch()+600,"active":true}
    ]})).unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let mut bridge_config = serde_json::json!({"bind":addr,"https_origin":ORIGIN,
        "route":r,"connection":connection,"types":[{"id":"server","version":1}],
        "relations":[],"tools":[],"issuers":[],"observation_master":master
    });
    if let Some(auth) = &external {
        let mut config = auth.config.clone();
        config["ship"] = serde_json::json!(ship);
        config["accounts"][0]["account"] = serde_json::json!(master);
        bridge_config["arcum_auth"] = config;
    } else {
        bridge_config["sessions"] = serde_json::json!(sessions);
    }
    protected_config(&config, &bridge_config).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    drop(socket);
    let server =
        rt.spawn(async move { arcum_control::native_runtime::serve_native(&config).await });
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(addr).is_err() {
        assert!(!server.is_finished() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(25));
    }
    if let Some(auth) = external {
        let request = |route: &str, credential: &str, status: u16| {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            write!(stream, "GET {route} HTTP/1.1\r\nHost: bridge-fixture.invalid\r\nConnection: close\r\n{credential}\r\n").unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "expected {status}, got {}",
                response.lines().next().unwrap_or("")
            );
            response
        };
        let bearer = |token: &str| format!("Authorization: Bearer {token}\r\n");
        let accepted = request("/v4/ship", &bearer(&auth.access), 200);
        let body: serde_json::Value =
            serde_json::from_str(accepted.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["ship"], serde_json::json!(ship));
        request("/v4/ship", &bearer(&auth.wrong_audience), 401);
        request("/v4/ship", &bearer(&auth.revoked), 401);
        request(
            "/v4/ship",
            &format!("Cookie: __Host-arcum-v4={account_token}\r\n"),
            401,
        );
        let form = request("/v4/session", "", 200);
        assert!(form.contains("maxlength=\"67\""));
        let sign_in = |token: &str, origin: &str| {
            post(
                addr,
                "/v4/session",
                "application/x-www-form-urlencoded",
                &format!("Origin: {origin}\r\n"),
                &format!("token={token}"),
            )
        };
        assert!(sign_in(&auth.access, "https://other.invalid").starts_with("HTTP/1.1 401 "));
        assert!(sign_in(&auth.revoked, ORIGIN).starts_with("HTTP/1.1 401 "));
        assert!(sign_in(&auth.wrong_audience, ORIGIN).starts_with("HTTP/1.1 401 "));
        let accepted = sign_in(&auth.access, ORIGIN);
        assert!(
            accepted.starts_with("HTTP/1.1 303 "),
            "external browser sign-in status: {}",
            accepted.lines().next().unwrap_or("")
        );
        let set_cookie = accepted
            .lines()
            .find_map(|line| line.strip_prefix("set-cookie: "))
            .unwrap();
        assert!(set_cookie.contains("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age="));
        let cookie = format!("Cookie: {}\r\n", set_cookie.split(';').next().unwrap());
        request("/v4/ship", &cookie, 200);
        request(
            "/v4/ship",
            &format!("{cookie}{}", bearer(&auth.access)),
            401,
        );
        request(
            "/v4/ship",
            &format!("Cookie: __Host-arcum-v4={}\r\n", auth.revoked),
            401,
        );
        let blocked = post(
            addr,
            "/v4/ship/install-token",
            "application/json",
            &format!("{cookie}Origin: https://other.invalid\r\n"),
            "{}",
        );
        assert!(blocked.starts_with("HTTP/1.1 403 "));
        let signout = post(
            addr,
            "/v4/signout",
            "application/x-www-form-urlencoded",
            &format!("{cookie}Origin: {ORIGIN}\r\n"),
            "",
        );
        assert!(signout.starts_with("HTTP/1.1 303 "));
        assert!(signout.contains("Max-Age=0"));
        server.abort();
        println!("PASS real Arcum Auth HTTPS bearer and browser session, native SSDB Ship authority, cross-origin, wrong audience and revoked token refusal");
        return;
    }
    let issue_claim = |target: Option<Uuid>, device: &SigningKey| {
        let n = epoch();
        let token = enrollment
            .issue_install(&ctx, target, true, false, n + 480, n)
            .unwrap();
        let mut claim = InstallClaim {
            token,
            name: "native-telemetry-fixture".into(),
            existing_resource: target,
            request: Uuid::new_v4(),
            generation_id: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            public_key: device.verifying_key().to_bytes(),
            signature: vec![],
        };
        claim.signature = device
            .sign(&claim.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        claim
    };
    let claim_http = |claim: &InstallClaim| {
        let response = post(
            addr,
            "/v4/enrollment/claim",
            "application/json",
            "",
            &serde_json::to_string(claim).unwrap(),
        );
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "claim: {}",
            response.lines().next().unwrap_or("")
        );
        serde_json::from_str::<InstallReceipt>(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    let device = arcum_domain::generate_connector_key();
    let claim = issue_claim(None, &device);
    let first = claim_http(&claim);
    assert_eq!(first.receipt.generation, 1);
    assert!(first.receipt.ceiling.read_only);
    assert_eq!(claim_http(&claim), first);
    let observe = |receipt: &InstallReceipt, key: &SigningKey, total: u64, idle: u64| {
        let mut o = Observation {
            ship,
            resource: receipt.resource,
            connector: receipt.receipt.connector,
            generation: receipt.receipt.generation,
            observed_at: epoch(),
            kernel: "Linux fixture".into(),
            architecture: "x86_64".into(),
            metrics: ServerMetrics {
                uptime_seconds: 100,
                logical_cpu_count: 2,
                memory_total_bytes: 4096,
                memory_available_bytes: 2048,
                cpu_total_ticks: total,
                cpu_idle_ticks: idle,
                load_milli: [0, 0, 0],
            },
            io: None,
            signature: vec![],
        };
        o.signature = key.sign(&o.signing_bytes().unwrap()).to_bytes().to_vec();
        o
    };
    let submit = |o: &Observation, status: u16| {
        let response = post(
            addr,
            "/v4/observe",
            "application/json",
            "",
            &serde_json::to_string(o).unwrap(),
        );
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "observation expected {status}, got {}",
            response.lines().next().unwrap_or("")
        );
    };
    let workspace = |resource: Uuid| {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        write!(s,"GET /v4/ship/workspace?grant={visibility}&resource={resource} HTTP/1.1\r\nHost: bridge-fixture.invalid\r\nConnection: close\r\nCookie: __Host-arcum-v4={account_token}\r\n\r\n").unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "workspace: {}",
            response.lines().next().unwrap_or("")
        );
        serde_json::from_str::<serde_json::Value>(response.split_once("\r\n\r\n").unwrap().1)
            .unwrap()
    };
    let sample = observe(&first, &device, 100, 40);
    submit(&sample, 204);
    submit(&sample, 409);
    let view = workspace(first.resource);
    assert_eq!(view["mode"], "locked");
    assert_eq!(view["observation"]["generation"], 1);
    assert_eq!(view["file_manager"], false);
    assert_eq!(view["terminal_ready"], false);
    std::thread::sleep(Duration::from_secs(1));
    let mut second_sample = observe(&first, &device, 200, 90);
    use arcum_domain::server::{FilesystemMetrics, IoMetrics, NetworkTotals};
    second_sample.io = Some(IoMetrics {
        root_filesystem: Some(FilesystemMetrics {
            total_bytes: 4096,
            available_bytes: 1024,
        }),
        network: Some(NetworkTotals {
            received_bytes: 1200,
            transmitted_bytes: 200,
        }),
    });
    second_sample.signature = device
        .sign(&second_sample.signing_bytes().unwrap())
        .to_bytes()
        .to_vec();
    let mut tampered = second_sample.clone();
    tampered
        .io
        .as_mut()
        .unwrap()
        .network
        .as_mut()
        .unwrap()
        .received_bytes += 1;
    submit(&tampered, 403);
    let mut stripped = second_sample.clone();
    stripped.io = None;
    submit(&stripped, 403);
    submit(&second_sample, 204);
    let io_view = workspace(first.resource);
    assert_eq!(
        io_view["observation"]["io"]["network"]["received_bytes"],
        1200
    );
    assert_eq!(
        io_view["observation"]["io"]["root_filesystem"]["available_bytes"],
        1024
    );
    assert_eq!(
        workspace(first.resource)["observation"]["cpu_percent"],
        50.0
    );
    let successor = arcum_domain::generate_connector_key();
    let replacement = issue_claim(Some(first.resource), &successor);
    let second = claim_http(&replacement);
    assert_eq!(second.resource, first.resource);
    assert_eq!(second.receipt.generation, 2);
    assert!(post(
        addr,
        "/v4/enrollment/claim",
        "application/json",
        "",
        &serde_json::to_string(&claim).unwrap()
    )
    .starts_with("HTTP/1.1 403 "));
    assert!(workspace(first.resource)["observation"].is_null());
    let retired = observe(&first, &device, 300, 150);
    submit(&retired, 403);
    let current = observe(&second, &successor, 100, 50);
    submit(&current, 204);
    let view = workspace(second.resource);
    assert_eq!(view["observation"]["generation"], 2);
    assert!(view["observation"]["cpu_percent"].is_null());
    assert_eq!(view["mode"], "locked");
    assert_eq!(view["file_manager"], false);
    assert_eq!(view["terminal_ready"], false);
    if !recover {
        let revoke = |claim: &InstallClaim, origin: &str, expected: u16| {
            let (id, _) = arcum_domain::parse_token(&claim.token).unwrap();
            let response = post(
                addr,
                "/v4/ship/install-token/revoke",
                "application/json",
                &format!("Authorization: Bearer {account_token}\r\nOrigin: {origin}\r\n"),
                &serde_json::json!({"id":id}).to_string(),
            );
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected} ")),
                "revoke: {}",
                response.lines().next().unwrap_or("")
            );
        };
        let denied_claim = |claim: &InstallClaim| {
            assert!(post(
                addr,
                "/v4/enrollment/claim",
                "application/json",
                "",
                &serde_json::to_string(claim).unwrap()
            )
            .starts_with("HTTP/1.1 403 "));
        };
        let unused = issue_claim(None, &device);
        revoke(&unused, "https://other.invalid", 403);
        revoke(&unused, ORIGIN, 204);
        revoke(&unused, ORIGIN, 204);
        denied_claim(&unused);
        revoke(&replacement, ORIGIN, 204);
        denied_claim(&replacement);
        submit(&observe(&second, &successor, 301, 90), 403);
        assert!(workspace(second.resource)["observation"].is_null());
        let reissued = issue_claim(Some(second.resource), &successor);
        assert_eq!(claim_http(&reissued).receipt.generation, 3);
        println!("PASS pending and redeemed install-token revocation, retired telemetry refusal, and fresh replacement");
    }
    server.abort();
    println!("PASS fresh LOCKED Ship: HTTP token claim, idempotent reconciliation, signed telemetry and CPU delta, tamper/replay denial, generation rotation, retired token/device denial, no execution authority");

    if recover {
        rt.block_on(server).unwrap_err();
        drop(engine);
        let backup = root.join("ship.bak");
        run(&bin, &["backup", dbs, "ship", backup.to_str().unwrap()]);
        run(
            &bin,
            &["restore", dbs, "ship", backup.to_str().unwrap(), "shipcopy"],
        );
        run(&bin, &["reconnect", dbs, "shipcopy", "recovered"]);

        let mut recovered_engine = Engine {
            bin: bin.clone(),
            db: db.clone(),
            process: Some(
                Command::new(&bin)
                    .args(["serve", dbs])
                    .stdout(Stdio::null())
                    .stderr(Stdio::from(
                        fs::File::create(root.join("recovery-engine.log")).unwrap(),
                    ))
                    .spawn()
                    .unwrap(),
            ),
        };
        let restored_connection = db.join("apps/recovered/connection");
        let restored_ep = Endpoint::read(&restored_connection).unwrap();
        let restored_route = route(ship, &restored_ep);
        assert_ne!(restored_route.identity, r.identity);
        let restored_routes = RouteRegistry::validate(vec![restored_route]).unwrap();
        let restored =
            ShipRuntimeRegistry::open(&restored_routes, restored_route.scope, &restored_connection)
                .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let restored_master = loop {
            if let Ok(ctx) = restored.select_member(master) {
                break ctx;
            }
            assert!(recovered_engine
                .process
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none());
            assert!(
                Instant::now() < deadline,
                "restored authority failed to open"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(restored.operating_mode(&restored_master).unwrap(), "LOCKED");
        assert!(restored.select_member(Uuid::new_v4()).is_err());
        let types = HashSet::from([ResourceType {
            id: "server".into(),
            version: 1,
        }]);
        let relations = HashSet::new();
        let catalog = Catalog {
            types: &types,
            relations: &relations,
            tools: &[],
            issuers: &[],
        };
        restored
            .verify_server_observation(
                master,
                &catalog,
                &observe(&second, &successor, 100, 50),
                epoch(),
            )
            .unwrap();
        assert!(matches!(
            restored.verify_server_observation(
                master,
                &catalog,
                &observe(&first, &device, 300, 150),
                epoch()
            ),
            Err(StoreError::Denied)
        ));
        println!("PASS restored populated Ship: LOCKED mode, current device accepted, retired device and unknown member denied");
    }
}
