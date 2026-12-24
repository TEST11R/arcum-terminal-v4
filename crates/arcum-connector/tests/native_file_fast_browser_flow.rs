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
    disposable_file_flow(Flow::Read);
}

#[test]
fn native_disposable_file_write_http_flow() {
    disposable_file_flow(Flow::Write);
}

#[test]
fn native_terminal_claim_to_attested_pty() {
    disposable_file_flow(Flow::Pty);
}

#[test]
fn native_terminal_independent_attestor_loss() {
    disposable_file_flow(Flow::AttestorLoss);
}

#[test]
fn native_terminal_abandoned_exchange() {
    disposable_file_flow(Flow::Console(ConsoleFixture::Disconnect));
}

#[test]
fn native_terminal_http_flow() {
    disposable_file_flow(Flow::Console(ConsoleFixture::Http));
}

#[test]
#[ignore = "requires the pinned Chromium fixture and private terminal config"]
fn native_terminal_browser_flow() {
    disposable_file_flow(Flow::Console(ConsoleFixture::Browser));
}

#[test]
#[ignore = "opt-in repeated native Chromium Console acceptance; independent closure remains gated"]
fn native_terminal_browser_repeated() {
    disposable_file_flow(Flow::Console(ConsoleFixture::BrowserRepeated));
}

#[path = "native_file_fast_browser_flow/console_acceptance.rs"]
mod console_acceptance;
#[path = "native_file_fast_browser_flow/fixed_operation.rs"]
mod fixed_operation;

#[derive(Clone, Copy, PartialEq)]
enum ConsoleFixture {
    Disconnect,
    Http,
    Browser,
    BrowserRepeated,
}

#[test]
fn native_file_capacity_survives_disconnect() {
    disposable_file_flow(Flow::Capacity);
}

#[path = "native_file_fast_browser_flow/copy.rs"]
mod copy;

#[test]
fn native_copy_between_enrolled_resources() {
    disposable_file_flow(Flow::Copy);
}

#[test]
fn native_move_between_enrolled_resources() {
    disposable_file_flow(Flow::Move);
}

#[test]
fn native_move_uncertain_destination_and_revocation() {
    disposable_file_flow(Flow::UncertainMove);
}

#[derive(Clone, Copy)]
enum Flow {
    Move,
    UncertainMove,
    Copy,
    Read,
    Write,
    Capacity,
    Pty,
    AttestorLoss,
    Console(ConsoleFixture),
}

fn disposable_file_flow(flow: Flow) {
    let moving = matches!(flow, Flow::Move | Flow::UncertainMove);
    let terminal = matches!(flow, Flow::Pty | Flow::AttestorLoss | Flow::Console(_));
    let write = terminal || matches!(flow, Flow::Write);
    let console = match flow {
        Flow::Console(mode) => Some(mode),
        _ => None,
    };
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
    let capability = if terminal {
        Capability::TerminalOpen
    } else if write {
        Capability::FilesWrite
    } else {
        Capability::FilesRead
    };
    let token = enrollment
        .issue_install(&ctx, None, true, write || moving, issued + 600, issued)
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
        } else if moving {
            OperationKind::FileRemove
        } else if write {
            OperationKind::FileCreate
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
                policies: std::iter::once(capability)
                    .chain(moving.then_some(Capability::FilesWrite))
                    .map(|capability| ExecutionPolicy {
                        ship,
                        resource: rid,
                        capability,
                        revision: 1,
                        policy_revision: ctx.policy_revision(),
                        max_lease_seconds: 120,
                        concurrency_limit: 1,
                        maintenance_allowed: false,
                        active: true,
                    })
                    .collect(),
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
        capabilities: [capability, Capability::InventoryRead]
            .into_iter()
            .chain(moving.then_some(Capability::FilesWrite))
            .collect(),
        expires: now() + 600,
        active: true,
    };
    let issue = |capability| {
        access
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
            .unwrap()
    };

    let grant = issue(capability);
    let remove_grant = moving.then(|| issue(Capability::FilesWrite).id);
    let config_dir = if matches!(
        flow,
        Flow::Capacity | Flow::Copy | Flow::Move | Flow::UncertainMove
    ) {
        use std::os::unix::fs::DirBuilderExt;
        let path = parent.join("private-config");
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Some(path.into_os_string())
    } else if console.is_some() {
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
        let mut fixture = HttpFixture {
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
            remove_grant,
        };
        if let Some(mode) = console {
            exercise_terminal_http(
                mode,
                Path::new(&config_dir),
                fixture,
                visibility_grant.id,
                grant.id,
                &db,
                &bin,
            );
        } else {
            let jobs = || runtime.lease_store().own_jobs(&ctx).unwrap().0.len();
            let destination = matches!(flow, Flow::Copy | Flow::Move | Flow::UncertainMove)
                .then(|| copy::enroll(&mut fixture, &parent, matches!(flow, Flow::UncertainMove)));
            exercise_http(
                destination,
                if matches!(flow, Flow::Capacity) {
                    Some(&jobs)
                } else {
                    None
                },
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
        let mut independent = matches!(flow, Flow::AttestorLoss).then(|| {
            let t = now();
            let observation = HostObservation {
                id: Uuid::new_v4(),
                ship,
                resource: rid,
                connector,
                generation,
                host_identity,
                observed_at: t,
                expires: t + 90,
            };
            let signature = device
                .sign(&observation_bytes(&observation))
                .to_bytes()
                .to_vec();
            start_terminal_attestor(
                &parent,
                AttestorFixture {
                    route: r,
                    connection: connection.clone(),
                    user,
                    types: types.clone(),
                    tools: tools.to_vec(),
                    issuers: issuers.to_vec(),
                    observation,
                    signature,
                    dispatcher_key: pins.authority.dispatcher_key,
                    worker_key: pins.authority.worker_key,
                    attestor_seed: attestor.0.to_bytes(),
                    worker_pid: std::process::id(),
                    operation: OperationKind::TerminalOpen,
                    grant: grant.id,
                    tool: tools[0].id,
                },
            )
        });
        let endpoint = independent.as_ref().map(|owner| {
            (
                owner.path.join("attestor.sock"),
                owner.attestor.as_ref().unwrap().id(),
            )
        });
        let calls = Cell::new(0);
        let proof_source = NativeProof(|d: &ReadDispatch, l: &[u8; 64], s: &[u8; 64]| {
            calls.set(calls.get() + 1);
            if let Some((path, pid)) = &endpoint {
                use arcum_connector::file_authority_channel::{
                    FileAttestorPeer, OneShotTerminalProofChannel,
                };
                let peer = FileAttestorPeer::new(uid, *pid)?;
                let stream = UnixStream::connect(path).map_err(|_| WorkerError::Authority)?;
                return OneShotTerminalProofChannel::from_unix_peer(
                    stream,
                    &peer,
                    Duration::from_secs(10),
                )?
                .fetch_proof(d, l, s);
            }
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
        if let Some(owner) = &mut independent {
            let mut child = owner.attestor.take().unwrap();
            assert!(child.try_wait().unwrap().is_none());
            child.kill().unwrap();
            child.wait().unwrap();
            let prior = calls.get();
            assert!(session.step().is_err());
            assert_eq!(calls.get(), prior + 1);
            assert!(!session.step().unwrap());
            assert_eq!(fs::read_dir(&journal).unwrap().count(), 1);
            println!(
                "PASS separate PID AFP1 terminal proofs, PTY echo and fail-closed attestor loss"
            );
            return;
        }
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
        if self
            .path
            .parent()
            .is_some_and(|dir| dir.join("withhold-closure").exists())
        {
            return false;
        }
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
    let (config, cfg) = receive_config::<ChildFixture>();
    let worker_uid = unsafe { libc::geteuid() };
    assert_ne!(worker_uid, 0);
    let sock = config.join("worker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    let marker = config.join("ready");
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

#[derive(Clone)]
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
    remove_grant: Option<Uuid>,
}
impl FileRuntime for HttpFixture {
    fn available(&self, r: &InventoryResource) -> bool {
        *r == self.resource
    }

    fn open(&self, r: &InventoryResource) -> Result<Channel, DeliveryError> {
        use arcum_control::native_peer_channel::UnixPeerRoute;
        use std::os::unix::fs::DirBuilderExt;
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
            supervised.child = Some(start_fixture_child(
                "native_http_worker_child",
                &supervised.path,
            )?);
            let child = supervised.child.as_mut().ok_or(DeliveryError::Transport)?;
            provision(
                child,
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
            )?;
            wait_fixture_ready(child, &supervised.path.join("ready"))?;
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
    finish_post(start_post(addr, route, content_type, headers, bytes))
}

fn start_post(
    addr: std::net::SocketAddr,
    route: &str,
    content_type: &str,
    headers: &str,
    bytes: &str,
) -> std::net::TcpStream {
    use std::io::Write;
    let mut sock = std::net::TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(110)))
        .unwrap();
    write!(sock, "POST {route} HTTP/1.1\r\nHost: bridge-fixture.invalid\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{headers}\r\n{bytes}", bytes.len()).unwrap();
    sock
}

fn finish_post(mut sock: std::net::TcpStream) -> String {
    use std::io::Read;
    let mut response = String::new();
    sock.read_to_string(&mut response).unwrap();
    response
}

fn run_browser(
    script: &std::ffi::OsStr,
    addr: std::net::SocketAddr,
    origin: &str,
    path: &Path,
    token: &str,
    mode: &str,
) {
    assert!(
        run_browser_status(script, addr, origin, path, token, mode).success(),
        "native browser fixture failed"
    );
}
fn run_browser_status(
    script: &std::ffi::OsStr,
    addr: std::net::SocketAddr,
    origin: &str,
    path: &Path,
    token: &str,
    mode: &str,
) -> std::process::ExitStatus {
    use std::io::Write;
    let mut browser = Command::new(std::env::var_os("ARCUM_FILE_BROWSER_NODE").unwrap())
        .arg(script)
        .arg(addr.to_string())
        .arg(origin)
        .arg(path)
        .arg(std::env::var_os("ARCUM_FILE_BROWSER_PACKAGES").unwrap())
        .arg(std::env::var_os("ARCUM_FILE_BROWSER_CHROMIUM").unwrap())
        .arg(mode)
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
            eprintln!("native browser fixture timed out");
            break browser.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    result
}

// Block after real workspace authorization and before a channel can admit
// a lease. Only the recovery request opens the normal supervised worker.
struct ControlledRuntime {
    destination: Option<copy::Destination>,
    fixture: HttpFixture,
    entered: Option<std::sync::mpsc::Sender<std::sync::mpsc::Sender<()>>>,
    calls: std::sync::atomic::AtomicUsize,
}

impl FileRuntime for ControlledRuntime {
    fn available(&self, resource: &InventoryResource) -> bool {
        self.fixture.available(resource)
            || self
                .destination
                .as_ref()
                .is_some_and(|d| d.fixture.available(resource))
    }

    fn open(&self, resource: &InventoryResource) -> Result<Channel, DeliveryError> {
        if let Some(entered) = &self.entered {
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 4 {
                let (release, wait) = std::sync::mpsc::channel();
                entered
                    .send(release)
                    .map_err(|_| DeliveryError::Transport)?;
                // A dropped test controller also unblocks all workers on panic.
                let _ = wait.recv_timeout(Duration::from_secs(180));
                return Err(DeliveryError::Transport);
            }
        }
        if let Some(d) = &self.destination {
            if d.fixture.available(resource) {
                return d.fixture.open(resource);
            }
        }
        if let Some(grant) = self.fixture.remove_grant {
            // The single-request move fixture provisions stat, read and
            // conditional remove in order. All three still require exact
            // current native authority and separately verified signatures.
            match self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 | 1 => (),
                2 => {
                    let mut removal = self.fixture.clone();
                    removal.write_grant = Some(grant);
                    if removal.journal.join("replace-before-remove").exists() {
                        let path = removal.file_root.join("original.bin");
                        let original = path.with_extension("held");
                        fs::rename(&path, &original).map_err(|_| DeliveryError::Transport)?;
                        fs::copy(original, path).map_err(|_| DeliveryError::Transport)?;
                    }
                    return removal.open(resource);
                }
                _ => return Err(DeliveryError::Transport),
            }
        }
        self.fixture.open(resource)
    }
}

type HeldWorker = (Option<std::net::TcpStream>, std::sync::mpsc::Sender<()>);

fn hold_file_workers(
    addr: std::net::SocketAddr,
    headers: &str,
    request: &str,
    runtime: &ControlledRuntime,
    arrivals: std::sync::mpsc::Receiver<std::sync::mpsc::Sender<()>>,
    jobs: &dyn Fn() -> usize,
) -> Vec<HeldWorker> {
    let route = "/v4/ship/files";
    let mut held = Vec::new();
    assert_eq!(jobs(), 0);
    for _ in 0..4 {
        let client = start_post(addr, route, "application/json", headers, request);
        // Pair each socket with its own worker without guessing scheduling order.
        let release = arrivals.recv_timeout(Duration::from_secs(45)).unwrap();
        held.push((Some(client), release));
    }
    let saturated = || {
        let result = post(addr, route, "application/json", headers, request);
        assert!(result.starts_with("HTTP/1.1 503 "), "expected saturation");
        assert_eq!(runtime.calls.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert_eq!(jobs(), 0, "saturation must not create a native job");
    };
    saturated();
    drop(held[0].0.take().unwrap());
    // A native round trip gives the listener time to observe EOF. The worker
    // stays blocked until explicitly released, even if the HTTP future is gone.
    assert_eq!(jobs(), 0);
    saturated();
    let (client, release) = held.pop().unwrap();
    release.send(()).unwrap();
    assert!(finish_post(client.unwrap()).starts_with("HTTP/1.1 503 "));
    held
}

fn exercise_http(
    destination: Option<copy::Destination>,
    capacity_jobs: Option<&dyn Fn() -> usize>,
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
    let runner = if write || capacity_jobs.is_some() || destination.is_some() {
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
    let payload = if write {
        b"native separate write fixture".to_vec()
    } else {
        Vec::new()
    };
    let operation = if write {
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
    let req = serde_json::json!({"resource":fixture.resource.id, "visibility":visibility, "tool":fixture.tools[0].id,
        "grant":grant, "operation":operation, "payload":payload}).to_string();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    drop(slot);
    let (entered, arrivals) = std::sync::mpsc::channel();
    let runtime = std::sync::Arc::new(ControlledRuntime {
        destination,
        fixture,
        entered: capacity_jobs.map(|_| entered),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let provider = runtime.clone();
    let server = rt.spawn(async move { serve_native_with_file_runtime(&config, provider).await });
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
        run_browser(&script, addr, &origin, path, &token, "files");
        server.abort();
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
    if runtime.destination.is_some() {
        copy::exercise(addr, cookie, &runtime, visibility, grant);
        server.abort();
        return;
    }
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
    let held = capacity_jobs.map(|jobs| {
        hold_file_workers(
            addr,
            &format!("Cookie: {cookie}\r\n{headers}"),
            &req,
            &runtime,
            arrivals,
            jobs,
        )
    });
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
    if write {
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
    if let (Some(jobs), Some(held)) = (capacity_jobs, held) {
        assert_eq!(runtime.calls.load(std::sync::atomic::Ordering::SeqCst), 5);
        assert_eq!(jobs(), 1, "only the successful listing may admit a job");
        for (client, release) in held {
            release.send(()).unwrap();
            if let Some(client) = client {
                assert!(finish_post(client).starts_with("HTTP/1.1 503 "));
            }
        }
        println!("PASS four occupied file slots, disconnect retains capacity, fifth denied without admission, listing recovers");
    }
    server.abort();
    println!("PASS native login, TLS-proxy origin contract, anonymous/wrong-origin denial, and signed typed directory listing over loopback HTTP to a separate kernel-verified worker process");
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteWorkerFixture {
    attestor_pid: u32,
    observation: HostObservation,
    device_seed: [u8; 32],
    attestor_key: [u8; 32],
    file_root: PathBuf,
    journal: PathBuf,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestorFixture {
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
    operation: arcum_domain::typed_read::OperationKind,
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
// The supervisor transfers each role's material once over a dedicated
// anonymous pipe. Only the private socket directory is in the environment.
fn start_fixture_child(test: &str, directory: &Path) -> Result<Child, DeliveryError> {
    Command::new("/proc/self/exe")
        .args(["--ignored", "--exact", test, "--nocapture"])
        .env("ARCUM_FIXTURE_SOCKET_DIR", directory)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| DeliveryError::Transport)
}

const CONFIG_LIMIT: usize = 65536;

fn provision<T: serde::Serialize>(child: &mut Child, config: &T) -> Result<(), DeliveryError> {
    use std::io::Write;
    let mut pipe = child.stdin.take().ok_or(DeliveryError::Transport)?;
    let data = serde_json::to_vec(config).map_err(|_| DeliveryError::Transport)?;
    if data.len() > CONFIG_LIMIT {
        return Err(DeliveryError::Transport);
    }
    pipe.write_all(&data).map_err(|_| DeliveryError::Transport)
}

fn receive_config<T: serde::de::DeserializeOwned>() -> (PathBuf, T) {
    use std::io::Read;
    let directory =
        PathBuf::from(std::env::var_os("ARCUM_FIXTURE_SOCKET_DIR").expect("supervisor directory"));
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) }, 0);
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(CONFIG_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= CONFIG_LIMIT);
    (
        directory,
        serde_json::from_slice(&bytes).expect("private fixture configuration"),
    )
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
    fn write_kind(&self) -> arcum_domain::typed_read::OperationKind {
        use arcum_domain::typed_read::OperationKind;
        if self.remove_grant.is_some() {
            OperationKind::FileRemove
        } else {
            OperationKind::FileCreate
        }
    }
    fn start_write_children(
        &self,
        supervisor: &mut FixtureWorker,
        observation: &HostObservation,
        signature: [u8; 64],
        grant: Uuid,
    ) -> Result<(), DeliveryError> {
        supervisor.child = Some(start_fixture_child(
            "native_http_write_worker_child",
            &supervisor.path,
        )?);
        supervisor.attestor = Some(start_fixture_child(
            "native_http_write_attestor_child",
            &supervisor.path,
        )?);
        let worker = supervisor.child.as_mut().ok_or(DeliveryError::Transport)?;
        let attestor = supervisor
            .attestor
            .as_mut()
            .ok_or(DeliveryError::Transport)?;
        let worker_pid = worker.id();
        provision(
            attestor,
            &AttestorFixture {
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
                operation: self.write_kind(),
                tool: self
                    .tools
                    .iter()
                    .find(|tool| tool.kind == self.write_kind())
                    .ok_or(DeliveryError::Transport)?
                    .id,
            },
        )?;
        provision(
            worker,
            &WriteWorkerFixture {
                attestor_pid: attestor.id(),
                observation: observation.clone(),
                device_seed: self.device.to_bytes(),
                attestor_key: self.attestor.verifying_key().to_bytes(),
                file_root: self.file_root.clone(),
                journal: self.journal.clone(),
            },
        )?;
        wait_fixture_ready(attestor, &supervisor.path.join("attestor.ready"))?;
        wait_fixture_ready(worker, &supervisor.path.join("ready"))?;
        Ok(())
    }
}

#[test]
#[ignore = "isolated supervisor child"]
fn native_http_write_worker_child() {
    use arcum_connector::file_authority_channel::{FileAttestorPeer, OneShotWriteProofChannel};
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let (config, cfg) = receive_config::<WriteWorkerFixture>();

    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let sock = config.join("worker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(config.join("ready"), b"ready").unwrap();
    let (mut worker, _) = listener.accept().unwrap();
    worker
        .set_read_timeout(Some(Duration::from_secs(27)))
        .unwrap();
    worker
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let peer = FileAttestorPeer::new(uid, cfg.attestor_pid).unwrap();
    let channel = OneShotWriteProofChannel::from_unix_peer(
        UnixStream::connect(config.join("attestor.sock")).unwrap(),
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
    let result = serve_unix(
        &mut worker,
        uid,
        &descriptor,
        &mut loader,
        &mut WorkerKey(device),
    );
    // The explicit duplicate-create probe must reach the filesystem and close
    // without a signed success. All other worker errors fail the fixture.
    if cfg.journal.join("replace-before-remove").exists() {
        assert!(matches!(
            result,
            Err(WorkerError::Operation(
                arcum_connector::typed_read::ReadError::Stale
            ))
        ));
        fs::write(cfg.journal.join("stale-refused"), []).unwrap();
    } else if cfg.journal.join("expect-create-conflict").exists() {
        assert!(matches!(
            result,
            Err(WorkerError::Operation(
                arcum_connector::typed_read::ReadError::Io
            ))
        ));
        fs::write(cfg.journal.join("create-refused"), []).unwrap();
    } else {
        result.unwrap();
    }
}

fn start_terminal_attestor(parent: &Path, cfg: AttestorFixture) -> FixtureWorker {
    use std::os::unix::fs::DirBuilderExt;
    let path = parent.join("ta");
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let mut owner = FixtureWorker {
        path,
        child: None,
        attestor: None,
        bound: None,
    };
    owner.attestor =
        Some(start_fixture_child("native_terminal_attestor_child", &owner.path).unwrap());
    provision(owner.attestor.as_mut().unwrap(), &cfg).unwrap();
    wait_fixture_ready(
        owner.attestor.as_mut().unwrap(),
        &owner.path.join("attestor.ready"),
    )
    .unwrap();
    owner
}

#[test]
#[ignore = "isolated terminal proof service"]
fn native_terminal_attestor_child() {
    use arcum_connector::{
        file_attestor::{issue_claimed_terminal_authority, TerminalAttestorPins},
        file_authority_channel::{serve_terminal_only_unix, FileAttestorPeer},
    };
    use arcum_store::route_registry::RouteRegistry;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let (config, cfg) = receive_config::<AttestorFixture>();

    assert_eq!(
        cfg.operation,
        arcum_domain::typed_read::OperationKind::TerminalOpen
    );
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let peer = FileAttestorPeer::new(uid, cfg.worker_pid).unwrap();
    let route = RouteRegistry::validate(vec![cfg.route]).unwrap();
    let registry = ShipRuntimeRegistry::open(&route, cfg.route.scope, &cfg.connection).unwrap();
    let signature: [u8; 64] = cfg.signature.try_into().unwrap();
    let pins = TerminalAttestorPins {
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
    };
    let relations = HashSet::new();
    let cat = Catalog {
        types: &cfg.types,
        relations: &relations,
        tools: &cfg.tools,
        issuers: &cfg.issuers,
    };
    let mut signer = SignerKey(SigningKey::from_bytes(&cfg.attestor_seed));
    let path = config.join("attestor.sock");
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(config.join("attestor.ready"), []).unwrap();
    loop {
        let (mut worker, _) = listener.accept().unwrap();
        serve_terminal_only_unix(&mut worker, &peer, |d, lease, dispatch| {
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
            issue_claimed_terminal_authority(
                &resolved,
                &ctx,
                d,
                lease,
                dispatch,
                &pins,
                &mut signer,
            )
        })
        .unwrap();
    }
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
    let (config, cfg) = receive_config::<AttestorFixture>();

    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let peer = FileAttestorPeer::new(uid, cfg.worker_pid).unwrap();
    let sock = config.join("attestor.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(config.join("attestor.ready"), b"ready").unwrap();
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
        operation: cfg.operation,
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

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleWorker {
    observation: HostObservation,
    journal: PathBuf,
    worker_key: [u8; 32],
    attestor_key: [u8; 32],
    attestor_pid: u32,
    bridge_pid: u32,
    browser: bool,
    operation_cycle: Option<usize>,
}

#[test]
#[ignore = "isolated Console PTY worker"]
fn native_console_worker_child() {
    use arcum_connector::{
        file_authority_channel::{FileAttestorPeer, OneShotTerminalProofChannel},
        terminal_stream::AttestedTerminal,
    };
    use std::{
        num::NonZeroU32,
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };
    let (dir, cfg) = receive_config::<ConsoleWorker>();
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let sock = dir.join("terminal.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(dir.join("ready"), []).unwrap();
    let (stream, _) = listener.accept().unwrap();
    let obs = cfg.observation;
    let public_key = cfg.worker_key;
    let device = Device {
        ship: obs.ship,
        resource: obs.resource,
        connector: obs.connector,
        generation: obs.generation,
        host_identity: obs.host_identity,
        public_key,
        journal: &cfg.journal,
        file_root: None,
        write_root: None,
    };
    let peer = FileAttestorPeer::new(uid, cfg.attestor_pid).unwrap();
    let proof = NativeProof(|d: &ReadDispatch, l: &[u8; 64], s: &[u8; 64]| {
        let stream = UnixStream::connect(dir.join("ta/attestor.sock"))
            .map_err(|_| WorkerError::Authority)?;
        OneShotTerminalProofChannel::from_unix_peer(stream, &peer, Duration::from_secs(10))?
            .fetch_proof(d, l, s)
    });
    let loader = AttestedAuthorityLoader::new(proof, cfg.attestor_key, public_key).unwrap();
    let mut command = Command::new("/bin/cat");
    if let Some(cycle) = cfg.operation_cycle {
        assert!(cfg.browser);
        command = fixed_operation::command(cycle);
    } else if cfg.browser {
        let banner = dir.join("greeting.txt");
        fs::write(&banner, b"Arcum fixture ready\n").unwrap();
        command.arg(banner).arg("-");
    }
    let pid = NonZeroU32::new(cfg.bridge_pid).unwrap();
    let mut session = AttestedTerminal::accept(stream, &device, loader, command, uid, pid).unwrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    while !dir.join("stop").exists() {
        assert!(Instant::now() < deadline, "Console worker did not close");
        match session.step() {
            Ok(true) => std::thread::sleep(Duration::from_millis(50)),
            Ok(false) => break,
            Err(_) if dir.join("stop").exists() => break,
            Err(e) => panic!("terminal step failed: {e:?}"),
        }
    }
    session.close();
    assert!(!session.step().unwrap());
}

struct TerminalFixtureObserver {
    resource: Uuid,
    connector: Uuid,
    generation: u64,
    stop: PathBuf,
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
        let _ = fs::write(&self.stop, []);
    }
}
struct TerminalHttpProvider {
    browser: bool,
    fixture: std::sync::Arc<HttpFixture>,
    grant: Uuid,
    directory: PathBuf,
    finished: std::sync::Mutex<Option<std::sync::mpsc::Sender<bool>>>,
    repeated: Option<console_acceptance::Observer>,
}
impl arcum_control::native_terminal_unix::TerminalAuthorityProvider for TerminalHttpProvider {
    fn fresh_terminal(
        &self,
        resource: &InventoryResource,
    ) -> Result<arcum_control::native_files::unix_runtime::AuthorityMaterial, DeliveryError> {
        use arcum_control::native_files::unix_runtime::AuthorityMaterial;
        use std::{num::NonZeroU32, os::unix::fs::DirBuilderExt};
        let f = self.fixture.clone();
        if *resource != f.resource {
            return Err(DeliveryError::Transport);
        }
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            return Err(DeliveryError::Transport);
        }
        let finished = {
            let mut sender = self.finished.lock().map_err(|_| DeliveryError::Transport)?;
            if self.repeated.is_some() {
                sender.as_ref().cloned().ok_or(DeliveryError::Transport)?
            } else {
                sender.take().ok_or(DeliveryError::Transport)?
            }
        };
        let observation_slot = self.repeated.as_ref().map(|o| o.reserve()).transpose()?;
        let repeated = self.repeated.clone();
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
        let path = self.directory.clone();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| DeliveryError::Transport)?;
        let stop = path.join("stop");
        let mut owner = FixtureWorker {
            path,
            child: None,
            attestor: None,
            bound: None,
        };
        owner.child = Some(start_fixture_child(
            "native_console_worker_child",
            &owner.path,
        )?);
        let worker = owner.child.as_mut().ok_or(DeliveryError::Transport)?;
        let pid = NonZeroU32::new(worker.id()).ok_or(DeliveryError::Transport)?;
        let mut authority = start_terminal_attestor(
            &owner.path,
            AttestorFixture {
                route: f.route,
                connection: f.connection.clone(),
                user: f.user,
                types: f.types.clone(),
                tools: f.tools.clone(),
                issuers: f.issuers.clone(),
                observation: observation.clone(),
                signature: signature.to_vec(),
                dispatcher_key: f.dispatcher.verifying_key().to_bytes(),
                worker_key: f.device.verifying_key().to_bytes(),
                attestor_seed: f.attestor.to_bytes(),
                worker_pid: pid.get(),
                operation: arcum_domain::typed_read::OperationKind::TerminalOpen,
                grant: self.grant,
                tool: f.tools[0].id,
            },
        );
        let attestor_pid = authority
            .attestor
            .as_ref()
            .ok_or(DeliveryError::Transport)?
            .id();
        provision(
            worker,
            &ConsoleWorker {
                observation: observation.clone(),
                journal: f.journal.clone(),
                worker_key: f.device.verifying_key().to_bytes(),
                attestor_key: f.attestor.verifying_key().to_bytes(),
                attestor_pid,
                bridge_pid: std::process::id(),
                browser: self.browser,
                operation_cycle: observation_slot,
            },
        )?;
        wait_fixture_ready(worker, &owner.path.join("ready"))?;
        // Observe actual process exit. This is local teardown evidence only.
        let repeated_supervisor = repeated.clone();
        let stop_for_cleanup = stop.clone();
        let supervised = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(105);
            let mut cleanup_deadline = None;
            let result = loop {
                // Repeated refusal can happen before the worker accepts its
                // connection. Bound teardown of that fixture child, and never
                // count a forced cleanup as a successful worker exit.
                if repeated_supervisor.is_some() && stop_for_cleanup.exists() {
                    let end = cleanup_deadline
                        .get_or_insert_with(|| Instant::now() + Duration::from_secs(20));
                    if Instant::now() >= *end {
                        break false;
                    }
                }
                match owner.child.as_mut().unwrap().try_wait() {
                    Ok(Some(status)) => break status.success(),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(25))
                    }
                    _ => break false,
                }
            };
            let healthy = matches!(authority.attestor.as_mut().unwrap().try_wait(), Ok(None));
            drop(authority);
            drop(owner);
            let healthy_exit = result && healthy;
            if let (Some(observer), Some(slot)) = (repeated_supervisor, observation_slot) {
                observer.record(slot, healthy_exit);
            }
            let _ = finished.send(healthy_exit);
        });
        if let Some(observer) = repeated {
            observer.track(supervised);
        }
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

fn exercise_terminal_http(
    mode: ConsoleFixture,
    path: &Path,
    fixture: HttpFixture,
    visibility: Uuid,
    grant: Uuid,
    db: &Path,
    engine: &Path,
) {
    use arcum_control::{
        native_files::unix_runtime::RoutePin,
        native_peer_channel::UnixPeerRoute,
        native_runtime::serve_native_with_runtimes,
        native_terminal_unix::{ScopedUnixTerminalRuntime, TerminalRoute},
    };
    use std::{
        io::Write,
        os::unix::fs::OpenOptionsExt,
        sync::{mpsc, Arc, Mutex},
    };
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let directory = fixture.journal.join("c");
    let socket = directory.join("terminal.sock");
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
    let browser_mode = matches!(
        mode,
        ConsoleFixture::Browser | ConsoleFixture::BrowserRepeated
    );
    let repeated = (mode == ConsoleFixture::BrowserRepeated)
        .then(|| console_acceptance::Observer::new(path, db, engine));
    let provider = Arc::new(TerminalHttpProvider {
        browser: browser_mode,
        fixture: fixture.clone(),
        grant,
        directory,
        finished: Mutex::new(Some(finished)),
        repeated: repeated.clone(),
    });
    let terminal = Arc::new(
        ScopedUnixTerminalRuntime::new([TerminalRoute { pin, worker_key }], provider).unwrap(),
    );
    let check_shutdown = || {
        use arcum_store::{route_registry::RouteRegistry, ship_authority::leases::Phase};
        assert!(done.recv_timeout(Duration::from_secs(20)).unwrap());
        // Successful local process exit cannot manufacture a native receipt.
        let routes = RouteRegistry::validate(vec![fixture.route]).unwrap();
        let registry =
            ShipRuntimeRegistry::open(&routes, fixture.route.scope, &fixture.connection).unwrap();
        let ctx = registry.select_member(fixture.user).unwrap();
        let jobs = registry.lease_store().own_jobs(&ctx).unwrap().0;
        assert_eq!(jobs.len(), 1);
        let job = &jobs[0];
        assert_eq!(job.resource, fixture.resource.id);
        assert_eq!(
            job.capability,
            arcum_domain::execution_authority::Capability::TerminalOpen
        );
        assert_eq!(job.phase, Phase::DispatchClaimed);
        assert!(job.dispatched_at.is_some() && job.ended_at.is_none());
        println!("PASS separate PTY process exited cleanly and native claim remains open for reconciliation");
    };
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
    let https = browser_mode.then(|| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let origin = https
        .as_ref()
        .map(|s| format!("https://{}", s.local_addr().unwrap()))
        .unwrap_or_else(|| ORIGIN.to_owned());
    protected(
        &config,
        serde_json::json!({"bind":addr,"https_origin":origin,"route":fixture.route,"connection":fixture.connection,
        "sessions":session,"types":fixture.types,"relations":[],"tools":fixture.tools,"issuers":fixture.issuers}),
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
    if let Some(slot) = https {
        drop(slot);
        let runner = std::env::var_os("ARCUM_FILE_BROWSER_RUNNER").unwrap();
        if let Some(observer) = repeated {
            let result =
                run_browser_status(&runner, addr, &origin, path, &token, "console-repeated");
            server.abort();
            let _ = rt.block_on(server);
            observer.wait_workers();
            // The existing observer deliberately never supplies independent
            // closure. Report native claims rather than fake slot release.
            let routes =
                arcum_store::route_registry::RouteRegistry::validate(vec![fixture.route]).unwrap();
            let registry =
                ShipRuntimeRegistry::open(&routes, fixture.route.scope, &fixture.connection)
                    .unwrap();
            let ctx = registry.select_member(fixture.user).unwrap();
            let jobs = registry.lease_store().own_jobs(&ctx).unwrap().0;
            let unresolved = jobs
                .iter()
                .filter(|job| {
                    job.resource == fixture.resource.id
                        && job.capability
                            == arcum_domain::execution_authority::Capability::TerminalOpen
                        && job.phase == arcum_store::ship_authority::leases::Phase::DispatchClaimed
                        && job.ended_at.is_none()
                })
                .count();
            observer.finish(jobs.len(), unresolved, result.success());
            panic!("Repeated Console qualification remains pending: no qualified independent closure observer");
        }
        run_browser(&runner, addr, &origin, path, &token, "console");
        check_shutdown();
        server.abort();
        return;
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
    let poll = serde_json::json!({"session":id,"input":null}).to_string();
    assert!(send("exchange", &other, &poll).starts_with("HTTP/1.1 403 "));
    let input=serde_json::json!({"session":id,"input":{"type":"input","bytes":b"native-http-console-fixture\n"}}).to_string();
    let mut response = send("exchange", &headers, &input);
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
    if mode == ConsoleFixture::Disconnect {
        use std::os::unix::fs::MetadataExt;
        // Hold only this fixture's caller lock until the Bridge process
        // itself has opened the pacing ledger for the new exchange.
        let ep = Endpoint::read(&fixture.connection).unwrap();
        let path = PathBuf::from(std::env::var_os("ARCUM_SSDB_PACING_DIR").unwrap()).join(format!(
            "{}-{}.pace",
            Uuid::from_bytes(ep.reception).simple(),
            Uuid::from_bytes(ep.principal).simple()
        ));
        let ledger = fs::File::open(path).unwrap();
        ledger.lock().unwrap();
        let meta = ledger.metadata().unwrap();
        let opens = || {
            fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter_map(|fd| fs::metadata(fd.path()).ok())
                .filter(|m| m.dev() == meta.dev() && m.ino() == meta.ino())
                .count()
        };
        assert_eq!(opens(), 1);
        let socket = start_post(
            addr,
            "/v4/ship/console/exchange",
            "application/json",
            &headers,
            &poll,
        );
        let limit = Instant::now() + Duration::from_secs(4);
        while opens() < 2 {
            assert!(
                Instant::now() < limit,
                "exchange never entered native lookup"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(socket);
        // The second credential is denied while the entry exists (403).
        // Once the handler drops, the session is gone (409), even before
        // native lookup can resume. Never submit a second authorized poll.
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let probe = send("exchange", &other, &poll);
            if probe.starts_with("HTTP/1.1 409 ") {
                break;
            }
            assert!(probe.starts_with("HTTP/1.1 403 "));
            assert!(
                Instant::now() < until,
                "abandoned session remained registered"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        drop(ledger);
        check_shutdown();
        assert!(send("exchange", &headers, &poll).starts_with("HTTP/1.1 409 "));
        println!("PASS abandoned exchange closed PTY before lease expiry and refused reuse");
        server.abort();
        return;
    }
    let resize = serde_json::json!({"session":id,"input":{"type":"resize","cols":100,"rows":30}})
        .to_string();
    assert!(send("exchange", &headers, &resize).starts_with("HTTP/1.1 200 "));
    let close = serde_json::json!({"session":id}).to_string();
    assert!(send("close", &headers, &close).starts_with("HTTP/1.1 200 "));
    assert!(send("exchange", &headers, &poll).starts_with("HTTP/1.1 409 "));
    check_shutdown();
    server.abort();
    println!("PASS native authenticated Console HTTP open/input/output/resize/close and exact credential isolation; same-host non-root PTY, no closure claim");
}

#[test]
fn native_enrollment_observation_http_flow() {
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
    protected_config(&config,&serde_json::json!({"bind":addr,"https_origin":ORIGIN,
        "route":r,"connection":connection,"sessions":sessions,"types":[{"id":"server","version":1}],
        "relations":[],"tools":[],"issuers":[],"observation_master":master
    })).unwrap();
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
    if let Some(dir) = std::env::var_os("ARCUM_SSDB_PACING_DIR") {
        // Hold this disposable caller's pacing lock across the freshness
        // boundary. A second open descriptor proves the native lookup reached
        // the ledger before expiry, avoiding a sleep-based ingress assumption.
        use std::os::unix::fs::MetadataExt;
        let path = PathBuf::from(dir).join(format!(
            "{}-{}.pace",
            Uuid::from_bytes(ep.reception).simple(),
            Uuid::from_bytes(ep.principal).simple()
        ));
        let ledger = fs::File::open(path).unwrap();
        ledger.try_lock().unwrap();
        let meta = ledger.metadata().unwrap();
        let opens = || {
            fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter_map(|fd| fs::metadata(fd.path()).ok())
                .filter(|m| m.dev() == meta.dev() && m.ino() == meta.ino())
                .count()
        };
        assert_eq!(opens(), 1);
        let mut delayed = observe(&first, &device, 80, 20);
        delayed.observed_at -= 116;
        delayed.signature = device
            .sign(&delayed.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let waiting = start_post(
            addr,
            "/v4/observe",
            "application/json",
            "",
            &serde_json::to_string(&delayed).unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while opens() < 2 {
            assert!(
                epoch() <= delayed.observed_at + 120 && Instant::now() < deadline,
                "verification did not reach the ledger before expiry"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(epoch() <= delayed.observed_at + 120);
        submit(&delayed, 503);
        while epoch() <= delayed.observed_at + 120 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(ledger);
        assert!(finish_post(waiting).starts_with("HTTP/1.1 403 "));
        assert!(workspace(first.resource)["observation"].is_null());
        println!(
            "PASS signed observation expired during native lookup, simultaneous ingestion refused"
        );
    }
    let sample = observe(&first, &device, 100, 40);
    submit(&sample, 204);
    submit(&sample, 409);
    let view = workspace(first.resource);
    assert_eq!(view["mode"], "locked");
    assert_eq!(view["observation"]["generation"], 1);
    assert!(view["observation"]["cpu_percent"].is_null());
    assert_eq!(view["file_manager"], false);
    assert_eq!(view["terminal_ready"], false);
    std::thread::sleep(Duration::from_secs(1));
    let second_sample = observe(&first, &device, 200, 90);
    let mut tampered = second_sample.clone();
    tampered.metrics.memory_available_bytes = 1024;
    submit(&tampered, 403);
    submit(&second_sample, 204);
    // An independently signed earlier result cannot replace the latest sample.
    let mut late = observe(&first, &device, 140, 70);
    late.observed_at = second_sample.observed_at - 1;
    late.signature = device
        .sign(&late.signing_bytes().unwrap())
        .to_bytes()
        .to_vec();
    submit(&late, 409);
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
    submit(&second_sample, 409);
    let view = workspace(second.resource);
    assert_eq!(view["observation"]["generation"], 2);
    assert!(view["observation"]["cpu_percent"].is_null());
    assert_eq!(view["mode"], "locked");
    assert_eq!(view["file_manager"], false);
    assert_eq!(view["terminal_ready"], false);
    server.abort();
    println!("PASS fresh LOCKED Ship: HTTP token claim, idempotent reconciliation, signed telemetry and CPU delta, tamper/replay denial, generation rotation, retired token/device denial, no execution authority");
}
