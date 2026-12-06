//! Actual SSDB process; no mocks. Run only in disposable laboratory storage.
use arcum_store::{mapper::*, StoreError, ENROLL_POLICY, TABLES};
use libssdb::client::{Endpoint, Outcome, Profile, ScalarRef, Session};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

fn run(bin: &Path, args: &[&str]) {
    let out = Command::new(bin).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} failed: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
}
fn reject(bin: &Path, args: &[&str]) {
    let out = Command::new(bin).args(args).output().unwrap();
    assert!(!out.status.success(), "{} unexpectedly succeeded", args[0]);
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
fn seed(session: &Session, tenant: Uuid, id: Uuid, name: &str) {
    let s = session.bind("servers").unwrap();
    let id = id.to_string();
    let tenant = tenant.to_string();
    assert!(
        s.insert(
            *Uuid::new_v4().as_bytes(),
            1,
            &[
                ScalarRef::Text(&id),
                ScalarRef::Text(&tenant),
                ScalarRef::Text(name),
                ScalarRef::Integer(0),
                ScalarRef::Text("inventory.read"),
                ScalarRef::Text("not-public")
            ]
        )
        .unwrap()
            > 0
    );
}
#[test]
fn native_profile_and_tenant_rack_boundary() {
    let bin = PathBuf::from(
        std::env::var_os("ARCUM_SSDB_BIN")
            .or_else(|| std::env::var_os("SSDB_BIN"))
            .expect("ARCUM_SSDB_BIN (or legacy SSDB_BIN)"),
    );
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("ARCUM_MAP_LAB"))
        .join(format!("f-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    for (name, profile) in [
        ("tenant-a", "private"),
        ("tenant-b", "private"),
        ("catalog", "public"),
        ("critical", "vault"),
    ] {
        let mut args = vec![
            "enroll".to_string(),
            dbs.into(),
            name.into(),
            profile.into(),
        ];
        args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&bin, &args);
        println!("PASS provision {name} profile {profile}");
    }
    for profile in ["shared", "protected", "standard", "critical"] {
        reject(&bin, &["enroll", dbs, "unsupported", profile]);
        println!("PASS unsupported profile {profile} refused");
    }
    reject(&bin, &["grid", dbs, "enable"]);
    reject(&bin, &["policy", dbs, "tenant-a", "wake_maximum=1001"]);
    reject(
        &bin,
        &["table", dbs, "tenant-a", "create", "relation", "reference"],
    );
    println!("PASS GRID, changed wake pin and reference column refused");
    for name in ["tenant-a", "tenant-b"] {
        let mut args = vec!["table", dbs, name, "create", "servers"];
        args.extend(TABLES.iter().find(|t| t.name == "servers").unwrap().columns);
        run(&bin, &args);
    }
    let startup_log = parent.join("engine-startup.log");
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(fs::File::create(&startup_log).unwrap()))
                .spawn()
                .unwrap(),
        ),
    };
    let conn = |name: &str| db.join("apps").join(name).join("connection");
    let endpoint = |name: &str| Endpoint::read(&conn(name)).unwrap();
    let a = endpoint("tenant-a");
    let b = endpoint("tenant-b");
    let public = endpoint("catalog");
    let vault = endpoint("critical");
    let until = Instant::now() + Duration::from_secs(20);
    while !a.socket.exists() || !b.socket.exists() || !public.socket.exists() {
        if let Some(status) = engine.process.as_mut().unwrap().try_wait().unwrap() {
            panic!(
                "engine exited before listener startup: {status}; {}",
                fs::read_to_string(&startup_log).unwrap_or_default().trim()
            );
        }
        assert!(
            Instant::now() < until,
            "listener startup: {}",
            startup_log.display()
        );
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(!vault.socket.exists());
    assert_eq!(vault.profile, Profile::Vault);
    assert!(matches!(
        TenantMapper::open(route(Uuid::new_v4(), &vault), &conn("critical")),
        Err(StoreError::Vault)
    ));
    assert!(Session::open(conn("critical"))
        .unwrap()
        .read(*Uuid::new_v4().as_bytes(), 1, &[0])
        .is_err());
    println!("PASS VAULT ordinary mapper/client denied; no listener");
    let pub_s = Session::open(conn("catalog")).unwrap();
    assert!(
        pub_s
            .insert(
                *Uuid::new_v4().as_bytes(),
                1,
                &[
                    ScalarRef::Text("safe-catalog-fixture"),
                    ScalarRef::Integer(1)
                ]
            )
            .unwrap()
            > 0
    );
    assert!(matches!(
        pub_s.read(*Uuid::new_v4().as_bytes(), 1, &[0]).unwrap(),
        Outcome::Data { .. }
    ));
    assert!(TenantMapper::open(route(Uuid::new_v4(), &public), &conn("catalog")).is_err());
    println!("PASS PUBLIC native write/read; not a tenant route");
    assert_ne!(a.flat, b.flat);
    assert_ne!(a.principal, b.principal);
    assert_ne!(a.key, b.key);
    let sa = Session::open(conn("tenant-a")).unwrap();
    let sb = Session::open(conn("tenant-b")).unwrap();
    let ta = Uuid::new_v4();
    let tb = Uuid::new_v4();
    let ia = Uuid::new_v4();
    let ib = Uuid::new_v4();
    seed(&sa, ta, ia, "alpha");
    seed(&sb, tb, ib, "beta");
    let ra = route(ta, &a);
    let rb = route(tb, &b);
    let registry = arcum_store::route_registry::RouteRegistry::validate(vec![ra, rb]).unwrap();
    let alias = RackRoute {
        identity: ra.identity,
        ..rb
    };
    assert!(arcum_store::route_registry::RouteRegistry::validate(vec![ra, alias]).is_err());
    let ma = TenantMapper::open(registry.resolve(ra.scope).unwrap(), &conn("tenant-a")).unwrap();
    let mb = TenantMapper::open(registry.resolve(rb.scope).unwrap(), &conn("tenant-b")).unwrap();
    println!("PASS trusted registry denies physical RACK alias");
    assert_eq!(
        ma.list_registrations(ra.scope, 16).unwrap(),
        vec![Registration {
            id: ia,
            name: "alpha".into(),
            revoked: false
        }]
    );
    assert_eq!(mb.list_registrations(rb.scope, 16).unwrap()[0].id, ib);
    assert!(matches!(
        ma.list_registrations(rb.scope, 16),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: rb.scope,
                id: ib
            }
        ),
        Err(StoreError::Denied)
    ));
    assert!(ma
        .registration(
            ra.scope,
            RecordRef {
                scope: ra.scope,
                id: ib
            }
        )
        .unwrap()
        .is_none());
    let stale = ScopeKey {
        policy_revision: 2,
        ..ra.scope
    };
    assert!(matches!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: stale,
                id: ia
            }
        ),
        Err(StoreError::Denied)
    ));
    assert!(TenantMapper::open(ra, &conn("tenant-b")).is_err());
    assert!(TenantMapper::open(
        RackRoute {
            visibility: Visibility::Shared,
            ..ra
        },
        &conn("tenant-a")
    )
    .is_err());
    assert!(TenantMapper::open(
        RackRoute {
            protection: Protection::Standard,
            ..ra
        },
        &conn("tenant-a")
    )
    .is_err());
    assert!(TenantMapper::open(
        RackRoute {
            scope: ScopeKey {
                purpose: Purpose::TenantObservation,
                ..ra.scope
            },
            ..ra
        },
        &conn("tenant-a")
    )
    .is_err());
    assert_eq!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: ra.scope,
                id: ia
            }
        )
        .unwrap()
        .unwrap()
        .name,
        "alpha"
    );
    println!("PASS tenant mapper scope, route pin, stale locator and unsupported protection gates");
    // Attack the real engine, not only the application filter. Use B's target
    // and published grants but A's signing credential. No B private seed used.
    let mut wrong = b.clone();
    wrong.key = a.key.clone();
    wrong.principal = a.principal;
    let forged = parent.join("cross-tenant-connection");
    wrong.write(&forged).unwrap();
    let f = Session::open(&forged).unwrap().bind("servers").unwrap();
    assert!(f.read(*Uuid::new_v4().as_bytes(), 1, &[0, 1, 2]).is_err());
    assert!(f
        .insert(
            *Uuid::new_v4().as_bytes(),
            2,
            &[
                ScalarRef::Text("bad"),
                ScalarRef::Text("bad"),
                ScalarRef::Text("bad"),
                ScalarRef::Integer(0),
                ScalarRef::Text(""),
                ScalarRef::Text("")
            ]
        )
        .is_err());
    // Recheck B's real row after the denied mutation.
    assert_eq!(
        mb.registration(
            rb.scope,
            RecordRef {
                scope: rb.scope,
                id: ib
            }
        )
        .unwrap()
        .unwrap()
        .name,
        "beta"
    );
    println!("PASS direct foreign-RACK read/write with tenant A signer rejected");
    // Actual restart, no migrations or fallback.
    run(&bin, &["stop", dbs]);
    assert!(engine.process.take().unwrap().wait().unwrap().success());
    engine.process = Some(
        Command::new(&bin)
            .args(["serve", dbs])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(20);
    while !a.socket.exists() || !b.socket.exists() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: ra.scope,
                id: ia
            }
        )
        .unwrap()
        .unwrap()
        .name,
        "alpha"
    );
    println!("PASS restart retained registration and scoped identity");
    // Keep the lab fixture for inspection. It contains only synthetic records
    // and private test keys; never commit this directory or its credentials.
}

#[test]
fn native_ship_membership_snapshot() {
    use arcum_domain::ship::ShipRole;
    use arcum_store::route_registry::RouteRegistry;
    use arcum_store::ship_authority::{
        PilotMutation, ShipAuthorityReader, ShipAuthorityWriter, FENCE_ID, MEMBERSHIP_COLUMNS,
        MEMBERSHIP_TABLE,
    };
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("ARCUM_SSDB_BIN"));
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").unwrap())
        .join(format!("m-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    for name in ["ship-a", "ship-b"] {
        let mut args = vec![
            "enroll".to_string(),
            dbs.into(),
            name.into(),
            "private".into(),
        ];
        args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
        run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
        let mut table = vec!["table", dbs, name, "create", MEMBERSHIP_TABLE];
        table.extend(MEMBERSHIP_COLUMNS);
        run(&bin, &table);
    }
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
    let a = db.join("apps/ship-a/connection");
    let b = db.join("apps/ship-b/connection");
    let ea = Endpoint::read(&a).unwrap();
    let eb = Endpoint::read(&b).unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while !ea.socket.exists() || !eb.socket.exists() {
        assert!(engine
            .process
            .as_mut()
            .unwrap()
            .try_wait()
            .unwrap()
            .is_none());
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
    let ship_a = Uuid::new_v4();
    let ship_b = Uuid::new_v4();
    let master_a = Uuid::new_v4();
    let pilot = Uuid::new_v4();
    let master_b = Uuid::new_v4();
    let ra = route(ship_a, &ea);
    let rb = route(ship_b, &eb);
    let registry = RouteRegistry::validate(vec![ra, rb]).unwrap();
    let reader_a = ShipAuthorityReader::open(&registry, ra.scope, &a).unwrap();
    let reader_b = ShipAuthorityReader::open(&registry, rb.scope, &b).unwrap();
    assert!(ShipAuthorityReader::open(&registry, ra.scope, &b).is_err());
    assert!(reader_a.memberships(rb.scope).is_err());
    assert!(reader_a.memberships(ra.scope).is_err());
    let seed_fence = |connection: &Path, ship: Uuid, next: &str| {
        let s = Session::open(connection).unwrap();
        let table = s.bind(MEMBERSHIP_TABLE).unwrap();
        let ship = ship.to_string();
        table
            .insert(
                *Uuid::new_v4().as_bytes(),
                1,
                &[
                    ScalarRef::Text(FENCE_ID),
                    ScalarRef::Text(&ship),
                    ScalarRef::Text(next),
                    ScalarRef::Text("FENCE"),
                    ScalarRef::Text("ACTIVE"),
                    ScalarRef::Integer(1),
                ],
            )
            .unwrap();
    };
    let seed = |connection: &Path, row: u64, ship: Uuid, user: Uuid, role: &str| {
        let s = Session::open(connection).unwrap();
        let table = s.bind(MEMBERSHIP_TABLE).unwrap();
        let id = Uuid::new_v4();
        let id_text = id.to_string();
        let ship = ship.to_string();
        let user = user.to_string();
        table
            .insert(
                *Uuid::new_v4().as_bytes(),
                row,
                &[
                    ScalarRef::Text(&id_text),
                    ScalarRef::Text(&ship),
                    ScalarRef::Text(&user),
                    ScalarRef::Text(role),
                    ScalarRef::Text("ACTIVE"),
                    ScalarRef::Integer(1),
                ],
            )
            .unwrap();
        id
    };
    let master_id = seed(&a, 2, ship_a, master_a, "MASTER");
    let pilot_id = seed(&a, 3, ship_a, pilot, "PILOT");
    seed(&b, 2, ship_b, master_b, "MASTER");
    // A valid Master without durable policy fence still cannot authorize.
    assert!(reader_a.memberships(ra.scope).is_err());
    seed_fence(&a, ship_a, "4");
    seed_fence(&b, ship_b, "3");
    let members = reader_a.memberships(ra.scope).unwrap();
    let ctx = members.select(master_a).unwrap();
    let pilot_ctx = members.select(pilot).unwrap();
    assert_eq!(ctx.role(), ShipRole::Master);
    assert_eq!(pilot_ctx.role(), ShipRole::Pilot);
    assert!(members.select(master_b).is_err());
    assert!(reader_b
        .memberships(rb.scope)
        .unwrap()
        .select(master_a)
        .is_err());
    let writer = ShipAuthorityWriter::open(&registry, ra.scope, &a).unwrap();
    let new_id = Uuid::new_v4();
    let new_user = Uuid::new_v4();
    let request = Uuid::new_v4();
    let add = PilotMutation::Add {
        membership: new_id,
        user: new_user,
    };
    assert!(writer.mutate(&pilot_ctx, Uuid::new_v4(), add).is_err());
    assert!(writer
        .mutate(
            &ctx,
            Uuid::new_v4(),
            PilotMutation::Revoke {
                membership: master_id
            }
        )
        .is_err());
    let receipt = writer.mutate(&ctx, request, add).unwrap();
    assert_eq!(receipt.new_scope.policy_revision, 2);
    assert!(reader_a.memberships(ra.scope).is_err());
    assert!(writer.mutate(&ctx, Uuid::new_v4(), add).is_err());
    let reopen = |scope: ScopeKey| {
        let ra = RackRoute { scope, ..ra };
        let reg = RouteRegistry::validate(vec![ra, rb]).unwrap();
        (
            ShipAuthorityReader::open(&reg, scope, &a).unwrap(),
            ShipAuthorityWriter::open(&reg, scope, &a).unwrap(),
        )
    };
    let (reader2, writer2) = reopen(receipt.new_scope);
    let snapshot2 = reader2.memberships(receipt.new_scope).unwrap();
    let ctx2 = snapshot2.select(master_a).unwrap();
    assert_eq!(snapshot2.select(new_user).unwrap().role(), ShipRole::Pilot);
    assert!(snapshot2.revalidate(&ctx).is_err());
    assert_eq!(
        writer2.reconcile(&ctx2, request).unwrap(),
        Some(receipt.intent)
    );
    assert!(writer2
        .reconcile(&snapshot2.select(pilot).unwrap(), request)
        .is_err());
    assert!(writer2.reconcile(&ctx2, Uuid::new_v4()).unwrap().is_none());
    let revoke = writer2
        .mutate(
            &ctx2,
            Uuid::new_v4(),
            PilotMutation::Revoke { membership: new_id },
        )
        .unwrap();
    let (reader3, writer3) = reopen(revoke.new_scope);
    let snapshot3 = reader3.memberships(revoke.new_scope).unwrap();
    let ctx3 = snapshot3.select(master_a).unwrap();
    assert!(snapshot3.select(new_user).is_err());
    assert_eq!(
        writer3.reconcile(&ctx3, revoke.intent.request).unwrap(),
        Some(revoke.intent)
    );
    // A duplicate intent must reject the entire batch, including fence update.
    let replay_user = Uuid::new_v4();
    assert!(writer3
        .mutate(
            &ctx3,
            request,
            PilotMutation::Add {
                membership: Uuid::new_v4(),
                user: replay_user
            }
        )
        .is_err());
    assert!(reader3
        .memberships(revoke.new_scope)
        .unwrap()
        .select(replay_user)
        .is_err());
    println!("PASS native durable fence, Master-only pilot add/revoke, intent reconciliation, replay atomic rollback");
    let user1 = Uuid::new_v4();
    let user2 = Uuid::new_v4();
    let w1 = writer3.clone();
    let w2 = writer3.clone();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let t1 = std::thread::spawn(move || {
        b1.wait();
        w1.mutate(
            &ctx3,
            Uuid::new_v4(),
            PilotMutation::Add {
                membership: Uuid::new_v4(),
                user: user1,
            },
        )
    });
    let t2 = std::thread::spawn(move || {
        b2.wait();
        w2.mutate(
            &ctx3,
            Uuid::new_v4(),
            PilotMutation::Add {
                membership: Uuid::new_v4(),
                user: user2,
            },
        )
    });
    let a1 = t1.join().unwrap();
    let a2 = t2.join().unwrap();
    assert_ne!(
        a1.is_ok(),
        a2.is_ok(),
        "one and only one revision-fenced writer must commit: {a1:?}, {a2:?}"
    );
    let winner = a1.or(a2).unwrap();
    assert_eq!(winner.new_scope.policy_revision, 4);
    let (reader4, writer4) = reopen(winner.new_scope);
    let snapshot4 = reader4.memberships(winner.new_scope).unwrap();
    assert_ne!(
        snapshot4.select(user1).is_ok(),
        snapshot4.select(user2).is_ok()
    );
    let ctx4 = snapshot4.select(master_a).unwrap();
    assert_eq!(
        writer4.reconcile(&ctx4, winner.intent.request).unwrap(),
        Some(winner.intent)
    );
    println!("PASS concurrent native CAS prevents competing same-revision writers");
    run(&bin, &["stop", dbs]);
    assert!(engine.process.take().unwrap().wait().unwrap().success());
    engine.process = Some(
        Command::new(&bin)
            .args(["serve", dbs])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(20);
    while !ea.socket.exists() || !eb.socket.exists() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(reader4
        .memberships(winner.new_scope)
        .unwrap()
        .revalidate(&ctx4)
        .is_ok());
    assert_eq!(
        writer4.reconcile(&ctx4, winner.intent.request).unwrap(),
        Some(winner.intent)
    );
    // An independently injected intent outside the durable allocator fence
    // must not be accepted, even with a matching Ship and current revision.
    let native = Session::open(&a).unwrap();
    let table = native.bind(MEMBERSHIP_TABLE).unwrap();
    let outside_request = Uuid::new_v4();
    let outside_id = format!("@intent/{outside_request}");
    let intent_scope = format!("@intent/{ship_a}");
    let actor = master_a.to_string();
    let target = format!("{new_id}:{new_user}");
    table
        .insert(
            *Uuid::new_v4().as_bytes(),
            100,
            &[
                ScalarRef::Text(&outside_id),
                ScalarRef::Text(&intent_scope),
                ScalarRef::Text(&actor),
                ScalarRef::Text("ADD_PILOT"),
                ScalarRef::Text(&target),
                ScalarRef::Integer(winner.new_scope.policy_revision as i64),
            ],
        )
        .unwrap();
    assert!(matches!(
        writer4.reconcile(&ctx4, outside_request),
        Err(StoreError::Denied)
    ));
    assert_eq!(
        writer4.reconcile(&ctx4, winner.intent.request).unwrap(),
        Some(winner.intent)
    );
    println!("PASS native out-of-fence intent rejected; valid intent retained");
    // Deliberate synthetic fixture corruption: make the original Pilot a second Master.
    let version = match table.read(*Uuid::new_v4().as_bytes(), 3, &[0]).unwrap() {
        Outcome::Data { version, .. } => version,
        _ => panic!("missing pilot"),
    };
    let mid = pilot_id.to_string();
    let ship = ship_a.to_string();
    let uid = pilot.to_string();
    table
        .update(
            *Uuid::new_v4().as_bytes(),
            3,
            version,
            &[
                ScalarRef::Text(&mid),
                ScalarRef::Text(&ship),
                ScalarRef::Text(&uid),
                ScalarRef::Text("MASTER"),
                ScalarRef::Text("ACTIVE"),
                ScalarRef::Integer(2),
            ],
        )
        .unwrap();
    assert!(reader4.memberships(winner.new_scope).is_err());
    assert!(reader_b
        .memberships(rb.scope)
        .unwrap()
        .select(master_b)
        .is_ok());
    println!(
        "PASS native restart, durable intent, duplicate Master denial and other Ship unchanged"
    );
}

#[test]
fn native_install_token_rotation_and_replay() {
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
        "token-{}",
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
    let routes = RouteRegistry::validate(vec![r]).unwrap();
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
    let reader = ShipAuthorityReader::open(&routes, r.scope, &connection).unwrap();
    let ctx = reader.memberships(r.scope).unwrap().select(user).unwrap();
    let store = ShipEnrollmentStore::open(&routes, r.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&routes, r.scope, &connection).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = arcum_domain::generate_connector_key();
    let claim = |token: String, target: Option<Uuid>| {
        let mut q = InstallClaim {
            token,
            name: "native-lab-server".into(),
            existing_resource: target,
            request: Uuid::new_v4(),
            generation_id: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            public_key: key.verifying_key().to_bytes(),
            signature: vec![],
        };
        q.signature = arcum_domain::sign_connector(&key, &q.signing_bytes().unwrap()).to_vec();
        q
    };
    let first = claim(
        store
            .issue_install(&ctx, None, true, true, now + 600, now)
            .unwrap(),
        None,
    );
    let a = store.redeem_install(first.clone(), now).unwrap();
    assert_eq!(a.receipt.generation, 1);
    assert_eq!(a.receipt.ceiling.capabilities.len(), 9);
    assert_eq!(store.redeem_install(first.clone(), now).unwrap(), a);
    let replacement = claim(
        store
            .issue_install(&ctx, Some(a.resource), true, false, now + 900, now)
            .unwrap(),
        Some(a.resource),
    );
    let b = store.redeem_install(replacement.clone(), now).unwrap();
    assert_eq!(a.resource, b.resource);
    assert_eq!(b.receipt.generation, 2);
    assert_eq!(b.expires_at, now + 900);
    assert!(b.receipt.ceiling.read_only);
    assert!(b
        .receipt
        .ceiling
        .capabilities
        .contains(&Capability::FilesRead));
    assert!(!b
        .receipt
        .ceiling
        .capabilities
        .contains(&Capability::FilesWrite));
    assert!(store.redeem_install(first, now).is_err());
    assert_eq!(store.redeem_install(replacement.clone(), now).unwrap(), b);
    assert!(store.redeem_install(replacement, now + 900).is_err());
    let (active, _) = store.current_generation(&ctx, a.resource).unwrap();
    let active = active.unwrap();
    assert_eq!(active.id, b.receipt.generation_id);
    assert_eq!(active.generation, 2);
    let types = HashSet::from([arcum_domain::inventory::ResourceType {
        id: "server".into(),
        version: 1,
    }]);
    let rel = HashSet::new();
    let cat = Catalog {
        types: &types,
        relations: &rel,
        tools: &[],
        issuers: &[],
    };
    let mut sample = arcum_domain::server::Observation {
        ship,
        resource: a.resource,
        connector: b.receipt.connector,
        generation: b.receipt.generation,
        observed_at: now,
        kernel: "test-kernel".into(),
        architecture: "x86_64".into(),
        metrics: arcum_domain::server::ServerMetrics {
            uptime_seconds: 42,
            logical_cpu_count: 2,
            memory_total_bytes: 100,
            memory_available_bytes: 50,
            cpu_total_ticks: 100,
            cpu_idle_ticks: 60,
            load_milli: [0, 0, 0],
        },
        signature: vec![],
    };
    sample.signature =
        arcum_domain::sign_connector(&key, &sample.signing_bytes().unwrap()).to_vec();
    runtime
        .verify_server_observation(user, &cat, &sample, now)
        .unwrap();
    assert!(runtime
        .verify_server_observation(Uuid::new_v4(), &cat, &sample, now)
        .is_err());
    assert!(runtime
        .verify_server_observation(user, &cat, &sample, now + 121)
        .is_err());
    for (bad_ship, bad_resource, bad_generation) in [
        (Uuid::new_v4(), a.resource, 2),
        (ship, Uuid::new_v4(), 2),
        (ship, a.resource, 1),
    ] {
        let mut invalid = sample.clone();
        invalid.ship = bad_ship;
        invalid.resource = bad_resource;
        invalid.generation = bad_generation;
        invalid.signature =
            arcum_domain::sign_connector(&key, &invalid.signing_bytes().unwrap()).to_vec();
        assert!(runtime
            .verify_server_observation(user, &cat, &invalid, now)
            .is_err());
    }
    sample.signature[0] ^= 1;
    assert!(runtime
        .verify_server_observation(user, &cat, &sample, now)
        .is_err());
    let (inventory, _) = runtime.inventory_snapshot(&ctx, &cat).unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].record.id, a.resource);
    let access = ShipAccessStore::open(&routes, r.scope, &connection).unwrap();
    let manager = GrantManager {
        id: Uuid::new_v4(),
        ship,
        membership: mid,
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        revision: 1,
        target: Target::Ship,
        capabilities: vec![Capability::InventoryRead, Capability::FilesRead],
        expires: now + 900,
        active: true,
    };
    let records = [inventory[0].record.clone()];
    let issue = |capability, expires| {
        access
            .issue_member_grant(
                &ctx,
                access.authority_fence(&ctx).unwrap(),
                &manager,
                &records,
                Uuid::new_v4(),
                GrantRequest {
                    id: Uuid::new_v4(),
                    user,
                    target: Target::Resource(a.resource),
                    capability,
                    expires,
                },
                now,
            )
            .unwrap()
            .id
    };
    let visibility = issue(Capability::InventoryRead, now + 600);
    let files = issue(Capability::FilesRead, now + 600);
    let v = runtime
        .workspace(&ctx, &cat, visibility, a.resource, now)
        .unwrap();
    assert_eq!(v.resource.id, a.resource);
    assert_eq!(v.visibility_expires, now + 600);
    assert_eq!(v.server.unwrap().generation, Some(2));
    assert!(v.tools.is_empty());
    let view = runtime
        .workspace_for_member(user, &cat, visibility, a.resource, now)
        .unwrap();
    assert_eq!(view.resource.id, a.resource);
    assert_eq!(view.visibility_expires, now + 600);
    assert_eq!(view.server.unwrap().generation, Some(2));
    let (visible, _, fence, selected_ship) = runtime
        .visible_inventory_for_member(user, &cat, visibility, now)
        .unwrap();
    assert_eq!(selected_ship, ship);
    assert_eq!(fence, view.fence);
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id, a.resource);
    let (grants, grants_fence, grants_ship) = access.own_grants_for_member(user, now).unwrap();
    assert_eq!(grants_fence, fence);
    assert_eq!(grants_ship, ship);
    assert!(grants.iter().any(|g| g.id == visibility));
    let outsider = Uuid::new_v4();
    assert!(matches!(
        access.own_grants_for_member(outsider, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.member_operating_mode(outsider),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.workspace_for_member(outsider, &cat, visibility, a.resource, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.visible_inventory_for_member(outsider, &cat, visibility, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.visible_inventory_for_member(user, &cat, visibility, now + 600),
        Err(StoreError::Denied)
    ));
    for (grant, resource, time) in [
        (files, a.resource, now),
        (visibility, Uuid::new_v4(), now),
        (visibility, a.resource, now + 600),
    ] {
        assert!(matches!(
            runtime.workspace(&ctx, &cat, grant, resource, time),
            Err(StoreError::Denied)
        ));
        assert!(matches!(
            runtime.workspace_for_member(user, &cat, grant, resource, time),
            Err(StoreError::Denied)
        ));
    }
    drop(engine);
}
