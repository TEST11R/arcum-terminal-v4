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
    use arcum_store::ship_authority::{ShipAuthorityReader, MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE};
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
    let seed = |connection: &Path, row: u64, ship: Uuid, user: Uuid, role: &str, state: &str| {
        let s = Session::open(connection).unwrap();
        let table = s.bind(MEMBERSHIP_TABLE).unwrap();
        let id = Uuid::new_v4().to_string();
        let ship = ship.to_string();
        let user = user.to_string();
        assert!(
            table
                .insert(
                    *Uuid::new_v4().as_bytes(),
                    row,
                    &[
                        ScalarRef::Text(&id),
                        ScalarRef::Text(&ship),
                        ScalarRef::Text(&user),
                        ScalarRef::Text(role),
                        ScalarRef::Text(state),
                        ScalarRef::Integer(1)
                    ]
                )
                .unwrap()
                > 0
        );
    };
    seed(&a, 1, ship_a, master_a, "MASTER", "ACTIVE");
    seed(&a, 2, ship_a, pilot, "PILOT", "ACTIVE");
    seed(&b, 1, ship_b, master_b, "MASTER", "ACTIVE");
    let members = reader_a.memberships(ra.scope).unwrap();
    let ctx = members.select(master_a).unwrap();
    assert_eq!(ctx.role(), ShipRole::Master);
    assert_eq!(members.select(pilot).unwrap().role(), ShipRole::Pilot);
    assert!(members.select(master_b).is_err());
    assert!(reader_b
        .memberships(rb.scope)
        .unwrap()
        .select(master_a)
        .is_err());
    let mut stale = ra.scope;
    stale.policy_revision += 1;
    assert!(reader_a.memberships(stale).is_err());
    println!("PASS persisted Master/Pilot scoped snapshot and wrong-RACK/stale scope rejection");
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
    assert!(reader_a
        .memberships(ra.scope)
        .unwrap()
        .revalidate(&ctx)
        .is_ok());
    seed(&a, 3, ship_a, Uuid::new_v4(), "MASTER", "ACTIVE");
    assert!(reader_a.memberships(ra.scope).is_err());
    assert!(reader_b
        .memberships(rb.scope)
        .unwrap()
        .select(master_b)
        .is_ok());
    println!("PASS native restart and duplicate Master fails closed; other Ship unchanged");
}
