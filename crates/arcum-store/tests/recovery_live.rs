//! Read only the fresh, isolated state supplied by native_release_smoke.py.
use arcum_store::{
    commercial::{self, ship::ShipCommercial},
    mapper::{RackIdentity, RackRoute},
    route_registry::RouteRegistry,
    ship_authority::{ShipAuthorityReader, MEMBERSHIP_TABLE},
};
use libssdb::client::{Endpoint, Outcome, Session};
use std::{
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

fn compare_rows(original: &Path, copy: &Path, table: &str, count: u64) {
    let from = Session::open(original).unwrap();
    let to = Session::open(copy).unwrap();
    let left = from.bind(table).unwrap();
    let right = to.bind(table).unwrap();
    for row in 1..=count {
        let read = |outcome| match outcome {
            Outcome::Data { version, bytes } if version > 0 => (version, bytes),
            _ => panic!("missing expected bootstrap row {row}"),
        };
        let columns = &[0, 1, 2, 3, 4, 5];
        let source = read(left.read(*Uuid::new_v4().as_bytes(), row, columns).unwrap());
        let restored = read(
            right
                .read(*Uuid::new_v4().as_bytes(), row, columns)
                .unwrap(),
        );
        // Keep the SDK's zeroizing buffers and avoid including records in failure logs.
        assert!(
            source == restored,
            "row {row} or its version differs for {table}"
        );
    }
}

fn restored(route: RackRoute, original: &Path, copy: &Path) -> (RackRoute, RackRoute) {
    let old = RackIdentity::from_endpoint(&Endpoint::read(original).unwrap());
    let new = RackIdentity::from_endpoint(&Endpoint::read(copy).unwrap());
    // Reconnect advances the common policy epoch even for original apps.
    // Do not tolerate a change to any other part of the original identity.
    assert!(old.policy_epoch > route.identity.policy_epoch);
    assert!(
        RackIdentity {
            policy_epoch: old.policy_epoch,
            ..route.identity
        } == old
    );
    assert_eq!(new.policy_epoch, old.policy_epoch);
    assert_eq!(new.building, old.building);
    assert_eq!(new.flat, old.flat);
    assert_eq!(Some(new.epoch), old.epoch.checked_add(1));
    assert_ne!(new.principal, old.principal);
    (
        RackRoute {
            identity: old,
            ..route
        },
        RackRoute {
            identity: new,
            ..route
        },
    )
}

#[test]
#[ignore = "launched only by the signed native release smoke test"]
fn isolated_bootstrap_readback() {
    let state =
        PathBuf::from(std::env::var_os("ARCUM_RECOVERY_FIXTURE").expect("fresh smoke fixture"));
    let cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(state.join("bridge.json")).unwrap()).unwrap();
    let master: Uuid = serde_json::from_value(cfg["observation_master"].clone()).unwrap();
    let ship: RackRoute = serde_json::from_value(cfg["route"].clone()).unwrap();
    let commercial: RackRoute = serde_json::from_value(cfg["commercial"]["route"].clone()).unwrap();
    assert_eq!(ship.scope.tenant, commercial.scope.tenant);
    let conn = |name: &str| state.join("db/apps").join(name).join("connection");
    let stale = RouteRegistry::validate_commercial_lab(vec![ship, commercial]).unwrap();
    assert!(matches!(
        ShipAuthorityReader::open(&stale, ship.scope, &conn("ship")),
        Err(arcum_store::StoreError::Denied)
    ));
    assert!(matches!(
        ShipCommercial::open(&stale, commercial.scope, &conn("commercial")),
        Err(arcum_store::StoreError::Denied)
    ));
    let (ship, copy_ship) = restored(ship, &conn("ship"), &conn("rs"));
    let (commercial, copy_commercial) = restored(commercial, &conn("commercial"), &conn("rc"));
    let original = RouteRegistry::validate_commercial_lab(vec![ship, commercial]).unwrap();
    let copies = RouteRegistry::validate_commercial_lab(vec![copy_ship, copy_commercial]).unwrap();
    let context = |routes: &RouteRegistry, name: &str| {
        let members = ShipAuthorityReader::open(routes, ship.scope, &conn(name))
            .unwrap()
            .memberships(ship.scope)
            .unwrap();
        let ctx = members.select(master).unwrap();
        members.require_master(&ctx).unwrap();
        ctx
    };
    assert_eq!(context(&original, "ship"), context(&copies, "rs"));
    ShipCommercial::open(&original, commercial.scope, &conn("commercial")).unwrap();
    ShipCommercial::open(&copies, commercial.scope, &conn("rc")).unwrap();
    for (routes, authority, commerce) in [(&original, "rs", "rc"), (&copies, "ship", "commercial")]
    {
        assert!(matches!(
            ShipAuthorityReader::open(routes, ship.scope, &conn(authority)),
            Err(arcum_store::StoreError::Denied)
        ));
        assert!(matches!(
            ShipCommercial::open(routes, commercial.scope, &conn(commerce)),
            Err(arcum_store::StoreError::Denied)
        ));
    }
    for (from, to, table, count) in [
        ("ship", "rs", MEMBERSHIP_TABLE, 5),
        ("commercial", "rc", commercial::TABLE, 1),
    ] {
        compare_rows(&conn(from), &conn(to), table, count);
    }
    println!(
        "PASS restored Master, commercial fence, six exact rows and versions, stale routes denied"
    );
}
