//! Same-Ship native copy. Both endpoints use disposable, distinct enrolled
//! device identities, file roots, journals and independently scoped grants.
use super::*;
use arcum_domain::{
    common_authority::{ExecutionPolicy, Target},
    enrollment::InstallClaim,
    execution_authority::Capability,
    typed_read::OperationKind,
};
use arcum_store::{
    route_registry::RouteRegistry,
    ship_authority::{
        access::{GrantManager, GrantRequest, ShipAccessStore},
        enrollment::ShipEnrollmentStore,
        runtime_registry::{RegistryGrant, RuntimeBinding},
    },
};
use std::{io::Write, os::unix::fs::DirBuilderExt};

pub(super) struct Destination {
    pub fixture: HttpFixture,
    visibility: Uuid,
    manager: GrantManager,
    uncertain_move: bool,
}

pub(super) fn enroll(source: &mut HttpFixture, parent: &Path, uncertain_move: bool) -> Destination {
    let uid = Uuid::new_v4;
    let ship = source.resource.ship_id;
    let scope = source.route.scope;
    let routes = RouteRegistry::validate(vec![source.route]).unwrap();
    let registry = ShipRuntimeRegistry::open(&routes, scope, &source.connection).unwrap();
    let access = ShipAccessStore::open(&routes, scope, &source.connection).unwrap();
    let enrollment = ShipEnrollmentStore::open(&routes, scope, &source.connection).unwrap();
    let ctx = registry.select_member(source.user).unwrap();
    let device = arcum_domain::generate_connector_key();
    let issuer = arcum_domain::generate_connector_key();
    let now = epoch();
    let mut claim = InstallClaim {
        token: enrollment
            .issue_install(&ctx, None, true, true, now + 600, now)
            .unwrap(),
        name: "copy-destination".into(),
        existing_resource: None,
        request: uid(),
        generation_id: uid(),
        connector: uid(),
        public_key: device.verifying_key().to_bytes(),
        signature: vec![],
    };
    claim.signature = device
        .sign(&claim.signing_bytes().unwrap())
        .to_bytes()
        .to_vec();
    let registered = enrollment.redeem_install(claim, epoch()).unwrap();
    let id = registered.resource;
    let connector = registered.receipt.connector;
    let generation = registered.receipt.generation;
    assert_ne!(source.resource.id, id);
    assert_ne!(source.connector, connector);
    let create = ReadTool {
        id: uid(),
        resource_type: source.resource.resource_type.clone(),
        version: 1,
        adapter: uid(),
        adapter_version: 1,
        kind: OperationKind::FileCreate,
        active: true,
    };
    let authority = Issuer {
        id: uid(),
        ship,
        generation: 1,
        public_key: issuer.verifying_key().to_bytes(),
        expires: now + 600,
        active: true,
    };
    source.tools.push(create);
    source.issuers.push(authority.clone());
    let catalog = Catalog {
        types: &source.types,
        relations: &HashSet::new(),
        tools: &source.tools,
        issuers: &source.issuers,
    };
    let (inventory, fence) = registry.inventory_snapshot(&ctx, &catalog).unwrap();
    let resources: Vec<_> = inventory.into_iter().map(|r| r.record).collect();
    let resource = resources.iter().find(|r| r.id == id).unwrap().clone();
    let host = [36; 32];
    let management = RegistryGrant {
        id: uid(),
        ship,
        membership: ctx.membership_id(),
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        resource: Some(id),
        revision: 1,
        expires: now + 600,
        active: true,
    };
    registry
        .put_binding(
            &ctx,
            fence,
            &management,
            &catalog,
            uid(),
            RuntimeBinding {
                id: uid(),
                ship,
                resource: id,
                revision: 1,
                resource_revision: resource.revision,
                connector,
                generation,
                host_identity: host,
                issuer: authority,
                active: true,
                policies: vec![ExecutionPolicy {
                    ship,
                    resource: id,
                    capability: Capability::FilesWrite,
                    revision: 1,
                    policy_revision: ctx.policy_revision(),
                    max_lease_seconds: 120,
                    concurrency_limit: 1,
                    maintenance_allowed: false,
                    active: true,
                }],
            },
            None,
            epoch(),
        )
        .unwrap();
    let manager = GrantManager {
        id: uid(),
        ship,
        membership: ctx.membership_id(),
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        revision: 1,
        target: Target::Ship,
        capabilities: vec![Capability::FilesWrite, Capability::InventoryRead],
        expires: now + 600,
        active: true,
    };
    let issue = |capability| {
        access
            .issue_member_grant(
                &ctx,
                access.authority_fence(&ctx).unwrap(),
                &manager,
                &resources,
                uid(),
                GrantRequest {
                    id: uid(),
                    user: source.user,
                    target: Target::Resource(id),
                    capability,
                    expires: now + 480,
                },
                epoch(),
            )
            .unwrap()
            .id
    };
    let visibility = issue(Capability::InventoryRead);
    let write_grant = Some(issue(Capability::FilesWrite));
    let file_root = parent.join("dest");
    let journal = parent.join("journal");
    for path in [&file_root, &journal] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    Destination {
        visibility,
        manager,
        uncertain_move,
        fixture: HttpFixture {
            resource,
            route: source.route,
            connection: source.connection.clone(),
            user: source.user,
            types: source.types.clone(),
            tools: source.tools.clone(),
            issuers: source.issuers.clone(),
            connector,
            generation,
            host,
            device,
            issuer,
            dispatcher: arcum_domain::generate_connector_key(),
            attestor: arcum_domain::generate_connector_key(),
            file_root,
            journal,
            write_grant,
            remove_grant: None,
        },
    }
}

pub(super) fn exercise(
    addr: std::net::SocketAddr,
    cookie: &str,
    runtime: &ControlledRuntime,
    visibility: Uuid,
    grant: Uuid,
) {
    let source = &runtime.fixture;
    let destination = runtime.destination.as_ref().unwrap();
    let dest = &destination.fixture;
    let tool = |kind| source.tools.iter().find(|t| t.kind == kind).unwrap().id;
    let mut request = serde_json::json!({
        "source":{"resource":source.resource.id,"visibility":visibility,"tool":tool(OperationKind::FileRead),"grant":grant,"path":"original.bin"},
        "destination":{"resource":dest.resource.id,"visibility":destination.visibility,"tool":tool(OperationKind::FileCreate),"grant":dest.write_grant.unwrap(),"path":"copy.bin"}
    });
    let route = if let Some(remove) = source.remove_grant {
        request["stat"] = serde_json::json!({"grant":grant,"tool":tool(OperationKind::FileStat)});
        request["remove"] =
            serde_json::json!({"grant":remove,"tool":tool(OperationKind::FileRemove)});
        "/v4/ship/files/move"
    } else {
        "/v4/ship/files/copy"
    };
    let headers = format!("Cookie: {cookie}\r\nOrigin: {ORIGIN}\r\n");
    let send = |body: &serde_json::Value, status: u16| {
        runtime.calls.store(0, std::sync::atomic::Ordering::SeqCst);
        let response = post(addr, route, "application/json", &headers, &body.to_string());
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{route} expected {status}, got {:?}",
            response.lines().next()
        );
        response
    };
    let history = || {
        let mut socket = std::net::TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        write!(socket,"GET /v4/ship/jobs HTTP/1.1\r\nHost: bridge-fixture.invalid\r\nConnection: close\r\n{headers}\r\n").unwrap();
        let response = finish_post(socket);
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "job history returned {:?}",
            response.lines().next()
        );
        let body: serde_json::Value =
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["ship"], source.resource.ship_id.to_string());
        body["jobs"].as_array().unwrap().clone()
    };
    let from = source.file_root.join("original.bin");
    let to = dest.file_root.join("copy.bin");
    if source.remove_grant.is_some() {
        return exercise_move(source, destination, request, send, history);
    }
    let bytes: Vec<u8> = (0..2048).map(|i| i as u8).collect();
    fs::write(&from, &bytes).unwrap();
    let mut wrong = request.clone();
    wrong["destination"]["grant"] = request["source"]["grant"].clone();
    send(&wrong, 403);
    let mut same = request.clone();
    same["destination"]["resource"] = request["source"]["resource"].clone();
    send(&same, 400);
    assert!(history().is_empty());
    assert!(!to.exists());
    let response = send(&request, 200);
    assert!(response
        .lines()
        .any(|line| line == "cache-control: private, no-store"));
    let receipt: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(receipt["copied_bytes"], 2048);
    assert_ne!(receipt["source_job"], receipt["destination_job"]);
    let jobs = history();
    assert_eq!(jobs.len(), 2);
    for (field, resource, capability) in [
        ("source_job", source.resource.id, "FilesRead"),
        ("destination_job", dest.resource.id, "FilesWrite"),
    ] {
        let job = jobs.iter().find(|job| job["id"] == receipt[field]).unwrap();
        assert_eq!(job["resource"], resource.to_string());
        assert_eq!(job["capability"], capability);
        assert!(job["dispatched_at"].is_u64());
    }
    assert_eq!(fs::read(&from).unwrap(), bytes);
    assert_eq!(fs::read(&to).unwrap(), bytes);
    assert!(jobs.iter().all(|job| job["phase"] == "Succeeded"));

    // Read the byte beyond the limit. No write job may follow an oversized read.
    let mut another = request.clone();
    another["destination"]["path"] = serde_json::json!("another.bin");
    let another_path = dest.file_root.join("another.bin");
    let oversized = vec![13u8; 2049];
    fs::write(&from, &oversized).unwrap();
    send(&another, 413);
    assert_eq!(fs::read(&from).unwrap(), oversized);
    assert!(!another_path.exists());
    let after_limit = history();
    assert_eq!(after_limit.len(), 3);
    assert_eq!(
        after_limit
            .iter()
            .filter(|j| j["capability"] == "FilesWrite")
            .count(),
        1
    );

    // Lose the HTTP result after native publication. Reconcile by inspecting
    // both roots and member history, without repeating the request.
    fs::write(&from, b"retained after disconnect").unwrap();
    let socket = start_post(
        addr,
        "/v4/ship/files/copy",
        "application/json",
        &headers,
        &another.to_string(),
    );
    let until = Instant::now() + Duration::from_secs(100);
    while !another_path.is_file() {
        assert!(Instant::now() < until, "destination never published");
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(socket);
    loop {
        let rows = history();
        assert!(rows.len() <= 5, "unexpected automatic retry");
        if rows.len() == 5 && rows.iter().all(|job| job["phase"] == "Succeeded") {
            break;
        }
        assert!(Instant::now() < until, "missing native completion");
        std::thread::sleep(Duration::from_secs(1));
    }
    assert_eq!(
        fs::read(&another_path).unwrap(),
        b"retained after disconnect"
    );
    assert_eq!(fs::read(&from).unwrap(), b"retained after disconnect");

    // Intentionally request a collision with the original path. The transport
    // cannot assert a receipt for a refused create. Check actual worker evidence.
    fs::write(dest.journal.join("expect-create-conflict"), []).unwrap();
    send(&request, 503);
    assert!(dest.journal.join("create-refused").is_file());
    assert_eq!(fs::read(&to).unwrap(), bytes);
    assert_eq!(fs::read(&from).unwrap(), b"retained after disconnect");
    let after_collision = history();
    assert_eq!(after_collision.len(), 7);
    assert_eq!(
        after_collision
            .iter()
            .filter(|j| j["resource"] == dest.resource.id.to_string() && j["phase"] != "Succeeded")
            .count(),
        1
    );

    // Rotate the destination generation. The old binding must no longer
    // authorize either side of a new copy.
    let routes = RouteRegistry::validate(vec![dest.route]).unwrap();
    let scope = dest.route.scope;
    let registry = ShipRuntimeRegistry::open(&routes, scope, &dest.connection).unwrap();
    let enrollment = ShipEnrollmentStore::open(&routes, scope, &dest.connection).unwrap();
    let ctx = registry.select_member(dest.user).unwrap();
    let replacement = arcum_domain::generate_connector_key();
    let n = epoch();
    let mut claim = InstallClaim {
        token: enrollment
            .issue_install(&ctx, Some(dest.resource.id), true, true, n + 120, n)
            .unwrap(),
        name: "copy-destination".into(),
        existing_resource: Some(dest.resource.id),
        request: Uuid::new_v4(),
        generation_id: Uuid::new_v4(),
        connector: Uuid::new_v4(),
        public_key: replacement.verifying_key().to_bytes(),
        signature: vec![],
    };
    claim.signature = replacement
        .sign(&claim.signing_bytes().unwrap())
        .to_bytes()
        .to_vec();
    let rotated = enrollment.redeem_install(claim, epoch()).unwrap();
    assert_eq!(rotated.receipt.generation, dest.generation + 1);
    another["destination"]["path"] = serde_json::json!("stale.bin");
    send(&another, 403);
    assert_eq!(history().len(), after_collision.len());
    assert!(!dest.file_root.join("stale.bin").exists());
    assert_eq!(fs::read(&from).unwrap(), b"retained after disconnect");
    println!("PASS 2 KiB boundary, lost client response, create-only collision and stale destination refusal");
    println!("PASS native binary copy, exact grants, distinct resources and scoped source/destination job history");
}

fn exercise_move(
    source: &HttpFixture,
    destination: &Destination,
    mut request: serde_json::Value,
    send: impl Fn(&serde_json::Value, u16) -> String,
    history: impl Fn() -> Vec<serde_json::Value>,
) {
    let dest = &destination.fixture;
    let from = source.file_root.join("original.bin");
    let to = dest.file_root.join("copy.bin");
    // A refused create can leave an unresolved job. Exercise loss of
    // closure on fresh authority so an earlier job cannot fence this request.
    if destination.uncertain_move {
        fs::write(&from, b"retained").unwrap();
        // The destination writes the bytes but closure cannot be established.
        request["destination"]["path"] = "uncertain.bin".into();
        fs::write(dest.journal.join("withhold-closure"), []).unwrap();
        send(&request, 503);
        assert_eq!(
            fs::read(dest.file_root.join("uncertain.bin")).unwrap(),
            b"retained"
        );
        assert_eq!(fs::read(&from).unwrap(), b"retained");
        assert_eq!(history().len(), 3);
        println!("PASS uncertain destination retained both files");
        let routes = RouteRegistry::validate(vec![dest.route]).unwrap();
        let scope = dest.route.scope;
        let registry = ShipRuntimeRegistry::open(&routes, scope, &dest.connection).unwrap();
        let ctx = registry.select_member(dest.user).unwrap();
        let access = ShipAccessStore::open(&routes, scope, &dest.connection).unwrap();
        access
            .revoke_grant(
                &ctx,
                access.authority_fence(&ctx).unwrap(),
                &destination.manager,
                &[source.resource.clone(), dest.resource.clone()],
                Uuid::new_v4(),
                dest.write_grant.unwrap(),
                1,
                epoch(),
            )
            .unwrap();
        request["destination"]["path"] = "revoked.bin".into();
        send(&request, 403);
        assert_eq!(history().len(), 3);
        assert!(!dest.file_root.join("revoked.bin").exists());
        assert_eq!(fs::read(&from).unwrap(), b"retained");
        println!("PASS revoked destination write grant denied before move admission");
        return;
    }
    let bytes = b"conditional source";
    fs::write(&from, bytes).unwrap();
    let receipt = |response: String| -> serde_json::Value {
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    let moved = receipt(send(&request, 200));
    assert_eq!(moved["source_removal"], "confirmed");
    assert_eq!(moved["copied_bytes"], bytes.len());
    assert!(!from.exists());
    assert_eq!(fs::read(&to).unwrap(), bytes);
    let jobs = history();
    assert_eq!(jobs.len(), 4);
    for (key, resource, cap) in [
        ("source_job", source.resource.id, "FilesRead"),
        ("destination_job", dest.resource.id, "FilesWrite"),
        ("removal_job", source.resource.id, "FilesWrite"),
    ] {
        let job = jobs.iter().find(|j| j["id"] == moved[key]).unwrap();
        assert_eq!(job["resource"], resource.to_string());
        assert_eq!(job["capability"], cap);
        assert_eq!(job["phase"], "Succeeded");
    }
    println!("PASS move receipt and three job IDs, signed source removal");
    // Keep the old inode alive and substitute identical bytes before delete.
    fs::write(&from, bytes).unwrap();
    request["destination"]["path"] = "second.bin".into();
    fs::write(source.journal.join("replace-before-remove"), []).unwrap();
    let partial = receipt(send(&request, 200));
    assert_eq!(partial["source_removal"], "unconfirmed");
    assert!(partial.get("removal_job").is_none());
    assert!(source.journal.join("stale-refused").is_file());
    assert_eq!(fs::read(&from).unwrap(), bytes);
    assert_eq!(fs::read(dest.file_root.join("second.bin")).unwrap(), bytes);
    fs::remove_file(source.journal.join("replace-before-remove")).unwrap();
    // Repeating the same target must not replace its contents.
    fs::write(&from, b"retained").unwrap();
    fs::write(dest.journal.join("expect-create-conflict"), []).unwrap();
    send(&request, 503);
    assert!(dest.journal.join("create-refused").is_file());
    assert_eq!(fs::read(dest.file_root.join("second.bin")).unwrap(), bytes);
    assert_eq!(fs::read(&from).unwrap(), b"retained");
    fs::remove_file(dest.journal.join("expect-create-conflict")).unwrap();
    println!("PASS stale inode refusal, partial move and manual replay collision");
}
