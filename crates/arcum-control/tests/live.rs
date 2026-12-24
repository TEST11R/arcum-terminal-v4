//! Panel routes against a real `ssdb serve`. Not part of `cargo test --workspace`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arcum_control::{router, AppState};
use arcum_domain::Panel;
use arcum_store::{Directory, NativeTable, ENROLL_POLICY, TABLES};
use arcum_updater::sign_release;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use tower::ServiceExt;

#[tokio::test]
async fn panels_persist_tenants_and_reject_cross_tenant_servers() {
    let bin = ssdb_bin();
    let parent = std::env::temp_dir().join(format!("arcum-ssdb-http-{}", std::process::id()));
    let _ = fs::remove_dir_all(&parent);
    fs::create_dir_all(&parent).unwrap();
    let dir = parent.join("db");
    run(&bin, &["init", dir.to_str().unwrap()]);
    provision(&bin, &dir);
    let connection = dir.join("apps").join("arcum-terminal").join("connection");
    let socket = dir.join("apps").join("arcum-terminal").join("nsoe.sock");
    let mut child = serve(&bin, &dir);
    wait_for(&socket);
    let store = Directory::open(&connection).unwrap();
    let token = "platform-lab-token";
    let platform = router(AppState {
        panel: Panel::Platform,
        store: Some(store.clone()),
        platform_token: Some(token.into()),
        ..AppState::bare(Panel::Platform)
    });
    let operations = router(AppState {
        panel: Panel::Operations,
        store: Some(store),
        platform_token: Some(token.into()),
        ..AppState::bare(Panel::Operations)
    });

    let login = call(
        &platform,
        "POST",
        "/v1/login",
        None,
        &format!(r#"{{"token":"{token}"}}"#),
    )
    .await;
    assert_eq!(login.0, StatusCode::OK, "{}", login.1);
    let admin = login.1["token"].as_str().unwrap();
    assert!(!login.1.to_string().contains("platform-lab-token"));

    let created = call(
        &platform,
        "POST",
        "/v1/tenants",
        Some(admin),
        r#"{"name":"alpha"}"#,
    )
    .await;
    assert_eq!(created.0, StatusCode::OK, "{}", created.1);
    let owner = created.1["owner_token"].as_str().unwrap().to_string();
    let alpha = created.1["tenant_id"].as_str().unwrap();

    let other = call(
        &platform,
        "POST",
        "/v1/tenants",
        Some(admin),
        r#"{"name":"beta"}"#,
    )
    .await;
    assert_eq!(other.0, StatusCode::OK, "{}", other.1);
    let beta_owner = other.1["owner_token"].as_str().unwrap();

    let denied = call(
        &operations,
        "POST",
        "/v1/tenants",
        Some(admin),
        r#"{"name":"nope"}"#,
    )
    .await;
    assert_eq!(denied.0, StatusCode::FORBIDDEN);

    let server = call(
        &operations,
        "POST",
        "/v1/servers",
        Some(&owner),
        r#"{"name":"edge","capabilities":["terminal.open"]}"#,
    )
    .await;
    assert_eq!(server.0, StatusCode::OK, "{}", server.1);

    let listed = call(&operations, "GET", "/v1/servers", Some(&owner), "").await;
    assert_eq!(listed.0, StatusCode::OK, "{}", listed.1);
    assert_eq!(listed.1["servers"].as_array().unwrap().len(), 1);

    let hidden = call(&operations, "GET", "/v1/servers", Some(beta_owner), "").await;
    assert_eq!(hidden.0, StatusCode::OK, "{}", hidden.1);
    assert!(hidden.1["servers"].as_array().unwrap().is_empty());

    let tenants = call(&platform, "GET", "/v1/tenants", Some(admin), "").await;
    assert_eq!(tenants.0, StatusCode::OK, "{}", tenants.1);
    let names: Vec<&str> = tenants.1["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["name"].as_str())
        .collect();
    assert!(names.contains(&"alpha") && names.contains(&"beta"));
    assert!(tenants.1.to_string().contains(alpha));

    // Insert a real native typed job record under this disposable tenant.
    // No scheduling, execution, connector credentials or command material.
    let job_directory = Directory::open(&connection).unwrap();
    let job_id = uuid::Uuid::new_v4();
    let job_server = server.1["id"].as_str().unwrap();
    job_directory.put(&arcum_store::Record::new(
        arcum_store::CLASS_JOB,
        job_id,
        Some(alpha.parse().unwrap()),
        serde_json::json!({"server":job_server,"kind":"diagnostic","state":"pending","actor":"api-fixture","attempt":0,"opened":10,"seen":11}),
    )).unwrap();
    let job_history = call(&operations, "GET", "/v1/user/jobs", Some(&owner), "").await;
    assert_eq!(job_history.0, StatusCode::OK, "{}", job_history.1);
    assert_eq!(
        job_history.1,
        serde_json::json!({"jobs":[{"id":job_id,"server_id":job_server,"kind":"diagnostic","state":"pending","opened_at":10,"updated_at":11}]})
    );
    assert_eq!(
        call(&operations, "GET", "/v1/user/jobs", Some(beta_owner), "")
            .await
            .1,
        serde_json::json!({"jobs":[]})
    );

    let path = "/v1/user/session/revoke";
    assert_eq!(
        call(&operations, "POST", path, None, "").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&operations, "POST", path, Some(admin), "").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&operations, "POST", path, Some(beta_owner), "{}")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let revoked = call(&operations, "POST", path, Some(beta_owner), "").await;
    assert_eq!(revoked.0, StatusCode::OK, "{}", revoked.1);
    assert_eq!(
        revoked.1,
        serde_json::json!({"revoked":true,"audit_recorded":true})
    );
    assert_eq!(
        call(&operations, "GET", "/v1/session", Some(beta_owner), "")
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&operations, "GET", "/v1/session", Some(&owner), "")
            .await
            .0,
        StatusCode::OK
    );

    let directory = Directory::open(&connection).unwrap();
    let server_id = server.1["id"].as_str().unwrap().parse().unwrap();
    let tenant_id = alpha.parse().unwrap();
    let observed = directory
        .get(arcum_store::CLASS_SERVER, server_id, Some(tenant_id))
        .unwrap()
        .unwrap();
    let revoked_server = call(
        &operations,
        "POST",
        "/v1/servers/revoke",
        Some(&owner),
        &format!(r#"{{"id":"{server_id}"}}"#),
    )
    .await;
    assert_eq!(revoked_server.0, StatusCode::OK, "{}", revoked_server.1);
    assert_eq!(revoked_server.1["audit_recorded"], true);
    assert!(matches!(
        directory.rotate_observed_server(&observed, [7; 32]),
        Err(arcum_store::StoreError::Conflict)
    ));
    let current = directory
        .get(arcum_store::CLASS_SERVER, server_id, Some(tenant_id))
        .unwrap()
        .unwrap();
    assert_eq!(current.body["revoked"], true);

    let (session_id, _) = arcum_domain::parse_token(&owner).unwrap();
    let mut expired_session = directory
        .load(arcum_store::CLASS_SESSION, session_id)
        .unwrap()
        .unwrap();
    expired_session.body["expires"] = serde_json::json!(1);
    directory.put(&expired_session).unwrap();
    let expired = call(&operations, "GET", "/v1/servers", Some(&owner), "").await;
    assert_eq!(expired.0, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.1, serde_json::json!({"error":"unauthorized"}));

    stop(&bin, &dir, &mut child);
    let _ = fs::remove_dir_all(&parent);
}

#[tokio::test]
async fn operations_cover_files_fleet_modules_and_upgrade_journal() {
    let bin = ssdb_bin();
    let parent = std::env::temp_dir().join(format!("arcum-ssdb-work-{}", std::process::id()));
    let _ = fs::remove_dir_all(&parent);
    fs::create_dir_all(&parent).unwrap();
    let dir = parent.join("db");
    let files = parent.join("files");
    fs::create_dir_all(&files).unwrap();
    run(&bin, &["init", dir.to_str().unwrap()]);
    provision(&bin, &dir);
    let connection = dir.join("apps").join("arcum-terminal").join("connection");
    let socket = dir.join("apps").join("arcum-terminal").join("nsoe.sock");
    let mut child = serve(&bin, &dir);
    wait_for(&socket);
    let store = Directory::open(&connection).unwrap();
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let public = key.verifying_key().to_bytes();
    let token = "platform-lab-token";
    let platform = router(AppState {
        store: Some(store.clone()),
        platform_token: Some(token.into()),
        files_root: Some(files.clone()),
        release_public: Some(public),
        ..AppState::bare(Panel::Platform)
    });
    let operations = router(AppState {
        store: Some(store),
        platform_token: Some(token.into()),
        files_root: Some(files.clone()),
        ..AppState::bare(Panel::Operations)
    });

    let login = call(
        &platform,
        "POST",
        "/v1/login",
        None,
        &format!(r#"{{"token":"{token}"}}"#),
    )
    .await;
    assert_eq!(login.0, StatusCode::OK, "{}", login.1);
    let admin = login.1["token"].as_str().unwrap().to_string();
    let created = call(
        &platform,
        "POST",
        "/v1/tenants",
        Some(&admin),
        r#"{"name":"alpha"}"#,
    )
    .await;
    assert_eq!(created.0, StatusCode::OK, "{}", created.1);
    let owner = created.1["owner_token"].as_str().unwrap().to_string();
    let tenant_id = created.1["tenant_id"].as_str().unwrap();

    let server = call(
        &operations,
        "POST",
        "/v1/servers",
        Some(&owner),
        r#"{"name":"edge","capabilities":["terminal.open","files.read","files.write","deploy.run"]}"#,
    )
    .await;
    assert_eq!(server.0, StatusCode::OK, "{}", server.1);
    let server_id = server.1["id"].as_str().unwrap();

    let second = call(
        &operations,
        "POST",
        "/v1/users",
        Some(&owner),
        r#"{"role":"TenantOwner","name":"second"}"#,
    )
    .await;
    assert_eq!(second.0, StatusCode::OK, "{}", second.1);
    let second_token = second.1["token"].as_str().unwrap();

    let enrollment = call(
        &operations,
        "POST",
        "/v1/enrollments",
        Some(&owner),
        r#"{"capabilities":["terminal.open"]}"#,
    )
    .await;
    assert_eq!(enrollment.0, StatusCode::OK, "{}", enrollment.1);
    assert!(enrollment.1["token"].as_str().unwrap().contains('.'));

    let lease = call(
        &operations,
        "POST",
        "/v1/terminals",
        Some(&owner),
        &format!(r#"{{"server_id":"{server_id}"}}"#),
    )
    .await;
    assert_eq!(lease.0, StatusCode::OK, "{}", lease.1);
    assert_eq!(lease.1["pty"], "agent");
    let lease_id = lease.1["id"].as_str().unwrap();
    let touch = call(
        &operations,
        "POST",
        "/v1/terminals/touch",
        Some(&owner),
        &format!(r#"{{"id":"{lease_id}"}}"#),
    )
    .await;
    assert_eq!(touch.0, StatusCode::OK, "{}", touch.1);

    let written = call(
        &operations,
        "POST",
        "/v1/files/write",
        Some(&owner),
        &format!(r#"{{"server_id":"{server_id}","path":"notes/hello.txt","content":"hello"}}"#),
    )
    .await;
    assert_eq!(written.0, StatusCode::OK, "{}", written.1);
    let read = call(
        &operations,
        "POST",
        "/v1/files/read",
        Some(&owner),
        &format!(r#"{{"server_id":"{server_id}","path":"notes/hello.txt"}}"#),
    )
    .await;
    assert_eq!(read.0, StatusCode::OK, "{}", read.1);
    assert_eq!(read.1["content"], "hello");
    let escaped = call(
        &operations,
        "POST",
        "/v1/files/write",
        Some(&owner),
        &format!(r#"{{"server_id":"{server_id}","path":"../outside","content":"no"}}"#),
    )
    .await;
    assert_eq!(escaped.0, StatusCode::BAD_REQUEST, "{}", escaped.1);

    let script = call(
        &operations,
        "POST",
        "/v1/scripts",
        Some(&owner),
        r#"{"name":"boot","body":"echo hi"}"#,
    )
    .await;
    assert_eq!(script.0, StatusCode::OK, "{}", script.1);
    assert_eq!(script.1["revision"], 1);
    let script_id = script.1["id"].as_str().unwrap();
    let deploy = call(
        &operations,
        "POST",
        "/v1/deployments",
        Some(&owner),
        &format!(r#"{{"server_id":"{server_id}","script_id":"{script_id}"}}"#),
    )
    .await;
    assert_eq!(deploy.0, StatusCode::OK, "{}", deploy.1);
    assert_eq!(deploy.1["executed"], false);

    let module = call(
        &operations,
        "POST",
        "/v1/modules",
        Some(&owner),
        r#"{"class":"UserLevel","name":"files","version":"0.1.0"}"#,
    )
    .await;
    assert_eq!(module.0, StatusCode::OK, "{}", module.1);
    let module_id = module.1["id"].as_str().unwrap();
    let admin_module = call(
        &operations,
        "POST",
        "/v1/modules",
        Some(&owner),
        r#"{"class":"Administrative","name":"root","version":"0.1.0"}"#,
    )
    .await;
    assert_eq!(admin_module.0, StatusCode::FORBIDDEN, "{}", admin_module.1);

    let monitor = call(
        &operations,
        "POST",
        "/v1/monitoring",
        Some(&owner),
        &format!(r#"{{"server_id":"{server_id}","metric":"load","value":1}}"#),
    )
    .await;
    assert_eq!(monitor.0, StatusCode::OK, "{}", monitor.1);

    let fleet = call(
        &operations,
        "POST",
        "/v1/fleet",
        Some(&owner),
        &format!(r#"{{"server_id":"{server_id}","kind":"diagnostic"}}"#),
    )
    .await;
    assert_eq!(fleet.0, StatusCode::OK, "{}", fleet.1);
    let job_id = fleet.1["id"].as_str().unwrap();
    let same = call(
        &operations,
        "POST",
        "/v1/fleet/approve",
        Some(&owner),
        &format!(r#"{{"job_id":"{job_id}","token":"{owner}"}}"#),
    )
    .await;
    assert_ne!(same.0, StatusCode::OK, "{}", same.1);
    let approved = call(
        &operations,
        "POST",
        "/v1/fleet/approve",
        Some(&owner),
        &format!(r#"{{"job_id":"{job_id}","token":"{second_token}"}}"#),
    )
    .await;
    assert_eq!(approved.0, StatusCode::OK, "{}", approved.1);
    assert_eq!(approved.1["state"], "approved");

    let mcp = call(
        &operations,
        "POST",
        "/v1/mcp",
        Some(&owner),
        r#"{"method":"list_servers"}"#,
    )
    .await;
    assert_eq!(mcp.0, StatusCode::OK, "{}", mcp.1);
    assert_eq!(mcp.1["result"]["servers"][0]["status"], "enrolled");
    let unknown = call(
        &operations,
        "POST",
        "/v1/mcp",
        Some(&owner),
        r#"{"method":"tools/call"}"#,
    )
    .await;
    assert_eq!(unknown.1["error"]["code"], -32601);

    let artifact = call(
        &operations,
        "POST",
        "/v1/artifacts",
        Some(&owner),
        &format!(
            r#"{{"name":"bundle","digest":"{}","size":4}}"#,
            "ab".repeat(32)
        ),
    )
    .await;
    assert_eq!(artifact.0, StatusCode::OK, "{}", artifact.1);

    let audit = call(&operations, "GET", "/v1/audit", Some(&owner), "").await;
    assert_eq!(audit.0, StatusCode::OK, "{}", audit.1);
    assert!(audit.1["audit"].as_array().unwrap().len() >= 3);

    let ranged = call(
        &operations,
        "POST",
        "/v1/monitoring/range",
        Some(&owner),
        r#"{"minimum":0,"maximum":4000000000,"limit":2}"#,
    )
    .await;
    assert_eq!(ranged.0, StatusCode::OK, "{}", ranged.1);
    assert!(!ranged.1["rows"].as_array().unwrap().is_empty());
    assert_eq!(ranged.1["filtered_after_index"], true);

    let public_hex = "ab".repeat(32);
    let rotated = call(
        &operations,
        "POST",
        "/v1/servers/key",
        Some(&owner),
        &format!(r#"{{"id":"{server_id}","public_key":"{public_hex}"}}"#),
    )
    .await;
    assert_eq!(rotated.0, StatusCode::OK, "{}", rotated.1);

    let revoked = call(
        &operations,
        "POST",
        "/v1/servers/revoke",
        Some(&owner),
        &format!(r#"{{"id":"{server_id}"}}"#),
    )
    .await;
    assert_eq!(revoked.0, StatusCode::OK, "{}", revoked.1);
    assert_eq!(revoked.1["revoked"], true);

    let pages = call(
        &platform,
        "POST",
        "/v1/pages",
        Some(&admin),
        r#"{"class":"servers","limit":2}"#,
    )
    .await;
    assert_eq!(pages.0, StatusCode::OK, "{}", pages.1);
    assert_eq!(pages.1["tenant_filter"], false);
    assert!(!pages.1["rows"].as_array().unwrap().is_empty());
    let denied_page = call(
        &operations,
        "POST",
        "/v1/pages",
        Some(&owner),
        r#"{"class":"servers","limit":2}"#,
    )
    .await;
    assert_eq!(denied_page.0, StatusCode::FORBIDDEN);

    let subscription = call(
        &platform,
        "POST",
        "/v1/subscriptions",
        Some(&admin),
        &format!(r#"{{"tenant_id":"{tenant_id}","plan":"lab","seats":2,"renews":20}}"#),
    )
    .await;
    assert_eq!(subscription.0, StatusCode::OK, "{}", subscription.1);

    let payload = b"control-bytes";
    let signature = sign_release(&key, "0.2.0", payload);
    let upgrade = call(
        &platform,
        "POST",
        "/v1/upgrades",
        Some(&admin),
        &format!(
            r#"{{"version":"0.2.0","payload_hex":"{}","signature_hex":"{}"}}"#,
            hex_of(payload),
            hex_of(&signature)
        ),
    )
    .await;
    assert_eq!(upgrade.0, StatusCode::OK, "{}", upgrade.1);
    assert_eq!(upgrade.1["applied"], false);
    assert_eq!(upgrade.1["backup"], true);
    let deployment = upgrade.1["id"].as_str().unwrap();
    let denied = call(
        &operations,
        "POST",
        "/v1/upgrades",
        Some(&owner),
        r#"{"version":"0.3.0","payload_hex":"00","signature_hex":"00"}"#,
    )
    .await;
    assert_eq!(denied.0, StatusCode::FORBIDDEN);
    let rolled = call(
        &platform,
        "POST",
        "/v1/upgrades/rollback",
        Some(&admin),
        &format!(r#"{{"id":"{deployment}"}}"#),
    )
    .await;
    assert_eq!(rolled.0, StatusCode::OK, "{}", rolled.1);
    assert_eq!(rolled.1["restored"], false);

    let removed = call(
        &operations,
        "POST",
        "/v1/modules/uninstall",
        Some(&owner),
        &format!(r#"{{"id":"{module_id}"}}"#),
    )
    .await;
    assert_eq!(removed.0, StatusCode::OK, "{}", removed.1);
    assert_eq!(removed.1["removed"], false);

    stop(&bin, &dir, &mut child);
    let _ = fs::remove_dir_all(&parent);
}

#[tokio::test]
async fn invoice_stays_unpaid_and_staged_file_restores() {
    let bin = ssdb_bin();
    let parent = std::env::temp_dir().join(format!("arcum-ssdb-bill-{}", std::process::id()));
    let _ = fs::remove_dir_all(&parent);
    fs::create_dir_all(&parent).unwrap();
    let dir = parent.join("db");
    let files = parent.join("files");
    fs::create_dir_all(&files).unwrap();
    fs::write(files.join("agent.bin"), b"old-bytes").unwrap();
    run(&bin, &["init", dir.to_str().unwrap()]);
    provision(&bin, &dir);
    let connection = dir.join("apps").join("arcum-terminal").join("connection");
    let socket = dir.join("apps").join("arcum-terminal").join("nsoe.sock");
    let mut child = serve(&bin, &dir);
    wait_for(&socket);
    let store = Directory::open(&connection).unwrap();
    let key = SigningKey::from_bytes(&[4u8; 32]);
    let public = key.verifying_key().to_bytes();
    let token = "platform-lab-token";
    let platform = router(AppState {
        store: Some(store.clone()),
        platform_token: Some(token.into()),
        files_root: Some(files.clone()),
        release_public: Some(public),
        ..AppState::bare(Panel::Platform)
    });
    let operations = router(AppState {
        store: Some(store.clone()),
        platform_token: Some(token.into()),
        files_root: Some(files.clone()),
        ..AppState::bare(Panel::Operations)
    });
    let login = call(
        &platform,
        "POST",
        "/v1/login",
        None,
        &format!(r#"{{"token":"{token}"}}"#),
    )
    .await;
    assert_eq!(login.0, StatusCode::OK, "{}", login.1);
    let admin = login.1["token"].as_str().unwrap().to_string();
    let created = call(
        &platform,
        "POST",
        "/v1/tenants",
        Some(&admin),
        r#"{"name":"alpha"}"#,
    )
    .await;
    assert_eq!(created.0, StatusCode::OK, "{}", created.1);
    let tenant_id = created.1["tenant_id"].as_str().unwrap();
    let owner = created.1["owner_token"].as_str().unwrap();
    let subscription = call(
        &platform,
        "POST",
        "/v1/subscriptions",
        Some(&admin),
        &format!(r#"{{"tenant_id":"{tenant_id}","plan":"lab","seats":1,"renews":30}}"#),
    )
    .await;
    assert_eq!(subscription.0, StatusCode::OK, "{}", subscription.1);
    let subscription_id = subscription.1["id"].as_str().unwrap();
    let invoice = call(
        &platform,
        "POST",
        "/v1/invoices",
        Some(&admin),
        &format!(
            r#"{{"tenant_id":"{tenant_id}","subscription":"{subscription_id}","amount":15,"due":40}}"#
        ),
    )
    .await;
    assert_eq!(invoice.0, StatusCode::OK, "{}", invoice.1);
    assert_eq!(invoice.1["status"], "open");
    assert_eq!(invoice.1["captured"], false);
    let invoice_id = invoice.1["id"].as_str().unwrap();
    let own = call(&operations, "GET", "/v1/user/invoices", Some(owner), "").await;
    assert_eq!(own.0, StatusCode::OK, "{}", own.1);
    assert_eq!(
        own.1,
        serde_json::json!({"truncated":false,"invoices":[{"invoice_id":invoice_id,"amount":"15","due":"40","status":"open"}]})
    );
    assert_eq!(
        call(&operations, "GET", "/v1/user/invoices", Some(&admin), "")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let denied = call(
        &operations,
        "POST",
        "/v1/invoices/capture",
        Some(owner),
        &format!(r#"{{"id":"{invoice_id}"}}"#),
    )
    .await;
    assert_eq!(denied.0, StatusCode::FORBIDDEN);
    let capture = call(
        &platform,
        "POST",
        "/v1/invoices/capture",
        Some(&admin),
        &format!(r#"{{"id":"{invoice_id}"}}"#),
    )
    .await;
    assert_eq!(capture.0, StatusCode::SERVICE_UNAVAILABLE, "{}", capture.1);
    assert_eq!(capture.1["captured"], false);
    assert_eq!(capture.1["error"], "provider");
    assert_eq!(capture.1["status"], "open");
    let stored = store
        .load(arcum_store::CLASS_INVOICE, invoice_id.parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(stored.body["status"], "open");
    let voided = call(
        &platform,
        "POST",
        "/v1/invoices/void",
        Some(&admin),
        &format!(r#"{{"id":"{invoice_id}"}}"#),
    )
    .await;
    assert_eq!(voided.0, StatusCode::OK, "{}", voided.1);
    assert_eq!(voided.1["status"], "void");
    assert_eq!(voided.1["captured"], false);
    let payload = b"new-bytes";
    let signature = sign_release(&key, "0.2.0", payload);
    let staged = call(
        &platform,
        "POST",
        "/v1/stages",
        Some(&admin),
        &format!(
            r#"{{"path":"agent.bin","version":"0.2.0","payload_hex":"{}","signature_hex":"{}"}}"#,
            hex_of(payload),
            hex_of(&signature)
        ),
    )
    .await;
    assert_eq!(staged.0, StatusCode::OK, "{}", staged.1);
    assert_eq!(staged.1["process_replaced"], false);
    assert_eq!(staged.1["written"], true);
    assert_eq!(fs::read(files.join("agent.bin")).unwrap(), b"new-bytes");
    let blocked = call(
        &operations,
        "POST",
        "/v1/stages",
        Some(owner),
        r#"{"path":"agent.bin","version":"0.3.0","payload_hex":"00","signature_hex":"00"}"#,
    )
    .await;
    assert_eq!(blocked.0, StatusCode::FORBIDDEN);
    let restored = call(
        &platform,
        "POST",
        "/v1/stages/restore",
        Some(&admin),
        r#"{"path":"agent.bin"}"#,
    )
    .await;
    assert_eq!(restored.0, StatusCode::OK, "{}", restored.1);
    assert_eq!(restored.1["restored"], true);
    assert_eq!(restored.1["process_replaced"], false);
    assert_eq!(fs::read(files.join("agent.bin")).unwrap(), b"old-bytes");

    stop(&bin, &dir, &mut child);
    let _ = fs::remove_dir_all(&parent);
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if bearer.is_some() || method != "GET" {
        request = request.header("content-type", "application/json");
    }
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn provision(bin: &Path, dir: &Path) {
    let mut enroll = vec![
        "enroll".to_string(),
        dir.display().to_string(),
        "arcum-terminal".into(),
        "private".into(),
    ];
    for (key, value) in ENROLL_POLICY {
        enroll.push(format!("{key}={value}"));
    }
    run_owned(bin, &enroll);
    for table in TABLES {
        create_table(bin, dir, table);
    }
}

fn create_table(bin: &Path, dir: &Path, table: &NativeTable) {
    let mut args = vec![
        "table".to_string(),
        dir.display().to_string(),
        "arcum-terminal".into(),
        "create".into(),
        table.name.into(),
    ];
    args.extend(table.columns.iter().map(|spec| (*spec).to_string()));
    run_owned(bin, &args);
}

fn run_owned(bin: &Path, args: &[String]) {
    let status = Command::new(bin).args(args).status().expect("ssdb");
    assert!(status.success(), "ssdb {} failed", args.join(" "));
}

fn ssdb_bin() -> PathBuf {
    if let Some(path) = std::env::var_os("ARCUM_SSDB_BIN") {
        return PathBuf::from(path);
    }
    PathBuf::from("/tmp/ssdb-target/debug/ssdb")
}

fn run(bin: &Path, args: &[&str]) {
    let status = Command::new(bin).args(args).status().expect("ssdb");
    assert!(status.success(), "ssdb {} failed", args.join(" "));
}

fn serve(bin: &Path, dir: &Path) -> Child {
    Command::new(bin)
        .arg("serve")
        .arg(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("serve")
}

fn stop(bin: &Path, dir: &Path, child: &mut Child) {
    let _ = Command::new(bin).arg("stop").arg(dir).status();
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

fn wait_for(socket: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if socket.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("socket did not appear: {}", socket.display());
}

#[tokio::test]
async fn native_enrollment_route_redeems_signed_tokens_and_fences_rotation() {
    use arcum_domain::enrollment::{InstallClaim, InstallReceipt};
    use arcum_store::{
        mapper::RackRoute,
        route_registry::RouteRegistry,
        ship_authority::{
            enrollment::ShipEnrollmentStore, ShipAuthorityReader, MEMBERSHIP_COLUMNS,
            MEMBERSHIP_TABLE,
        },
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use uuid::Uuid;

    struct LabEngine {
        bin: PathBuf,
        db: PathBuf,
        child: Child,
    }
    impl Drop for LabEngine {
        fn drop(&mut self) {
            stop(&self.bin, &self.db, &mut self.child);
        }
    }

    let bin = ssdb_bin();
    let schema = PathBuf::from(std::env::var_os("ARCUM_SCHEMA_BIN").expect("ARCUM_SCHEMA_BIN"));
    let lab = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("ARCUM_MAP_LAB"));
    let root = lab.join(format!(
        "http-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    fs::create_dir(&root).unwrap();
    let db = root.join("db");
    let db_arg = db.to_str().unwrap();
    run(&bin, &["init", db_arg]);
    let mut enroll = vec![
        "enroll".into(),
        db_arg.into(),
        "ship".into(),
        "private".into(),
    ];
    enroll.extend(
        ENROLL_POLICY
            .iter()
            .map(|(key, value)| format!("{key}={value}")),
    );
    run_owned(&bin, &enroll);
    let mut table = vec!["table", db_arg, "ship", "create", MEMBERSHIP_TABLE];
    table.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &table);
    let _engine = LabEngine {
        child: serve(&bin, &db),
        bin,
        db: db.clone(),
    };
    let app = db.join("apps/ship");
    wait_for(&app.join("nsoe.sock"));
    let connection = app.join("connection");
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let ship = Uuid::new_v4();
    let master = Uuid::new_v4();
    let initialized = Command::new(schema)
        .args(["native-ship-init", "--fresh-exclusive"])
        .arg(&connection)
        .args([
            ship.to_string(),
            master.to_string(),
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
            (now() + 1800).to_string(),
        ])
        .output()
        .expect("run schema initialization");
    assert!(
        initialized.status.success(),
        "native Ship initialization failed"
    );
    let route: RackRoute = serde_json::from_slice(&initialized.stdout).unwrap();
    let routes = RouteRegistry::validate(vec![route]).unwrap();
    let reader = ShipAuthorityReader::open(&routes, route.scope, &connection).unwrap();
    let ctx = reader
        .memberships(route.scope)
        .unwrap()
        .select(master)
        .unwrap();
    let store = ShipEnrollmentStore::open(&routes, route.scope, &connection).unwrap();
    let app = arcum_control::native_enrollment::router(store.clone());

    let signed_claim = |token, target| {
        let key = arcum_domain::generate_connector_key();
        let mut claim = InstallClaim {
            token,
            name: "native-enrollment-http-fixture".into(),
            existing_resource: target,
            request: Uuid::new_v4(),
            generation_id: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            public_key: key.verifying_key().to_bytes(),
            signature: Vec::new(),
        };
        claim.signature =
            arcum_domain::sign_connector(&key, &claim.signing_bytes().unwrap()).to_vec();
        claim
    };
    async fn redeem(app: &axum::Router, claim: &InstallClaim) -> (StatusCode, Value) {
        let json = serde_json::to_string(claim).unwrap();
        call(app, "POST", "/v4/enrollment/claim", None, &json).await
    }

    let issued = now();
    let token = store
        .issue_install(&ctx, None, true, true, issued + 900, issued)
        .unwrap();
    let original = signed_claim(token.clone(), None);
    let mut forged = original.clone();
    forged.signature[0] ^= 1;
    assert_eq!(redeem(&app, &forged).await.0, StatusCode::FORBIDDEN);
    let (status, receipt) = redeem(&app, &original).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!receipt.to_string().contains(&token));
    let first: InstallReceipt = serde_json::from_value(receipt.clone()).unwrap();
    assert_eq!(first.ship, ship);
    assert_eq!(first.receipt.generation, 1);
    assert!(!first.receipt.ceiling.read_only);
    assert_eq!(redeem(&app, &original).await, (StatusCode::OK, receipt));
    assert_eq!(
        redeem(&app, &signed_claim(token, None)).await.0,
        StatusCode::CONFLICT
    );

    let before_rotation = now();
    let replacement = store
        .issue_install(
            &ctx,
            Some(first.resource),
            true,
            false,
            before_rotation + 900,
            before_rotation,
        )
        .unwrap();
    let (status, receipt) = redeem(&app, &signed_claim(replacement, Some(first.resource))).await;
    assert_eq!(status, StatusCode::OK);
    let second: InstallReceipt = serde_json::from_value(receipt).unwrap();
    assert_eq!(second.resource, first.resource);
    assert_eq!(second.receipt.generation, 2);
    assert!(second.receipt.ceiling.read_only);
    assert_eq!(redeem(&app, &original).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn upgrade_journal_retains_separate_private_backups() {
    use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt};
    struct Lab {
        bin: PathBuf,
        parent: PathBuf,
        child: Child,
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            stop(&self.bin, &self.parent.join("db"), &mut self.child);
            let _ = fs::remove_dir_all(&self.parent);
        }
    }
    let bin = ssdb_bin();
    let parent = std::env::temp_dir().join(format!("ub-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let dir = parent.join("db");
    let files = parent.join("files");
    fs::create_dir(&files).unwrap();
    run(&bin, &["init", dir.to_str().unwrap()]);
    provision(&bin, &dir);
    let child = serve(&bin, &dir);
    let _lab = Lab {
        bin,
        parent: parent.clone(),
        child,
    };
    let app = dir.join("apps/arcum-terminal");
    wait_for(&app.join("nsoe.sock"));
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let platform = router(AppState {
        store: Some(Directory::open(&app.join("connection")).unwrap()),
        platform_token: Some("platform-lab-token".into()),
        files_root: Some(files.clone()),
        release_public: Some(key.verifying_key().to_bytes()),
        ..AppState::bare(Panel::Platform)
    });
    let login = call(
        &platform,
        "POST",
        "/v1/login",
        None,
        r#"{"token":"platform-lab-token"}"#,
    )
    .await;
    assert_eq!(login.0, StatusCode::OK);
    let admin = login.1["token"].as_str().unwrap();
    let body = serde_json::json!({
        "version": "0.2.0", "payload_hex": hex_of(b"release"),
        "signature_hex": hex_of(&sign_release(&key, "0.2.0", b"release"))
    })
    .to_string();
    let mut snapshots = Vec::new();
    for contents in ["first", "second"] {
        fs::write(files.join("agent"), contents).unwrap();
        let (status, reply) = call(&platform, "POST", "/v1/upgrades", Some(admin), &body).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["applied"], false);
        assert_eq!(reply["backup"], true);
        let id = reply["id"].as_str().unwrap();
        let backup = parent.join(format!("arcum-upgrade-{id}"));
        assert_eq!(fs::metadata(&backup).unwrap().mode() & 0o777, 0o700);
        snapshots.push(backup);
    }
    assert_ne!(snapshots[0], snapshots[1]);
    symlink("agent", files.join("alias")).unwrap();
    let (status, _) = call(&platform, "POST", "/v1/upgrades", Some(admin), &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fs::read(snapshots[0].join("agent")).unwrap(), b"first");
    assert_eq!(fs::read(snapshots[1].join("agent")).unwrap(), b"second");
    assert_eq!(
        fs::read_dir(&parent)
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("arcum-upgrade-"))
            .count(),
        2
    );
}

/// Real native RACK check for Administration read-set revocation, run only
/// in a separately authorized disposable live-test lab.
#[test]
fn native_admin_read_snapshot_refuses_changed_fence() {
    use arcum_domain::administration::{Action, Grant, Module};
    use arcum_store::{
        commercial::{administration::AdminAuthority, COLUMNS, TABLE},
        mapper::{Purpose, RackRoute},
        route_registry::RouteRegistry,
        StoreError,
    };
    use ed25519_dalek::Signer;
    use uuid::Uuid;

    struct LabEngine {
        bin: PathBuf,
        db: PathBuf,
        child: Child,
    }
    impl Drop for LabEngine {
        fn drop(&mut self) {
            stop(&self.bin, &self.db, &mut self.child);
        }
    }
    let bin = ssdb_bin();
    let lab = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("ARCUM_MAP_LAB"));
    let root = lab.join(format!(
        "adm-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    fs::create_dir(&root).unwrap();
    let db = root.join("db");
    let db_arg = db.to_str().unwrap();
    run(&bin, &["init", db_arg]);
    let mut enroll = vec![
        "enroll".into(),
        db_arg.into(),
        "platform".into(),
        "private".into(),
    ];
    enroll.extend(
        ENROLL_POLICY
            .iter()
            .map(|(key, value)| format!("{key}={value}")),
    );
    run_owned(&bin, &enroll);
    let mut table = vec!["table", db_arg, "platform", "create", TABLE];
    table.extend(COLUMNS);
    run(&bin, &table);
    let _engine = LabEngine {
        child: serve(&bin, &db),
        bin,
        db: db.clone(),
    };
    let app = db.join("apps/platform");
    let connection = app.join("connection");
    wait_for(&app.join("nsoe.sock"));
    let platform = Uuid::new_v4();
    let schema = PathBuf::from(std::env::var_os("ARCUM_SCHEMA_BIN").expect("ARCUM_SCHEMA_BIN"));
    let initialized = Command::new(schema)
        .args(["native-admin-init", "--fresh-exclusive"])
        .arg(&connection)
        .arg(platform.to_string())
        .arg("platform")
        .output()
        .expect("initialize synthetic platform RACK");
    assert!(
        initialized.status.success(),
        "native admin initialization refused"
    );
    let route: RackRoute = serde_json::from_slice(&initialized.stdout).unwrap();
    let scope = route.scope;
    assert_eq!(scope.tenant, platform);
    assert_eq!(scope.purpose, Purpose::Platform);
    let registry = RouteRegistry::validate_admin_lab(vec![route]).unwrap();
    // Disposable fixture signing key only; never use a real operator key.
    let key = SigningKey::from_bytes(&[11u8; 32]);
    let auth = AdminAuthority::open(
        &registry,
        scope,
        &connection,
        key.verifying_key().to_bytes(),
    )
    .unwrap();
    let operator = Uuid::new_v4();
    let first = Grant {
        id: Uuid::new_v4(),
        operator,
        platform: scope.tenant,
        module: Module::Audit,
        action: Action::Read,
        subject: Uuid::new_v4(),
        object: Uuid::new_v4(),
        revision: 1,
        policy_revision: 1,
        expires: 100,
        active: true,
    };
    let second = Grant {
        id: Uuid::new_v4(),
        ..first.clone()
    };
    let write = Grant {
        id: Uuid::new_v4(),
        action: Action::Review,
        ..first.clone()
    };
    for g in [&first, &second, &write] {
        auth.install_grant(g.clone(), key.sign(&g.signing_bytes()).to_bytes(), 10)
            .unwrap();
    }
    let ids = [first.id, write.id, second.id];
    assert_eq!(
        auth.read_grant_snapshot(operator, &ids, 10, false)
            .unwrap()
            .finish(10)
            .unwrap(),
        vec![first.clone(), second.clone()]
    );
    let pending = auth.read_grant_snapshot(operator, &ids, 10, false).unwrap();
    let revoked = Grant {
        active: false,
        revision: 2,
        ..first.clone()
    };
    auth.install_grant(
        revoked.clone(),
        key.sign(&revoked.signing_bytes()).to_bytes(),
        11,
    )
    .unwrap();
    assert!(matches!(pending.finish(11), Err(StoreError::Conflict)));
    assert!(matches!(
        auth.authorize(operator, first.id, 11),
        Err(StoreError::Denied)
    ));
    assert_eq!(
        auth.read_grant_snapshot(operator, &ids, 11, false)
            .unwrap()
            .finish(11)
            .unwrap(),
        vec![second.clone()]
    );
    assert_eq!(
        auth.read_grant_snapshot(operator, &ids, 11, true)
            .unwrap()
            .finish(11)
            .unwrap(),
        vec![second]
    );
    assert!(auth
        .read_grant_snapshot(operator, &ids, 11, false)
        .unwrap()
        .finish(100)
        .unwrap()
        .is_empty());
    println!("PASS native Administration single-fence read set, signed mid-set revocation conflict, fresh surviving read only, end-time expiry");
}

/// Disposable native Platform + Audit RACK fixture; no real operator keys,
/// no ingestion worker and no production data. Run only in the qualified lab.
#[test]
fn native_admin_audit_source_pair() {
    use arcum_domain::administration::{Action, Grant, Module};
    use arcum_store::{
        commercial::{
            administration::{AdminAuthority, AuditRecord, AuditStore},
            COLUMNS, TABLE,
        },
        mapper::{Purpose, RackRoute},
        route_registry::RouteRegistry,
        StoreError,
    };
    use ed25519_dalek::Signer;
    use uuid::Uuid;

    struct LabEngine {
        bin: PathBuf,
        db: PathBuf,
        child: Child,
    }
    impl Drop for LabEngine {
        fn drop(&mut self) {
            stop(&self.bin, &self.db, &mut self.child);
        }
    }
    let bin = ssdb_bin();
    let lab = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("ARCUM_MAP_LAB"));
    let root = lab.join(format!(
        "aud-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    fs::create_dir(&root).unwrap();
    let db = root.join("db");
    let db_arg = db.to_str().unwrap();
    run(&bin, &["init", db_arg]);
    for name in ["platform", "audit"] {
        let mut enroll = vec![
            "enroll".into(),
            db_arg.into(),
            name.into(),
            "private".into(),
        ];
        enroll.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
        run_owned(&bin, &enroll);
        let mut table = vec!["table", db_arg, name, "create", TABLE];
        table.extend(COLUMNS);
        run(&bin, &table);
    }
    let _engine = LabEngine {
        child: serve(&bin, &db),
        bin,
        db: db.clone(),
    };
    let platform = Uuid::new_v4();
    let schema = PathBuf::from(std::env::var_os("ARCUM_SCHEMA_BIN").expect("ARCUM_SCHEMA_BIN"));
    let initialize = |name: &str| {
        let app = db.join("apps").join(name);
        let connection = app.join("connection");
        wait_for(&app.join("nsoe.sock"));
        let output = Command::new(&schema)
            .args(["native-admin-init", "--fresh-exclusive"])
            .arg(&connection)
            .arg(platform.to_string())
            .arg(name)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "native synthetic initialization refused"
        );
        let route: RackRoute = serde_json::from_slice(&output.stdout).unwrap();
        (route, connection)
    };
    let (platform_route, platform_conn) = initialize("platform");
    let (audit_route, audit_conn) = initialize("audit");
    assert_eq!(platform_route.scope.purpose, Purpose::Platform);
    assert_eq!(audit_route.scope.purpose, Purpose::Audit);
    let platform_scope = platform_route.scope;
    let audit_scope = audit_route.scope;
    let registry = RouteRegistry::validate_admin_lab(vec![platform_route, audit_route]).unwrap();
    let key = SigningKey::from_bytes(&[12u8; 32]); // synthetic fixture only
    let auth = AdminAuthority::open(
        &registry,
        platform_scope,
        &platform_conn,
        key.verifying_key().to_bytes(),
    )
    .unwrap();
    let audit = AuditStore::open(&registry, audit_scope, &audit_conn).unwrap();
    let operator = Uuid::new_v4();
    let record = AuditRecord {
        id: Uuid::new_v4(),
        subject: Uuid::new_v4(),
        source_event: Uuid::new_v4(),
        module: Module::Verification,
        actor: Uuid::new_v4(),
        committed_at: 9,
        digest: [7; 32],
    };
    let grant = |action, object| {
        let g = Grant {
            id: Uuid::new_v4(),
            operator,
            platform,
            module: Module::Audit,
            action,
            subject: record.subject,
            object,
            revision: 1,
            policy_revision: platform_scope.policy_revision,
            expires: 100,
            active: true,
        };
        auth.install_grant(g.clone(), key.sign(&g.signing_bytes()).to_bytes(), 10)
            .unwrap();
        auth.authorize(operator, g.id, 10).unwrap()
    };
    let write = grant(Action::Record, record.id);
    let read = grant(Action::Read, record.id);
    audit
        .append(&auth, &write, record.clone(), true, 10)
        .unwrap();
    audit
        .append(&auth, &write, record.clone(), true, 10)
        .unwrap();
    assert_eq!(audit.read(&auth, &read, 10).unwrap(), record);

    // The same source event cannot become a second independent projection.
    // Both requests have their own exact synthetic grant; native atomic
    // insertion must leave the first pair intact and no partial alias.
    let duplicate = AuditRecord {
        id: Uuid::new_v4(),
        ..record.clone()
    };
    let duplicate_write = grant(Action::Record, duplicate.id);
    let duplicate_read = grant(Action::Read, duplicate.id);
    assert!(audit
        .append(&auth, &duplicate_write, duplicate, true, 10)
        .is_err());
    assert!(matches!(
        audit.read(&auth, &duplicate_read, 10),
        Err(StoreError::Missing)
    ));
    assert_eq!(audit.read(&auth, &read, 10).unwrap(), record);
    println!("PASS native Audit exact source pair, idempotent acknowledgement and duplicate source refusal");
}

/// Disposable two-RACK fixture for exact existing signal review provenance.
/// No real account, operator, allocation, or sanction is introduced.
#[test]
fn native_admin_signal_history() {
    use arcum_domain::administration::{Action, Grant, Module};
    use arcum_domain::finance::ReviewState;
    use arcum_store::{
        commercial::{
            administration::{AdminAuthority, Cases, Signal, SignalDecision},
            COLUMNS, TABLE,
        },
        mapper::{Purpose, RackRoute},
        route_registry::RouteRegistry,
    };
    use ed25519_dalek::Signer;
    use uuid::Uuid;

    struct LabEngine {
        bin: PathBuf,
        db: PathBuf,
        child: Child,
    }
    impl Drop for LabEngine {
        fn drop(&mut self) {
            stop(&self.bin, &self.db, &mut self.child);
        }
    }
    let bin = ssdb_bin();
    let lab = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("ARCUM_MAP_LAB"));
    let root = lab.join(format!(
        "sig-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    fs::create_dir(&root).unwrap();
    let db = root.join("db");
    let db_arg = db.to_str().unwrap();
    run(&bin, &["init", db_arg]);
    for name in ["platform", "cases"] {
        let mut enroll = vec![
            "enroll".into(),
            db_arg.into(),
            name.into(),
            "private".into(),
        ];
        enroll.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
        run_owned(&bin, &enroll);
        let mut table = vec!["table", db_arg, name, "create", TABLE];
        table.extend(COLUMNS);
        run(&bin, &table);
    }
    let _engine = LabEngine {
        child: serve(&bin, &db),
        bin,
        db: db.clone(),
    };
    let platform = Uuid::new_v4();
    let schema = PathBuf::from(std::env::var_os("ARCUM_SCHEMA_BIN").expect("ARCUM_SCHEMA_BIN"));
    let initialize = |name: &str| {
        let app = db.join("apps").join(name);
        let connection = app.join("connection");
        wait_for(&app.join("nsoe.sock"));
        let output = Command::new(&schema)
            .args(["native-admin-init", "--fresh-exclusive"])
            .arg(&connection)
            .arg(platform.to_string())
            .arg(name)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "native synthetic initialization refused"
        );
        let route: RackRoute = serde_json::from_slice(&output.stdout).unwrap();
        (route, connection)
    };
    let (platform_route, platform_conn) = initialize("platform");
    let (case_route, case_conn) = initialize("cases");
    assert_eq!(platform_route.scope.purpose, Purpose::Platform);
    assert_eq!(case_route.scope.purpose, Purpose::PlatformCases);
    let platform_scope = platform_route.scope;
    let case_scope = case_route.scope;
    let registry = RouteRegistry::validate_admin_lab(vec![platform_route, case_route]).unwrap();
    let key = SigningKey::from_bytes(&[12u8; 32]); // synthetic fixture only
    let auth = AdminAuthority::open(
        &registry,
        platform_scope,
        &platform_conn,
        key.verifying_key().to_bytes(),
    )
    .unwrap();
    let cases = Cases::open(&registry, case_scope, &case_conn).unwrap();
    let observer = Uuid::new_v4();
    let subject = Uuid::new_v4();
    let signal = Signal {
        id: Uuid::new_v4(),
        observer,
        subject,
        allocation: Uuid::new_v4(),
        rule_version: 1,
        observed_at: 9,
        evidence: [7; 32],
    };
    let grant = |operator, action| {
        let g = Grant {
            id: Uuid::new_v4(),
            operator,
            platform,
            module: Module::AntiCheat,
            action,
            subject,
            object: signal.id,
            revision: 1,
            policy_revision: platform_scope.policy_revision,
            expires: 100,
            active: true,
        };
        auth.install_grant(g.clone(), key.sign(&g.signing_bytes()).to_bytes(), 10)
            .unwrap();
        auth.authorize(operator, g.id, 10).unwrap()
    };
    let write = grant(observer, Action::Record);
    let read = grant(Uuid::new_v4(), Action::Read);
    let reviewer = grant(Uuid::new_v4(), Action::Review);
    let second_reviewer = grant(Uuid::new_v4(), Action::Review);
    cases
        .record_signal(&auth, &write, signal.clone(), 10)
        .unwrap();
    assert!(cases
        .read_signal(&auth, &read, 10)
        .unwrap()
        .review
        .is_none());
    let decision = Uuid::new_v4();
    let reviewed = cases
        .review_signal(&auth, &reviewer, decision, None, true, [8; 32], true, 10)
        .unwrap();
    assert_eq!(reviewed.state, ReviewState::Upheld);
    assert_eq!(
        cases.read_signal(&auth, &read, 10).unwrap().review,
        Some(reviewed.clone())
    );
    let appealed = cases
        .appeal_signal(signal.id, subject, 1, [9; 32], Uuid::new_v4())
        .unwrap();
    assert_eq!(
        appealed,
        SignalDecision {
            state: ReviewState::Appealed,
            evidence: [9; 32],
            revision: 2,
            ..reviewed
        }
    );
    assert_eq!(
        cases.read_signal(&auth, &read, 10).unwrap().review,
        Some(appealed)
    );
    assert!(cases
        .review_signal(
            &auth,
            &reviewer,
            Uuid::new_v4(),
            Some(2),
            false,
            [10; 32],
            true,
            10
        )
        .is_err());
    let final_decision = cases
        .review_signal(
            &auth,
            &second_reviewer,
            Uuid::new_v4(),
            Some(2),
            false,
            [10; 32],
            true,
            10,
        )
        .unwrap();
    assert_eq!(final_decision.revision, 3);
    assert_eq!(final_decision.state, ReviewState::Dismissed);
    assert_eq!(
        cases.read_signal(&auth, &read, 10).unwrap().review,
        Some(final_decision)
    );
    println!("PASS native Signal reviewed decision, appeal predecessor, and independent re-review");
}
