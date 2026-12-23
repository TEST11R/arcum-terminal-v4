//! Drives a real `ssdb` process. Not part of `cargo test --workspace`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arcum_store::{
    ensure_invoice_schema, Directory, InvoiceSchemaStatus, NativeTable, Record, StoreError,
    CLASS_ARTIFACT, CLASS_AUDIT, CLASS_DEPLOYMENT, CLASS_ENROLLMENT, CLASS_INVOICE, CLASS_JOB,
    CLASS_MODULE, CLASS_MONITOR, CLASS_PRINCIPAL, CLASS_SCRIPT, CLASS_SERVER, CLASS_SESSION,
    CLASS_SUBSCRIPTION, CLASS_TENANT, ENROLL_POLICY, TABLES,
};
use libssdb::client::{ScalarRef, Session};
use serde_json::{json, Value};
use uuid::Uuid;

#[test]
fn native_tables_migrate_restart_backup_and_reconnect() {
    let bin = ssdb_bin();
    let parent = std::env::temp_dir().join(format!("arcum-ssdb-live-{}", std::process::id()));
    let _ = fs::remove_dir_all(&parent);
    fs::create_dir_all(&parent).unwrap();
    let dir = parent.join("db");
    let mut guard = Guard {
        bin: bin.clone(),
        dir: dir.clone(),
        child: None,
    };
    run(&bin, &["init", dir.to_str().unwrap()]);
    let mut enroll = vec![
        "enroll".to_string(),
        dir.display().to_string(),
        "arcum-terminal".into(),
        "private".into(),
    ];
    for (key, value) in ENROLL_POLICY {
        enroll.push(format!("{key}={value}"));
    }
    run_owned(&bin, &enroll);
    let pinned = fail(
        &bin,
        &[
            "policy",
            dir.to_str().unwrap(),
            "arcum-terminal",
            "wake_maximum=9",
        ],
    );
    assert!(
        pinned.contains("pinned"),
        "wake policy must stay pinned: {pinned}"
    );
    // Simulate an existing Terminal deployment from before invoices.
    for table in TABLES.iter().filter(|table| table.class != CLASS_INVOICE) {
        create_table(&bin, &dir, table);
    }
    let grid = fail(&bin, &["grid", dir.to_str().unwrap(), "enable"]);
    assert!(
        grid.contains("not activated") || grid.contains("placement"),
        "grid enable: {grid}"
    );

    let connection = dir.join("apps").join("arcum-terminal").join("connection");
    let socket = dir.join("apps").join("arcum-terminal").join("nsoe.sock");
    let before = fs::read(&connection).unwrap();
    guard.child = Some(serve(&bin, &dir));
    wait_for(&socket);
    assert!(matches!(
        ensure_invoice_schema(&bin, &dir),
        Err(StoreError::Conflict)
    ));
    assert_eq!(fs::read(&connection).unwrap(), before);
    guard.stop();

    let executable = bin.canonicalize().unwrap();
    let create = Command::new(env!("CARGO_BIN_EXE_arcum-schema"))
        .arg("invoices")
        .arg(&executable)
        .arg(&dir)
        .output()
        .unwrap();
    assert!(create.status.success(), "{:?}", create.stderr);
    assert_eq!(create.stdout, b"invoice table created\n");
    let after = fs::read(&connection).unwrap();
    assert_ne!(after, before);
    // Successful repeat cannot be running the DDL: this path does not exist.
    assert_eq!(
        ensure_invoice_schema(parent.join("no-such-ssdb"), &dir).unwrap(),
        InvoiceSchemaStatus::AlreadyPresent
    );
    assert_eq!(fs::read(&connection).unwrap(), after);
    guard.child = Some(serve(&bin, &dir));
    wait_for(&socket);

    let legacy_tenant = Uuid::new_v4();
    let legacy_server = Uuid::new_v4();
    let book = json!({
        "rows": [
            {"c": CLASS_TENANT, "i": legacy_tenant, "t": Value::Null, "b": {"name": "legacy"}, "x": false},
            {"c": CLASS_SERVER, "i": legacy_server, "t": legacy_tenant, "b": {"name": "edge", "capabilities": ["terminal.open"], "revoked": false}, "x": false},
            {"c": 99, "i": Uuid::new_v4(), "t": Value::Null, "b": {}, "x": false},
            {"c": CLASS_TENANT, "i": Uuid::new_v4(), "t": Value::Null, "b": {"name": "dead"}, "x": true}
        ]
    });
    let text = book.to_string();
    let session = Session::open(&connection).unwrap();
    session
        .insert([9; 16], 1, &[ScalarRef::Text(&text), ScalarRef::Integer(1)])
        .expect("legacy book");
    drop(session);

    let read_only = Directory::open_read_only(&connection).expect("validate without migration");
    assert!(read_only
        .get(CLASS_TENANT, legacy_tenant, None)
        .unwrap()
        .is_none());
    drop(read_only);
    let store = Directory::open(&connection).expect("migrate on open");
    let again = Directory::open(&connection).expect("second open is idempotent");
    assert_eq!(
        again
            .get(CLASS_TENANT, legacy_tenant, None)
            .unwrap()
            .unwrap()
            .body["name"],
        "legacy"
    );
    assert!(again
        .list(Uuid::nil(), CLASS_TENANT)
        .unwrap()
        .iter()
        .any(|row| row.id == legacy_tenant));
    assert_eq!(
        store
            .get(CLASS_SERVER, legacy_server, Some(legacy_tenant))
            .unwrap()
            .unwrap()
            .body["name"],
        "edge"
    );
    assert!(store
        .get(CLASS_SERVER, legacy_server, Some(Uuid::new_v4()))
        .unwrap()
        .is_none());
    store
        .put(&Record::new(
            CLASS_SERVER,
            legacy_server,
            Some(legacy_tenant),
            json!({"name": "edge-2", "capabilities": ["terminal.open"], "revoked": false}),
        ))
        .unwrap();
    assert_eq!(
        store
            .get(CLASS_SERVER, legacy_server, Some(legacy_tenant))
            .unwrap()
            .unwrap()
            .body["name"],
        "edge-2"
    );
    let moved = store.put(&Record::new(
        CLASS_SERVER,
        legacy_server,
        Some(Uuid::new_v4()),
        json!({"name": "stolen"}),
    ));
    assert!(matches!(moved, Err(StoreError::Denied)));

    let gamma = Uuid::new_v4();
    store
        .put(&Record::new(
            CLASS_TENANT,
            gamma,
            None,
            json!({"name": "gamma"}),
        ))
        .unwrap();
    for name in ["a", "b", "c"] {
        store
            .put(&Record::new(
                CLASS_SERVER,
                Uuid::new_v4(),
                Some(gamma),
                json!({"name": name, "revoked": false}),
            ))
            .unwrap();
    }
    assert!(matches!(
        store.list_capped(gamma, CLASS_SERVER, 2).unwrap_err(),
        StoreError::Limit
    ));
    assert_eq!(store.list(gamma, CLASS_SERVER).unwrap().len(), 3);
    assert!(store.list(Uuid::new_v4(), CLASS_SERVER).unwrap().is_empty());

    let left = Uuid::new_v4();
    let right = Uuid::new_v4();
    let concurrent = gamma;
    std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            store.put(&Record::new(
                CLASS_SERVER,
                left,
                Some(concurrent),
                json!({"name": "left", "revoked": false}),
            ))
        });
        let two = scope.spawn(|| {
            store.put(&Record::new(
                CLASS_SERVER,
                right,
                Some(concurrent),
                json!({"name": "right", "revoked": false}),
            ))
        });
        one.join().unwrap().unwrap();
        two.join().unwrap().unwrap();
    });
    assert!(store
        .get(CLASS_SERVER, left, Some(gamma))
        .unwrap()
        .is_some());
    assert!(store
        .get(CLASS_SERVER, right, Some(gamma))
        .unwrap()
        .is_some());

    let samples = [
        (
            CLASS_PRINCIPAL,
            json!({"role": "TenantOwner", "name": "owner", "hash": "ab"}),
        ),
        (
            CLASS_SESSION,
            json!({"principal": Uuid::new_v4(), "role": "TenantOwner", "hash": "cd", "expires": 1_700_000_000u64}),
        ),
        (
            CLASS_ENROLLMENT,
            json!({"hash": "ee", "expires": 1_700_000_000u64, "spent": false, "capabilities": ["terminal.open"]}),
        ),
        (
            CLASS_MONITOR,
            json!({"server": legacy_server, "metric": "cpu", "value": 3, "at": 10}),
        ),
        (
            CLASS_JOB,
            json!({"server": legacy_server, "kind": "terminal", "state": "open", "actor": "owner", "attempt": 1, "opened": 10, "seen": 11}),
        ),
        (
            CLASS_SCRIPT,
            json!({"name": "boot", "revision": 1, "digest": "aa", "body": "echo"}),
        ),
        (
            CLASS_DEPLOYMENT,
            json!({"script": Uuid::new_v4(), "revision": 1, "state": "queued", "detail": "ok"}),
        ),
        (
            CLASS_MODULE,
            json!({"class": "UserLevel", "name": "files", "version": "0.1.0", "enabled": true}),
        ),
        (
            CLASS_ARTIFACT,
            json!({"name": "control", "digest": "ff", "size": 12}),
        ),
        (
            CLASS_SUBSCRIPTION,
            json!({"plan": "lab", "seats": 2, "renews": 20}),
        ),
        (
            CLASS_AUDIT,
            json!({"actor": "owner", "action": "create", "target": "server", "at": 30}),
        ),
    ];
    let invoice_id = Uuid::new_v4();
    let invoice = Record::new(
        CLASS_INVOICE,
        invoice_id,
        Some(gamma),
        json!({
            "subscription": Uuid::new_v4(),
            "amount": 2500,
            "status": "open",
            "due": 1_700_000_000u64,
        }),
    );
    store.put(&invoice).unwrap();
    let reopened_invoice = again
        .get(CLASS_INVOICE, invoice_id, Some(gamma))
        .unwrap()
        .unwrap();
    assert_eq!(reopened_invoice.body, invoice.body);
    assert!(again
        .get(CLASS_INVOICE, invoice_id, Some(Uuid::new_v4()))
        .unwrap()
        .is_none());
    let mut ids = Vec::new();
    for (class, body) in samples {
        let id = Uuid::new_v4();
        store
            .put(&Record::new(class, id, Some(gamma), body))
            .unwrap();
        ids.push((class, id));
    }
    for (class, id) in &ids {
        let row = store.get(*class, *id, Some(gamma)).unwrap().unwrap();
        assert_eq!(row.class, *class);
        assert!(!row.body.as_object().unwrap().is_empty());
    }
    let user = store
        .get(CLASS_PRINCIPAL, ids[0].1, Some(gamma))
        .unwrap()
        .unwrap();
    assert_eq!(user.body["role"], "TenantOwner");
    let job = store
        .get(CLASS_JOB, ids[4].1, Some(gamma))
        .unwrap()
        .unwrap();
    assert_eq!(job.body["seen"], 11);
    let opened = Session::open(&connection).unwrap();
    assert!(opened
        .endpoint()
        .tables
        .iter()
        .all(|table| table.revision != 0));
    drop(opened);
    let mut seen_servers = Vec::new();
    let mut cursor = None;
    let mut finished = false;
    for _ in 0..8 {
        let page = store.project_page(CLASS_SERVER, cursor, 2).unwrap();
        assert!(page.records.len() <= 2);
        for row in &page.records {
            assert_eq!(row.class, CLASS_SERVER);
            seen_servers.push(row.id);
        }
        match page.next_after {
            Some(next) => cursor = Some(next),
            None => {
                finished = true;
                break;
            }
        }
    }
    assert!(finished, "projection page did not end");
    assert!(seen_servers.contains(&legacy_server));
    assert_eq!(
        seen_servers.len(),
        store.list_unscoped(CLASS_SERVER).unwrap().len()
    );
    for at in [1_i64, 2, 4] {
        store
            .put(&Record::new(
                CLASS_MONITOR,
                Uuid::new_v4(),
                Some(gamma),
                json!({"server": legacy_server, "metric": "load", "value": at, "at": at}),
            ))
            .unwrap();
    }
    let first = store
        .integer_page(CLASS_MONITOR, "at", 1, 4, 2, None, Some(Some(gamma)))
        .unwrap();
    assert_eq!(first.records.len(), 2, "{first:?}");
    assert!(first.more);
    assert_eq!(first.records[0].body["at"], 1);
    assert_eq!(first.records[1].body["at"], 2);
    let second = store
        .integer_page(CLASS_MONITOR, "at", 1, 4, 2, first.after, Some(Some(gamma)))
        .unwrap();
    assert_eq!(second.records.len(), 1);
    assert!(!second.more);
    assert_eq!(second.records[0].body["at"], 4);
    assert!(matches!(
        store
            .integer_page(CLASS_SERVER, "name", 0, 1, 1, None, None)
            .unwrap_err(),
        StoreError::Decode
    ));
    store.remove(CLASS_AUDIT, ids[10].1, Some(gamma)).unwrap();
    assert!(store
        .get(CLASS_AUDIT, ids[10].1, Some(gamma))
        .unwrap()
        .is_none());
    assert!(matches!(
        store
            .remove(CLASS_SERVER, legacy_server, Some(Uuid::new_v4()))
            .unwrap_err(),
        StoreError::Denied
    ));
    drop(store);
    drop(again);

    guard.stop();
    guard.child = Some(serve(&bin, &dir));
    wait_for(&socket);
    let restarted = Directory::open(&connection).unwrap();
    assert_eq!(
        ensure_invoice_schema(parent.join("no-such-ssdb"), &dir).unwrap(),
        InvoiceSchemaStatus::AlreadyPresent
    );
    assert_eq!(
        restarted
            .get(CLASS_INVOICE, invoice_id, Some(gamma))
            .unwrap()
            .unwrap()
            .body,
        invoice.body
    );
    assert_eq!(
        restarted
            .get(CLASS_SERVER, legacy_server, Some(legacy_tenant))
            .unwrap()
            .unwrap()
            .body["name"],
        "edge-2"
    );
    assert_eq!(
        restarted
            .get(CLASS_MODULE, ids[7].1, Some(gamma))
            .unwrap()
            .unwrap()
            .body["name"],
        "files"
    );
    drop(restarted);
    guard.stop();

    let backup = parent.join("backup.bin");
    run(
        &bin,
        &[
            "backup",
            dir.to_str().unwrap(),
            "arcum-terminal",
            backup.to_str().unwrap(),
        ],
    );
    assert!(fs::metadata(&backup).unwrap().len() > 32);
    run(
        &bin,
        &[
            "restore",
            dir.to_str().unwrap(),
            "arcum-terminal",
            backup.to_str().unwrap(),
            "arcum-restore",
        ],
    );
    let restored = dir.join("restores").join("arcum-restore");
    assert!(
        restored.join("flat").join("root").is_file(),
        "restored flat"
    );
    assert!(restored.join("flat.key").is_file());
    let reconnected = run_out(
        &bin,
        &[
            "reconnect",
            dir.to_str().unwrap(),
            "arcum-restore",
            "arcum-restored",
        ],
    );
    let reconnected = PathBuf::from(reconnected.trim());
    assert!(reconnected.is_file(), "reconnect connection");
    run(
        &bin,
        &["enroll", dir.to_str().unwrap(), "arcum-vault", "vault"],
    );
    guard.child = Some(serve(&bin, &dir));
    wait_for(&socket);
    wait_for(&dir.join("apps").join("arcum-restored").join("nsoe.sock"));
    // A valid restored connection may replace a connection file. Handles
    // opened before the change must not follow it using the old caller budget.
    let alternate = parent.join("selected-connection");
    let original = libssdb::client::Endpoint::read(&connection).unwrap();
    original.write(&alternate).unwrap();
    let pinned = Directory::open_read_only(&alternate).unwrap();
    let restored_endpoint = libssdb::client::Endpoint::read(&reconnected).unwrap();
    restored_endpoint.write(&alternate).unwrap();
    assert!(matches!(
        pinned.get(CLASS_SERVER, legacy_server, Some(legacy_tenant)),
        Err(StoreError::Denied)
    ));
    let copy = Directory::open(&reconnected).unwrap();
    assert_eq!(
        copy.get(CLASS_SERVER, legacy_server, Some(legacy_tenant))
            .unwrap()
            .unwrap()
            .body["name"],
        "edge-2"
    );
    drop(copy);
    assert!(matches!(
        Directory::open(dir.join("apps").join("arcum-vault").join("connection")).unwrap_err(),
        StoreError::Vault
    ));
    guard.stop();

    run(&bin, &["migrate", dir.to_str().unwrap(), "arcum-terminal"]);
    guard.child = Some(serve(&bin, &dir));
    wait_for(&socket);
    let migrated = Directory::open(&connection).unwrap();
    assert_eq!(
        migrated
            .get(CLASS_SCRIPT, ids[5].1, Some(gamma))
            .unwrap()
            .unwrap()
            .body["name"],
        "boot"
    );
    assert_eq!(migrated.list(gamma, CLASS_SERVER).unwrap().len(), 5);
    drop(migrated);
    guard.stop();
    run(
        &bin,
        &[
            "policy",
            dir.to_str().unwrap(),
            "arcum-terminal",
            "wake_maximum=1000",
        ],
    );
    let narrowed = fail(
        &bin,
        &[
            "policy",
            dir.to_str().unwrap(),
            "arcum-terminal",
            "wake_maximum=9",
        ],
    );
    assert!(narrowed.contains("pinned"), "{narrowed}");
    run(
        &bin,
        &[
            "migrate",
            dir.to_str().unwrap(),
            "arcum-terminal",
            "servers",
            "?text",
        ],
    );
    let refused = fail(
        &bin,
        &[
            "migrate",
            dir.to_str().unwrap(),
            "arcum-terminal",
            "servers",
            "text",
        ],
    );
    assert!(
        refused.contains("nullable"),
        "non-nullable migration: {refused}"
    );
    let abort = fail(
        &bin,
        &["migrate", dir.to_str().unwrap(), "arcum-terminal", "abort"],
    );
    assert!(
        abort.contains("open") || abort.contains("no schema"),
        "abort: {abort}"
    );
    guard.child = Some(serve(&bin, &dir));
    wait_for(&socket);
    let widened = Directory::open(&connection).unwrap();
    assert_eq!(
        widened
            .get(CLASS_SCRIPT, ids[5].1, Some(gamma))
            .unwrap()
            .unwrap()
            .body["name"],
        "boot"
    );
    widened
        .put(&Record::new(
            CLASS_SERVER,
            Uuid::new_v4(),
            Some(gamma),
            json!({"name": "after-migrate", "capabilities": ["terminal.open"], "revoked": false}),
        ))
        .unwrap();
    assert!(widened
        .list(gamma, CLASS_SERVER)
        .unwrap()
        .iter()
        .any(|row| row.body["name"] == "after-migrate"));
    drop(widened);
    guard.stop();
    let _ = fs::remove_dir_all(&parent);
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

fn ssdb_bin() -> PathBuf {
    std::env::var_os("ARCUM_SSDB_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/ssdb-target/debug/ssdb"))
}

fn run(bin: &Path, args: &[&str]) {
    let status = Command::new(bin).args(args).status().expect("ssdb");
    assert!(status.success(), "ssdb {} failed", args.join(" "));
}

fn run_owned(bin: &Path, args: &[String]) {
    let status = Command::new(bin).args(args).status().expect("ssdb");
    assert!(status.success(), "ssdb {} failed", args.join(" "));
}

fn run_out(bin: &Path, args: &[&str]) -> String {
    let output = Command::new(bin).args(args).output().expect("ssdb");
    assert!(
        output.status.success(),
        "ssdb {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn fail(bin: &Path, args: &[&str]) -> String {
    let output = Command::new(bin).args(args).output().expect("ssdb");
    assert!(
        !output.status.success(),
        "ssdb {} should fail",
        args.join(" ")
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    )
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

struct Guard {
    bin: PathBuf,
    dir: PathBuf,
    child: Option<Child>,
}

impl Guard {
    fn stop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            stop(&self.bin, &self.dir, child);
        }
        self.child = None;
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop();
    }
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
