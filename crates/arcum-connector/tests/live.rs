//! Enrollment spend against `ssdb serve`. Not part of `cargo test --workspace`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arcum_connector::{
    exec_leased, heartbeat, host_facts, package_count, pty_exchange, service_count,
    spend_enrollment, EnrollError,
};
use arcum_domain::{format_token, random_secret, token_hash};
use arcum_store::{
    Directory, Record, CLASS_ENROLLMENT, CLASS_JOB, CLASS_MONITOR, CLASS_SERVER, ENROLL_POLICY,
    TABLES,
};
use serde_json::json;
use uuid::Uuid;

#[test]
fn enrollment_spend_copies_capabilities_and_rejects_reuse() {
    let bin = ssdb_bin();
    let parent = std::env::temp_dir().join(format!("arcum-ssdb-enroll-{}", std::process::id()));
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
    let tenant = Uuid::new_v4();
    let enrollment = Uuid::new_v4();
    let secret = random_secret();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let other = Uuid::new_v4();
    let other_secret = random_secret();
    store
        .put_many(&[
            Record::new(
                CLASS_ENROLLMENT,
                enrollment,
                Some(tenant),
                json!({
                    "hash": hex::encode(token_hash(&secret)),
                    "expires": now + 600,
                    "capabilities": ["terminal.open"],
                    "spent": false
                }),
            ),
            Record::new(
                CLASS_ENROLLMENT,
                other,
                Some(tenant),
                json!({
                    "hash": hex::encode(token_hash(&other_secret)),
                    "expires": now + 600,
                    "capabilities": ["terminal.open"],
                    "spent": false
                }),
            ),
        ])
        .unwrap();
    let before_spend = store
        .get(CLASS_ENROLLMENT, enrollment, Some(tenant))
        .unwrap()
        .unwrap();
    let token = format_token(enrollment, &secret);
    let key = [7u8; 32];
    let server = spend_enrollment(&store, &token, key, &["terminal.open".into()], now).unwrap();
    let row = store
        .get(CLASS_SERVER, server, Some(tenant))
        .unwrap()
        .unwrap();
    assert_eq!(row.body["capabilities"].as_array().unwrap().len(), 1);
    assert_eq!(row.body["capabilities"][0], "terminal.open");
    assert!(!row.body.to_string().contains(&hex::encode(secret)));

    let widened = spend_enrollment(
        &store,
        &format_token(other, &other_secret),
        key,
        &["deploy.run".into()],
        now,
    );
    assert!(matches!(widened, Err(EnrollError::Capability)));
    let again = spend_enrollment(&store, &token, key, &["terminal.open".into()], now);
    assert!(matches!(again, Err(EnrollError::Enrollment)));
    // A previously authorized snapshot must not advance the version again.
    assert!(matches!(
        store.claim_enrollment(&before_spend),
        Err(arcum_store::StoreError::Conflict)
    ));
    assert_eq!(store.list(tenant, CLASS_SERVER).unwrap().len(), 1);

    assert!(matches!(
        exec_leased(&store, server, "/bin/echo", &["arcum".into()], now),
        Err(EnrollError::Exec("lease"))
    ));
    store
        .put(&Record::new(
            CLASS_JOB,
            Uuid::new_v4(),
            Some(tenant),
            json!({
                "server": server,
                "kind": "terminal",
                "state": "open",
                "actor": "agent",
                "attempt": 0,
                "opened": now,
                "seen": now,
            }),
        ))
        .unwrap();
    let output = exec_leased(&store, server, "/bin/echo", &["arcum".into()], now).unwrap();
    assert!(output.contains("arcum"));
    let beat = heartbeat(&store, server, now).unwrap();
    let row = store
        .get(CLASS_MONITOR, beat, Some(tenant))
        .unwrap()
        .unwrap();
    assert_eq!(row.body["metric"], "heartbeat");
    assert!(matches!(
        host_facts(&store, server, now),
        Err(EnrollError::Capability)
    ));
    store
        .put(&Record::new(
            CLASS_SERVER,
            server,
            Some(tenant),
            json!({
                "name": "connector",
                "capabilities": ["terminal.open", "inventory.read", "packages.manage", "services.manage"],
                "revoked": false,
                "public_key": hex::encode(key),
            }),
        ))
        .unwrap();
    let facts = host_facts(&store, server, now).unwrap();
    assert_eq!(facts.len(), 2);
    let uptime = store
        .get(CLASS_MONITOR, facts[0], Some(tenant))
        .unwrap()
        .unwrap();
    let memory = store
        .get(CLASS_MONITOR, facts[1], Some(tenant))
        .unwrap()
        .unwrap();
    assert_eq!(uptime.body["metric"], "uptime");
    assert!(uptime.body["value"].as_i64().unwrap() > 0);
    assert_eq!(memory.body["metric"], "mem_available");
    assert!(memory.body["value"].as_i64().unwrap() > 0);
    let (package_id, packages) = package_count(&store, server, now).unwrap();
    assert!(packages > 0);
    assert_eq!(
        store
            .get(CLASS_MONITOR, package_id, Some(tenant))
            .unwrap()
            .unwrap()
            .body["metric"],
        "packages"
    );
    let (service_id, services) = service_count(&store, server, now).unwrap();
    assert!(services > 0);
    assert_eq!(
        store
            .get(CLASS_MONITOR, service_id, Some(tenant))
            .unwrap()
            .unwrap()
            .body["metric"],
        "services"
    );
    let echoed = pty_exchange(&store, server, "/bin/cat", &[], b"arcum\n", now).unwrap();
    assert!(echoed.contains("arcum"));
    assert!(pty_exchange(&store, server, "/bin/sh", &[], b"arcum\n", now).is_err());
    store
        .put(&Record::new(
            CLASS_SERVER,
            server,
            Some(tenant),
            json!({
                "name": "connector",
                "capabilities": ["terminal.open"],
                "revoked": true,
                "public_key": hex::encode(key),
            }),
        ))
        .unwrap();
    assert!(heartbeat(&store, server, now).is_err());
    assert!(host_facts(&store, server, now).is_err());
    assert!(exec_leased(&store, server, "../bin/echo", &[], now).is_err());

    stop(&bin, &dir, &mut child);
    let _ = fs::remove_dir_all(&parent);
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
}

fn run_owned(bin: &Path, args: &[String]) {
    let status = Command::new(bin).args(args).status().expect("ssdb");
    assert!(status.success(), "ssdb {} failed", args.join(" "));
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
