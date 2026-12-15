#![cfg(feature = "live")]

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arcum_domain::{format_token, token_hash};
use arcum_store::{Directory, Record, CLASS_SERVER, CLASS_SESSION, ENROLL_POLICY, TABLES};
use serde_json::{json, Value};
use uuid::Uuid;

struct Engine(Child);
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(bin: &Path, args: &[&str]) {
    assert!(
        Command::new(bin).args(args).status().unwrap().success(),
        "{args:?}"
    );
}

fn session(store: &Directory, tenant: Option<Uuid>, role: &str, expiry: u64) -> String {
    let secret = [32; 32];
    let id = Uuid::new_v4();
    store.put(&Record::new(
        CLASS_SESSION, id, tenant,
        json!({"principal":Uuid::new_v4(),"role":role,"hash":hex::encode(token_hash(&secret)),"expires":expiry}),
    )).unwrap();
    format_token(id, &secret)
}

fn exchange(connection: &Path, token: &str, methods: Vec<Value>) -> Vec<Value> {
    // A staged, independently verified executable can be exercised under a
    // restricted lab account without exposing the private Cargo target tree.
    let staged = std::env::var_os("ARCUM_MCP_TEST_BIN");
    let executable = staged.as_deref().unwrap_or_else(|| std::ffi::OsStr::new(env!("CARGO_BIN_EXE_arcum-mcp")));
    assert!(Path::new(executable).is_absolute(), "test executable must be absolute");
    let mut child = Command::new(executable)
        .env("ARCUM_SSDB_CONNECTION", connection)
        .env("ARCUM_MCP_SESSION_TOKEN", token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let initialize = json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"live","version":"1"}
    }});
    let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    for request in [initialize, initialized].into_iter().chain(methods) {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn call(id: u64, name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})
}

#[test]
fn subprocess_uses_live_tenant_session_and_real_directory() {
    let engine_bin = std::env::var_os("ARCUM_SSDB_BIN").expect("set ARCUM_SSDB_BIN");
    let engine_bin = Path::new(&engine_bin);
    let dir = std::env::temp_dir().join(format!("arcum-mcp-{}", std::process::id()));
    assert!(!dir.exists());
    let path = dir.to_str().unwrap();
    run(engine_bin, &["init", path]);
    let policy: Vec<_> = ENROLL_POLICY
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    let mut args = vec!["enroll", path, "arcum-terminal", "private"];
    args.extend(policy.iter().map(String::as_str));
    run(engine_bin, &args);
    for table in TABLES {
        let mut args = vec!["table", path, "arcum-terminal", "create", table.name];
        args.extend_from_slice(table.columns);
        run(engine_bin, &args);
    }
    let mut engine = Engine(
        Command::new(engine_bin)
            .args(["serve", path])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let app = dir.join("apps/arcum-terminal");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !app.join("nsoe.sock").exists() {
        if let Some(status) = engine.0.try_wait().unwrap() {
            panic!("native engine exited before creating its socket: {status}");
        }
        assert!(Instant::now() < deadline, "native socket startup timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
    let connection = app.join("connection");
    let store = Directory::open(&connection).unwrap();
    let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
    let (our_server, foreign_server, missing_server, revoked_server) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    for (tid, id, name, revoked) in [
        (tenant, our_server, "viewer-visible", false),
        (other, foreign_server, "private-to-other", false),
        (tenant, revoked_server, "viewer-revoked", true),
    ] {
        store
            .put(&Record::new(
                CLASS_SERVER,
                id,
                Some(tid),
                json!({
                    "name":name,"revoked":revoked,"public_key":"masked-field"
                }),
            ))
            .unwrap();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let viewer = session(&store, Some(tenant), "TenantViewer", now + 600);
    let expired = session(&store, Some(tenant), "TenantViewer", now);
    let platform = session(&store, None, "PlatformAdmin", now + 600);
    let replies = exchange(
        &connection,
        &viewer,
        vec![
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            call(2, "list_servers", json!({})),
            call(3, "get_server_status", json!({"server_id":our_server})),
            call(4, "get_server_status", json!({"server_id":foreign_server})),
            call(5, "get_server_status", json!({"server_id":missing_server})),
            call(6, "get_server_status", json!({"server_id":revoked_server})),
            call(7, "terminal_exec", json!({})),
        ],
    );
    assert_eq!(replies.len(), 8);
    assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 2);
    assert_eq!(
        replies[2]["result"]["structuredContent"]["servers"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        replies[3]["result"]["structuredContent"],
        json!({
            "id":our_server,"name":"viewer-visible","registration_status":"registered"
        })
    );
    assert_eq!(replies[4]["result"], replies[5]["result"]);
    assert_eq!(replies[4]["result"]["isError"], true);
    assert_eq!(
        replies[6]["result"]["structuredContent"]["registration_status"],
        "revoked"
    );
    assert_eq!(replies[7]["error"]["code"], -32602);
    assert!(!json!(replies).to_string().contains("private-to-other"));
    assert!(!json!(replies).to_string().contains("masked-field"));
    for unauthorized in [&expired, &platform, &"invalid".to_owned()] {
        let replies = exchange(
            &connection,
            unauthorized,
            vec![call(1, "list_servers", json!({}))],
        );
        assert_eq!(replies[1]["result"]["isError"], true);
        assert_eq!(replies[1]["result"]["content"][0]["text"], "Unauthorized");
    }
    drop(engine);
    std::fs::remove_dir_all(dir).unwrap();
}
