//! Spend an enrollment token against SSDB. The token's capability list is the ceiling.
//! `exec_leased` and `pty_exchange` run on this host only while a live terminal lease exists.
//! Neither one is a remote shell. `host_facts`, `package_count`, and `service_count` read this host.

pub mod lab;

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use arcum_domain::{
    accept_enrollment, capability_allows, parse_token, reconcile_capabilities, AuthzError,
    EnrollmentToken,
};
use arcum_fleet::{terminal_alive, TerminalLease};
use arcum_store::{
    Directory, Record, StoreError, CLASS_AUDIT, CLASS_ENROLLMENT, CLASS_JOB, CLASS_MONITOR,
    CLASS_SERVER,
};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Debug)]
pub enum EnrollError {
    Enrollment,
    Capability,
    Store(StoreError),
    Exec(&'static str),
}

impl From<AuthzError> for EnrollError {
    fn from(error: AuthzError) -> Self {
        match error {
            AuthzError::Permission("capability") => Self::Capability,
            _ => Self::Enrollment,
        }
    }
}

impl From<StoreError> for EnrollError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Marks the enrollment spent and inserts one server. Capabilities come from the
/// enrollment, narrowed by `requested` when that list is non-empty.
pub fn spend_enrollment(
    store: &Directory,
    token: &str,
    public_key: [u8; 32],
    requested: &[String],
    now: u64,
) -> Result<Uuid, EnrollError> {
    let (id, secret) = parse_token(token).ok_or(EnrollError::Enrollment)?;
    let Some(record) = store.load(CLASS_ENROLLMENT, id)? else {
        return Err(EnrollError::Enrollment);
    };
    let Some(tenant_id) = record.tenant_id else {
        return Err(EnrollError::Enrollment);
    };
    let hash = decode_hash(record.body.get("hash")).ok_or(EnrollError::Enrollment)?;
    let capabilities = string_list(record.body.get("capabilities"));
    let issued = EnrollmentToken {
        id,
        tenant_id,
        token_hash: hash,
        expires_unix: record
            .body
            .get("expires")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        capabilities: capabilities.clone(),
        spent: record
            .body
            .get("spent")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    };
    accept_enrollment(&issued, &secret, now, tenant_id)?;
    let granted = reconcile_capabilities(&capabilities, requested)?;
    // Claim before creating a server. These are different SSDB tables:
    // an interruption after the claim consumes the ticket without enrolling.
    // Never reopen a spent ticket since an uncertain server write may exist.
    match store.claim_enrollment(&record) {
        Ok(()) => {}
        Err(StoreError::Conflict | StoreError::Missing | StoreError::Denied) => {
            return Err(EnrollError::Enrollment)
        }
        Err(error) => return Err(error.into()),
    }
    let server_id = Uuid::new_v4();
    store.put(&Record::new(
        CLASS_SERVER,
        server_id,
        Some(tenant_id),
        json!({
            "name": "connector",
            "capabilities": granted,
            "revoked": false,
            "public_key": hex::encode(public_key),
        }),
    ))?;
    Ok(server_id)
}

/// Writes one monitoring row. This is not a socket heartbeat and not a lease.
pub fn heartbeat(store: &Directory, server_id: Uuid, now: u64) -> Result<Uuid, EnrollError> {
    let Some(server) = store.load(CLASS_SERVER, server_id)? else {
        return Err(EnrollError::Enrollment);
    };
    let Some(tenant_id) = server.tenant_id else {
        return Err(EnrollError::Enrollment);
    };
    if server
        .body
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return Err(EnrollError::Enrollment);
    }
    let id = Uuid::new_v4();
    store.put(&Record::new(
        CLASS_MONITOR,
        id,
        Some(tenant_id),
        json!({
            "server": server_id,
            "metric": "heartbeat",
            "value": 1,
            "at": now,
        }),
    ))?;
    Ok(id)
}

/// Reads uptime seconds and available memory KiB from this host.
/// Requires `inventory.read`. Does not invent a value when `/proc` cannot be read.
pub fn host_facts(store: &Directory, server_id: Uuid, now: u64) -> Result<Vec<Uuid>, EnrollError> {
    let (tenant_id, capabilities) = active_server(store, server_id)?;
    capability_allows(&capabilities, "inventory.read")?;
    let samples = [
        ("uptime", read_uptime()?),
        ("mem_available", read_mem_available()?),
    ];
    let mut rows = Vec::new();
    let mut ids = Vec::new();
    for (metric, value) in samples {
        let id = Uuid::new_v4();
        ids.push(id);
        rows.push(Record::new(
            CLASS_MONITOR,
            id,
            Some(tenant_id),
            json!({"server": server_id, "metric": metric, "value": value, "at": now}),
        ));
    }
    store.put_many(&rows)?;
    Ok(ids)
}

/// Counts installed packages with `dpkg-query`. Requires `packages.manage`.
/// Does not install or remove anything. A missing query tool is an error.
pub fn package_count(
    store: &Directory,
    server_id: Uuid,
    now: u64,
) -> Result<(Uuid, i64), EnrollError> {
    let (tenant_id, capabilities) = active_server(store, server_id)?;
    capability_allows(&capabilities, "packages.manage")?;
    let count = count_program(&["/usr/bin/dpkg-query", "/bin/dpkg-query"], &["-W".into()])?;
    let id = monitor(store, tenant_id, server_id, "packages", count, now)?;
    Ok((id, count))
}

/// Counts `*.service` unit files on this host. Requires `services.manage`.
/// Does not start or stop a service.
pub fn service_count(
    store: &Directory,
    server_id: Uuid,
    now: u64,
) -> Result<(Uuid, i64), EnrollError> {
    let (tenant_id, capabilities) = active_server(store, server_id)?;
    capability_allows(&capabilities, "services.manage")?;
    let count = count_units()?;
    let id = monitor(store, tenant_id, server_id, "services", count, now)?;
    Ok((id, count))
}

/// One program exchange on a local PTY. Requires `terminal.open` and a live lease.
/// This is not a remote terminal and not a shell session.
pub fn pty_exchange(
    store: &Directory,
    server_id: Uuid,
    program: &str,
    args: &[String],
    input: &[u8],
    now: u64,
) -> Result<String, EnrollError> {
    if !allowed_program(program) || args.iter().any(|arg| arg.contains('\0')) || input.len() > 1024
    {
        return Err(EnrollError::Exec("command"));
    }
    let (tenant_id, mut lease) = open_lease(store, server_id, now)?;
    let output = exchange_pty(program, args, input)?;
    lease.body["seen"] = json!(now);
    store.put_many(&[
        lease,
        Record::new(
            CLASS_AUDIT,
            Uuid::new_v4(),
            Some(tenant_id),
            json!({"actor": "connector", "action": "terminal.pty", "target": program, "at": now}),
        ),
    ])?;
    Ok(output)
}

/// Runs `program` on the agent host. There is no remote PTY and no shell.
/// The server must hold `terminal.open` and a live terminal job.
pub fn exec_leased(
    store: &Directory,
    server_id: Uuid,
    program: &str,
    args: &[String],
    now: u64,
) -> Result<String, EnrollError> {
    if !allowed_program(program) || args.iter().any(|arg| arg.contains('\0')) {
        return Err(EnrollError::Exec("command"));
    }
    let (tenant_id, mut lease) = open_lease(store, server_id, now)?;
    let output = run_program(program, args)?;
    lease.body["seen"] = json!(now);
    store.put_many(&[
        lease,
        Record::new(
            CLASS_AUDIT,
            Uuid::new_v4(),
            Some(tenant_id),
            json!({
                "actor": "connector",
                "action": "terminal.exec",
                "target": program,
                "at": now,
            }),
        ),
    ])?;
    Ok(output)
}

fn active_server(store: &Directory, server_id: Uuid) -> Result<(Uuid, Vec<String>), EnrollError> {
    let Some(server) = store.load(CLASS_SERVER, server_id)? else {
        return Err(EnrollError::Enrollment);
    };
    let Some(tenant_id) = server.tenant_id else {
        return Err(EnrollError::Enrollment);
    };
    if server
        .body
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return Err(EnrollError::Enrollment);
    }
    Ok((tenant_id, string_list(server.body.get("capabilities"))))
}

fn open_lease(store: &Directory, server_id: Uuid, now: u64) -> Result<(Uuid, Record), EnrollError> {
    let (tenant_id, capabilities) = active_server(store, server_id)?;
    capability_allows(&capabilities, "terminal.open")?;
    let wanted = server_id.to_string();
    for row in store.list(tenant_id, CLASS_JOB)? {
        if row.body["kind"] != "terminal" || row.body["state"] != "open" {
            continue;
        }
        if row.body["server"].as_str() != Some(wanted.as_str()) {
            continue;
        }
        let opened = row.body["opened"].as_u64().unwrap_or(0);
        let seen = row.body["seen"].as_u64().unwrap_or(opened);
        if terminal_alive(
            &TerminalLease {
                server_id,
                opened_unix: opened,
                last_input_unix: seen,
            },
            now,
        ) {
            return Ok((tenant_id, row));
        }
    }
    Err(EnrollError::Exec("lease"))
}

fn monitor(
    store: &Directory,
    tenant_id: Uuid,
    server_id: Uuid,
    metric: &str,
    value: i64,
    now: u64,
) -> Result<Uuid, EnrollError> {
    let id = Uuid::new_v4();
    store.put(&Record::new(
        CLASS_MONITOR,
        id,
        Some(tenant_id),
        json!({"server": server_id, "metric": metric, "value": value, "at": now}),
    ))?;
    Ok(id)
}

fn read_uptime() -> Result<i64, EnrollError> {
    let text = std::fs::read_to_string("/proc/uptime").map_err(|_| EnrollError::Exec("facts"))?;
    let first = text
        .split_whitespace()
        .next()
        .ok_or(EnrollError::Exec("facts"))?;
    let secs: f64 = first.parse().map_err(|_| EnrollError::Exec("facts"))?;
    if !secs.is_finite() || secs < 0.0 {
        return Err(EnrollError::Exec("facts"));
    }
    Ok(secs as i64)
}

fn read_mem_available() -> Result<i64, EnrollError> {
    let text = std::fs::read_to_string("/proc/meminfo").map_err(|_| EnrollError::Exec("facts"))?;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemAvailable:") else {
            continue;
        };
        let kb = rest
            .split_whitespace()
            .next()
            .ok_or(EnrollError::Exec("facts"))?;
        return kb.parse().map_err(|_| EnrollError::Exec("facts"));
    }
    Err(EnrollError::Exec("facts"))
}

fn count_units() -> Result<i64, EnrollError> {
    let dir = ["/usr/lib/systemd/system", "/lib/systemd/system"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_dir())
        .ok_or(EnrollError::Exec("services"))?;
    let mut count = 0i64;
    for entry in std::fs::read_dir(dir).map_err(|_| EnrollError::Exec("services"))? {
        let entry = entry.map_err(|_| EnrollError::Exec("services"))?;
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        if text.ends_with(".service") {
            count += 1;
        }
    }
    if count == 0 {
        return Err(EnrollError::Exec("services"));
    }
    Ok(count)
}

fn count_program(candidates: &[&str], args: &[String]) -> Result<i64, EnrollError> {
    let program = candidates
        .iter()
        .copied()
        .find(|path| std::path::Path::new(path).is_file())
        .ok_or(EnrollError::Exec("packages"))?;
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| EnrollError::Exec("packages"))?;
    let mut stdout = child.stdout.take().ok_or(EnrollError::Exec("packages"))?;
    let reader = thread::spawn(move || {
        let mut count = 0i64;
        let mut buf = [0u8; 4096];
        let mut pending = false;
        loop {
            let n = match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return Err(()),
            };
            for byte in &buf[..n] {
                if *byte == b'\n' {
                    count += 1;
                    pending = false;
                } else if !byte.is_ascii_whitespace() {
                    pending = true;
                }
            }
            if count > 100_000 {
                return Err(());
            }
        }
        if pending {
            count += 1;
        }
        Ok(count)
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let count = reader.join().map_err(|_| EnrollError::Exec("packages"))?;
                if !status.success() {
                    return Err(EnrollError::Exec("packages"));
                }
                return count.map_err(|_| EnrollError::Exec("packages"));
            }
            Ok(None) if started.elapsed() > Duration::from_secs(3) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(EnrollError::Exec("timeout"));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => return Err(EnrollError::Exec("wait")),
        }
    }
}

fn exchange_pty(program: &str, args: &[String], input: &[u8]) -> Result<String, EnrollError> {
    let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if master < 0 {
        return Err(EnrollError::Exec("pty"));
    }
    let master_file = unsafe { File::from_raw_fd(master) };
    let ready = unsafe {
        libc::grantpt(master) == 0
            && libc::unlockpt(master) == 0
            && libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC) >= 0
    };
    if !ready {
        return Err(EnrollError::Exec("pty"));
    }
    let slave = unsafe {
        let name = libc::ptsname(master);
        if name.is_null() {
            -1
        } else {
            libc::open(name, libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC)
        }
    };
    if slave < 0 {
        return Err(EnrollError::Exec("pty"));
    }
    let slave_file = unsafe { File::from_raw_fd(slave) };
    let raw = unsafe {
        let mut termios = std::mem::zeroed();
        libc::tcgetattr(slave, &mut termios) == 0 && {
            libc::cfmakeraw(&mut termios);
            libc::tcsetattr(slave, libc::TCSANOW, &termios) == 0
        }
    };
    if !raw {
        return Err(EnrollError::Exec("pty"));
    }
    let stdin = slave_file
        .try_clone()
        .map_err(|_| EnrollError::Exec("pty"))?;
    let stdout = slave_file
        .try_clone()
        .map_err(|_| EnrollError::Exec("pty"))?;
    drop(slave_file);
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::from(stdin))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| EnrollError::Exec("spawn"))?;
    unsafe {
        let flags = libc::fcntl(master, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(master, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let mut master_file = master_file;
    if master_file.write_all(input).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(EnrollError::Exec("pty"));
    }
    let mut out = Vec::new();
    let started = Instant::now();
    let fd = master_file.as_raw_fd();
    loop {
        if out.len() >= input.len() && !input.is_empty() {
            break;
        }
        if started.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(EnrollError::Exec("timeout"));
        }
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pollfd, 1, 50) };
        if ready < 0 {
            let _ = child.kill();
            let _ = child.wait();
            return Err(EnrollError::Exec("pty"));
        }
        if ready == 0 {
            continue;
        }
        let mut buf = [0u8; 256];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            out.extend_from_slice(&buf[..n as usize]);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    drop(master_file);
    if out.is_empty() {
        return Err(EnrollError::Exec("pty"));
    }
    Ok(String::from_utf8_lossy(&out).chars().take(4_000).collect())
}

fn allowed_program(program: &str) -> bool {
    if program.is_empty() || program.contains('\0') || program.contains("..") {
        return false;
    }
    let name = program.rsplit('/').next().unwrap_or(program);
    if matches!(
        name,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "csh"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "busybox"
    ) {
        return false;
    }
    if !program.contains('/') {
        return !name.starts_with('-');
    }
    program.starts_with("/bin/") || program.starts_with("/usr/bin/")
}

fn run_program(program: &str, args: &[String]) -> Result<String, EnrollError> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| EnrollError::Exec("spawn"))?;
    let mut stdout = child.stdout.take().ok_or(EnrollError::Exec("spawn"))?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let buf = reader.join().map_err(|_| EnrollError::Exec("read"))?;
                if !status.success() {
                    return Err(EnrollError::Exec("status"));
                }
                let text = String::from_utf8_lossy(&buf);
                return Ok(text.chars().take(4_000).collect());
            }
            Ok(None) if started.elapsed() > Duration::from_secs(3) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(EnrollError::Exec("timeout"));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => return Err(EnrollError::Exec("wait")),
        }
    }
}

fn decode_hash(value: Option<&Value>) -> Option<[u8; 32]> {
    let text = value.and_then(Value::as_str)?;
    let bytes = hex::decode(text).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub mod typed_read;

pub mod read_worker;

pub mod server;

pub mod native_pty;

pub mod file_attestor;

pub mod file_authority_channel;

pub mod terminal_session;

#[cfg(target_os = "linux")]
pub mod terminal_stream;

#[cfg(feature = "horizon-lab")]
pub mod horizon_file;

#[cfg(all(feature = "horizon-lab", target_os = "linux"))]
pub mod horizon_file_service;
