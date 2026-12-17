//! Minimal native enrollment client. Never opens an SSDB connection.
//! HTTP transport uses system curl with verified HTTPS, no redirects or proxy
//! overrides, bounded frames, no token in child command line.
use arcum_domain::{enrollment::ClaimReceipt, generate_connector_key, parse_token, sign_connector};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    net::Ipv6Addr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "enrollment refused or uncertain",
    )
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs())
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
// Read-only validation before taking protected stdin or creating a state leaf.
fn existing_private_state(path: &Path) -> io::Result<bool> {
    let user = uid();
    if !path.is_absolute() || path.file_name().is_none() || user == 0 {
        return Err(bad());
    }
    let parent = path.parent().ok_or_else(bad)?;
    if parent.canonicalize()? != parent {
        return Err(bad());
    }
    for p in parent.ancestors() {
        let m = fs::symlink_metadata(p)?;
        if !m.is_dir() || (m.uid() != user && m.uid() != 0) || m.mode() & 0o022 != 0 {
            return Err(bad());
        }
    }
    match fs::symlink_metadata(path) {
        Ok(m) => {
            if !m.is_dir()
                || m.uid() != user
                || m.mode() & 0o077 != 0
                || path.canonicalize()? != path
            {
                return Err(bad());
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn dir(path: &Path) -> io::Result<()> {
    if !existing_private_state(path)? {
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b.create(path)?;
    }
    // Never lock or read a key unless the final leaf has passed the same checks.
    existing_private_state(path)?.then_some(()).ok_or_else(bad)
}
fn read(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != uid()
        || m.mode() & 0o077 != 0
        || m.len() > max as u64
    {
        return Err(bad());
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut b)?;
    if b.len() > max {
        return Err(bad());
    }
    Ok(b)
}
fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    File::open(path.parent().ok_or_else(bad)?)?.sync_all()
}
fn key(path: &Path) -> io::Result<SigningKey> {
    let p = path.join("device.key");
    match read(&p, 32) {
        Ok(bytes) => Ok(SigningKey::from_bytes(
            &bytes.try_into().map_err(|_| bad())?,
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let k = generate_connector_key();
            create(&p, &k.to_bytes())?;
            Ok(k)
        }
        Err(e) => Err(e),
    }
}
fn port(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u16>().is_ok_and(|n| n > 0)
}
fn host(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.split('.').all(|label| {
            label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn origin(s: &str) -> bool {
    let Some(authority) = s.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty() || authority.len() > 253 || !authority.is_ascii() {
        return false;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((address, tail)) = bracketed.split_once(']') else {
            return false;
        };
        return address.parse::<Ipv6Addr>().is_ok()
            && (tail.is_empty() || tail.strip_prefix(':').is_some_and(port));
    }
    match authority.split_once(':') {
        Some((name, number)) => host(name) && port(number),
        None => host(authority),
    }
}
const MAX_REPLY: usize = 8192;
const STATUS_TRAILER: usize = 4;

// curl appends exactly one newline and three status digits. No server body or
// token is included in errors; transport uncertainty never becomes success.
fn checked_response(mut bytes: Vec<u8>, transfer_ok: bool, endpoint: &str) -> io::Result<Vec<u8>> {
    if bytes.len() < STATUS_TRAILER || bytes.len() > MAX_REPLY + STATUS_TRAILER {
        return Err(bad());
    }
    let split = bytes.len() - STATUS_TRAILER;
    let trailer = &bytes[split..];
    if trailer[0] != b'\n' || !trailer[1..].iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    let code = u16::from(trailer[1] - b'0') * 100
        + u16::from(trailer[2] - b'0') * 10
        + u16::from(trailer[3] - b'0');
    let expected = match endpoint {
        "claim" => 200,
        "observe" => 204,
        _ => return Err(bad()),
    };
    if !transfer_ok || code != expected {
        let message = match code {
            403 => "Bridge refused request (HTTP 403)",
            409 => "Bridge reported conflict (HTTP 409)",
            429 => "Bridge rate limited request (HTTP 429)",
            503 => "Bridge unavailable (HTTP 503)",
            300..=399 => "Bridge redirect refused",
            _ => "HTTPS request failed or uncertain",
        };
        return Err(io::Error::new(io::ErrorKind::InvalidData, message));
    }
    bytes.truncate(split);
    if (endpoint == "observe" && !bytes.is_empty()) || (endpoint == "claim" && bytes.is_empty()) {
        return Err(bad());
    }
    Ok(bytes)
}

fn post(url: &str, endpoint: &str, data: &Value) -> io::Result<Vec<u8>> {
    if !origin(url) || !matches!(endpoint, "claim" | "observe") {
        return Err(bad());
    }
    let mut c = Command::new("/usr/bin/curl")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .args([
            "--disable",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--silent",
            "--fail",
            "--write-out",
            "\n%{http_code}",
            "--connect-timeout",
            "5",
            "--max-time",
            "20",
            "--max-filesize",
            "8192",
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ])
        .arg(if endpoint == "observe" {
            format!("{url}/v4/observe")
        } else {
            format!("{url}/v4/enrollment/{endpoint}")
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        let b = serde_json::to_vec(data).map_err(|_| bad())?;
        c.stdin.take().ok_or_else(bad)?.write_all(&b)?;
        let mut bytes = Vec::new();
        c.stdout
            .take()
            .ok_or_else(bad)?
            .take((MAX_REPLY + STATUS_TRAILER + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_REPLY + STATUS_TRAILER {
            return Err(bad());
        }
        checked_response(bytes, c.wait()?.success(), endpoint)
    })();
    if result.is_err() {
        let _ = c.kill();
        let _ = c.wait();
    }
    result
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    origin: String,
    ticket: Uuid,
    name: String,
    existing_resource: Option<Uuid>,
    request: Uuid,
    generation_id: Uuid,
    connector: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    origin: String,
    ship: Uuid,
    resource: Uuid,
    receipt: ClaimReceipt,
    #[serde(default)]
    expires_at: Option<u64>,
}
struct EnrollmentInput {
    token: String,
    id: Uuid,
}
const MAX_TOKEN_FRAME: usize = 103; // preserve the original stdin cap, including optional LF

fn read_enroll_stdin(mut input: impl Read, is_terminal: bool) -> io::Result<EnrollmentInput> {
    if is_terminal {
        return Err(bad());
    }
    let mut token = String::new();
    // Read one extra byte to reject overflowing/trailing data; require the
    // wrapper to close its private input after sending at most one frame.
    input
        .by_ref()
        .take((MAX_TOKEN_FRAME + 1) as u64)
        .read_to_string(&mut token)
        .map_err(|_| bad())?;
    if token.len() > MAX_TOKEN_FRAME {
        return Err(bad());
    }
    if token.ends_with('\n') {
        token.pop();
    }
    let (id, _) = parse_token(&token)
        .filter(|(id, _)| !id.is_nil())
        .ok_or_else(bad)?;
    Ok(EnrollmentInput { token, id })
}

fn enroll(path: &Path, url: &str, k: &SigningKey, input: EnrollmentInput) -> io::Result<()> {
    use arcum_domain::enrollment::{InstallClaim, InstallReceipt};
    let EnrollmentInput { token, id } = input;
    let public = k.verifying_key().to_bytes();
    let existing: Option<Enrollment> = match read(&path.join("enrolled.json"), 4096) {
        Ok(b) => Some(serde_json::from_slice(&b).map_err(|_| bad())?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if existing
        .as_ref()
        .is_some_and(|e| e.origin != url || e.receipt.public_key != public)
    {
        return Err(bad());
    }
    let existing_resource = existing.as_ref().map(|e| e.resource);
    let p = path.join(format!("install-pending-{id}.json"));
    let pending: Pending = match read(&p, 4096) {
        Ok(b) => serde_json::from_slice(&b).map_err(|_| bad())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut buf = [0u8; 256];
            if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
                return Err(bad());
            }
            let name = std::ffi::CStr::from_bytes_until_nul(&buf)
                .map_err(|_| bad())?
                .to_str()
                .map_err(|_| bad())?
                .to_owned();
            let pnd = Pending {
                origin: url.into(),
                ticket: id,
                name,
                existing_resource,
                request: Uuid::new_v4(),
                generation_id: Uuid::new_v4(),
                connector: Uuid::new_v4(),
            };
            create(&p, &serde_json::to_vec(&pnd).map_err(|_| bad())?)?;
            pnd
        }
        Err(e) => return Err(e),
    };
    if pending.origin != url || pending.ticket != id {
        return Err(bad());
    }
    if existing_resource != pending.existing_resource
        && !existing
            .as_ref()
            .is_some_and(|e| e.receipt.request == pending.request)
    {
        return Err(bad());
    }
    let mut q = InstallClaim {
        token,
        name: pending.name,
        existing_resource: pending.existing_resource,
        request: pending.request,
        generation_id: pending.generation_id,
        connector: pending.connector,
        public_key: public,
        signature: vec![],
    };
    q.signature = sign_connector(k, &q.signing_bytes().ok_or_else(bad)?).to_vec();
    let r: InstallReceipt = serde_json::from_slice(&post(
        url,
        "claim",
        &serde_json::to_value(&q).map_err(|_| bad())?,
    )?)
    .map_err(|_| bad())?;
    if r.receipt.request != q.request
        || r.receipt.generation_id != q.generation_id
        || r.receipt.connector != q.connector
        || r.receipt.public_key != public
        || !r.receipt.ceiling.valid()
        || r.expires_at <= now()?
        || r.ship.is_nil()
        || r.resource.is_nil()
        || existing_resource.is_some_and(|id| id != r.resource)
    {
        return Err(bad());
    }
    // An identical receipt from the control plane proves this token still
    // owns the active generation. Never trust a local token cache alone.
    if existing.as_ref().is_some_and(|e| {
        e.ship == r.ship
            && e.resource == r.resource
            && e.receipt == r.receipt
            && e.expires_at == Some(r.expires_at)
    }) {
        println!("This system is already enrolled in this Ship.");
        return Ok(());
    }
    if existing
        .as_ref()
        .is_some_and(|e| e.ship != r.ship || r.receipt.generation <= e.receipt.generation)
    {
        return Err(bad());
    }
    let replaced = existing.is_some();
    let record = Enrollment {
        origin: url.into(),
        ship: r.ship,
        resource: r.resource,
        receipt: r.receipt,
        expires_at: Some(r.expires_at),
    };
    let tmp = path.join(format!("receipt-{}.json", Uuid::new_v4()));
    create(&tmp, &serde_json::to_vec(&record).map_err(|_| bad())?)?;
    fs::rename(&tmp, path.join("enrolled.json"))?;
    File::open(path)?.sync_all()?;
    if replaced {
        println!("Previous enrollment authority revoked; new token applied.");
    }
    println!(
        "Enrolled {} · generation {} · expires {} · capabilities {:?}",
        record.resource,
        record.receipt.generation,
        r.expires_at,
        record.receipt.ceiling.capabilities
    );
    Ok(())
}
fn observation_time(
    expires: Option<u64>,
    clock: impl FnOnce() -> io::Result<u64>,
) -> io::Result<u64> {
    let time = clock()?;
    if expires.is_some_and(|expiry| time >= expiry) {
        return Err(bad());
    }
    Ok(time)
}

fn observe(path: &Path, k: &SigningKey) -> io::Result<()> {
    use arcum_domain::server::{Observation, ServerMetrics};
    let e: Enrollment =
        serde_json::from_slice(&read(&path.join("enrolled.json"), 4096)?).map_err(|_| bad())?;
    observation_time(e.expires_at, now)?;
    if !e
        .receipt
        .ceiling
        .capabilities
        .contains(&arcum_domain::execution_authority::Capability::InventoryRead)
        || e.receipt.public_key != k.verifying_key().to_bytes()
    {
        return Err(bad());
    }
    let mut u = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    if unsafe { libc::uname(u.as_mut_ptr()) } != 0 {
        return Err(bad());
    }
    let u = unsafe { u.assume_init() };
    let str_of = |s: &[libc::c_char]| -> io::Result<String> {
        let b: Vec<u8> = s.iter().map(|v| *v as u8).collect();
        Ok(std::ffi::CStr::from_bytes_until_nul(&b)
            .map_err(|_| bad())?
            .to_str()
            .map_err(|_| bad())?
            .to_owned())
    };
    let metrics: ServerMetrics =
        serde_json::from_slice(&arcum_connector::server::metrics().map_err(|_| bad())?)
            .map_err(|_| bad())?;
    // Collection may cross the expiry boundary; never sign a stale observation.
    let observed_at = observation_time(e.expires_at, now)?;
    let mut o = Observation {
        ship: e.ship,
        resource: e.resource,
        connector: e.receipt.connector,
        generation: e.receipt.generation,
        observed_at,
        kernel: format!("{} {}", str_of(&u.sysname)?, str_of(&u.release)?),
        architecture: str_of(&u.machine)?,
        metrics,
        io: arcum_connector::server::io_metrics(),
        signature: vec![],
    };
    o.signature = sign_connector(k, &o.signing_bytes().ok_or_else(bad)?).to_vec();
    post(
        &e.origin,
        "observe",
        &serde_json::to_value(&o).map_err(|_| bad())?,
    )?;
    println!("Observation delivered for generation {}", o.generation);
    Ok(())
}
enum Action {
    Enroll {
        origin: String,
        input: EnrollmentInput,
    },
    Observe,
    Status,
}
struct Prepared {
    path: PathBuf,
    action: Action,
}

// Only a validated request can reach the executor that opens local state.
// Tests use a spy executor and never generate a key or call the network.
fn with_preflight<T>(
    args: &[OsString],
    check_state: impl FnOnce(&Path) -> io::Result<()>,
    read_input: impl FnOnce() -> io::Result<EnrollmentInput>,
    execute: impl FnOnce(Prepared) -> io::Result<T>,
) -> io::Result<T> {
    let (path, enrollment_origin) = match args {
        [cmd, p, origin] if cmd == "enroll" => {
            let value = origin
                .to_str()
                .filter(|value| self::origin(value))
                .ok_or_else(bad)?;
            (PathBuf::from(p), Some(value))
        }
        [cmd, p] if cmd == "status" || cmd == "observe" => (PathBuf::from(p), None),
        _ => return Err(bad()),
    };
    check_state(&path)?;
    let action = match enrollment_origin {
        Some(origin) => Action::Enroll {
            origin: origin.to_string(),
            input: read_input()?,
        },
        None if args[0] == "observe" => Action::Observe,
        None => Action::Status,
    };
    execute(Prepared { path, action })
}

fn run_prepared(Prepared { path, action }: Prepared) -> io::Result<()> {
    let path = path.as_path();
    dir(path)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.join("enroll.lock"))?;
    use std::os::fd::AsRawFd;
    let m = lock.metadata()?;
    if !m.is_file() || m.uid() != uid() || m.nlink() != 1 || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(bad());
    }
    let k = key(path)?;
    match action {
        Action::Enroll { origin, input } => enroll(path, &origin, &k, input),
        Action::Observe => observe(path, &k),
        Action::Status => {
            let e: Enrollment = serde_json::from_slice(&read(&path.join("enrolled.json"), 4096)?)
                .map_err(|_| bad())?;
            if e.receipt.public_key != k.verifying_key().to_bytes() {
                return Err(bad());
            }
            let state = match e.expires_at {
                Some(t) if now()? >= t => "Expired",
                Some(_) => "Recorded",
                None => "Legacy",
            };
            println!("{state} enrollment: resource {} · generation {} · read_only={} · expires_at={:?} · capabilities={:?}",e.resource,e.receipt.generation,e.receipt.ceiling.read_only,e.expires_at,e.receipt.ceiling.capabilities);
            Ok(())
        }
    }
}

fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    with_preflight(
        &args,
        |path| existing_private_state(path).map(|_| ()),
        || {
            let input = io::stdin();
            let is_terminal = input.is_terminal();
            read_enroll_stdin(input.lock(), is_terminal)
        },
        run_prepared,
    )
}
fn main() -> std::process::ExitCode {
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--version")])
    {
        println!("arcum-enroll {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("arcum-enroll: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn observation_clock_rechecks_expiry_and_fails_closed() {
        assert_eq!(observation_time(Some(10), || Ok(9)).unwrap(), 9);
        assert!(observation_time(Some(10), || Ok(10)).is_err());
        assert!(observation_time(Some(10), || Err(bad())).is_err());
        assert_eq!(observation_time(None, || Ok(10)).unwrap(), 10);
    }

    #[test]
    fn exact_success_status_and_body() {
        assert_eq!(
            checked_response(b"{ok}\n200".to_vec(), true, "claim").unwrap(),
            b"{ok}"
        );
        assert!(checked_response(b"\n204".to_vec(), true, "observe")
            .unwrap()
            .is_empty());
        assert!(checked_response(b"\n200".to_vec(), true, "claim").is_err());
        assert!(checked_response(b"body\n204".to_vec(), true, "observe").is_err());
        assert!(checked_response(b"\n200".to_vec(), true, "observe").is_err());
    }

    #[test]
    fn redirects_failed_transfers_and_invalid_trailers_fail_closed() {
        for frame in [b"\n302".as_slice(), b"\n307", b"\n000", b"\n20x", b"204"] {
            assert!(checked_response(frame.to_vec(), true, "observe").is_err());
        }
        assert!(checked_response(b"\n204".to_vec(), false, "observe").is_err());
        assert!(checked_response(b"\n204".to_vec(), true, "other").is_err());
        let mut oversized = vec![b'x'; MAX_REPLY + 1];
        oversized.extend_from_slice(b"\n200");
        assert!(checked_response(oversized, true, "claim").is_err());
    }

    #[test]
    fn safe_status_diagnostics_never_include_body() {
        let e = checked_response(b"secret-body\n503".to_vec(), false, "observe").unwrap_err();
        assert_eq!(e.to_string(), "Bridge unavailable (HTTP 503)");
        let e = checked_response(b"secret-body\n403".to_vec(), false, "claim").unwrap_err();
        assert_eq!(e.to_string(), "Bridge refused request (HTTP 403)");
    }
}

#[cfg(test)]
mod preflight_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::os::unix::ffi::OsStringExt;

    fn argv(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    // Public inert shape only, never minted or installed by an authority.
    fn inert_bytes() -> String {
        format!("00000000-0000-0000-0000-000000000001.{}", "0".repeat(64))
    }

    #[test]
    fn closed_argv_and_origin_fail_before_any_other_callback() {
        for invalid in [
            argv(&[]),
            argv(&["enroll"]),
            argv(&["enroll", "/state"]),
            argv(&[
                "enroll",
                "/state",
                "https://bridge.example",
                "not-token-argv",
            ]),
            argv(&["status", "/state", "extra"]),
            argv(&["observe", "/state", "extra"]),
            argv(&["other", "/state"]),
            argv(&["enroll", "/state", "http://bridge.example"]),
            argv(&["enroll", "/state", "https://bridge.example:65536"]),
            argv(&["enroll", "/state", "https://bridge.example/extra"]),
            argv(&["enroll", "/state", "https://user@bridge.example"]),
            argv(&["enroll", "/state", "https://[0:0:0:0:0:0:x:1]"]),
            argv(&["enroll", "/state", "https://bridge.example:"]),
            vec![
                OsString::from("enroll"),
                OsString::from("/state"),
                OsString::from_vec(vec![0xff]),
            ],
        ] {
            assert!(with_preflight::<()>(
                &invalid,
                |_| panic!("state validation"),
                || panic!("stdin read"),
                |_| panic!("state executor")
            )
            .is_err());
        }
        for allowed in [
            "https://bridge.example",
            "https://a-7.bridge.example:21443",
            "https://127.0.0.1:443",
            "https://[::1]:443",
            "https://bridge.example.",
            "https://localhost",
        ] {
            assert!(origin(allowed));
        }
    }

    #[test]
    fn protected_state_rejection_does_not_consume_stdin_or_handoff() {
        let args = argv(&["enroll", "/state", "https://bridge.example"]);
        let checked = Cell::new(false);
        let result = with_preflight::<()>(
            &args,
            |state| {
                assert_eq!(state, Path::new("/state"));
                checked.set(true);
                Err(bad())
            },
            || panic!("stdin read after untrusted state path"),
            |_| panic!("state executor"),
        );
        assert!(result.is_err() && checked.get());
    }

    #[test]
    fn invalid_oversized_or_terminal_input_never_reaches_state_executor() {
        let args = argv(&["enroll", "/state", "https://bridge.example"]);
        let inert = inert_bytes();
        for (fixture, terminal) in [
            (Vec::new(), false),
            (b"not a credential shape\n".to_vec(), false),
            (vec![0xff; 2], false),
            (format!("{inert}\r\n").into_bytes(), false),
            (format!("{inert}\n\n").into_bytes(), false),
            (format!("{inert}\n{}", "x".repeat(200)).into_bytes(), false),
            (
                inert.replace("000000000001.", "000000000000.").into_bytes(),
                false,
            ),
            (inert.as_bytes().to_vec(), true),
        ] {
            let got = RefCell::new(Vec::new());
            let mut cursor = io::Cursor::new(fixture);
            let result = with_preflight::<()>(
                &args,
                |_| {
                    got.borrow_mut().push("readonly path");
                    Ok(())
                },
                || {
                    got.borrow_mut().push("stdin");
                    read_enroll_stdin(&mut cursor, terminal)
                },
                |_| panic!("state executor"),
            );
            assert!(result.is_err());
            assert_eq!(*got.borrow(), ["readonly path", "stdin"]);
            assert!(cursor.position() <= (MAX_TOKEN_FRAME + 1) as u64);
            if terminal {
                assert_eq!(cursor.position(), 0);
            }
        }
    }

    #[test]
    fn applicable_stdin_variants_preserve_abi_then_reach_only_inert_executor() {
        let args = argv(&["enroll", "/state", "https://[::1]:443"]);
        let inert = inert_bytes();
        for frame in [inert.clone(), format!("{inert}\n")] {
            let got = RefCell::new(Vec::new());
            with_preflight(
                &args,
                |_| {
                    got.borrow_mut().push("readonly path");
                    Ok(())
                },
                || {
                    got.borrow_mut().push("stdin");
                    read_enroll_stdin(frame.as_bytes(), false)
                },
                |Prepared { path, action }| {
                    got.borrow_mut().push("executor stub");
                    assert_eq!(path, Path::new("/state"));
                    match action {
                        Action::Enroll { origin, input } => {
                            assert_eq!(origin, "https://[::1]:443");
                            assert_eq!(input.id, Uuid::from_u128(1));
                            assert!(input.token == inert);
                        }
                        _ => panic!("incorrect action"),
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(*got.borrow(), ["readonly path", "stdin", "executor stub"]);
        }
    }

    #[test]
    fn status_and_observe_use_closed_argv_and_do_not_open_stdin() {
        for command in ["status", "observe"] {
            with_preflight(
                &argv(&[command, "/state"]),
                |_| Ok(()),
                || panic!("stdin read outside enrollment"),
                |Prepared { action, .. }| {
                    assert!(matches!(
                        (command, action),
                        ("status", Action::Status) | ("observe", Action::Observe)
                    ));
                    Ok(())
                },
            )
            .unwrap();
        }
    }
}
